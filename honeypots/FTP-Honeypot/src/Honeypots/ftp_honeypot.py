"""
LLM-driven FTP honeypot.

Responsibilities:
- Accept raw TCP connections and basic line-oriented FTP commands.
- For every client line, call Utils.get_llm_response(), which in turn
  invokes the central DeceptionEngine (PatternTrigger + HumanDetection +
  BioDeception + TimeBasedTriggers) and then the LLM handler.
- Do NOT implement protocol semantics locally beyond:
    * Initial banner
    * Closing on QUIT
    * Closing on idle timeout
- Log inbound and outbound messages via Utils.session_log() so the
  deception engine's own JSON logs (per client IP) remain the source of truth.
"""

import os
import sys
import time
import socketserver
import threading
from collections import deque, Counter
from datetime import datetime

from utils import Utils
from session_logger import SessionManager

# Per-process session manager for FTP (used only for simple session ids if needed)
_session_mgr = SessionManager(logs_dir="/logs/ftp", inactivity_seconds=300)

# Map client IP -> ephemeral state (for possible future heuristics / debugging)
_ip_sessions = {}


class _SessionState:
    """
    Lightweight in-memory per-IP state for the raw TCP layer.
    This is intentionally decoupled from the DeceptionEngine's own session state.
    """

    def __init__(self, session_id: str, ip: str):
        self.session_id = session_id
        self.ip = ip
        self.last_ts = time.time()
        self.command_history = deque(maxlen=1000)  # (cmd, ts)
        self.unique_commands = Counter()
        self.total_commands = 0

    def add_command(self, cmd: str, ts: float | None = None) -> None:
        ts = ts or time.time()
        self.command_history.append((cmd, ts))
        if cmd:
            self.unique_commands[cmd.split()[0].upper()] += 1
        self.last_ts = ts
        self.total_commands += 1

def _safe_upload_path(upload_dir: str, filename: str, client_ip: str) -> str:
    """
    Build a unique upload path using the original filename and client IP.

    Example:
      hello.txt from 10.0.0.5 ->
        /logs/uploads/hello_10.0.0.5.txt
      second upload of same file/IP ->
        /logs/uploads/hello_1_10.0.0.5.txt
    """
    import os

    # Sanitize IP a bit for filesystem
    safe_ip = (client_ip or "unknown").replace(":", "_").replace("/", "_")

    name, ext = os.path.splitext(filename)
    base = f"{name}_{safe_ip}"
    candidate = os.path.join(upload_dir, base + ext)

    counter = 1
    while os.path.exists(candidate):
        candidate = os.path.join(
            upload_dir,
            f"{name}_{counter}_{safe_ip}{ext}",
        )
        counter += 1

    return candidate



import uuid  # add this near the top with your other imports


def get_session_state(ftp_pot: "FTPPot", client_ip: str) -> _SessionState:
    """
    Create a fresh _SessionState for each TCP connection.

    This ensures a new LLM/deception session per connect, so any
    per-session flags like `logged_in` in BioDeception are reset
    when the client reconnects.
    """
    # Generate a simple unique-ish session id
    sid = f"sess_{int(time.time())}_{uuid.uuid4().hex[:8]}"
    return _SessionState(session_id=sid, ip=client_ip)



class FTPHandler(socketserver.StreamRequestHandler):
    """
    Line-oriented TCP handler that forwards everything to the LLM pipeline.
    """

    def handle(self):
        ftp: FTPPot = self.server.ftp_pot  # type: ignore[attr-defined]

        # Determine client IP
        try:
            client_ip = self.client_address[0]
        except Exception:
            client_ip = "0.0.0.0"

        # Get / create local session state (separate from engine sessions)
        sess_state = get_session_state(ftp, client_ip)
        s_id = sess_state.session_id

        # Make idle connections die after 30 seconds with a 421
        try:
            self.connection.settimeout(30)
        except Exception:
            pass

        # Small helper to send raw text with CRLF and log it
        def send_raw(text: str):
            try:
                if not isinstance(text, str):
                    text_str = str(text)
                else:
                    text_str = text

                # ensure CRLF
                if not text_str.endswith("\r\n"):
                    # normalise existing newlines first
                    text_str = text_str.replace("\r\n", "\n").replace("\r", "\n")
                    text_str = text_str + "\r\n"
                self.wfile.write(text_str.encode("utf-8", errors="ignore"))
            except Exception:
                pass

        # ----------------- INITIAL BANNER -----------------
        # Always send SAFE static 220 banner to avoid LLM returning 421 on connect
        banner = "220 Welcome to BHIVE FTP server."
        send_raw(banner)
        # Mark new session for BioDeception so it resets auth
        # Tell DeceptionEngine/BioDeception that this is a new session
        # so login resets properly
        try:
            sess = ftp.llm_handler._LLMHandler__session_states.get(s_id)
            if sess:
                meta = sess.setdefault("ftp_meta", {})
                meta["_new_session"] = True
        except Exception:
            pass


        ftp.session_log(s_id, banner, "SERVER-RESPONSE", "ftp", client_ip)

        # ----------------- MAIN LOOP -----------------
        while True:
            try:
                raw_line = self.rfile.readline()
                if not raw_line:
                    break  # client closed connection

                line = raw_line.decode("utf-8", errors="ignore").rstrip("\r\n")
                if line.strip() == "":
                    continue
                now_ts = time.time()
                sess_state.add_command(line, ts=now_ts)

                # Log inbound command
                try:
                    ftp.session_log(s_id, line, "CLIENT-CMD", "ftp", client_ip)
                except Exception:
                    pass

                cmd_name = line.split()[0].upper() if line else ""
                # ----- REAL STOR HANDLING (parasitic & mimicry) -----
                if cmd_name == "STOR":
                    parts = line.split(None, 1)
                    filename = parts[1] if len(parts) > 1 else f"upload_{int(time.time())}"

                    upload_dir = "/logs/uploads"
                    os.makedirs(upload_dir, exist_ok=True)

                    # NEW: generate a unique path based on filename + client_ip
                    filepath = _safe_upload_path(upload_dir, filename, client_ip)

                    # Standard FTP sequence
                    send_raw("200 PORT command successful.")
                    send_raw("150 Ok to send data.")

                    # ---- READ RAW DATA FROM CLIENT UNTIL THEY STOP SENDING ----
                    file_bytes = b""
                    self.connection.settimeout(1.0)   # small window to detect end-of-upload

                    while True:
                        try:
                            chunk = self.rfile.read(4096)
                            if not chunk:
                                break
                            file_bytes += chunk
                            # nc/ftp close immediately after sending → short sleep
                            time.sleep(0.05)
                        except Exception:
                            break

                    # Save actual file bytes exactly
                    with open(filepath, "wb") as f:
                        f.write(file_bytes)

                    # Log real upload (log the final stored name)
                    try:
                        stored_name = os.path.basename(filepath)
                        ftp.session_log(
                            s_id,
                            f"[UPLOAD_SAVED] {stored_name} ({len(file_bytes)} bytes)",
                            "SERVER-EVENT",
                            "ftp",
                            client_ip,
                        )
                    except Exception:
                        pass

                    send_raw("226 Transfer complete.")

    
                    try:
                        ftp.engine.update_last_log_with_response(
                            client_ip=client_ip,
                            session_id=s_id,
                            command=f"STOR {filename}",
                            response="226 Transfer complete.",
                        )
                    except Exception:
                        pass

                    continue



                # QUIT should always terminate politely
                quit_cmd = (cmd_name == "QUIT")

                # Forward to LLM/DeceptionEngine
                try:
                    username = getattr(self, "username", None) or "anon"
                except Exception:
                    username = "anon"
                # --- Pass metadata to Utils so engine sees real IP ---
                ftp._last_request_meta = {"client_ip": client_ip}
                # --- HARD BYPASS FOR PLAYING_DEAD / DISCOURAGE ---
                technique = None
                try:
                    sess = ftp.llm_handler._LLMHandler__session_states.get(s_id, {})
                    technique = sess.get("ftp_meta", {}).get("technique")
                except:
                    pass

                if technique == "playing_dead":
                    # Give static warning and close
                    msg = (
                        "421 System compromised, encryption in progress.\n"
                        "421 Closing control connection.\n"
                    )
                    send_raw(msg)
                    
                    self.connection.close()

                    break  # terminate TCP connection immediately

                if technique == "discourage":
                    # BioDeception already created synthetic response;
                    # we just need to not call the LLM at all.
                    # Let BioDeception’s synth_response be sent.
                    pass

                try:
                    reply = ftp.get_llm_response(
                        user_in=line,
                        protocol="ftp",
                        session_id=s_id,
                        username=username,
                        client_ip=client_ip,
                    )
                except Exception as e:
                    reply = f"421 Internal error in FTP honeypot: {e}"

                send_raw(reply)

                # Log server response
                try:
                    ftp.session_log(s_id, reply, "SERVER-RESPONSE", "ftp", client_ip)
                except Exception:
                    pass
                # --- Backfill accurate response in deception log ---
                try:
                    ftp.engine.update_last_log_with_response(
                        client_ip=client_ip,
                        session_id=s_id,
                        command=line,
                        response=reply
                    )
                except Exception:
                    pass
                
                # --- Close on 421 replies (e.g. playing_dead, fatal errors) ---
                try:
                    first_line = reply.splitlines()[0].lstrip()
                    if first_line.startswith("421 "):
                        break
                except Exception:
                    pass


                if quit_cmd:
                    # Do not keep the TCP socket alive after QUIT
                    break

            except TimeoutError:
                # Idle timeout → close with 421
                try:
                    msg = "421 Session timed out."
                    send_raw(msg)
                    ftp.session_log(s_id, msg, "SERVER-RESPONSE", "ftp", client_ip)
                except Exception:
                    pass
                break
            except OSError:
                # Socket error / reset by peer
                break
            except Exception:
                # Any other error -> bail out for this connection
                break


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    # We attach the FTPPot instance so handler can access it
    def __init__(self, server_address, RequestHandlerClass, ftp_pot: "FTPPot"):
        super().__init__(server_address, RequestHandlerClass)
        self.ftp_pot = ftp_pot


class FTPPot(Utils):
    """
    Concrete FTP honeypot based on Utils and the LLM handler.
    """

    def __init__(self):
        super().__init__(download_urls=False)

    def bind_service(self, host: str = "0.0.0.0", port: int = 21):
        """Start listening on the given host/port in a background thread."""
        self._server = ThreadedTCPServer((host, port), FTPHandler, ftp_pot=self)
        t = threading.Thread(target=self._server.serve_forever, daemon=True)
        t.start()
        return True

    def handle_connections(self, *args, **kwargs):
        return "LLM-driven FTP server running (background thread)"


if __name__ == "__main__":
    pot = FTPPot()
    # NOTE: container already maps port 21 -> host 8021, so we listen on 21
    pot.bind_service(host="0.0.0.0", port=21)
    print("LLM-driven FTP honeypot running on port 21")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Shutting down.")
