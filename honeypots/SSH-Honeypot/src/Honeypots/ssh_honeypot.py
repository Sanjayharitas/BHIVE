"""
LLM-driven SSH honeypot.
"""

import os
import socket
import threading
import time
import json
import base64
import statistics
from typing import Optional, Tuple

import paramiko
from utils import Utils

def clean_llm_output(text: str) -> str:
    if not text: return "\n"
    for f in ("```bash", "```plaintext", "```", "`"): text = text.replace(f, "")
    while text.startswith("\n"): text = text[1:]
    lines = [line.lstrip() for line in text.splitlines() if line.lstrip().lower() != "plaintext"]
    return "\n".join(lines).rstrip() + "\n"

class HoneypotSSHServer(paramiko.ServerInterface):
    def __init__(self, pot_instance, client_ip):
        self.pot = pot_instance
        self.client_ip = client_ip
        self.event = threading.Event()
        self.username = None

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.username = username
        session_id = self.pot.get_id(self.client_ip, "ssh")
        check_str = f"__LOGIN_CHECK__ USER={username} PASS={password}"
        
        response = self.pot.get_llm_response(
            user_in=check_str,
            protocol="ssh",
            session_id=session_id,
            username=username,
            client_ip=self.client_ip
        )
        
        if "wrong" in response.lower() or "denied" in response.lower():
            return paramiko.AUTH_FAILED
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

class SSHPot(Utils):
    PROTOCOL = "ssh"
    LISTEN_PORT = int(os.getenv("SSH_LISTEN_PORT", "22"))

    def __init__(self):
        super().__init__(download_urls=False)
        key_path = os.getenv("SSH_HOST_KEY", "/tmp/ssh_host_key")
        
        if os.path.exists(key_path):
            try:
                self._host_key = paramiko.RSAKey.from_private_key_file(key_path)
            except Exception:
                self._generate_key(key_path)
        else:
            self._generate_key(key_path)

        self._server_sock: Optional[socket.socket] = None

    def _generate_key(self, path):
        try:
            self._host_key = paramiko.RSAKey.generate(2048)
            self._host_key.write_private_key_file(path)
        except Exception:
            pass 

    def bind_service(self, host: str = "0.0.0.0", port: int = LISTEN_PORT) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(100)
        self._server_sock = s
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        print(f"SSH Honeypot running on port {port}")
        return True

    def _accept_loop(self) -> None:
        while True:
            try:
                client, addr = self._server_sock.accept()
                threading.Thread(target=self._handle_client, args=(client, addr), daemon=True).start()
            except Exception:
                pass

    def _handle_client(self, client_sock: socket.socket, addr: Tuple[str, int]):
        client_ip = addr[0] if addr else "0.0.0.0"

        try:
            trans = paramiko.Transport(client_sock)
            trans.add_server_key(self._host_key)
            server = HoneypotSSHServer(self, client_ip)
            
            try:
                trans.start_server(server=server)
            except paramiko.SSHException:
                return

            chan = trans.accept(30)
            if chan is None:
                trans.close()
                return

            server.event.wait(10)
            if not server.event.is_set():
                chan.close()
                return

            username = server.username or "anon"
            session_id = self.get_id(client_ip, protocol="ssh")

            banner = self.get_llm_response(
                "__SSH_CONNECT__", "ssh", session_id, username, client_ip
            )

            banner_lines = [line.strip() for line in banner.strip().splitlines() if line.strip()]
            clean_banner = "\r\n".join(banner_lines)
            chan.send(f"{clean_banner}\r\n".encode())
            
            # --- 1. ENABLE BRACKETED PASTE MODE ---
            # Send "\x1b[?2004h" to tell client to mark pastes
            chan.send(b"\x1b[?2004h")

            prompt = f"{username}@svr01:~$ "
            chan.send(prompt.encode())

            buf = ""
            timestamps = []
            has_bksp = False
            has_tab = False
            is_paste = False
            
            # New flag for absolute certainty
            bracketed_paste_detected = False
            
            last_activity = time.time()

            def get_metrics():
                nonlocal timestamps, has_bksp, has_tab, is_paste, bracketed_paste_detected
                stats = {
                    "avg_keystroke_delay_ms": 0.0,
                    "std_dev_delay_ms": 0.0,
                    "char_count": len(buf),
                    "has_backspace": has_bksp,
                    "has_tab": has_tab,
                    "is_multiline_paste": is_paste,
                    "bracketed_paste": bracketed_paste_detected 
                }
                
                if len(timestamps) > 1:
                    d = [(timestamps[i] - timestamps[i-1])*1000 for i in range(1, len(timestamps))]
                    stats["avg_keystroke_delay_ms"] = statistics.mean(d)
                    if len(d) > 1:
                        stats["std_dev_delay_ms"] = statistics.stdev(d)
                
                timestamps, has_bksp, has_tab, is_paste = [], False, False, False
                bracketed_paste_detected = False # Reset for next command
                return stats

            while True:
                if time.time() - last_activity > 60:
                    chan.send("\r\nTimeout.\r\n".encode())
                    try: chan.close()
                    except: pass
                    break

                if not chan.recv_ready():
                    time.sleep(0.01)
                    continue

                data = chan.recv(1024)
                if not data: break
                
                now = time.time()
                last_activity = now
                
                # --- 2. DETECT BRACKETED PASTE MARKERS ---
                # Start: \x1b[200~  End: \x1b[201~
                if b"\x1b[200~" in data:
                    bracketed_paste_detected = True
                    is_paste = True
                    # Clean the markers so they don't break the shell command
                    data = data.replace(b"\x1b[200~", b"").replace(b"\x1b[201~", b"")

                # Fallback timing check
                elif len(data) > 5 and b'\n' in data: 
                    is_paste = True

                for _ in range(len(data)): timestamps.append(now)

                try:
                    text = data.decode('utf-8')
                except: continue

                for char in text:
                    if char == '\r':
                        chan.send(b'\r\n')
                        clean_cmd = "".join(c for c in buf if c.isprintable()).strip()
                        if not clean_cmd:
                            chan.send(prompt.encode())
                            buf = ""
                            continue

                        if clean_cmd.lower() in ("exit", "logout"):
                            chan.close()
                            return
                        
                        self.session_log(
                            session_id=session_id,
                            content=clean_cmd,
                            event_type="COMMAND",
                            protocol="ssh",
                            ip=client_ip
                        )

                        metrics = get_metrics()
                        resp = self.get_llm_response(
                            clean_cmd, "ssh", session_id, username, client_ip, timing=metrics
                        )

                        text_out = resp
                        binary_data = None
                        try:
                            if resp.strip().startswith("{") and "binary_b64" in resp:
                                j = json.loads(resp)
                                text_out = j.get("response", "")
                                b64 = j.get("binary_b64")
                                if b64: binary_data = base64.b64decode(b64)
                        except: pass

                        if text_out:
                            clean_out = clean_llm_output(text_out)
                            chan.send(clean_out.replace("\n", "\r\n").encode())
                        
                        if binary_data:
                            chan.send(binary_data)
                            time.sleep(1.0)

                        chan.send(prompt.encode())
                        buf = ""

                    elif char == '\x7f':
                        if buf:
                            buf = buf[:-1]
                            has_bksp = True
                            chan.send(b'\x08 \x08')
                    
                    elif char == '\t':
                        has_tab = True
                        pass

                    elif char.isprintable():
                        buf += char
                        chan.send(char.encode())

        except Exception:
            try: client_sock.close()
            except: pass

if __name__ == "__main__":
    pot = SSHPot()
    port = int(os.getenv("SSH_LISTEN_PORT", "22"))
    pot.bind_service(host="0.0.0.0", port=port)
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        pass