import os
import socket
import threading
import time
from typing import Tuple
from utils import Utils

class SMTPHoneypot(Utils):
    PROTOCOL = "smtp"
    LISTEN_PORT = int(os.getenv("SMTP_LISTEN_PORT", "25"))

    def __init__(self):
        super().__init__()
        self._server_sock = None

    def bind_service(self, host: str = "0.0.0.0", port: int = LISTEN_PORT) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(100)
        self._server_sock = s
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        print(f"SMTP Honeypot running on port {port}")
        return True

    def _accept_loop(self) -> None:
        while True:
            try:
                client, addr = self._server_sock.accept()
                threading.Thread(target=self._handle_client, args=(client, addr), daemon=True).start()
            except Exception:
                pass

    def _clean_response(self, text: str) -> bytes:
        if not text: return b""
        text = str(text)
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
        if not text.endswith("\r\n"): text += "\r\n"
        if not text.startswith("\r\n"): text = "\r\n" + text
        return text.encode()

    def _handle_client(self, client_sock: socket.socket, addr: Tuple[str, int]):
        client_ip = addr[0] if addr else "0.0.0.0"
        session_id = self.get_id(client_ip, protocol="smtp")
        
        state = {
            "helo": None, "mail_from": None, "rcpt_to": [], "data_mode": False,
            "auth_stage": None, "username": None, "starttls_active": False,
            "ehlo_count": 0, "auth_attempts": 0, "vrfy_count": 0,
            "last_cmd_ts": time.time(), "last_response_code": None
        }

        buf = b""
        data_accumulator = ""

        try:
            banner_resp = self.get_llm_response("__SMTP_CONNECT__", "smtp", session_id, "unknown", client_ip)
            if not banner_resp or not banner_resp.strip(): banner_resp = "220 smtp.ohra.local ESMTP Postfix"
            client_sock.sendall(self._clean_response(banner_resp.strip()).lstrip())

            while True:
                # 1. RECEIVE (Eager)
                try:
                    client_sock.settimeout(60.0)
                    # If buffer is empty or doesn't contain a full line/dot, read more
                    # BUT if we have a dot in data mode, process immediately (don't wait for recv)
                    need_recv = True
                    if state["data_mode"] and (b"\n.\n" in buf or buf.startswith(b".\n")): need_recv = False
                    if not state["data_mode"] and b"\n" in buf: need_recv = False

                    if need_recv:
                        data = client_sock.recv(4096)
                        if not data: break
                        # Normalize inputs for sanity
                        clean_data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                        buf += clean_data
                        # print(f"[DEBUG] Buffer: {buf}") # Uncomment to debug raw bytes
                except socket.timeout:
                    break

                now = time.time()
                gap_ms = (now - state["last_cmd_ts"]) * 1000
                state["last_cmd_ts"] = now
                is_pipelining = buf.count(b"\n") > 2

                # 2. DATA MODE PROCESSING
                if state["data_mode"]:
                    terminator = None
                    if buf.startswith(b".\n"): terminator = b".\n"
                    elif b"\n.\n" in buf: terminator = b"\n.\n"

                    if terminator:
                        msg_body_bytes, remainder = buf.split(terminator, 1)
                        
                        # Full payload
                        full_payload = data_accumulator + msg_body_bytes.decode(errors='ignore')
                        self.session_log(session_id, f"[DATA_RECEIVED] {len(full_payload)} chars", "DATA", "smtp", client_ip)
                        
                        # Get Response 
                        response = self.get_llm_response(
                            f"__SMTP_DATA__ payload={full_payload}", 
                            "smtp", session_id, state["username"] or "anon", client_ip
                        )
                        
                        time.sleep(0.1)
                        client_sock.sendall(self._clean_response(response))
                        state["last_response_code"] = str(response)[:3]
                        
                        # Switch State
                        state["data_mode"] = False
                        data_accumulator = ""
                        buf = remainder # Process remaining commands (QUIT) immediately next loop
                        continue
                    else:
                        
                        # Keep last 5 bytes to ensure we don't split the terminator
                        if len(buf) > 10:
                            safe_chunk = buf[:-5]
                            buf = buf[-5:]
                            data_accumulator += safe_chunk.decode(errors='ignore')
                        continue

                # 3. COMMAND MODE PROCESSING
                while b"\n" in buf:
                    if state["data_mode"]: break
                    
                    line_bytes, buf = buf.split(b"\n", 1)
                    line_str = line_bytes.decode(errors='ignore').strip()
                    if not line_str: continue

                    self.session_log(session_id, line_str, "COMMAND", "smtp", client_ip)
                    cmd = line_str.split(" ")[0].upper()

                    # Auth Handshake
                    if state["auth_stage"] == "user":
                        time.sleep(0.05)
                        client_sock.sendall(self._clean_response("334 UGFzc3dvcmQ6"))
                        state["auth_stage"] = "pass"
                        continue
                    if state["auth_stage"] == "pass":
                        state["auth_stage"] = None
                        response = self.get_llm_response("__AUTH_VERIFY__", "smtp", session_id, "unknown", client_ip)
                        time.sleep(0.5)
                        client_sock.sendall(self._clean_response(response))
                        if str(response).startswith("235"): state["username"] = "authenticated_user"
                        continue

                    # Local Commands
                    if cmd in ["HELO", "EHLO"]:
                        state["ehlo_count"] += 1
                        state["helo"] = line_str
                    elif cmd == "STARTTLS":
                        time.sleep(0.05)
                        client_sock.sendall(self._clean_response("220 2.0.0 Ready to start TLS"))
                        state["starttls_active"] = True
                        continue
                    elif cmd == "AUTH":
                        state["auth_attempts"] += 1
                        response = self.get_llm_response("__AUTH_INIT__", "smtp", session_id, "unknown", client_ip)
                        client_sock.sendall(self._clean_response(response))
                        if str(response).startswith("334"): state["auth_stage"] = "user"
                        continue
                    elif cmd == "QUIT":
                         time.sleep(0.05)
                         client_sock.sendall(self._clean_response("221 2.0.0 Bye"))
                         client_sock.close()
                         return
                    elif cmd == "MAIL": state["mail_from"] = line_str
                    elif cmd == "RCPT": state["rcpt_to"].append(line_str)

                    # LLM Response
                    metrics = {
                        "gap_ms": gap_ms, "tls_active": state["starttls_active"], "ehlo_count": state["ehlo_count"], 
                        "auth_attempts": state["auth_attempts"], "last_response": state["last_response_code"],
                        "mail_from_set": bool(state["mail_from"]), "rcpt_to_set": bool(state["rcpt_to"]),
                        "helo_set": bool(state["helo"])
                    }
                    
                    context_line = line_str
                    if state["auth_stage"] == "credentials": context_line = f"__AUTH_PAYLOAD__ {line_str}"

                    response = self.get_llm_response(context_line, "smtp", session_id, state["username"] or "anon", client_ip, timing=metrics)
                    resp_str = str(response)

                    if resp_str.startswith("221") or resp_str.startswith("421") or resp_str.startswith("554"):
                        time.sleep(0.1)
                        client_sock.sendall(self._clean_response(response))
                        client_sock.close()
                        return

                    if cmd == "DATA" and "354" in resp_str:
                        state["data_mode"] = True
                        time.sleep(0.1)
                        client_sock.sendall(self._clean_response(response))
                        state["last_response_code"] = "354"
                        continue 
                    
                    time.sleep(0.1)
                    client_sock.sendall(self._clean_response(response))
                    state["last_response_code"] = resp_str[:3]

        except Exception:
            pass
        finally:
            try: client_sock.close()
            except: pass

if __name__ == "__main__":
    pot = SMTPHoneypot()
    pot.bind_service()
    while True: time.sleep(1)