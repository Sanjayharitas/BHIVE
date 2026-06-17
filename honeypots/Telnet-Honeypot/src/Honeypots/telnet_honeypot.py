import os
import socket
import threading
import time
import statistics
import json
import base64
from typing import Optional, Tuple

from utils import Utils

IAC = b'\xff'
DO = b'\xfd' 
WILL = b'\xfb'
ECHO = b'\x01'
SUPPRESS_GO_AHEAD = b'\x03'

STATE_USERNAME = 0
STATE_PASSWORD = 1
STATE_SHELL = 2

class TelnetPot(Utils):
    PROTOCOL = "telnet"
    LISTEN_PORT = int(os.getenv("TELNET_LISTEN_PORT", "23"))

    def __init__(self):
        super().__init__(download_urls=False) 
        self._server_sock: Optional[socket.socket] = None

    def bind_service(self, host: str = "0.0.0.0", port: int = LISTEN_PORT) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(100)
        self._server_sock = s

        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        self.log(f"LLM-driven Telnet honeypot running on port {port}")
        return True

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while True:
            try:
                client_sock, addr = self._server_sock.accept()
            except Exception:
                continue
            t = threading.Thread(
                target=self._handle_client, args=(client_sock, addr), daemon=True
            )
            t.start()

    def _telnet_negotiation(self, sock: socket.socket):
        try:
            sock.sendall(IAC + WILL + ECHO)
            sock.sendall(IAC + DO + SUPPRESS_GO_AHEAD)
        except Exception as e:
            self.log(f"Telnet negotiation error: {e}", "WARNING")

    def _handle_client(self, client_sock: socket.socket, addr: Tuple[str, int]) -> None:
        client_ip = addr[0] 
        print(f"[DEBUG] New Connection from: {client_ip}")

        session_id = self.get_id(client_ip, protocol=self.PROTOCOL)
        
        current_state = STATE_USERNAME
        username_input = ""
        
        try:
            self._telnet_negotiation(client_sock)
            time.sleep(0.5) 
            client_sock.setblocking(0)
            try:
                while True:
                    d = client_sock.recv(1024)
                    if not d: break
            except: pass
            client_sock.setblocking(1)

            client_sock.sendall(b"\r\n") 
            banner = self.get_llm_response(
                user_in="__TELNET_CONNECT__",
                protocol=self.PROTOCOL,
                session_id=session_id,
                username="unknown",
                client_ip=client_ip,
            )
            self._send_response(client_sock, banner)
            self._send_response(client_sock, "\r\nlogin: ")

            line_buf: str = ""
            skip_next_newline = False
            
            keystroke_timestamps = []
            has_backspace = False
            is_multiline_paste = False
            last_activity_time = time.time()

            def prompt():
                return f"\r\n{username_input or 'user'}@telnet:~$ "
            
            def calculate_timing_stats():
                nonlocal keystroke_timestamps, has_backspace, is_multiline_paste
                stats = {
                    "avg_keystroke_delay_ms": 0.0, "char_count": len(line_buf),
                    "has_backspace": has_backspace, "is_multiline_paste": is_multiline_paste
                }
                if len(keystroke_timestamps) > 1:
                    delays = [(keystroke_timestamps[i] - keystroke_timestamps[i-1]) * 1000 for i in range(1, len(keystroke_timestamps))]
                    if delays: stats["avg_keystroke_delay_ms"] = statistics.mean(delays)
                
                keystroke_timestamps = []
                has_backspace = False
                is_multiline_paste = False
                return stats

            def flush_and_handle_command(cmd: str) -> bool:
                nonlocal current_state, username_input, last_activity_time
                last_activity_time = time.time()

                timing_data = calculate_timing_stats()
                cmd = "".join(c for c in cmd if c.isprintable()).strip()

                if current_state == STATE_USERNAME:
                    if not cmd: 
                        self._send_response(client_sock, "login: ")
                        return True
                    username_input = cmd
                    self.session_log(session_id, f"USERNAME: {cmd}", "LOGIN", self.PROTOCOL, client_ip)
                    self._send_response(client_sock, "\r\nPassword: ")
                    current_state = STATE_PASSWORD
                    return True

                elif current_state == STATE_PASSWORD:
                    if not cmd: return True
                    self.session_log(session_id, f"PASSWORD: {cmd}", "LOGIN", self.PROTOCOL, client_ip)
                    
                    login_check = f"__LOGIN_CHECK__ USER={username_input} PASS={cmd}"
                    reply = self.get_llm_response(
                        user_in=login_check,
                        protocol=self.PROTOCOL,
                        session_id=session_id,
                        username=username_input,
                        client_ip=client_ip,
                        timing=timing_data
                    )
                    
                    self._send_response(client_sock, "\r\n")
                    self._send_response(client_sock, reply)
                    
                    if "incorrect" in reply.lower():
                        current_state = STATE_USERNAME
                        username_input = ""
                        self._send_response(client_sock, "\r\n\r\nlogin: ")
                    else:
                        current_state = STATE_SHELL
                        time.sleep(0.25)
                        self._send_response(client_sock, prompt())
                    return True

                elif current_state == STATE_SHELL:
                    self.session_log(session_id, cmd, "COMMAND", self.PROTOCOL, client_ip)
                    
                    if cmd.lower() in ("exit", "quit", "logout"):
                        self._send_response(client_sock, "Logout\r\n")
                        client_sock.close()
                        return False

                    # Call Backend
                    reply = self.get_llm_response(
                        user_in=cmd,
                        protocol=self.PROTOCOL,
                        session_id=session_id,
                        username=username_input,
                        client_ip=client_ip,
                        timing=timing_data 
                    )

                    text_to_show = reply
                    binary_data = None

                    # Decode Binary
                    try:
                        if reply.strip().startswith("{") and "binary_b64" in reply:
                            data = json.loads(reply)
                            text_to_show = data.get("response", "")
                            b64_str = data.get("binary_b64")
                            if b64_str:
                                binary_data = base64.b64decode(b64_str)
                    except: pass

                    # 1. Send Text
                    out = (text_to_show or "").rstrip("\n\r")
                    if out:
                        self._send_response(client_sock, out)
                        time.sleep(0.05) 

                    # 2. Send Binary (AND STOP)
                    if binary_data:
                        print(f"[DEBUG] Sending {len(binary_data)} bytes of binary data to {client_ip}")
                        try:
                            # Send bytes
                            client_sock.sendall(binary_data)
                            
                            # Wait for network flush
                            time.sleep(3.0) 
                            
                            return True
                        except Exception as e:
                            print(f"[ERROR] Failed to send binary: {e}")

                    self._send_response(client_sock, prompt())
                    return True
                
                return True

            while True:
                if time.time() - last_activity_time > 60.0:
                    self._send_response(client_sock, "\r\nConnection timed out.\r\n")
                    client_sock.close()
                    return

                try:
                    client_sock.settimeout(1.0)
                    try:
                        data = client_sock.recv(4096)
                    except socket.timeout:
                        continue
                    except: 
                        break
                except: break
                
                if not data: break
                
                now = time.time()
                last_activity_time = now

                if b'\n' in data and len(data) > 10: is_multiline_paste = True
                for _ in range(len(data)): keystroke_timestamps.append(now)

                decoded_raw = self._strip_iac(data)

                for ch in decoded_raw:
                    if ch == '\r':
                        skip_next_newline = True
                        client_sock.sendall(b"\r\n")
                        if not flush_and_handle_command(line_buf): return
                        line_buf = ""
                        continue
                    elif ch == '\n':
                        if skip_next_newline:
                            skip_next_newline = False
                            continue
                        client_sock.sendall(b"\r\n")
                        if not flush_and_handle_command(line_buf): return
                        line_buf = ""
                        continue
                    
                    skip_next_newline = False

                    if ch in ("\x08", "\x7f"):
                        if line_buf:
                            line_buf = line_buf[:-1]
                            has_backspace = True
                            if current_state != STATE_PASSWORD:
                                client_sock.sendall(b"\b \b")
                        continue

                    if ch.isprintable():
                        line_buf += ch
                        if current_state != STATE_PASSWORD:
                            client_sock.sendall(ch.encode("utf-8"))

            client_sock.close()

        except Exception as e:
            self.log(f"Error: {e}", "ERROR")
            try: client_sock.close()
            except: pass
                
    def _send_response(self, sock: socket.socket, content: str):
        if not content: return
        content = content.replace("\r\n", "\n").replace("\n", "\r\n")
        try: sock.sendall(content.encode("utf-8"))
        except: pass

    def _strip_iac(self, data: bytes) -> str:
        iac_indices = [i for i, b in enumerate(data) if b == IAC[0]]
        if not iac_indices: return data.decode("utf-8", errors="ignore")
        clean = bytearray()
        i = 0
        while i < len(data):
            if data[i] == IAC[0]:
                if i+1 < len(data) and data[i+1] in [DO[0], WILL[0], b'\xfc'[0], b'\xfd'[0]]: i += 3
                else: i += 2
            else:
                clean.append(data[i])
                i += 1
        return clean.decode("utf-8", errors="ignore")


if __name__ == "__main__":
    pot = TelnetPot()
    pot.bind_service()
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt: pass