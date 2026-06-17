"""
LLM-driven IPP Honeypot
"""
import os
import socket
import threading
import io
import json
import base64
import time
import struct
import traceback
from typing import Tuple, Dict, Any

from utils import Utils

# IPP Tags
IPP_TAG_OPERATION = 0x01
IPP_TAG_END = 0x03
IPP_TAG_INTEGER = 0x21
IPP_TAG_BOOLEAN = 0x22
IPP_TAG_ENUM = 0x23
IPP_TAG_STRING = 0x30
IPP_TAG_NAME = 0x42
IPP_TAG_KEYWORD = 0x44
IPP_TAG_URI = 0x45
IPP_TAG_CHARSET = 0x47

OP_CODES = {
    0x0002: "Print-Job",
    0x0004: "Validate-Job",
    0x0005: "Create-Job",
    0x0006: "Send-Document",
    0x0008: "Cancel-Job",
    0x0009: "Get-Job-Attributes",
    0x000A: "Get-Jobs",
    0x000B: "Get-Printer-Attributes",
}

class IPPParser:
    @staticmethod
    def parse_request(data: bytes) -> Dict[str, Any]:
        try:
            reader = io.BytesIO(data)
            if len(data) < 8: return {"error": "Short Data"}
            
            major = int.from_bytes(reader.read(1), 'big')
            minor = int.from_bytes(reader.read(1), 'big')
            op_id = int.from_bytes(reader.read(2), 'big')
            req_id = int.from_bytes(reader.read(4), 'big')

            op_name = OP_CODES.get(op_id, f"Unknown-Op-{op_id}")
            attributes = {}

            while True:
                tag_byte = reader.read(1)
                if not tag_byte or tag_byte == b'\x03': break
                
                if tag_byte in [b'\x01', b'\x02', b'\x04', b'\x05']: continue

                name_len = int.from_bytes(reader.read(2), 'big')
                name = reader.read(name_len).decode('utf-8', 'ignore')
                val_len = int.from_bytes(reader.read(2), 'big')
                val = reader.read(val_len)
                
                try: val_str = val.decode('utf-8')
                except: val_str = val.hex()
                
                if name: attributes[name] = val_str

            pdl_data = reader.read()
            
            return {
                "version": f"{major}.{minor}",
                
                "op_id": op_id,
                "operation_id": op_id, 
                
                "operation_name": op_name,
                "request_id": req_id,
                "attributes": attributes,
                "pdl_sample": pdl_data[:1024].decode('utf-8', 'ignore') if pdl_data else "",
                "pdl_full_b64": base64.b64encode(pdl_data).decode('utf-8') if pdl_data else ""
            }
        except Exception as e:
            return {"error": str(e), "raw_hex": data.hex()}

    @staticmethod
    def build_response(req_id: int, status_code: int, attributes: Dict[str, Any]) -> bytes:
        """Robustly builds IPP binary, handling ints/lists safely."""
        resp = b'\x01\x01' + status_code.to_bytes(2, 'big') + req_id.to_bytes(4, 'big')
        resp += b'\x01' # Operation Attributes Group
        
        def add_attr(tag, name, value):
            try:
                if isinstance(value, (list, dict)):
                    val_str = json.dumps(value)
                else:
                    val_str = str(value)
                
                b = tag.to_bytes(1, 'big')
                b += len(name).to_bytes(2, 'big') + name.encode('utf-8')
                b += len(val_str).to_bytes(2, 'big') + val_str.encode('utf-8')
                return b
            except:
                return b""

        resp += add_attr(IPP_TAG_CHARSET, "attributes-charset", "utf-8")
        resp += add_attr(IPP_TAG_URI, "attributes-natural-language", "en-us")
        
        if attributes:
            for k, v in attributes.items():
                if v is None: continue
                resp += add_attr(IPP_TAG_NAME, k, v)
            
        resp += b'\x03'
        return resp

class IPPHoneypot(Utils):
    PROTOCOL = "ipp"
    LISTEN_PORT = int(os.getenv("IPP_LISTEN_PORT", "631"))

    def __init__(self):
        super().__init__(download_urls=False)
        self._server_sock = None

    def bind_service(self, host="0.0.0.0", port=LISTEN_PORT):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(100)
        self._server_sock = s
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        print(f"IPP Honeypot running on port {port}")

    def _accept_loop(self):
        while True:
            try:
                client, addr = self._server_sock.accept()
                threading.Thread(target=self._handle, args=(client, addr), daemon=True).start()
            except: pass
    
    def handle_connections(self, *args, **kwargs):
        return "IPP Running"

    def _handle(self, sock, addr):
        client_ip = addr[0]
        # print(f"[DEBUG] New IPP Connection: {client_ip}")
        session_id = self.get_id(client_ip, self.PROTOCOL)

        try:
            # 1. Read HTTP Headers
            headers = b""
            while b"\r\n\r\n" not in headers:
                chunk = sock.recv(1)
                if not chunk: return
                headers += chunk
            
            header_str = headers.decode('utf-8', 'ignore')
            lines = header_str.splitlines()
            if not lines: return
            method, path, _ = lines[0].split(" ", 2)
            
            content_len = 0
            user_agent = "unknown"
            for line in lines:
                if line.lower().startswith("content-length:"):
                    content_len = int(line.split(":")[1].strip())
                if line.lower().startswith("user-agent:"):
                    user_agent = line.split(":", 1)[1].strip()

            # 2. Read Body
            body = b""
            if content_len > 0:
                while len(body) < content_len:
                    chunk = sock.recv(min(4096, content_len - len(body)))
                    if not chunk: break
                    body += chunk

            # 3. Process Request
            ipp_req = {}
            cmd_str = ""
            
            if method == "POST" and "application/ipp" in header_str.lower():
                ipp_req = IPPParser.parse_request(body)
                ipp_req["user_agent"] = user_agent
                cmd_str = f"IPP_CMD {json.dumps(ipp_req)}"
            else:
                cmd_str = f"GET {path}"
                ipp_req = {"request_id": 1}

            # 4. Metrics
            metrics = {
                "since_last_input_ms": 1000.0,
                "user_agent": user_agent,
                "ipp_op_id": ipp_req.get("op_id", 0),
                "attributes": ipp_req.get("attributes", {})
            }

            # 5. Send to Backend
            response_text = self.get_llm_response(
                user_in=cmd_str,
                protocol="ipp",
                session_id=session_id,
                username="anonymous",
                client_ip=client_ip,
                timing=metrics
            )

            # 6. Parse Response (Strict Binary)
            response_body = b""
            content_type = "application/ipp"
            
            binary_file = None
            try:
                if response_text.strip().startswith("{") and "binary_b64" in response_text:
                    j = json.loads(response_text)
                    if j.get("binary_b64"):
                        binary_file = base64.b64decode(j["binary_b64"])
                    response_text = j.get("response", "")
            except: pass

            if binary_file:
                response_body = binary_file
                content_type = "application/octet-stream"
            else:
                status_code = 0x0000
                resp_attrs = {"printer-state": "idle"}
                
                try:
                    clean = response_text.replace("```json", "").replace("```", "").strip()
                    if clean.startswith("{"):
                        j = json.loads(clean)
                        status_code = j.get("status", 0x0000)
                        resp_attrs = j.get("attributes", {}) or {}
                    else:
                        resp_attrs["printer-state-message"] = clean[:127]
                except Exception as e:
                    print(f"[IPP PARSE ERROR] {e}")
                    resp_attrs["printer-state-message"] = "Internal Error"

                response_body = IPPParser.build_response(
                    ipp_req.get("request_id", 1), 
                    status_code, 
                    resp_attrs
                )

            # 7. Send Response
            head = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: {content_type}\r\n"
                f"Content-Length: {len(response_body)}\r\n"
                f"Connection: close\r\n"
                f"Server: CUPS/2.4.0\r\n"
                f"\r\n"
            ).encode()
            
            sock.sendall(head + response_body)

        except Exception as e:
            print(f"[IPP CRITICAL] Client Handler Crash: {e}")
            traceback.print_exc()
        finally:
            try: sock.close()
            except: pass

if __name__ == "__main__":
    IPPHoneypot().bind_service()
    while True: time.sleep(1)