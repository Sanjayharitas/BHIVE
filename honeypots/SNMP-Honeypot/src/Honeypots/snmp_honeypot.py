"""
LLM-driven SNMP Honeypot (UDP).
"""
import os
import socket
import threading
import io
import json
import time
import struct
import traceback
from typing import Tuple, Dict, Any, List

from utils import Utils

# ASN.1 / SNMP Constants
ASN1_SEQUENCE = 0x30
ASN1_INTEGER  = 0x02
ASN1_OCTET_STR = 0x04
ASN1_NULL     = 0x05
ASN1_OID      = 0x06

# SNMP PDU Types
PDU_GET       = 0xA0
PDU_GET_NEXT  = 0xA1
PDU_RESPONSE  = 0xA2
PDU_SET       = 0xA3
PDU_GET_BULK  = 0xA5

class BERParser:
    """Robust BER Parser for SNMP"""
    
    @staticmethod
    def parse_length(stream):
        byte = stream.read(1)
        if not byte: return 0
        length = ord(byte)
        if length & 0x80:
            num_bytes = length & 0x7F
            read_bytes = stream.read(num_bytes)
            if not read_bytes: return 0
            length = int.from_bytes(read_bytes, 'big')
        return length

    @staticmethod
    def encode_length(length):
        if length < 0x80:
            return bytes([length])
        else:
            len_bytes = length.to_bytes((length.bit_length() + 7) // 8, 'big')
            return bytes([0x80 | len(len_bytes)]) + len_bytes

    @staticmethod
    def decode_oid(data):
        oid = []
        val = 0
        if not data: return ""
        byte = data[0]
        oid.append(str(byte // 40))
        oid.append(str(byte % 40))
        for byte in data[1:]:
            val = (val << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                oid.append(str(val))
                val = 0
        return ".".join(oid)

    @staticmethod
    def encode_oid(oid_str):
        try:
            parts = [int(x) for x in oid_str.strip('.').split('.')]
            if len(parts) < 2: return b'\x2b\x06'
            out = bytearray([parts[0] * 40 + parts[1]])
            for val in parts[2:]:
                if val < 128:
                    out.append(val)
                else:
                    buffer = []
                    buffer.append(val & 0x7F)
                    val >>= 7
                    while val > 0:
                        buffer.append((val & 0x7F) | 0x80)
                        val >>= 7
                    out.extend(reversed(buffer))
            return bytes(out)
        except: return b'\x06\x00'

    @staticmethod
    def encode_integer(val):
        """ASN.1 Integer encoding"""
        try:
            val = int(val)
            n_bytes = (val.bit_length() + 8) // 8
            return val.to_bytes(n_bytes, 'big', signed=True)
        except:
            return b'\x00'

    @staticmethod
    def parse_packet(data: bytes) -> Dict[str, Any]:
        try:
            s = io.BytesIO(data)
            if s.read(1) != bytes([ASN1_SEQUENCE]): return {"error": "Invalid Header"}
            BERParser.parse_length(s)
            
            # Version
            if s.read(1) != bytes([ASN1_INTEGER]): return {"error": "Invalid Ver Tag"}
            ver_len = BERParser.parse_length(s)
            version = int.from_bytes(s.read(ver_len), 'big')
            
            # Community
            if s.read(1) != bytes([ASN1_OCTET_STR]): return {"error": "Invalid Comm Tag"}
            comm_len = BERParser.parse_length(s)
            community = s.read(comm_len).decode('utf-8', 'ignore')
            
            # PDU Type
            pdu_type_byte = s.read(1)
            if not pdu_type_byte: return {"error": "Truncated PDU"}
            pdu_type = ord(pdu_type_byte)
            BERParser.parse_length(s)
            
            # Request ID
            if s.read(1) != bytes([ASN1_INTEGER]): return {"error": "No ReqID Tag"}
            req_len = BERParser.parse_length(s)
            req_id = int.from_bytes(s.read(req_len), 'big')
            
            # Skip Error Status/Index
            s.read(1); l = BERParser.parse_length(s); s.read(l)
            s.read(1); l = BERParser.parse_length(s); s.read(l)
            
            # Varbind List
            if s.read(1) != bytes([ASN1_SEQUENCE]): return {"error": "No Varbinds Sequence"}
            vbl_len = BERParser.parse_length(s)
            
            varbinds = []
            end_pos = s.tell() + vbl_len
            while s.tell() < end_pos:
                if s.read(1) != bytes([ASN1_SEQUENCE]): break
                BERParser.parse_length(s)
                if s.read(1) != bytes([ASN1_OID]): break
                oid_len = BERParser.parse_length(s)
                oid_val = BERParser.decode_oid(s.read(oid_len))
                
                val_tag_b = s.read(1)
                if not val_tag_b: break
                val_tag = ord(val_tag_b)
                val_len = BERParser.parse_length(s)
                val_data = s.read(val_len)
                
                val_decoded = None
                if val_tag == ASN1_OCTET_STR: val_decoded = val_data.decode('utf-8', 'ignore')
                elif val_tag == ASN1_INTEGER: val_decoded = int.from_bytes(val_data, 'big')
                elif val_tag == ASN1_NULL: val_decoded = None
                
                varbinds.append({"oid": oid_val, "type": val_tag, "value": val_decoded})

            return {
                "version": version,
                "community": community,
                "pdu_type": pdu_type,
                "request_id": req_id,
                "varbinds": varbinds
            }
        except Exception as e:
            traceback.print_exc()
            return {"error": str(e)}

    @staticmethod
    def build_packet(version: int, req_id: int, community: str, varbinds: List[Dict], error_status: int = 0) -> bytes:
        vb_bytes = b""
        for vb in varbinds:
            oid_b = BERParser.encode_oid(vb.get('oid', '1.3.6.1'))
            vb_raw = bytes([ASN1_OID]) + BERParser.encode_length(len(oid_b)) + oid_b
            
            val = vb.get('value', 'NULL')
            val_type = vb.get('type', ASN1_OCTET_STR)
            val_b = b""
            
            if val_type == ASN1_OCTET_STR:
                val_b = str(val).encode('utf-8')
            elif val_type == ASN1_INTEGER: 
                val_b = BERParser.encode_integer(val)
            elif val_type == ASN1_NULL:
                val_b = b""
            
            vb_raw += bytes([val_type]) + BERParser.encode_length(len(val_b)) + val_b
            vb_bytes += bytes([ASN1_SEQUENCE]) + BERParser.encode_length(len(vb_raw)) + vb_raw

        rid_bytes = BERParser.encode_integer(req_id)
        pdu_content = bytes([ASN1_INTEGER]) + BERParser.encode_length(len(rid_bytes)) + rid_bytes
        pdu_content += bytes([ASN1_INTEGER, 1, error_status])
        pdu_content += bytes([ASN1_INTEGER, 1, 0])
        pdu_content += bytes([ASN1_SEQUENCE]) + BERParser.encode_length(len(vb_bytes)) + vb_bytes
        
        pdu = bytes([PDU_RESPONSE]) + BERParser.encode_length(len(pdu_content)) + pdu_content
        
        comm_b = community.encode()
        ver_bytes = bytes([version])
        
        msg_content = bytes([ASN1_INTEGER, 1]) + ver_bytes \
                      + bytes([ASN1_OCTET_STR]) + BERParser.encode_length(len(comm_b)) + comm_b \
                      + pdu
                      
        return bytes([ASN1_SEQUENCE]) + BERParser.encode_length(len(msg_content)) + msg_content

class SNMPPot(Utils):
    PROTOCOL = "snmp"
    LISTEN_PORT = int(os.getenv("SNMP_LISTEN_PORT", "161"))

    def __init__(self):
        super().__init__(download_urls=False)
        self._last_seen = {}

    def bind_service(self, host="0.0.0.0", port=LISTEN_PORT):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, port))
        self._server_sock = s
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        print(f"SNMP Honeypot running on UDP {port}")

    def _accept_loop(self):
        while True:
            try:
                data, addr = self._server_sock.recvfrom(4096)
                threading.Thread(target=self._handle, args=(data, addr), daemon=True).start()
            except: pass
    
    def handle_connections(self, *args, **kwargs): return "SNMP Running"

    def _handle(self, data, addr):
        client_ip = addr[0]
        client_port = addr[1]
        session_id = self.get_id(client_ip, self.PROTOCOL)

        current_time = time.time()
        last_time = self._last_seen.get(client_ip, current_time)
        delta_ms = (current_time - last_time) * 1000
        self._last_seen[client_ip] = current_time

        try:
            req = BERParser.parse_packet(data)
            if "error" in req:
                print(f"[SNMP PARSE ERROR] {req['error']} from {client_ip}")
                return

            metrics = {
                "community": req.get("community", ""),
                "pdu_type": req.get("pdu_type"),
                "varbinds": req.get("varbinds", []),
                "oid_list": [vb["oid"] for vb in req.get("varbinds", [])],
                "set_values": [vb["value"] for vb in req.get("varbinds", []) if req.get("pdu_type") == 0xA3],
                "source_port": client_port,
                "since_last_input_ms": delta_ms
            }

            cmd_str = json.dumps(req) 
            
            response_text = self.get_llm_response(
                user_in=cmd_str,
                protocol="snmp",
                session_id=session_id,
                username=metrics["community"],
                client_ip=client_ip,
                timing=metrics
            )

            resp_dict = {}
            
            try:
                clean = response_text.replace("```json", "").replace("```", "").strip()
                
                # Robust extraction: find the outer JSON brackets
                start = clean.find("{")
                end = clean.rfind("}")
                
                if start != -1 and end != -1:
                    clean = clean[start:end+1]
                    resp_dict = json.loads(clean)
                else:
                    # If LLM returns plain text or garbage, fallback
                    raise ValueError(f"No JSON found in response: {clean[:50]}...")
                
            except Exception as e:
                # Log error but don't crash the thread
                print(f"[LLM JSON ERROR] Raw: {response_text[:100]}... | Error: {e}")
                resp_dict = {"varbinds": [], "error_status": 5} # genErr
            
            if "synth_response" in resp_dict:
                raw_synth = resp_dict["synth_response"]
                if isinstance(raw_synth, str):
                    try:
                        inner_data = json.loads(raw_synth)
                        resp_dict.update(inner_data)
                    except: pass
                elif isinstance(raw_synth, dict):
                        resp_dict.update(raw_synth)

            if resp_dict.get("action") == "drop":
                return

            varbinds = resp_dict.get("varbinds", [])
            if not isinstance(varbinds, list): varbinds = []

            resp_bytes = BERParser.build_packet(
                version=req.get("version", 0),
                req_id=req.get("request_id", 0),
                community=req.get("community", "public"),
                varbinds=varbinds,
                error_status=resp_dict.get("error_status", 0)
            )
            self._server_sock.sendto(resp_bytes, addr)

        except Exception as e:
            print(f"[SNMP CRITICAL] {e}")
            traceback.print_exc()

if __name__ == "__main__":
    SNMPPot().bind_service()
    while True: time.sleep(1)