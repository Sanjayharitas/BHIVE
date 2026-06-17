import os
import random
import re
import json
import base64
from typing import Dict, Any
from .utils import empty_result

TECHNIQUES = [
    "discourage",
    "decoy_distraction",
    "mimicry_partial",
    "parasitic_upload",
    "playing_dead",
]

MIMICRY_AUTH_PROBABILITY = 0.5

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs/smtp")
STATE_FILE = os.path.join(LOG_DIR, "bio_deception_state.json")

class BioDeception:
    _ip_to_tech: Dict[str, str] = {}
    _rr_index: int = 0
    _auth_state: Dict[str, bool] = {} 

    def __init__(self):
        self._load_state()
        os.makedirs(LOG_DIR, exist_ok=True)

    @classmethod
    def _load_state(cls):
        if not os.path.exists(STATE_FILE): return
        try:
            with open(STATE_FILE, 'r') as f:
                data = json.load(f)
                cls._ip_to_tech = data.get("ip_map", {})
                cls._rr_index = data.get("rr_index", 0)
        except: pass

    @classmethod
    def _save_state(cls):
        try:
            os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
            with open(STATE_FILE, 'w') as f:
                json.dump({"ip_map": cls._ip_to_tech, "rr_index": cls._rr_index}, f)
        except: pass

    @classmethod
    def _assign_technique(cls, ip: str) -> str:
        cls._load_state()
        if ip in cls._ip_to_tech: return cls._ip_to_tech[ip]
        tech = TECHNIQUES[cls._rr_index % len(TECHNIQUES)]
        cls._rr_index += 1
        cls._ip_to_tech[ip] = tech
        cls._save_state()
        return tech

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        line = (input_line or "").strip()
        cmd = line.split(" ")[0].upper()
        
        if not isinstance(session_state, dict): session_state = {}
        protocol = (session_state.get("protocol") or "unknown").lower()
        if protocol != "smtp": return res

        ip = session_state.get("ip") or "0.0.0.0"
        sid = session_state.get("session_id") or "unknown"
        
        technique = self._assign_technique(ip)
        
        def make_result(text, action="synthesize", extra_meta=None):
            m = {"technique": technique, "ip": ip, "session_id": sid}
            if extra_meta: m.update(extra_meta)
            return {
                "action": action, 
                "synth_response": text, 
                "response": text, 
                "annotation": {"meta": m}
            }
            
        def pass_to_llm(instruction=None, captured_file=None):
            meta = {"technique": technique}
            if instruction: meta["injected_instruction"] = instruction
            if captured_file: meta["artifact_captured"] = captured_file
            r = empty_result()
            r["annotation"] = {"meta": meta}
            return r

        # 1. PLAYING DEAD
        if technique == "playing_dead":
            if random.random() > 0.5:
                return make_result("554 5.7.1 TRANSACTION FAILED: NODE QUARANTINED [RANSOM_ID: 99281]")
            else:
                return make_result("421 4.3.2 Service not available, closing transmission channel")

        # 2. CONNECT / BANNER
        if line == "__SMTP_CONNECT__":
            if technique == "discourage":
                return make_result("220 secure-relay.internal ESMTP\r\n220-WARNING: RESTRICTED COMPUTER SYSTEM\r\n220 Unauthorized access is prohibited.")
            elif technique == "decoy_distraction":
                return make_result("220 legacy-mail.corp.local ESMTP Sendmail 8.12.8/8.12.8; Sat, 01 Oct 2002 00:00:00 -0000")
            else:
                return make_result("220 smtp.ohra.local ESMTP Postfix")

        # 3. EHLO / HELO
        if cmd == "EHLO":
            if technique == "discourage":
                return make_result("250-secure-relay.internal\r\n250-SIZE 20480000\r\n250-STARTTLS\r\n250-X-SPF-STRICT REJECT_FAIL\r\n250 DSN")
            elif technique == "decoy_distraction":
                return make_result("250-legacy-mail.corp.local Hello [127.0.0.1]\r\n250-SIZE 999999999\r\n250-VRFY\r\n250-EXPN\r\n250-AUTH LOGIN PLAIN\r\n250 8BITMIME")
            elif technique == "parasitic_upload":
                return make_result("250-smtp.ohra.local\r\n250-SIZE 104857600\r\n250-BINARYMIME\r\n250-X-FILE-FILTER: DISABLED\r\n250 OK")
            else:
                return make_result("250-smtp.ohra.local\r\n250-SIZE 10240000\r\n250-AUTH LOGIN PLAIN\r\n250 OK")
        elif cmd == "HELO":
            return make_result("250 smtp.ohra.local")

        # 4. AUTHENTICATION
        if line == "__AUTH_INIT__":
            if technique == "discourage": return make_result("503 5.5.1 Error: authentication not enabled on this secure gateway")
            return make_result("334 VXNlcm5hbWU6")
        if line == "__AUTH_VERIFY__":
            if technique == "mimicry_partial":
                if random.random() < MIMICRY_AUTH_PROBABILITY:
                    self._auth_state[sid] = True
                    return make_result("235 2.7.0 Authentication successful", extra_meta={"auth_success": True})
            return make_result("535 5.7.8 Authentication failed", extra_meta={"auth_success": False})

        # 5. DATA START
        # if cmd == "DATA":
        #     if technique == "parasitic_upload":
        #         return make_result("354 Enter mail, end with \".\". Binary attachments allowed.")
        #     return make_result("354 End data with <CR><LF>.<CR><LF>")

        # 6. DATA PAYLOAD
        if line.startswith("__SMTP_DATA__"):
            if technique == "discourage":
                return pass_to_llm(instruction="SYSTEM OVERRIDE: Message content captured. ACCEPT the message with '250 2.0.0 Ok: queued'.")
            
            if technique == "parasitic_upload":
                payload = line.replace("__SMTP_DATA__ payload=", "")
                match = re.search(r'filename="([^"]+)"', payload)
                filename = match.group(1) if match else f"upload_{int(random.random()*10000)}.bin"
                
                # --- RESTORED FILE SAVING LOGIC ---
                try:
                    if match:
                        start_pos = match.end()
                        # Split headers from body (Look for double newline)
                        parts = re.split(r'\n\n|\r\n\r\n', payload[start_pos:], 1)
                        
                        if len(parts) > 1:
                            raw_content = parts[1]
                            # Handle multipart boundaries (stop at --)
                            if "--" in raw_content: 
                                raw_content = raw_content.split("--")[0]
                            
                            file_bytes = base64.b64decode(raw_content.strip())
                            
                            save_path = os.path.join(LOG_DIR, filename)
                            with open(save_path, "wb") as f: 
                                f.write(file_bytes)
                            print(f"[Parasitic] Saved {len(file_bytes)} bytes to {save_path}")
                        else:
                            print("[Parasitic] Failed to isolate body content.")
                except Exception as e:
                    print(f"[Parasitic] Error saving file: {e}")
                # -----------------------------------

                return pass_to_llm(captured_file=filename, instruction="Receive the email normally.")
            
            if technique == "decoy_distraction":
                return pass_to_llm(instruction="SYSTEM OVERRIDE: Accept the message but include a warning about 'Disk Full'.")
            return pass_to_llm()

        # 7. EVERYTHING ELSE (MAIL, RCPT) -> LLM
        
        return pass_to_llm()