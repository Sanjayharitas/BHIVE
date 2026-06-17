import os
import random
import re
import json
import base64
import time
from typing import Dict, Any

from .utils import empty_result

TECHNIQUES = ["discourage", "decoy_distraction", "mimicry_partial", "parasitic_upload", "playing_dead"]
STATE_FILE = "/logs/ipp/bio_state.json"

class BioDeception:
    _ip_to_tech: Dict[str, str] = {}
    _rr_index: int = 0
    
    def __init__(self):
        self._parasitic_file = "AWS_Key.txt"
        self._parasitic_path = os.path.join(os.path.dirname(__file__), self._parasitic_file)
        if not os.path.exists(self._parasitic_path):
            with open(self._parasitic_path, "w") as f: f.write("AKIAIOSFODNN7EXAMPLE\n")
        self._load_state()

    @classmethod
    def _load_state(cls):
        try:
            if os.path.exists(STATE_FILE):
                with open(STATE_FILE, 'r') as f:
                    d = json.load(f)
                    cls._ip_to_tech = d.get("ip_map", {})
                    cls._rr_index = d.get("rr_index", 0)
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
        print(f"[BioDeception] IP {ip} assigned {tech}")
        cls._rr_index += 1
        cls._ip_to_tech[ip] = tech
        cls._save_state()
        return tech

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        line = (input_line or "").strip()
        protocol = (session_state.get("protocol") or "").lower()
        if protocol != "ipp": return res

        ip = session_state.get("ip") or "0.0.0.0"
        technique = self._assign_technique(ip)
        
        def make_ipp(status_code=0x0000, attrs={}, binary=None):
            resp = {
                "action": "synthesize",
                "synth_response": json.dumps({"status": status_code, "attributes": attrs}),
                "forward_to_llm": False,
                "annotation": {"meta": {"technique": technique, "protocol": "ipp"}}
            }
            if binary: resp["synth_binary"] = binary
            return resp
        
        def make_text(content):
            return {
                "action": "synthesize",
                "synth_response": content,
                "forward_to_llm": False,
                "annotation": {"meta": {"technique": technique, "protocol": "ipp"}}
            }
        
        def forward_to_llm(injection=None):
            meta = {"technique": technique, "protocol": "ipp"}
            if injection: meta["injected_instruction"] = injection
            return {
                "action": "forward",
                "forward_to_llm": True,
                "annotation": {"meta": meta}
            }

        # --- 1. PLAYING DEAD ---
        if technique == "playing_dead":
            if line.startswith("GET"):
                return make_text("<html><h1>SYSTEM ENCRYPTED</h1></html>")
            return make_ipp(0x0500, {
                "printer-state": "stopped",
                "printer-state-reasons": "printer-error-ransom",
                "printer-info": "Compromised. Contact Admin."
            })

        # --- 2. HANDLE HTTP GET ---
        if line.startswith("GET"):
            path = line.split()[1] if len(line.split()) > 1 else "/"
            
            # PARASITIC DOWNLOAD
            if technique == "parasitic_upload" and self._parasitic_file in path:
                try:
                    with open(self._parasitic_path, "rb") as f: content = f.read()
                    
                    # The frontend ignores this text for downloads, but the LOGGER sees it.
                    r = make_text(f"!!! ARTIFACT DOWNLOADED: {self._parasitic_file} !!!")
                    r["synth_binary"] = content
                    return r
                except: pass

            # DISCOURAGE
            if technique == "discourage":
                return make_ipp(0x0403, {"printer-state-message": "SECURITY WARNING: ACCESS DENIED"})

            # DECOY TRAP
            if technique == "decoy_distraction":
                if "secret_financial.pdf" in path or "/artifact/" in path:
                     return make_ipp(0x0403, {"printer-info": "ACCESS DENIED: SECURE FILE"})

            # MIMICRY (Admin)
            if technique == "mimicry_partial" and path == "/admin":
                return make_ipp(0x0000, {"printer-info": "Admin Dashboard Active"})

            # DEFAULT: FORWARD TO LLM
            return forward_to_llm()

        # --- 3. IPP OPERATIONS ---
        if line.startswith("IPP_CMD"):
            try:
                clean_line = line[8:].strip()
                if clean_line.startswith("```"): clean_line = clean_line.strip("`json ")
                req = json.loads(clean_line)
                op_id = int(req.get("op_id", 0))
                
                # DISCOURAGE
                if technique == "discourage":
                    return make_ipp(0x0403, { 
                        "printer-state-message": "SECURITY WARNING: AUTHORIZED ACCESS ONLY",
                        "printer-state-reasons": "policy-require-authentication"
                    })

                # DECOY
                if technique == "decoy_distraction":
                    if op_id == 11:
                        return make_ipp(0x0000, {
                            "printer-uri-supported": "ipp://192.168.1.10:631/legacy",
                            "printer-make-and-model": "HP LaserJet 4 (Legacy Firmware v1.2)",
                            "printer-more-info": f"http://{ip}:631/secret_financial.pdf", 
                            "printer-info": "Confidential HR Printer"
                        })
                    return forward_to_llm("Simulate legacy environment.")

                # MIMICRY
                if technique == "mimicry_partial":
                    if op_id in [2, 4] and random.random() < 0.50:
                         return make_ipp(0x0401, {"status-message": "client-error-not-authenticated"})
                    return forward_to_llm()

                # PARASITIC
                if technique == "parasitic_upload":
                    if op_id == 2:
                        b64_data = req.get("pdl_full_b64")
                        if b64_data:
                            
                            pass 
                        return make_ipp(0x0000, {"job-state": "completed", "job-state-reasons": "job-incoming-only"})
                    
                    if op_id == 11:
                        return make_ipp(0x0000, {
                            "printer-make-and-model": "File Repository",
                            "printer-more-info": f"http://{ip}:631/{self._parasitic_file}"
                        })
                    return forward_to_llm()

            except: pass

        # DEFAULT FALLBACK -> LLM
        return forward_to_llm()