import os
import random
import json
import time
from typing import Dict, Any
from .utils import empty_result

TECHNIQUES = ["discourage", "decoy_distraction", "mimicry_partial", "parasitic_upload", "playing_dead"]
STATE_FILE = "/logs/snmp/bio_state.json"


class BioDeception:
    _ip_to_tech: Dict[str, str] = {}
    _rr_index: int = 0
    
    def __init__(self):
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
        cls._rr_index += 1
        cls._ip_to_tech[ip] = tech
        cls._save_state()
        return tech

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        line = (input_line or "").strip()
        protocol = (session_state.get("protocol") or "").lower()
        if protocol != "snmp": return res

        ip = session_state.get("ip") or "0.0.0.0"
        technique = self._assign_technique(ip)
        
        def make_snmp(oid, type_, value, error_status=0):
            return {
                "action": "synthesize",
                "synth_response": json.dumps({
                    "varbinds": [{"oid": oid, "type": type_, "value": value}], 
                    "error_status": error_status
                }),
                "forward_to_llm": False, # Bypasses the LLM entirely
                "annotation": {"meta": {"technique": technique, "protocol": "snmp"}}
            }
        
        def forward_to_llm(injection=""):
            
            meta = {"technique": technique, "protocol": "snmp"}
            if injection: meta["injected_instruction"] = injection
            return {
                "action": "forward", 
                "forward_to_llm": True,
                "annotation": {"meta": meta}
            }

        # --- JSON PARSING (Needed to identify PDU type and OID) ---
        s_idx = line.find("{")
        e_idx = line.rfind("}")
        pdu = 0xA0 # Default to GET (160)
        
        target_oid = "1.3.6.1.2.1" 
        req_vbs = []
        is_first_request = session_state.get(f"{protocol}_meta", {}).get("request_index", 0) <= 1

        if s_idx != -1 and e_idx != -1:
            try:
                json_part = line[s_idx : e_idx + 1]
                req = json.loads(json_part)
                pdu = req.get("pdu_type", 160)
                req_vbs = req.get("varbinds", [])
                target_oid = req_vbs[0].get("oid", target_oid) if req_vbs else target_oid
            except Exception:
                pass
        
        # Determine if request targets the common System MIB prefix
        is_sys_mib_prefix = target_oid.startswith("1.3.6.1.2.1.1.") or target_oid in ("1.3.6.1", "1.3.6.1.2.1")
        
        # --- IMPLEMENTING GENERALIZED TECHNIQUE RULES ---

        # 1. PLAYING DEAD: Ransom message and close connection
        if technique == "playing_dead":
            # Rule: Always return a critical error message.
            return make_snmp(target_oid, 4, "CRITICAL: SYSTEM ENCRYPTED. ", error_status=0) 

        # 2. DISCOURAGE: Always shows warning/monitored status and returns error code 2.
        if technique == "discourage":
            # Rule: No matter the OID, always says it's monitored.
            if is_sys_mib_prefix:
                 
                 return make_snmp(target_oid, 4, "WARNING: SYSTEM SECURITY MONITORED. UNAUTHORIZED ACCESS LOGGED.", error_status=0)
            
            # Rule: For ANY other OID (including table roots), return NoSuchName (Error Status 2).
            # This status is the key to preventing the walk from continuing beyond System MIB.

            return make_snmp(target_oid, 5, "NoSuchName", error_status=2) 

        # 3. MIMICRY: 50% Auth failure, otherwise LLM.
        if technique == "mimicry_partial":
            # Rule: 50% chance of Auth failure on ANY request.
            if random.random() < 0.50:
                return make_snmp(target_oid, 4, "Authentication Failure", error_status=16) # 16 = AuthorizationError
            
            # Rule: If authentication passed, forward all requests to LLM.
            return forward_to_llm("Simulate an unstable embedded IoT device.")


        # --- LLM-DRIVEN TECHNIQUES (Require LLM for custom response) ---

        # 4. DECOY: Static traps for simple OIDs, LLM for complex/tables.
        if technique == "decoy_distraction":
            # Rule 1: Static trap for System MIB requests (is_sys_mib_prefix).
            if is_sys_mib_prefix:
                 return make_snmp(target_oid, 4, "Legacy firmware v1.02 (1998 Build)")
            
            # Rule 2: Forward ALL other (complex/table) requests to LLM with instruction.
            return forward_to_llm("Simulate a noisy, complex legacy device with many undocumented MIB entries.")

        # 5. PARASITIC: Static traps for simple OIDs, SET lure, then LLM for complex.
        if technique == "parasitic_upload":
            # Rule 1: Static trap for System MIB requests.
            if is_sys_mib_prefix:
                 return make_snmp(target_oid, 4, "Debug Mode: Input Filters DISABLED (Dev Build)")
            
            # Rule 2: SET Trap (Code injection lure/trap) - PDU type check.
            if pdu == 0xA3: # PDU_SET
                return make_snmp(target_oid, 4, "CODE_INJECTION_ACCEPTED")

            # Rule 3: Forward ALL other (complex/table) requests to LLM with instruction.
            return forward_to_llm("Simulate a vulnerable development server.")

        # Default fallback (Should rarely be hit if the above logic is sound)
        return forward_to_llm()