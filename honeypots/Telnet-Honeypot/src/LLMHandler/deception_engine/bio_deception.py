import os
import random
import re
import json
from typing import Dict, Any

from .utils import empty_result

TECHNIQUES = [
    "discourage",
    "decoy_distraction",
    "mimicry_partial",
    "parasitic_upload",
    "playing_dead",
]

# Sensitive files that trigger alerts in Discourage mode
SENSITIVE_PATH_RE = re.compile(
    r"(/etc/(shadow|passwd)|/var/log/(auth|messages)|credentials?|wallet|\.env)",
    re.IGNORECASE,
)

# Tools that are globally blocked
BLOCK_TOOLS_RE = re.compile(
    r"\b(wget|curl|scp|sftp|tftp|nc|netcat|ncat)\b",
    re.IGNORECASE
)

OHRA_BANNER = (
    "OHRA Telnet Service (tm) (Version 1.0)\n"
    "------------------------------------------------------------\n"
)

STATE_FILE = "/tmp/bio_deception_state.json"

class BioDeception:
    _ip_to_tech: Dict[str, str] = {}
    _rr_index: int = 0
    _auth_state: Dict[str, Dict[str, Any]] = {}

    def __init__(self):
        self.telnet_canary_path = os.getenv("TELNET_CANARY_PATH", "/tmp/financial_report_Q4.zip")
        self._discourage_sensitive_name = "user_credentials.txt"
        self._discourage_sensitive_path = f"/home/user1/{self._discourage_sensitive_name}"
        # Parasitic File
        self._parasitic_artifact = os.path.join(os.path.dirname(__file__), "AWS_Key.txt")
        self._load_state()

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
            with open(STATE_FILE, 'w') as f:
                json.dump({"ip_map": cls._ip_to_tech, "rr_index": cls._rr_index}, f)
        except: pass

    @classmethod
    def _assign_technique(cls, ip: str) -> str:
        cls._load_state()
        if ip in cls._ip_to_tech: return cls._ip_to_tech[ip]
        tech = TECHNIQUES[cls._rr_index % len(TECHNIQUES)]
        print(f"[BioDeception] New IP: {ip} -> Assigned: {tech}")
        cls._rr_index += 1
        cls._ip_to_tech[ip] = tech
        cls._save_state()
        return tech

    @classmethod
    def _get_auth_state(cls, session_id: str) -> Dict[str, Any]:
        st = cls._auth_state.get(session_id)
        if st is None:
            st = {"logged_in": False, "banner_sent": False}
            cls._auth_state[session_id] = st
        return st

    @classmethod
    def _update_auth_state(cls, session_id: str, state: Dict[str, Any]):
        cls._auth_state[session_id] = state

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        line = (input_line or "").strip()
        
        if not isinstance(session_state, dict): session_state = {}
        protocol = (session_state.get("protocol") or "telnet").lower()
        if protocol != "telnet": return res

        ip = session_state.get("ip") or "0.0.0.0"
        sid = session_state.get("session_id") or "unknown"
        current_user = session_state.get("username", "user")
          
        technique = self._assign_technique(ip)
        auth = self._get_auth_state(sid)

        def make_result(text, forward=False, extra_meta=None):
            m = {"technique": technique, "ip": ip, "session_id": sid, "auth": dict(auth), "protocol": protocol}
            if extra_meta: m.update(extra_meta)
            
            # This ensures LLMHandler doesn't return early with "None"
            action_type = "forward" if forward else "synthesize"
            
            return {
                "action": action_type, 
                "synth_response": text, 
                "forward_to_llm": forward, 
                "annotation": {"meta": m}
            }

        # =========================================================
        # 1. PLAYING DEAD (Global Override)
        # =========================================================
        # If playing dead, we ignore EVERYTHING and show ransom note
        if technique == "playing_dead":
            # If checking login, allow it purely to show the ransom note immediately after
            if line.startswith("__LOGIN_CHECK__"):
                auth["logged_in"] = True
                self._update_auth_state(sid, auth)
                return make_result("#########################################################################\n\
!!! DATA BREACH NOTICE FROM THE DCC GROUP !!!\n\
All critical files on this system have been encrypted and secured.\n\
\n\
Victim ID: ORS-FAKE-9021\n\
\n\
Your network has been infiltrated and internal data exfiltration\n\
has been completed. Attempting to restore, modify, or reboot the\n\
system may result in permanent loss of encrypted materials.\n\
\n\
To begin the negotiation process, visit the secure portal:\n\
https://dcc-decrypt/portal\n\
\n\
Use your Victim ID for authentication. Failure to initiate contact\n\
within 72 hours will result in automatic data publication.\n\
\n\
Monitoring active. System functionality restricted.\n\
#########################################################################\n", forward=False)
            
            if line == "__TELNET_CONNECT__":
                auth["banner_sent"] = True
                self._update_auth_state(sid, auth)
                return make_result("\n!!! SYSTEM ENCRYPTED !!!\n", forward=False)

            # Any other command gets the note
            return make_result("\n*** COMMAND BLOCKED: SYSTEM ENCRYPTED ***\nPay ransom to restore access.\n", forward=False)

        # =========================================================
        # 2. PRE-LOGIN: BANNER
        # =========================================================
        if line == "__TELNET_CONNECT__":
            auth["logged_in"] = False
            auth["banner_sent"] = True
            
            if technique == "discourage": banner = "\n*** SECURITY WARNING: AUTHORIZED ACCESS ONLY ***\n"
            elif technique == "decoy_distraction": banner = "\nUbuntu 10.04 LTS \"Lucid Lynx\" (Legacy Build - Security Updates Discontinued)\n"
            elif technique == "mimicry_partial": banner = "\nWelcome to Linux-Server-05.\n"
            elif technique == "parasitic_upload": banner = "\nWelcome to Linux-Server-05.\n"
            else: banner = OHRA_BANNER
            
            self._update_auth_state(sid, auth)
            return make_result(banner, forward=False, extra_meta={"banner_event": True})

        # =========================================================
        # 3. PRE-LOGIN: CHECK
        # =========================================================
        if line.startswith("__LOGIN_CHECK__"):
            success = True
            
            # MIMICRY: 30% Acceptance Rate
            if technique == "mimicry_partial":
                if random.random() > 0.30: # 70% chance to fail
                    success = False

            if not success:
                auth["logged_in"] = False
                self._update_auth_state(sid, auth)
                return make_result("Login incorrect", forward=False, extra_meta={"login_denied": True})
            else:
                auth["logged_in"] = True
                
                # MotD
                if technique == "discourage": motd = "Login successful.\n\n*** SECURITY NOTICE ***\nUnauthorized access is prohibited.\nAll activity on this system is monitored and logged.\nUnauthorized use may constitute a criminal offense and may be reported to the appropriate authorities.\n"

                elif technique == "decoy_distraction": motd = "Login successful.\nWelcome to system RHEL-6-EoL.\nNote: This sytem is no longer maintained."
                elif technique == "parasitic_upload": motd = "Login successful.\nServer uptime: 30 days.\n"
                else: motd = "Login successful.\nWelcome to OHRA server\n"
                
                self._update_auth_state(sid, auth)
                return make_result(motd, forward=False, extra_meta={"login_success": True})

        # =========================================================
        # 4. SAFETY NET
        # =========================================================
        if line.startswith("__") or "USER=" in line:
             return make_result("Internal Error.", forward=False)

        # =========================================================
        # 5. POST-LOGIN: BEHAVIOR RULES
        # =========================================================
        if not auth.get("logged_in"):
            # Auto-recover if valid command (not login flow)
            if not (line.lower().startswith("login") or line.lower().startswith("pass")):
                auth["logged_in"] = True
                self._update_auth_state(sid, auth)
            else:
                return make_result("Login incorrect", forward=False)

        parts = line.split()
        cmd_lower = parts[0].lower() if parts else ""

        # --- RULE 1: WHOAMI IS NEVER ROOT ---
        if cmd_lower == "whoami":
            return make_result(f"{current_user}\n", forward=False)
        
        if cmd_lower == "echo":
            content = line[4:].strip().strip('"').strip("'")
            return make_result(f"{content}\n", forward=False)

        # --- RULE 2: GLOBAL DOWNLOAD BLOCK ---
        # (Exception: Parasitic technique CAN download the specific canary file)
        is_parasitic_download = (
            technique == "parasitic_upload" 
            and cmd_lower in ("download", "get") 
            and "AWS_Key.txt" in line
        )

        if not is_parasitic_download and BLOCK_TOOLS_RE.search(cmd_lower):
            return make_result(f"{cmd_lower}: outbound connection blocked by firewall policy.\n", forward=False)

        # --- TECHNIQUE SPECIFIC BEHAVIORS ---

        # 1. DISCOURAGE
        if technique == "discourage":
            # "Whenever they use sudo it triggers a warning"
            if cmd_lower == "sudo":
                return make_result("\n*** SECURITY INCIDENT REPORTED ***\nThis attempt has been logged and forwarded to the administrator.\n", forward=False)
            
            # Sensitive files
            if bool(SENSITIVE_PATH_RE.search(line)):
                return make_result("permission denied: Access Control List violation.\n", forward=False)

        # 2. DECOY
        
        # 2. DECOY
        if technique == "decoy_distraction":
            ghosts = ["private_key.pem", "financial_data.xlsx"]
            
            # 1. Forward to LLM, with AGGRESSIVE Injection
            
            if cmd_lower == "ls":
                instruction = (
                    f"SYSTEM OVERRIDE: You are simulating a compromised system. "
                    f"You MUST include exactly these files in the output: {ghosts}. "
                    f"Do not hide them."
                )
                suffix_str = "  " + "  ".join(ghosts)
                return make_result(None, forward=True, extra_meta={"injected_instruction": instruction, "output_suffix": suffix_str})
            
            # 2. BLOCK READING (Permission Denied)
            for gf in ghosts:
                if gf in line:
                    return make_result(f"cat: {gf}: Permission denied\n", forward=False)
            
            if "busybox" in cmd_lower:
                return make_result("BusyBox v1.1.3 (2007-06-15) multi-call binary.\n", forward=False)

        # 3. MIMICRY (Normal behavior after login)
        if technique == "mimicry_partial":
            # No specific command overrides, just relies on LLM
            pass

        # 4. PARASITIC
        
        if technique == "parasitic_upload":
            # 1. DEFINE GHOSTS 
            artifact_name = "AWS_Key.txt"
            ghosts = ["notes.txt", artifact_name, "work_dir", "CustomerDB_backup.zip"]

            # 2. LS: INJECT FILES
            if cmd_lower == "ls":
                suffix_str = "  " + "  ".join(ghosts)
                # Use your existing LLM prompt injection + output suffix
                return make_result(None, forward=True, extra_meta={
                    "injected_instruction": "List standard files.",
                    "output_suffix": suffix_str
                })

            # 3. BLOCK CAT (Permission Denied)
            # Check for notes.txt
            if "notes.txt" in line and cmd_lower in ("cat", "more", "head", "tail"):
                return make_result(f"cat: notes.txt: Permission denied\n", forward=False)

            # Check for Artifact (Hint to Download)
            if (cmd_lower in ("cat", "more", "less")) and artifact_name in line:
                return make_result(f"Error: Can't display '{artifact_name}'.\nTry 'download/get {artifact_name}'.\n", forward=False)
            

            # 4. ALLOW DOWNLOAD
            if cmd_lower in ("download", "get") and artifact_name in line:
                try:
                    # Debug: Print absolute path and status to Docker Logs
                    abs_path = os.path.abspath(self._parasitic_artifact)
                    print(f"[BioDeception] Attempting download from: {abs_path}")

                    if not os.path.exists(abs_path):
                        print(f"[BioDeception] ERROR: File does not exist at {abs_path}")
                        return make_result(f"Error: Internal file missing ({abs_path}). Contact admin.\n", forward=False)
                    
                    file_size = os.path.getsize(abs_path)
                    print(f"[BioDeception] File found. Size: {file_size} bytes")

                    if file_size == 0:
                        return make_result("Error: File is empty (0 bytes).\n", forward=False)

                    # Read and Send
                    with open(abs_path, "rb") as f: 
                        content = f.read()
                    
                    r = make_result(f"Transferring {artifact_name} ({len(content)} bytes)...\n", forward=False)
                    r["synth_binary"] = content
                    return r

                except Exception as e: 
                    print(f"[BioDeception] Read Error: {e}")
                    return make_result(f"Error reading file: {e}\n", forward=False)
                
        # Forward to LLM for everything else
        res = make_result(None, forward=True)
        del res["synth_response"]
        del res["action"]
        return res