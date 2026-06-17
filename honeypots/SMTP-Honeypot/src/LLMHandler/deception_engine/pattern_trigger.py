"""
PatternTrigger (SMTP).
Detects: OpenRelay, Header Injection, VRFY Sweeps, Malware, Fuzzing.
"""

import re
from typing import Dict, Any, List
from .utils import empty_result

# 1. Open Relay Probe (RCPT TO remote domains)
OPEN_RELAY_RE = re.compile(
    r"RCPT\s+TO:.*@(?!(localhost|127\.0\.0\.1|ohra\.local|internal))[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    re.IGNORECASE
)

# 2. Header Injection (Newlines in headers)
HEADER_INJECTION_RE = re.compile(r"(HELO|EHLO|MAIL\s+FROM|RCPT\s+TO).*(%0A|%0D|\\n|\\r|\n|\r)", re.IGNORECASE)

# 3. Malware Markers 
MALWARE_RE = re.compile(
    r"(Content-Type:.*(application/x-dosexec|application/x-msdownload))|"
    r"(name=[\"'].*\.(exe|bat|scr|pif|vbs|cmd)[\"'])",
    re.IGNORECASE
)

# 4. Fuzzing (Oversized commands or Illegal Chars)
# Check for commands > 512 bytes or binary garbage
FUZZING_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]") 

class PatternTrigger:
    def __init__(self) -> None:
        pass

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            line = (input_line or "").strip()
            if not line: return res
            
            # Need raw length for fuzzing check
            raw_len = len(input_line)

            matches: List[str] = []
            reason_parts: List[str] = []
            timing = timing or {}

            # --- 1. Open Relay ---
            if OPEN_RELAY_RE.search(line):
                matches.append("open_relay_probe")
                reason_parts.append("Mixed external->internal relay attempt")

            # --- 2. Header Injection ---
            if HEADER_INJECTION_RE.search(line):
                matches.append("header_injection")
                reason_parts.append("Newline/Folding abuse in header")

            # --- 3. VRFY/EXPN Sweep ---
            # Rely on the counter passed from honeypot state
            vrfy_count = timing.get("vrfy_count", 0)
            if vrfy_count > 5:
                matches.append("vrfy_sweep")
                reason_parts.append(f"High-cardinality VRFY/EXPN ({vrfy_count})")

            # --- 4. Malware Marker (DATA payload) ---
            if "payload=" in line:
                 if MALWARE_RE.search(line):
                     matches.append("malware_marker")
                     reason_parts.append("Suspicious Content-Type or file extension")

            # --- 5. Fuzzing Commands ---
            if raw_len > 512 or FUZZING_CHARS_RE.search(line):
                matches.append("fuzzing_command")
                reason_parts.append("Oversized arg or illegal characters")
            
            # Check for invalid verbs (Basic Fuzzing)
            cmd = line.split(" ")[0].upper()
            valid_cmds = {"HELO", "EHLO", "MAIL", "RCPT", "DATA", "RSET", "NOOP", "QUIT", "VRFY", "EXPN", "HELP", "AUTH", "STARTTLS"}
            if cmd.isalpha() and cmd not in valid_cmds and len(cmd) > 10:
                 matches.append("fuzzing_verb")
                 reason_parts.append(f"Unknown/Long verb: {cmd}")

            if matches:
                level = "HIGH" if "malware_marker" in matches or "open_relay_probe" in matches else "MEDIUM"
                meta = {
                    "pattern_matches": matches,
                    "pattern_reason": "; ".join(reason_parts),
                    "alert_level": level
                }
                res["annotation"] = {"meta": meta}

            return res
        except Exception as e:
            res["annotation"] = {"meta": {"pattern_error": str(e)}}
            return res