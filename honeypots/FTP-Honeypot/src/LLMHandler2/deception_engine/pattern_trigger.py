# pattern_trigger.py
"""
PatternTrigger: match indicators of malicious/automated activity.

Detected indicators:
  - Path traversal attempts (../, encoded variants)
  - Execution via SITE EXEC / SITE SHELL / similar
  - Suspicious PORT commands targeting external IPs
  - Requests for sensitive files (passwd, shadow, .env, keys)
  - Bruteforce login patterns exceeding threshold attempts

The engine is responsible for writing a single per-IP log line using
the pattern_matches reported by this module.
"""

import re
from typing import Dict, Any, List

from .utils import empty_result

# regexes
TRAV_RE = re.compile(r"(\.\./|%2e%2e/|%2e\./|\\\.\.)", re.IGNORECASE)
SITE_EXEC_RE = re.compile(r"^\s*SITE\s+(EXEC|SHELL|CMD)\b", re.IGNORECASE)
PORT_RE = re.compile(r"^\s*PORT\s+(\d+,\d+,\d+,\d+,\d+,\d+)", re.IGNORECASE)
SENSITIVE_FN = re.compile(
    r"(shadow|passwd|id_rsa|\.ssh|credentials?|secrets?|canary|backup|wallet|secret_key|\.env|key\b|keys\b)",
    re.IGNORECASE,
)


class PatternTrigger:
    def __init__(self, bruteforce_password_threshold: int = 5) -> None:
        self.bruteforce_password_threshold = bruteforce_password_threshold

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            line = (input_line or "").strip()
            if not line:
                return res

            ftp_meta: Dict[str, Any] = {}
            if isinstance(session_state, dict):
                ftp_meta = session_state.get("ftp_meta") or {}

            matches: List[str] = []
            reason_parts: List[str] = []
            deception_suggestion: str | None = None

            # Path traversal
            if TRAV_RE.search(line):
                matches.append("traversal")
                reason_parts.append("Path traversal attempt")
                deception_suggestion = deception_suggestion or "parasitic_signal"

            # SITE EXEC / SHELL
            if SITE_EXEC_RE.search(line):
                matches.append("site-exec")
                reason_parts.append("SITE EXEC/SHELL attempt")
                deception_suggestion = deception_suggestion or "parasitic_signal"

            # Suspicious PORT to external IP
            m = PORT_RE.search(line)
            if m:
                matches.append("port")
                octets = m.group(1).split(",")[:4]
                ip_str = ".".join(octets)
                private = (
                    ip_str.startswith("10.")
                    or ip_str.startswith("172.")
                    or ip_str.startswith("192.168.")
                )
                if not private:
                    reason_parts.append(f"Suspicious PORT to {ip_str}")
                    deception_suggestion = deception_suggestion or "parasitic_signal"

            # Sensitive filenames
            if SENSITIVE_FN.search(line):
                matches.append("sensitive_filename")
                reason_parts.append("Sensitive filename referenced")
                deception_suggestion = deception_suggestion or "parasitic_signal"

            # Bruteforce login pattern
            pw_attempts = int(ftp_meta.get("password_attempts", 0) or 0)
            if pw_attempts >= self.bruteforce_password_threshold:
                matches.append("bruteforce")
                reason_parts.append(f"Brute-force attempts: {pw_attempts}")
                deception_suggestion = deception_suggestion or "discourage"

            if matches:
                meta = {
                    "pattern_matches": matches,
                    "reason": "; ".join(reason_parts) if reason_parts else "pattern_matched",
                    "deception_suggestion": deception_suggestion,
                }
                res["annotation"] = {"meta": meta}

            return res
        except Exception as e:
            res["annotation"] = {"meta": {"pattern_trigger_error": str(e)}}
            return res
