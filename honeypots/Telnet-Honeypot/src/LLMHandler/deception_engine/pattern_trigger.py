"""
PatternTrigger.
Detects: Reverse Shells, PrivEsc, Downloads.
"""

import re
from typing import Dict, Any, List

from .utils import empty_result

# 1. Reverse Shell Patterns (Bash, Netcat, Python, Perl, /dev/tcp)
REVSHELL_RE = re.compile(
    r"(\b(bash|sh|zsh)\s+-i\b)|"                                  # bash -i
    r"(\bnc(\.traditional)?\s+.*-e\s+/bin/\w+)|"                 # nc -e /bin/sh
    r"(/dev/(tcp|udp)/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})|"       # /dev/tcp/IP
    r"(socat\s+.*exec)|"                                          # socat exec
    r"(python3?\s+-c\s+.*socket)|"                                # python socket
    r"(perl\s+-e\s+.*Socket)",                                    # perl socket
    re.IGNORECASE,
)

# 2. Privilege Escalation (Sudo, SUID, Capabilities)
PRIVESC_RE = re.compile(
    r"\b(sudo\s+-l|sudo\s+su\b|su\s+-|pkexec\b)|"
    r"(chmod\s+(\+|u)s\b)|"                                       # SUID bit
    r"(find\s+.*\s+-exec\s+/bin/sh)|"                             # Find privesc
    r"(awk\s+.*BEGIN\s+.*system)|"                                # Awk privesc
    r"(cat\s+/etc/shadow)",
    re.IGNORECASE,
)

# 3. Downloads (Exfiltration or Staging)
DOWNLOAD_RE = re.compile(
    r"\b(wget\b|curl\b|scp\b|sftp\b|tftp\b|ftp\b|fetch\b|lynx\b)",
    re.IGNORECASE,
)

class PatternTrigger:
    def __init__(self) -> None:
        pass

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            line = (input_line or "").strip()
            if not line: return res

            matches: List[str] = []
            reason_parts: List[str] = []

            # Check Reverse Shell
            if REVSHELL_RE.search(line):
                matches.append("reverse_shell")
                reason_parts.append("Reverse Shell attempt detected")

            # Check PrivEsc
            if PRIVESC_RE.search(line):
                matches.append("privesc")
                reason_parts.append("Privilege Escalation attempt detected")

            # Check Downloads
            if DOWNLOAD_RE.search(line):
                matches.append("download_tool")
                reason_parts.append("File Download/Exfiltration tool detected")

            if matches:
                meta = {
                    "pattern_matches": matches,
                    "pattern_reason": "; ".join(reason_parts),
                    "alert_level": "HIGH" if "reverse_shell" in matches else "MEDIUM"
                }
                res["annotation"] = {"meta": meta}

            return res
        except Exception as e:
            res["annotation"] = {"meta": {"pattern_trigger_error": str(e)}}
            return res