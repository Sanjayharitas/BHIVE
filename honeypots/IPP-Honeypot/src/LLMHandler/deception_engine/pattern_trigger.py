import re
from .utils import empty_result

# 1. PJL Exploits (File system access, etc.)
PJL_RE = re.compile(r"(@PJL\s+(FSQUERY|FSUPLOAD|RDYMSG|ENTER))", re.IGNORECASE)

# 2. PostScript Malicious Operators
PS_RE = re.compile(r"(systemdict|exitserver|deletefile|renamefile|filenameforall|pipe|eval|exec)", re.IGNORECASE)

# 3. Web/Shell Injection in Attributes
SHELL_RE = re.compile(r"(\b(bash|sh|nc)\b)|(\/bin\/sh)|(\$\{jndi:)", re.IGNORECASE)

class PatternTrigger:
    def __init__(self) -> None:
        pass

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        line = (input_line or "").strip()
        pdl = ""
        
        # Check if PDL sample was passed in timing
        if isinstance(timing, dict):
            pdl = timing.get("pdl_sample", "")

        matches = []
        
        # Check Attributes/Line
        if SHELL_RE.search(line): matches.append("command_injection")
        
        # Check Document Stream (PDL)
        if PJL_RE.search(pdl): matches.append("pjl_exploit")
        if PS_RE.search(pdl): matches.append("postscript_exploit")

        if matches:
            res["annotation"] = {
                "meta": {
                    "pattern_matches": matches,
                    "reason": f"Exploit pattern detected: {matches}",
                    "alert_level": "HIGH"
                }
            }
        return res