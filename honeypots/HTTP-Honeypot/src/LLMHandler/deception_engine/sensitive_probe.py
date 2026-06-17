
from typing import Dict, Any
import re
from .utils import empty_result

class SensitiveProbe:
    """
    Detect probing for sensitive files / admin endpoints and synthesize safe decoys.
    
    """

    SENSITIVE_PATHS = [
        r"/\.git/?",
        r"/\.env",
        r"/\.DS_Store",
        r"/wp-admin",
        r"/wp-login\.php",
        r"/server-status",
        r"/phpmyadmin",
        r"/config\.(php|json|yaml|yml)",
        r"/admin\b",
        r"/etc/passwd",
        r"/id_rsa",
        r"/\.ssh/authorized_keys",
    ]

    def __init__(self, *args, level: str = "medium", **kwargs):
        self.level = level

    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        res = empty_result()
        line = input_line or ""

        for pat in self.SENSITIVE_PATHS:
            if re.search(pat, line, flags=re.IGNORECASE):
                res.update({
                    "action": "synthesize",
                    "forward_to_llm": False,
                    "synth_response": "<html><body>404 Not Found</body></html>",
                    "annotation": {"tags": ["sensitive-probe"], "meta": {"pattern": pat}},
                    "log_event": {"type": "DECEPTION", "detail": f"Sensitive probe blocked ({pat})", "confidence": 0.9},
                    "priority": 80,
                })
                return res

        return res
