
from typing import Dict, Any
import re
from .utils import empty_result

SQLI_RE = re.compile(r"(\bUNION\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|--|/\*|\*/|\bDROP\b)", re.IGNORECASE)
XSS_RE  = re.compile(r"<\s*script[^>]*>|onerror\s*=|onload\s*=", re.IGNORECASE)
TRAV_RE = re.compile(r"\.\./|%2e%2e/|%2e\./", re.IGNORECASE)

class PatternTrigger:
    """
    Pattern-based HTTP triggers (SQLi/XSS/Traversal) on the request line.
    """

    def __init__(self, *args, **kwargs):
        pass

    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        res = empty_result()
        line = input_line or ""

        # Traversal
        if TRAV_RE.search(line):
            
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": "<html><body>403 Forbidden</body></html>",
                "annotation": {"tags": ["traversal"], "meta": {"pattern": "traversal"}},
                "log_event": {"type": "DETECTION", "detail": "Path traversal pattern", "confidence": 0.9},
                "priority": 95,
            })
            return res

        # SQLi
        if SQLI_RE.search(line):
            
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": "<html><body>500 Internal Server Error</body></html>",
                "annotation": {"tags": ["sqli"], "meta": {"pattern": "sqli"}},
                "log_event": {"type": "DETECTION", "detail": "SQLi pattern detected", "confidence": 0.85},
                "priority": 90,
            })
            return res

        # XSS
        if XSS_RE.search(line):
            
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": "<html><body>200 OK</body><p>Thanks!</p></html>",
                "annotation": {"tags": ["xss"], "meta": {"pattern": "xss"}},
                "log_event": {"type": "DECEPTION", "detail": "XSS absorbed", "confidence": 0.8},
                "priority": 70,
            })
            return res

        return res
