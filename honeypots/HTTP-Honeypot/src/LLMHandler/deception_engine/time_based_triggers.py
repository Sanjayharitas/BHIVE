
from typing import Dict, Any
import time, random
from .utils import empty_result


class TimeBasedTriggers:
    """Rate/tempo awareness + jitter, backoff, and occasional error injection."""

    def __init__(self, *args, **kwargs):
        self._last_seen: Dict[str, float] = {}
        self._req_count: Dict[str, int] = {}
        self._base_delay_ms: Dict[str, int] = {}
        
        self.error_rate = float(kwargs.get("error_rate", 0.1))  # 30% for more frequent observation

    COMMON_HTTP_ERRORS = [408, 429, 500, 502, 503, 504]

    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        res = empty_result()
        sid = (session_state or {}).get("session_id", "unknown")
        now = time.time()
        prev = self._last_seen.get(sid, None)
        delta = None if prev is None else now - prev
        self._last_seen[sid] = now

        # Track per-session request count and base delay
        rc = self._req_count.get(sid, 0) + 1
        self._req_count[sid] = rc
        base = self._base_delay_ms.get(sid, 100)
        base = min(5000, base + 100)
        self._base_delay_ms[sid] = base

        jitter = random.randint(-50, 150)
        delay_ms = max(0, base + jitter)
        if rc % 7 == 0:
            delay_ms += random.randint(200, 800)

        
        res["log_event"] = {
            "type": "DEBUG",
            "detail": f"TimeBasedTriggers active (sid={sid}, req_count={rc}, delta={delta}, delay_ms={delay_ms})",
            "confidence": 0.5,
        }

        # --- Error injection (10% by default) ---
        if random.random() < self.error_rate:
            code = random.choice(self.COMMON_HTTP_ERRORS)
            body = f"<html><body>{code} {self._explain(code)}</body></html>"
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": body,
                "annotation": {"tags": ["transient-error"], "meta": {"http_status": code, "sleep_ms": delay_ms, "req_count": rc}},
                "log_event": {"type": "DECEPTION", "detail": f"Injected transient {code}", "confidence": 0.8},
                "priority": 83,
            })
            return res

        # --- Rapid-fire throttling ---
        if delta is not None and delta < 0.15:
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": "<html><body>429 Too Many Requests</body></html>",
                "annotation": {"tags": ["rate-limit"], "meta": {"delta_s": round(delta, 3), "sleep_ms": delay_ms}},
                "log_event": {"type": "DECEPTION", "detail": f"Rapid-fire requests (Δ={delta:.3f}s)", "confidence": 0.9},
                "priority": 75,
            })
            return res

        # --- Long idle annotation ---
        if delta is not None and delta > 60:
            res.update({
                "annotation": {"tags": ["idle-session"], "meta": {"delta_s": round(delta, 1), "sleep_ms": delay_ms}},
                "log_event": {"type": "NOTICE", "detail": f"Session resumed after idle ({delta:.1f}s)", "confidence": 0.5},
            })
            return res

        # --- Normal timing event (no trigger) ---
        res.update({
            "annotation": {"tags": ["timing"], "meta": {"sleep_ms": delay_ms, "req_count": rc}},
        })
        return res

    def _explain(self, code: int) -> str:
        return {
            408: "Request Timeout",
            429: "Too Many Requests",
            500: "Internal Server Error",
            502: "Bad Gateway",
            503: "Service Unavailable",
            504: "Gateway Timeout",
        }.get(code, "Error")
