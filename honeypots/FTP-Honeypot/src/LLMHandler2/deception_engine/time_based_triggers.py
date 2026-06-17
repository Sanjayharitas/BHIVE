

import time
import random
from typing import Any, Dict

from .utils import empty_result

FTP_ERROR_MESSAGES = {
    421: "421 Service not available, closing control connection.",
    450: "450 Requested file action not taken.",
    451: "451 Requested action aborted: local error in processing.",
    530: "530 Not logged in.",
}


class TimeBasedTriggers:
    """
    - 1% random error (default)
    - NEVER fires for USER/PASS
    - NEVER fires on request_index <= 2
    - NEVER fires if last delay > 1000ms
    """

    def __init__(self, error_rate: float = 0.01) -> None:
        self.error_rate = float(error_rate)
        self.rate_limit_threshold_ms = 120.0
        self.burst_window_seconds = 5.0
        self.burst_threshold = 10
        self._burst_counters: Dict[str, list[float]] = {}

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        meta = session_state.get("ftp_meta", {}) if isinstance(session_state, dict) else {}
        now = time.time()
        cmd = (input_line or "").strip().split()[0].upper() if input_line else ""

        req_index = int(meta.get("request_index", 0))
        last_delay = float(meta.get("last_delay_ms", 0))

        # ---------------- SAFE RANDOM ERROR (1%) ----------------
        if (
            req_index > 2 and                 # not login stage
            last_delay < 1000 and             # not idle
            cmd not in ("USER", "PASS") and   # never break login
            random.random() < self.error_rate
        ):
            code = random.choice(list(FTP_ERROR_MESSAGES.keys()))
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": FTP_ERROR_MESSAGES[code],
                "annotation": {
                    "tags": ["time-error"],
                    "meta": {"code": code},
                },
                "priority": 80,
            })
            return res

        # ---------------- RATE LIMIT ----------------
        avg_ms = meta.get("avg_intercommand_ms")
        if avg_ms is not None:
            try:
                avg_val = float(avg_ms)
            except:
                avg_val = None
            if avg_val is not None and avg_val < self.rate_limit_threshold_ms:
                res.update({
                    "action": "synthesize",
                    "forward_to_llm": False,
                    "synth_response": FTP_ERROR_MESSAGES[421],
                    "annotation": {
                        "tags": ["rate-limit"],
                        "meta": {"avg_ms": avg_val},
                    },
                    "priority": 90,
                })
                return res

        # ---------------- BURST THROTTLE ----------------
        session_id = session_state.get("session_id") if isinstance(session_state, dict) else None
        if session_id:
            cnts = self._burst_counters.get(session_id, [])
            cnts = [t for t in cnts if now - t < self.burst_window_seconds]
            cnts.append(now)
            self._burst_counters[session_id] = cnts

            if len(cnts) > self.burst_threshold:
                res.update({
                    "action": "synthesize",
                    "forward_to_llm": False,
                    "synth_response": "425 Can't open data connection (rate limit).",
                    "annotation": {"tags": ["burst-throttle"], "meta": {"count": len(cnts)}},
                    "priority": 92,
                })
                return res

        return res
