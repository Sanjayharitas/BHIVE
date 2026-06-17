import os
import random
from typing import Any, Dict

from .utils import empty_result

class TimeBasedTriggers:
    """
    Injects realistic system instability anomalies with low probability (1%).
    Events: Transient Permission Denied, Connection Reset.
    """

    def __init__(self, error_rate: float = 0.01) -> None:
        # Allow env override, but default to 0.01 (1%) as requested
        env_rate = os.getenv("TIME_ERROR_RATE")
        try:
            self.error_rate = float(env_rate) if env_rate is not None else error_rate
        except Exception:
            self.error_rate = 0.01

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        if not isinstance(session_state, dict):
            return res

        # 1. Skip if session is too young (let them log in first)
        meta = session_state.get("telnet_meta") or session_state.get("ssh_meta") or {}
        req_index = int(meta.get("request_index", 0))
        if req_index < 3: 
            return res

        # 2. Probability Check (1%)
        if random.random() > self.error_rate:
            return res

        # 3. Select Anomaly
        anomaly = random.choice(["permission_denied", "connection_reset"])
        
        # --- Transient Permission Denied ---
        # Does not close session, just blocks the current command arbitrarily
        if anomaly == "permission_denied":
            cmd = (input_line or "command").split()[0]
            msg = f"-bash: {cmd}: Permission denied\n"
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": msg,
                "close_session": False, # Transient error, session stays open
                "annotation": {
                    "meta": {"time_trigger": "transient_permission_denied"},
                },
                "priority": 100
            })
            return res

        # --- Connection Reset ---
        # Closes the session immediately
        if anomaly == "connection_reset":
            msg = "\nConnection reset by peer\n"
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": msg,
                "close_session": True, # Fatal error
                "annotation": {
                    "meta": {"time_trigger": "connection_reset"},
                },
                "priority": 100
            })
            return res

        return res