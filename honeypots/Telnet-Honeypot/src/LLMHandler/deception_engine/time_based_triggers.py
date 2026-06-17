import os
import time
import random
from typing import Any, Dict

from .utils import empty_result

class TimeBasedTriggers:
    """
    Injects realistic system instability anomalies with low probability (0.1).
    """

    def __init__(self, error_rate: float = 0.1) -> None:
        # Allow env override, but default to 0.1
        env_rate = os.getenv("TIME_ERROR_RATE")
        try:
            self.error_rate = float(env_rate) if env_rate is not None else error_rate
        except Exception:
            self.error_rate = 0.1

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        if not isinstance(session_state, dict):
            return res

        # 1. Skip if session is too young (let them log in first)
        meta = session_state.get("telnet_meta") or session_state.get("ssh_meta") or {}
        req_index = int(meta.get("request_index", 0))
        if req_index < 5: 
            return res

        # 2. Probability Check (10%)
        if random.random() > self.error_rate:
            return res

        # 3. Select Anomaly
        anomaly = random.choice(["broken_pipe", "connection_lost", "kernel_panic", "reboot"])
        
        # --- Broken Pipe ---
        if anomaly == "broken_pipe":
            msg = "\nWrite failed: Broken pipe\n"
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": msg,
                "close_session": True, # Must close connection
                "annotation": {
                    "meta": {"time_trigger": "broken_pipe"},
                },
                "priority": 100
            })
            return res

        # --- Connection Lost ---
        if anomaly == "connection_lost":
            msg = "\nConnection closed by foreign host.\n"
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": msg,
                "close_session": True,
                "annotation": {
                    "meta": {"time_trigger": "connection_lost"},
                },
                "priority": 100
            })
            return res

        # --- Fake Kernel Panic ---
        if anomaly == "kernel_panic":
            msg = (
                "\n\n[  142.112044] Kernel panic - not syncing: Fatal exception in interrupt\n"
                "[  142.112388] Shutting down cpus with NMI\n"
                "[  142.112999] Kernel Offset: disabled\n"
                "[  142.113401] Rebooting in 5 seconds..\n"
            )
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": msg,
                "close_session": True,
                "annotation": {
                    "meta": {"time_trigger": "kernel_panic"},
                },
                "priority": 100
            })
            return res

        # --- Fake Reboot ---
        if anomaly == "reboot":
            msg = (
                "\n\nBroadcast message from root@svr01 (pts/0):\n\n"
                "The system is going down for reboot NOW!\n"
            )
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": msg,
                "close_session": True,
                "annotation": {
                    "meta": {"time_trigger": "fake_reboot"},
                },
                "priority": 100
            })
            return res

        return res