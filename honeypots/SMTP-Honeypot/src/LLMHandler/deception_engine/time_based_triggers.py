import os
import random
from typing import Any, Dict
from .utils import empty_result

class TimeBasedTriggers:
    """
    SMTP Transient Response Injection.
    Probability: 1%
    """

    def __init__(self, error_rate: float = 0.01) -> None:
        # Default to 1% (0.01)
        self.error_rate = 0.01

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        if not isinstance(session_state, dict):
            return res

        # 1. Skip logic for Banner or non-commands
        if not input_line or input_line.startswith("__"):
            return res

        # 2. Probability Check (1%)
        if random.random() > self.error_rate:
            return res

        # 3. Select Transient Error
        # 421 Service not available (Closing)
        # 451 Action aborted (Greylist)
        # 454 TLS not available
        # 452 Insufficient storage
        
        anomaly = random.choice(["421", "451", "454", "452"])
        
        if anomaly == "421":
            msg = "421 4.3.2 Service not available, closing transmission channel\r\n"
            close = True
        elif anomaly == "451":
            msg = "451 4.7.1 Requested action aborted: local error in processing\r\n"
            close = False
        elif anomaly == "454":
            msg = "454 4.7.0 TLS not available due to temporary reason\r\n"
            close = False
        else: # 452
            msg = "452 4.2.2 Insufficient system storage / mailbox full\r\n"
            close = False

        res.update({
            "action": "synthesize",
            "forward_to_llm": False,
            "synth_response": msg,
            "close_session": close,
            "annotation": {
                "meta": {"time_trigger": f"transient_error_{anomaly}"},
            },
            "priority": 100
        })
        return res