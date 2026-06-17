import os
import random
import json
from .utils import empty_result

class TimeBasedTriggers:
    def __init__(self, error_rate: float = 0.01) -> None:
        self.error_rate = error_rate # 1% default

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        protocol = (session_state.get("protocol") or "").lower()
        if protocol != "ipp": return res
        
        if random.random() > self.error_rate:
            return res

        # 1% Chance Anomaly
        anomaly = random.choice(["busy", "temp_error", "jam", "toner"])
        
        status_code = 0x0000
        attrs = {}

        if anomaly == "busy":
            status_code = 0x0501 # server-error-busy
            attrs["printer-state-message"] = "Printer is busy processing another job."
            
        elif anomaly == "temp_error":
            status_code = 0x0503 # server-error-temporary-error
            attrs["printer-state-message"] = "Service unavailable temporarily."

        elif anomaly == "jam":
            attrs["printer-state"] = "stopped"
            attrs["printer-state-reasons"] = "media-jam"
            
        elif anomaly == "toner":
            attrs["printer-state-reasons"] = "toner-low"

        # Return JSON for IPP Builder
        resp_json = {"status": status_code, "attributes": attrs}
        
        res.update({
            "action": "synthesize",
            "forward_to_llm": False,
            "synth_response": json.dumps(resp_json),
            "annotation": {"meta": {"time_trigger": f"ipp_{anomaly}"}}
        })
        return res