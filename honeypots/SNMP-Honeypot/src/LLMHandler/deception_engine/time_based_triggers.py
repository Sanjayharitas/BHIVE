import random
import json
from .utils import empty_result

class TimeBasedTriggers:
    def __init__(self, error_rate: float = 0.01) -> None:
        self.error_rate = error_rate # 1% default

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        protocol = (session_state.get("protocol") or "").lower()
        if protocol != "snmp": return res
        
        if random.random() > self.error_rate:
            return res

        anomaly = random.choice(["drop", "genErr", "tooBig"])
        
        # 1. No Response (Packet Loss)
        if anomaly == "drop":
            return {
                "action": "synthesize",
                "synth_response": json.dumps({"action": "drop"}),
                "forward_to_llm": False,
                "annotation": {"meta": {"time_trigger": "snmp_packet_loss"}}
            }

        # 2. GenErr (Status 5)
        if anomaly == "genErr":
            return {
                "action": "synthesize",
                "synth_response": json.dumps({"error_status": 5, "varbinds": []}),
                "forward_to_llm": False,
                "annotation": {"meta": {"time_trigger": "snmp_genErr"}}
            }

        # 3. TooBig (Status 1)
        if anomaly == "tooBig":
            return {
                "action": "synthesize",
                "synth_response": json.dumps({"error_status": 1, "varbinds": []}),
                "forward_to_llm": False,
                "annotation": {"meta": {"time_trigger": "snmp_tooBig"}}
            }

        return res