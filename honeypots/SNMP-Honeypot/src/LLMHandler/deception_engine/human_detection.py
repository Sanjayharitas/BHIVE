"""
HumanDetection (SNMP).
Scores interaction based on PDU types, timing, and payload content.
"""
from typing import Any, Dict

def empty_result() -> Dict[str, Any]:
    return {"annotation": {"meta": {"human_score": 50.0, "human_reasons": []}}}

class HumanDetection:
    def __init__(self):
        self.baseline = 50.0

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            meta = {}
            if isinstance(session_state, dict):
                # Retrieve existing state
                meta = session_state.get("snmp_meta") or session_state.get("meta") or {}

            try: prev_score = float(meta.get("human_score", 50.0))
            except: prev_score = 50.0
            
            score = prev_score
            reasons = []

            if isinstance(timing, dict):
                pdu = timing.get("pdu_type")
                delta_ms = float(timing.get("since_last_input_ms", 0.0))
                oids = timing.get("oid_list", [])
                set_vals = timing.get("set_values", [])
                src_port = timing.get("source_port", 0)

                # --- 1. PDU TYPE ---
                # GET (0xA0) or SET (0xA3) with single OID -> Interactive (+30)
                if pdu in [0xA0, 0xA3] and len(oids) == 1:
                    score += 10
                    reasons.append("interactive_pdu(+30)")
                # GETBULK (0xA5) or rapid GETNEXT (0xA1) -> Scanner (-30)
                elif pdu == 0xA5:
                    score -= 10
                    reasons.append("bulk_walk_behavior(-30)")

                # --- 2. TIMING ---
                if delta_ms < 120:
                    score -= 5
                    reasons.append("fast_machine_speed(-10)")
                elif 250 <= delta_ms <= 60000:
                    score += 5
                    reasons.append("human_pacing(+10)")

                # --- 3. REPEATED SEQUENCE ---
                # Check if exact same OID requested rapidly
                last_oids = meta.get("last_oids", [])
                if oids and oids == last_oids and delta_ms < 500:
                    score -= 5
                    reasons.append("repeated_sequence(-15)")
                meta["last_oids"] = oids

                # --- 4. PORT CHURN ---
                # Check if source port changes rapidly (Nmap/Masscan behavior)
                last_port = meta.get("last_port", 0)
                if last_port != 0 and last_port != src_port and delta_ms < 500:
                    score -= 5
                    reasons.append("source_port_churn(-10)")
                meta["last_port"] = src_port

                # --- 5. SET CONTENT ---
                # Check if SET value looks like human input (JSON, comments)
                for val in set_vals:
                    val_str = str(val)
                    if "{" in val_str or "#" in val_str or " " in val_str:
                        score += 5
                        reasons.append("manual_set_content(+30)")

            score = max(0.0, min(100.0, score))
            meta_out = dict(meta)
            meta_out["human_score"] = round(score, 2)
            meta_out["human_reasons"] = reasons
            res["annotation"] = {"meta": meta_out}
            return res

        except Exception: 
            return empty_result()