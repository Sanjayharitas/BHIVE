"""
HumanDetection for IPP.
Scoring: Starts at 50. >=50 is Human.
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
                meta = session_state.get("ipp_meta") or session_state.get("meta") or {}

            try: prev_score = float(meta.get("human_score", 50.0))
            except: prev_score = 50.0
            
            score = prev_score
            reasons = []

            if isinstance(timing, dict):
                ua = timing.get("user_agent", "").lower()
                op_name = timing.get("ipp_op_name", "")
                pdl = timing.get("pdl_sample", "")
                delta_ms = float(timing.get("since_last_input_ms", 0.0))

                # --- 1. CLIENT SIGNATURE ---
                # Drivers (CUPS, HP, Windows) -> +40
                if any(x in ua for x in ["cups", "hp", "epson", "canon", "windows", "ipp"]):
                    score += 20
                    reasons.append("valid_client_signature(+40)")
                # Scanners (Nmap, Masscan, Python) -> -20
                elif any(x in ua for x in ["nmap", "masscan", "python", "curl", "scanner"]):
                    score -= 10
                    reasons.append("scanner_signature(-20)")
                # Sensible Attributes (e.g., requesting-user-name present) -> +10
                if timing.get("attributes", {}).get("requesting-user-name"):
                    score += 5
                    reasons.append("valid_attributes(+10)")

                # --- 2. SEQUENCE CORRECTNESS ---
                # Track last operation in session history
                cmd_history = meta.get("command_history", [])
                if cmd_history:
                    last_cmd = cmd_history[-1]
                    # Create-Job -> Send-Document pattern
                    if "Create-Job" in last_cmd and "Send-Document" in op_name:
                        score += 5
                        reasons.append("valid_print_sequence(+20)")

                # --- 3. TIMING ---
                if delta_ms < 120:
                    score -= 2
                    reasons.append("automated_speed(-10)")
                elif 250 <= delta_ms <= 60000:
                    score += 2
                    reasons.append("human_pacing(+10)")

                # --- 4. PDL MARKERS ---
                # Look for smart quotes, PostScript headers, or PJL
                if "@PJL" in pdl or "%!PS" in pdl or "\u201c" in pdl: # Smart quotes
                    score += 5
                    reasons.append("pdl_content_detected(+30)")

                # --- 5. REVISIT / JOB CONTROL ---
                if op_name in ["Get-Jobs", "Get-Job-Attributes", "Cancel-Job"]:
                    score += 5
                    reasons.append("job_management_behavior(+20)")

            score = max(0.0, min(100.0, score))

            meta_out = dict(meta)
            meta_out["human_score"] = round(score, 2)
            meta_out["human_reasons"] = reasons
            res["annotation"] = {"meta": meta_out}
            return res

        except: return empty_result()