"""
HumanDetection: compute human_score (0–100) from BioLLM heuristics.
"""

from typing import Any, Dict, List
import re

def empty_result() -> Dict[str, Any]:
    return {
        "annotation": {
            "meta": {
                "human_score": 50.0,
                "human_reasons": [],
            }
        }
    }

class HumanDetection:
    def __init__(self):
        self.baseline = 50.0
        self.INTERACTIVE_RE = re.compile(r"\b(vim|vi|nano|less|more|top|htop|sudo\s+)\b", re.IGNORECASE)

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            meta: Dict[str, Any] = {}
            if isinstance(session_state, dict):
                meta = (
                    session_state.get("telnet_meta")
                    or session_state.get("ssh_meta")
                    or session_state.get("meta")
                    or {}
                )

            try:
                prev_score = float(meta.get("human_score", self.baseline))
            except:
                prev_score = 50.0
                
            score = prev_score
            reasons: list[str] = []
            
            input_str = (input_line or "").strip()
            timing = timing or {}

            # --- 1. Keystroke Cadence (+10) ---
            avg_delay = float(timing.get("avg_keystroke_delay_ms", 0.0))
            jitter = float(timing.get("std_dev_delay_ms", 0.0)) 
            
            if avg_delay > 80 and jitter > 20:
                score += 10
                reasons.append("natural_cadence(+10)")

            # --- 2. Paste Detection (+10) ---
            
            is_bracketed = timing.get("bracketed_paste", False)
            char_count = int(timing.get("char_count", 0))
            
            if is_bracketed:
                score += 10
                reasons.append("bracketed_paste_detected(+10)")
            elif char_count > 10 and avg_delay < 5:
                # Fallback for clients that don't support bracketed paste
                score += 10
                reasons.append("heuristic_paste_detected(+10)")
            elif timing.get("is_multiline_paste"):
                score += 10
                reasons.append("heuristic_paste_detected(+10)")

            # --- 3. Tab Completion / Editing (+15) ---
            has_bksp = timing.get("has_backspace", False)
            has_tab = timing.get("has_tab", False)
            
            if has_bksp or has_tab:
                score += 15
                reasons.append("editing_behavior(+15)")

            # --- 4. Interactive Tools (+10) ---
            if self.INTERACTIVE_RE.search(input_str):
                score += 10
                reasons.append("interactive_tool(+10)")

            # --- 5. Rapidfire Commands (-20) ---
            now_ts = float(timing.get("timestamp", 0) or 0)
            last_ts = float(meta.get("last_ts", 0.0))
            
            if last_ts > 0 and now_ts > 0:
                delta_ms = (now_ts - last_ts) * 1000
                if delta_ms < 150:
                    score -= 20
                    reasons.append("rapidfire_commands(-20)")

            # --- 6. Revisit (+5) ---
            cmd_history = meta.get("command_history", [])
            if cmd_history.count(input_str) > 1:
                score += 5
                reasons.append("revisit_behavior(+5)")

            score = max(0.0, min(100.0, score))

            meta_out = dict(meta)
            meta_out["human_score"] = round(score, 2)
            meta_out["human_reasons"] = reasons

            res["annotation"] = {"meta": meta_out}
            return res

        except Exception as e:
            return {
                "annotation": {
                    "meta": {
                        "human_score": 50.0,
                        "human_reasons": [f"error: {str(e)}"],
                    }
                }
            }