"""
HumanDetection: compute human_score (0–100) from fixed heuristics.

"""

from typing import Any, Dict, List, Optional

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

            # Progressive Scoring
            try:
                prev_score = float(meta.get("human_score", self.baseline))
            except:
                prev_score = 50.0
                
            score = prev_score
            reasons: list[str] = []

            if not timing:
                reasons.append("[DEBUG: NO_TIMING_DATA_RECEIVED]")
            else:
                # Log stats to tune thresholds
                avg = timing.get("avg_keystroke_delay_ms", 0.0)
                cnt = timing.get("char_count", 0)
                reasons.append(f"[DEBUG: Delay={avg:.1f}ms Chars={cnt}]")

            # --- 1. KEYSTROKE METRICS ---
            if isinstance(timing, dict):
                avg_delay = float(timing.get("avg_keystroke_delay_ms", 0.0))
                char_count = int(timing.get("char_count", 0))
                
                # Rule: Human speed 80–600 ms
                if 80 <= avg_delay <= 600:
                    score += 10
                    reasons.append(f"typing_speed_natural(+10)")
                
                # Rule: Paste Detection
                if avg_delay < 20 and char_count > 20:
                    score += 5
                    reasons.append("paste_detected_fast(+5)")

                # Rule: Backspace Use
                if timing.get("has_backspace"):
                    score += 10
                    reasons.append("backspace_correction(+10)")

            # --- 2. COMMAND TIMING ---
            last_delay_ms = meta.get("last_delay_ms", 0.0)
            
            if last_delay_ms > 0 and last_delay_ms < 50:
                score -= 20
                reasons.append("burst_command_gap(-20)")
            elif 500 <= last_delay_ms <= 120000:
                score += 5
                reasons.append("natural_command_gap(+5)")

            # --- 3. REVISIT ---
            cmd_history = meta.get("command_history", [])
            input_stripped = (input_line or "").strip()
            if len(cmd_history) > 1 and input_stripped in cmd_history[:-1]:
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
                        "human_reasons": [f"error:{str(e)}"],
                    }
                }
            }