"""
HumanDetection (SMTP): Scoring based on specific timing and protocol rules.
Base Score: 50.
"""

from typing import Any, Dict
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

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            meta = session_state.get("smtp_meta", {})
            prev_score = float(meta.get("human_score", self.baseline))
            score = prev_score
            reasons = []
            
            line = (input_line or "").strip().upper()
            cmd = line.split(" ")[0]
            
            timing = timing or {}
            
            # Extract state flags
            gap_ms = float(timing.get("gap_ms", 0.0))
            is_pipelining = timing.get("is_pipelining", False)
            tls_active = timing.get("tls_active", False)
            ehlo_count = timing.get("ehlo_count", 0)
            auth_attempts = timing.get("auth_attempts", 0)
            last_resp = str(timing.get("last_response", ""))
            
            # State validity flags
            mail_set = timing.get("mail_from_set", False)
            rcpt_set = timing.get("rcpt_to_set", False)
            helo_set = timing.get("helo_set", False)

            # --- 1. EHLO Negotiation ---
            
            # Rule: Reissues EHLO appropriately after STARTTLS (+8)
            
            if cmd in ["HELO", "EHLO"] and tls_active and ehlo_count > 1:
                score += 4
                reasons.append("ehlo_after_starttls(+8)")

            # Rule: Issues AUTH before EHLO, or DATA before RCPT (-20)
            bad_order = False
            if cmd == "AUTH" and not helo_set: bad_order = True
            if cmd == "DATA" and not rcpt_set: bad_order = True
            
            if bad_order:
                score -= 5
                reasons.append("protocol_order_violation(-20)")

            # --- 2. Pipelining / Timing ---
            
            # Rule: Intercommand gaps 200–1200 ms (+12)
            if 200 <= gap_ms <= 1200:
                score += 5
                reasons.append("human_timing_gap(+5)")
            
            # Rule: Very small gaps (<120 ms) or uniform bursts (-15)
            # Pipelining flag covers "uniform bursts" effectively
            if gap_ms < 120 or is_pipelining:
                score -= 1
                reasons.append("rapid_burst_pipelining(-1)")

            # --- 3. TLS Behavior ---
            
            # Rule: Uses STARTTLS when advertised (+5)
            
            if cmd == "STARTTLS":
                score += 5
                reasons.append("uses_starttls(+5)")

            # Rule: Refuses STARTTLS but attempts AUTH anyway (-8)
            # Logic: If AUTH attempted, but TLS is NOT active
            if cmd == "AUTH" and not tls_active:
                score -= 4
                reasons.append("auth_plaintext_no_tls(-8)")

            # --- 4. Retry Behavior ---
            
            # Rule: Retries after 451 with backoff (+10)
            # Logic: If last response was 451, and gap is significant
            # Or if they simply continue interaction sensibly.
            if last_resp == "451":
                if gap_ms > 2000:
                    score += 5
                    reasons.append("retry_with_backoff(+10)")
                else:
                    # Rule: No retry on 451 (or instant retry) -> -10
                    score -= 5
                    reasons.append("instant_retry_no_backoff(-10)")

            # --- 5. Auth Behavior ---
            
            # Rule: Reasonable auth attempts (1–3) (+8)
            # We check this on every AUTH command
            if cmd == "AUTH":
                if auth_attempts <= 3:
                    score += 4
                    reasons.append("reasonable_auth_attempts(+8)")
                else:
                    # Rule: Rapid spray across many accounts (-15)
                    score -= 7
                    reasons.append("auth_spray_detected(-15)")

            # Clamp Score [0, 100]
            score = max(0.0, min(100.0, score))
            
            new_meta = dict(meta) 
            new_meta["human_score"] = round(score, 2)
            new_meta["human_reasons"] = reasons

            res["annotation"] = {"meta": new_meta}
            return res

        except Exception:
            return empty_result()