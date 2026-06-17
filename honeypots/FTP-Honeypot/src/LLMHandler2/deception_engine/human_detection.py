

import math
from typing import Dict, Any

from .utils import empty_result


class HumanDetection:
    def __init__(self) -> None:
        self.baseline = 50.0

        self.delta_burst_penalty = 15.0
        self.delta_natural_bonus = 10.0
        self.delta_jitter_bonus = 5.0

        self.login_retry_bonus = 8.0
        self.rapid_pass_penalty = 20.0

        self.nav_sequential_bonus = 10.0
        self.nav_nonseq_penalty = 10.0

        self.copy_paste_bonus = 30.0

        self.long_session_bonus = 5.0
        self.short_burst_penalty = 5.0

    # ------------------------------------------------------------ helpers

    @staticmethod
    def _compute_std_delay(meta: Dict[str, Any]) -> float | None:
        n = int(meta.get("inter_delay_count", 0) or 0)
        if n <= 1:
            return None
        m2 = float(meta.get("inter_delay_m2", 0.0) or 0.0)
        if m2 < 0:
            return None
        variance = m2 / (n - 1)
        if variance < 0:
            return None
        return math.sqrt(variance)

    @staticmethod
    def _has_sequential_navigation(meta: Dict[str, Any]) -> bool:
        hist = meta.get("command_history") or []
        if not isinstance(hist, list):
            return False
        hist = [str(c).upper() for c in hist]
        for i in range(len(hist) - 2):
            if hist[i:i + 3] == ["CWD", "LIST", "RETR"]:
                return True
        return False

    @staticmethod
    def _has_nonsequential_retr(meta: Dict[str, Any]) -> bool:
        hist = meta.get("command_history") or []
        if not isinstance(hist, list):
            return False
        hist = [str(c).upper() for c in hist]
        if "RETR" not in hist:
            return False

        # If we already saw CWD->LIST->RETR, we don't penalize
        for i in range(len(hist) - 2):
            if hist[i:i + 3] == ["CWD", "LIST", "RETR"]:
                return False

        # Penalize if a RETR appears with no prior LIST
        for idx, cmd in enumerate(hist):
            if cmd == "RETR":
                if "LIST" not in hist[:idx]:
                    return True
        return False

    @staticmethod
    def _rapid_pass_window(meta: Dict[str, Any]) -> bool:
        """
        Return True if there are >=5 PASS attempts within any 2-second window.
        """
        stamps = meta.get("pass_timestamps") or []
        if not isinstance(stamps, list) or len(stamps) < 5:
            return False
        stamps = sorted(float(t) for t in stamps)
        left = 0
        for right in range(len(stamps)):
            while left < right and stamps[right] - stamps[left] > 2.0:
                left += 1
            if right - left + 1 >= 5:
                return True
        return False

    # ------------------------------------------------------------ main

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        try:
            meta: Dict[str, Any] = {}
            if isinstance(session_state, dict):
                meta = session_state.get("ftp_meta") or {}

            score = self.baseline
            reasons: list[str] = []

            # Timing: latest ∆t
            last_delay_ms = None
            if isinstance(timing, dict):
                last_delay_ms = timing.get("since_last_input_ms")
            if last_delay_ms is None:
                last_delay_ms = meta.get("last_delay_ms")
            try:
                if last_delay_ms is not None:
                    last_delay_ms = float(last_delay_ms)
            except (TypeError, ValueError):
                last_delay_ms = None

            if last_delay_ms is not None and last_delay_ms > 0:
                if last_delay_ms < 100.0:
                    score -= self.delta_burst_penalty
                    reasons.append(f"burst_commands(-{int(self.delta_burst_penalty)})")
                elif 300.0 <= last_delay_ms <= 5000.0:
                    score += self.delta_natural_bonus
                    reasons.append(f"natural_rhythm(+{int(self.delta_natural_bonus)})")

            # Timing: jitter (stddev)
            std_ms = self._compute_std_delay(meta)
            if std_ms is not None and std_ms > 800.0:
                score += self.delta_jitter_bonus
                reasons.append(f"timing_jitter(+{int(self.delta_jitter_bonus)})")

            # Login behaviour
            realistic_retries = int(meta.get("realistic_user_retry_count", 0) or 0)
            if 1 <= realistic_retries <= 2:
                score += self.login_retry_bonus
                reasons.append(f"login_retries(+{int(self.login_retry_bonus)})")

            if self._rapid_pass_window(meta):
                score -= self.rapid_pass_penalty
                reasons.append(f"rapid_pass_burst(-{int(self.rapid_pass_penalty)})")

            # Navigation pattern
            if self._has_sequential_navigation(meta):
                score += self.nav_sequential_bonus
                reasons.append(f"sequential_navigation(+{int(self.nav_sequential_bonus)})")
            elif self._has_nonsequential_retr(meta):
                score -= self.nav_nonseq_penalty
                reasons.append(f"nonsequential_retr(-{int(self.nav_nonseq_penalty)})")

            # Copy–paste / input artefacts
            line = (input_line or "")
            invis_present = any(ch in ("\u200b", "\u200c", "\u200d", "\ufeff") for ch in line)
            if invis_present:
                score += self.copy_paste_bonus
                reasons.append(f"copy_paste_artifacts(+{int(self.copy_paste_bonus)})")
                meta["copy_paste_artifact"] = True

            # Session length
            req_idx = int(meta.get("request_index", 0) or 0)
            idle_gaps = int(meta.get("idle_gaps_over_1s", 0) or 0)
            if req_idx > 10 and idle_gaps > 0:
                score += self.long_session_bonus
                reasons.append(f"long_session(+{int(self.long_session_bonus)})")
            elif req_idx and req_idx < 5:
                score -= self.short_burst_penalty
                reasons.append(f"short_burst(-{int(self.short_burst_penalty)})")

            # clamp to [0, 100]
            score = max(0.0, min(100.0, score))

            meta_out = dict(meta)
            meta_out["human_score"] = round(score, 2)
            meta_out["human_reasons"] = reasons

            res["annotation"] = {"meta": meta_out}
            return res
        except Exception as e:
            res["annotation"] = {
                "meta": {
                    "human_score": 50.0,
                    "human_reasons": [f"error:{e}"],
                }
            }
            return res
