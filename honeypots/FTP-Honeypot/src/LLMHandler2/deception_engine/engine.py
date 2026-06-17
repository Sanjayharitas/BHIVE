

import json
import os
import time
from typing import Dict, Any
import logging

from .time_based_triggers import TimeBasedTriggers
from .human_detection import HumanDetection
from .pattern_trigger import PatternTrigger
from .bio_deception import BioDeception
from .utils import empty_result

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs/ftp")


class DeceptionEngine:
    def __init__(self, time_inject_p: float | None = None):
        """
        Default time_inject_p = 0.01 (1 in 100)
        Or override with TIME_INJECT_P env.
        """
        if time_inject_p is None:
            env_val = os.getenv("TIME_INJECT_P")
            try:
                time_inject_p = float(env_val) if env_val else 0.01
            except:
                time_inject_p = 0.01

        self.time_triggers = TimeBasedTriggers(time_inject_p)
        self.human_detector = HumanDetection()
        self.pattern_trigger = PatternTrigger()
        self.bio_deception = BioDeception()

    def update_last_log_with_response(
        self,
        client_ip: str,
        session_id: str,
        command: str,
        response: str,
    ) -> None:
        """
        This keeps the deception log truthful even when forward_to_llm=True.
        """
        ip = client_ip or "unknown"
        log_path = self._log_path_for_ip(ip)

        try:
            if not os.path.exists(log_path):
                return

            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()

            if not lines:
                return

            updated = False

            # Walk backwards looking for matching session_id + command
            for i in range(len(lines) - 1, -1, -1):
                line = lines[i].strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue

                if (
                    obj.get("session_id") == session_id
                    and obj.get("command") == command
                ):
                    obj["response"] = response
                    lines[i] = json.dumps(obj, ensure_ascii=False) + "\n"
                    updated = True
                    break

            if not updated:
                return

            with open(log_path, "w", encoding="utf-8") as f:
                f.writelines(lines)

        except Exception as e:
            logging.error(f"[DeceptionEngine] Failed to backfill log response: {e}")


    # --------------------------------------------------------------- helpers

    @staticmethod
    def _update_timing_stats(ftp_meta: Dict[str, Any], timing: Dict[str, Any]):
        """
        Inter-command timing statistics.
        """
        ftp_meta["request_index"] = int(ftp_meta.get("request_index", 0)) + 1
        now = time.time()
        last_ts = ftp_meta.get("last_ts")
        ftp_meta["last_ts"] = now

        raw = timing.get("since_last_input_ms") if isinstance(timing, dict) else None
        if raw is not None:
            try:
                delay_ms = float(raw)
            except:
                delay_ms = None
        else:
            delay_ms = (now - last_ts) * 1000.0 if last_ts else None

        if delay_ms is None or delay_ms < 0:
            return

        ftp_meta["last_delay_ms"] = delay_ms

        n = int(ftp_meta.get("inter_delay_count", 0))
        mean = float(ftp_meta.get("inter_delay_mean_ms", 0.0))
        m2 = float(ftp_meta.get("inter_delay_m2", 0.0))

        n += 1
        delta = delay_ms - mean
        mean += delta / n
        delta2 = delay_ms - mean
        m2 += delta * delta2

        ftp_meta["inter_delay_count"] = n
        ftp_meta["inter_delay_mean_ms"] = mean
        ftp_meta["inter_delay_m2"] = m2
        ftp_meta["avg_intercommand_ms"] = mean

        if delay_ms > 1000.0:
            ftp_meta["idle_gaps_over_1s"] = int(ftp_meta.get("idle_gaps_over_1s", 0)) + 1

    @staticmethod
    def _update_command_and_login_state(session_state: Dict[str, Any],
                                        ftp_meta: Dict[str, Any],
                                        line: str,
                                        now: float):
        from .engine import _is_realistic_username  

        line = line.strip()
        if not line:
            return

        parts = line.split()
        cmd = parts[0].upper()
        ftp_meta["last_command"] = cmd

        hist = ftp_meta.get("command_history", [])
        if cmd:
            hist.append(cmd)
            if len(hist) > 20:
                hist = hist[-20:]
        ftp_meta["command_history"] = hist

        if cmd == "USER" and len(parts) > 1:
            username = " ".join(parts[1:])
            user_attempts = ftp_meta.get("user_attempts", {})
            user_attempts[username] = user_attempts.get(username, 0) + 1
            ftp_meta["user_attempts"] = user_attempts

            realistic_retry = 0
            for u, cnt in user_attempts.items():
                if cnt >= 2 and _is_realistic_username(u):
                    realistic_retry += 1
            ftp_meta["realistic_user_retry_count"] = realistic_retry

        if cmd == "PASS":
            ftp_meta["password_attempts"] = int(ftp_meta.get("password_attempts", 0)) + 1
            pts = ftp_meta.get("pass_timestamps", [])
            pts.append(now)
            if len(pts) > 50:
                pts = pts[-50:]
            ftp_meta["pass_timestamps"] = pts

        if any(ch in ("\u200b", "\u200c", "\u200d", "\ufeff") for ch in line):
            ftp_meta["copy_paste_artifact"] = True

    @staticmethod
    def _get_client_ip(session_state: Dict[str, Any], ftp_meta: Dict[str, Any]) -> str:
        return ftp_meta.get("client_ip") or session_state.get("ip") or "unknown"

    @staticmethod
    def _log_path_for_ip(ip: str) -> str:
        os.makedirs(LOG_DIR, exist_ok=True)
        safe_ip = ip.replace(":", "_").replace("/", "_")
        return os.path.join(LOG_DIR, f"{safe_ip}.log")
    
    def reset_auth(self, session_state: dict) -> None:
        """
        Called when a new TCP connection is established (e.g. FTP banner).
        For techniques that care about login state, this clears any previous
        logged_in flag for the same logical session_id.
        """
        try:
            self.bio_deception.reset_auth_for_session(session_state)
        except Exception:
            pass

    # --------------------------------------------------------------- main API

    def analyze(self, session_state: dict, input_line: str, timing=None) -> dict:
        timing = timing or {}
        if not isinstance(session_state, dict):
            session_state = {}

        ftp_meta = session_state.setdefault("ftp_meta", {})
        session_id = session_state.get("session_id", "unknown")
        now = time.time()

        # Ignore empty commands entirely
        line = (input_line or "").strip()
        if line == "":
            return empty_result()

        # Ignore CONNECT marker completely
        if line == "[__CONNECT__]":
            return empty_result()

        # Update session state
        self._update_timing_stats(ftp_meta, timing)
        self._update_command_and_login_state(session_state, ftp_meta, line, now)

        final_res = empty_result()

        # HUMAN DETECTION
        hd = self.human_detector.analyze(session_state, line, timing)
        hs = hd.get("annotation", {}).get("meta", {})
        ftp_meta["human_score"] = hs.get("human_score", ftp_meta.get("human_score", 50))
        ftp_meta["human_reasons"] = hs.get("human_reasons", [])

        # PATTERN TRIGGER
        pt = self.pattern_trigger.analyze(session_state, line, timing)
        ptm = (pt.get("annotation", {}) or {}).get("meta", {}) if isinstance(pt, dict) else {}
        pattern_matches = ptm.get("pattern_matches", []) or []

        # BIO DECEPTION
        bd = self.bio_deception.analyze(session_state, line, timing)
        if isinstance(bd, dict):
            final_res.update(bd)

        # TIME-BASED TRIGGERS (low probability, safe)
        tb = self.time_triggers.analyze(session_state, line, timing)
        if tb.get("synth_response") is not None:
            final_res.update(tb)

        # Determine technique
        dec_meta = (bd.get("annotation", {}) or {}).get("meta", {}) if isinstance(bd, dict) else {}
        deception_chosen = dec_meta.get("technique")
        if deception_chosen:
            ftp_meta["technique"] = deception_chosen


        # Response
        synth = final_res.get("synth_response")
        actual = final_res.get("final_output")
        if not actual:
            actual = final_res.get("synth_response")
        if not actual:
            actual = "PENDING_LLM_RESPONSE"


        # LOG
        client_ip = self._get_client_ip(session_state, ftp_meta)
        entry = {
            "timestamp": time.time(),
            "client_ip": client_ip,
            "session_id": session_id,
            "command": line,
            "ftp_meta": ftp_meta,
            "pattern_matches": pattern_matches,
            "deception_chosen": deception_chosen,
            "response": actual,
        }

        try:
            with open(self._log_path_for_ip(client_ip), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except:
            pass

        return final_res


def _is_realistic_username(username: str) -> bool:
    if not username:
        return False
    u = username.strip()
    if len(u) < 3 or len(u) > 32:
        return False
    if not u[0].isalpha():
        return False
    if u.lower() in {"anonymous", "ftp", "test", "user"}:
        return False
    if u.isdigit():
        return False
    return True

def update_last_log_with_response(self, client_ip: str, session_id: str, command: str, response: str) -> None:
        
        ip = client_ip or "unknown"
        log_path = self._log_path_for_ip(ip)

        try:
            if not os.path.exists(log_path):
                return

            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()

            if not lines:
                return

            updated = False

            # Walk backwards to find the last matching entry
            for i in range(len(lines) - 1, -1, -1):
                line = lines[i].strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue

                if obj.get("session_id") == session_id and obj.get("command") == command:
                    obj["response"] = response
                    lines[i] = json.dumps(obj, ensure_ascii=False) + "\n"
                    updated = True
                    break

            if not updated:
                return

            with open(log_path, "w", encoding="utf-8") as f:
                f.writelines(lines)

        except Exception as e:
            logging.error(f"[DeceptionEngine] Failed to backfill log response: {e}")

