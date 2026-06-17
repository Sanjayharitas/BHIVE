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

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs")

class DeceptionEngine:
    def __init__(self, time_error_rate: float | None = None):
        if time_error_rate is None:
            env_val = os.getenv("TIME_ERROR_RATE") or os.getenv("TIME_INJECT_P")
            try:
                time_error_rate = float(env_val) if env_val is not None else 0.01
            except Exception:
                time_error_rate = 0.01

        self.time_triggers = TimeBasedTriggers(time_error_rate)
        self.human_detector = HumanDetection()
        self.pattern_trigger = PatternTrigger()
        self.bio_deception = BioDeception()

        logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")

    def analyze(self, session_state: dict, input_line: str, timing=None) -> dict:
        timing = timing or {}
        if not isinstance(session_state, dict):
            session_state = {}

        protocol = (session_state.get("protocol") or "telnet").lower()
        if protocol not in ("ssh", "telnet"):
            return empty_result()

        meta_key = f"{protocol}_meta"
        meta = session_state.setdefault(meta_key, {})
        session_id = session_state.get("session_id", "unknown")
        now = time.time()

        line = (input_line or "").strip()
        if line == "":
            return empty_result()
            
        if line in ("[__CONNECT__]", "__SSH_CONNECT__", "__TELNET_CONNECT__"):
            pass

        self._update_timing_stats(meta, timing)
        self._update_command_state(meta, line, now)

        final_res = empty_result()

        # 1. Human Detection
        hd = self.human_detector.analyze(session_state, line, timing)
        hd_meta = (hd.get("annotation", {}) or {}).get("meta", {}) if isinstance(hd, dict) else {}
        meta["human_score"] = hd_meta.get("human_score", meta.get("human_score", 50.0))
        meta["human_reasons"] = hd_meta.get("human_reasons", [])

        # 2. Pattern Trigger
        pt = self.pattern_trigger.analyze(session_state, line, timing)
        pt_meta = (pt.get("annotation", {}) or {}).get("meta", {}) if isinstance(pt, dict) else {}
        pattern_matches = pt_meta.get("pattern_matches", []) or []
        pattern_reason = pt_meta.get("reason")

        # 3. Bio Deception
        bd = self.bio_deception.analyze(session_state, line, timing)
        if isinstance(bd, dict):
            final_res.update(bd)

        # 4. Time Triggers
        tb = self.time_triggers.analyze(session_state, line, timing)
        if isinstance(tb, dict) and tb.get("synth_response") is not None:
            final_res.update(tb)

        # Extract Technique
        dec_meta = (bd.get("annotation", {}) or {}).get("meta", {}) if isinstance(bd, dict) else {}
        deception_chosen = dec_meta.get("technique")

        # Determine if we have a final response ALREADY (local synth)
        synth = final_res.get("synth_response")
        force_log = final_res.get("force_log_response") # Explicit override from bio
        actual = final_res.get("final_output")
        

        log_response_text = force_log or actual or synth or "PENDING_LLM_RESPONSE"

        client_ip = self._get_client_ip(session_state)
        entry = {
            "timestamp": time.time(),
            "client_ip": client_ip,
            "session_id": session_id,
            "command": line,
            f"{protocol}_meta": meta,
            "pattern_matches": pattern_matches,
            "pattern_reason": pattern_reason,
            "deception_chosen": deception_chosen,
            "response": log_response_text,
        }

        try:
            log_path = self._log_path_for_ip(client_ip)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except Exception as e:
            logging.error(f"[DeceptionEngine] FAILED TO WRITE LOG file {log_path}: {e}")

        return final_res

    # ------------------ HELPERS ------------------

    @staticmethod
    def _update_timing_stats(meta: Dict[str, Any], timing: Dict[str, Any]):
        meta["request_index"] = int(meta.get("request_index", 0)) + 1
        now = time.time()
        last_ts = meta.get("last_ts")
        meta["last_ts"] = now

        raw = timing.get("since_last_input_ms") if isinstance(timing, dict) else None
        if raw is not None:
            try: delay_ms = float(raw)
            except: delay_ms = None
        else:
            delay_ms = (now - last_ts) * 1000.0 if last_ts else None

        if delay_ms is None or delay_ms < 0: return

        meta["last_delay_ms"] = delay_ms
        avg_ms = meta.get("avg_intercommand_ms")
        if avg_ms is None: meta["avg_intercommand_ms"] = delay_ms
        else:
            try: prev = float(avg_ms)
            except: prev = delay_ms
            meta["avg_intercommand_ms"] = 0.7 * prev + 0.3 * delay_ms

        if delay_ms > 1000.0:
            meta["idle_gaps_over_1s"] = int(meta.get("idle_gaps_over_1s", 0)) + 1
        
        # Simple stats
        n = int(meta.get("inter_delay_count", 0)) + 1
        meta["inter_delay_count"] = n

    def update_last_log_with_response(self, client_ip: str, session_id: str, command: str, response: str) -> None:
        """
        Refined backfill: Reads all lines, updates the LAST matching 'PENDING' entry,
        and rewrites the file safely.
        """
        ip = client_ip or "unknown"
        log_path = self._log_path_for_ip(ip)

        try:
            if not os.path.exists(log_path): return
            
            # Read all lines
            with open(log_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            
            updated = False
            # Search backwards
            for i in range(len(lines) - 1, -1, -1):
                line = lines[i].strip()
                if not line: continue
                try:
                    obj = json.loads(line)
                    # Check match
                    if (obj.get("session_id") == session_id and 
                        obj.get("command") == command and 
                        obj.get("response") == "PENDING_LLM_RESPONSE"):
                        
                        obj["response"] = response
                        lines[i] = json.dumps(obj) + "\n"
                        updated = True
                        break # Only update the most recent one
                except: continue

            if updated:
                with open(log_path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                    
        except Exception as e:
            logging.error(f"[DeceptionEngine] Backfill failed: {e}")

    @staticmethod
    def _update_command_state(meta: Dict[str, Any], line: str, ts: float):
        hist = meta.get("command_history")
        if not isinstance(hist, list): hist = []
        hist.append(line.strip())
        if len(hist) > 50: hist = hist[-50:]
        meta["command_history"] = hist

    @staticmethod
    def _get_client_ip(session_state: Dict[str, Any]) -> str:
        return session_state.get("ip") or "unknown"

    @staticmethod
    def _log_path_for_ip(ip: str) -> str:
        os.makedirs(LOG_DIR, exist_ok=True)
        safe_ip = ip.replace(":", "_").replace("/", "_")
        return os.path.join(LOG_DIR, f"{safe_ip}.log")