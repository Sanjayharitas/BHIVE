import json
import os
import time
import shutil
from typing import Dict, Any
import logging

from .time_based_triggers import TimeBasedTriggers
from .human_detection import HumanDetection
from .pattern_trigger import PatternTrigger
from .bio_deception import BioDeception
from .utils import empty_result

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs/snmp")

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

        protocol = (session_state.get("protocol") or "unknown").lower()

        if protocol not in ("snmp"): 
            return empty_result()

        meta_key = f"{protocol}_meta"
        proto_meta = session_state.setdefault(meta_key, {})
        session_id = session_state.get("session_id", "unknown")
        
        line = (input_line or "").strip()
        
        if line == "" and not input_line.endswith("CONNECT__"):
             return empty_result()

        self._update_timing_stats(proto_meta, timing)
        self._update_command_state(proto_meta, line, time.time())

        final_res = empty_result()

        # --- ANALYSIS PIPELINE ---
        
        # 1. Human Detection
        hd = self.human_detector.analyze(session_state, line, timing)
        hd_meta = (hd.get("annotation", {}) or {}).get("meta", {})
        proto_meta["human_score"] = hd_meta.get("human_score", proto_meta.get("human_score", 50.0))
        proto_meta["human_reasons"] = hd_meta.get("human_reasons", [])

        # 2. Pattern Trigger
        pt = self.pattern_trigger.analyze(session_state, line, timing)
        pt_meta = (pt.get("annotation", {}) or {}).get("meta", {})
        pattern_matches = pt_meta.get("pattern_matches", [])
        pattern_reason = pt_meta.get("reason")

        # 3. Bio Deception
        bd = self.bio_deception.analyze(session_state, line, timing)
        if isinstance(bd, dict): final_res.update(bd)

        # 4. Time Based Triggers
        tb = self.time_triggers.analyze(session_state, line, timing)
        if isinstance(tb, dict) and tb.get("synth_response") is not None:
            final_res.update(tb)

        dec_meta = (bd.get("annotation", {}) or {}).get("meta", {})
        deception_chosen = dec_meta.get("technique")

        synth = final_res.get("synth_response")
        actual = final_res.get("final_output")
        log_response_text = str(actual or synth or "PENDING_LLM_RESPONSE")

        client_ip = self._get_client_ip(session_state)
        
        entry = {
            "timestamp": time.time(),
            "client_ip": client_ip,
            "session_id": session_id,
            "protocol": protocol,
            "command": line,
            "meta": proto_meta,
            "pattern_matches": pattern_matches,
            "pattern_reason": pattern_reason,
            "deception_chosen": deception_chosen,
            "response": log_response_text,
        }

        try:
            log_path = self._log_path_for_ip(client_ip, protocol)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except Exception as e:
            logging.error(f"[DeceptionEngine] LOG WRITE FAILED for {client_ip}: {e}")

        return final_res

    def update_last_log_with_response(
        self,
        client_ip: str,
        session_id: str,
        protocol: str, 
        command: str,
        response: str,
    ) -> None:
        """
        Updates the log file. Matches primarily on Session ID + PENDING status.
        """
        ip = client_ip or "unknown"
        safe_proto = (protocol or "unknown").lower()
        
        log_path = self._log_path_for_ip(ip, safe_proto)
        temp_path = log_path + ".tmp"
        
        try:
            if not os.path.exists(log_path): return

            with open(log_path, "r", encoding="utf-8") as f:
                lines = f.readlines()

            if not lines: return

            updated = False
            # Walk backwards to find the entry
            for i in range(len(lines) - 1, -1, -1):
                try:
                    obj = json.loads(lines[i])
                except Exception:
                    continue

                if (
                    obj.get("session_id") == session_id
                    and obj.get("response") == "PENDING_LLM_RESPONSE"
                ):
                    
                    obj["response"] = response
                    lines[i] = json.dumps(obj, ensure_ascii=False) + "\n"
                    updated = True
                    break

            if updated:
                with open(temp_path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                shutil.move(temp_path, log_path)

        except Exception as e:
            logging.error(f"[DeceptionEngine] Log update failed: {e}")
            if os.path.exists(temp_path):
                os.remove(temp_path)

    @staticmethod
    def _update_timing_stats(meta: Dict[str, Any], timing: Dict[str, Any]):
        meta["request_index"] = int(meta.get("request_index", 0)) + 1
        now = time.time()
        meta["last_ts"] = now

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
    def _log_path_for_ip(ip: str, protocol: str = "unknown") -> str:
        proto_dir = os.path.join(LOG_DIR, protocol)
        os.makedirs(proto_dir, exist_ok=True)
        safe_ip = ip.replace(":", "_").replace("/", "_")
        return os.path.join(proto_dir, f"{safe_ip}.log")