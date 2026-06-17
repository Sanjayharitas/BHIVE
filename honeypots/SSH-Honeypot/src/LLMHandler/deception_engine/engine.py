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

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs/ssh")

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

        protocol = (session_state.get("protocol") or "ssh").lower()
        if protocol != "ssh":
            return empty_result()

        ssh_meta = session_state.setdefault("ssh_meta", {})
        session_id = session_state.get("session_id", "unknown")
        
        line = (input_line or "").strip()
        if line == "" or line == "[__CONNECT__]":
            return empty_result()


        final_res = empty_result()
        pattern_matches = []
        deception_chosen = None

        try:
            # 1. Update History FIRST (so Revisit detection sees the current command)
            self._update_command_state(ssh_meta, line, time.time())

            # 2. Human Detection
            hd = self.human_detector.analyze(session_state, line, timing)
            if isinstance(hd, dict):
                hd_meta = (hd.get("annotation", {}) or {}).get("meta", {})
                ssh_meta["human_score"] = hd_meta.get("human_score", ssh_meta.get("human_score", 50.0))
                ssh_meta["human_reasons"] = hd_meta.get("human_reasons", [])

            # 3. Pattern Trigger
            pt = self.pattern_trigger.analyze(session_state, line, timing)
            if isinstance(pt, dict):
                pt_meta = (pt.get("annotation", {}) or {}).get("meta", {})
                pattern_matches = pt_meta.get("pattern_matches", []) or []

            # 4. BioDeception
            bd = self.bio_deception.analyze(session_state, line, timing)
            if isinstance(bd, dict):
                final_res.update(bd)
                dec_meta = (bd.get("annotation", {}) or {}).get("meta", {})
                deception_chosen = dec_meta.get("technique")

            # 5. Time Triggers
            tb = self.time_triggers.analyze(session_state, line, timing)
            if isinstance(tb, dict) and tb.get("synth_response") is not None:
                final_res.update(tb)


            self._update_timing_stats(ssh_meta, timing)

        except Exception as e:
            logging.error(f"[DeceptionEngine] Analysis CRASHED for command '{line}': {e}")
        
        # --- LOGGING BLOCK ---
        synth = final_res.get("synth_response")
        actual = final_res.get("final_output")
        
        log_response_text = str(actual or synth or "PENDING_LLM_RESPONSE")

        client_ip = self._get_client_ip(session_state)
        entry = {
            "timestamp": time.time(),
            "client_ip": client_ip,
            "session_id": session_id,
            "command": line,
            "ssh_meta": ssh_meta,
            "pattern_matches": pattern_matches,
            "deception_chosen": deception_chosen,
            "response": log_response_text,
        }

        try:
            log_path = self._log_path_for_ip(client_ip)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except Exception as e:
            logging.error(f"[DeceptionEngine] LOG WRITE FAILED for {client_ip}: {e}")

        return final_res

    def update_last_log_with_response(self, client_ip: str, session_id: str, command: str, response: str) -> None:
        ip = client_ip or "unknown"
        log_path = self._log_path_for_ip(ip)
        temp_path = log_path + ".tmp"
        search_cmd = (command or "").strip()

        try:
            if not os.path.exists(log_path): return
            with open(log_path, "r", encoding="utf-8") as f: lines = f.readlines()
            if not lines: return

            updated = False
            for i in range(len(lines) - 1, -1, -1):
                try: obj = json.loads(lines[i])
                except: continue

                if (obj.get("session_id") == session_id and 
                    obj.get("command", "").strip() == search_cmd and 
                    obj.get("response") == "PENDING_LLM_RESPONSE"):
                    
                    obj["response"] = response
                    lines[i] = json.dumps(obj, ensure_ascii=False) + "\n"
                    updated = True
                    break

            if updated:
                with open(temp_path, "w", encoding="utf-8") as f: f.writelines(lines)
                shutil.move(temp_path, log_path)
        except Exception as e:
            logging.error(f"[DeceptionEngine] Update log failed: {e}")
            if os.path.exists(temp_path): os.remove(temp_path)

    @staticmethod
    def _update_timing_stats(ssh_meta: Dict[str, Any], timing: Dict[str, Any]):
        ssh_meta["request_index"] = int(ssh_meta.get("request_index", 0)) + 1
        now = time.time()
        ssh_meta["last_ts"] = now

    @staticmethod
    def _update_command_state(ssh_meta: Dict[str, Any], line: str, ts: float):
        hist = ssh_meta.get("command_history")
        if not isinstance(hist, list): hist = []
        hist.append(line.strip())
        if len(hist) > 50: hist = hist[-50:]
        ssh_meta["command_history"] = hist

    @staticmethod
    def _get_client_ip(session_state: Dict[str, Any]) -> str:
        return session_state.get("ip") or "unknown"

    @staticmethod
    def _log_path_for_ip(ip: str) -> str:
        os.makedirs(LOG_DIR, exist_ok=True)
        safe_ip = ip.replace(":", "_").replace("/", "_")
        return os.path.join(LOG_DIR, f"{safe_ip}.log")