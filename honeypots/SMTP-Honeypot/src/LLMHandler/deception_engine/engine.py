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

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs/smtp")

class DeceptionEngine:
    def __init__(self, time_error_rate: float | None = None):
        self.time_triggers = TimeBasedTriggers()
        self.human_detector = HumanDetection()
        self.pattern_trigger = PatternTrigger()
        self.bio_deception = BioDeception()
        logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")

    def analyze(self, session_state: dict, input_line: str, timing=None) -> dict:
        timing = timing or {}
        if not isinstance(session_state, dict):
            session_state = {}

        protocol = (session_state.get("protocol") or "unknown").lower()
        if protocol != "smtp":
            return empty_result()

        smtp_meta = session_state.setdefault("smtp_meta", {})
        session_id = session_state.get("session_id", "unknown")
        
        line = (input_line or "").strip()
        if not line: return empty_result()

        final_res = empty_result()
        pattern_matches = []
        deception_chosen = None

        try:
            self._update_command_state(smtp_meta, line)

            # 1. Human Detection
            hd = self.human_detector.analyze(session_state, line, timing)
            if isinstance(hd, dict):
                hd_meta = (hd.get("annotation", {}) or {}).get("meta", {})
                smtp_meta["human_score"] = hd_meta.get("human_score", smtp_meta.get("human_score", 0.0))
                smtp_meta["human_reasons"] = hd_meta.get("human_reasons", [])

            # 2. Pattern Trigger
            pt = self.pattern_trigger.analyze(session_state, line, timing)
            if isinstance(pt, dict):
                pt_meta = (pt.get("annotation", {}) or {}).get("meta", {})
                pattern_matches = pt_meta.get("pattern_matches", [])

            # 3. BioDeception
            bd = self.bio_deception.analyze(session_state, line, timing)
            if isinstance(bd, dict):
                final_res.update(bd)
                dec_meta = (bd.get("annotation", {}) or {}).get("meta", {})
                deception_chosen = dec_meta.get("technique")

        except Exception as e:
            logging.error(f"[Engine] Crash: {e}")

        # Initial Log Write 
        synth = final_res.get("synth_response")
        response_text = str(synth) if synth else "PENDING_LLM"
        
        entry = {
            "timestamp": time.time(),
            "client_ip": self._get_client_ip(session_state),
            "session_id": session_id,
            "command": line,
            "smtp_meta": smtp_meta,
            "pattern_matches": pattern_matches,
            "deception_chosen": deception_chosen,
            "response": response_text
        }

        self._write_log(entry)
        return final_res

    def update_last_log_with_response(self, client_ip: str, session_id: str, command: str, response: str) -> None:
        """
        Updates the specific log entry for this command with the final LLM response.
        """
        ip = client_ip or "unknown"
        safe_ip = ip.replace(":", "_").replace("/", "_")
        log_path = os.path.join(LOG_DIR, f"{safe_ip}.log")
        temp_path = log_path + ".tmp"
        
        search_cmd = (command or "").strip()

        try:
            if not os.path.exists(log_path): return

            with open(log_path, "r", encoding="utf-8") as f:
                lines = f.readlines()

            if not lines: return

            updated = False
            # Search backwards to find the most recent matching "PENDING" entry
            for i in range(len(lines) - 1, -1, -1):
                try:
                    obj = json.loads(lines[i])
                except:
                    continue

                if (obj.get("session_id") == session_id and 
                    obj.get("command", "").strip() == search_cmd and 
                    obj.get("response") == "PENDING_LLM"):
                    
                    obj["response"] = response
                    lines[i] = json.dumps(obj, ensure_ascii=False) + "\n"
                    updated = True
                    break

            if updated:
                
                with open(temp_path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                shutil.move(temp_path, log_path)

        except Exception as e:
            logging.error(f"[Engine] Update log failed: {e}")
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def _write_log(self, entry):
        try:
            ip = entry["client_ip"]
            safe_ip = ip.replace(":", "_").replace("/", "_")
            path = os.path.join(LOG_DIR, f"{safe_ip}.log")
            os.makedirs(LOG_DIR, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except: pass

    @staticmethod
    def _update_command_state(meta: Dict, line: str):
        hist = meta.get("command_history", [])
        hist.append(line)
        meta["command_history"] = hist[-50:]

    @staticmethod
    def _get_client_ip(session_state: Dict[str, Any]) -> str:
        return session_state.get("ip") or "unknown"