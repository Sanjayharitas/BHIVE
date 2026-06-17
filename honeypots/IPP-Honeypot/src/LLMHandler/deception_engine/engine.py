import json
import os
import time
import shutil
import logging
from typing import Dict, Any

from .time_based_triggers import TimeBasedTriggers
from .human_detection import HumanDetection
from .pattern_trigger import PatternTrigger
from .bio_deception import BioDeception
from .utils import empty_result

LOG_DIR = os.getenv("DECEPTION_LOG_DIR", "/logs")

class DeceptionEngine:
    def __init__(self, time_error_rate: float = 0.01):
        self.time_triggers = TimeBasedTriggers(time_error_rate)
        self.human_detector = HumanDetection()
        self.pattern_trigger = PatternTrigger()
        self.bio_deception = BioDeception()
        logging.basicConfig(level=logging.INFO)

    def analyze(self, session_state: dict, input_line: str, timing=None) -> dict:
        timing = timing or {}
        if not isinstance(session_state, dict): session_state = {}
        
        protocol = (session_state.get("protocol") or "unknown").lower()
        if protocol not in ("ssh", "telnet", "ipp"): return empty_result()

        meta_key = f"{protocol}_meta"
        proto_meta = session_state.setdefault(meta_key, {})
        session_id = session_state.get("session_id", "unknown")
        line = (input_line or "").strip()

        if line:
            self._update_timing_stats(proto_meta, timing)
            self._update_command_state(proto_meta, line, time.time())

        final_res = empty_result()

        # Pipeline
        hd = self.human_detector.analyze(session_state, line, timing)
        proto_meta.update((hd.get("annotation") or {}).get("meta", {}))

        pt = self.pattern_trigger.analyze(session_state, line, timing)
        
        bd = self.bio_deception.analyze(session_state, line, timing)
        if isinstance(bd, dict): final_res.update(bd)

        tb = self.time_triggers.analyze(session_state, line, timing)
        if isinstance(tb, dict) and tb.get("synth_response"): final_res.update(tb)

        # Log Initial Entry
        client_ip = self._get_client_ip(session_state)
        entry = {
            "timestamp": time.time(),
            "client_ip": client_ip,
            "session_id": session_id,
            "protocol": protocol,
            "command": line,
            "meta": proto_meta,
            "pattern_matches": (pt.get("annotation") or {}).get("meta", {}).get("pattern_matches", []),
            "deception_chosen": (bd.get("annotation") or {}).get("meta", {}).get("technique"),
            "response": str(final_res.get("synth_response") or "PENDING_LLM_RESPONSE")
        }

        try:
            log_path = self._log_path_for_ip(client_ip, protocol)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except Exception as e:
            print(f"[Engine] Log Write Error: {e}")

        return final_res

    def update_last_log_with_response(self, client_ip, session_id, protocol, command, response):
        """Backfills the log file. Includes Retry Logic."""
        ip = client_ip or "unknown"
        proto = (protocol or "unknown").lower()
        log_path = self._log_path_for_ip(ip, proto)
        temp_path = log_path + ".tmp"
        
        search_cmd = (command or "").strip()
        
        # Retry up to 3 times for file locks
        for attempt in range(3):
            try:
                if not os.path.exists(log_path): return

                with open(log_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()

                updated = False
                # Walk backwards
                for i in range(len(lines) - 1, -1, -1):
                    try:
                        obj = json.loads(lines[i])
                    except: continue

                    if (
                        obj.get("session_id") == session_id
                        and obj.get("response") == "PENDING_LLM_RESPONSE"
                    ):
                        # Loose match on command (handles JSON spacing differences)
                        
                        logged_cmd = obj.get("command", "").strip()
                        
                        if logged_cmd == search_cmd or "IPP_CMD" in search_cmd:
                            obj["response"] = response
                            lines[i] = json.dumps(obj) + "\n"
                            updated = True
                            break
                
                if updated:
                    with open(temp_path, "w", encoding="utf-8") as f:
                        f.writelines(lines)
                    shutil.move(temp_path, log_path)
                    return 

            except Exception as e:
                print(f"[Engine] Update Attempt {attempt+1} Failed: {e}")
                time.sleep(0.1)
                
            if os.path.exists(temp_path): os.remove(temp_path)

    @staticmethod
    def _update_timing_stats(meta, timing):
        meta["request_index"] = int(meta.get("request_index", 0)) + 1
        meta["last_ts"] = time.time()

    @staticmethod
    def _update_command_state(meta, line, ts):
        hist = meta.get("command_history", [])
        hist.append(line[:100]) # Store first 100 chars to avoid huge JSON logs
        meta["command_history"] = hist[-50:]

    @staticmethod
    def _get_client_ip(session_state): return session_state.get("ip") or "unknown"

    @staticmethod
    def _log_path_for_ip(ip, protocol):
        d = os.path.join(LOG_DIR, protocol)
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, f"{ip.replace(':', '_').replace('/', '_')}.log")