
import os, time, requests
from datetime import datetime
from typing import Dict, Any, List, Optional

from .utils import _jsonl, empty_result
from .repeated_actions import RepeatedActions
from .sensitive_probe import SensitiveProbe
from .time_based_triggers import TimeBasedTriggers
from .human_detection import HumanDetection
from .pattern_trigger import PatternTrigger
from .bio_deception import BioDeception


class DeceptionEngine:
    

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        cfg = config or {}

        
        time_inject_p = float(os.getenv("TIME_INJECT_P", cfg.get("time_inject_p", 0.2)))

        self.modules = [
            TimeBasedTriggers(error_rate=time_inject_p),  
            PatternTrigger(),
            BioDeception(), 
            HumanDetection(),
        ]
        self.log_dir = os.getenv("DECEPTION_LOG_DIR", "logs")

    # ------------------------------------------------------------------
    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        outs: List[Dict[str, Any]] = []


        for m in self.modules:
            try:
                result = m.analyze(session_state, input_line, timing)
                if isinstance(result, dict):
                    outs.append(result)
                else:
                    outs.append({"action": "none", "annotation": {}, "log_event": None})
            except Exception as e:
                outs.append({
                    "action": "none",
                    "annotation": {"error": f"{m.__class__.__name__}: {e}"},
                    "log_event": {
                        "type": "ENGINE-ERROR",
                        "detail": f"Module {m.__class__.__name__} crashed: {e}",
                    },
                    "priority": 0
                })

 
        try:
            for out in outs:
                if not isinstance(out, dict):
                    continue
                log_ev = out.get("log_event")
                if log_ev:
                    sid = session_state.get("session_id") if isinstance(session_state, dict) else None
                    protocol = session_state.get("protocol", "http") if isinstance(session_state, dict) else "http"
                    self._post_log_event(sid, log_ev, session_state or {}, protocol=protocol)
        except Exception:
            pass


        high = [
            o for o in outs
            if isinstance(o, dict)
            and o.get("action") == "synthesize"
            and o.get("priority", 0) >= 90
        ]

        if high:
            decision = sorted(high, key=lambda x: x.get("priority", 0), reverse=True)[0]
        else:
            tags, meta = [], {}
            for o in outs:
                if not isinstance(o, dict):
                    continue
                ann = o.get("annotation") or {}
                tags.extend(ann.get("tags", []))
                meta.update(ann.get("meta", {}))

            annotation = {"tags": list(dict.fromkeys(tags)), "meta": meta} if (tags or meta) else None
            decision = {
                "action": "annotate" if annotation else "pass",
                "synth_response": None,
                "forward_to_llm": True,
                "annotation": annotation,
                "log_event": {"type": "INFO", "detail": "Forwarded to LLM", "confidence": 1.0},
                "priority": 0,
            }

        try:
            sid = session_state.get("session_id", "unknown")
            path = os.path.join(self.log_dir, f"{sid}.jsonl")
            entry = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                "session_id": sid,
                "input_line": input_line,
                "final_action": decision.get("action"),
                "forward_to_llm": decision.get("forward_to_llm"),
                "annotation": decision.get("annotation"),
            }
            _jsonl(path, entry)
        except Exception:
            pass

        return decision

    def _post_log_event(self, session_id: str, log_event: dict, session_state: dict, protocol: str = "http") -> bool:
        try:
            log_addr = os.environ.get("LOG_HANDLER")
            if not log_addr:
                return False
            ip = ""
            try:
                ip = ((session_state.get("http_meta") or {}).get("client_ip")
                      or session_state.get("ip") or "")
            except Exception:
                ip = ""

            payload = {
                "session_id": session_id or (session_state.get("session_id") or ""),
                "log_type": log_event.get("type", "INFO"),
                "timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
                "protocol": protocol,
                "content": log_event.get("detail") or str(log_event),
                "ip": ip,
            }
            requests.post(f"{log_addr}/log", json=payload, timeout=3)
            return True
        except Exception:
            return False
