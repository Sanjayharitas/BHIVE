import os
import json
import threading
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional


class SessionManager:
    """
    One session per IP (stable session_id), one NDJSON log file per IP.
    - Tracks last_seen (numeric) for accurate idle/timing
    - Flags timed_out=True after inactivity threshold (but keeps same session_id)
    - Keeps short-term recent events for timing/revisit features
    """

    def __init__(self, logs_dir: str = "logs", inactivity_seconds: int = 300):
        self.logs_dir = logs_dir
        os.makedirs(self.logs_dir, exist_ok=True)
        self.inactivity = timedelta(seconds=inactivity_seconds)
        self._lock = threading.Lock()
        # ip -> state
        self._state: Dict[str, Dict[str, Any]] = {}
        self.sessions = {} 

    # ---------- internal helpers ----------
    def new_session(self, ip="0.0.0.0"):
        """
        Compatibility shim for Utils.
        Generates a simple random session ID and registers it if needed.
        """
        import secrets, time
        sid = f"sess_{int(time.time())}_{secrets.token_hex(4)}"
        self.sessions[sid] = {"ip": ip, "created": time.time()}
        return sid


    def _ip_filepath(self, ip: str) -> str:
        # one file per IP
        safe_ip = ip.replace("/", "_")
        return os.path.join(self.logs_dir, f"{safe_ip}.jsonl")

    def _ensure_session(self, ip: str) -> Dict[str, Any]:
        st = self._state.get(ip)
        if st is not None:
            return st
        now = datetime.now(timezone.utc).timestamp()
        state = {
            "session_id": uuid.uuid4().hex,
            "filepath": self._ip_filepath(ip),
            "last_seen": now,             # numeric (seconds)
            "timed_out": False,
            "_recent": [],                # short-term memory: [{timestamp: float, path: str}]
        }
        self._state[ip] = state
        # ensure file exists
        open(state["filepath"], "a", encoding="utf-8").close()
        return state

    # ---------- public API ----------

    def ensure_session(self, ip: str) -> Dict[str, Any]:
        """Create or get session state for IP without touching last_seen."""
        with self._lock:
            return self._ensure_session(ip)

    def peek_idle_ms(self, ip: str) -> int:
        """Return milliseconds since last_seen WITHOUT updating it."""
        with self._lock:
            st = self._ensure_session(ip)
            now = datetime.now(timezone.utc).timestamp()
            return int((now - st["last_seen"]) * 1000)

    def set_timeout_if_inactive(self, ip: str) -> bool:
        """Set timed_out=True if inactivity exceeded, returns the flag."""
        with self._lock:
            st = self._ensure_session(ip)
            now = datetime.now(timezone.utc)
            last = datetime.fromtimestamp(st["last_seen"], tz=timezone.utc)
            if now - last > self.inactivity:
                st["timed_out"] = True
            return bool(st["timed_out"])

    def reset_timeout(self, ip: str) -> None:
        """Clear timeout flag (e.g., after showing timeout page)."""
        with self._lock:
            st = self._ensure_session(ip)
            st["timed_out"] = False

    def mark_activity(self, ip: str) -> None:
        """Update last_seen to now and clear timed_out."""
        with self._lock:
            st = self._ensure_session(ip)
            st["last_seen"] = datetime.now(timezone.utc).timestamp()
            st["timed_out"] = False

    def current_session_id(self, ip: str) -> str:
        with self._lock:
            st = self._ensure_session(ip)
            return st["session_id"]

    def log_event(
        self,
        ip: str,
        client_request: Dict[str, Any],
        response_text: str,
        deception_tech_used: Optional[str] = None,
        human_detection: Optional[bool] = None,
        human_detection_score: Optional[float] = None,
        reason: Optional[str] = None,
        pattern_match: Optional[List[str]] = None,
        forward_to_llm: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Append an NDJSON entry to the IP file and update recent memory + last_seen.
        NOTE: This marks activity AFTER writing, so timing for next request is accurate.
        """
        with self._lock:
            st = self._ensure_session(ip)
            cmd = (client_request or {}).get("command") or (client_request or {}).get("path")

            entry = {
                # core identifiers
                "ip": ip,
                "session_id": st["session_id"],
                "timestamp": datetime.now(timezone.utc).isoformat(),

                # commands issued
                "command": cmd,

                # human detection
                "human_detection_score": human_detection_score,
                "human_detection_reason": reason,

                # patterns + deception
                "pattern_match": pattern_match or [],
                "deception_tech": deception_tech_used,

                # LLM / engine side
                "llm_response": response_text,
                "forward_to_llm": forward_to_llm,
            }


            # write NDJSON line
            with open(st["filepath"], "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

            # update recent short-term memory 
            try:
                st["_recent"].append({
                    "timestamp": datetime.now(timezone.utc).timestamp(),
                    "path": (client_request or {}).get("path", ""),
                })
                st["_recent"] = st["_recent"][-10:]
            except Exception:
                pass

            #  mark activity
            st["last_seen"] = datetime.now(timezone.utc).timestamp()
            st["timed_out"] = False

            return {"file": st["filepath"], "session_id": st["session_id"], "entry": entry}

    def get_recent_events(self, ip_or_sid: str) -> List[Dict[str, Any]]:
        """Return last few events for an IP or by session_id match."""
        with self._lock:
            for ip, st in self._state.items():
                if ip == ip_or_sid or st.get("session_id") == ip_or_sid:
                    return st.get("_recent", [])
        return []
