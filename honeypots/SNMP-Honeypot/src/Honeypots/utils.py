import os
import json
import time
import requests
from abc import ABC, abstractmethod
from session_logger import SessionManager

class Utils(ABC):
    """
    Responsibilities:
    - Manage per-IP session IDs via SessionManager
    - Forward input to the LLM handler HTTP service
    """

    def __init__(self, download_urls: bool = False):
        self.__download_urls = download_urls
        # Address of the llm-handler service (container)
        self.__llm_addr = os.getenv("LLM_HANDLER", "http://llm-handler:8000")
        
        # Simple per-IP session manager.
        self._session_mgr = SessionManager(
            logs_dir="/logs/snmp", 
            inactivity_seconds=300,
        )
        self.__ids = {}

    def log(self, content: str, event_type: str = "INFO") -> None:
        print(f"[{event_type}] {content}")

    def session_log(self, session_id: str, content: str, event_type: str, protocol: str, ip: str):
        """Print logs to stdout for immediate visibility."""
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        safe_content = content.replace("\r", "").replace("\n", "\\n")
        if len(safe_content) > 100:
            safe_content = safe_content[:97] + "..."
        print(f"{timestamp} | {protocol.upper()} | {ip} | {event_type} | {safe_content}")

    def get_id(self, ip_addr: str, protocol: str) -> str:
        if ip_addr in self.__ids:
            return self.__ids[ip_addr]
        session_id = self._session_mgr.new_session(ip=ip_addr)
        self.__ids[ip_addr] = session_id
        return session_id

    def get_llm_response(self, user_in: str, protocol: str, session_id: str, username: str = "anon", client_ip: str | None = None, timing: dict | None = None) -> str:
        """Forward request to the LLM handler."""
        payload = {
            "protocol": protocol,
            "input": user_in,
            "session_id": session_id,
            "username": username,
        }
        if client_ip: payload["client_ip"] = client_ip
        if timing: payload["timing"] = timing

        try:
            r = requests.post(f"{self.__llm_addr}/get_response", json=payload, timeout=15)
            if r.status_code >= 400:
                return f"500 Internal Error: {r.status_code}"
            
            try:
                j = r.json()
                # 1. Prefer explicit "response" key
                if isinstance(j, dict):
                    if "response" in j: return j["response"]
                    if "output" in j: return j["output"]
                    return json.dumps(j)
                return str(j)
            except:
                return r.text
        except Exception as e:
            self.log(f"[LLM-CALL-ERROR] {e}", "ERROR")
            return "451 Local Error"

    @abstractmethod
    def bind_service(self, *args, **kwargs):
        pass