import os
import json
import time
import requests
from abc import ABC, abstractmethod

# Assumes session_logger is in the same directory or python path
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
        self.__llm_addr = os.getenv("LLM_HANDLER", "http://llm-handler-2:8000")

        # Simple per-IP session manager.
        self._session_mgr = SessionManager(
            logs_dir="/logs",
            inactivity_seconds=300,
        )

        # ip -> session_id
        self.__ids = {}

        # Credentials (optional, if you ever want to enforce them)
        creds_file = os.getenv("CREDENTIALS_FILE", "*")
        if creds_file == "*":
            self.__credentials = "*"
        else:
            try:
                with open(creds_file, "r", encoding="utf-8") as f:
                    self.__credentials = json.load(f)
            except Exception:
                self.__credentials = "*"

    # ------------------------------ LOGGING ------------------------------

    def log(self, content: str, event_type: str = "INFO") -> None:
        """
        Simple diagnostic logging to stdout.
        """
        print(f"[{event_type}] {content}")


    def session_log(
        self,
        session_id: str,
        content: str,
        event_type: str,
        protocol: str,
        ip: str,
    ):

        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        # Sanitize content for display (replace newlines with escaped chars)
        safe_content = content.replace("\r", "").replace("\n", "\\n")
        if len(safe_content) > 100:
            safe_content = safe_content[:97] + "..."
            
        print(f"{timestamp} | {protocol.upper()} | {ip} | {event_type} | {safe_content}")

    # ------------------------------ SESSION MANAGEMENT ------------------------------

    def get_id(self, ip_addr: str, protocol: str) -> str:
        """
        Get or create a session ID for a given client IP.
        """
        if ip_addr in self.__ids:
            return self.__ids[ip_addr]
        
        # Use SessionManager to keep consistency
        session_id = self._session_mgr.new_session(ip=ip_addr)
        self.__ids[ip_addr] = session_id
        return session_id

    # ------------------------------ LLM CALL ------------------------------

    def get_llm_response(
        self,
        user_in: str,
        protocol: str,
        session_id: str,
        username: str = "anon",
        client_ip: str | None = None,
        timing: dict | None = None,
    ) -> str:
        
        payload: dict[str, object] = {
            "protocol": protocol,
            "input": user_in,
            "session_id": session_id,
            "username": username,
        }
        
        # Add client_ip if provided 
        if client_ip is not None:
            payload["client_ip"] = client_ip
            
        if timing is not None:
            payload["timing"] = timing

        try:
            # Send to the centralized LLM Handler
            r = requests.post(
                f"{self.__llm_addr}/get_response",
                json=payload,
                timeout=15,
            )
            
            if r.status_code >= 400:
                return f"[LLM-CALL-FAILED] {r.status_code} {r.reason}\n{r.text}"
            
            try:
                j = r.json()
                # Prefer "output", but fall back to other common keys.
                if isinstance(j, dict):
                    if "binary_b64" in j:
                        return json.dumps(j)
                    if "output" in j:
                        return j["output"]
                    if "response" in j:
                        return j["response"]
                    if "reply" in j:
                        return j["reply"]
                    # Fall back to full JSON if no known key is present
                    return json.dumps(j)
                # Non-dict JSON: just stringify
                return str(j)
            except Exception:
                # If handler didn't return JSON, just return raw text
                return r.text
        except Exception as e:
            self.log(f"[LLM-CALL-ERROR] {e}", "ERROR")
            return f"[LLM-CALL-FAILED] {e}"

    # ------------------------------ CREDENTIALS ------------------------------

    def check_username(self, username: str) -> bool:
        if self.__credentials == "*":
            return True
        return username in self.__credentials

    def check_pw(self, pw: str) -> bool:
        if self.__credentials == "*":
            return True
        return pw in self.__credentials.values()

    # ------------------------------ ABSTRACTS ------------------------------

    @abstractmethod
    def bind_service(self, *args, **kwargs):
        pass

    @property
    def llm_addr(self) -> str:
        return self.__llm_addr