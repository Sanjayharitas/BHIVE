import os
import json
import time
import requests
from abc import ABC, abstractmethod
from datetime import datetime

from session_logger import SessionManager


class Utils(ABC):
    """
    Responsibilities:
    - Manage per-IP session IDs via SessionManager
    - Provide simple logging helpers
    - Forward input to the LLM handler HTTP service
    """

    def __init__(self, download_urls: bool = False):
        self.__download_urls = download_urls

        # Address of the llm-handler service (container)
        self.__llm_addr = os.getenv("LLM_HANDLER", "http://llm-handler-2:8001")

        # Simple in-process session manager (one session per IP)
        self._session_mgr = SessionManager(
            logs_dir="/logs/ftp",
            inactivity_seconds=300,
        )

        # ip -> session_id
        self.__ids: dict[str, str] = {}

        # per-session timing 
        self.__last_input_ts: dict[str, float] = {}
        self.__req_index: dict[str, int] = {}

        # Credential store 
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
        """Write simple system log to stdout and /logs/ftp/system.log"""
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        msg = f"{ts} | {event_type} | {content}"
        print(msg)
        try:
            os.makedirs("/logs/ftp", exist_ok=True)
            with open("/logs/ftp/system.log", "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        except Exception:
            # Never let logging kill the honeypot
            pass

    def session_log(
        self,
        session_id: str,
        content: str,
        event_type: str,
        protocol: str,
        ip: str,
    ) -> None:
        
        return

    # ------------------------------ SESSION MANAGEMENT ------------------------------

    def get_id(self, ip_addr: str, protocol: str) -> str:
        """
        Get or create a session ID for a given client IP.

        FTP honeypot call this to get a stable session_id that is then
        passed through to the LLM handler.
        """
        if ip_addr in self.__ids:
            return self.__ids[ip_addr]
        session_id = self.get_session_id(protocol)
        self.__ids[ip_addr] = session_id
        return session_id

    def get_session_id(self, protocol: str) -> str:
        """
        Generate a local session id via SessionManager.

        The SessionManager itself already handles per-IP log rotation etc.
        """
        return self._session_mgr.new_session(ip="0.0.0.0")

    # ------------------------------ LLM CALL ONLY ------------------------------

    def get_llm_response(
        self,
        user_in: str,
        protocol: str,
        session_id: str,
        username: str = "anon",
        client_ip: str | None = None,
    ) -> str:
        """
        Thin wrapper: forward the request to the LLM handler.
        """
        payload: dict[str, object] = {
            "protocol": protocol,
            "input": user_in,
            "session_id": session_id,
            "username": username,
        }
        if client_ip is not None:
            payload["client_ip"] = client_ip

        try:
            r = requests.post(
                f"{self.__llm_addr}/get_response",
                json=payload,
                timeout=15,
            )
            if r.status_code >= 400:
                # Log internally but NEVER expose to attacker
                self.log(f"[LLM ERROR] {r.status_code} {r.reason}", "ERROR")
                return "421 Service not available, please try again later."

            try:
                j = r.json()
                return j.get("response") or j.get("reply") or json.dumps(j)
            except Exception:
                # If handler didn't return JSON, just return raw text
                return r.text
        except Exception as e:
            self.log(f"[LLM-CALL-ERROR] {e}", "ERROR")
            return "421 Temporary failure in processing. Please try again."


    # ------------------------------ CREDENTIAL CHECKS ------------------------------

    def check_username(self, username: str) -> bool:
        """Check if a username is valid (Not enforced currently)"""
        if self.__credentials == "*":
            return True
        return username in self.__credentials

    def check_pw(self, pw: str) -> bool:
        """Check if a password is valid (Not enforced currently)"""
        if self.__credentials == "*":
            return True
        return pw in self.__credentials.values()

    # ------------------------------ ABSTRACT METHODS ------------------------------

    @abstractmethod
    def bind_service(self, *args, **kwargs):
        """Start listening on the appropriate port."""
        pass

    @abstractmethod
    def handle_connections(self, *args, **kwargs):
        """Optional helper for manual startup / debugging."""
        pass

    # ------------------------------ UTILITIES ------------------------------

    @property
    def llm_addr(self) -> str:
        """Expose LLM handler address to subclasses."""
        return self.__llm_addr
