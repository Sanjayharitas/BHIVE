
import json
import os
import re
import traceback
import importlib
from abc import abstractmethod
from datetime import datetime
import requests
import time


class Utils:


    def __init__(self, download_urls: bool = False):
        # Environment variables
        self.__llm_addr = os.environ.get("LLM_HANDLER")
        credential_path = os.environ.get("CREDENTIALS_FILE")

        if self.__llm_addr is None or credential_path is None:
            raise ValueError("LLM_HANDLER or CREDENTIALS_FILE not specified!")

        # Read credentials
        if credential_path == "*":
            self.__credentials = "*"
        else:
            self.__credentials = self.__read_creds(credential_path)

        # Verify that handlers are available
        self.__check_available(self.__llm_addr, "LLM Handler")

        # Track IP → session IDs
        self.__ids = {}
        # Track last input timestamp & request index per session
        self.__last_input_ts = {}
        self.__req_index = {}

        # Regex helpers
        self.__url_regex = re.compile(
            r"(?:http[s]?://)?(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{2,256}\.[a-z]{2,6}\b(?:[-a-zA-Z0-9@:%_\+.~#?&//=]*)"
        )
        self.__ip_regex = re.compile(r"^((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\.(?!$)|$)){4}$")

    # ------------------------------ INITIALIZATION HELPERS ------------------------------

    def __read_creds(self, path: str) -> dict:
        """Reads a JSON credential file."""
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Provided credentials path was: {path}")
        with open(path, mode="r", encoding="utf-8") as f:
            return json.load(f)

    def __check_available(self, address, name):
        """Check if a service (LLM) is ready."""
        try:
            res = requests.get(f"{address}/is_ready", timeout=10)
            res = res.json()
            if not res.get("ready", False):
                raise RuntimeError(f"{name} is not ready! Response:\n{res}")
        except Exception as e:
            print(f"Error checking {name}: {e}")
            raise

    
    # ------------------------------ SESSION MANAGEMENT ------------------------------

    def get_id(self, ip_addr: str, protocol: str) -> str:
        """Get or request a session ID for a given IP."""
        if ip_addr in self.__ids:
            return self.__ids[ip_addr]
        session_id = self.get_session_id(protocol)
        self.__ids[ip_addr] = session_id
        return session_id


    # ------------------------------ DECEPTION + LLM ------------------------------

    def _get_deception_engine(self):
        """Lazy-load the deception engine."""
        if hasattr(self, "_deception_engine_instance"):
            return self._deception_engine_instance
        try:
            mod = importlib.import_module("deception_engine.engine")
            DE = getattr(mod, "DeceptionEngine", None)
            if DE:
                self._deception_engine_instance = DE()
                return self._deception_engine_instance
        except Exception:
            return None
        return None

    def get_llm_response(self, user_in: str, protocol: str, session_id: str, username: str = "anon") -> str:
        """
        Pass input through deception engine and/or LLM.
        Returns plain text response.
        """
        context = {"protocol": protocol, "input": user_in, "session_id": session_id, "username": username}

        # 1) Try deception engine
        engine = self._get_deception_engine()
        decision = None
        try:
            if engine:
                last_ts = self.__last_input_ts.get(session_id)
                now_ts = time.time()
                delta_ms = int((now_ts - last_ts)*1000) if last_ts else 0
                self.__last_input_ts[session_id] = now_ts
                meta = getattr(self, "_last_request_meta", {}) if hasattr(self, "_last_request_meta") else {}
                idx = self.__req_index.get(session_id, 0) + 1
                self.__req_index[session_id] = idx
                if isinstance(meta, dict):
                    meta.setdefault("request_index", idx)
                timing = {"since_last_input_ms": delta_ms}
                decision = engine.analyze({"session_id": session_id, "http_meta": meta}, user_in, timing)
                # SLEEP based on timing trigger
                try:
                    _meta = (decision or {}).get("annotation",{}).get("meta",{}) if isinstance(decision, dict) else {}
                    _sm = int(_meta.get("sleep_ms", 0) or 0)
                    if _sm>0:
                        time.sleep(_sm/1000.0)
                except Exception:
                    pass
        except Exception as e:
            self.log(f"[DECEPTION-ENGINE-ERROR] {e}", "ERROR")
            decision = None

        # Inject human score into Flask 
        try:
            from flask import g as _g
            meta = (decision or {}).get('annotation',{}).get('meta',{}) if isinstance(decision, dict) else {}
            if 'human_score' in meta:
                _g.human_detection = bool(meta.get('human_score',0) >= 50)
                _g.human_detection_score = float(meta.get('human_score',0))
                _g.human_reason = '; '.join(meta.get('human_reasons', []))
        except Exception:
            pass

        # 2) If deception engine produces synthetic output
        if isinstance(decision, dict):
            synth = decision.get("synth_response")
            if synth and not decision.get("forward_to_llm", True):
                try:
                    meta = decision.get('annotation',{}).get('meta',{}) if isinstance(decision, dict) else {}
                    sm = int(meta.get('sleep_ms', 0) or 0)
                    if sm>0:
                        time.sleep(sm/1000.0)
                except Exception:
                    pass
                return str(synth)

        # 3) Forward to LLM handler
        
        payload = {"protocol": protocol, "input": user_in, "session_id": session_id, "username": username}
        try:
            r = requests.post(f"{self.__llm_addr}/get_response", json=payload, timeout=25)
            if r.status_code >= 400:
                return  f"<html><body><h1>Service temporarily degraded</h1><p>The site is experiencing heavy load. Please try again later.</p></body></html>"
            try:
                j = r.json()
                return j.get("response") or j.get("reply") or json.dumps(j)
            except Exception:
                return r.text
        except Exception as e:
            self.log(f"[LLM-CALL-ERROR] {e}", "ERROR")
            return f"<html><body><h1>Service temporarily degraded</h1><p>The site is experiencing heavy load. Please try again later.</p></body></html>"


    # ------------------------------ CREDENTIAL CHECKS ------------------------------

    def check_username(self, username) -> bool:
        """Check if a username is valid."""
        if self.__credentials == "*":
            return True
        return username in self.__credentials

    def check_pw(self, pw) -> bool:
        """Check if a password is valid."""
        if self.__credentials == "*":
            return True
        return pw in self.__credentials.values()

    # ------------------------------ ABSTRACT METHODS ------------------------------

    @abstractmethod
    def bind_service(self):
        """To be implemented by subclasses."""
        pass

    @abstractmethod
    def handle_connections(self):
        """To be implemented by subclasses."""
        pass

    # ------------------------------ UTILITIES ------------------------------

    @property
    def llm_addr(self) -> str:
        """Expose LLM handler address to subclasses."""
        return self.__llm_addr
