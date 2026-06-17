import base64
import os
import re
import json
import time
import logging
import requests
import unicodedata
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

from langchain_core.messages import HumanMessage
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_openai import ChatOpenAI
from langchain_ollama import ChatOllama

from deception_engine.engine import DeceptionEngine


class LLMHandler:
    def __init__(
        self,
        proto_prompts: Optional[Dict[str, str]] = None,
        model: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> None:

        logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")
        
        # --- Environment defaults ---
        env_provider = os.getenv("PROVIDER", "ollama").lower()
        env_model = os.getenv("MODEL", "llama3.1")
        base_url = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")
        openai_api_key = os.getenv("OPENAI_API_KEY", "")
        openrouter_api_key = os.getenv("OPENROUTER_API_KEY", "")

        # --- Provider selection ---
        self._provider = (provider or env_provider).lower()
        self._model = model or env_model
        self._proto_prompts = proto_prompts or {}

        # --- MAX_TOKENS CONSTRAINT ---
        self.max_tokens_constraint = 400 
        # -----------------------------

        if self._provider == "openai":
            self.__client = ChatOpenAI(
                model=self._model,
                api_key=openai_api_key,
                temperature=0.2,
                max_tokens=self.max_tokens_constraint
            )
        elif self._provider == "ollama":
            self.__client = ChatOllama(
                model=self._model,
                base_url=base_url,
                temperature=0.2,
                num_predict=self.max_tokens_constraint
            )
        elif self._provider == "openrouter":
            self.__client = None
            self.__openrouter_key = openrouter_api_key
            self.__openrouter_base = os.getenv(
                "OPENROUTER_API_BASE", "https://openrouter.ai/api/v1"
            )
        else:
            raise ValueError(f"Unknown LLM provider: {self._provider}")

        # --- Runtime state ---
        self.__session_states: Dict[str, Dict[str, Any]] = {}
        self.__deception = DeceptionEngine()
        self.__prompts_dir = "/app/prompts"
        self.__prompt_template = ChatPromptTemplate.from_messages(
            [
                ("system", "{system_prompt}"),
                MessagesPlaceholder(variable_name="messages"),
            ]
        )

    # -----------------------------------------------------------
    # Public helpers 
    # -----------------------------------------------------------

    def reset_session(self, session_id: str) -> bool:
        """Clear an existing session (call from a Flask route)."""
        if session_id and session_id in self.__session_states:
            del self.__session_states[session_id]
            logging.info(f"[LLMHandler] Session {session_id} cleared.")
            return True
        return False

    # -----------------------------------------------------------
    # Helper methods
    # -----------------------------------------------------------

    def __load_protocol_system_prompt(self, protocol: str) -> str:
        filename = self._proto_prompts.get(protocol.lower()) or f"{protocol.lower()}_prompt.txt"
        path = os.path.join(self.__prompts_dir, filename)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read().strip()
        except Exception:
            return "You are a harmless Linux shell emulator. Respond exactly like a bash terminal."

    # -----------------------------------------------------------
    # Core response handler
    # -----------------------------------------------------------

    def get_response(
        self,
        protocol: str,
        user_in: str,
        session_id: str,
        username: str,
        client_ip: Optional[str] = None,
        timing=None, 
    ) -> str:
        """
        Process input, run deception engine, and get LLM or fallback response.
        """

        # ------------ restore/create session ------------
        sess = self.__session_states.get(
            session_id,
            {
                "session_id": session_id,
                "username": username,
                "protocol": protocol,
                "start_time": datetime.now(timezone.utc).isoformat(),
                "last_input_time": None,
                "uptime_seconds": 0,
                "messages": [],
                "system_prompt": self.__load_protocol_system_prompt(protocol),
            },
        )
        if client_ip: sess["ip"] = client_ip
        if username and username != "unknown": sess["username"] = username

        # timing bookkeeping
        now_ts = datetime.now(timezone.utc).timestamp()
        if sess.get("last_input_time") is None:
            since_ms = 999999
        else:
            since_ms = int((now_ts - sess["last_input_time"]) * 1000)
        sess["last_input_time"] = now_ts

        # CWD tracking (SSH/Telnet)
        proto_lower = protocol.lower()
        if proto_lower in ("ssh", "telnet"):
            meta = sess.setdefault(f"{proto_lower}_meta", {})
            cwd = meta.get("cwd", "/home/user1")
            stripped = user_in.strip()
            if stripped.startswith("cd"):
                parts = stripped.split(maxsplit=1)
                arg = parts[1] if len(parts) > 1 else ""
                if not arg or arg == "~": new_cwd = "/home/user1"
                elif arg.startswith("/"): new_cwd = arg
                else: new_cwd = (cwd + "/" + arg) if not cwd.endswith("/") else (cwd + arg)
                
                segments = []
                for p in new_cwd.split("/"):
                    if p in ("", "."): continue
                    if p == "..": 
                        if segments: segments.pop()
                    else: segments.append(p)
                meta["cwd"] = "/" + "/".join(segments)

        # -------------- deception engine --------------
        analysis_meta = {"since_last_input_ms": since_ms}
        if isinstance(timing, dict): analysis_meta.update(timing)
            
        try:
            decision = self.__deception.analyze(sess, user_in, analysis_meta)
        except Exception as e:
            logging.error(f"[DeceptionEngine] analyze error: {e}")
            decision = None

        self.__session_states[session_id] = sess
        
        # --- Instruction Extraction: Get the LLM personality instruction ---
        deception_meta = (decision.get("annotation", {}) or {}).get("meta", {})
        deception_instruction = deception_meta.get("injected_instruction", "")


        # -------------- synthetic path --------------
        if isinstance(decision, dict) and decision.get("action") == "synthesize":
            raw_synth = decision.get("synth_response", "")
            # Ensure static response is a string
            if isinstance(raw_synth, dict):
                text = json.dumps(raw_synth)
            elif isinstance(raw_synth, str):
                text = raw_synth
            else:
                text = str(raw_synth)

            text = "\n".join(line.rstrip() for line in text.splitlines())
            text = re.sub(r"\n{2,}", "\n", text)

            binary_bytes = decision.get("synth_binary")
            if binary_bytes:
                return json.dumps({
                    "response": text.strip(),
                    "binary_b64": base64.b64encode(binary_bytes).decode('utf-8')
                })
            

            try:
                
                if proto_lower == "snmp":
                    text = self._sanitize_snmp_response(text)
            except Exception as e:
                 logging.error(f"[STATIC SANITIZER FAIL] {e}")
                 # Fallback to GenErr
                 return json.dumps({"varbinds": [], "error_status": 5})

            return text

        
        # ------------ LLM Prep ------------
        base_sys_prompt = sess.get("system_prompt") or self.__load_protocol_system_prompt(protocol)
        sys_prompt = base_sys_prompt
        

        if deception_instruction:
            sys_prompt = f"{base_sys_prompt} INSTRUCTION: {deception_instruction}"
            logging.info(f"Injecting Instruction: {deception_instruction}")


        if proto_lower in ("ssh", "telnet"):
            cwd = sess.get(f"{proto_lower}_meta", {}).get("cwd", "/home/user1")
            sys_prompt = sys_prompt.replace("{cwd}", cwd)

        # SNMP sends raw JSON 
        llm_input = user_in

        msgs = sess.get("messages", [])
        
  
        if proto_lower == "snmp":
            clean_msgs = []
            for m in msgs:
                # Keep ALL user messages and ALL assistant messages
                if m.get("role") in ("assistant", "ai", "user", "human"):
                     clean_msgs.append(m)
            msgs = clean_msgs
        # -----------------------------------------------------------------------------
        
        msgs.append({"role": "user", "content": llm_input})
        sess["messages"] = msgs

        # ------------ Provider Call ------------
        lc_messages = []
        for m in sess["messages"]:
            role = (m.get("role") or "").lower()
            if role in ("user", "human"): lc_messages.append(HumanMessage(m["content"]))
            # Langchain expects a specific format for assistant messages in the history
            elif role in ("assistant", "ai"): 
                # This ensures proper role assignment in LangChain for history
                lc_messages.append(HumanMessage(m["content"], role="assistant")) 
            else: 
                lc_messages.append(HumanMessage(m.get("content", "")))

        text = ""
        try:
            if self._provider == "openrouter":
                or_messages = [{"role": "system", "content": sys_prompt}]
                for m in sess["messages"]:
                    r = (m.get("role") or "").lower()
                    if r in ("user", "human"): or_messages.append({"role": "user", "content": m["content"]})
                    else: or_messages.append({"role": "assistant", "content": m["content"]})
                text = self._call_openrouter(or_messages, max_tokens=self.max_tokens_constraint)
            else:
                prompt = self.__prompt_template.invoke({"system_prompt": sys_prompt, "messages": lc_messages})
                response = self.__client.invoke(prompt) 
                text = response.content if hasattr(response, "content") else str(response)

        except Exception as e:
            logging.error(f"[LLM] Invoke Error: {e}")
            text = ""

        # Normalize Output
        if not isinstance(text, str):
            text = json.dumps(text) if isinstance(text, (dict, list)) else str(text)

        text = self._cleanup_output(text)

        # ------------ SANITIZER (Final Structural) ------------
        if proto_lower == "snmp":
            # Store the original text for fallback, if needed
            original_text = text

            try:
                # NOTE: NO INJECTION passed to sanitizer
                text = self._sanitize_snmp_response(text)
            except Exception:
                
                logging.error(f"[SANITY] Final SANITIZER FAIL. Using noSuchName fallback.")
                
                # Extract OID from the user input (the SNMP JSON request)
                target_oid = "1.3.6.1.2.1" 
                try:
                    req = json.loads(llm_input)
                    target_oid = req.get("varbinds", [{}])[0].get("oid", "1.3.6.1.2.1")
                except:
                    pass

                # Return noSuchName (Error Status 2) for the specific OID. 
                # This prevents the scanner from receiving an empty list/GenErr and stopping the walk.
                text = json.dumps({
                    "varbinds": [{"oid": target_oid, "type": 2, "value": "NoSuchName"}], 
                    "error_status": 2
                })
        # ------------------------------------------------------------------

        # Fallback for Shell
        elif not text.strip():
            if user_in.strip().startswith("ls"):
                text = "index.html  images/"

        # Store LLM response (this is the JSON string for SNMP)
        sess["messages"].append({"role": "assistant", "content": text})
        sess["messages"] = sess["messages"][-20:]
        self.__session_states[session_id] = sess

        try:
            if client_ip:
                self.__deception.update_last_log_with_response(
                    client_ip=client_ip,
                    session_id=session_id,
                    protocol=protocol,
                    command=user_in,
                    response=text,
                )
        except Exception as e:
            logging.warning(f"[DeceptionEngine] Log update failed: {e}")

        return text

    # -----------------------------------------------------------
    # Private Sanitization Method
    # -----------------------------------------------------------

    def _sanitize_snmp_response(self, text: str) -> str:
        """Processes LLM-generated response for SNMP compliance and structure."""
        
        # 1. ROBUST JSON EXTRACTION AND PARSING
        try:
            clean_text = text.replace("```json", "").replace("```", "").strip()
            
            start = clean_text.find("{")
            end = clean_text.rfind("}")
            if start != -1 and end != -1:
                json_str = clean_text[start : end + 1]
                
                json_str = re.sub(r'//.*?\n|/\*.*?\*/', '', json_str, flags=re.DOTALL)
                
                resp_dict = json.loads(json_str)
            else:
                raise ValueError("No valid JSON structure found.")
        except Exception as e:
            logging.error(f"[SANITY] JSON Parse Failure: {e}. Raw: {text[:50]}")
            # Re-raise to trigger the new fallback logic in get_response
            raise 


        valid_varbinds = []
        
        for vb in resp_dict.get("varbinds", []):
            oid = vb.get("oid")
            type_ = vb.get("type")
            
            # A. OID Validation: Skip invalid OIDs.
            if not isinstance(oid, str) or not re.match(r"^\d+(\.\d+)*$", oid):
                logging.warning(f"[SANITY] Filtering invalid OID: {oid}")
                continue 
            
            # B. Type Correction (sysObjectID MUST be Type 6)
            if oid == "1.3.6.1.2.1.1.2.0" and type_ != 6:
                logging.warning("[SANITY] Auto-correcting SysObjectID type.")
                vb["type"] = 6
                vb["value"] = "1.3.6.1.4.1.12345.1" 
            
            # C. NULL value fix (Avoids Wrong Type: NULL)
            if type_ == 5:
                logging.warning("[SANITY] Auto-correcting Type 5 (NULL) echo.")
                vb["type"] = 4 
                vb["value"] = "Restricted Access"
            
            # D. Ensure required keys exist
            if 'oid' in vb and 'type' in vb and 'value' in vb:
                valid_varbinds.append(vb)
            else:
                logging.warning(f"[SANITY] Filtering incomplete varbind: {vb}")
        
        resp_dict["varbinds"] = valid_varbinds
        
        # Re-serialize the filtered and corrected response
        return json.dumps(resp_dict)

    # -----------------------------------------------------------
    # Utility methods
    # -----------------------------------------------------------

    def _call_openrouter(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ) -> str:
        """Robust OpenRouter API call."""

        if not getattr(self, "_LLMHandler__openrouter_key", None):
            return ""

        url = f"{self._LLMHandler__openrouter_base.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._LLMHandler__openrouter_key}",
            "Content-Type": "application/json",
            "User-Agent": "OHRA-LLMHandler/1.1",
        }

        payload = {
            "model": self._model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": self.max_tokens_constraint, 
        }

        # Try up to 3 times
        for attempt in range(3):
            try:
                resp = requests.post(url, headers=headers, json=payload, timeout=60)
                if resp.status_code != 200 or not resp.text.strip():
                    time.sleep(1.5)
                    continue

                data = resp.json()
                content = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                )
                
                return str(content) if content is not None else ""

            except Exception:
                time.sleep(2)

        return ""

    def _cleanup_output(self, text: str) -> str:
        """Normalize LLM output to look like real shell output."""
        if not text:
            return ""
            
        try:
            text = unicodedata.normalize("NFKC", text)
            text = text.replace("\t", " ")
            text = re.sub(r"[^\x20-\x7E\n]", "", text)

            cleaned_lines = []
            for line in text.splitlines():
                line = line.rstrip()
                if re.search(r"\$\s*$", line):
                    cleaned_lines.append(line)
                    continue
                line = re.sub(r"^\s{2,}", "", line)
                cleaned_lines.append(line)

            text = "\n".join(cleaned_lines)
            text = re.sub(r"\n{2,}", "\n", text).strip()
            return text
        except Exception as e:
            logging.error(f"Error cleaning output: {e}")
            return text