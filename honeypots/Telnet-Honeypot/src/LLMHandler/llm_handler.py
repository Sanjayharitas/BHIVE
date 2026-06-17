"""
Stable LLMHandler with OpenRouter, OpenAI, and Ollama support.
Includes context persistence, system-prompt injection, retries, and fallback behavior.
"""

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
        # Setup logging once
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

        if self._provider == "openai":
            self.__client = ChatOpenAI(
                model=self._model,
                api_key=openai_api_key,
                temperature=0.2,
            )
        elif self._provider == "ollama":
            self.__client = ChatOllama(
                model=self._model,
                base_url=base_url,
                temperature=0.2,
            )
        elif self._provider == "openrouter":
            # call OpenRouter directly via REST (OpenAI-compatible schema)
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
    # Public helpers (for wrapper routes)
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
        timing=None, # <--- This argument receives the metrics from llm_wrapper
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

        # attach IP
        if client_ip:
            sess["ip"] = client_ip

        if username and username != "unknown":
            sess["username"] = username

        # timing bookkeeping
        now_ts = datetime.now(timezone.utc).timestamp()
        if sess.get("last_input_time") is None:
            since_ms = 999999
        else:
            since_ms = int((now_ts - sess["last_input_time"]) * 1000)
        sess["last_input_time"] = now_ts

        # ---------- SSH/Telnet-specific cwd tracking ----------
        proto_lower = protocol.lower()
        if proto_lower in ("ssh", "telnet"):
            meta_key = f"{proto_lower}_meta"
            meta = sess.setdefault(meta_key, {})
            cwd = meta.get("cwd", "/home/user1")
            stripped = user_in.strip()
            if stripped.startswith("cd"):
                parts = stripped.split(maxsplit=1)
                arg = parts[1] if len(parts) > 1 else ""
                if not arg or arg == "~":
                    new_cwd = "/home/user1"
                else:
                    if arg.startswith("/"):
                        new_cwd = arg
                    else:
                        if cwd.endswith("/"):
                            new_cwd = cwd + arg
                        else:
                            new_cwd = cwd + "/" + arg
                    # Normalize path
                    segments: List[str] = []
                    for p in new_cwd.split("/"):
                        if p in ("", "."):
                            continue
                        if p == "..":
                            if segments:
                                segments.pop()
                        else:
                            segments.append(p)
                    new_cwd = "/" + "/".join(segments)
                meta["cwd"] = new_cwd

        # -------------- deception engine --------------
        
        analysis_meta = {"since_last_input_ms": since_ms}
        
        if isinstance(timing, dict):
            # This passes the keystroke metrics to HumanDetection
            analysis_meta.update(timing)
            
        try:
            # Pass the merged metadata
            decision = self.__deception.analyze(sess, user_in, analysis_meta)
        except Exception as e:
            logging.error(f"[DeceptionEngine] analyze error: {e}")
            decision = None

        self.__session_states[session_id] = sess

        # -------------- synthetic path --------------
        
        if isinstance(decision, dict) and decision.get("action") == "synthesize":
            # SAFELY extract string
            raw_synth = decision.get("synth_response", "")
            if isinstance(raw_synth, dict):
                text = json.dumps(raw_synth)
            else:
                text = str(raw_synth)
                
            text = "\n".join(line.rstrip() for line in text.splitlines())
            text = re.sub(r"\n{2,}", "\n", text)

            # --- BINARY FILE DOWNLOAD LOGIC ---
            # If BioDeception attached a file, encode it so it survives HTTP
            binary_bytes = decision.get("synth_binary")
            if binary_bytes:
                return json.dumps({
                    "response": text.strip(),
                    "binary_b64": base64.b64encode(binary_bytes).decode('utf-8')
                })
            # ----------------------------------
            
            # Update system prompt if changed by decision
            sess["system_prompt"] = (
                sess.get("system_prompt")
                or self.__load_protocol_system_prompt(protocol)
            )
            self.__session_states[session_id] = sess
            return text

        # --------- system prompt prep ----------
        base_sys_prompt = sess.get("system_prompt") or self.__load_protocol_system_prompt(protocol)
        sys_prompt = base_sys_prompt

        # Inject CWD into prompt if placeholder exists
        if proto_lower in ("ssh", "telnet"):
            meta_key = f"{proto_lower}_meta"
            meta = sess.get(meta_key, {}) or {}
            cwd = meta.get("cwd", "/home/user1")
            if "{cwd}" in base_sys_prompt:
                sys_prompt = base_sys_prompt.replace("{cwd}", cwd)

        # annotation = (decision or {}).get("annotation") if isinstance(decision, dict) else None
        # if annotation:
        #     sys_prompt += "\n[SESSION_ANNOTATION]: " + str(annotation)

        annotation_data = (decision or {}).get("annotation") or {} 
        meta_data = annotation_data.get("meta") or {}
        
        injection = meta_data.get("injected_instruction")
        if injection:
            sys_prompt += f"\n\n*** SYSTEM INSTRUCTION ***\n{injection}\n"
        elif annotation_data:
            sys_prompt += "\n[SESSION_ANNOTATION]: " + str(annotation_data)


        # -------------- messages & provider --------------
        msgs = sess.get("messages", [])
        msgs.append({"role": "user", "content": user_in})
        sess["messages"] = msgs

        # Build history for providers
        lc_messages: List[Any] = []
        for m in sess["messages"]:
            role = (m.get("role") or "").lower()
            if role in ("user", "human"):
                lc_messages.append(HumanMessage(m["content"]))
            elif role in ("assistant", "ai"):
                lc_messages.append({"role": "assistant", "content": m["content"]})
            else:
                lc_messages.append(HumanMessage(m.get("content", "")))

        text = ""
        try:
            if self._provider == "openrouter":
                # Build full OpenAI-style messages
                or_messages: List[Dict[str, str]] = [{"role": "system", "content": sys_prompt}]
                for m in sess["messages"]:
                    r = (m.get("role") or "").lower()
                    if r in ("user", "human"):
                        or_messages.append({"role": "user", "content": m["content"]})
                    else:
                        or_messages.append({"role": "assistant", "content": m["content"]})

                text = self._call_openrouter(or_messages)
            else:
                prompt = self.__prompt_template.invoke(
                    {"system_prompt": sys_prompt, "messages": lc_messages}
                )
                response = self.__client.invoke(prompt)
                
                # Robust extraction of content
                if hasattr(response, "content"):
                    text = response.content
                elif hasattr(response, "text"):
                    text = response.text
                else:
                    text = str(response)

        except Exception as e:
            logging.error(f"[LLM] Provider Invoke Error: {e}")
            text = ""

        # SAFETY CHECK
        if not isinstance(text, str):
            if isinstance(text, dict) or isinstance(text, list):
                text = json.dumps(text)
            else:
                text = str(text)

        output_suffix = meta_data.get("output_suffix")
        if output_suffix:
            text = text.rstrip() + str(output_suffix)
    
        text = self._cleanup_output(text)

        # ---------------- fallbacks ----------------
        if not text.strip():
            cmd = user_in.strip().split()[0] if user_in.strip() else ""
            if cmd in ("ls", "dir"):
                text = "index.html  images/  css/  js/"
            elif cmd == "pwd":
                text = "/var/www/html"
            else:
                text = ""

        # save assistant message
        sess["messages"].append({"role": "assistant", "content": text})
        sess["messages"] = sess["messages"][-20:] # Keep last 20
        sess["system_prompt"] = sys_prompt
        self.__session_states[session_id] = sess

        # --- Backfill actual log entry ---
        try:
            if client_ip:
                self.__deception.update_last_log_with_response(
                    client_ip=client_ip,
                    session_id=session_id,
                    command=user_in,
                    response=text,
                )
        except Exception as e:
            logging.warning(f"[DeceptionEngine] update_last_log_with_response failed: {e}")

        return text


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
            # Fallback if key missing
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
            "max_tokens": max_tokens,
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
                
                # Ensure to return a string, not None or Dict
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
                # Remove echoed prompts at end of line if present
                if re.search(r"\$\s*$", line):
                    cleaned_lines.append(line)
                    continue
                # Remove indentation
                line = re.sub(r"^\s{2,}", "", line)
                cleaned_lines.append(line)

            text = "\n".join(cleaned_lines)
            text = re.sub(r"\n{2,}", "\n", text).strip()
            return text
        except Exception as e:
            logging.error(f"Error cleaning output: {e}")
            return text