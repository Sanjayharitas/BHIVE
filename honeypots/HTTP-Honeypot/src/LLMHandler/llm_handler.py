"""
Stable LLMHandler with OpenRouter, OpenAI, and Ollama support.
Includes context persistence, system-prompt injection, retries, and fallback behavior.
"""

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
            # We call OpenRouter directly via REST (OpenAI-compatible schema)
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

    def get_response(self, protocol: str, user_in: str, session_id: str, username: str) -> str:
        """Process input, run deception engine, and get LLM or fallback response."""

        logging.debug(f"[LLMHandler] get_response called for {protocol}:{session_id}")

        # --- Restore or create session state ---
        sess = self.__session_states.get(
            session_id,
            {
                "session_id": session_id,
                "username": username,
                "protocol": protocol,
                "start_time": datetime.now(timezone.utc).isoformat(),
                "last_input_time": None,
                "uptime_seconds": 0,
                "messages": [],              # list[{"role": "user|assistant", "content": str}]
                "system_prompt": self.__load_protocol_system_prompt(protocol),
                "blank_counter": 0,
            },
        )

        # --- Update timing ---
        now_ts = datetime.now(timezone.utc).timestamp()
        since_ms = (
            999999
            if sess["last_input_time"] is None
            else int((now_ts - sess["last_input_time"]) * 1000)
        )
        sess["last_input_time"] = now_ts
        try:
            st = datetime.fromisoformat(sess["start_time"]).timestamp()
            sess["uptime_seconds"] = int(now_ts - st)
        except Exception:
            pass

        # --- Run deception engine ---
        decision = self.__deception.analyze(sess, user_in, {"since_last_input_ms": since_ms})
        self.__session_states[session_id] = sess

        logging.info(f"[DeceptionEngine] Input='{user_in}' Decision={getattr(decision, 'get', lambda *_: None)('action')}")

        # --- Handle synthetic responses from deception engine ---
        if isinstance(decision, dict) and decision.get("action") == "synthesize" and decision.get("synth_response"):
            text = str(decision["synth_response"]).strip()
            text = "\n".join(line.rstrip() for line in text.splitlines())
            text = re.sub(r"\n{2,}", "\n", text)
            # persist system prompt each turn
            sess["system_prompt"] = sess.get("system_prompt") or self.__load_protocol_system_prompt(protocol)
            self.__session_states[session_id] = sess
            return text

        # --- Prepare prompt and context ---
        annotation = (decision or {}).get("annotation") if isinstance(decision, dict) else None
        sys_prompt = sess.get("system_prompt", self.__load_protocol_system_prompt(protocol))
        # --- Apply deception-specific persona (like mimicry/login portal) ---
        try:
            meta = (annotation or {}).get("meta") or {}
            technique = meta.get("technique")
            if technique == "mimicry_partial":
                logging.info("[DeceptionEngine] Switching to mimicry (login portal) persona for LLM.")
                mimicry_prompt_path = os.path.join(os.path.dirname(__file__), "prompts", "mimicry_login_prompt.txt")
                if os.path.exists(mimicry_prompt_path):
                    with open(mimicry_prompt_path, "r", encoding="utf-8") as f:
                        mimicry_prompt = f.read()
                else:
                    mimicry_prompt = (
                        "You are a login web server for Lyngby IT Solutions. "
                        "Render full HTML pages with realistic employee login and dashboard."
                    )
                sys_prompt += "\n\n" + mimicry_prompt
                sess["deception_profile"] = "mimicry_login"
        except Exception as e:
            logging.warning(f"[Mimicry prompt injection error] {e}")


        if annotation:
            sys_prompt += "\n[SESSION_ANNOTATION]: " + str(annotation)

        
        msgs: List[Dict[str, str]] = sess.get("messages", [])
        msgs.append({"role": "user", "content": user_in})
        sess["messages"] = msgs

        # Convert messages preserving roles
        lc_messages: List[Any] = []
        for m in sess["messages"]:
            role = (m.get("role") or "").lower()
            if role in ("user", "human"):
                lc_messages.append(HumanMessage(m["content"]))
            elif role in ("assistant", "ai"):
                lc_messages.append({"role": "assistant", "content": m["content"]})
            else:
                lc_messages.append(HumanMessage(m.get("content", "")))

        # --- Inject prompt from deception annotation (if present) ---
                
        try:
            meta = (annotation or {}).get("meta") or {}
            profile = meta.get("profile")
            if profile == "ems":
                sess["deception_profile"] = "ems"
        except Exception:
            pass

        # --- If profile is active, strengthen system prompt EVERY turn (persistent) ---
        if sess.get("deception_profile") == "ems":
            # A compact, strong persona to keep pages coherent as an EMS
            ems_persona = (
                f"[DECEPTION_PROFILE: EMS]\n"
                f"You are the web server for '{COMPANY}' and ALWAYS return HTML for an Employee Management System.\n"
                f"Render navigable pages (home, /employee, /dashboard, /api/*) with realistic dummy data, "
                f"top nav, table views, and footer with '{COMPANY_ADDR}' and '{COMPANY_EMAIL}'. "
                f"If user browses arbitrary paths, serve plausible EMS pages.\n"
                f"Keep responses HTML-only, no headers, English only.\n"
            )
            sys_prompt = (sys_prompt or "") + "\n" + ems_persona


        # --- Call provider ---
        if self._provider == "openrouter":
            text = self._call_openrouter(user_in, sys_prompt=sys_prompt)
        else:
            # LangChain path (OpenAI / Ollama)
            prompt = self.__prompt_template.invoke({"system_prompt": sys_prompt, "messages": lc_messages})
            response = self.__client.invoke(prompt)
            text = getattr(response, "content", None) or getattr(response, "text", "") or str(response)

        # --- Clean output ---
        text = self._cleanup_output(text)

        # -------------------------
        # SANITIZE: 
        # -------------------------
        def _strip_code_fences(s: str) -> str:
            if not s:
                return s
            # Remove fenced blocks that start with ``` or ```html (multiline)
            import re
            # remove ```[lang]? ... ``` blocks
            s = re.sub(r"```[a-zA-Z0-9_-]*\n(.*?)\n```", r"\1", s, flags=re.S)
            # remove inline backtick blocks `...`
            s = re.sub(r"`{1,3}(.+?)`{1,3}", r"\1", s, flags=re.S)
            # remove leading literal "html\n<..." or "```html\n" if present
            s = re.sub(r"^\s*html\s*\n", "", s, flags=re.I)
            s = re.sub(r"^\s*<\?xml.*?\?>\s*", "", s, flags=re.I)  # remove xml prolog noise if any
            # strip accidental surrounding ``` left over
            s = s.strip()
            while s.startswith("```"):
                s = s[3:].lstrip()
            while s.endswith("```"):
                s = s[:-3].rstrip()
            return s

        try:
            text = _strip_code_fences(text)
        except Exception:
            # Fail-safe: if sanitizer errors, keep original (don't block response)
            pass


        # --- Fallbacks for blank replies ---
        if not text.strip():
            logging.warning("[LLM] Empty response — using fallback output.")
            cmd = user_in.strip().split()[0] if user_in.strip() else ""
            if cmd in ("ls", "dir"):
                text = "infra  finance  README.txt"
            elif cmd in ("pwd",):
                text = "/home/user1"
            elif cmd in ("cat", "more", "less"):
                text = "For support or questions, contact IT Support."
            else:
                text = ""

            if not text:
                # increment blank counter; reset context after 3 consecutive blanks
                sess["blank_counter"] = sess.get("blank_counter", 0) + 1
                logging.warning(f"[LLM] Empty after fallback (blank_counter={sess['blank_counter']}).")
                if sess["blank_counter"] >= 3:
                    logging.warning(f"[LLM] Too many blanks — resetting session {session_id}")
                    sess["blank_counter"] = 0
                    sess["messages"] = []
            else:
                sess["messages"].append({"role": "assistant", "content": text})
                sess["blank_counter"] = 0
        else:
            sess["messages"].append({"role": "assistant", "content": text})
            sess["blank_counter"] = 0

        # --- Trim context safely after adding assistant reply ---
        sess["messages"] = sess["messages"][-10:]

        # --- Persist system prompt every turn ---
        sess["system_prompt"] = sys_prompt
        self.__session_states[session_id] = sess

        logging.info(f"[LLM] Response generated ({len(text)} chars) and context saved.")
        return text

    # -----------------------------------------------------------
    # Utility methods
    # -----------------------------------------------------------

    def _call_openrouter(
        self,
        user_in: str,
        sys_prompt: str = None,
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ) -> str:
        """Robust OpenRouter API call with retry and fallback for blank replies."""

        if not getattr(self, "_LLMHandler__openrouter_key", None):
            raise RuntimeError("OPENROUTER_API_KEY not set in environment.")

        url = f"{self._LLMHandler__openrouter_base.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._LLMHandler__openrouter_key}",
            "Content-Type": "application/json",
            "User-Agent": "OHRA-LLMHandler/1.1",
        }

        # Always include system prompt so short commands still work
        base_messages = []
        if sys_prompt:
            base_messages.append({"role": "system", "content": sys_prompt})
        base_messages.append({"role": "user", "content": user_in})

        payload = {
            "model": self._model,
            "messages": base_messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        # --- Try up to 3 times if the API sends blank or malformed output ---
        for attempt in range(3):
            try:
                resp = requests.post(url, headers=headers, json=payload, timeout=80)
                logging.error(
                    f"[OpenRouter DEBUG] attempt={attempt+1} status={resp.status_code} "
                    f"body={resp.text[:200]!r}"
                )

                if resp.status_code != 200 or not resp.text.strip():
                    logging.warning(f"[OpenRouter] Empty or bad HTTP body (attempt {attempt+1})")
                    time.sleep(1.5)
                    continue

                data = resp.json()
                content = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                    .strip()
                )

                if content:
                    return content

                logging.warning(f"[OpenRouter] No content in JSON (attempt {attempt+1})")
                time.sleep(1.5)

            except requests.exceptions.Timeout:
                logging.warning(f"[OpenRouter] Timeout (attempt {attempt+1})")
                time.sleep(2)

            except Exception as e:
                logging.error(f"[OpenRouter] Exception on attempt {attempt+1}: {e}")
                time.sleep(2)

        # --- Final fallback if all 3 attempts failed ---
        logging.error("[OpenRouter] All attempts failed or blank. Using local fallback.")

        cmd = user_in.strip().split()[0] if user_in.strip() else ""
        if cmd in ("ls", "dir"):
            return "infra  finance  README.txt"
        elif cmd == "pwd":
            return "/home/user1"
        elif cmd in ("cat", "more", "less"):
            return "For support or questions, contact IT Support."
        elif cmd == "cd":
            return ""
        else:
            return "(no output)"

    def _cleanup_output(self, text: str) -> str:
        """Normalize LLM output to look like real shell output."""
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
            line = re.sub(r"(?<!\$)\s{2,}", " ", line)
            cleaned_lines.append(line)

        text = "\n".join(cleaned_lines)
        text = re.sub(r"\n{2,}", "\n", text).strip()
        return text
