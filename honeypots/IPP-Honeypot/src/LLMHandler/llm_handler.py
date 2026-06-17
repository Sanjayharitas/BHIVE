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
        
        env_provider = os.getenv("PROVIDER", "ollama").lower()
        env_model = os.getenv("MODEL", "llama3.1")
        base_url = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")
        openai_api_key = os.getenv("OPENAI_API_KEY", "")
        openrouter_api_key = os.getenv("OPENROUTER_API_KEY", "")

        self._provider = (provider or env_provider).lower()
        self._model = model or env_model
        self._proto_prompts = proto_prompts or {}

        if self._provider == "openai":
            self.__client = ChatOpenAI(model=self._model, api_key=openai_api_key, temperature=0.2)
        elif self._provider == "ollama":
            self.__client = ChatOllama(model=self._model, base_url=base_url, temperature=0.2)
        elif self._provider == "openrouter":
            self.__client = None
            self.__openrouter_key = openrouter_api_key
            self.__openrouter_base = os.getenv("OPENROUTER_API_BASE", "https://openrouter.ai/api/v1")
        else:
            raise ValueError(f"Unknown LLM provider: {self._provider}")

        self.__session_states: Dict[str, Dict[str, Any]] = {}
        self.__deception = DeceptionEngine()
        self.__prompts_dir = "/app/prompts"
        self.__prompt_template = ChatPromptTemplate.from_messages(
            [("system", "{system_prompt}"), MessagesPlaceholder(variable_name="messages")]
        )

    def __load_protocol_system_prompt(self, protocol: str) -> str:
        filename = self._proto_prompts.get(protocol.lower()) or f"{protocol.lower()}_prompt.txt"
        path = os.path.join(self.__prompts_dir, filename)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f: return f.read().strip()
        except: return "You are a harmless Linux shell emulator."

    def get_response(
        self,
        protocol: str,
        user_in: str,
        session_id: str,
        username: str,
        client_ip: Optional[str] = None,
        timing=None,
    ) -> str:
        sess = self.__session_states.get(session_id, {
            "session_id": session_id, "username": username, "protocol": protocol,
            "start_time": datetime.now(timezone.utc).isoformat(),
            "last_input_time": None, "uptime_seconds": 0, "messages": [],
            "system_prompt": self.__load_protocol_system_prompt(protocol),
        })
        if client_ip: sess["ip"] = client_ip
        if username and username != "unknown": sess["username"] = username

        now_ts = datetime.now(timezone.utc).timestamp()
        since_ms = int((now_ts - sess["last_input_time"]) * 1000) if sess.get("last_input_time") else 999999
        sess["last_input_time"] = now_ts

        analysis_meta = {"since_last_input_ms": since_ms}
        if isinstance(timing, dict): analysis_meta.update(timing)

        if protocol.lower() in ("ssh", "telnet"):
            meta = sess.setdefault(f"{protocol.lower()}_meta", {})
            cwd = meta.get("cwd", "/home/user1")
            meta["cwd"] = cwd

        try:
            decision = self.__deception.analyze(sess, user_in, analysis_meta)
        except Exception as e:
            logging.error(f"[DeceptionEngine] analyze error: {e}")
            decision = None

        self.__session_states[session_id] = sess

        # --- SYNTHETIC RESPONSE ---
        if isinstance(decision, dict) and decision.get("action") == "synthesize":
            text = str(decision.get("synth_response", ""))
            binary_bytes = decision.get("synth_binary")
            if binary_bytes:
                return json.dumps({
                    "response": text.strip(),
                    "binary_b64": base64.b64encode(binary_bytes).decode('utf-8')
                })
            return text.strip()

        # LLM Generation
        sys_prompt = sess.get("system_prompt")
        
        annotation = (decision or {}).get("annotation", {})
        meta_data = annotation.get("meta", {})
        injection = meta_data.get("injected_instruction")
        if injection:
            sys_prompt += f"\n\n*** SYSTEM INSTRUCTION ***\n{injection}\n"

        msgs = sess.get("messages", [])
        msgs.append({"role": "user", "content": user_in})
        sess["messages"] = msgs

        text = ""
        try:
            if self._provider == "openrouter":
                or_msgs = [{"role": "system", "content": sys_prompt}]
                for m in msgs:
                    role = "user" if m.get("role") in ("user", "human") else "assistant"
                    or_msgs.append({"role": role, "content": m["content"]})
                text = self._call_openrouter(or_msgs)
            else:
                lc_msgs = []
                for m in msgs:
                    if m.get("role") in ("user", "human"): lc_msgs.append(HumanMessage(m["content"]))
                    else: lc_msgs.append(HumanMessage(m.get("content", "")))
                prompt = self.__prompt_template.invoke({"system_prompt": sys_prompt, "messages": lc_msgs})
                response = self.__client.invoke(prompt)
                text = response.content if hasattr(response, "content") else str(response)
        except Exception as e:
            logging.error(f"LLM Error: {e}")
            text = ""

        output_suffix = meta_data.get("output_suffix")
        if output_suffix: text = text.rstrip() + str(output_suffix)

        text = self._cleanup_output(text)
        if not text.strip(): text = ""

        sess["messages"].append({"role": "assistant", "content": text})
        sess["messages"] = sess["messages"][-20:]
        self.__session_states[session_id] = sess

        
        if client_ip:
            self.__deception.update_last_log_with_response(
                client_ip=client_ip,
                session_id=session_id,
                protocol=protocol,  # <--- FIXED
                command=user_in,
                response=text,
            )

        return text

    def _call_openrouter(self, messages):
        if not getattr(self, "_LLMHandler__openrouter_key", None): return ""
        url = f"{self._LLMHandler__openrouter_base.rstrip('/')}/chat/completions"
        headers = {"Authorization": f"Bearer {self._LLMHandler__openrouter_key}", "Content-Type": "application/json"}
        try:
            resp = requests.post(url, headers=headers, json={"model": self._model, "messages": messages}, timeout=60)
            return resp.json()["choices"][0]["message"]["content"]
        except: return ""

    def _cleanup_output(self, text: str) -> str:
        if not text: return ""
        text = unicodedata.normalize("NFKC", text)
        text = re.sub(r"[^\x20-\x7E\n]", "", text)
        return text.strip()