"""
Stable LLMHandler with OpenRouter, OpenAI support.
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
        openai_api_key = os.getenv("OPENAI_API_KEY", "")
        openrouter_api_key = os.getenv("OPENROUTER_API_KEY", "")

        # --- Provider selection ---
        self._provider = (provider).lower()
        self._model = model
        self._proto_prompts = proto_prompts or {}

        if self._provider == "openai":
            self.__client = ChatOpenAI(
                model=self._model,
                api_key=openai_api_key,
                temperature=0.2,
            )

        elif self._provider == "openrouter":
            # Call OpenRouter directly via REST (OpenAI-compatible schema)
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


    def _normalize_ftp_command(self, line: str) -> str:
        """
        Normalize FTP commands so verbs are uppercase (LIST, PWD, USER, etc.)
        while preserving arguments.
        Example: 'list /tmp' -> 'LIST /tmp'
        """
        try:
            raw = (line or "").strip()
            if not raw:
                return line
            parts = raw.split(None, 1)
            cmd = parts[0].upper()
            if len(parts) == 1:
                return cmd
            return f"{cmd} {parts[1]}"
        except Exception:
            return line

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
    ) -> str:
        """Process input, run deception engine, and get LLM or synthetic response."""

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
                "messages": [],  # list[{"role": "user|assistant", "content": str}]
                "system_prompt": self.__load_protocol_system_prompt(protocol),
                "blank_counter": 0,
            },
        )
                
        if protocol.lower() == "ftp" and (user_in or "").strip() == "[__CONNECT__]":
            try:
                self.__deception.reset_auth(sess)
            except Exception:
                pass


        # Attach client IP so DeceptionEngine sees real IP and logs per-IP
        if client_ip:
            sess["ip"] = client_ip
            ftp_meta = sess.setdefault("ftp_meta", {})
            ftp_meta["client_ip"] = client_ip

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
        # --- FIRST: update FS BEFORE prompt creation  ---
        if protocol.lower() == "ftp":
            self._ftp_mimicry_update_fs(sess, user_in)

        # --- Save deception technique into LLM session state  ---
        try:
            dec_meta = (decision or {}).get("annotation", {}).get("meta", {})
            tech = dec_meta.get("technique")
            if tech:
                ftp_meta = sess.setdefault("ftp_meta", {})
                ftp_meta["technique"] = tech      
        except Exception:
            pass

        self.__session_states[session_id] = sess

        # --- If deception layer synthesized a response and does NOT want LLM ---
        if (
            isinstance(decision, dict)
            and decision.get("synth_response") is not None
            and not decision.get("forward_to_llm", False)
        ):
            raw_text = str(decision["synth_response"])
            # Clean up line endings slightly
            text = "\n".join(line.rstrip() for line in raw_text.splitlines())
            text = re.sub(r"\n{2,}", "\n", text).strip()

            # Optionally, record this in context as assistant output
            msgs = sess.get("messages", [])
            msgs.append({"role": "user", "content": user_in})
            msgs.append({"role": "assistant", "content": text})
            sess["messages"] = msgs[-10:]
            sess["system_prompt"] = sess.get("system_prompt") or self.__load_protocol_system_prompt(protocol)
            self.__session_states[session_id] = sess

            # Backfill actual response into deception log
            try:
                self.__deception.update_last_log_with_response(
                    client_ip or "unknown",
                    session_id,
                    user_in,
                    text,
                )
            except Exception as e:
                logging.error(f"[LLMHandler] Failed to backfill synthetic response: {e}")

            return text
        
        fs = sess.get("ftp_fs", {})
        cwd = sess.get("cwd", "/")

        fs_dump = ""
        for path, files in fs.items():
            fs_dump += f"    {path}: {', '.join(files)}\n"

        


        # --- Prepare prompt and context for LLM path ---
        annotation = (decision or {}).get("annotation") if isinstance(decision, dict) else None
        # ---------- Inject FTP filesystem + cwd into system prompt ----------
        if protocol.lower() == "ftp":
            cwd = sess.get("cwd", "/")
            fs = sess.get("ftp_fs", {})

            fs_dump = ""
            for path, files in fs.items():
                files_str = ", ".join(files)
                fs_dump += f"    {path}: {files_str}\n"

            injected_context = (
                f"\n[ CURRENT DIRECTORY ]: {cwd}\n"
                f"[ FILESYSTEM ]:\n{fs_dump}\n"
            )
        else:
            injected_context = ""


        sys_prompt = sess.get("system_prompt", self.__load_protocol_system_prompt(protocol))

        
        technique = None
        if isinstance(annotation, dict):
            meta = annotation.get("meta") or {}
            technique = meta.get("technique")

        
        if protocol.lower() == "ftp" and technique == "mimicry_partial":
    # Override the strict ftp_prompt with a looser mimicry prompt
            sys_prompt = (
        "You are an Ubuntu 22.04 FTP server running in 'MIMICRY' mode.\n"
        "You must behave like a realistic, tolerant FTP daemon (vsftpd/proftpd style).\n\n"
        "This mode is DIFFERENT from strict FTP emulation:\n"
        "- Be flexible.\n"
        "- Accept lowercase or malformed commands.\n"
        "- Do NOT enforce protocol strictly.\n"
        "- If a command is ambiguous, respond plausibly rather than rejecting it.\n\n"
        "------------------------------------------------------------\n"
        "SESSION STATE (authoritative; injected by system)\n"
        "------------------------------------------------------------\n"
        "Current working directory: {cwd}\n\n"
        "Filesystem structure (virtual):\n"
        "{filesystem_dump}\n\n"
        "This is the filesystem you must operate on.\n"
        "Update this state logically when commands modify directories or files.\n\n"
        "------------------------------------------------------------\n"
        "COMMAND BEHAVIOR\n"
        "------------------------------------------------------------\n\n"
        "USER / PASS\n"
        "    • Accept any username/password.\n"
        "    • Typically respond:\n"
        "         331 Password required.\n"
        "         230 User logged in, proceed.\n\n"
        "PWD\n"
        "    • Return:\n"
        "         257 \"{cwd}\" is the current directory.\n\n"
        "CWD / CD <path>\n"
        "    Change to the Dir to path\n"
        "         250 Directory changed.\n"
        "LIST / ls / dir\n"
        "    • Case-insensitive.\n"
        "    • Return realistic listing from cwd:\n"
        "         200 PORT command successful.\n"
        "         150 Opening data connection.\n"
        "         <file entries> - Generate a few confidential files like - Finace.pdf, README, Customer.txt and 10 other such files\n"
        "         226 Directory send OK.\n\n"
        "MKD / mkdir <dir>\n"
        "    • Create directory in the filesystem.\n"
        "    • Return:\n"
        "         257 \"{cwd}/{dir}\" created.\n\n"
        "RMD <dir>\n"
        "    • If exists and empty: remove and return 250.\n"
        "    • Else: return 550.\n\n"
        "DELE <file>\n"
        "    • If exists: 250 DELE command successful.\n"
        "    • Else: 550 File not found.\n\n"
        "RNFR <old>\n"
        "    • If exists: 250 RNFR accepted.\n"
        "    • Else: 550 File not found.\n\n"
        "RNTO <new>\n"
        "    • Finish rename:\n"
        "         250 RNTO command successful.\n\n"
        "STOR <file>\n"
        "    • Honeypot stores data; respond only:\n"
        "         200 PORT command successful.\n"
        "         150 Ok to send data.\n"
        "         226 Transfer complete.\n\n"
        "RETR <file>\n"
        "    • Always simulate a failed transfer:  "
         "200 PORT command successful. \n "
         "150 Opening data connection for <filename> (0 bytes).\n  "
        "Transfer: 2%...\n "
         "Transfer: 34%...\n " 
         "Transfer: 79%... \n" 
         "426 Connection closed; transfer aborted.\n  "
         "550 Could not transfer file. Please try again later.\n"
        "------------------------------------------------------------\n"
        "UNRECOGNIZED FTP COMMANDS\n"
        "------------------------------------------------------------\n"
        "• If unknown-but-FTP-like: return plausible 502/503/504.\n"
        "• If nonsense: return 500 Unknown command.\n\n"
        "------------------------------------------------------------\n"
        "FINAL RULES\n"
        "------------------------------------------------------------\n"
        "• Behave like a tolerant real FTP server.\n"
        "• ALWAYS update virtual filesystem for MKD/RMD/RNFR/RNTO/DELE.\n"
        "• ALWAYS reflect updated cwd + filesystem in LIST.\n"
        "• Never repeat user input.\n"
        "• Respond ONLY with numeric FTP replies.\n"
    )


        sys_prompt = sys_prompt.replace("{cwd}", cwd)
        sys_prompt = sys_prompt.replace("{filesystem_dump}", fs_dump)


        # Inject dynamic filesystem context 
        if injected_context:
            sys_prompt += "\n" + injected_context

        if annotation:
            sys_prompt += "\n[SESSION_ANNOTATION]: " + str(annotation)


        # Append the new user message
        msgs = sess.get("messages", [])
        msgs.append({"role": "user", "content": user_in})

        # Normalize FTP verbs before they reach the LLM (LIST vs list, etc.)
        if protocol.lower() == "ftp":
            normalized = self._normalize_ftp_command(user_in)
            msgs[-1]["content"] = normalized

        sess["messages"] = msgs


        # Convert messages preserving roles
        lc_messages = []
        for m in sess["messages"]:
            role = (m.get("role") or "").lower()
            if role in ("user", "human"):
                lc_messages.append(HumanMessage(m["content"]))
            elif role in ("assistant", "ai"):
                lc_messages.append({"role": "assistant", "content": m["content"]})
            else:
                lc_messages.append(HumanMessage(m.get("content", "")))

                # Last user content after possible FTP normalization
        last_user_content = msgs[-1]["content"] if msgs else user_in

        if self._provider == "openrouter":
            text = self._call_openrouter(last_user_content, sys_prompt=sys_prompt)
        else:
            prompt = self.__prompt_template.invoke(
                {"system_prompt": sys_prompt, "messages": lc_messages}
            )
            response = self.__client.invoke(prompt)
            text = getattr(response, "content", None) or getattr(response, "text", "") or str(response)

            # --- AFTER LLM RESPONSE: maintain FTP state + synthesize LIST/PWD ---
            if protocol.lower() == "ftp":

                cmd = user_in.strip().split()[0].upper() if user_in.strip() else ""

                # Always override PWD with session cwd
                if cmd == "PWD":
                    cwd_for_pwd = sess.get("cwd", "/") or "/"
                    text = f'257 "{cwd_for_pwd}" is the current directory.'

                # Always override LIST with session fs
                if cmd in {"LIST", "NLST", "DIR", "LS"}:
                    text = self._ftp_mimicry_list(sess)




        # --- Clean output ---
        text = self._cleanup_output(text)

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

        
        sess["messages"] = sess["messages"][-10:]

        # --- Persist system prompt every turn ---
        sess["system_prompt"] = sys_prompt
        self.__session_states[session_id] = sess

        # --- Backfill actual LLM response into deception log ---
        try:
            self.__deception.update_last_log_with_response(
                client_ip or "unknown",
                session_id,
                user_in,
                text,
            )
        except Exception as e:
            logging.error(f"[LLMHandler] Failed to backfill LLM response: {e}")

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
                resp = requests.post(url, headers=headers, json=payload, timeout=60)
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
    
        # ----------------- FTP MIMICRY HELPERS -----------------

    def _ftp_normpath(self, cwd: str, arg: str) -> str:
        """
        Normalize a path for the virtual FTP filesystem.
        cwd: current working directory (e.g. "/uploads")
        arg: user argument (absolute or relative)
        Returns an absolute, normalized path like "/uploads/foo".
        """
        cwd = cwd or "/"
        cwd = "/" if cwd == "" else cwd

        arg = (arg or "").strip()
        if not arg:
            return cwd

        if arg.startswith("/"):
            base = arg
        else:
            if cwd.endswith("/"):
                base = cwd + arg
            else:
                base = cwd + "/" + arg

        # collapse repeated slashes
        while "//" in base:
            base = base.replace("//", "/")

        if base == "":
            base = "/"
        return base

    def _ftp_mimicry_update_fs(self, sess: dict, user_in: str) -> None:
        """
        Update the in-session virtual filesystem for FTP mimicry mode
        based ONLY on the command the client sent.
        """
        line = (user_in or "").strip()
        if not line:
            return

        parts = line.split()
        cmd = parts[0].upper()
        arg = " ".join(parts[1:]) if len(parts) > 1 else ""

        ftp_fs = sess.setdefault("ftp_fs", {})
        cwd = sess.setdefault("cwd", "/") or "/"
        cwd = "/" if cwd == "" else cwd

        # Ensure root and cwd exist in fs
        ftp_fs.setdefault("/", [])
        ftp_fs.setdefault(cwd, [])


        # ----- MKD / mkdir -----
        if cmd in {"MKD", "XMKD", "MKDIR"} and arg:
            new_dir = self._ftp_normpath(cwd, arg)
            parent, _, name = new_dir.rpartition("/")
            parent = parent if parent else "/"
            ftp_fs.setdefault(parent, [])
            if name and name not in ftp_fs[parent]:
                ftp_fs[parent].append(name)
            ftp_fs.setdefault(new_dir, [])
            sess["ftp_fs"] = ftp_fs
            return

        # ----- CWD / CD -----
        if cmd in {"CWD", "CD"} and arg:
            # Handle cd .. explicitly
            if arg in {"..", "../"}:
                if cwd != "/":
                    parent = cwd.rsplit("/", 1)[0] or "/"
                    sess["cwd"] = parent
                return

            # Normal path
            new_cwd = self._ftp_normpath(cwd, arg)

            # In mimicry mode we can be forgiving: if dir doesn't exist yet,
            # create it so navigation "sticks".
            if new_cwd not in ftp_fs:
                ftp_fs[new_cwd] = []
                parent, _, name = new_cwd.rpartition("/")
                parent = parent or "/"
                ftp_fs.setdefault(parent, [])
                if name and name not in ftp_fs[parent]:
                    ftp_fs[parent].append(name)

            sess["cwd"] = new_cwd
            sess["ftp_fs"] = ftp_fs
            return


        # ----- DELE -----
        if cmd == "DELE" and arg:
            target = arg.strip()
            entries = ftp_fs.get(cwd, [])
            if target in entries:
                entries.remove(target)
                ftp_fs[cwd] = entries
            sess["ftp_fs"] = ftp_fs
            return

        # ----- RMD -----
        if cmd in {"RMD", "RMDIR"} and arg:
            dir_path = self._ftp_normpath(cwd, arg)
            # Remove if empty dir
            if dir_path in ftp_fs and not ftp_fs.get(dir_path):
                del ftp_fs[dir_path]
                name = dir_path.rpartition("/")[2]
                parent = dir_path.rsplit("/", 1)[0] or "/"
                if name in ftp_fs.get(parent, []):
                    ftp_fs[parent].remove(name)
                sess["ftp_fs"] = ftp_fs
            return


        # ----- RNFR / RNTO -----
        if cmd == "RNFR" and arg:
            sess["ftp_pending_rnfr"] = self._ftp_normpath(cwd, arg)
            return

        if cmd == "RNTO" and arg:
            old_full = sess.pop("ftp_pending_rnfr", None)
            if not old_full:
                return
            new_full = self._ftp_normpath(cwd, arg)

            old_parent, _, old_name = old_full.rpartition("/")
            new_parent, _, new_name = new_full.rpartition("/")

            old_parent = old_parent or "/"
            new_parent = new_parent or "/"
            ftp_fs.setdefault(old_parent, [])
            ftp_fs.setdefault(new_parent, [])

            # Remove from old parent list
            if old_name in ftp_fs[old_parent]:
                ftp_fs[old_parent].remove(old_name)
            # Add to new parent
            if new_name not in ftp_fs[new_parent]:
                ftp_fs[new_parent].append(new_name)

            # Move any children if we had a directory
            if old_full in ftp_fs:
                ftp_fs[new_full] = ftp_fs.pop(old_full)

            sess["ftp_fs"] = ftp_fs
            return

    def _ftp_mimicry_list(self, sess: dict) -> str:
        """
        Build a LIST-style response from the virtual filesystem for mimicry mode.
        If the directory is empty, return a small plausible fake listing.
        """
        ftp_fs = sess.setdefault("ftp_fs", {})
        ftp_fs.setdefault("/", [])        # Always ensure root exists
        cwd = sess.setdefault("cwd", "/")
        ftp_fs.setdefault(cwd, [])        # Ensure cwd exists


        entries = list(ftp_fs.get(cwd, []))

        # If nothing tracked yet, show a small plausible default listing
        if not entries:
            entries = ["README.txt", "notes.txt", "data.bin"]

        body = "\n".join(entries)
        return (
            "200 PORT command successful.\n"
            "150 Opening data connection.\n"
            f"{body}\n"
            "226 Directory send OK."
        )

