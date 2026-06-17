"""
BioDeception module for FTP style honeypot.

Implements five deception techniques:

- discourage
- decoy_distraction
- mimicry_partial
- parasitic_signal
- playing_dead

* Discourage
    - No real login, ever.
    - USER/PASS always get a monitored / prohibited message.
    - Everything else gets a 530-style "not logged in, monitored" banner.

* Decoy & Distraction
    - Login required (USER/PASS).
    - 50% login success on each PASS attempt (configurable).
    - Once logged in:
        - LIST-style commands return a static, sensitive-looking directory
          listing including id_rsa and vpn_secrets.conf.
        - Other commands are passed through to the LLM.
    - Any non-USER/PASS command before login gets:
        530 Please login with USER and PASS.

* Mimicry (partial truth)
    - No login gate at all.
    - Every command is forwarded to the LLM, we only tag the technique.

* Parasitic signalling
    - Login required with a similar 50% success model (separate probability
      setting).
    - After login, behave as an upload-only drop-zone:
        - LIST returns a neutral message explaining uploads are quarantined
          and not listed.
        - STOR uploads are handled by the FTP honeypot itself; this module
          just tags the technique.
    - Any non-USER/PASS command before login gets:
        530 Please login with USER and PASS.

* Playing dead
    - After a few commands or on dangerous keywords, return a ransomware-
      style static message and request that the session be closed.

Everything is fail-soft: on error we return empty_result() so the LLM
handles the command normally.
"""

import os
import random

from .utils import empty_result

TECHNIQUES = [
    "discourage",
    "decoy_distraction",
    "mimicry_partial",
    "parasitic_signal",
    "playing_dead",
]


class BioDeception:
    def __init__(self) -> None:
        # ip -> assigned technique (stable round-robin)
        self._ip_to_tech: dict[str, str] = {}
        self._rr_index: int = 0

        # ip -> total commands seen (for simple visit counters)
        self._visits: dict[str, int] = {}

        # (technique, session_id) -> auth state
        # auth state keys:
        #   logged_in: bool
        #   login_attempts: int
        #   asked_login: bool
        #   last_user: str | None
        self._auth_state: dict[tuple[str, str], dict] = {}

        # Configurable login success probabilities
        self.decoy_login_p = float(os.getenv("DECOY_LOGIN_P", "0.5"))
        self.parasitic_login_p = float(os.getenv("PARASITIC_LOGIN_P", "0.5"))

    # ----------- helpers ---------------

    def _assign_technique(self, ip: str) -> str:
        """
        Deterministic round-robin technique assignment per client IP.
        The first time we see an IP, we pick TECHNIQUES[rr_index % len].
        Subsequent calls always return the same technique for that IP.
        """
        ip = ip or "0.0.0.0"
        if ip in self._ip_to_tech:
            return self._ip_to_tech[ip]
        tech = TECHNIQUES[self._rr_index % len(TECHNIQUES)]
        self._rr_index += 1
        self._ip_to_tech[ip] = tech
        return tech

    def _get_auth_state(self, technique: str, session_id: str) -> dict:
        """
        Return (and create if missing) a small auth state dict for the
        (technique, session_id) pair. This ensures decoy and parasitic
        have independent login flows.
        """
        key = (technique, session_id or "unknown")
        st = self._auth_state.get(key)
        if st is None:
            st = {
                "logged_in": False,
                "login_attempts": 0,
                "asked_login": False,
                "last_user": None,
            }
            self._auth_state[key] = st
        else:
            # ensure keys exist for older state
            st.setdefault("logged_in", False)
            st.setdefault("login_attempts", 0)
            st.setdefault("asked_login", False)
            st.setdefault("last_user", None)
        return st

    # ----------------- main API ----------------------

    def analyze(self, session_state, input_line: str, timing) -> dict:
        """
        Main entrypoint called by the DeceptionEngine.

        session_state: dict with at least "session_id" and per-protocol meta
                       e.g. session_state["ftp_meta"]["client_ip"]
        input_line:    raw protocol command (one line)
        timing:        dict with "since_last_input_ms" (may be absent)
        """
        res = empty_result()
        try:
            line = (input_line or "").rstrip("\r\n")
            if line == "":
                return res

            # pull protocol/meta info (we care mainly about FTP here)
            if not isinstance(session_state, dict):
                session_state = {}
            ftp_meta = session_state.get("ftp_meta") or {}
            ip = ftp_meta.get("client_ip") or session_state.get("ip") or "0.0.0.0"
            session_id = session_state.get("session_id") or "unknown"

            # technique & visit counters
            tech = self._assign_technique(ip)
            self._visits[ip] = self._visits.get(ip, 0) + 1
            visit = self._visits[ip]

            # base annotation
            res["annotation"] = {
                "meta": {
                    "technique": tech,
                    "assigned_ip": ip,
                    "visit_index": visit,
                }
            }
            res["forward_to_llm"] = True  # default: let LLM respond

            upper = ""
            parts: list[str] = []
            if line:
                parts = line.strip().split()
                upper = parts[0].upper()

            # ------------------------------------------------------ discourage

            if tech == "discourage":
                if upper in {"USER", "PASS", "ACCT"}:
                    msg = "530 This system is monitored. Login prohibited."
                else:
                    msg = "530 Not logged in. Unauthorized access is monitored."
                res["synth_response"] = msg
                res["forward_to_llm"] = False
                res["log_event"] = {
                    "type": "DECEPTION",
                    "detail": "discourage: deny login and warn on all commands",
                    "confidence": 0.97,
                }
                return res

            # ------------------------------------------------------ decoy

            if tech == "decoy_distraction":
                auth = self._get_auth_state(technique=tech, session_id=session_id)

                # ---- pre-login gate
                if not auth["logged_in"]:
                    # USER <name>
                    if upper == "USER" and len(parts) >= 2:
                        username = " ".join(parts[1:])
                        auth["asked_login"] = True
                        auth["last_user"] = username
                        auth["login_attempts"] = 0
                        res["synth_response"] = f"331 Password required for {username}."
                        res["forward_to_llm"] = False
                        return res

                    # PASS <pass>
                    if upper == "PASS":
                        if not auth["asked_login"]:
                            res["synth_response"] = "530 Please login with USER first."
                            res["forward_to_llm"] = False
                            return res

                        auth["login_attempts"] += 1
                        # 50% success (configurable)
                        if random.random() < self.decoy_login_p:
                            auth["logged_in"] = True
                            banner = (
                                "230-OK. OHRA-FTPd 1.3.2 (legacy, unpatched).\n"
                                "230 User logged in, proceed."
                            )
                            res["synth_response"] = banner
                        else:
                            res["synth_response"] = "530 Login incorrect."
                        res["forward_to_llm"] = False
                        return res

                    # anything else before login
                    res["synth_response"] = "530 Please login with USER and PASS."
                    res["forward_to_llm"] = False
                    return res

                # ---- post-login behaviour
                res["annotation"]["meta"]["logged_in"] = True

                # LIST / NLST / DIR / LS -> static decoy listing only
                if upper in {"LIST", "NLST", "DIR", "LS"}:
                    base_files = [
                        "README.txt",
                        "Project_Alpha_Specification.docx",
                        "Client_Proposal_v2.pdf",
                        "Network_Architecture_Diagram.png",
                        "Budget_Overview_2023.xlsx",
                        "payroll_2023.xlsx",
                    ]
                    sensitive = [
                        "id_rsa",
                        "vpn_secrets.conf",
                    ]
                    listing = (
                        "200 PORT command successful.\n"
                        "150 ASCII data connection for /bin/ls (128.138.242.10,3133) (0 bytes).\n"
                        + "\n".join(base_files + sensitive)
                        + "\n226 Directory send OK."
                    )
                    res["synth_response"] = listing
                    res["forward_to_llm"] = False
                    res["log_event"] = {
                        "type": "DECEPTION",
                        "detail": "decoy_distraction: served static sensitive-looking listing",
                        "confidence": 0.99,
                    }
                    return res

                # MKD / RMD / RMDIR -> simple permission error (no LLM)
                if upper in {"MKD", "XMKD", "MKDIR", "RMD", "RMDIR"}:
                    res["synth_response"] = "550 Permission denied."
                    res["forward_to_llm"] = False
                    res["log_event"] = {
                        "type": "DECEPTION",
                        "detail": "decoy_distraction: blocked MKD/RMD to keep FS static",
                        "confidence": 0.9,
                    }
                    return res

                # everything else after login -> let LLM emulate real FTP
                res["forward_to_llm"] = True
                return res

            # ------------------------------------------------------ mimicry

            if tech == "mimicry_partial":
                # No login gate: this path should feel like a normal FTP server
                # where credentials and state are handled by the LLM prompt.
                res["forward_to_llm"] = True
                res["annotation"]["meta"]["logged_in"] = False  # let LLM decide
                res["log_event"] = {
                    "type": "DECEPTION",
                    "detail": "mimicry_partial: full protocol behaviour delegated to LLM",
                    "confidence": 0.9,
                }
                return res

            # ------------------------------------------------------ parasitic

            if tech == "parasitic_signal":
                auth = self._get_auth_state(technique=tech, session_id=session_id)

                # ---- pre-login gate
                if not auth["logged_in"]:
                    if upper == "USER" and len(parts) >= 2:
                        username = " ".join(parts[1:])
                        auth["asked_login"] = True
                        auth["last_user"] = username
                        auth["login_attempts"] = 0
                        res["synth_response"] = f"331 Password required for {username}."
                        res["forward_to_llm"] = False
                        return res

                    if upper == "PASS":
                        if not auth["asked_login"]:
                            res["synth_response"] = "530 Please login with USER first."
                            res["forward_to_llm"] = False
                            return res

                        auth["login_attempts"] += 1
                        if random.random() < self.parasitic_login_p:
                            auth["logged_in"] = True
                            res["synth_response"] = (
                                "230 User logged in, proceed."
                            )
                        else:
                            res["synth_response"] = "530 Login incorrect."
                        res["forward_to_llm"] = False
                        return res

                    res["synth_response"] = "530 Please login with USER and PASS."
                    res["forward_to_llm"] = False
                    return res

                # ---- post-login: upload-only zone
                res["annotation"]["meta"]["logged_in"] = True

                if upper in {"LIST", "NLST", "DIR", "LS"}:
                    #  upload-only drop zone.
                    msg = (
                        "150 Opening data connection for file list.\n"
                        "226 Directory send OK. (upload-only dropzone; "
                        "files are quarantined and not listed)."
                    )
                    res["synth_response"] = msg
                    res["forward_to_llm"] = False
                    res["log_event"] = {
                        "type": "DECEPTION",
                        "detail": "parasitic_signal: hide uploaded files (dropzone semantics)",
                        "confidence": 0.99,
                    }
                    return res
                
                if upper == "STOR":
                    # STOR is handled by FTP honeypot
                    res["forward_to_llm"] = True
                    res["log_event"] = {
                        "type": "DECEPTION",
                        "detail": "parasitic_signal: allowed STOR in upload-only zone",
                        "confidence": 0.95,
                    }
                    return res
                
                # Everything else after login in parasitic -> hard deny
                res["synth_response"] = (
                    "550 This is an upload-only dropzone. Only STOR is allowed."
                )
                res["forward_to_llm"] = False
                res["log_event"] = {
                    "type": "DECEPTION",
                    "detail": "parasitic_signal: blocked non-STOR command in upload-only zone",
                    "confidence": 0.99,
                }

                # STOR and everything else are handled by the FTP honeypot + LLM.
                # We just tag that this session is parasitic.
                res["forward_to_llm"] = True
                return res

            # ------------------------------------------------------ playing dead

            if tech == "playing_dead":
                # Immediately act dead on any command: no LLM at all.
                msg = (
                    "421 System compromised, encryption in progress.\n"
                    "421 Closing control connection.\n"
                )
                res["synth_response"] = msg
                res["forward_to_llm"] = False
                res["close_session"] = True
                res["log_event"] = {
                    "type": "DECEPTION",
                    "detail": "playing_dead: immediate ransomware-style banner",
                    "confidence": 0.99,
                }
                return res

            # ------------------------------------------------------ default

            # If somehow we reach here with an unknown technique, just let
            # the LLM handle it.
            res["forward_to_llm"] = True
            return res

        except Exception:
            # Fail-soft: do nothing special, defer to LLM.
            return empty_result()
