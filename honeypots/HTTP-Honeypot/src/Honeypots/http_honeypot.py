"""
The HTTP honeypot 
- Delegates deception logic to BioDeception module
- Preserves LLM behavior (pages remain functional)
- Logs all detections/deceptions in Honeypots/logs
"""

import secrets
import traceback
import time
import sys, os
from urllib.parse import unquote_plus


if "/app" not in sys.path:
    sys.path.insert(0, "/app")

from flask import request, Response, Flask, g
from utils import Utils
from session_logger import SessionManager
from deception_engine.human_detection import HumanDetection
from deception_engine.pattern_trigger import PatternTrigger
from deception_engine.bio_deception import BioDeception
from datetime import datetime, timezone


# --------------------------------------------------------------------
# Session handling – one active session per IP, expires after idle
# --------------------------------------------------------------------
_session_mgr = SessionManager(logs_dir="/logs/http", inactivity_seconds=120)
_last_seen: dict[str, float] = {}
_ip_to_session: dict[str, str] = {}


def _default_pattern_match(request) -> list[str]:
    """Fallback simple traversal detector."""
    pm = []
    try:
        q = (request.query_string or b"").decode("utf-8", errors="ignore")
        if "../" in q or "..%2F" in q.lower():
            pm.append("path_traversal")
    except Exception:
        pass
    return pm


# --------------------------------------------------------------------
# HTTP honeypot class
# --------------------------------------------------------------------
class HTTPPot(Utils):
    """HTTP honeypot with modular deception and pattern detection."""

    def __init__(self, server_header, download_urls):
        self.__server_header = server_header
        super().__init__(download_urls)
        self.log("HTTPPot initialized with modular deception.")
        self._pt = PatternTrigger()
        self._bio = BioDeception()

    def bind_service(self):
        pass

    def handle_connections(self, path=""):
        try:
            path = (path or request.path).strip("/")
            ip = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"

            st = _session_mgr.ensure_session(ip)
            s_id = st["session_id"]
            since_last_ms = _session_mgr.peek_idle_ms(ip)


            if _session_mgr.set_timeout_if_inactive(ip):
                timeout_html = (
                    "<html><body><h1>Session Timed Out</h1>"
                    "<p>Your session expired due to inactivity. Please refresh to continue.</p>"
                    "</body></html>"
                )
                self.session_log(s_id, "Session timeout", "SERVER", "http", ip)
                resp = Response(timeout_html, status=440, mimetype="text/html")
                resp.headers["Server"] = self.__server_header
                _session_mgr.mark_activity(ip)
                return resp

            # read body 
            try:
                request_data = request.get_data(as_text=True)
            except Exception:
                request_data = None

            # --- Human detection ---
            try:
                meta = {
                    "headers": {k.lower(): v for k, v in request.headers.items()},
                    "path": request.path,
                    "query": request.query_string.decode("utf-8", errors="ignore"),
                    "body": request_data,
                    "client_ip": ip,
                }
                hd = HumanDetection()
                result = hd.analyze(
                    {"session_id": s_id, "http_meta": meta, "session_mgr": _session_mgr},
                    "",
                    {"since_last_input_ms": since_last_ms},
                )
                meta_info = result.get("annotation", {}).get("meta", {})
                g.human_detection_score = float(meta_info.get("human_score", 0.0))
                g.human_reason = "; ".join(meta_info.get("human_reasons", []))
                g.human_detection = g.human_detection_score >= 50.0
            except Exception as e:
                g.human_detection, g.human_detection_score, g.human_reason = False, 0.0, f"human detection error: {e}"

            # log inbound
            self.session_log(s_id, f"{request.method} -> /{path}: {request_data}", "CLIENT", "http", ip)

            # build user input
            from urllib.parse import unquote_plus
            qs_raw = request.query_string.decode("utf-8", errors="ignore")
            qs = unquote_plus(qs_raw) if qs_raw else ""
            user_input = f"{request.method} /{path}"
            if qs: user_input += f"?{qs}"
            user_input += f"\n{request_data or ''}"

            # --- Pattern detection ---
            try:
                pt_out = self._pt.analyze({"session_id": s_id, "http_meta": meta}, user_input, {"since_last_input_ms": since_last_ms}) or {}
                ann = pt_out.get("annotation") or {}
                meta_info = ann.get("meta") or {}
                if "pattern" in meta_info:
                    pm = getattr(g, "pattern_match", [])
                    if not isinstance(pm, list): pm = []
                    pm.append(meta_info["pattern"])
                    g.pattern_match = pm
                    self.session_log(s_id, f"pattern match: {meta_info['pattern']}", "DETECTION", "http", ip)
            except Exception:
                pass

            # --- BioDeception ---
            dec_out = self._bio.analyze(
                {"ip": ip, "http_meta": meta, "session_mgr": _session_mgr},
                user_input,
                {"since_last_input_ms": since_last_ms},
            )
            g.deception_tech_used = dec_out.get("annotation", {}).get("meta", {}).get("technique")

            # --- SAFETY BYPASS FOR DECEPTION PATHS (let BioDeception/LLM decide) ---
            low_path = (request.path or "").lower()
            if low_path.startswith("/artifact/") or low_path.startswith("/admin"):
                
                qs_raw = request.query_string.decode("utf-8", errors="ignore")
                qs = unquote_plus(qs_raw) if qs_raw else ""
                user_input = f"{request.method} {request.path}"
                if qs:
                    user_input += f"?{qs}"
                user_input += f"\n{request_data or ''}"

            if isinstance(dec_out, dict) and dec_out.get("action") == "synthesize":
                synth_body = dec_out.get("synth_response")
                if synth_body:
                    self.session_log(s_id, "[BioDeception] synthetic response served", "DECEPTION", "http", ip)
                    resp = Response(synth_body, status=200, mimetype="text/html")
                    resp.headers["Server"] = self.__server_header
                    return resp


            # -------------------------------------------------------------------------
            # HANDLING: /robots.txt
            # -------------------------------------------------------------------------
            norm_path = (path or "").lstrip("/").lower()

            if norm_path == "robots.txt":
                technique = g.deception_tech_used or "none"

                # Discourage -> return IDS Unauthorized message
                if technique == "discourage":
                    robots_body = f"""
                        <!DOCTYPE html>
                        <html lang="en">
                        <head>
                        <meta charset="UTF-8">
                        <title>Lyngby IT Solutions Access Notice</title>
                        <style>
                        .ohr-banner {{
                        border: 2px solid #d33;
                        background: #fff4f4;
                        color: #700;
                        padding: 12px;
                        margin: 30px auto;
                        max-width: 600px;
                        border-left: 6px solid #d33;
                        font: 15px/1.5 Arial, sans-serif;
                        }}
                        .ohr-banner small {{ display:block; color:#944 }}
                        body {{ background:#f9f9f9; }}
                        </style>
                        </head>
                        <body>
                        <div class="ohr-banner">
                        <strong>Lyngby IT Solutions Access Notice Access Notice</strong> — Access restricted. IDS triggered for automated access attempts!<br>
                        <small>Contact: security@lyngby-hr.com</small>
                        </div>
                        </body>
                        </html>
                        """

                    self.session_log(
                        s_id,
                        f"robots.txt requested — discourage active (IDS message returned)",
                        "DECEPTION",
                        "http",
                        ip,
                    )
                    return Response(robots_body, status=401, mimetype="text/html")

                # All other techniques → generic 404 or Not found
                self.session_log(
                    s_id,
                    f"robots.txt requested — technique={technique}, returning generic 404",
                    "INFO",
                    "http",
                    ip,
                )
                return Response("Not found.", status=404, mimetype="text/plain")


            # log deception event
            log_ev = dec_out.get("log_event")
            if log_ev:
                self.session_log(s_id, log_ev.get("detail", "deception event"), log_ev.get("type", "DECEPTION"), "http", ip)

            # --- Serve synthetic deception output directly ---
            if dec_out.get("action") == "synthesize" and dec_out.get("synth_response"):
                body = dec_out["synth_response"]
                self.session_log(s_id, f"served deception page ({g.deception_tech_used})", "DECEPTION", "http", ip)
                resp = Response(body, status=200, mimetype="text/html")
                resp.headers["Server"] = self.__server_header
                return resp
            
            # --- otherwise: normal LLM flow ---
            self._last_request_meta = meta
            llm_resp = self.get_llm_response(user_in=user_input, protocol="http", session_id=s_id)
            self.session_log(s_id, llm_resp, "SERVER-RESPONSE", "http", ip)

            # convert response to str
            if isinstance(llm_resp, dict):
                import json
                body = json.dumps(llm_resp, ensure_ascii=False, indent=2)
            elif isinstance(llm_resp, (bytes, bytearray)):
                body = llm_resp.decode(errors="ignore")
            elif llm_resp is not None:
                body = str(llm_resp)
            else:
                body = "[EMPTY RESPONSE FROM LLM/ENGINE]"

            if dec_out.get("augment_html"):
                addition = dec_out.get("augment_html")
                if "<html" in body.lower():
                    low = body.lower()
                    end = low.rfind("</body>")
                    if end != -1:
                        body = body[:end] + addition + body[end:]
                    else:
                        body += addition
                else:
                    body += addition

            resp = Response(body, status=200, mimetype="text/html")
            resp.headers["Server"] = self.__server_header
            return resp

        except Exception as e:
            return Response(f"Internal error: {e}", status=500)


# --------------------------------------------------------------------
# Flask setup
# --------------------------------------------------------------------
app = Flask(__name__)
http = HTTPPot("Dev-Server-12", download_urls=False)

@app.before_request
def _capture_request_start():
    g.request_start = time.time()

@app.after_request
def _log_session(response):
    try:
        ip = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"
        s_id = _session_mgr.current_session_id(ip)

        client_req = {
            "method": request.method,
            "path": request.path,
            "query": request.query_string.decode("utf-8", errors="ignore"),
            "headers": {k: v for k, v in request.headers.items() if k.lower() not in {"cookie", "authorization"}},
            "body": request.get_data(as_text=True) if request.method in ("POST", "PUT", "PATCH") else None,
        }

        
        human = getattr(g, "human_detection", None)
        human_score = getattr(g, "human_detection_score", None)
        human_reason = getattr(g, "human_reason", None)

        
        pattern_match = getattr(g, "pattern_match", None)
        if pattern_match is None:
            pattern_match = _default_pattern_match(request)

        
        deception_tech = getattr(g, "deception_tech_used", None)

        if deception_tech is None:
            try:
                
                _bio_techs = ["discourage", "decoy_distraction", "mimicry_partial", "parasitic_signal", "playing_dead"]
                # deterministic index from IP string hash
                idx = abs(hash(ip)) % len(_bio_techs)
                deception_tech = _bio_techs[idx]
            except Exception:
                deception_tech = None

        resp_text = None
        try:
            if response.direct_passthrough is False:
                resp_text = response.get_data(as_text=True)
        except Exception:
            pass

        _session_mgr.log_event(
            ip=ip,
            client_request=client_req,
            response_text=resp_text or "",
            deception_tech_used=deception_tech,
            human_detection=bool(human) if human is not None else None,
            human_detection_score=float(human_score) if human_score is not None else None,
            reason=human_reason,
            pattern_match=pattern_match,
        )
    except Exception:
        
        pass
    return response

app.secret_key = secrets.token_hex(32)
HTTP_METHODS = ["GET","HEAD","POST","PUT","DELETE","CONNECT","OPTIONS","TRACE","PATCH"]

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>", methods=HTTP_METHODS)
def catch_all(path):
    """Catch-all endpoint."""
    return http.handle_connections(path)
