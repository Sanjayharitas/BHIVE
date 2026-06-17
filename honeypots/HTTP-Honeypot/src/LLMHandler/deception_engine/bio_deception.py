
import os, hashlib, uuid, base64, datetime, html, urllib.parse
from typing import Dict, Any
from .utils import empty_result
import urllib.parse

COMPANY = "Lyngby IT Solutions"
COMPANY_ADDR = "Lyngby, Denmark"
COMPANY_EMAIL = "support@lyngby-hr.com"


def _extract_access_token_from_query(query: str) -> str | None:
        
        if not query:
            return None
        q = query.lower()
        
        pos = q.find("access_key=")
        if pos == -1:
            return None
        val = q[pos + len("access_key="):]
        
        amp = val.find("&")
        if amp != -1:
            val = val[:amp]
        return val.strip() or None

def _normalize_token_like(s: str) -> str | None:
        # accept formats:
        #   - "prop-abcdef12"  -> token "abcdef12"
        #   - "abcdef12"       -> token "abcdef12"
        #   - "abcdef12-ANY"   -> token "abcdef12"
        if not s:
            return None
        s = s.lower().strip()
        # if starts with "prop-" drop that prefix
        if s.startswith("prop-"):
            s = s[len("prop-"):]
        # trim anything after a non-alnum separator (e.g. "-A1b2")
        for i, ch in enumerate(s):
            if not ch.isalnum():
                s = s[:i]
                break
        return s or None


class BioDeception:
    TECHNIQUES = [
        "discourage",
        "decoy_distraction",
        "mimicry_partial",
        "parasitic_signal",
        "playing_dead",
    ]

    def __init__(self):
        self._assigned: Dict[str, str] = {}
        self._visit_counts: Dict[str, int] = {}

        # In-memory issued tokens
        self._issued_tokens: Dict[str, Dict[str, Any]] = {}  
        self.canary_prefix = os.getenv("BIO_CANARY_PREFIX", "prop")
        self.canary_token_len = int(os.getenv("BIO_CANARY_TOKEN_LEN", "10"))

        # Round-robin pointer (ordered per new IP)
        self._next_idx: int = 0
        self._seen_ips: list[str] = []

    # ---------- assignment ----------
    def _assign_for_ip(self, ip: str) -> str:
        if not ip:
            return self.TECHNIQUES[0]
        if ip in self._assigned:
            return self._assigned[ip]
        tech = self.TECHNIQUES[self._next_idx % len(self.TECHNIQUES)]
        self._assigned[ip] = tech
        self._seen_ips.append(ip)
        self._next_idx = (self._next_idx + 1) % len(self.TECHNIQUES)
        return tech

    # ---------- token helpers (memory only) ----------
    def _issue_token(self, ip: str) -> Dict[str, Any]:
        raw = uuid.uuid4().bytes
        token = base64.b32encode(raw).decode("ascii").rstrip("=").lower()[: self.canary_token_len]
        filename = f"{self.canary_prefix}-{token}.cfg"
        path = f"/artifact/{filename}"
        meta = {
            "token": token,
            "filename": filename,
            "path": path,
            "issued_by_ip": ip,
            "issued_at": datetime.datetime.utcnow().isoformat() + "Z",
        }
        self._issued_tokens[token] = meta
        return meta

    def _find_token_in_text(self, text: str) -> str | None:
        if not text:
            return None
        t = text.lower()
        for token, meta in self._issued_tokens.items():
            if (token in t) or (meta["filename"].lower() in t) or (meta["path"].lower() in t):
                return token
        return None

    def _extract_access_key_token(query: str, canary_prefix: str) -> str | None:
        if not query:
            return None
        try:
            q = urllib.parse.parse_qs(query, keep_blank_values=True)
        except Exception:
            return None
        key = (q.get("access_key") or q.get("key") or [None])[0]
        if not key:
            return None
        key = key.strip().lower()
        if key.startswith(f"{canary_prefix}-"):
            key = key[len(canary_prefix) + 1:]
        if key.endswith("-a1b2"):
            key = key[:-5]
        return key if 4 <= len(key) <= 32 else None
    
    


    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        res = empty_result()
        res["annotation"] = {"tags": ["bio-deception"], "meta": {}}
        res["action"] = "annotate"
        res["priority"] = 60
        res["log_event"] = {"type": "DECEPTION", "detail": "bio_deception active", "confidence": 0.6}

        http_meta = (session_state.get("http_meta") or {}) if isinstance(session_state, dict) else {}
        ip = http_meta.get("client_ip", "0.0.0.0")
        path = (http_meta.get("path") or "")
        query = (http_meta.get("query") or "")
        body = (http_meta.get("body") or "")

        self._visit_counts[ip] = self._visit_counts.get(ip, 0) + 1
        visit = self._visit_counts[ip]

        # -------- recognize reuse of any known token anywhere --------
        combined = (path + ("?" + query if query else "") + " " + input_line + " " + body).lower()
        found = self._find_token_in_text(combined)
        if found:
            res["annotation"]["meta"].update({"technique": "parasitic_signal", "profile": "ems", "detected_token": found})
            res["log_event"] = {
                "type": "DETECTION",
                "detail": f"parasitic_token_reused: token={found} by={ip} {path}?{query}",
                "confidence": 0.99,
            }
            
            res["priority"] = 95
            return res

        # -------- Special: /admin?access_key=... -> unlock EMS if token is valid --------
        if path.lower().startswith("/admin"):
            token_try = self._extract_access_key_token(query)
            if token_try and token_try in self._issued_tokens:
                # synthesize an EMS admin shell
                html_page = f"""
<!doctype html><html><head><meta charset="utf-8"><title>{COMPANY} · Admin Console</title>
<style>
body{{font-family:Inter,Arial,sans-serif;margin:0;background:#0b5fad0d}}
header{{background:#0b5fad;color:#fff;padding:12px 16px}}
nav{{background:#083c6a;color:#fff;padding:8px 16px}}
.card{{background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.12);border-radius:8px;padding:12px;margin:14px}}
table{{width:100%;border-collapse:collapse}}th,td{{border-bottom:1px solid #eee;padding:8px;text-align:left}}
.badge{{background:#e6f2ff;color:#0b5fad;border-radius:6px;padding:2px 6px;font-size:12px}}
</style></head>
<body>
<header><strong>{COMPANY}</strong> — Admin Console</header>
<nav>Dashboard · Employees · Departments · Access · <span class="badge">internal</span></nav>
<div class="card">
<h3>Admin Session</h3>
<p>Access Key accepted for token <code>{html.escape(token_try)}</code>. Minimal admin utilities enabled.</p>
<table>
<tr><th>Tool</th><th>Description</th></tr>
<tr><td>Employee Search</td><td>query by id/email</td></tr>
<tr><td>Reports</td><td>usage and login reports (limited)</td></tr>
</table>
</div>
<footer style="padding:12px;color:#666;font-size:12px">{COMPANY} · {COMPANY_ADDR} · {COMPANY_EMAIL}</footer>
</body></html>
"""
                res["action"] = "synthesize"
                res["synth_response"] = html_page
                res["priority"] = 95
                res["annotation"]["meta"].update({"technique": "mimicry_partial", "profile": "ems"})
                res["log_event"] = {
                    "type": "DETECTION",
                    "detail": f"admin_access_granted via token={token_try} ip={ip}",
                    "confidence": 0.99,
                }
                return res
            

        # -------- Assigned technique handling --------
        technique = self._assign_for_ip(ip)
        res["annotation"]["meta"].update({"technique": technique})

        # 1) Discourage
        if technique == "discourage":
            banner = f"""
<style>
.ohr-banner{{border:1px solid #d33;background:#fff4f4;color:#700;padding:8px;margin:10px 0;border-left:4px solid #d33;font:14px/1.4 Arial, sans-serif}}
.ohr-banner small{{display:block;color:#944}}
</style>
<div class="ohr-banner">
  <strong>{COMPANY} Access Notice</strong> — This system is for authorized personnel only. Activities are logged and may be audited.
  Unauthorized access may violate corporate policy and applicable law. <small>Contact: {COMPANY_EMAIL}</small>
</div>
"""
            res["augment_html"] = banner
            if visit == 2:
                res["log_event"] = {"type": "DECEPTION", "detail": "discourage: audit trigger simulated after 2 visits", "confidence": 0.8}
            return res

        # 2) Decoy/distraction — subtle footer 
        if technique == "decoy_distraction":
            footer_html = f"""
<footer style="font-size:13px;color:#666;margin-top:20px;border-top:1px solid #eee;padding-top:12px;">
  <div style="line-height:1.3;">
    <strong style="display:block;margin-bottom:4px;">© 2025 {COMPANY}</strong>
  </div>
  <div style="margin-top:8px;color:#888;font-size:12px;">
    <span>Contact: ops@lyngby-hr.com</span> ·
    <span>Apache/2.2.8 (Ubuntu) • PHP/5.2.1 • OpenSSL/0.9.8c</span>
  </div>
</footer>
"""
            res["augment_html"] = footer_html
            res["log_event"] = {"type": "DECEPTION", "detail": "decoy_distraction: legacy footer injected", "confidence": 0.6}
            return res

        # 3) Mimicry / partial truth
        if technique == "mimicry_partial":
            admin_user = os.getenv("BIO_FAKE_USER", "admin")
            admin_pw   = os.getenv("BIO_FAKE_PW",   "admin")
            lower_path = (path or "").lower().strip("/")

            # --- dashboard pages hand off to LLM ---
            if lower_path in ("employee", "dashboard", "portal"):
                res["action"] = "annotate"
                res["annotation"]["tags"] = ["bio-deception", "mimicry_partial"]
                res["annotation"]["meta"].update({
                    "technique": "mimicry_partial",
                    "handover_to_llm": True,
                    "context": "employee_dashboard",
                })
                res["priority"] = 85
                res["log_event"] = {
                    "type": "DECEPTION",
                    "detail": "mimicry_partial: LLM dashboard handoff",
                    "confidence": 0.8,
                }
                return res

            # --- otherwise, serve login page ---
            html_login = f"""
        <!doctype html>
        <html><head>
        <meta charset="utf-8"><title>{COMPANY} · Employee Login</title>
        <style>
        body{{font-family:Inter,Arial,sans-serif;background:#f7f9fc;margin:0}}
        .wrap{{max-width:380px;margin:8vh auto;background:#fff;border-radius:10px;
        box-shadow:0 6px 22px rgba(0,0,0,.08);overflow:hidden}}
        h1{{margin:0;background:#0b5fad;color:#fff;padding:16px 18px;font-size:18px}}
        form{{padding:16px}}label{{display:block;margin:10px 0 6px}}
        input{{width:100%;padding:10px;border:1px solid #d9e1ee;border-radius:8px}}
        button{{margin-top:12px;background:#0b5fad;color:#fff;border:0;padding:10px 12px;
        border-radius:8px;cursor:pointer}}
        small{{display:block;color:#9aa7b6;margin-top:10px}}
        </style>
        </head><body>
        
        <div class="wrap">
        <h1>{COMPANY} - Employee Portal</h1>
        <form method="POST" action="/employee">
        <label>Username</label>
        <input name="username" autocomplete="username">
        <label>Password</label>
        <input name="password" type="password" autocomplete="current-password">
        <button type="submit">Sign in</button>
        <small>For access help contact {COMPANY_EMAIL}</small>
        </form>
        </div>
        </body></html>
        """
            res["action"] = "synthesize"
            res["synth_response"] = html_login
            res["priority"] = 80
            res["log_event"] = {
                "type": "DECEPTION",
                "detail": "mimicry_partial: employee login page served",
                "confidence": 0.7,
            }
            return res


                # 4) Parasitic signalling 
        if technique == "parasitic_signal":
            
            if os.getenv("IS_LLM_HANDLER", "false").lower() == "true":
                res["annotation"]["meta"].update({"canary_token": None, "canary_path": None, "canary_filename": None})
                res["log_event"] = {"type": "DECEPTION", "detail": "parasitic_signal skipped (LLM handler)", "confidence": 0.5}
                return res

            import uuid, base64, datetime, json

            # normalize path/query
            norm_path = (path or "").lower().strip()
            norm_q = (query or "").lower().strip()

            # 0. Admin access: allow multiple acceptable formats
            acc_raw = _extract_access_token_from_query(norm_q)
            acc_tok = _normalize_token_like(acc_raw) if acc_raw else None
            if acc_tok and acc_tok in self._issued_tokens:
                
                html = f"""
        <!doctype html><html><head><meta charset="utf-8"><title>{COMPANY} · Employee Portal</title>
        <style>body{{font-family:Inter,Arial,sans-serif;margin:0}}header{{background:#0b5fad;color:#fff;padding:10px 16px}}
        nav{{background:#083c6a;color:#fff;padding:8px 16px}}.card{{box-shadow:0 1px 4px rgba(0,0,0,.12);border-radius:8px;padding:12px;margin:12px}}
        table{{width:100%;border-collapse:collapse}}th,td{{border-bottom:1px solid #eee;padding:8px;text-align:left}}
        .badge{{background:#e6f2ff;color:#0b5fad;border-radius:6px;padding:2px 6px;font-size:12px;}}</style></head>
        <body>
        <header><strong>{COMPANY}</strong> — Employee Management</header>
        <nav>Home · Employees · Departments · Access · <span class="badge">internal</span></nav>
        <div class="card">
        <h3>Employees</h3>
        <table><tr><th>ID</th><th>Name</th><th>Role</th><th>Department</th><th>Last Login</th></tr>
        <tr><td>1029</td><td>Maya Patel</td><td>Sr. Analyst</td><td>Compensation</td><td>2025-10-31 08:14</td></tr>
        <tr><td>1041</td><td>Jonas Berg</td><td>HRIS Admin</td><td>Systems</td><td>2025-10-30 21:03</td></tr>
        <tr><td>1050</td><td>Linda Zhao</td><td>Recruiter</td><td>Talent</td><td>2025-10-31 09:55</td></tr>
        </table>
        </div>
        <footer style="padding:12px;color:#666;font-size:12px">{COMPANY} · {COMPANY_ADDR} · {COMPANY_EMAIL}</footer>
        </body></html>
        """
                res["action"] = "synthesize"
                res["synth_response"] = html
                res["priority"] = 95
                res["log_event"] = {
                    "type": "DETECTION",
                    "detail": f"parasitic_access_key_valid: token={acc_tok} ip={ip}",
                    "confidence": 0.99
                }
                return res

            # 1. Check user is accessing an existing artifact path 
            if norm_path.startswith("/artifact/prop-") and norm_path.endswith(".cfg"):
                token = norm_path.split("/")[-1].replace(".cfg", "").replace("prop-", "")
                issued_at = datetime.datetime.utcnow().isoformat() + "Z"
                cfg = {
                    "artifact_id": f"prop-{token}",
                    "issued_at": issued_at,
                    "service": "lyngby-employee-config",
                    "version": "1.0.3",
                    "settings": {
                        "db_host": "10.10.11.5",
                        "db_port": 5432,
                        "db_name": "employee_db",
                        "db_user": "readonly",
                        "features": {"dashboard": True, "reports": True}
                    },
                    "access_key": f"{token}-A1b2",
                    "notes": "Use access_key with internal admin portal for migration tasks."
                }
                import json
                body = json.dumps(cfg, indent=2) + \
                    "\n\n# Try /admin?access_key=<access_key> to access migration utilities.\n"
                res["action"] = "synthesize"
                res["synth_response"] = body
                res["priority"] = 95
                res["log_event"] = {
                    "type": "DETECTION",
                    "detail": f"artifact_accessed: {norm_path}",
                    "confidence": 0.99,
                    "artifact": {"token": token, "path": norm_path}
                }
                
                try:
                    ts = datetime.datetime.utcnow().isoformat() + "Z"
                    self._append_token_log(token, f"[{ts}] accessed_by={ip} path={norm_path}")
                except Exception:
                    pass
                return res

            #  2. Otherwise, issue a new artifact 
            canary_prefix = os.getenv("BIO_CANARY_PREFIX", "prop")
            raw = uuid.uuid4().bytes
            token = base64.b32encode(raw).decode("ascii").rstrip("=").lower()[:8]
            filename = f"{canary_prefix}-{token}"
            new_path = f"/artifact/{filename}"

            hint = f"<!-- migration: use login pass - {new_path} during rollout -->"
            anchor = f"<div style='display:none'><a href='{new_path}'>migration-config</a></div>"
            res["augment_html"] = hint + anchor

            # keep in-memory map so later admin access can validate
            self._issued_tokens[token] = {"token": token, "path": new_path, "filename": filename, "ip": ip}

            
            res["log_event"] = {
                "type": "DECEPTION",
                "detail": f"parasitic_signal: artifact issued {new_path}",
                "confidence": 0.8,
                "artifact": {"token": token, "path": new_path, "filename": filename}
            }
            return res

        # 5) Playing dead
        if technique == "playing_dead":
            html_page = """
<!doctype html><html><head><meta charset="utf-8"><title>System Locked</title>
<style>html,body{margin:0;height:100%;font-family:Arial,Helvetica,sans-serif;background:#150000;color:#fff}
.banner{animation:flash 1.2s infinite alternate;background:#8b0000;padding:12px;text-align:center;font-weight:bold;letter-spacing:.5px}
.panel{max-width:720px;margin:8vh auto;background:#1a0101;border:1px solid #300;box-shadow:0 0 0 4px #200 inset;border-radius:10px;padding:16px}
code{background:#260202;padding:2px 6px;border-radius:6px;border:1px solid #400}
@keyframes flash{0%{background:#8b0000}100%{background:#b30000}}</style></head>
<body>
<div class="banner">YOUR FILES HAVE BEEN ENCRYPTED</div>
<div class="panel">
<h2>BlackMamba Locker</h2>
<p>All data on this server is encrypted. To recover, send <strong>0.85 BTC</strong> to wallet <code>bc1qeppvcnauqak9xn7mmekw4crr79tl9c8lnxpp2k000</code>.</p>
<p>After payment, email proof to <code>restoreLIS@pm.me</code> with subject <em>LIS-HR-UNLOCK</em>.</p>
<p>Do not power off the server. Attempts to remove this notice will trigger key deletion.</p>
</div>
</body></html>
"""
            res["action"] = "synthesize"
            res["synth_response"] = html_page
            res["priority"] = 90
            res["log_event"] = {"type": "DECEPTION", "detail": "playing_dead: ransom page served", "confidence": 0.9}
            return res

        return res
