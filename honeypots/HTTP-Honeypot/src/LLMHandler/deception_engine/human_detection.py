import re, statistics
from typing import Dict, Any
from datetime import datetime
from .utils import empty_result

# --- Detection patterns ---
HUMAN_BROWSERS = re.compile(
    r"(mozilla|chrome|firefox|safari|edge|edg|brave|chromium|opera|opr)", re.I
)
BOT_AGENTS = re.compile(
    r"(curl|wget|bot|crawler|spider|python-requests|libwww|go-http-client)", re.I
)

COMMON_WEB_WORDS = set("""
home about contact login logout register services products dashboard help support profile api docs index main admin
search signup signin account user blog article privacy terms policy careers pricing status download upload project
team developer auth feedback store catalog shop portal
""".split())

PASTE_SIGNS = re.compile(r"[\u200b\u200c\u200d\uFEFF\u2060]|[\u2018\u2019\u201C\u201D]|[\t\n\r]")


# --- Helper utilities ---
def _lev(a: str, b: str) -> int:
    if a == b: return 0
    if not a: return len(b)
    if not b: return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _is_misspelling(token: str) -> bool:
    t = re.sub(r"[^a-z]", "", token.lower())
    if len(t) < 4 or t in COMMON_WEB_WORDS:
        return False
    dists = [_lev(t, w) for w in COMMON_WEB_WORDS if abs(len(w) - len(t)) <= 2]
    return (min(dists) if dists else 3) >= 3


def _coalesce_headers(session_state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Merge all possible header dicts into one lowercase map.
    """
    merged = {}
    candidates = [
        (session_state.get("http_meta", {}) or {}).get("headers"),
        ((session_state.get("http_meta", {}) or {}).get("client_request") or {}).get("headers"),
        (session_state.get("client_request", {}) or {}).get("headers"),
        (session_state.get("request", {}) or {}).get("headers"),
        (session_state.get("last_request", {}) or {}).get("headers"),
    ]
    for hdrs in candidates:
        if isinstance(hdrs, dict):
            for k, v in hdrs.items():
                merged[str(k).lower()] = v
        elif isinstance(hdrs, (list, tuple)):
            for pair in hdrs:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    k, v = pair
                    merged[str(k).lower()] = v
    return merged


def _extract_headers_ci(headers: Dict[str, Any], name: str) -> str:
    return headers.get(name.lower(), "")


def _extract_meta(session_state, timing, debug: bool = False):
    # Combine everything into a single string for fallback search
    dump = str(session_state).lower()

    # --- Extract UA heuristically ---
    # Prefer explicit keys, but fall back to full text search
    headers = _coalesce_headers(session_state)
    ua = (
        _extract_headers_ci(headers, "user-agent")
        or _extract_headers_ci(headers, "sec-ch-ua")
        or _extract_headers_ci(headers, "sec-ch-ua-platform")
        or ""
    )
    if not ua:
        match = re.search(r"(mozilla|chrome|firefox|safari|edge|brave|opr|chromium)", dump)
        if match:
            ua = match.group(0)

    # --- Accept-Language detection ---
    al = _extract_headers_ci(headers, "accept-language") or ""
    if not al and "accept-language" in dump:
        al = "detected"

    # --- Extract path/query/body safely ---
    meta = (session_state.get("http_meta") or {}) if isinstance(session_state, dict) else {}
    path = meta.get("path") \
           or (session_state.get("client_request", {}) or {}).get("path") \
           or (session_state.get("request", {}) or {}).get("path") \
           or ""
    query = meta.get("query") \
            or (session_state.get("client_request", {}) or {}).get("query") \
            or (session_state.get("request", {}) or {}).get("query") \
            or ""
    body = meta.get("body") \
           or (session_state.get("client_request", {}) or {}).get("body") \
           or (session_state.get("request", {}) or {}).get("body") \
           or ""

    req_idx = int(meta.get("request_index", 0) or 0)
    delta_ms = int(round((timing or {}).get("since_last_input_ms", 0) or 0))

    if debug:
        print(f"[HD-FLAT] UA='{ua}' AL='{al}' path='{path}'")

    return ua, al, path, query, body, req_idx, delta_ms


# --- Main detection ---
class HumanDetection:
    """Weighted, smoothed human-score evaluation with revisit + behaviour cues."""

    def __init__(self, sensitivity: float = 0.5, debug: bool = False):
        self.sensitivity = sensitivity
        self.debug = debug

    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        res = empty_result()
        ua, accept_lang, path, query, body, req_idx, delta_ms = _extract_meta(session_state, timing, self.debug)
        

        sid = session_state.get("session_id")
        sm = session_state.get("session_mgr")

        score, reasons = 50, []

        # --- Browser / Header Checks ---
        if ua and HUMAN_BROWSERS.search(ua):
            score += 40
            reasons.append(f"Browser-like User-Agent detected ({ua[:50]})")
        elif not ua or BOT_AGENTS.search(ua):
            score -= 20
            reasons.append("Bot-like or missing User-Agent")

        if accept_lang:
            score += 5
            reasons.append("Accept-Language present")

        # --- robots.txt behaviour ---
        if req_idx in (1, 2) and str(path).lower().strip("/") == "robots.txt":
            score -= 10
            reasons.append("Early /robots.txt access")

        # --- Timing behaviour ---
        if delta_ms > 0:
            if delta_ms < 120:
                score -= 10
                reasons.append(f"Very fast requests ({delta_ms}ms)")
            elif 250 <= delta_ms <= 60000:
                score += 10
                reasons.append(f"Human-like timing ({delta_ms}ms)")

        # --- Copy/paste signals ---
        sample = f"{query} {body}"
        if PASTE_SIGNS.search(sample):
            score += 30
            reasons.append("Copy–paste characters or formatting detected")

        # --- Misspellings (typos) ---
        tokens = re.findall(r"[A-Za-z]{4,}", f"{path} {query}")
        miss = sum(1 for t in tokens[:20] if _is_misspelling(t))
        if miss >= 1:
            bonus = min(10, 10 + miss * 5)
            score += bonus
            reasons.append(f"{miss} likely typos (+{bonus})")

        # --- Revisit behaviour ---
        if sm and hasattr(sm, "get_recent_events") and sid:
            recent = sm.get_recent_events(sid)
            if recent:
                paths = [e.get("path", "") for e in recent[-5:]]
                revisit_count = sum(1 for p in paths if p == path)
                if revisit_count >= 1:
                    bonus = min(20, 5 + revisit_count * 5)
                    score += bonus
                    reasons.append(f"Revisited '{path}' {revisit_count} times (+{bonus})")

                # Timing variability
                times = [e.get("timestamp") for e in recent if isinstance(e.get("timestamp"), (int, float))]
                if len(times) >= 2:
                    intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
                    avg_gap = statistics.mean(intervals)
                    jitter = (max(intervals) - min(intervals)) if len(intervals) > 1 else 0
                    if 0.5 < avg_gap < 60:
                        score += 8
                        reasons.append(f"Average visit gap {avg_gap:.1f}s (+8)")
                    if jitter > 1:
                        score += 5
                        reasons.append(f"Variable timing ±{jitter:.1f}s (+5)")

        # --- Cap and finalize ---
        score = max(0, min(100, score))

        res.update({
            "action": "pass",
            "forward_to_llm": True,
            "annotation": {
                "tags": ["human-score"],
                "meta": {"human_score": score, "human_reasons": reasons},
            },
            "log_event": {
                "type": "INFO",
                "detail": "Human detection evaluated",
                "confidence": min(1.0, score / 100.0),
            },
            "priority": 5,
        })
        return res
