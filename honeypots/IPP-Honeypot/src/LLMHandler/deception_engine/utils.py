
import os, json
from typing import Dict, Any

def _jsonl(path: str, obj: Dict[str, Any]) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")
    except Exception:
        pass

def _lev(a: str, b: str) -> int:
    if a is None: a = ""
    if b is None: b = ""
    if a == b: return 0
    la, lb = len(a), len(b)
    if la == 0: return lb
    if lb == 0: return la
    if la < lb:
        a, b = b, a
        la, lb = lb, la
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0]*lb
        for j, cb in enumerate(b, 1):
            cur[j] = min(cur[j-1] + 1, prev[j] + 1, prev[j-1] + (0 if ca == cb else 1))
        prev = cur
    return prev[-1]

def empty_result() -> Dict[str, Any]:
    return {
        "action": "pass",
        "synth_response": None,
        "forward_to_llm": True,
        "annotation": None,
        "log_event": None,
        "priority": 0,
    }
