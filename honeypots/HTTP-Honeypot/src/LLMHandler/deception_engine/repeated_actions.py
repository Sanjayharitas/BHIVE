
from typing import Dict, Any, Tuple, List
import time
from .utils import empty_result

class RepeatedActions:
    """
    Detect repeated identical inputs per session within a short window.
    .
    """

    def __init__(self, *args, threshold: int = 3, window_s: int = 10, **kwargs):
        self.threshold = threshold
        self.window_s = window_s
        
        self._store: Dict[str, List[Tuple[float, str]]] = {}

    def analyze(self, session_state: Dict[str, Any], input_line: str, timing: Dict[str, Any]) -> Dict[str, Any]:
        res = empty_result()
        now = time.time()
        sid = session_state.get("session_id") or "default"

        arr = self._store.setdefault(sid, [])
        arr.append((now, input_line))
        
        self._store[sid] = [(t, v) for (t, v) in arr if now - t <= self.window_s]
        # count identical
        same = sum(1 for (_, v) in self._store[sid] if (v or "").strip() == (input_line or "").strip())

        if same >= self.threshold:
            res.update({
                "action": "synthesize",
                "forward_to_llm": False,
                "synth_response": "<html><body>429 Too Many Requests</body></html>",
                "annotation": {"tags": ["ratelimit", "repeat"], "meta": {"count": same}},
                "log_event": {"type": "DECEPTION", "detail": "Repeated input detected", "confidence": 0.7},
                "priority": 50,
            })
        return res
