import json
from pathlib import Path
from typing import Any, Dict, Optional


def check_budget(
    serialized_input: str,
    state_path: Path,
    max_calls: int = 200,
    max_est_tokens: int = 250_000,
) -> Optional[str]:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state: Dict[str, int] = (
        json.loads(state_path.read_text(encoding="utf-8-sig"))
        if state_path.exists()
        else {"calls": 0, "est_tokens": 0}
    )
    est_tokens = max(1, len(serialized_input) // 4)
    if state["calls"] + 1 > max_calls:
        return f"Cost-Breaker tripped: session tool call limit ({max_calls}) exceeded"
    if state["est_tokens"] + est_tokens > max_est_tokens:
        return f"Cost-Breaker tripped: session token budget ({max_est_tokens}) exceeded"

    state["calls"] += 1
    state["est_tokens"] += est_tokens
    state_path.write_text(json.dumps(state), encoding="utf-8", newline="\n")
    return None