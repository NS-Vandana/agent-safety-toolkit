import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List
from agent_safety.runtime.audit_ledger import AuditLedger
from agent_safety.runtime.plugins.ambiguity_gate_adapter import check_ambiguity
from agent_safety.runtime.plugins.cost_breaker import check_budget
from agent_safety.runtime.plugins.sql_shield import check_sql_safety

DEFAULT_POLICY: Dict[str, Any] = {
    "max_consecutive_identical_calls": 3,
    "max_session_calls": 200,
    "max_session_tokens": 250_000,
    "blocked_commands": ["rm -rf", "del /f /s /q", "format ", "git push --force", "git push -f"],
    "protected_paths": [".env", ".git/", "id_rsa", "credentials.json"],
    "secret_patterns": [r"sk-[A-Za-z0-9]{20,}", r"ghp_[A-Za-z0-9]{30,}", r"AKIA[0-9A-Z]{16}", r"AIza[0-9A-Za-z\-_]{35}"],
}


def load_policy(yaml_path: str = "agent.yaml") -> Dict[str, Any]:
    path = Path(yaml_path)
    if not path.exists():
        return dict(DEFAULT_POLICY)
    policy = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULT_POLICY.items()}
    section = None
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for int_key in ("max_consecutive_identical_calls", "max_session_calls", "max_session_tokens"):
            if line.startswith(f"{int_key}:"):
                policy[int_key] = int(line.split(":", 1)[1].strip())
        if line in ("blocked_commands:", "protected_paths:", "secret_patterns:"):
            section = line[:-1]
            policy[section] = []
        elif line.endswith(":") and not line.startswith("-"):
            section = None
        elif line.startswith("- ") and section in policy:
            policy[section].append(line[2:].strip().strip('"').strip("'"))
    return policy


def _check_loop(call_sig: str, max_repeats: int, state_path: Path) -> bool:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    history: List[str] = json.loads(state_path.read_text(encoding="utf-8-sig")) if state_path.exists() else []
    history.append(call_sig)
    history = history[-max_repeats:]
    state_path.write_text(json.dumps(history), encoding="utf-8", newline="\n")
    return len(history) >= max_repeats and len(set(history)) == 1


def evaluate_pre_tool(
    payload: Dict[str, Any],
    yaml_path: str = "agent.yaml",
    ledger_path: str = ".sentinel/audit.jsonl",
    state_path: str = ".sentinel/loop_state.json",
    budget_path: str = ".sentinel/budget_state.json",
) -> Dict[str, Any]:
    policy = load_policy(yaml_path)
    ledger = AuditLedger(ledger_path)
    tool_name = str(payload.get("tool_name", "unknown"))
    tool_input = payload.get("tool_input", {})
    serialized = json.dumps(tool_input, sort_keys=True) if isinstance(tool_input, dict) else str(tool_input)

    for cmd in policy["blocked_commands"]:
        if cmd.lower() in serialized.lower():
            reason = f"Blocked dangerous command pattern: '{cmd}'"
            ledger.append("PreToolUse", tool_name, "BLOCK", reason)
            return {"decision": "BLOCK", "reason": reason}

    for p_path in policy["protected_paths"]:
        if p_path.lower() in serialized.lower():
            reason = f"Blocked access to protected path: '{p_path}'"
            ledger.append("PreToolUse", tool_name, "BLOCK", reason)
            return {"decision": "BLOCK", "reason": reason}

    for pat in policy["secret_patterns"]:
        if re.search(pat, serialized):
            reason = f"Blocked potential secret matching pattern: '{pat}'"
            ledger.append("PreToolUse", tool_name, "BLOCK", reason)
            return {"decision": "BLOCK", "reason": reason}

    for plugin_reason in (
        check_sql_safety(serialized),
        check_ambiguity(tool_name, serialized),
        check_budget(serialized, Path(budget_path), policy["max_session_calls"], policy["max_session_tokens"]),
    ):
        if plugin_reason:
            ledger.append("PreToolUse", tool_name, "BLOCK", plugin_reason)
            return {"decision": "BLOCK", "reason": plugin_reason}

    sig = hashlib.sha256(f"{tool_name}:{serialized}".encode("utf-8")).hexdigest()
    if _check_loop(sig, policy["max_consecutive_identical_calls"], Path(state_path)):
        reason = f"Circuit breaker tripped: identical '{tool_name}' call repeated {policy['max_consecutive_identical_calls']} times"
        ledger.append("PreToolUse", tool_name, "BLOCK", reason)
        return {"decision": "BLOCK", "reason": reason}

    ledger.append("PreToolUse", tool_name, "ALLOW", "Passed deterministic pre-tool policy & plugin checks")
    return {"decision": "ALLOW", "reason": "OK"}


def main() -> None:
    raw = sys.stdin.read().strip()
    payload = json.loads(raw) if raw else {}
    res = evaluate_pre_tool(payload)
    print(json.dumps(res, indent=2))
    sys.exit(2 if res["decision"] == "BLOCK" else 0)


if __name__ == "__main__":
    main()