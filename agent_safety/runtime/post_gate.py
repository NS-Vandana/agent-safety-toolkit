import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from agent_safety.boundary.scanner import audit_repository, load_contracts
from agent_safety.runtime.audit_ledger import AuditLedger

WEAK_PASSWORD_HASHES = {"md5", "sha1", "sha256", "sha512"}
AUTH_CONTEXT_KEYWORDS = ("password", "passwd", "pwd", "credential", "secret_key", "user_pass")


def audit_password_hashing_ast(tree: ast.AST, filename: str = "generated.py") -> List[Dict[str, Any]]:
    """Flag fast/unsalted hashes (MD5, SHA-1, raw SHA-256/512) used in password/auth contexts."""
    violations: List[Dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        func_name = node.name.lower()
        arg_names = [a.arg.lower() for a in node.args.args]
        is_auth_fn = any(k in func_name or any(k in arg for arg in arg_names) for k in AUTH_CONTEXT_KEYWORDS)
        if not is_auth_fn:
            continue

        for child in ast.walk(node):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                attr = child.func.attr.lower()
                if attr in WEAK_PASSWORD_HASHES:
                    violations.append(
                        {
                            "rule": "ASTK-AUTH-001",
                            "file": filename,
                            "line": getattr(child, "lineno", node.lineno),
                            "function": node.name,
                            "detected": f"hashlib.{attr}",
                            "remediation": (
                                "Use salted memory-hard Argon2id (argon2.PasswordHasher, min 19 MiB, t=2, p=1) "
                                "or PBKDF2-HMAC-SHA256 (>=600,000 iterations) instead of fast/unsalted hashes."
                            ),
                        }
                    )
    return violations


def compact_output(text: str, max_chars: int = 2000) -> str:
    if len(text) <= max_chars:
        return text
    head = max_chars // 2
    tail = max_chars - head - 60
    omitted = len(text) - head - tail
    return f"{text[:head]}\n... [sentinel compacted {omitted} chars] ...\n{text[-tail:]}"


def run_post_tool(
    payload: Dict[str, Any],
    repo_root: str = ".",
    boundary_script: Optional[str] = "in-process",
    ledger_path: str = ".sentinel/audit.jsonl",
    max_log_chars: int = 2000,
) -> Dict[str, Any]:
    ledger = AuditLedger(ledger_path)
    tool_name = str(payload.get("tool_name", "Edit"))
    raw_out = str(payload.get("tool_output", ""))
    compacted = compact_output(raw_out, max_chars=max_log_chars)

    root = Path(repo_root).resolve()
    contracts_file = root / "contracts.json"

    if boundary_script == "in-process" and contracts_file.exists():
        contracts = load_contracts(contracts_file)
        violations, _, _ = audit_repository(root, contracts)
        if violations:
            reason = f"BoundaryCheck detected {len(violations)} architectural violation(s)"
            serialized = [v.__dict__ for v in violations]
            ledger.append("PostToolUse", tool_name, "WARN_REMEDIATE", reason, {"violations": serialized})
            return {
                "status": "REMEDIATE",
                "reason": reason,
                "boundary_report": {"status": "FAIL", "violation_count": len(violations), "violations": serialized},
                "compacted_output": compacted,
            }
    elif boundary_script and boundary_script != "in-process":
        script_path = (root / boundary_script).resolve()
        if script_path.exists() and contracts_file.exists():
            proc = subprocess.run(
                [sys.executable, str(script_path), str(root), "--format", "agent-json"],
                capture_output=True,
                text=True,
            )
            gate_data = json.loads(proc.stdout) if proc.stdout.strip() else {"status": "ERROR"}
            if gate_data.get("status", "PASS") == "FAIL":
                reason = f"BoundaryCheck detected {gate_data.get('violation_count', 1)} architectural violation(s)"
                ledger.append("PostToolUse", tool_name, "WARN_REMEDIATE", reason, {"violations": gate_data.get("violations", [])})
                return {"status": "REMEDIATE", "reason": reason, "boundary_report": gate_data, "compacted_output": compacted}

    target_file = payload.get("file_path")
    if target_file and str(target_file).endswith(".py") and Path(target_file).exists():
        try:
            tree = ast.parse(Path(target_file).read_text(encoding="utf-8-sig"), filename=str(target_file))
        except SyntaxError as exc:
            reason = f"AST SyntaxError in {target_file} line {exc.lineno}: {exc.msg}"
            ledger.append("PostToolUse", tool_name, "WARN_REMEDIATE", reason)
            return {"status": "REMEDIATE", "reason": reason, "compacted_output": compacted}

        auth_violations = audit_password_hashing_ast(tree, filename=str(target_file))
        if auth_violations:
            first = auth_violations[0]
            reason = f"{first['rule']} in {target_file} line {first['line']}: {first['detected']} used for password hashing. {first['remediation']}"
            ledger.append("PostToolUse", tool_name, "WARN_REMEDIATE", reason, {"violations": auth_violations})
            return {"status": "REMEDIATE", "reason": reason, "auth_violations": auth_violations, "compacted_output": compacted}

    ledger.append("PostToolUse", tool_name, "PASS", "Post-tool AST & boundary verification passed")
    return {"status": "PASS", "reason": "OK", "compacted_output": compacted}


def main() -> None:
    raw = sys.stdin.read().strip()
    payload = json.loads(raw) if raw else {}
    res = run_post_tool(payload)
    print(json.dumps(res, indent=2))
    sys.exit(2 if res["status"] == "REMEDIATE" else 0)


if __name__ == "__main__":
    main()