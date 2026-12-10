import hashlib
import hmac
import json
import subprocess
import sys
from typing import Any, Dict, List, Optional

from agent_safety.runtime.policy_gate import evaluate_pre_tool
from agent_safety.runtime.post_gate import run_post_tool


def verify_bearer_token_constant_time(raw_token: str, expected_sha256_hex: str) -> bool:
    """Hash a high-entropy bearer/session token with SHA-256 and verify in constant time."""
    if not raw_token or not expected_sha256_hex:
        return False
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, expected_sha256_hex.lower())


def intercept_request(
    message: Dict[str, Any],
    yaml_path: str = "agent.yaml",
    ledger_path: str = ".sentinel/audit.jsonl",
) -> Optional[Dict[str, Any]]:
    if message.get("method") != "tools/call":
        return None
    params = message.get("params", {})
    payload = {
        "tool_name": params.get("name", "unknown_mcp_tool"),
        "tool_input": params.get("arguments", {}),
    }
    verdict = evaluate_pre_tool(payload, yaml_path=yaml_path, ledger_path=ledger_path)
    if verdict["decision"] == "BLOCK":
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {
                "content": [{"type": "text", "text": f"[SENTINEL BLOCK] {verdict['reason']}"}],
                "isError": True,
            },
        }
    return None


def intercept_response(
    tool_name: str,
    response: Dict[str, Any],
    ledger_path: str = ".sentinel/audit.jsonl",
    max_log_chars: int = 2000,
) -> Dict[str, Any]:
    result = response.get("result")
    if not isinstance(result, dict):
        return response
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                post = run_post_tool(
                    {"tool_name": tool_name, "tool_output": item.get("text", "")},
                    boundary_script=None,
                    ledger_path=ledger_path,
                    max_log_chars=max_log_chars,
                )
                item["text"] = post["compacted_output"]
    return response


def run_stdio_proxy(downstream_cmd: List[str], yaml_path: str = "agent.yaml") -> int:
    proc = subprocess.Popen(
        downstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None
    pending_calls: Dict[Any, str] = {}

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        msg = json.loads(line)
        blocked = intercept_request(msg, yaml_path=yaml_path)
        if blocked is not None:
            sys.stdout.write(json.dumps(blocked) + "\n")
            sys.stdout.flush()
            continue

        if msg.get("method") == "tools/call" and "id" in msg:
            pending_calls[msg["id"]] = msg.get("params", {}).get("name", "unknown_mcp_tool")

        proc.stdin.write(line + "\n")
        proc.stdin.flush()

        if "id" in msg:
            reply_line = proc.stdout.readline()
            if not reply_line:
                break
            reply = json.loads(reply_line)
            req_id = reply.get("id")
            if req_id in pending_calls:
                reply = intercept_response(pending_calls.pop(req_id), reply)
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()

    proc.stdin.close()
    return proc.wait()


def main() -> None:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: astk proxy <downstream-mcp-command> [args...]\n")
        sys.exit(2)
    sys.exit(run_stdio_proxy(sys.argv[1:]))