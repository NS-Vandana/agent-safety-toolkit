import hashlib
from pathlib import Path

from agent_safety.mcp_proxy.server import verify_bearer_token_constant_time
from agent_safety.runtime.post_gate import run_post_tool


def test_post_tool_blocks_unsalted_password_hash(tmp_path: Path) -> None:
    bad_auth = tmp_path / "auth.py"
    bad_auth.write_text(
        "import hashlib\n"
        "def store_password(password: str) -> str:\n"
        "    return hashlib.sha256(password.encode()).hexdigest()\n",
        encoding="utf-8",
    )
    res = run_post_tool(
        {"tool_name": "Write", "file_path": str(bad_auth), "tool_output": "wrote auth.py"},
        repo_root=str(tmp_path),
        boundary_script=None,
        ledger_path=str(tmp_path / "audit.jsonl"),
    )
    assert res["status"] == "REMEDIATE"
    assert "ASTK-AUTH-001" in res["reason"]
    assert "Argon2id" in res["reason"]


def test_post_tool_allows_non_auth_sha256_integrity_hash(tmp_path: Path) -> None:
    ledger_mod = tmp_path / "checksum.py"
    ledger_mod.write_text(
        "import hashlib\n"
        "def file_checksum(payload: bytes) -> str:\n"
        "    return hashlib.sha256(payload).hexdigest()\n",
        encoding="utf-8",
    )
    res = run_post_tool(
        {"tool_name": "Write", "file_path": str(ledger_mod), "tool_output": "wrote checksum.py"},
        repo_root=str(tmp_path),
        boundary_script=None,
        ledger_path=str(tmp_path / "audit.jsonl"),
    )
    assert res["status"] == "PASS"


def test_constant_time_bearer_token_verification() -> None:
    secret_token = "astk_live_token_9f8e7d6c5b4a3210"
    stored_digest = hashlib.sha256(secret_token.encode("utf-8")).hexdigest()
    assert verify_bearer_token_constant_time(secret_token, stored_digest) is True
    assert verify_bearer_token_constant_time("wrong_token", stored_digest) is False