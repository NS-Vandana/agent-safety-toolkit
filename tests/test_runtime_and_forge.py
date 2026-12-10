from pathlib import Path
from agent_safety.runtime.audit_ledger import AuditLedger
from agent_safety.forge.cli import lint_skills
from agent_safety.forge.compiler import compile_targets
from agent_safety.runtime.plugins.ambiguity_gate_adapter import check_ambiguity
from agent_safety.runtime.plugins.cost_breaker import check_budget
from agent_safety.runtime.plugins.sql_shield import check_sql_safety
from agent_safety.runtime.policy_gate import evaluate_pre_tool
from agent_safety.runtime.post_gate import compact_output, run_post_tool
from agent_safety.mcp_proxy.server import intercept_request, intercept_response


def test_01_blocks_destructive_shell_command(tmp_path: Path) -> None:
    res = evaluate_pre_tool({"tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/data"}}, ledger_path=str(tmp_path / "a.jsonl"), state_path=str(tmp_path / "s.json"), budget_path=str(tmp_path / "b.json"))
    assert res["decision"] == "BLOCK"


def test_02_blocks_protected_env_path(tmp_path: Path) -> None:
    res = evaluate_pre_tool({"tool_name": "Write", "tool_input": {"path": ".env", "content": "PORT=8000"}}, ledger_path=str(tmp_path / "a.jsonl"), state_path=str(tmp_path / "s.json"), budget_path=str(tmp_path / "b.json"))
    assert res["decision"] == "BLOCK"


def test_03_blocks_leaked_api_secret(tmp_path: Path) -> None:
    res = evaluate_pre_tool({"tool_name": "Write", "tool_input": {"content": "KEY=sk-1234567890abcdefghijklmnop"}}, ledger_path=str(tmp_path / "a.jsonl"), state_path=str(tmp_path / "s.json"), budget_path=str(tmp_path / "b.json"))
    assert res["decision"] == "BLOCK"


def test_04_trips_consecutive_loop_circuit_breaker(tmp_path: Path) -> None:
    ledger, state, budget = str(tmp_path / "a.jsonl"), str(tmp_path / "s.json"), str(tmp_path / "b.json")
    for _ in range(2):
        assert evaluate_pre_tool({"tool_name": "Read", "tool_input": {"path": "README.md"}}, ledger_path=ledger, state_path=state, budget_path=budget)["decision"] == "ALLOW"
    assert evaluate_pre_tool({"tool_name": "Read", "tool_input": {"path": "README.md"}}, ledger_path=ledger, state_path=state, budget_path=budget)["decision"] == "BLOCK"


def test_05_sql_shield_blocks_drop_and_unbounded_delete() -> None:
    assert check_sql_safety("DROP TABLE customers;") is not None
    assert check_sql_safety("DELETE FROM orders;") is not None
    assert check_sql_safety("DELETE FROM orders WHERE id = 42;") is None


def test_06_ambiguity_gate_blocks_placeholders_and_empty_payloads() -> None:
    assert check_ambiguity("Deploy", "{}") is not None
    assert check_ambiguity("Deploy", '{"bucket": "<PROD_BUCKET_NAME>"}') is not None
    assert check_ambiguity("Deploy", '{"bucket": "sentinel-prod-uae"}') is None


def test_07_cost_breaker_enforces_call_and_token_caps(tmp_path: Path) -> None:
    b_path = tmp_path / "budget.json"
    assert check_budget("hello", b_path, max_calls=1, max_est_tokens=1000) is None
    assert check_budget("hello again", b_path, max_calls=1, max_est_tokens=1000) is not None


def test_08_audit_ledger_detects_tampering(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    ledger = AuditLedger(str(p))
    ledger.append("PreToolUse", "Read", "ALLOW", "OK")
    ledger.append("PostToolUse", "Write", "PASS", "OK")
    assert ledger.verify_chain() is True
    p.write_text(p.read_text(encoding="utf-8").replace("ALLOW", "BLOCK"), encoding="utf-8")
    assert ledger.verify_chain() is False


def test_09_post_tool_catches_python_syntax_error(tmp_path: Path) -> None:
    bad = tmp_path / "broken.py"
    bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
    res = run_post_tool({"tool_name": "Write", "file_path": str(bad), "tool_output": "ok"}, repo_root=str(tmp_path), boundary_script=None, ledger_path=str(tmp_path / "a.jsonl"))
    assert res["status"] == "REMEDIATE"


def test_10_post_tool_compacts_large_outputs() -> None:
    compacted = compact_output("A" * 5000, max_chars=600)
    assert len(compacted) <= 600
    assert "sentinel compacted" in compacted


def test_11_forge_compiler_outputs_claude_cursor_and_vscode(tmp_path: Path) -> None:
    sdir = tmp_path / "skills" / "sec-check"
    sdir.mkdir(parents=True)
    (sdir / "SKILL.md").write_text("# Security Check\nVerify contracts.\n", encoding="utf-8")
    out = compile_targets(str(tmp_path), profile="strict")
    assert Path(out["claude_code"]).exists()
    assert Path(out["cursor"]).exists()
    assert Path(out["vscode"]).exists()


def test_12_skill_linter_flags_duplicate_names(tmp_path: Path) -> None:
    for sub in ("a/dup-skill", "b/dup-skill"):
        d = tmp_path / "skills" / sub
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text("# Dup\n", encoding="utf-8")
    assert lint_skills(str(tmp_path / "skills")) == 1


def test_13_mcp_proxy_blocks_malicious_tools_call(tmp_path: Path) -> None:
    msg = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "postgres_query", "arguments": {"sql": "DROP TABLE users"}}}
    blocked = intercept_request(msg, ledger_path=str(tmp_path / "mcp_audit.jsonl"))
    assert blocked is not None
    assert blocked["id"] == 7
    assert blocked["result"]["isError"] is True


def test_14_mcp_proxy_allows_safe_tools_call(tmp_path: Path) -> None:
    msg = {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "postgres_query", "arguments": {"sql": "SELECT id FROM users WHERE id = 1"}}}
    assert intercept_request(msg, ledger_path=str(tmp_path / "mcp_audit.jsonl")) is None


def test_15_mcp_proxy_compacts_downstream_tool_response(tmp_path: Path) -> None:
    resp = {"jsonrpc": "2.0", "id": 8, "result": {"content": [{"type": "text", "text": "Z" * 4000}]}}
    out = intercept_response("postgres_query", resp, ledger_path=str(tmp_path / "mcp_audit.jsonl"), max_log_chars=500)
    assert len(out["result"]["content"][0]["text"]) <= 500