import json
import tempfile
import time
from pathlib import Path
from agent_safety.runtime.policy_gate import evaluate_pre_tool
from agent_safety.runtime.post_gate import compact_output


def run_benchmarks(iterations: int = 200) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        ledger = str(tmp_dir / "audit.jsonl")
        state = str(tmp_dir / "loop.json")
        budget = str(tmp_dir / "budget.json")

        # Warm-up
        evaluate_pre_tool({"tool_name": "Read", "tool_input": {"path": f"file_{0}.py"}}, ledger_path=ledger, state_path=state, budget_path=budget)

        t0 = time.perf_counter()
        for i in range(1, iterations + 1):
            evaluate_pre_tool(
                {"tool_name": "Read", "tool_input": {"path": f"src/module_{i}.py", "query": "SELECT id FROM users WHERE active = 1"}},
                ledger_path=ledger,
                state_path=state,
                budget_path=budget,
            )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        avg_latency_ms = round(elapsed_ms / iterations, 3)

        verbose_log = ("INFO [2026-12-07] Executing pipeline step and verifying schema contracts...\n" * 200)
        compacted = compact_output(verbose_log, max_chars=2000)
        raw_tokens = len(verbose_log) // 4
        compacted_tokens = len(compacted) // 4
        savings_pct = round((1.0 - (compacted_tokens / raw_tokens)) * 100.0, 1)

        return {
            "iterations": iterations,
            "avg_pre_tool_overhead_ms": avg_latency_ms,
            "raw_est_tokens": raw_tokens,
            "compacted_est_tokens": compacted_tokens,
            "token_reduction_pct": savings_pct,
        }


if __name__ == "__main__":
    print(json.dumps(run_benchmarks(), indent=2))