import argparse
import sys
from pathlib import Path

from agent_safety.boundary import scanner as boundary_scanner
from agent_safety.forge.cli import lint_skills
from agent_safety.forge.compiler import compile_targets
from agent_safety.mcp_proxy import server as mcp_server
from agent_safety.runtime import policy_gate, post_gate


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="astk",
        description="Agent Safety Toolkit (astk): Static boundary linter & runtime MCP/tool guardrails",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    b_parser = sub.add_parser("check-boundary", help="Audit Python architectural import contracts")
    b_parser.add_argument("args", nargs=argparse.REMAINDER, help="Arguments forwarded to boundary scanner")

    sub.add_parser("pre-gate", help="Run PreToolUse policy gate on stdin JSON")
    sub.add_parser("post-gate", help="Run PostToolUse output & AST guard on stdin JSON")
    sub.add_parser("proxy", help="Start MCP JSON-RPC stdio safety proxy")

    c_parser = sub.add_parser("compile-rules", help="Compile cross-editor agent rules")
    c_parser.add_argument("--root", default=".", help="Repository root path")
    c_parser.add_argument("--profile", default="default", help="Rule profile name")

    l_parser = sub.add_parser("lint-skills", help="Lint SKILL.md manifests for collisions and schema issues")
    l_parser.add_argument("--skills-dir", default="skills", help="Directory containing skill folders")

    parsed = parser.parse_args()

    if parsed.command == "check-boundary":
        sys.argv = ["astk check-boundary", *parsed.args]
        return boundary_scanner.main()
    if parsed.command == "pre-gate":
        policy_gate.main()
        return 0
    if parsed.command == "post-gate":
        post_gate.main()
        return 0
    if parsed.command == "proxy":
        if hasattr(mcp_server, "main"):
            mcp_server.main()
        return 0
    if parsed.command == "compile-rules":
        written = compile_targets(repo_root=parsed.root, profile=parsed.profile)
        for target, path in written.items():
            print(f"[{target}] -> {path}")
        return 0
    if parsed.command == "lint-skills":
        issues = lint_skills(parsed.skills_dir)
        for issue in issues:
            print(issue)
        return 1 if issues else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())