import argparse
import json
import sys
from typing import Dict
from agent_safety.runtime.audit_ledger import AuditLedger
from agent_safety.forge.compiler import compile_targets, discover_skills
from agent_safety.mcp_proxy.server import run_stdio_proxy


def lint_skills(skills_dir: str = "skills") -> int:
    skills = discover_skills(skills_dir)
    seen: Dict[str, str] = {}
    collisions = 0
    for s in skills:
        if s["name"] in seen:
            print(f"[COLLISION] Duplicate skill '{s['name']}': {seen[s['name']]} vs {s['path']}")
            collisions += 1
        seen[s["name"]] = s["path"]
    print(f"[LINT] Checked {len(skills)} skill(s), {collisions} collision(s).")
    return 1 if collisions else 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel-forge", description="Sentinel Agents Cross-Editor Governance CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("sync", help="Compile agent.yaml and skills into Claude Code, Cursor, and VS Code configs")
    mount_p = sub.add_parser("mount", help="Mount a specific governance profile across editors")
    mount_p.add_argument("profile", help="Profile name (e.g., default, strict, audit)")
    sub.add_parser("audit", help="Verify SHA-256 hash-chained audit ledger integrity")
    sub.add_parser("lint", help="Check skills directory for naming collisions")

    proxy_p = sub.add_parser("mcp-proxy", help="Wrap any stdio MCP server with live Sentinel pre/post gates")
    proxy_p.add_argument("downstream", nargs=argparse.REMAINDER, help="Downstream MCP server command (after --)")

    args = parser.parse_args()
    if args.cmd == "sync":
        out = compile_targets(".", profile="default")
        print(json.dumps({"status": "SYNCED", "targets": out}, indent=2))
    elif args.cmd == "mount":
        out = compile_targets(".", profile=args.profile)
        print(json.dumps({"status": "MOUNTED", "profile": args.profile, "targets": out}, indent=2))
    elif args.cmd == "audit":
        ledger = AuditLedger(".sentinel/audit.jsonl")
        ok = ledger.verify_chain()
        print(json.dumps({"ledger": str(ledger.path), "chain_valid": ok}, indent=2))
        sys.exit(0 if ok else 1)
    elif args.cmd == "lint":
        sys.exit(lint_skills("skills"))
    elif args.cmd == "mcp-proxy":
        cmd = [c for c in args.downstream if c != "--"]
        if not cmd:
            parser.error("Provide a downstream MCP server command after '--', e.g. sentinel-forge mcp-proxy -- python server.py")
        sys.exit(run_stdio_proxy(cmd))


if __name__ == "__main__":
    main()