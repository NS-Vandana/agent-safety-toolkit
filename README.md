# Agent Safety Toolkit (astk)

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Unified static architectural boundary linter and runtime AI agent / Model Context Protocol (MCP) governance SDK consolidating sentinel-agents, agent-boundary-gate, sql-shield, agent-cost-breaker, and ambiguity-gate into a single installable package and astk CLI.

## Capabilities

- **Static Boundary Gate (agent_safety.boundary.scanner):** AST import contract validation across layered architectures, dynamic import evasion detection, SARIF 2.1.0 & Mermaid export.
- **Runtime PreToolUse Gate (agent_safety.runtime.policy_gate):** Blocks destructive shell commands, protected .env/secret paths, leaked API keys, consecutive call loops, and budget overruns.
- **Plugin Guardrails (agent_safety.runtime.plugins):** SQL Shield (blocks DROP/TRUNCATE and unbounded DELETE/UPDATE), Cost Breaker (enforces call & token caps), and Ambiguity Gate (Z3 SMT parameter domain & reversibility solver).
- **Runtime PostToolUse Gate (agent_safety.runtime.post_gate):** In-process boundary re-check, Python AST syntax check, ASTK-AUTH-001 OWASP credential hashing guard (blocks fast/unsalted MD5/SHA-1/SHA-256 on passwords in favor of Argon2id), and output log compaction.
- **MCP Proxy & Audit Ledger (agent_safety.mcp_proxy.server & agent_safety.runtime.audit_ledger):** JSON-RPC stdio proxy intercepting tools/call requests/responses, hmac.compare_digest constant-time bearer token verification, and SHA-256 hash-chained JSONL audit logging.
- **Cross-Editor Rule Forge (agent_safety.forge):** Compiles unified policy rules to Claude Code, Cursor, and VS Code Copilot formats and lints SKILL.md manifests.

## Quickstart

    pip install -e .[dev]
    pytest -v
    astk --help
