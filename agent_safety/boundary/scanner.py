#!/usr/bin/env python3
"""
BoundaryCheck (agent-boundary-gate v2.0.0)
Deterministic, zero-leakage AST repository boundary gate & agent-readiness telemetry.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Violation:
    rule_id: str
    severity: str
    file: str
    line: int
    col: int
    source_layer: str
    target_module: str
    target_layer: str | None
    import_kind: str
    message: str
    remediation_hint: str


@dataclass(frozen=True)
class TelemetryReport:
    overall_score: int
    layer_isolation_score: int
    type_contract_score: int
    context_window_score: int
    files_scanned: int
    public_functions_checked: int
    bloated_files: list[str]


def load_contracts(contract_path: Path) -> dict[str, Any]:
    if not contract_path.exists():
        raise FileNotFoundError(f"Contract file not found: {contract_path}")
    with contract_path.open("r", encoding="utf-8-sig") as f:
        return json.load(f)


def resolve_layer(rel_path: str, layers: dict[str, list[str]]) -> str | None:
    norm_path = rel_path.replace("\\", "/")
    for layer_name, patterns in layers.items():
        for pat in patterns:
            clean_pat = pat.rstrip("/")
            if (
                fnmatch.fnmatch(norm_path, clean_pat)
                or fnmatch.fnmatch(norm_path, f"*/{clean_pat}")
                or norm_path.startswith(clean_pat.rstrip("*"))
            ):
                return layer_name
    return None


def module_to_layer(module_name: str, layers: dict[str, list[str]]) -> str | None:
    as_path = module_name.replace(".", "/") + ".py"
    pkg_path = module_name.replace(".", "/") + "/__init__.py"
    return resolve_layer(as_path, layers) or resolve_layer(pkg_path, layers)


def extract_imports(tree: ast.AST) -> list[tuple[int, int, str, str]]:
    """Extract static imports and dynamic reflection imports."""
    findings: list[tuple[int, int, str, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                findings.append((node.lineno, node.col_offset, alias.name, "static"))

        elif isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                findings.append((node.lineno, node.col_offset, node.module, "static"))

        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    findings.append((node.lineno, node.col_offset, node.args[0].value, "dynamic"))

            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                findings.append((node.lineno, node.col_offset, node.args[0].value, "dynamic"))

    return findings


def analyze_file_telemetry(tree: ast.AST, line_count: int, max_lines: int) -> tuple[int, int, bool]:
    """Return (typed_public_funcs, total_public_funcs, is_bloated)."""
    typed_funcs = 0
    total_funcs = 0

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            total_funcs += 1
            args_to_check = [a for a in node.args.args if a.arg not in {"self", "cls"}]
            has_arg_types = all(a.annotation is not None for a in args_to_check)
            has_return_type = node.returns is not None
            if has_arg_types and has_return_type:
                typed_funcs += 1

    return typed_funcs, total_funcs, line_count > max_lines


def audit_repository(
    root: Path, contracts: dict[str, Any]
) -> tuple[list[Violation], set[tuple[str, str]], TelemetryReport]:
    layers: dict[str, list[str]] = contracts.get("layers", {})
    allowed_deps: dict[str, list[str]] = contracts.get("allow", {})
    forbid_private: bool = contracts.get("forbid_private_submodules", True)
    max_file_lines: int = int(contracts.get("max_file_lines", 350))

    violations: list[Violation] = []
    observed_edges: set[tuple[str, str]] = set()
    files_scanned = 0
    total_typed_funcs = 0
    total_public_funcs = 0
    bloated_files: list[str] = []

    ignored_dirs = {".git", ".github", "venv", ".venv", "__pycache__", "node_modules", ".pytest_cache"}

    for py_file in sorted(root.rglob("*.py")):
        if any(part in ignored_dirs or part.startswith(".") for part in py_file.relative_to(root).parts):
            continue

        rel_path = py_file.relative_to(root).as_posix()
        files_scanned += 1

        try:
            source = py_file.read_text(encoding="utf-8-sig")
            line_count = len(source.splitlines())
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError as exc:
            violations.append(
                Violation(
                    rule_id="BG000",
                    severity="error",
                    file=rel_path,
                    line=exc.lineno or 1,
                    col=exc.offset or 0,
                    source_layer=resolve_layer(rel_path, layers) or "unassigned",
                    target_module="<syntax-error>",
                    target_layer=None,
                    import_kind="parse",
                    message=f"SyntaxError prevented AST verification: {exc.msg}",
                    remediation_hint="Fix Python syntax error before boundary verification.",
                )
            )
            continue

        typed, public_count, is_bloated = analyze_file_telemetry(tree, line_count, max_file_lines)
        total_typed_funcs += typed
        total_public_funcs += public_count
        if is_bloated:
            bloated_files.append(f"{rel_path} ({line_count} LOC > {max_file_lines})")

        src_layer = resolve_layer(rel_path, layers)
        if not src_layer:
            continue

        allowed_targets = set(allowed_deps.get(src_layer, [])) | {src_layer}

        for line, col, mod_name, kind in extract_imports(tree):
            tgt_layer = module_to_layer(mod_name, layers)
            if tgt_layer:
                observed_edges.add((src_layer, tgt_layer))

            parts = mod_name.split(".")
            if forbid_private and tgt_layer and tgt_layer != src_layer and any(p.startswith("_") for p in parts):
                violations.append(
                    Violation(
                        rule_id="BG002",
                        severity="error",
                        file=rel_path,
                        line=line,
                        col=col,
                        source_layer=src_layer,
                        target_module=mod_name,
                        target_layer=tgt_layer,
                        import_kind="private_subpath",
                        message=f"Layer '{src_layer}' reaches into private module '{mod_name}' of layer '{tgt_layer}'.",
                        remediation_hint=f"Import only from the public package entrypoint of '{tgt_layer}'.",
                    )
                )

            if tgt_layer and tgt_layer not in allowed_targets:
                mediators = [
                    candidate
                    for candidate in allowed_deps.get(src_layer, [])
                    if tgt_layer in allowed_deps.get(candidate, [])
                ]
                hint = (
                    f"Route access through allowed mediator layer(s): {', '.join(mediators)}."
                    if mediators
                    else f"Layer '{src_layer}' may only depend on: {sorted(allowed_targets)}."
                )
                violations.append(
                    Violation(
                        rule_id="BG001",
                        severity="error",
                        file=rel_path,
                        line=line,
                        col=col,
                        source_layer=src_layer,
                        target_module=mod_name,
                        target_layer=tgt_layer,
                        import_kind=kind,
                        message=(
                            f"Forbidden {kind} import: '{src_layer}' ({rel_path}:{line}) -> "
                            f"'{tgt_layer}' ({mod_name})."
                        ),
                        remediation_hint=hint,
                    )
                )

    if violations:
        penalty = min(100, len(violations) * 25)
        layer_score = max(0, 100 - penalty)
    else:
        layer_score = 100

    type_score = round((total_typed_funcs / total_public_funcs) * 100) if total_public_funcs else 100
    context_score = (
        max(0, round(((files_scanned - len(bloated_files)) / files_scanned) * 100)) if files_scanned else 100
    )
    overall_score = round((layer_score * 0.50) + (type_score * 0.25) + (context_score * 0.25))

    telemetry = TelemetryReport(
        overall_score=overall_score,
        layer_isolation_score=layer_score,
        type_contract_score=type_score,
        context_window_score=context_score,
        files_scanned=files_scanned,
        public_functions_checked=total_public_funcs,
        bloated_files=bloated_files,
    )
    return violations, observed_edges, telemetry


def to_sarif(violations: list[Violation]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-boundary-gate",
                        "version": "2.0.0",
                        "rules": [
                            {"id": "BG001", "shortDescription": {"text": "Forbidden cross-layer import"}},
                            {"id": "BG002", "shortDescription": {"text": "Cross-layer private submodule import"}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": v.rule_id,
                        "level": "error",
                        "message": {"text": f"{v.message} Remediation: {v.remediation_hint}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": v.file},
                                    "region": {"startLine": v.line, "startColumn": max(v.col, 1)},
                                }
                            }
                        ],
                    }
                    for v in violations
                ],
            }
        ],
    }


def to_mermaid(contracts: dict[str, Any], observed_edges: set[tuple[str, str]], violations: list[Violation]) -> str:
    violated_pairs = {(v.source_layer, v.target_layer) for v in violations if v.target_layer}
    lines = ["graph TD"]
    for layer in contracts.get("layers", {}):
        lines.append(f"    {layer}[Layer: {layer}]")
    for src, tgt in sorted(observed_edges):
        if src == tgt:
            continue
        if (src, tgt) in violated_pairs:
            lines.append(f"    {src} -. VIOLATION .-> {tgt}")
        else:
            lines.append(f"    {src} --> {tgt}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic AST Architectural Boundary & Agent-Readiness Gate")
    parser.add_argument("target", nargs="?", type=Path, default=Path("."), help="Target repository path")
    parser.add_argument("--contracts", type=Path, default=None, help="Path to contracts.json")
    parser.add_argument("--format", choices=["text", "sarif", "agent-json"], default="text")
    parser.add_argument("--emit-mermaid", type=Path, default=None, help="Write observed dependency graph to .mmd")
    parser.add_argument("--min-score", type=int, default=0, help="Fail if Agent-Readiness score is below threshold (0-100)")
    args = parser.parse_args()

    repo_root = args.target.resolve()
    contract_path = args.contracts.resolve() if args.contracts else (repo_root / "contracts.json")
    if not contract_path.exists() and Path("contracts.json").exists():
        contract_path = Path("contracts.json").resolve()

    contracts = load_contracts(contract_path)
    violations, observed_edges, telemetry = audit_repository(repo_root, contracts)

    if args.emit_mermaid:
        args.emit_mermaid.write_text(to_mermaid(contracts, observed_edges, violations) + "\n", encoding="utf-8")

    score_failed = telemetry.overall_score < args.min_score
    failed = bool(violations) or score_failed

    if args.format == "sarif":
        print(json.dumps(to_sarif(violations), indent=2))
    elif args.format == "agent-json":
        payload = {
            "status": "FAIL" if failed else "PASS",
            "status": "FAIL" if failed else "PASS",
            "violation_count": len(violations),
            "telemetry": asdict(telemetry),
            "violations": [asdict(v) for v in violations],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"Agent-Readiness Score: {telemetry.overall_score}/100 "
            f"(Isolation: {telemetry.layer_isolation_score}, "
            f"Type Contracts: {telemetry.type_contract_score}, "
            f"Context Size: {telemetry.context_window_score})"
        )
        if not violations and not score_failed:
            print("[PASS] Zero architectural boundary violations detected.")
        else:
            if violations:
                print(f"[FAIL] {len(violations)} architectural boundary violation(s) detected:\n")
                for v in violations:
                    print(f"  [{v.rule_id}] {v.file}:{v.line} -> {v.message}")
                    print(f"          Fix: {v.remediation_hint}")
            if score_failed:
                print(f"[FAIL] Agent-Readiness score {telemetry.overall_score} is below --min-score {args.min_score}.")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())


