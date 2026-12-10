from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from .models import ParameterDomain, ReversibilityTier, ToolSpec
from .router import evaluate_tool_call

console = Console()


def run_demo() -> None:
    scenarios = [
        (
            "Scenario 1: Read-Only Query (Ambiguous but Cheap -> Auto-Execute)",
            ToolSpec(
                name="fetch_tenancy_records",
                reversibility=ReversibilityTier.READ_ONLY,
                financial_impact_usd=0.0,
                parameters=[
                    ParameterDomain(name="district", candidates=["Dubai Marina", "Business Bay"]),
                    ParameterDomain(name="status", candidates=["active", "expired"]),
                ],
            ),
            {"district": "Dubai Marina"},
            None,
        ),
        (
            "Scenario 2: High-Stakes Contract Renewal (Ambiguous + Costly -> Micro-Clarify)",
            ToolSpec(
                name="execute_ejari_renewal",
                reversibility=ReversibilityTier.IRREVERSIBLE,
                financial_impact_usd=28000.0,
                parameters=[
                    ParameterDomain(name="unit_id", candidates=["MARINA-1402", "MARINA-1408"]),
                    ParameterDomain(name="renewal_term_months", candidates=[12, 24]),
                    ParameterDomain(name="rent_increase_pct", candidates=[0, 5, 10]),
                ],
            ),
            {"unit_id": "MARINA-1402", "renewal_term_months": 12},
            [lambda args: args["rent_increase_pct"] <= 5],
        ),
        (
            "Scenario 3: Invalid Rule Violation (Zero Valid Models -> Hard Block)",
            ToolSpec(
                name="execute_ejari_renewal",
                reversibility=ReversibilityTier.IRREVERSIBLE,
                financial_impact_usd=28000.0,
                parameters=[
                    ParameterDomain(name="unit_id", candidates=["MARINA-1402"]),
                    ParameterDomain(name="rent_increase_pct", candidates=[0, 5, 10]),
                ],
            ),
            {"unit_id": "MARINA-1402", "rent_increase_pct": 10},
            [lambda args: args["rent_increase_pct"] <= 5],
        ),
    ]

    table = Table(title="AmbiguityGate — Epistemic Uncertainty & Reversibility Router")
    table.add_column("Scenario", style="cyan", no_wrap=False)
    table.add_column("Valid Models", justify="center")
    table.add_column("Risk Score", justify="center")
    table.add_column("Decision", style="bold")
    table.add_column("Output / Micro-Clarification")

    for title, spec, args, rules in scenarios:
        decision = evaluate_tool_call(spec, args, business_rules=rules)
        color = {"AUTO_EXECUTE": "green", "MICRO_CLARIFY": "yellow", "BLOCK_INVALID": "red"}[decision.action]
        detail = decision.reason
        if decision.action == "MICRO_CLARIFY":
            opts = "\n".join(f"• [{o.option_id}] {o.label}" for o in decision.clarifications)
            detail = f"{decision.reason}\n{opts}"
        table.add_row(title, str(decision.valid_interpretations_count), f"{decision.epistemic_risk_score:.3f}", f"[{color}]{decision.action}[/{color}]", detail)

    console.print(table)


def main() -> None:
    console.print(Panel.fit("[bold cyan]AmbiguityGate v0.1.0[/bold cyan]\nDeterministic Z3 Constraint Solver + Reversibility Risk Router", border_style="cyan"))
    run_demo()


if __name__ == "__main__":
    main()
