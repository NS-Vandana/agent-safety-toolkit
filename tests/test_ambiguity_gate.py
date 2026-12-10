from agent_safety.runtime.plugins.ambiguity_gate import ParameterDomain, ReversibilityTier, ToolSpec, evaluate_tool_call


def test_unambiguous_irreversible_auto_executes():
    spec = ToolSpec(
        name="wire_settlement",
        reversibility=ReversibilityTier.IRREVERSIBLE,
        financial_impact_usd=50000.0,
        parameters=[
            ParameterDomain(name="account_id", candidates=["ACC-101", "ACC-102"]),
            ParameterDomain(name="amount", candidates=[50000]),
        ],
    )
    decision = evaluate_tool_call(spec, {"account_id": "ACC-101", "amount": 50000})
    assert decision.action == "AUTO_EXECUTE"
    assert decision.valid_interpretations_count == 1
    assert decision.epistemic_risk_score == 0.0


def test_ambiguous_read_only_auto_executes():
    spec = ToolSpec(
        name="list_invoices",
        reversibility=ReversibilityTier.READ_ONLY,
        financial_impact_usd=0.0,
        parameters=[ParameterDomain(name="quarter", candidates=["Q1", "Q2", "Q3", "Q4"])],
    )
    decision = evaluate_tool_call(spec, {})
    assert decision.action == "AUTO_EXECUTE"
    assert decision.valid_interpretations_count == 4
    assert decision.epistemic_risk_score < 0.35


def test_ambiguous_irreversible_triggers_micro_clarify():
    spec = ToolSpec(
        name="terminate_lease",
        reversibility=ReversibilityTier.IRREVERSIBLE,
        financial_impact_usd=15000.0,
        parameters=[ParameterDomain(name="contract_id", candidates=["EJ-901", "EJ-902", "EJ-903"])],
    )
    decision = evaluate_tool_call(spec, {})
    assert decision.action == "MICRO_CLARIFY"
    assert decision.valid_interpretations_count == 3
    assert len(decision.clarifications) == 2


def test_business_rule_prunes_ambiguity_to_single_solution():
    spec = ToolSpec(
        name="apply_discount",
        reversibility=ReversibilityTier.HIGH_STAKES,
        financial_impact_usd=8000.0,
        parameters=[ParameterDomain(name="discount_pct", candidates=[5, 15, 25])],
    )
    decision = evaluate_tool_call(spec, {}, business_rules=[lambda args: args["discount_pct"] <= 10])
    assert decision.action == "AUTO_EXECUTE"
    assert decision.valid_interpretations_count == 1
    assert decision.clarifications[0].resolved_payload["discount_pct"] == 5


def test_unsatisfiable_constraints_block_execution():
    spec = ToolSpec(
        name="apply_discount",
        reversibility=ReversibilityTier.HIGH_STAKES,
        financial_impact_usd=8000.0,
        parameters=[ParameterDomain(name="discount_pct", candidates=[5, 15, 25])],
    )
    decision = evaluate_tool_call(spec, {"discount_pct": 25}, business_rules=[lambda args: args["discount_pct"] <= 10])
    assert decision.action == "BLOCK_INVALID"
    assert decision.valid_interpretations_count == 0
