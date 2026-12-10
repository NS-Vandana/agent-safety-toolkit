from typing import Any, Callable, Dict, List
from .models import ClarificationOption, GateDecision, TIER_WEIGHTS, ToolSpec
from .solver import enumerate_valid_interpretations


def evaluate_tool_call(
    spec: ToolSpec,
    provided_args: Dict[str, Any],
    business_rules: List[Callable[[Dict[str, Any]], bool]] | None = None,
    risk_threshold: float = 0.35,
) -> GateDecision:
    valid_models = enumerate_valid_interpretations(spec, provided_args, business_rules)
    count = len(valid_models)

    if count == 0:
        return GateDecision(
            tool_name=spec.name,
            action="BLOCK_INVALID",
            valid_interpretations_count=0,
            epistemic_risk_score=1.0,
            reason="Zero valid parameter assignments satisfy tool constraints.",
        )

    ambiguity_factor = 0.0 if count == 1 else min(1.0, (count - 1) / 3.0)
    base_weight = TIER_WEIGHTS[spec.reversibility]
    financial_multiplier = 1.0 + min(0.5, spec.financial_impact_usd / 10000.0)
    risk_score = round(min(1.0, ambiguity_factor * base_weight * financial_multiplier), 3)

    if count == 1 or risk_score < risk_threshold:
        return GateDecision(
            tool_name=spec.name,
            action="AUTO_EXECUTE",
            valid_interpretations_count=count,
            epistemic_risk_score=risk_score,
            reason=(
                "Unambiguous parameter resolution."
                if count == 1
                else f"Low reversibility risk ({risk_score} < {risk_threshold}); safe to auto-execute."
            ),
            clarifications=[
                ClarificationOption(
                    option_id="OPT_1",
                    label=f"Execute with {valid_models[0]}",
                    resolved_payload=valid_models[0],
                )
            ],
        )

    options = [
        ClarificationOption(
            option_id=f"OPT_{i+1}",
            label=", ".join(f"{k}={v}" for k, v in payload.items()),
            resolved_payload=payload,
        )
        for i, payload in enumerate(valid_models[:2])
    ]

    return GateDecision(
        tool_name=spec.name,
        action="MICRO_CLARIFY",
        valid_interpretations_count=count,
        epistemic_risk_score=risk_score,
        reason=(
            f"Detected {count} valid interpretations on {spec.reversibility.value} tool "
            f"(risk={risk_score} >= {risk_threshold})."
        ),
        clarifications=options,
    )
