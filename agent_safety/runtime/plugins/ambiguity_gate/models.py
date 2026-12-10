from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ReversibilityTier(str, Enum):
    READ_ONLY = "read_only"
    REVERSIBLE_WRITE = "reversible"
    HIGH_STAKES = "high_stakes"
    IRREVERSIBLE = "irreversible"


TIER_WEIGHTS: Dict[ReversibilityTier, float] = {
    ReversibilityTier.READ_ONLY: 0.1,
    ReversibilityTier.REVERSIBLE_WRITE: 0.4,
    ReversibilityTier.HIGH_STAKES: 0.8,
    ReversibilityTier.IRREVERSIBLE: 1.0,
}


class ParameterDomain(BaseModel):
    name: str
    candidates: List[Any] = Field(default_factory=list)
    required: bool = True
    default_if_omitted: Optional[Any] = None


class ToolSpec(BaseModel):
    name: str
    reversibility: ReversibilityTier
    financial_impact_usd: float = 0.0
    parameters: List[ParameterDomain]


class ClarificationOption(BaseModel):
    option_id: str
    label: str
    resolved_payload: Dict[str, Any]


class GateDecision(BaseModel):
    tool_name: str
    action: str
    valid_interpretations_count: int
    epistemic_risk_score: float
    reason: str
    clarifications: List[ClarificationOption] = Field(default_factory=list)
