from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, Field


class AlertInput(BaseModel):
    id: str = Field(default="custom-001")
    type: str
    severity: Literal["critical", "high", "medium", "low"]
    source_ip: str
    target_user: str
    target_host: str
    timestamp: str
    scenario_id: str | None = None


class InvestigateRequest(BaseModel):
    scenario_id: str
    model: str = "z-ai/glm-5"


class CustomInvestigateRequest(BaseModel):
    alert: AlertInput
    model: str = "z-ai/glm-5"


class ThoughtStep(BaseModel):
    type: Literal["reasoning", "tool_call", "observation", "progress", "complete"]
    content: str
    tool_name: str | None = None
    tool_args: dict | None = None
    metadata: dict | None = None  # timing, token counts, progress stats


class MitreEntry(BaseModel):
    technique_id: str
    technique_name: str
    rationale: str
    confidence: float


class Tier1Verdict(BaseModel):
    severity: Literal["Critical", "High", "Medium", "Low"]
    summary: str
    recommended_action: str


class Tier2Step(BaseModel):
    step_number: int
    timestamp: str
    what_happened: str
    evidence: str
    why_it_matters: str


class Tier2Narrative(BaseModel):
    steps: list[Tier2Step]


class MitreMap(BaseModel):
    techniques: list[MitreEntry]
    overall_confidence: float
    attack_summary: str


class InvestigationResult(BaseModel):
    alert: AlertInput
    tier1: Tier1Verdict | None = None
    tier2: Tier2Narrative | None = None
    mitre: MitreMap | None = None
