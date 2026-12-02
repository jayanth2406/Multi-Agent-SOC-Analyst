"""Typed outputs of the investigation pipeline (Log-Correlation, Threat-Intel, Report) and the review gate."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SEVERITIES = ("Informational", "Low", "Medium", "High", "Critical")
ACTIONS = ("escalate_tier2", "close_benign", "block_ip", "isolate_host", "reset_credentials", "disable_user")
Severity = Literal["Informational", "Low", "Medium", "High", "Critical"]
ActionType = Literal["escalate_tier2", "close_benign", "block_ip", "isolate_host", "reset_credentials", "disable_user"]


class Finding(BaseModel):
    text: str
    evidence_ids: list[str] = Field(default_factory=list)


class CorrelationResult(BaseModel):
    mode: Literal["llm", "deterministic"]
    sources_queried: list[str]
    sources_with_events: list[str]
    timeline: list[dict[str, Any]]
    findings: list[Finding]
    summary: str
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    llm: dict[str, Any] = Field(default_factory=dict)
    note: str | None = None


class MitreMapping(BaseModel):
    id: str
    name: str
    tactics: list[str]
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)


class IntelResult(BaseModel):
    mode: Literal["llm", "deterministic"]
    iocs: list[dict[str, Any]]
    mitre: list[MitreMapping]
    summary: str
    feeds_configured: list[str]
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    llm: dict[str, Any] = Field(default_factory=dict)
    note: str | None = None


class DraftAction(BaseModel):
    action: ActionType
    target: str = Field(description="host, user, or IP the action applies to; must come from the evidence")
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)


class ReportDraft(BaseModel):
    """What the Report LLM must return."""
    executive_summary: str
    severity: Severity
    severity_justification: str
    confidence: float = Field(ge=0.0, le=1.0)
    key_findings: list[Finding]
    affected_assets: list[str]
    actions: list[DraftAction]


class ProposedAction(BaseModel):
    index: int
    action: ActionType
    target: str
    rationale: str
    evidence_ids: list[str]
    risk: Literal["low", "medium", "high"]
    requires_senior_approval: bool = False
    status: Literal["pending", "approved", "rejected", "edited"] = "pending"


class Report(BaseModel):
    mode: Literal["llm", "deterministic"]
    executive_summary: str
    severity: Severity
    severity_justification: str
    confidence: float
    key_findings: list[Finding]
    affected_assets: list[str]
    mitre: list[MitreMapping]
    actions: list[ProposedAction]
    validation: dict[str, Any]
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    plan: dict[str, Any] = Field(default_factory=dict)
    llm: dict[str, Any] = Field(default_factory=dict)
