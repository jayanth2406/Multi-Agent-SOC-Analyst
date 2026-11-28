"""Build evidence-cited reports and simulated response proposals."""

from collections import defaultdict
from datetime import datetime, UTC
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from backend.agents.log_correlation import CorrelationResult, LogEvent
from backend.agents.threat_intel import ThreatIntelResult
from backend.models.schemas import Alert, TriageResult

ActionType = Literal["isolate_host", "block_ip", "reset_credentials", "close_benign", "continue_investigation"]
Disposition = Literal["confirmed_incident", "suspected_incident", "false_positive", "inconclusive"]


class ActionProposal(BaseModel):
    action_type: ActionType
    target_entity: str = Field(min_length=1)
    rationale: str = Field(min_length=1, max_length=2000)
    risk_level: Literal["low", "medium", "high"]
    evidence_ids: list[str]


class ReportNarrative(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    limitations: list[str]
    supporting_evidence_ids: list[str]


class IncidentReport(BaseModel):
    report_id: str
    alert_id: str
    timestamp: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    disposition: Disposition
    severity: Literal["low", "medium", "high", "critical"]
    confidence_score: float = Field(ge=0, le=1)
    executive_summary: str
    mitre_techniques: list[str]
    timeline_summary: list[str]
    affected_internal_assets: list[str]
    external_threat_indicators: list[str]
    evidence_citations: list[str]
    proposed_actions: list[ActionProposal]
    triage: TriageResult | None = None
    correlation: CorrelationResult | None = None
    threat_intelligence: ThreatIntelResult | None = None
    evidence_assessment: TriageResult | None = None
    evidence_assessment_accepted: bool | None = None
    narrative: ReportNarrative | None = None
    agent_models: dict[str, str] = Field(default_factory=dict)
    skipped_agents: dict[str, str] = Field(default_factory=dict)
    resolved_action_indices: list[int] = Field(default_factory=list)


class ReportGenerationAgent:
    def generate(
        self, alert: Alert, triage: TriageResult, correlation: CorrelationResult | None,
        threat_intel: ThreatIntelResult | None,
    ) -> IncidentReport:
        timeline = correlation.timeline if correlation else []
        intel_items = threat_intel.enriched_iocs if threat_intel else []
        endpoint_alert = alert.event_type.casefold().startswith(("edr", "endpoint", "malware"))
        endpoint_detections = [
            event for event in timeline
            if event.host and event.source_type == "endpoint"
            and event.action.upper() == "MALWARE_DETECTED"
            and (event.match_basis == "sha256" or (event.match_basis == "host_process" and endpoint_alert))
        ]
        hostile_ips = [
            item.ioc_value for item in intel_items
            if item.ioc_type in {"ipv4", "ipv6"} and item.verdict == "malicious"
            and item.provider == "AbuseIPDB"
        ]
        hostile_flow = {
            ip: [
                event for event in timeline
                if event.source_type == "network" and ip in {event.source_ip, event.destination_ip}
            ]
            for ip in hostile_ips
        }

        proposed_actions = []
        closure_evidence, closure_reason = self._closure_evidence(triage, timeline, threat_intel)
        if endpoint_detections:
            disposition = "confirmed_incident"
            for host in dict.fromkeys(event.host for event in endpoint_detections):
                proposed_actions.append(self._action(
                    "isolate_host", host, "A matched endpoint sensor reported malware detection.",
                    "high", [event for event in endpoint_detections if event.host == host],
                ))
        elif (
            triage.classification == "likely_true_positive"
            or any(hostile_flow.values())
            or self._has_authentication_risk(alert, timeline)
        ):
            disposition = "suspected_incident"
        elif closure_evidence:
            disposition = "false_positive"
            proposed_actions.append(self._action(
                "close_benign", alert.alert_id,
                closure_reason, "low", closure_evidence,
            ))
        else:
            disposition = "inconclusive"

        if disposition == "confirmed_incident":
            for ip, events in hostile_flow.items():
                if events:
                    proposed_actions.append(self._action(
                        "block_ip", ip, "Matched network telemetry and an adverse AbuseIPDB verdict.",
                        "medium", events,
                    ))
        if not proposed_actions:
            proposed_actions.append(self._action(
                "continue_investigation", alert.alert_id, "Review the available evidence and collect the missing context.",
                "low", timeline,
            ))

        severity = "high" if endpoint_detections and triage.severity in {"low", "medium"} else triage.severity
        summary = (
            f"{disposition.replace('_', ' ').capitalize()} for {alert.alert_id}. "
            f"Triage category is {triage.category} and severity is {severity}. "
            f"{len(timeline)} evidence records matched across "
            f"{len(correlation.covered_log_sources) if correlation else 0} sources. "
            + ("One action proposal awaits analyst review." if len(proposed_actions) == 1
               else f"{len(proposed_actions)} action proposals await analyst review.")
        )
        return IncidentReport(
            report_id=f"REP-{uuid4().hex}",
            alert_id=alert.alert_id,
            timestamp=alert.timestamp.isoformat(),
            disposition=disposition,
            severity=severity,
            confidence_score=triage.confidence,
            executive_summary=summary,
            mitre_techniques=[
                f"{item.technique_id} - {item.technique_name} ({item.tactic})"
                for item in (threat_intel.mitre_attack_mappings if threat_intel else [])
            ],
            timeline_summary=[
                f"[{event.timestamp}] {event.action} ({event.source_type}): "
                f"{event.details} [{event.evidence_id}]"
                for event in timeline
            ],
            affected_internal_assets=list(dict.fromkeys(
                value for value in (
                    alert.host, alert.user, *(item.ioc_value for item in intel_items if item.is_internal),
                    *(event.host for event in endpoint_detections),
                ) if value
            )),
            external_threat_indicators=[
                item.ioc_value for item in intel_items
                if not item.is_internal and item.verdict in {"malicious", "suspicious"}
            ],
            evidence_citations=[event.evidence_id for event in timeline],
            proposed_actions=proposed_actions,
            triage=triage,
            correlation=correlation,
            threat_intelligence=threat_intel,
        )

    @staticmethod
    def _auth_sequences(timeline: list[LogEvent]) -> list[list[LogEvent]]:
        groups = defaultdict(list)
        for event in timeline:
            if event.source_type == "auth" and event.host and event.user and event.source_ip:
                groups[(event.host, event.user, event.source_ip)].append(event)
        return list(groups.values())

    def _has_authentication_risk(self, alert: Alert, timeline: list[LogEvent]) -> bool:
        if (alert.failed_attempts or 0) < 5:
            return False
        return any(
            event.action == "LOGON_SUCCESS" and sum(
                earlier.action == "LOGON_FAILURE" for earlier in auth[:index]
            ) >= 2
            for auth in self._auth_sequences(timeline) for index, event in enumerate(auth)
        )

    def _closure_evidence(
        self, triage: TriageResult, timeline: list[LogEvent], intel: ThreatIntelResult | None,
    ) -> tuple[list[LogEvent], str]:
        if triage.classification != "likely_false_positive" or (intel and intel.highest_threat_score >= 0.5):
            return [], ""
        changes = [event for event in timeline if event.source_type == "change"]
        if changes:
            return changes, "The observed traffic matches the scope and timing of a recorded authorization."
        auth = self._auth_sequences(timeline)
        if triage.category in {"user_typo", "ambiguous_user_lockout"} and len(auth) == 1:
            sequence = auth[0]
            if (
                2 <= len(sequence) <= 4 and sequence[-1].action == "LOGON_SUCCESS"
                and all(event.action == "LOGON_FAILURE" for event in sequence[:-1])
                and len(sequence) == sum(event.source_type == "auth" for event in timeline)
            ):
                return sequence, "Matched a low-volume login failure sequence followed by a successful sign-in."
        return [], ""

    @staticmethod
    def _action(
        action_type: ActionType, target: str, rationale: str,
        risk: Literal["low", "medium", "high"], events: list[LogEvent],
    ) -> ActionProposal:
        return ActionProposal(
            action_type=action_type, target_entity=target, rationale=rationale,
            risk_level=risk, evidence_ids=[event.evidence_id for event in events],
        )


report_generation_agent = ReportGenerationAgent()
