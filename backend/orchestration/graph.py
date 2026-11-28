"""Route triaged alerts through the applicable SOC specialists."""

import ipaddress
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from backend.agents.log_correlation import CorrelationAssessment, CorrelationResult, log_correlation_agent
from backend.agents.report_generator import IncidentReport, ReportNarrative, report_generation_agent
from backend.agents.threat_intel import IntelAssessment, ThreatIntelResult, threat_intel_agent
from backend.agents.triage import canonical_ip, observed_alert
from backend.models.schemas import Alert, TriageResult
from backend.providers.llm_provider import CodexError
from backend.services.triage_service import TriageService, triage_service
from backend.tools.threat_intel_tools import HASH_PATTERN, is_public_ip


class SocAgentState(TypedDict, total=False):
    alert: Alert
    triage_finding: TriageResult
    correlation_finding: CorrelationResult
    threat_intel_finding: ThreatIntelResult
    incident_report: IncidentReport
    agent_models: dict[str, str]
    status: str


def create_soc_graph(service: TriageService = triage_service):
    settings = service.settings
    provider = service.provider
    use_codex = settings.triage_mode in {"llm", "hybrid"}
    analyst = settings.codex_model if use_codex else "rules"

    def triage_node(state: SocAgentState) -> dict:
        finding, model = service.evaluate(state["alert"])
        return {"triage_finding": finding, "agent_models": {"triage": model}, "status": "triaged"}

    def correlation_node(state: SocAgentState) -> dict:
        alert = state["alert"]
        finding = log_correlation_agent.investigate(alert, state["triage_finding"].extracted_iocs)
        if use_codex:
            allowed = {event.evidence_id for event in finding.timeline}
            assessment = provider.complete(
                "Assess the retrieved telemetry. Summarize the cross-source timeline and gaps. "
                "Choose evidence IDs most relevant to the alert from the supplied timeline. "
                "Distinguish time and entity matches from proof of cause.",
                {
                    "alert": observed_alert(alert),
                    "triage": state["triage_finding"].model_dump(mode="json"),
                    "correlation": finding.model_dump(mode="json"),
                },
                CorrelationAssessment,
                allowed_ids=("relevant_evidence_ids", allowed),
            )
            if not set(assessment.relevant_evidence_ids) <= allowed:
                raise CodexError("Correlation assessment cited unknown evidence.")
            finding = finding.model_copy(update={
                "correlation_summary": assessment.summary,
                "highlighted_evidence_ids": list(dict.fromkeys(assessment.relevant_evidence_ids)),
            })
        return {
            "correlation_finding": finding, "status": "correlated",
            "agent_models": {**state["agent_models"], "log_correlation": analyst},
        }

    def threat_intel_node(state: SocAgentState) -> dict:
        alert = state["alert"]
        finding = threat_intel_agent.investigate(
            alert, state["triage_finding"].extracted_iocs, state.get("correlation_finding"),
        )
        if use_codex:
            allowed = {item.technique_id for item in finding.mitre_attack_mappings}
            assessment = provider.complete(
                "Assess the observed IOCs and choose applicable candidate ATT&CK IDs from the supplied "
                "intelligence. Copy IDs exactly, with no sub-technique suffixes. Use an empty array when "
                "there are no candidates. Treat techniques as hypotheses. Preserve unknown/offline verdicts "
                "and distinguish reputation from evidence of activity in this incident.",
                {
                    "alert": observed_alert(alert),
                    "correlation": state["correlation_finding"].model_dump(mode="json")
                    if "correlation_finding" in state else None,
                    "intelligence": finding.model_dump(mode="json"),
                },
                IntelAssessment,
                allowed_ids=("applicable_technique_ids", allowed),
            )
            selected = set(assessment.applicable_technique_ids)
            if not selected <= allowed:
                raise CodexError("Threat intelligence assessment cited unknown ATT&CK techniques.")
            finding = finding.model_copy(update={
                "threat_summary": assessment.summary,
                "mitre_attack_mappings": [
                    item for item in finding.mitre_attack_mappings if item.technique_id in selected
                ],
            })
        return {
            "threat_intel_finding": finding, "status": "threat_intel_enriched",
            "agent_models": {**state["agent_models"], "threat_intelligence": analyst},
        }

    def report_node(state: SocAgentState) -> dict:
        correlation = state.get("correlation_finding")
        intel = state.get("threat_intel_finding")
        report = report_generation_agent.generate(
            state["alert"], state["triage_finding"], correlation, intel,
        )
        if correlation is None:
            report.skipped_agents["log_correlation"] = "The alert contained no entity or SHA-256 usable for telemetry retrieval."
        if intel is None:
            report.skipped_agents["threat_intelligence"] = "Triage and available evidence did not call for enrichment."
        models = {**state["agent_models"], "report_generation": analyst}
        if settings.triage_mode in {"system1", "hybrid"} and settings.system1_architecture == "neural":
            report.evidence_assessment = service.decision_model.predict(
                state["alert"], correlation=correlation, threat_intel=intel,
            )
            report.evidence_assessment_accepted = (
                report.evidence_assessment.confidence >= settings.system1_confidence_threshold
            )
            models["evidence_assessment"] = "system1:neural"
        if use_codex:
            narrative = provider.complete(
                "Write a short review-ready summary and list evidence limitations. "
                "Preserve the structured disposition and severity. Refer only to supplied "
                "timestamps, entities, verdicts, and citation IDs. Any local decision-model "
                "assessment below its threshold is an abstention. Do not propose new actions.",
                {"report": report.model_dump(
                    mode="json", exclude={"narrative", "agent_models", "resolved_action_indices"},
                )},
                ReportNarrative,
                allowed_ids=("supporting_evidence_ids", set(report.evidence_citations)),
            )
            if not set(narrative.supporting_evidence_ids) <= set(report.evidence_citations):
                raise CodexError("Report narrative cited unknown evidence.")
            report.narrative = narrative
        report.agent_models = models
        return {"incident_report": report, "agent_models": report.agent_models, "status": "completed"}

    def after_correlation(state: SocAgentState) -> str:
        alert, triage = state["alert"], state["triage_finding"]
        if threat_intel_agent.behavioral_candidates(alert, state.get("correlation_finding")):
            return "threat_intel"
        if triage.classification != "likely_false_positive" and triage.extracted_iocs:
            return "threat_intel"
        for ioc in triage.extracted_iocs:
            address = canonical_ip(ioc)
            if HASH_PATTERN.fullmatch(ioc) or (address and is_public_ip(ipaddress.ip_address(address))):
                return "threat_intel"
        return "report"

    def after_triage(state: SocAgentState) -> str:
        alert, triage = state["alert"], state["triage_finding"]
        if alert.host or alert.user or any(
            canonical_ip(ioc) or (len(ioc) == 64 and HASH_PATTERN.fullmatch(ioc))
            for ioc in triage.extracted_iocs
        ):
            return "correlation"
        return after_correlation(state)

    builder = StateGraph(SocAgentState)
    for name, node in (
        ("triage", triage_node), ("correlation", correlation_node),
        ("threat_intel", threat_intel_node), ("report", report_node),
    ):
        builder.add_node(name, node)
    builder.add_edge(START, "triage")
    builder.add_conditional_edges(
        "triage", after_triage, {node: node for node in ("correlation", "threat_intel", "report")},
    )
    builder.add_conditional_edges(
        "correlation", after_correlation, {node: node for node in ("threat_intel", "report")},
    )
    builder.add_edge("threat_intel", "report")
    builder.add_edge("report", END)
    return builder.compile()


soc_orchestrator = create_soc_graph()
