"""Integration checks for evidence and the human review gate."""

from contextlib import closing
from datetime import timedelta
import json
import sqlite3

import httpx
import pytest

from backend.agents.log_correlation import log_correlation_agent
from backend.agents.decision_features import decision_inputs
from backend.agents.threat_intel import threat_intel_agent
from backend.config import get_settings
from backend.models.schemas import Alert
from backend.orchestration.graph import create_soc_graph, soc_orchestrator
from backend.providers.llm_provider import CodexError
from backend.services.hitl_simulator import HitlSimulatorService, ReviewConflictError, ReviewDecision
from backend.services.triage_service import TriageService, triage_service
from scripts.import_telemetry import import_events
from scripts.decision_corpus import load_grouped_splits
from scripts.seed_demo_telemetry import demo_cases, evaluation_cases, seed_cases, seed_demo


@pytest.fixture
def demo_db(tmp_path, monkeypatch):
    path = tmp_path / "telemetry.db"
    monkeypatch.setattr(get_settings(), "telemetry_db_path", str(path))
    assert seed_demo(path) == 9
    assert seed_demo(path) == 0
    return path


@pytest.mark.parametrize("case", demo_cases(), ids=lambda case: case["alert"]["alert_id"])
def test_full_rules_pipeline_against_replay(case, demo_db):
    alert = Alert.model_validate(case["alert"])
    result = soc_orchestrator.invoke({"alert": alert})
    report = result["incident_report"]
    expected = case["expected"]

    assert result["status"] == "completed"
    assert report.disposition == expected["disposition"]
    assert report.triage.classification == expected["classification"]
    assert set(report.triage.extracted_iocs) == set(expected["iocs"])
    correlation = report.correlation
    assert (correlation.covered_log_sources if correlation else []) == expected["log_sources"]
    expected_agents = {"triage", "report_generation"}
    if alert.alert_id != "DEMO-UNKNOWN":
        expected_agents.add("log_correlation")
    if alert.alert_id in {"DEMO-MALWARE", "DEMO-AUTH"}:
        expected_agents.add("threat_intelligence")
    assert set(report.agent_models) == expected_agents
    assert set(report.skipped_agents) == {"log_correlation", "threat_intelligence"} - expected_agents
    assert [
        item.model_dump(include={"action_type", "target_entity"}) for item in report.proposed_actions
    ] == expected["actions"]
    assert all(
        set(item.evidence_ids) <= set(report.evidence_citations) for item in report.proposed_actions
    )
    assert all(event.raw_source == "synthetic:soc_demo_v1" for event in (correlation.timeline if correlation else []))


@pytest.mark.parametrize("case", evaluation_cases(), ids=lambda case: case["alert"]["alert_id"])
def test_event_matches_and_proposals_against_labelled_cases(case, tmp_path, monkeypatch):
    path = tmp_path / "evaluation.db"
    monkeypatch.setattr(get_settings(), "telemetry_db_path", str(path))
    _, references = seed_cases(path, [case], "synthetic:test")

    report = soc_orchestrator.invoke({"alert": Alert.model_validate(case["alert"])})["incident_report"]
    expected = case["expected"]
    events = {references[ref] for ref in expected["events"]}
    supporting = {references[ref] for ref in expected["action_evidence"]}
    assert set(report.evidence_citations) == events
    assert report.disposition == expected["disposition"]
    assert [
        action.model_dump(include={"action_type", "target_entity"}) for action in report.proposed_actions
    ] == expected["actions"]
    if supporting:
        assert set(report.proposed_actions[0].evidence_ids) == supporting
    if case["alert"]["alert_id"] == "EVAL-19-BEHAVIOR-ONLY":
        assert "log_correlation" in report.skipped_agents
        assert "threat_intelligence" in report.agent_models


def test_out_of_window_and_unrelated_rows_are_excluded(demo_db):
    alert = Alert.model_validate(demo_cases()[0]["alert"])
    with closing(sqlite3.connect(demo_db)) as conn, conn:
        conn.execute(
            "INSERT INTO endpoint_logs (timestamp, host, action, dataset_source) VALUES (?, ?, ?, ?)",
            ((alert.timestamp - timedelta(days=2)).isoformat(), alert.host, "MALWARE_DETECTED", "unrelated-date"),
        )
        conn.execute(
            "INSERT INTO endpoint_logs (timestamp, host, action, dataset_source) VALUES (?, ?, ?, ?)",
            (alert.timestamp.isoformat(), "unrelated-host", "MALWARE_DETECTED", "unrelated-host"),
        )
    results = log_correlation_agent.investigate(alert)
    assert results.correlated_events_count == 3
    assert all(event.raw_source == "synthetic:soc_demo_v1" for event in results.timeline)
    assert not log_correlation_agent.investigate(alert.model_copy(update={
        "host": None, "source_ip": None, "destination_ip": None, "user": None, "description": "Alert.",
    })).timeline


def test_intel_keeps_offline_reputation_unknown_and_maps_observed_behavior():
    alert = Alert.model_validate(demo_cases()[1]["alert"])
    result = threat_intel_agent.investigate(alert, ["8.8.8.8", "10.0.0.12", "fd00::1", "a" * 64])
    by_ioc = {item.ioc_value: item for item in result.enriched_iocs}
    assert by_ioc["8.8.8.8"].verdict == "unknown"
    assert by_ioc["a" * 64].verdict == "unknown"
    assert by_ioc["fd00::1"].is_internal
    assert by_ioc["10.0.0.12"].is_internal
    assert [item.technique_id for item in result.mitre_attack_mappings] == ["T1110"]


def test_live_intel_submits_only_public_ioc(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "threat_intel_live", True)
    monkeypatch.setattr(settings, "abuseipdb_api_key", "fixture-key")
    calls = []

    def check(url, **kwargs):
        calls.append(kwargs["params"]["ipAddress"])
        return httpx.Response(
            200, request=httpx.Request("GET", url),
            json={"data": {"abuseConfidenceScore": 93, "totalReports": 7}},
        )

    monkeypatch.setattr("backend.tools.threat_intel_tools.httpx.get", check)
    alert = Alert.model_validate(demo_cases()[1]["alert"])
    result = threat_intel_agent.investigate(alert, ["8.8.8.8", "192.0.2.10", "10.7.0.10", "ff02::1"])
    assert calls == ["8.8.8.8"]
    assert result.highest_threat_score == 0.93
    assert result.enriched_iocs[0].provider == "AbuseIPDB"


def test_telemetry_import_is_atomic_and_replay_safe(demo_db, tmp_path):
    path = tmp_path / "extra.jsonl"
    event = {
        "timestamp": "2026-11-21T10:00:00Z", "host": "demo-ws-01",
        "user": "demo.operator", "status": "LOGON_SUCCESS", "src_ip": "192.0.2.10",
    }
    record = json.dumps(event) + "\n"
    path.write_text(record + "invalid json", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        import_events("auth", "fixture-norm", path, demo_db)
    path.write_text(record, encoding="utf-8")
    assert import_events("auth", "fixture-norm", path, demo_db) == 1
    assert import_events("auth", "fixture-norm", path, demo_db) == 0
    with closing(sqlite3.connect(demo_db)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM auth_logs WHERE dataset_source = 'fixture-norm'").fetchone()[0] == 1


def test_review_survives_restart_and_is_idempotent(demo_db, tmp_path):
    report = soc_orchestrator.invoke({"alert": Alert.model_validate(demo_cases()[0]["alert"])})["incident_report"]
    path = tmp_path / "reviews.db"
    case_id = HitlSimulatorService(path).submit_for_review(report)
    service = HitlSimulatorService(path)
    assert case_id in service.pending_reviews
    decision = ReviewDecision(
        case_id=case_id, action_index=0, decision="approved", reviewer_id="analyst",
        reviewer_notes="Synthetic verification.",
    )
    audit = service.record_decision(decision)
    reopened = HitlSimulatorService(path)
    assert audit == reopened.record_decision(decision)
    assert audit.status == "SIMULATED_SUCCESS"
    assert audit.is_simulation
    assert reopened.audit_history() == [audit]
    assert case_id not in reopened.pending_reviews
    with pytest.raises(ReviewConflictError):
        reopened.record_decision(decision.model_copy(update={"decision": "rejected"}))


def test_codex_result_validates_referenced_evidence_before_reporting(demo_db):
    class FakeProvider:
        def complete(self, instruction, data, schema, **kwargs):
            if schema.__name__ == "TriageAssessment":
                assert "ground_truth_category" not in data["alert"]["metadata"]
                result = triage_service.rules_agent.triage(alert).model_dump(
                    exclude={"alert_id", "extracted_iocs"},
                )
                return schema(**result)
            return schema(summary="Invalid citation", relevant_evidence_ids=["EVID-NONEXISTENT"])

    alert = Alert.model_validate(demo_cases()[0]["alert"])
    alert.metadata["ground_truth_category"] = "for evaluation only"
    settings = triage_service.settings.model_copy(update={"triage_mode": "llm"})
    service = TriageService(settings, FakeProvider(), triage_service.decision_model)
    with pytest.raises(CodexError, match="unknown evidence"):
        create_soc_graph(service).invoke({"alert": alert})


def test_decision_split_holds_out_templates_and_features_exclude_answers():
    splits = load_grouped_splits()
    train, validation, test = (
        {example.family for example in splits[phase]} for phase in ("train", "val", "test")
    )
    assert train.isdisjoint(test | validation)
    assert validation.isdisjoint(test)
    alert = Alert.model_validate(demo_cases()[0]["alert"])
    inputs = decision_inputs(alert)
    alert.metadata["ground_truth_classification"] = "do-not-learn-this-label"
    alert.metadata["mitre_technique"] = "this-is-evaluator-only"
    assert decision_inputs(alert) == inputs
