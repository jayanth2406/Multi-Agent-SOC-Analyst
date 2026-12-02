"""Offline tests for the investigation pipeline: telemetry, validator, review gate, audit chain, coordinator, API."""

import json
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.agents.correlation_agent import CorrelationAgent
from backend.agents.report_agent import ReportAgent
from backend.agents.threat_intel_agent import ThreatIntelAgent
from backend.agents.triage_agent import get_triage_agent
from backend.config import Settings, get_settings
from backend.intel.providers import is_public_ip, lookup_ioc, mitre_get, mitre_search
from backend.llm.client import LLMClient
from backend.main import app
from backend.models.investigation import DraftAction, Finding, ReportDraft
from backend.models.schemas import SocAlert
from backend.orchestration.coordinator import Coordinator
from backend.services.cases import CaseStore, ReviewError
from backend.telemetry.store import evidence_id, get_store

ROOT = Path(__file__).resolve().parent.parent
DATA = get_settings().path(get_settings().poc_data_dir)          # the configured alert set (default: the large one)
MANIFEST = json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))
ALERTS = [json.loads(x) for x in (DATA / "alerts_test.jsonl").read_text(encoding="utf-8").splitlines()]
N_TEST = len(ALERTS)
TRUTH = {g["alert_id"]: g for g in (json.loads(x) for x in
         (DATA / "ground_truth_test.jsonl").read_text(encoding="utf-8").splitlines())}


def first(pred):
    return next(a for a in ALERTS if pred(TRUTH[a["alert_id"]]))


# ------------------------------------------------------------------------------------------ telemetry

def test_telemetry_store_has_events_and_no_labels():
    s = get_store()
    assert s.count == MANIFEST["total_alerts"]
    a = ALERTS[0]
    ev = s.get(evidence_id(a["alert_id"]))
    assert ev and ev["summary"]
    assert not ({"disposition", "category", "truth"} & set(ev))
    rows = s.query(ip=a["src_ip"], around=a["timestamp"], hours_before=1e4, hours_after=1e4)
    assert any(r["evidence_id"] == ev["evidence_id"] for r in rows)
    assert s.query() == []                      # no entity -> nothing (never a full table dump)
    with pytest.raises(ValueError):
        s.query(ip="1.2.3.4", source="bogus")


# ------------------------------------------------------------------------------------------ intel

def test_privacy_guard_and_honest_feeds(monkeypatch, tmp_path):
    monkeypatch.setattr("backend.intel.cache.snapshot_path", lambda: tmp_path / "none.sqlite")   # no committed snapshot in this test
    assert not is_public_ip("10.10.1.10") and not is_public_ip("203.0.113.5") and is_public_ip("8.8.8.8")
    r = lookup_ioc("10.10.1.10")
    assert r["internal"] and r["verdicts"][0]["status"] == "no_public_reputation"
    r = lookup_ioc("8.8.8.8")                   # public, but no feed keys in tests -> explicit not_configured, no verdict
    assert {v["status"] for v in r["verdicts"]} == {"not_configured"}
    assert all("verdict" not in v for v in r["verdicts"])


def test_mitre_is_real_data():
    assert mitre_get("T1110")["name"] == "Brute Force"
    assert mitre_get("T9999") is None
    assert any(t["id"].startswith("T1046") for t in mitre_search("network service discovery port scan"))


# ------------------------------------------------------------------------------------------ report validator

def _decision(alert):
    return get_triage_agent().triage(SocAlert(**alert))


def test_validator_drops_invented_things():
    a = first(lambda g: g["disposition"] == "TP" and g["category"] == "C1")
    d = _decision(a)
    trig = evidence_id(a["alert_id"])
    ext = (d.indicators.external_ips or ["198.51.100.9"])[0]
    draft = ReportDraft(
        executive_summary="x", severity="Critical", severity_justification="x", confidence=0.9,
        key_findings=[Finding(text="real", evidence_ids=[trig]), Finding(text="fabricated", evidence_ids=["EV-DEADBEEF"])],
        affected_assets=[],
        actions=[DraftAction(action="block_ip", target="10.10.1.10", rationale="internal", evidence_ids=[trig]),
                 DraftAction(action="isolate_host", target="ghost-host-99", rationale="invented", evidence_ids=[trig]),
                 DraftAction(action="block_ip", target=ext, rationale="ok", evidence_ids=["EV-DEADBEEF"]),
                 DraftAction(action="close_benign", target=a["alert_id"], rationale="bad", evidence_ids=[trig])])
    agent = ReportAgent(LLMClient())
    ents = {"ip": {ext, "10.10.1.10"}, "host": set(d.indicators.hosts), "user": set()}
    rep = agent._validate(draft, "llm", a, d.model_copy(update={"disposition": "TP", "severity": "High"}), None, None, {trig}, ents)
    assert [f.text for f in rep.key_findings] == ["real"]
    kinds = [(x.action, x.target) for x in rep.actions]
    assert ("block_ip", "10.10.1.10") not in kinds and ("isolate_host", "ghost-host-99") not in kinds
    assert ("block_ip", ext) in kinds
    assert ("close_benign", a["alert_id"]) not in kinds and any(x.action == "escalate_tier2" for x in rep.actions)
    assert all(e in {trig} for x in rep.actions for e in x.evidence_ids)       # invalid ids replaced by the trigger event
    assert rep.severity == "Critical" or rep.severity in ("High", "Critical")   # at most one level from High
    assert rep.validation["dropped_actions"] == 2


# ------------------------------------------------------------------------------------------ review gate

def _report():
    return {"actions": [
        {"index": 0, "action": "block_ip", "target": "203.0.113.5", "rationale": "r", "evidence_ids": ["EV-1"], "risk": "low",
         "requires_senior_approval": False},
        {"index": 1, "action": "isolate_host", "target": "dc-01", "rationale": "r", "evidence_ids": ["EV-1"], "risk": "high",
         "requires_senior_approval": True}]}


@pytest.fixture()
def store(tmp_path):
    s = CaseStore(tmp_path / "c.db")
    cid = s.create({"alert_id": "A-1"})
    s.update(cid, status="done", report=_report())
    return s, cid


def test_review_gate_rules(store):
    s, cid = store
    rec = s.review(cid, 0, "approve", "ana")
    assert rec["status"] == "SIMULATED_EXECUTED" and rec["is_simulation"]
    with pytest.raises(ReviewError, match="already"):
        s.review(cid, 0, "reject", "ana")
    with pytest.raises(ReviewError, match="senior"):
        s.review(cid, 1, "approve", "ana")
    with pytest.raises(ReviewError):
        s.review(cid, 1, "edit", "ana", "analyst", edited={"action": "bogus", "target": "x"})
    rec = s.review(cid, 1, "reject", "ana")
    assert rec["status"] == "REJECTED"
    assert s.verify_audit() == {"ok": True, "records": 2}
    with pytest.raises(ReviewError):
        s.review(cid, 5, "approve", "ana")


def test_audit_chain_detects_tampering(store):
    s, cid = store
    s.review(cid, 0, "approve", "ana")
    s.review(cid, 1, "reject", "ana")
    s.db.execute("UPDATE audit SET target='evil-host' WHERE seq=1")
    s.db.commit()
    assert s.verify_audit()["ok"] is False


# ------------------------------------------------------------------------------------------ LLM tool loop (mock)

def _mock_llm(script):
    """Transport that replays chat-completion replies in order."""
    it = iter(script)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=next(it))
    cfg = Settings(_env_file=None, llm_api_key="k", llm_api_url="https://llm.test/api/v1", llm_rpm=10_000)
    return LLMClient(cfg, transport=httpx.MockTransport(handler))


def _msg(content=None, tool=None):
    m = {"role": "assistant", "content": content}
    if tool:
        m["tool_calls"] = [{"id": "c1", "type": "function", "function": {"name": tool[0], "arguments": json.dumps(tool[1])}}]
    return {"choices": [{"message": m}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


def test_correlation_agent_llm_cites_only_seen_evidence():
    a = first(lambda g: g["disposition"] == "TP" and g["category"] == "C1")
    d = _decision(a)
    ev = [r for r in get_store().query(ip=a["src_ip"], around=a["timestamp"], hours_before=1e4, hours_after=1e4)]
    real = ev[0]["evidence_id"]
    llm = _mock_llm([_msg(tool=("query_events", {"ip": a["src_ip"], "hours_before": 1e4, "hours_after": 1e4})),
                     _msg(f"SUMMARY: Source seen before.\nFINDINGS:\n- Seen activity [{real}, EV-FAKE0000]")])
    res = CorrelationAgent(llm).investigate(a, d)
    assert res.mode == "llm" and res.findings[0].evidence_ids == [real]       # the fake id was filtered out
    assert res.tool_calls[0]["name"] == "query_events" and real in {r["evidence_id"] for r in res.timeline}


def test_threat_intel_drops_invented_technique_ids():
    a = first(lambda g: g["category"] == "C2")
    d = _decision(a)
    answer = json.dumps({"summary": "s", "techniques": [{"id": "T9999", "rationale": "invented"},
                                                        {"id": "T1110", "rationale": "guessing passwords"}]})
    res = ThreatIntelAgent(_mock_llm([_msg(answer)])).investigate(a, d, None)
    assert [m.id for m in res.mitre] == ["T1110"]


def test_llm_failure_falls_back_deterministically():
    cfg = Settings(_env_file=None, llm_api_key="k", llm_api_url="https://llm.test/api/v1", llm_rpm=10_000)
    bad = LLMClient(cfg, transport=httpx.MockTransport(lambda r: httpx.Response(401, json={})))
    a = first(lambda g: g["disposition"] == "TP" and g["category"] == "C1")
    d = _decision(a)
    assert CorrelationAgent(bad).investigate(a, d).mode == "deterministic"
    assert ReportAgent(bad).generate(a, d, None, None).mode == "deterministic"


# ------------------------------------------------------------------------------------------ coordinator + API (deterministic mode)

def test_coordinator_routes_light_and_full():
    threat = first(lambda g: g["disposition"] == "TP" and g["investigation_depth"] == "full")
    c = Coordinator()
    # A dismissed, light, safeguard-free decision must take the closure path; anything else investigates.
    d = _decision(first(lambda g: g["disposition"] == "BTP"))
    quiet = d.model_copy(update={"investigation": "light", "disposition": "BTP", "safeguards_fired": []})
    assert c.route({"decision": quiet}) == "closure"
    assert c.route({"decision": quiet.model_copy(update={"safeguards_fired": ["asset_tier"]})}) == "investigate"
    assert c.route({"decision": quiet.model_copy(update={"disposition": "TP"})}) == "investigate"
    closure = c.report.closure_report(ALERTS[0], quiet)
    assert closure.actions[0].action == "close_benign" and closure.mode == "deterministic"
    out = c.run(threat)
    assert out["path"] == "full" and out["correlation"] and out["intel"] and out["report"].actions
    assert set(out["timings"]) >= {"triage", "correlation", "threat_intel", "report", "total"}
    assert any(a.action == "escalate_tier2" for a in out["report"].actions)


def test_api_case_lifecycle():
    c = TestClient(app)
    assert c.get("/health").json()["components"]["llm"]["configured"] is False
    a = first(lambda g: g["disposition"] == "TP" and g["investigation_depth"] == "full")
    r = c.post("/api/v1/cases", json={"alert_id": a["alert_id"]})
    assert r.status_code == 202
    cid = r.json()["case_id"]
    for _ in range(60):
        case = c.get(f"/api/v1/cases/{cid}").json()
        if case["status"] != "running":
            break
        time.sleep(0.5)
    assert case["status"] == "done", case.get("error")
    assert case["report"]["actions"] and case["decision"]["alert_id"] == a["alert_id"]
    assert c.post("/api/v1/cases", json={"alert_id": "nope"}).status_code == 404
    rv = c.post(f"/api/v1/cases/{cid}/actions/0/review", json={"decision": "reject", "reviewer_id": "ana"})
    assert rv.status_code == 200 and rv.json()["status"] == "REJECTED"
    assert c.post(f"/api/v1/cases/{cid}/actions/0/review", json={"decision": "reject", "reviewer_id": "ana"}).status_code == 409
    assert c.get("/api/v1/audit/verify").json()["ok"] is True
    assert c.post(f"/api/v1/cases/{cid}/rating", json={"clarity": 5, "usefulness": 4, "accuracy": 4, "reviewer_id": "ana"}).status_code == 200
    assert c.get("/api/v1/metrics").json()["live"]["ratings"]["count"] >= 1
    assert "ground" not in json.dumps(c.get("/api/v1/alerts").json()).lower()


def test_dismissed_alerts_get_closure_not_containment():
    a = first(lambda g: g["disposition"] == "FP" and g["category"] in ("C1", "C2", "C4"))
    d = _decision(a).model_copy(update={"disposition": "FP", "severity": "Informational"})
    agent = ReportAgent(LLMClient())
    # deterministic fallback on a dismissed alert: only a closure proposal, no category-default containment
    rep = agent.generate(a, d, None, None)
    assert [x.action for x in rep.actions] == ["close_benign"]
    # an LLM draft that tries to contain a dismissed alert with no corroborating evidence is converted to closure
    trig = evidence_id(a["alert_id"])
    ext = (d.indicators.external_ips or ["198.51.100.9"])[0]
    draft = ReportDraft(executive_summary="x", severity="Informational", severity_justification="x", confidence=0.5,
                        key_findings=[Finding(text="f", evidence_ids=[trig])], affected_assets=[],
                        actions=[DraftAction(action="block_ip", target=ext, rationale="r", evidence_ids=[trig])])
    ents = {"ip": {ext}, "host": set(), "user": set()}
    rep = agent._validate(draft, "llm", a, d, None, None, {trig}, ents)
    assert [x.action for x in rep.actions] == ["close_benign"] and rep.validation["issues"]
    # with corroborating evidence beyond the alert, containment is allowed
    ents2 = {"ip": {ext}, "host": set(), "user": set()}
    draft2 = draft.model_copy(update={"actions": [DraftAction(action="block_ip", target=ext, rationale="r", evidence_ids=[trig, "EV-OTHER001"])]})
    rep = agent._validate(draft2, "llm", a, d, None, None, {trig, "EV-OTHER001"}, ents2)
    assert [x.action for x in rep.actions] == ["block_ip"]


def test_custom_alert_ingestion_becomes_evidence():
    c = TestClient(app)
    alert = {"alert_id": "CUSTOM-777", "timestamp": "2026-11-03T10:00:00Z", "rule_id": "R-AUTH-REMOTE", "rule_name": "x",
             "source_system": "auth_monitor", "description": "odd logon", "host": "ws-eng-201", "user": "lab.tester", "src_ip": "10.10.3.104"}
    assert c.post("/api/v1/cases", json={"alert": {"alert_id": "bad"}}).status_code == 422
    cid = c.post("/api/v1/cases", json={"alert": alert}).json()["case_id"]
    for _ in range(60):
        case = c.get(f"/api/v1/cases/{cid}").json()
        if case["status"] != "running":
            break
        time.sleep(0.5)
    assert case["status"] == "done", case.get("error")
    assert evidence_id("CUSTOM-777") in {e["evidence_id"] for e in case["correlation"]["timeline"]}


def test_coordinator_plans_and_widens_when_no_evidence():
    alert = {"alert_id": "CUSTOM-LONELY", "timestamp": "2026-11-03T10:00:00Z", "rule_id": "R-UNKNOWN-9", "rule_name": "odd",
             "source_system": "network_ids", "description": "never-seen entities", "src_ip": "10.10.77.77", "host": "ghost-host"}
    get_store().ingest(alert)
    out = Coordinator().run(alert)
    plan = out["report"].plan
    assert plan["agents"] == ["log_correlation", "threat_intel", "report"] and plan["window_hours"] == 168.0
    assert any("widening" in s for s in plan["steps"]) and len(plan["steps"]) == 3     # corr, widen, corr again
    assert out["report"].timeline and out["report"].timeline[-1]["evidence_id"] == evidence_id("CUSTOM-LONELY")


def test_plan_window_depends_on_category():
    c = Coordinator()
    d = _decision(first(lambda g: g["category"] == "C2")).model_copy(update={"category": "C2"})
    assert c.plan({"decision": d})["plan"]["window_hours"] == 24.0
    assert c.plan({"decision": d.model_copy(update={"category": "C1"})})["plan"]["window_hours"] == 6.0


def test_llm_client_honours_retry_after_then_succeeds():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "0"}, json={})
        return httpx.Response(200, json=_msg("ok"))
    cfg = Settings(_env_file=None, llm_api_key="k", llm_api_url="https://llm.test/api/v1", llm_rpm=10_000)
    run = LLMClient(cfg, transport=httpx.MockTransport(handler)).run_tools("s", "u", [])
    assert run.content == "ok" and calls["n"] == 2


def test_rate_limiter_blocks_when_window_is_full(monkeypatch):
    from backend.llm import client as c
    lim = c._RateLimiter()
    slept = []
    monkeypatch.setattr(c.time, "sleep", lambda s: (slept.append(s), lim.stamps.clear()))   # pretend the minute passed
    assert lim.acquire(2) == 0 and lim.acquire(2) == 0     # two calls fit
    waited = lim.acquire(2)                                # third must wait for the oldest to leave the window
    assert slept and 0 < slept[0] <= 60.1 and waited == slept[0]


def test_threat_intel_accepts_real_subtechnique_ids_and_decorated_ids():
    a = first(lambda g: g["category"] == "C2")
    d = _decision(a)
    answer = json.dumps({"summary": "s", "techniques": [{"id": "T1110.001 - Password Guessing", "rationale": "r"},
                                                        {"id": "T1110", "rationale": "dup parent"},
                                                        {"id": "T0000", "rationale": "invented"}]})
    res = ThreatIntelAgent(_mock_llm([_msg(answer)])).investigate(a, d, None)
    assert [m.id for m in res.mitre] == ["T1110.001", "T1110"]


def test_threat_intel_priors_are_candidates_and_empty_answer_is_a_labelled_hypothesis():
    a = first(lambda g: g["category"] == "C6")
    d = _decision(a).model_copy(update={"category": "C6"})
    ag = ThreatIntelAgent(_mock_llm([_msg(json.dumps({"summary": "nothing is established", "techniques": []}))]))
    cands, _ = ag._candidates(a, d)
    assert cands[0]["id"] == "T1071"                                   # the category prior survives the 12-candidate cap
    res = ag.investigate(a, d, None)
    assert res.mode == "llm" and res.note and [m.id for m in res.mitre] == ["T1071"]
    assert "UNCONFIRMED" in res.mitre[0].rationale and res.mitre[0].evidence_ids == []


def test_ratings_are_kept_per_reviewer():
    c = TestClient(app)
    a = first(lambda g: g["disposition"] == "TP" and g["investigation_depth"] == "full")
    cid = c.post("/api/v1/cases", json={"alert_id": a["alert_id"], "force": True}).json()["case_id"]
    for _ in range(60):
        if c.get(f"/api/v1/cases/{cid}").json()["status"] != "running":
            break
        time.sleep(0.5)
    r1 = {"clarity": 5, "usefulness": 4, "accuracy": 3, "notes": "good"}
    assert c.post(f"/api/v1/cases/{cid}/rating", json=r1 | {"reviewer_id": "eva"}).status_code == 200
    assert c.post(f"/api/v1/cases/{cid}/rating", json=r1 | {"reviewer_id": "raj", "clarity": 2}).status_code == 200
    ratings = c.get(f"/api/v1/cases/{cid}").json()["ratings"]
    assert sorted(x["reviewer_id"] for x in ratings) == ["eva", "raj"]           # the second did not overwrite the first
    assert c.post(f"/api/v1/cases/{cid}/rating", json=r1 | {"reviewer_id": "eva", "clarity": 1}).status_code == 200
    assert [x["clarity"] for x in c.get(f"/api/v1/cases/{cid}").json()["ratings"] if x["reviewer_id"] == "eva"] == [1]  # re-rating updates
    row = next(x for x in c.get("/api/v1/cases").json() if x["id"] == cid)
    assert row["title"] and row["rated"] is True
