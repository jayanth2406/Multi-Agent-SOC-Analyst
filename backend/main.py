"""FastAPI service for the Multi-Agent SOC Analyst.

    uv run uvicorn backend.main:app --reload

Endpoints (all JSON):
  GET  /health                              component status (never returns secrets)
  POST /api/v1/triage, /triage/batch        Triage agent v1 on its own
  GET  /api/v1/alerts?split=test            sample alerts to ingest (labels are NOT exposed)
  POST /api/v1/cases                        start an investigation (async); body {"alert_id": "..."} or {"alert": {...}}
  GET  /api/v1/cases, /cases/{id}           investigation list / detail (with progress `stage`)
  POST /api/v1/cases/{id}/actions/{i}/review    human gate: approve | reject | edit
  POST /api/v1/cases/{id}/rating            report-quality rating (clarity/usefulness/accuracy 1-5)
  GET  /api/v1/audit, /audit/verify         hash-chained audit trail
  GET  /api/v1/metrics                      live stats + latest offline evaluation results
"""

from __future__ import annotations

import json
import logging
import threading
import traceback
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agents.triage_agent import get_triage_agent
from backend.config import ROOT, get_settings
from backend.models.schemas import SocAlert, TriageDecision
from backend.orchestration.coordinator import Coordinator
from backend.services.cases import CaseStore, ReviewError

log = logging.getLogger("soc.api")
app = FastAPI(title="Multi-Agent SOC Analyst API", version="0.3.0",
              description="Triage (System 1) -> Log correlation -> Threat intel -> Report (System 2) -> human review gate.")
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in get_settings().cors_origins.split(",") if o.strip()],
                   allow_methods=["*"], allow_headers=["*"])
POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="investigation")


@lru_cache
def store() -> CaseStore:
    s = get_settings()
    st = CaseStore(s.path(s.state_dir) / "cases.db")
    seed = s.path(s.demo_seed_path)
    if st.count() == 0 and seed.exists():          # fresh install: start from the committed demo investigations
        n = st.import_seed(seed)
        log.info("loaded %d demo investigations from %s", n, seed)
    return st


def sync_seed() -> None:
    """Keep the committed demo file current after anything changes (best effort, never breaks a request)."""
    try:
        s = get_settings()
        store().export_seed(s.path(s.demo_seed_path))
    except Exception:
        log.warning("could not write demo seed: %s", traceback.format_exc())


@lru_cache
def sample_alerts(split: str) -> list[dict[str, Any]]:
    f = get_settings().path(get_settings().poc_data_dir) / f"alerts_{split}.jsonl"
    return [json.loads(x) for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]


# ----------------------------------------------------------------------------------------- health

@app.get("/health")
def health() -> dict[str, Any]:
    s = get_settings()
    agent = get_triage_agent()
    return {"status": "ok", "components": {
        "triage_model": agent.model_version or "rules only",
        "llm": {"configured": s.llm_configured, "model": s.llm_model if s.llm_configured else None},
        "threat_intel_feeds": [n for n, k in (("abuseipdb", s.abuseipdb_api_key), ("virustotal", s.virustotal_api_key),
                                              ("otx", s.otx_api_key)) if k] or "none configured (MITRE only)"}}


# ----------------------------------------------------------------------------------------- triage v1

@app.post("/api/v1/triage", response_model=TriageDecision)
def triage_v1(alert: SocAlert) -> TriageDecision:
    return get_triage_agent().triage(alert)


@app.post("/api/v1/triage/batch", response_model=list[TriageDecision])
def triage_v1_batch(alerts: list[SocAlert]) -> list[TriageDecision]:
    agent = get_triage_agent()
    return [agent.triage(a) for a in alerts]


# ----------------------------------------------------------------------------------------- ingestion

@app.get("/api/v1/alerts")
def list_alerts(split: Literal["train", "val", "test"] = "test", offset: int = 0,
                limit: int = Query(25, le=2000)) -> dict[str, Any]:
    rows = sample_alerts(split)
    return {"total": len(rows), "alerts": rows[offset: offset + limit]}


# ----------------------------------------------------------------------------------------- cases

class StartCase(BaseModel):
    alert_id: str | None = None
    split: Literal["train", "val", "test"] = "test"
    alert: dict[str, Any] | None = None
    force: bool = False            # re-run even if a finished investigation of this exact alert exists


def _run_case(cid: str, alert: dict[str, Any]) -> None:
    st = store()
    try:
        def progress(stage: str, _payload: dict[str, Any]) -> None:
            st.update(cid, stage=stage)

        out = Coordinator(progress=progress).run(alert)
        st.update(cid, status="done", stage="awaiting_review", path=out.get("path"),
                  finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  decision=out["decision"].model_dump(mode="json"),
                  correlation=out["correlation"].model_dump(mode="json") if out.get("correlation") else None,
                  intel=out["intel"].model_dump(mode="json") if out.get("intel") else None,
                  report=out["report"].model_dump(mode="json"), timings=out["timings"])
        sync_seed()
    except Exception as e:  # never leave a case "running" forever
        log.error("case %s failed: %s", cid, traceback.format_exc())
        st.update(cid, status="failed", stage="error", error=f"{type(e).__name__}: {str(e)[:300]}")


@app.post("/api/v1/cases", status_code=202)
def start_case(body: StartCase) -> dict[str, Any]:
    alert = body.alert
    if alert is None:
        if not body.alert_id:
            raise HTTPException(422, "give alert_id or alert")
        alert = next((a for a in sample_alerts(body.split) if a["alert_id"] == body.alert_id), None)
        if alert is None:
            raise HTTPException(404, "alert not found")
    try:
        SocAlert(**alert)
    except Exception as e:
        raise HTTPException(422, f"invalid alert: {str(e)[:200]}")
    if not body.force and (hit := store().find_done(alert)):
        return {"case_id": hit, "status": "done", "cached": True}      # no agents, no LLM calls
    from backend.telemetry.store import get_store
    get_store().ingest(alert)                       # the alert's own event becomes queryable evidence
    cid = store().create(alert)
    POOL.submit(_run_case, cid, alert)
    return {"case_id": cid, "status": "running"}


@app.get("/api/v1/cases")
def list_cases(status: str | None = None, limit: int = Query(100, le=5000)) -> list[dict[str, Any]]:
    return store().list(status, limit)


@app.get("/api/v1/cases/{case_id}")
def get_case(case_id: str) -> dict[str, Any]:
    c = store().get(case_id)
    if not c:
        raise HTTPException(404, "case not found")
    return c


class Review(BaseModel):
    decision: Literal["approve", "reject", "edit"]
    reviewer_id: str = Field(min_length=1, max_length=64)
    reviewer_role: Literal["analyst", "senior_analyst"] = "analyst"
    notes: str = ""
    edited: dict[str, str] | None = None


@app.post("/api/v1/cases/{case_id}/actions/{index}/review")
def review(case_id: str, index: int, body: Review) -> dict[str, Any]:
    try:
        out = store().review(case_id, index, body.decision, body.reviewer_id, body.reviewer_role, body.notes, body.edited)
        sync_seed()
        return out
    except ReviewError as e:
        raise HTTPException(409 if "already" in str(e) else 400, str(e))


class Rating(BaseModel):
    clarity: int
    usefulness: int
    accuracy: int
    reviewer_id: str = Field(min_length=1, max_length=64)
    notes: str = ""


@app.post("/api/v1/cases/{case_id}/rating")
def rate(case_id: str, body: Rating) -> dict[str, str]:
    try:
        store().rate(case_id, body.clarity, body.usefulness, body.accuracy, body.reviewer_id, body.notes)
        sync_seed()
    except ReviewError as e:
        raise HTTPException(400, str(e))
    return {"status": "saved"}


@app.get("/api/v1/audit")
def audit(limit: int = Query(200, le=1000)) -> list[dict[str, Any]]:
    return store().audit(limit)


@app.get("/api/v1/audit/verify")
def audit_verify() -> dict[str, Any]:
    return store().verify_audit()


@app.get("/api/v1/metrics")
def metrics() -> dict[str, Any]:
    res = ROOT / "results"
    latest: dict[str, Any] = {}
    for name in ("pipeline_eval_large.json", "pipeline_eval.json", "pipeline_eval_llm.json", "triage_breakdown_test.json",
                 "triage_poc_test.json"):
        p = res / name
        if p.exists():
            latest[name.removesuffix(".json")] = json.loads(p.read_text(encoding="utf-8"))
    big = res / "large" / "triage_poc_test.json"        # triage result on the large alert set (the default set)
    if big.exists():
        latest["triage_large_test"] = json.loads(big.read_text(encoding="utf-8"))
    return {"live": store().stats(), "offline": latest, "fulldata": fulldata_runs()}


def fulldata_runs() -> list[dict[str, Any]]:
    """Per-dataset, per-split triage results written by scripts/fulldata (empty until those runs have been done)."""
    import sqlite3
    db = ROOT / "results" / "fulldata.sqlite"
    if not db.exists():
        return []
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        return [dict(x) for x in con.execute("select * from runs order by dataset, case split when 'train' then 0 when 'val' then 1 else 2 end")]
    except sqlite3.Error:
        return []
    finally:
        con.close()
