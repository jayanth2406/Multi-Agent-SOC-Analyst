"""FastAPI entry point for the Multi-Agent SOC Analyst."""

import logging

from fastapi import FastAPI, HTTPException

from backend.agents.report_generator import IncidentReport
from backend.agents.system1_decision import DecisionModelError
from backend.models.schemas import Alert, TriageResult
from backend.orchestration.graph import soc_orchestrator
from backend.providers.llm_provider import CodexError
from backend.services.hitl_simulator import (
    AuditRecord, ReviewConflictError, ReviewDecision, ReviewNotFoundError, hitl_service,
)
from backend.services.triage_service import triage_service

logger = logging.getLogger(__name__)
app = FastAPI(title="Multi-Agent SOC Analyst API", version="1.0.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/alerts/triage", response_model=TriageResult)
def triage_alert(alert: Alert) -> TriageResult:
    try:
        return triage_service.triage(alert)
    except (CodexError, DecisionModelError) as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.post("/alerts/investigate", response_model=IncidentReport)
def investigate_alert(alert: Alert) -> IncidentReport:
    try:
        report = soc_orchestrator.invoke({"alert": alert})["incident_report"]
        hitl_service.submit_for_review(report)
        return report
    except (CodexError, DecisionModelError) as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except Exception as error:
        logger.exception("Investigation failed")
        raise HTTPException(status_code=500, detail="Investigation could not be completed.") from error


@app.get("/reviews/pending", response_model=dict[str, IncidentReport])
def get_pending_reviews() -> dict[str, IncidentReport]:
    return hitl_service.pending_reviews


@app.get("/reviews/audit", response_model=list[AuditRecord])
def get_audit_history() -> list[AuditRecord]:
    return hitl_service.audit_history()


@app.post("/reviews/decision", response_model=AuditRecord)
def submit_decision(decision: ReviewDecision) -> AuditRecord:
    try:
        return hitl_service.record_decision(decision)
    except ReviewNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ReviewConflictError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
