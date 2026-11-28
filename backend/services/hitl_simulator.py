"""Persist human review and record simulation outcomes atomically."""

from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.agents.report_generator import ActionProposal, IncidentReport
from backend.config import get_settings, project_path


class ReviewConflictError(ValueError):
    """A review entry already has a different decision."""


class ReviewNotFoundError(ValueError):
    """A review case does not exist."""


class ReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    case_id: str
    action_index: int = Field(ge=0)
    decision: Literal["approved", "rejected", "modified"]
    reviewer_id: str = Field(min_length=1, max_length=100)
    reviewer_notes: str = Field(max_length=2000)
    modified_action: ActionProposal | None = None

    @model_validator(mode="after")
    def require_edit(self):
        if (self.decision == "modified") != (self.modified_action is not None):
            raise ValueError("Supply a modified action exactly when the decision is modified.")
        return self


class AuditRecord(BaseModel):
    execution_id: str
    timestamp: datetime
    case_id: str
    action_index: int
    action_type: str
    target_entity: str
    decision: str
    reviewer_id: str
    reviewer_notes: str
    is_simulation: Literal[True] = True
    payload_hash: str
    status: Literal["SIMULATED_SUCCESS", "REJECTED"]
    reviewed_action: ActionProposal


class HitlSimulatorService:
    def __init__(self, path: Path):
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS review_reports (
                    case_id TEXT PRIMARY KEY, report TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS review_decisions (
                    case_id TEXT NOT NULL REFERENCES review_reports(case_id),
                    action_index INTEGER NOT NULL CHECK(action_index >= 0),
                    request TEXT NOT NULL,
                    audit TEXT NOT NULL,
                    PRIMARY KEY (case_id, action_index)
                );
            """)
        except sqlite3.Error:
            conn.close()
            raise
        return conn

    @property
    def pending_reviews(self) -> dict[str, IncidentReport]:
        with closing(self._connect()) as conn:
            rows = conn.execute("""
                SELECT r.case_id, r.report, d.action_index
                FROM review_reports r LEFT JOIN review_decisions d ON d.case_id = r.case_id
                ORDER BY r.rowid DESC, d.action_index
            """).fetchall()
        reports = {}
        for case_id, payload, action_index in rows:
            if case_id not in reports:
                reports[case_id] = IncidentReport.model_validate_json(payload)
            if action_index is not None:
                reports[case_id].resolved_action_indices.append(action_index)
        return {
            case_id: report for case_id, report in reports.items()
            if len(report.resolved_action_indices) < len(report.proposed_actions)
        }

    def submit_for_review(self, report: IncidentReport) -> str:
        payload = report.model_dump_json(exclude={"resolved_action_indices"})
        with closing(self._connect()) as conn, conn:
            existing = conn.execute(
                "SELECT report FROM review_reports WHERE case_id = ?", (report.report_id,),
            ).fetchone()
            if existing and existing[0] == payload:
                return report.report_id
            if existing:
                raise ReviewConflictError("A different report already uses this case ID.")
            # A concurrent identical submission is also idempotent.
            inserted = conn.execute(
                "INSERT OR IGNORE INTO review_reports VALUES (?, ?)", (report.report_id, payload),
            ).rowcount
            if not inserted and conn.execute(
                "SELECT report FROM review_reports WHERE case_id = ?", (report.report_id,),
            ).fetchone()[0] != payload:
                raise ReviewConflictError("A different report already uses this case ID.")
        return report.report_id

    def record_decision(self, decision: ReviewDecision) -> AuditRecord:
        request = decision.model_dump_json()
        key = (decision.case_id, decision.action_index)
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            prior = conn.execute(
                "SELECT request, audit FROM review_decisions WHERE case_id = ? AND action_index = ?", key,
            ).fetchone()
            if prior:
                if request == prior[0]:
                    return AuditRecord.model_validate_json(prior[1])
                raise ReviewConflictError("The action already has a decision.")

            row = conn.execute("SELECT report FROM review_reports WHERE case_id = ?", (key[0],)).fetchone()
            if not row:
                raise ReviewNotFoundError("Review case does not exist.")
            report = IncidentReport.model_validate_json(row[0])
            if decision.action_index >= len(report.proposed_actions):
                raise ValueError("Action index is outside this report's proposals.")
            action = self._reviewed_action(report, decision)
            timestamp = datetime.now(UTC)
            audit = AuditRecord(
                execution_id=f"EXEC-{uuid4().hex}",
                timestamp=timestamp,
                case_id=decision.case_id,
                action_index=decision.action_index,
                action_type=action.action_type,
                target_entity=action.target_entity,
                reviewer_id=decision.reviewer_id,
                reviewer_notes=decision.reviewer_notes,
                decision=decision.decision,
                status="REJECTED" if decision.decision == "rejected" else "SIMULATED_SUCCESS",
                reviewed_action=action,
                payload_hash=sha256(json.dumps({
                    "reviewed_action": action.model_dump(mode="json"),
                    "review": decision.model_dump(mode="json"),
                    "timestamp": timestamp.isoformat(),
                }, sort_keys=True).encode()).hexdigest(),
            )
            conn.execute("INSERT INTO review_decisions VALUES (?, ?, ?, ?)", (*key, request, audit.model_dump_json()))
            return audit

    def _reviewed_action(self, report: IncidentReport, decision: ReviewDecision) -> ActionProposal:
        original = report.proposed_actions[decision.action_index]
        edit = decision.modified_action
        if edit is None:
            return original
        same_action = (
            (edit.action_type, edit.target_entity, edit.risk_level)
            == (original.action_type, original.target_entity, original.risk_level)
            and set(edit.evidence_ids) == set(original.evidence_ids)
        )
        investigation = (
            edit.action_type == "continue_investigation" and edit.target_entity == report.alert_id
            and edit.risk_level == "low" and set(edit.evidence_ids) <= set(report.evidence_citations)
        )
        if not (same_action or investigation):
            raise ValueError("Edits may revise the rationale or return the alert to investigation.")
        return edit

    def audit_history(self, limit: int = 100) -> list[AuditRecord]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT audit FROM review_decisions ORDER BY rowid DESC LIMIT ?", (limit,),
            ).fetchall()
        return [AuditRecord.model_validate_json(row[0]) for row in rows]


hitl_service = HitlSimulatorService(project_path(get_settings().review_db_path))
