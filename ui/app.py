"""Streamlit client for the shared investigations and review API."""

import json
import os
from pathlib import Path

import httpx
import streamlit as st

API_URL = os.getenv("SOC_API_URL", "http://127.0.0.1:8000").rstrip("/")
DEMO_PATH = Path(__file__).resolve().parents[1] / "data" / "demo_cases.json"


def request(method: str, endpoint: str, **kwargs):
    try:
        response = httpx.request(method, f"{API_URL}{endpoint}", timeout=400, **kwargs)
        if response.is_error:
            st.error(str(response.json().get("detail", "The SOC API returned an error.")))
            return None
        return response.json()
    except (httpx.HTTPError, ValueError):
        st.error("The SOC API could not be reached or returned an invalid response.")
        return None


def show_report(report: dict) -> None:
    st.subheader(report["alert_id"])
    st.caption(f"{report['disposition'].replace('_', ' ').title()} · {report['severity'].title()} · {report['report_id']}")
    st.text(report["executive_summary"])
    if report.get("narrative"):
        with st.expander("Model assessment", expanded=True):
            st.text(report["narrative"]["summary"])
            for limitation in report["narrative"]["limitations"]:
                st.text(limitation)
    with st.expander("Evidence and timeline", expanded=True):
        correlation = report.get("correlation") or {}
        if correlation.get("timeline"):
            st.dataframe(correlation["timeline"], hide_index=True, column_order=(
                "timestamp", "source_type", "action", "evidence_id", "match_basis",
                "host", "user", "source_ip", "destination_ip", "details", "raw_source",
            ))
        elif "log_correlation" in report.get("skipped_agents", {}):
            st.info(report["skipped_agents"]["log_correlation"])
        else:
            st.info("No matching telemetry was found.")
        for source in correlation.get("missing_log_sources", []):
            st.caption(f"No matching events in {source.replace('_', ' ')}")
    with st.expander("Proposed actions"):
        for action in report["proposed_actions"]:
            label = action["action_type"].replace("_", " ").title()
            st.text(f"{label} · {action['target_entity']}")
            st.text(action["rationale"])
    with st.expander("Threat intelligence and ATT&CK"):
        intel = report.get("threat_intelligence") or {}
        if "threat_intelligence" in report.get("skipped_agents", {}):
            st.info(report["skipped_agents"]["threat_intelligence"])
        if intel.get("enriched_iocs"):
            st.dataframe(intel["enriched_iocs"], hide_index=True)
        for technique in report["mitre_techniques"]:
            st.text(technique)
    if report.get("evidence_assessment"):
        with st.expander("Local decision model assessment"):
            if report["evidence_assessment_accepted"] is False:
                st.info("The local model abstained at the configured confidence threshold.")
            st.json(report["evidence_assessment"])
    st.caption(" · ".join(f"{stage.replace('_', ' ')} {model}" for stage, model in report["agent_models"].items()))


st.set_page_config(page_title="SOC Analyst", layout="wide")
st.title("SOC Analyst")
new_tab, queue_tab, audit_tab = st.tabs(["Investigate", "Review queue", "Audit history"])

with new_tab:
    samples = [case["alert"] for case in json.loads(DEMO_PATH.read_text(encoding="utf-8"))]
    selection = st.selectbox("Alert source", ["Paste alert JSON", *[item["alert_id"] for item in samples]], index=1)
    sample = next((item for item in samples if item["alert_id"] == selection), {})
    with st.expander("Alert details", expanded=not sample):
        raw = st.text_area(
            "Alert JSON", value=json.dumps(sample, indent=2) if sample else "", height=255, key=f"alert-{selection}",
        )
    if st.button("Run investigation", type="primary"):
        try:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("Expected an alert object.")
        except ValueError:
            st.error("Enter a valid JSON alert object.")
        else:
            with st.spinner("Investigating alert…"):
                report = request("POST", "/alerts/investigate", json=payload)
            if report:
                st.session_state["last_report"] = report
    if last_report := st.session_state.get("last_report"):
        show_report(last_report)

with queue_tab:
    queue = request("GET", "/reviews/pending")
    if queue == {}:
        st.info("No pending review actions.")
    if queue:
        case_id = st.selectbox("Case", list(queue), format_func=lambda key: f"{queue[key]['alert_id']} · {key}")
        report = queue[case_id]
        show_report(report)
        unresolved = [
            index for index in range(len(report["proposed_actions"]))
            if index not in report["resolved_action_indices"]
        ]
        index = st.selectbox(
            "Pending action", unresolved,
            format_func=lambda item: report["proposed_actions"][item]["action_type"].replace("_", " ").title(),
        )
        original = report["proposed_actions"][index]
        st.write(original)
        form_key = f"review-{case_id}-{index}"
        decision = st.selectbox("Decision", ["approved", "rejected", "modified"], key=f"{form_key}-decision")
        with st.form(form_key):
            reviewer_id = st.text_input("Reviewer ID")
            notes = st.text_area("Review notes")
            action = None
            if decision == "modified":
                change = st.selectbox("Edit", ["Revise rationale", "Continue investigation"])
                rationale = st.text_area("Revised rationale", value=original["rationale"])
                action = {**original, "rationale": rationale}
                if change == "Continue investigation":
                    action.update(
                        action_type="continue_investigation", target_entity=report["alert_id"], risk_level="low",
                    )
            if st.form_submit_button("Submit decision"):
                result = request("POST", "/reviews/decision", json={
                    "case_id": case_id, "action_index": index, "decision": decision,
                    "reviewer_id": reviewer_id, "reviewer_notes": notes, "modified_action": action,
                })
                if result:
                    st.session_state["review_status"] = result["status"]
                    st.rerun()
    if status := st.session_state.pop("review_status", None):
        st.success(f"Decision recorded ({status.replace('_', ' ').lower()}).")

with audit_tab:
    audit = request("GET", "/reviews/audit")
    if audit:
        st.dataframe(audit, hide_index=True, column_order=(
            "status", "is_simulation", "action_type", "target_entity", "decision", "reviewer_id",
            "timestamp", "case_id", "action_index", "execution_id", "reviewer_notes",
        ))
    if audit == []:
        st.info("No decisions have been recorded.")
