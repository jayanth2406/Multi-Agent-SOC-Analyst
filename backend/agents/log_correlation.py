"""Correlate alert entities with timestamped SOC telemetry."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.agents.triage import canonical_ip, extract_iocs
from backend.models.schemas import Alert
from backend.storage.db import (
    query_auth_logs_db, query_change_authorization, query_endpoint_logs_db,
    query_network_flows_db, utc_timestamp,
)
from backend.tools.threat_intel_tools import HASH_PATTERN


class LogEvent(BaseModel):
    timestamp: str
    source_type: Literal["auth", "network", "endpoint", "change"]
    event_id: str
    host: str | None = None
    user: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    action: str
    details: str
    evidence_id: str
    raw_source: str
    match_basis: Literal["entity", "sha256", "host_process", "host_context", "authorized_scope"] = "entity"


class CorrelationResult(BaseModel):
    alert_id: str
    correlated_events_count: int
    timeline: list[LogEvent]
    covered_log_sources: list[str]
    missing_log_sources: list[str]
    correlation_summary: str
    suspicious_indicators_found: list[str]
    highlighted_evidence_ids: list[str] = Field(default_factory=list)


class CorrelationAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    relevant_evidence_ids: list[str]


class LogCorrelationAgent:
    def investigate(self, alert: Alert, iocs: list[str] | None = None) -> CorrelationResult:
        """Return only rows with matching entities inside the alert window."""
        scope = {"around": alert.timestamp, "limit": 10}
        indicators = extract_iocs(alert) if iocs is None else iocs
        src_ip, dst_ip = canonical_ip(alert.source_ip), canonical_ip(alert.destination_ip)
        peer_ips = tuple(value for value in indicators if canonical_ip(value))
        auth = query_auth_logs_db(user=alert.user, host=alert.host, src_ip=src_ip, **scope)
        network = query_network_flows_db(src_ip=src_ip, dst_ip=dst_ip, peer_ips=peer_ips, **scope)
        hashes = [value for value in indicators if HASH_PATTERN.fullmatch(value)]
        process = alert.metadata.get("process") or alert.metadata.get("file_name")
        if hashes:
            basis = "sha256"
            endpoint = [
                row for value in hashes if len(value) == 64
                for row in query_endpoint_logs_db(host=alert.host, sha256=value, **scope)
            ]
        elif alert.host and isinstance(process, str) and process.strip():
            basis = "host_process"
            endpoint = query_endpoint_logs_db(host=alert.host, process_name=process.strip(), **scope)
        else:
            basis = "host_context"
            endpoint = query_endpoint_logs_db(host=alert.host, **scope)
        ticket = alert.metadata.get("change_ticket")
        changes = []
        if network and isinstance(ticket, str) and ticket.strip() and src_ip and dst_ip:
            for row in query_change_authorization(ticket.strip(), src_ip, dst_ip, alert.timestamp):
                start = utc_timestamp(datetime.fromisoformat(row["timestamp"]))
                end = utc_timestamp(datetime.fromisoformat(row["valid_until"]))
                if any(start <= utc_timestamp(datetime.fromisoformat(flow["timestamp"])) <= end for flow in network):
                    changes.append(row)

        timeline = [
            self._event(
                "auth", "AUTH", row, str(row["status"] or "unknown"),
                f"Service {row['auth_service'] or 'unknown'}. {row['failure_reason'] or ''}".strip(),
                host=row["host"], user=row["user"], source_ip=row["src_ip"],
            )
            for row in auth
        ]
        timeline.extend(
            self._event(
                "network", "NET", row, "FLOW_OBSERVED",
                f"{row['protocol']} to port {row['dst_port']}. "
                f"Bytes sent {row['bytes_sent']}, received {row['bytes_received']}.",
                source_ip=row["src_ip"], destination_ip=row["dst_ip"],
            )
            for row in network
        )
        timeline.extend(
            self._event(
                "endpoint", "EDR", row, str(row["action"] or "unknown"),
                f"Process {row['process_name']} (PID {row['process_id']}). "
                f"Parent {row['parent_process'] or 'unknown'}.",
                host=row["host"], user=row["user"], match_basis=basis,
            )
            for row in endpoint
        )
        timeline.extend(
            self._event(
                "change", "CHANGE", row, "CHANGE_AUTHORIZED",
                f"Ticket {row['ticket']} approved this flow through {row['valid_until']}.",
                source_ip=row["src_ip"], destination_ip=row["dst_ip"], match_basis="authorized_scope",
            )
            for row in changes
        )
        timeline.sort(key=lambda event: (event.timestamp, event.evidence_id))
        indicators = []
        if sum(event.action == "LOGON_FAILURE" for event in timeline) >= 2:
            indicators.append("repeated_auth_failures")
        if any(event.action == "LOGON_FAILURE" for event in timeline) and any(
            event.action == "LOGON_SUCCESS" for event in timeline
        ):
            indicators.append("failures_and_success_observed")
        if any(event.source_type == "endpoint" and event.match_basis != "host_context"
               and event.action.upper() in {"MALWARE_DETECTED", "MALWARE_BLOCKED"} for event in timeline):
            indicators.append("endpoint_malware_detection")

        sources = {
            "authentication_logs": auth,
            "network_firewall_flows": network,
            "endpoint_edr_telemetry": endpoint,
        }
        covered = [source for source, rows in sources.items() if rows]
        if changes:
            covered.append("change_authorizations")
        return CorrelationResult(
            alert_id=alert.alert_id,
            correlated_events_count=len(timeline),
            timeline=timeline,
            covered_log_sources=covered,
            missing_log_sources=[source for source, rows in sources.items() if not rows],
            correlation_summary=f"Matched {len(timeline)} events across {len(covered)} log sources.",
            suspicious_indicators_found=indicators,
        )

    @staticmethod
    def _event(source: str, prefix: str, row: dict, action: str, details: str, **entities) -> LogEvent:
        event_id = f"{prefix}-{row['id']}"
        return LogEvent(
            timestamp=utc_timestamp(datetime.fromisoformat(row["timestamp"])).isoformat(),
            source_type=source, event_id=event_id, action=action, details=details,
            evidence_id=f"EVID-{event_id}", raw_source=row["dataset_source"] or "unattributed",
            **entities,
        )


log_correlation_agent = LogCorrelationAgent()
