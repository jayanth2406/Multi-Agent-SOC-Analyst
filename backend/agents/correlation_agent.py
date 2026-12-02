"""Log-Correlation agent (spec section 5, agent 3).

An LLM with ONE tool, `query_events`, over the network / auth / endpoint telemetry. It decides which entities
and sources to query, reads the returned events, and reports findings that cite evidence ids. Every evidence id
it may cite is one a tool call actually returned (enforced afterwards), so it cannot cite what it never saw.
With no LLM it falls back to deterministic queries for the sources triage asked for.
"""

from __future__ import annotations

import logging
from typing import Any

from backend.llm.client import LLMClient, LLMUnavailable, Tool
from backend.models.investigation import CorrelationResult, Finding
from backend.models.schemas import TriageDecision
from backend.telemetry.store import SOURCES, TelemetryStore, evidence_id, get_store

log = logging.getLogger("soc.correlation")

SYSTEM = """You are the Log-Correlation agent in a SOC. You investigate ONE alert by querying telemetry.
Use the query_events tool to look for related activity around the alert's IPs, host and user, in the log sources
requested. Then write a concise correlation summary.
Rules:
- Only state facts that appear in tool results. Cite evidence ids like EV-1A2B3C4D for each fact.
- If a source returns nothing, say so; do not guess. Do not invent hosts, users, IPs or times.
- The provider allows few requests per minute: issue ALL the queries you need in ONE step (parallel tool calls), then answer. Prefer one query per entity and source. Never query without an entity.
Final answer format:
SUMMARY: <2-4 sentences>
FINDINGS:
- <fact> [EV-xxxx, EV-yyyy]
(each finding line ends with its evidence ids in square brackets)"""


def _tool(store: TelemetryStore, seen: dict[str, dict[str, Any]], queried: set[str], alert_ts: str, window: float = 24):
    def query_events(source: str | None = None, ip: str | None = None, host: str | None = None,
                     user: str | None = None, process: str | None = None, hours_before: float | None = None,
                     hours_after: float | None = None, limit: int = 20) -> dict[str, Any]:
        hours_before = window if hours_before is None else hours_before
        hours_after = window if hours_after is None else hours_after
        rows = store.query(source=source, ip=ip, host=host, user=user, process=process, around=alert_ts,
                           hours_before=hours_before, hours_after=hours_after, limit=limit)
        queried.update([source] if source else SOURCES)
        for r in rows:
            seen[r["evidence_id"]] = r
        slim = [{k: r[k] for k in ("evidence_id", "ts", "source", "rule_id", "src_ip", "dst_ip", "dst_port", "host",
                                   "user", "process", "summary") if r.get(k) not in (None, "")} for r in rows]
        return {"count": len(rows), "events": slim}

    return Tool(
        name="query_events",
        description=("Search telemetry events related to the given entities (matches ANY of ip/host/user/process) in a "
                     "time window around the alert. source: network | auth | endpoint (omit for all)."),
        parameters={"type": "object", "properties": {
            "source": {"type": "string", "enum": list(SOURCES)}, "ip": {"type": "string"},
            "host": {"type": "string"}, "user": {"type": "string"}, "process": {"type": "string"},
            "hours_before": {"type": "number"}, "hours_after": {"type": "number"}, "limit": {"type": "integer"}},
            "additionalProperties": False},
        fn=query_events)


def _parse(text: str, valid: set[str]) -> tuple[str, list[Finding]]:
    summary, findings, in_f = "", [], False
    for line in text.splitlines():
        s = line.strip()
        if s.upper().startswith("SUMMARY:"):
            summary = s[8:].strip()
        elif s.upper().startswith("FINDINGS"):
            in_f = True
        elif in_f and s.startswith(("-", "*")):
            body = s.lstrip("-* ").strip()
            ids = []
            if "[" in body and body.endswith("]"):
                body, _, tail = body.rpartition("[")
                ids = [i.strip() for i in tail.rstrip("]").split(",") if i.strip()]
            findings.append(Finding(text=body.strip(), evidence_ids=[i for i in ids if i in valid]))
        elif not in_f and summary and s:
            summary += " " + s
    return summary, findings


class CorrelationAgent:
    def __init__(self, llm: LLMClient | None = None, store: TelemetryStore | None = None):
        self.llm = llm or LLMClient()
        self.store = store or get_store()

    def investigate(self, alert: dict[str, Any], decision: TriageDecision, window_hours: float = 24) -> CorrelationResult:
        seen: dict[str, dict[str, Any]] = {}
        queried: set[str] = set()
        trigger = evidence_id(alert["alert_id"])
        ev = self.store.get(trigger)
        if ev:
            seen[trigger] = ev
        wanted = list(decision.log_sources)
        ind = decision.indicators
        if self.llm.available:
            try:
                return self._llm(alert, decision, seen, queried, wanted, trigger, window_hours)
            except LLMUnavailable as e:
                log.warning("correlation LLM failed (%s); deterministic fallback", e)
                note = f"LLM unavailable ({e}); deterministic correlation used"
        else:
            note = "LLM not configured; deterministic correlation used"
        return self._deterministic(alert, decision, seen, queried, wanted, trigger, note, window_hours)

    # ---------------------------------------------------------------------------------- LLM path

    def _llm(self, alert, decision, seen, queried, wanted, trigger, window) -> CorrelationResult:
        ind = decision.indicators
        user = (f"ALERT {alert['alert_id']} at {alert['timestamp']} (trigger evidence id {trigger})\n"
                f"rule: {alert.get('rule_id')} {alert.get('rule_name')}\ndescription: {alert.get('description')}\n"
                f"triage: category {decision.category} ({decision.category_name}), disposition {decision.disposition}, "
                f"severity {decision.severity}, asset tier {decision.asset_tier}\n"
                f"entities: external_ips={ind.external_ips} internal_ips={ind.internal_ips} hosts={ind.hosts} "
                f"users={ind.users} processes={ind.processes}\n"
                f"log sources to cover: {wanted}\ntime window planned by the coordinator: +/-{window:g} hours around the alert")
        run = self.llm.run_tools(SYSTEM, user, [_tool(self.store, seen, queried, alert["timestamp"], window)], max_rounds=3)
        summary, findings = _parse(run.content, set(seen))
        if not summary:
            summary = run.content.strip()[:600] or "No correlation summary produced."
        timeline = sorted(seen.values(), key=lambda r: r["epoch"])
        return CorrelationResult(
            mode="llm", sources_queried=sorted(queried), sources_with_events=sorted({r["source"] for r in timeline}),
            timeline=timeline, findings=findings, summary=summary,
            tool_calls=[{"name": t.name, "arguments": t.arguments, "result": t.result_preview, "error": t.error}
                        for t in run.tool_calls],
            llm={"rounds": run.rounds, "prompt_tokens": run.prompt_tokens, "completion_tokens": run.completion_tokens,
                 "latency_s": round(run.latency_s, 2), "rate_wait_s": round(run.rate_wait_s, 2)})

    # ---------------------------------------------------------------------------------- fallback

    def _deterministic(self, alert, decision, seen, queried, wanted, trigger, note, window=24) -> CorrelationResult:
        ind = decision.indicators
        ips = ind.external_ips + ind.internal_ips
        calls = []
        for src in wanted or list(SOURCES):
            for kw in ([{"ip": ip} for ip in ips[:3]] + [{"host": h} for h in ind.hosts[:2]]
                       + [{"user": u} for u in ind.users[:2]]):
                rows = self.store.query(source=src, around=alert["timestamp"], hours_before=window, hours_after=window, limit=15, **kw)
                queried.add(src)
                calls.append({"name": "query_events", "arguments": {"source": src, **kw}, "result": f"{len(rows)} events",
                              "error": None})
                for r in rows:
                    seen[r["evidence_id"]] = r
        timeline = sorted(seen.values(), key=lambda r: r["epoch"])
        related = [r for r in timeline if r["evidence_id"] != trigger]
        findings = [Finding(text=f"{len(related)} related event(s) in the same entities' history "
                                 f"across {sorted({r['source'] for r in related}) or 'no sources'}.",
                            evidence_ids=[r["evidence_id"] for r in related[:8]])] if related else []
        summary = (f"Queried {sorted(queried)}; found {len(related)} related event(s) besides the trigger."
                   if related else f"Queried {sorted(queried)}; no related events found besides the trigger.")
        return CorrelationResult(mode="deterministic", sources_queried=sorted(queried),
                                 sources_with_events=sorted({r["source"] for r in timeline}), timeline=timeline,
                                 findings=findings, summary=summary, tool_calls=calls, note=note)
