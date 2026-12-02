"""Report-Generation agent (spec section 5, agent 5) with an evidence-and-safety validator.

The LLM drafts the report as structured JSON. A deterministic validator then enforces what an LLM cannot be trusted
with: cited evidence ids must exist, action targets must be real entities from the alert/evidence, `block_ip` never
targets an internal address, a real threat is never closed as benign, severity may differ from triage by at most one
level, and every action gets a risk level computed from the asset tier (high risk => senior approval).
Nothing here executes anything: actions are proposals that wait at the human review gate.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from typing import Any

from backend.config import get_settings
from backend.llm.client import LLMClient, LLMUnavailable
from backend.models.investigation import (ACTIONS, SEVERITIES, CorrelationResult, DraftAction, Finding, IntelResult,
                                          ProposedAction, Report, ReportDraft)
from backend.models.schemas import TriageDecision
from backend.telemetry.store import evidence_id

log = logging.getLogger("soc.report")

SYSTEM = """You are the Report-Generation agent of a SOC. Write an incident report for a human analyst from the
findings of the other agents. You may use ONLY facts given below.
- executive_summary: 2-4 plain sentences: what happened, to what asset, how sure we are, what to do.
- severity: one of Informational, Low, Medium, High, Critical (triage's severity is the baseline; move at most one level, justify it).
- key_findings: each states a fact and cites evidence ids (EV-...) taken from the findings below.
- actions: choose from escalate_tier2, close_benign, block_ip, isolate_host, reset_credentials, disable_user.
  target must be a host, user or IP that appears below. block_ip only for EXTERNAL addresses. Prefer the least disruptive
  action that contains the threat. Every action needs a rationale and evidence ids.
- Do not claim anything about reputation unless a feed returned it. Say what is unknown."""


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")]


def _is_internal(ip: str) -> bool:
    """The organisation's own address space (RFC1918 etc.). Documentation ranges (203.0.113/24 ...) are the
    fictional attackers of the PoC data set, so they count as external and may be blocked."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in _INTERNAL_NETS if n.version == addr.version)


def _level_shift(base: str, proposed: str) -> str:
    b, p = SEVERITIES.index(base), SEVERITIES.index(proposed)
    return SEVERITIES[b + max(-1, min(1, p - b))]


DEFAULT_ACTIONS = {
    "C1": ["block_ip"], "C2": ["block_ip"], "C3": ["reset_credentials", "disable_user"], "C4": ["block_ip"],
    "C5": ["isolate_host"], "C6": ["isolate_host", "block_ip"], "C7": ["block_ip"], "U0": [],
}


class ReportAgent:
    def __init__(self, llm: LLMClient | None = None):
        self.llm = llm or LLMClient()

    # ------------------------------------------------------------------------------------ public

    def closure_report(self, alert: dict[str, Any], decision: TriageDecision) -> Report:
        """Light path: a dismissed alert gets a short, rule-based closure proposal. No LLM spend."""
        trig = evidence_id(alert["alert_id"])
        act = ProposedAction(index=0, action="close_benign", target=alert["alert_id"],
                             rationale=decision.reasoning_summary[:400], evidence_ids=[trig], risk="low")
        return Report(mode="deterministic", executive_summary=f"Alert {alert['alert_id']} was dismissed by triage as "
                      f"{decision.disposition} ({decision.category_name}). {decision.reasoning_summary}",
                      severity=decision.severity, severity_justification="Taken from triage; no investigation was needed.",
                      confidence=decision.confidence, key_findings=[Finding(text=decision.reasoning_summary[:300], evidence_ids=[trig])],
                      affected_assets=[h for h in decision.indicators.hosts], mitre=[], actions=[act],
                      validation={"issues": [], "citations_total": 1, "citations_valid": 1, "dropped_actions": 0})

    def generate(self, alert: dict[str, Any], decision: TriageDecision, corr: CorrelationResult | None,
                 intel: IntelResult | None) -> Report:
        trig = evidence_id(alert["alert_id"])
        valid_ev = {r["evidence_id"] for r in (corr.timeline if corr else [])} | {trig}
        entities = self._entities(alert, decision, corr)
        s = get_settings()
        if s.dossier_dir:                                   # batch drafting: record exactly what the writer would see
            d = s.path(s.dossier_dir)
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{alert['alert_id']}.json").write_text(json.dumps({
                "alert_id": alert["alert_id"], "system": SYSTEM, "prompt": self._prompt(alert, decision, corr, intel),
                "valid_evidence_ids": sorted(valid_ev), "known_entities": {k: sorted(v) for k, v in entities.items()},
                "triage_severity": decision.severity, "triage_disposition": decision.disposition,
                "baseline_actions": [a.model_dump() for a in self._fallback_draft(alert, decision, corr, intel, trig, entities).actions]},
                indent=1), encoding="utf-8")
        pre = s.path(s.report_drafts_dir) / f"{alert['alert_id']}.json"
        if pre.exists():                                    # a drafted report goes through the SAME validator as LLM output
            try:
                draft = ReportDraft.model_validate_json(pre.read_text(encoding="utf-8"))
                rep = self._validate(draft, "llm", alert, decision, corr, intel, valid_ev, entities)
                rep.llm = {"source": "precomputed_draft"}
                return rep
            except ValueError as e:
                log.warning("draft %s invalid (%s); falling back", pre.name, str(e)[:120])
        if self.llm.available:
            try:
                draft, run = self.llm.structured(SYSTEM, self._prompt(alert, decision, corr, intel),
                                                 ReportDraft)
                rep = self._validate(draft, "llm", alert, decision, corr, intel, valid_ev, entities)
                rep.llm = {"rounds": run.rounds, "prompt_tokens": run.prompt_tokens,
                           "completion_tokens": run.completion_tokens, "latency_s": round(run.latency_s, 2),
                           "rate_wait_s": round(run.rate_wait_s, 2)}
                return rep
            except (LLMUnavailable, ValueError) as e:
                log.warning("report LLM failed (%s); deterministic fallback", e)
                note = str(e)[:160]
        else:
            note = "LLM not configured"
        draft = self._fallback_draft(alert, decision, corr, intel, trig, entities)
        rep = self._validate(draft, "deterministic", alert, decision, corr, intel, valid_ev, entities)
        rep.validation["note"] = f"deterministic report ({note})"
        return rep

    # ------------------------------------------------------------------------------------ internals

    def _entities(self, alert, decision, corr) -> dict[str, set[str]]:
        i = decision.indicators
        ips = set(i.external_ips) | set(i.internal_ips)
        hosts, users = set(i.hosts), set(i.users)
        for r in (corr.timeline if corr else []):
            ips |= {x for x in (r.get("src_ip"), r.get("dst_ip")) if x}
            if r.get("host"):
                hosts.add(r["host"])
            users |= {u for u in (r.get("user") or "").split(",") if u}
        return {"ip": ips, "host": hosts, "user": users}

    def _prompt(self, alert, decision, corr, intel) -> str:
        i = decision.indicators
        lines = [f"ALERT {alert['alert_id']} ({evidence_id(alert['alert_id'])}) {alert['timestamp']}: "
                 f"{alert.get('rule_name')} - {alert.get('description')}",
                 f"TRIAGE: category {decision.category} {decision.category_name}; disposition {decision.disposition} "
                 f"(confidence {decision.confidence}); severity {decision.severity}; asset tier {decision.asset_tier}; "
                 f"safeguards fired {decision.safeguards_fired}",
                 f"ENTITIES: external_ips={i.external_ips} internal_ips={i.internal_ips} hosts={i.hosts} users={i.users}"]
        if corr:
            lines.append(f"CORRELATION ({corr.mode}): {corr.summary}")
            lines += [f"  - {f.text} {f.evidence_ids}" for f in corr.findings]
            lines.append("  EVENTS: " + "; ".join(f"{r['evidence_id']} {r['ts']} {r['source']} {r['summary'][:100]}"
                                                   for r in corr.timeline[:14]))
        if intel:
            lines.append(f"THREAT INTEL ({intel.mode}): {intel.summary}")
            lines += [f"  - MITRE {m.id} {m.name}: {m.rationale}" for m in intel.mitre]
            lines += [f"  - IOC {x['value']} ({x['type']}): " + ", ".join(
                f"{v['provider']}={v.get('verdict') or v['status']}" for v in x["verdicts"]) for x in intel.iocs[:6]]
        return "\n".join(lines)

    def _fallback_draft(self, alert, decision, corr, intel, trig, entities) -> ReportDraft:
        i = decision.indicators
        actions: list[DraftAction] = []
        if decision.disposition in ("TP", "needs_investigation"):
            for a in DEFAULT_ACTIONS.get(decision.category, []):
                if a == "block_ip" and i.external_ips:
                    actions.append(DraftAction(action=a, target=i.external_ips[0], rationale="Containment default for this category.", evidence_ids=[trig]))
                elif a == "isolate_host" and i.hosts:
                    actions.append(DraftAction(action=a, target=i.hosts[0], rationale="Containment default for this category.", evidence_ids=[trig]))
                elif a in ("reset_credentials", "disable_user") and i.users:
                    actions.append(DraftAction(action=a, target=i.users[0], rationale="Containment default for this category.", evidence_ids=[trig]))
            actions.append(DraftAction(action="escalate_tier2", target=alert["alert_id"],
                                       rationale="Hand over to a Tier-2 analyst with this report.", evidence_ids=[trig]))
        else:
            why = ", ".join(decision.safeguards_fired) or "no safeguard"
            actions.append(DraftAction(action="close_benign", target=alert["alert_id"], evidence_ids=[trig],
                                       rationale=f"Triage dismissed this alert as {decision.disposition}; it was investigated only "
                                                 f"because of safeguard(s): {why}. No corroborating malicious evidence was found."))
        findings = [Finding(text=f.text, evidence_ids=f.evidence_ids) for f in (corr.findings if corr else [])]
        findings.insert(0, Finding(text=decision.reasoning_summary[:300], evidence_ids=[trig]))
        return ReportDraft(
            executive_summary=f"{alert.get('rule_name')} on {', '.join(i.hosts) or 'an unknown host'}: triaged as "
                              f"{decision.disposition} ({decision.category_name}), {decision.severity} severity. "
                              f"{corr.summary if corr else ''}",
            severity=decision.severity, severity_justification="Taken from triage rubric (no LLM adjustment).",
            confidence=decision.confidence, key_findings=findings, affected_assets=list(i.hosts) + list(i.users),
            actions=actions)

    def _risk(self, action: str, target: str, tier: str, entities) -> tuple[str, bool]:
        base = {"escalate_tier2": "low", "close_benign": "low", "block_ip": "low", "reset_credentials": "low",
                "disable_user": "medium", "isolate_host": "medium"}[action]
        if action in ("isolate_host", "disable_user") and tier in ("High", "Critical"):
            base = "high"
        if action == "disable_user" and target.startswith(("adm", "svc", "admin")):
            base = "high"
        return base, base == "high"

    def _validate(self, d: ReportDraft, mode, alert, decision, corr, intel, valid_ev, entities) -> Report:
        issues: list[str] = []
        total = ok = 0

        def clean(ids: list[str]) -> list[str]:
            nonlocal total, ok
            out = []
            for e in ids:
                total += 1
                if e in valid_ev:
                    ok += 1
                    out.append(e)
            return out

        findings = []
        for f in d.key_findings:
            ids = clean(f.evidence_ids)
            if not ids:
                issues.append(f"finding without valid evidence dropped: {f.text[:60]}")
                continue
            findings.append(Finding(text=f.text, evidence_ids=ids))

        trig = evidence_id(alert["alert_id"])
        actions: list[ProposedAction] = []
        dropped = 0
        threat = decision.disposition in ("TP", "needs_investigation")
        for a in d.actions:
            tgt = a.target.strip()
            kind = {"block_ip": "ip", "isolate_host": "host", "reset_credentials": "user", "disable_user": "user"}.get(a.action)
            if kind and tgt not in entities[kind]:
                issues.append(f"{a.action} target '{tgt}' is not a known {kind}; dropped"); dropped += 1; continue
            if a.action == "block_ip" and _is_internal(tgt):
                issues.append(f"block_ip on internal address {tgt} refused"); dropped += 1; continue
            act = a.action
            if act == "close_benign" and threat and decision.severity not in ("Informational", "Low"):
                issues.append("close_benign refused for a threat of Medium+ severity; changed to escalate_tier2")
                act, tgt = "escalate_tier2", alert["alert_id"]
            ids = clean(a.evidence_ids) or [trig]
            if (not threat and act in ("block_ip", "isolate_host", "reset_credentials", "disable_user")
                    and not [e for e in ids if e != trig]):
                issues.append(f"{act} on '{tgt}' refused: triage dismissed this alert and no corroborating evidence beyond the alert "
                              "itself was cited; changed to close_benign")
                act, tgt = "close_benign", alert["alert_id"]
            risk, senior = self._risk(act, tgt, decision.asset_tier, entities)
            actions.append(ProposedAction(index=len(actions), action=act, target=tgt, rationale=a.rationale[:500],
                                          evidence_ids=ids, risk=risk, requires_senior_approval=senior))
        if not threat and not actions:
            actions.append(ProposedAction(index=0, action="close_benign", target=alert["alert_id"], risk="low",
                                          rationale=f"Triage dismissed this alert as {decision.disposition}.", evidence_ids=[trig]))
        seen_close = set()
        dedup = []
        for x in actions:                                   # collapse duplicate closures created by conversion
            key = (x.action, x.target) if x.action == "close_benign" else None
            if key and key in seen_close:
                continue
            seen_close.add(key) if key else None
            dedup.append(x)
        actions = [x.model_copy(update={"index": i}) for i, x in enumerate(dedup)]
        if threat and not any(x.action == "escalate_tier2" for x in actions):
            actions.append(ProposedAction(index=len(actions), action="escalate_tier2", target=alert["alert_id"],
                                          rationale="A real or unclear threat always goes to a human.", evidence_ids=[trig],
                                          risk="low"))
        sev = _level_shift(decision.severity, d.severity)
        if sev != d.severity:
            issues.append(f"severity {d.severity} outside one level of triage ({decision.severity}); clamped to {sev}")
        timeline = [{"evidence_id": r["evidence_id"], "ts": r["ts"], "source": r["source"], "summary": r["summary"]}
                    for r in sorted((corr.timeline if corr else []), key=lambda r: r["epoch"])][-12:]
        return Report(mode=mode, timeline=timeline, executive_summary=d.executive_summary, severity=sev,
                      severity_justification=d.severity_justification, confidence=d.confidence,
                      key_findings=findings, affected_assets=sorted(set(d.affected_assets)),
                      mitre=intel.mitre if intel else [], actions=actions,
                      validation={"issues": issues, "citations_total": total, "citations_valid": ok,
                                  "dropped_actions": dropped})
