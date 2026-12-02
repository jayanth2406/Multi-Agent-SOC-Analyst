"""Threat-Intelligence agent (spec section 5, agent 4): IOC enrichment and MITRE ATT&CK mapping.

The agent runs its tools itself (privacy-guarded `lookup_ioc` for every external indicator; `mitre_search` over the official
ATT&CK Enterprise STIX data for candidate techniques), then makes ONE LLM call that chooses and justifies the 1-3 techniques the
evidence supports. One call, not a tool loop, because the LLM provider allows only ~10 requests per minute. Every technique id
the LLM returns is checked against the catalog, so an invented id is dropped.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pydantic import BaseModel, Field

from backend.config import get_settings
from backend.intel.providers import CATEGORY_TECHNIQUES, ioc_type, lookup_ioc, mitre_get, mitre_search
from backend.llm.client import LLMClient, LLMUnavailable
from backend.models.investigation import CorrelationResult, IntelResult, MitreMapping
from backend.models.schemas import TriageDecision

log = logging.getLogger("soc.intel")

SYSTEM = """You are the Threat-Intelligence agent in a SOC. You are given ONE alert, triage output, correlation findings,
indicator reputation results and candidate MITRE ATT&CK techniques (retrieved by tools from the official ATT&CK data).
Choose the 1-3 candidate techniques that the evidence actually supports and justify each in one sentence. Summarise the threat
intelligence in 2-3 sentences.
Rules: use ONLY technique ids from the candidate list; never invent ids. If a feed says not_configured or no reputation, say the
reputation is unknown rather than guessing. Cite evidence ids (EV-...) from the correlation findings in evidence_ids when relevant."""


class _Pick(BaseModel):
    id: str
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)


class _Answer(BaseModel):
    summary: str
    techniques: list[_Pick]


def _feeds() -> list[str]:
    s = get_settings()
    return [n for n, k in (("abuseipdb", s.abuseipdb_api_key), ("virustotal", s.virustotal_api_key),
                           ("otx", s.otx_api_key)) if k]


def _mapping(pick: _Pick, valid_ev: set[str]) -> MitreMapping | None:
    t = mitre_get(pick.id)
    if not t:
        return None
    return MitreMapping(id=t["id"], name=t["name"], tactics=t["tactics"], rationale=pick.rationale[:400],
                        evidence_ids=[e for e in pick.evidence_ids if e in valid_ev])


class ThreatIntelAgent:
    def __init__(self, llm: LLMClient | None = None):
        self.llm = llm or LLMClient()

    def investigate(self, alert: dict[str, Any], decision: TriageDecision, corr: CorrelationResult | None) -> IntelResult:
        ind = decision.indicators
        candidates = list(dict.fromkeys(ind.external_ips + ind.domains + ind.file_hashes))
        iocs = [lookup_ioc(v) for v in candidates]                       # deterministic, always done
        for ip in ind.internal_ips:
            iocs.append({"value": ip, "type": ioc_type(ip), "internal": True,
                         "verdicts": [{"provider": "privacy_guard", "status": "internal_asset",
                                       "detail": "internal address; never sent to external feeds"}]})
        valid_ev = {r["evidence_id"] for r in (corr.timeline if corr else [])}
        if self.llm.available:
            try:
                return self._llm(alert, decision, corr, iocs, valid_ev)
            except (LLMUnavailable, ValueError) as e:
                log.warning("intel LLM failed (%s); deterministic fallback", e)
                note = f"LLM unavailable ({e}); deterministic mapping used"
        else:
            note = "LLM not configured; deterministic mapping used"
        return self._deterministic(decision, iocs, valid_ev, note)

    def _candidates(self, alert, decision) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Run the ATT&CK tools: the triage category's priors first, then keyword hits. Returns (candidates, tool_call_records)."""
        seen: dict[str, dict[str, Any]] = {}
        calls = []
        for tid in CATEGORY_TECHNIQUES.get(decision.category, []):
            t = mitre_get(tid)
            if t:
                seen[t["id"]] = {"id": t["id"], "name": t["name"], "tactics": t["tactics"], "description": t["description"][:220],
                                 "prior": True}
        calls.append({"name": "mitre_get", "arguments": {"technique_ids": list(seen)}, "result": f"{len(seen)} category prior(s)",
                      "error": None})
        queries = [f"{alert.get('rule_name') or ''} {decision.category_name}".strip(), (alert.get("description") or "")[:160]]
        for q in queries:
            hits = mitre_search(q, limit=6)
            calls.append({"name": "mitre_search", "arguments": {"query": q}, "result": f"{len(hits)} technique(s)", "error": None})
            for h in hits:
                seen.setdefault(h["id"], h)
        return list(seen.values())[:12], calls

    def _llm(self, alert, decision, corr, iocs, valid_ev) -> IntelResult:
        cands, calls = self._candidates(alert, decision)
        for i in iocs:
            if not i["internal"]:
                calls.append({"name": "lookup_ioc", "arguments": {"value": i["value"]},
                              "result": ", ".join(f"{v['provider']}={v.get('verdict') or v['status']}" for v in i["verdicts"]),
                              "error": None})
        findings = "\n".join(f"- {f.text} {f.evidence_ids}" for f in (corr.findings if corr else [])) or "(none)"
        ioc_lines = "\n".join(f"- {i['value']} ({i['type']}): " + ", ".join(f"{v['provider']}={v.get('verdict') or v['status']}"
                                                                      for v in i["verdicts"]) for i in iocs[:8]) or "(none)"
        cand_lines = "\n".join(f"- {c['id']} {c['name']} [{', '.join(c['tactics'])}]: {c['description']}" for c in cands)
        user = (f"ALERT {alert['alert_id']}: {alert.get('rule_name')} - {alert.get('description')}\n"
                f"triage: {decision.category} {decision.category_name}, severity {decision.severity}\n"
                f"correlation findings:\n{findings}\nindicators:\n{ioc_lines}\ncandidate techniques:\n{cand_lines}")
        ans, run = self.llm.structured(SYSTEM, user, _Answer)
        # Accept any id that exists in the official catalog (the model may answer "T1110 - Brute Force" or a sub-technique
        # such as T1110.001); an id that is not in the catalog is an invention and is dropped.
        maps, seen_ids = [], set()
        for pk in ans.techniques[:4]:
            m = re.search(r"T\d{4}(?:\.\d{3})?", pk.id.upper())
            if not m or m.group(0) in seen_ids:
                continue
            pk.id = m.group(0)
            mm = _mapping(pk, valid_ev)
            if mm:
                maps.append(mm)
                seen_ids.add(mm.id)
        maps = maps[:3]
        note = None
        if not maps:     # the model found nothing the evidence supports: say so, keep the category prior as an UNCONFIRMED hypothesis
            for tid in CATEGORY_TECHNIQUES.get(decision.category, [])[:2]:
                t = mitre_get(tid)
                if t:
                    maps.append(MitreMapping(id=t["id"], name=t["name"], tactics=t["tactics"], evidence_ids=[],
                                             rationale="UNCONFIRMED hypothesis from the triage category: the LLM found no technique "
                                                       "directly supported by the evidence."))
            note = "LLM found no ATT&CK technique supported by the evidence; category-level hypotheses shown as unconfirmed"
        return IntelResult(mode="llm", iocs=iocs, mitre=maps, summary=ans.summary[:700], feeds_configured=_feeds(),
                           tool_calls=calls, note=note,
                           llm={"rounds": run.rounds, "prompt_tokens": run.prompt_tokens, "completion_tokens": run.completion_tokens,
                                "latency_s": round(run.latency_s, 2), "rate_wait_s": round(run.rate_wait_s, 2)})

    def _deterministic(self, decision, iocs, valid_ev, note) -> IntelResult:
        base = CATEGORY_TECHNIQUES.get(decision.category, [])
        maps = []
        for tid in base:
            t = mitre_get(tid)
            if t:
                maps.append(MitreMapping(id=t["id"], name=t["name"], tactics=t["tactics"],
                                         rationale=f"Default mapping for triage category {decision.category}.",
                                         evidence_ids=[]))
        ext = [i for i in iocs if not i["internal"]]
        summary = (f"{len(ext)} external indicator(s) checked; feeds configured: {_feeds() or 'none'}. "
                   "Reputation is unknown unless a feed reports it.")
        return IntelResult(mode="deterministic", iocs=iocs, mitre=maps, summary=summary, feeds_configured=_feeds(),
                           note=note)
