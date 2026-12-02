# Compliance with the project specification

Checked against the project brief (sections 3, 5, 7, 9, 10; the brief's text is summarised in [project-specification.md](project-specification.md)) on 2026-12-02.
Status: **Done** = implemented and tested; **Partial** = works with a stated limit; **Open** = not done.

## Objectives (section 3)

| # | Objective | Status | Evidence / limit |
| --- | --- | --- | --- |
| 1 | Multi-agent architecture with separate Triage, Log-Correlation, Threat-Intel, Report roles | Done | `backend/agents/*`, [system-architecture.md](system-architecture.md) |
| 2 | Coordinator pattern: agents call tools, share findings, hand off | Done | `backend/orchestration/coordinator.py` (LangGraph): plan, route, evidence-sufficiency loop; LLM tool-calling in `backend/llm/client.py`. Run with a live LLM on 45 stratified test alerts: 35 full investigations, all three LLM agents answered with no fallback (`results/pipeline_eval_llm.json`) |
| 3 | Realistic firewall / auth / endpoint log sources from open datasets | Partial | UNSW-NB15, CICIDS2017, BETH, scripted authentication events, and 104 alerts derived from real LANL red-team events (`data/poc_alerts_large`). The telemetry is a replay of the normalised events behind the alert set, not raw logs |
| 4 | IOC extraction and enrichment: AbuseIPDB, VirusTotal, MITRE ATT&CK | Partial | IOC extraction, privacy guard and the MITRE ATT&CK catalog (706 techniques, offline) are done. VirusTotal, OTX and AbuseIPDB clients exist with per-provider rate limits, a 24 h cache and a committed replay snapshot of real responses (`data/intel/live_snapshot.sqlite`, collected by `scripts/collect_live_intel.py`). Without a key and without a snapshot entry the verdict is `not_configured`, never invented. The alert set's external IPs are documentation-range addresses with no public reputation, so the feeds add little for those alerts |
| 5 | Structured reports: timeline, affected assets, severity, recommended action | Done | `Report` model; evidence-cited findings, timeline, MITRE mapping, validated actions |
| 6 | Human-in-the-loop gate: approve / edit / reject before any (simulated) action | Done | `backend/services/cases.py`, dashboard case page; persistent; hash-chained audit; high-risk actions need the senior role (the console sends it; there is no login) |
| 7 | Evaluate triage accuracy, investigation quality, time to report | Partial | Triage, completeness, false-action rate: `scripts/eval_pipeline.py`. Time saved against a manual analyst is out of scope (no manual study) |

## Architecture (section 5)

| Component | Status | Where |
| --- | --- | --- |
| Ingestion layer (SIEM export, dataset, generator) | Done | dataset replay; paste any alert as JSON in the dashboard; `POST /api/v1/cases` |
| Triage agent: TP/FP likelihood, category, decides which agents run | Done | `triage_agent.py` + coordinator routing (light closure vs full investigation) |
| Log-Correlation agent: queries logs by IOC, builds timeline | Done | `correlation_agent.py` over `telemetry/store.py` |
| Threat-Intelligence agent: enrich IOCs, map to MITRE | Partial | see objective 4 |
| Report-Generation agent: severity score + recommended response | Done | `report_agent.py` with evidence/safety validator |
| Reviewer dashboard | Done | `dashboard/` (Next.js, TypeScript, shadcn/ui) |

## Tools (section 7)

| Spec | Used | Note |
| --- | --- | --- |
| LangGraph / custom orchestrator, LLM API with function-calling | LangGraph; any OpenAI-compatible endpoint (`LLM_API_URL`, `LLM_MODEL`) | The saved LLM runs used one endpoint with a 10 requests/minute limit, handled by a shared limiter (`LLM_RPM`) |
| Python FastAPI | FastAPI | |
| CICIDS2017/2018, UNSW-NB15, LANL | CICIDS2017, UNSW-NB15, BETH, LANL 2015 (red-team events in the alert set; a bounded slice in the full-data evaluation) | CICIDS2018 not used |
| AbuseIPDB, VirusTotal, MITRE STIX, OTX | MITRE STIX (offline); VirusTotal, OTX, AbuseIPDB through snapshot, cache and live calls | A key is needed for live calls; the snapshot works without one |
| PostgreSQL / Elasticsearch | SQLite (cases, audit) and an in-memory SQLite telemetry replay | **Deviation**: fine for a single-user prototype; not a scalable log index |
| React or Streamlit | Next.js (React) | |

## Metrics (section 9)

Results on the held-out test split of the large set (1,308 alerts, scored once): deterministic agents on all 1,308; LLM agents on a stratified 45.

| Metric | Status | Result |
| --- | --- | --- |
| Triage accuracy | Done | recall **0.967** (95% CI 0.954-0.979; target 0.95 met), precision **0.990** (target 0.80 met), macro F1 0.970. Rules-only baseline: precision 0.72, macro F1 0.59. On the original 196-alert PoC set recall was 0.915 (not met); the gain is mostly more training data |
| Investigation completeness | Partial | log sources 1.0, IOCs 1.0, but IOC coverage measures extraction (expected IOCs are alert fields) |
| Report quality (human-rated) | Partial | rating UI built; no human ratings collected. Automatic proxy: citation validity 1.0 |
| Time-to-report | Partial | agent: 0.05 s median with deterministic agents; **31 s median with LLM agents** (4.2 LLM calls per full case; light path 9 s). |
| False action rate | Done | deterministic agents: incorrect **1.7%**, unsafe **1.2%** (unsafe = a threat triage missed, proposed for closure; a human approves each). LLM agents: incorrect 24% (cautious: escalates alerts triage dismissed), unsafe 0% |

Full-data triage evaluation over every alert of CICIDS2017, UNSW-NB15, BETH and a LANL slice: done; results table in [fulldata.md](fulldata.md) (UNSW-NB15 recall 1.000 / precision 0.90; CICIDS2017 and LANL are weak, with reasons given there).

## Expected outcomes (section 10)

| Outcome | Status |
| --- | --- |
| Working multi-agent prototype | Done: deterministic and LLM paths, 40 core backend tests, a 22-step browser end-to-end test, runs in Docker with no keys |
| Benchmark vs manual / rule-based triage | Partial: rules-only baseline done (macro F1 0.59 vs 0.97 on the large set; precision 0.72 vs 0.99); manual baseline not done |
| Publishable technical report | Open |
| Portfolio-grade project | In progress |

## What closes the remaining gaps
1. Collect human report ratings on 15-20 LLM reports.
2. Finish the full-data evaluation and add its results table.
3. Write the technical report from `docs/` and `results/`.
