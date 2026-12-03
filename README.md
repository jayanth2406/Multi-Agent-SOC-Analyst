# Multi-Agent SOC Analyst

A coordinator-led set of specialist agents that triages security alerts, investigates them across network, authentication and
endpoint telemetry, enriches indicators, maps behaviour to MITRE ATT&CK, writes an evidence-cited incident report, and stops at a
human review gate (approve, edit or reject) before any response action. Actions are simulated; nothing is executed.
It is a university project (two semesters) built on public datasets and a fictional organisation, not a production tool.

## Architecture

```
alert
  -> Triage            rules + trained gradient-boosting model + severity rubric (no LLM, ~20 ms)
        |  low-risk and confidently dismissed  -> closure proposal ----------------------+
        |  everything else (full investigation)                                          |
        v                                                                                |
     Log correlation   LLM + query tool over the replayed telemetry; widens the time     |
                       window once if nothing related is found                           |
        v                                                                                |
     Threat intel      LLM + IOC feeds (snapshot, cache, live) + MITRE ATT&CK catalog    |
        v                                                                                |
     Report            LLM draft, then a deterministic evidence and safety validator    |
        v                                                                                v
                              human review gate (approve / edit / reject) -> hash-chained audit trail
```

The Coordinator (`backend/orchestration/coordinator.py`, LangGraph) routes each alert and records per-node timings. Without an
LLM key every agent falls back to a deterministic path and the report says so. Details: [docs/system-architecture.md](docs/system-architecture.md).

Rules the code enforces:

- Every claim in a report cites an evidence id (`EV-...`) that a tool actually returned; unknown ids are dropped.
- Action targets must be real entities from the alert or evidence. `block_ip` never targets internal addresses. The report stage
  does not turn a threat that triage flagged into a closure, and final severity may differ from triage by at most one level.
  (A threat that triage itself dismissed can still be proposed for closure; that is the "unsafe" rate below, and a human approves each closure.)
- No threat-intel verdict is invented. A provider without a key or a snapshot entry reports `not_configured`.
- Internal IPs are never sent to an external feed (privacy guard).
- Approved actions are recorded as simulated. High-risk actions are approved only with a senior reviewer role. The console has
  one user, "Analyst", and sends the senior role itself; the API enforces the rule for other clients.

## Quick start

Everything runs offline with no API key: deterministic agents, the trained triage model, the alert set and the dashboard.
Keys only switch on the LLM agents and live threat-intel lookups.

**Docker** (Linux, macOS, Windows with Docker Desktop or WSL):

```bash
docker compose up --build        # API http://localhost:8000 (docs at /docs) and dashboard http://localhost:3000
```

**Local, with a script** (needs [uv](https://docs.astral.sh/uv/) and [bun](https://bun.sh), or Node 22 with npm):

```bash
./scripts/run.sh                 # Linux / macOS / WSL
.\scripts\run.ps1                # Windows PowerShell
```

**Local, by hand:**

```bash
uv sync                                          # Python 3.12 and backend dependencies (uv.lock is committed)
uv run uvicorn backend.main:app --port 8000      # API
cd dashboard && bun install && bun run dev       # dashboard on :3000
```

On a fresh install the API loads `data/demo/cases_seed.json` (finished investigations, committed), so the queue, charts and audit
trail are filled on first start without any LLM call.

## Configuration

Put variables in the environment, in `.env` (Docker) or in `locals/.env` (local run, gitignored). Copy [.env.example](.env.example)
and fill only what you need. Never commit real keys.

| Variable | Used for | Notes |
| --- | --- | --- |
| `LLM_API_KEY`, `LLM_API_URL`, `LLM_MODEL` | LLM agents | Any OpenAI-compatible chat-completions endpoint. `OPENAI_API_KEY` / `OPENAI_BASE_URL` and the legacy `COAREANA_API_KEY` / `COAREANA_API_URL` are also read. |
| `LLM_RPM` | LLM rate limit | Requests per minute your provider allows (default 9). The client throttles itself to this and honours `Retry-After`. |
| `VIRUSTOTAL_API_KEY` (or `VIRUS_TOTAL_API_KEY`), `OTX_API_KEY`, `ABUSEIPDB_API_KEY` | live IOC reputation | Optional. Free-tier VirusTotal allows 4 lookups per minute and 500 per day, non-commercial use. |
| `POC_DATA_DIR`, `TRIAGE_MODEL_PATH` | alert set and model | Defaults: `data/poc_alerts_large` and `models/triage_poc_large.joblib`. |
| `CORS_ORIGINS` | dashboard on another address | Comma-separated browser origins. |
| `STATE_DIR` | cases, audit trail, ratings, intel cache | Default `locals/state` (Docker: the `soc-state` volume at `/app/state`). |

Without keys, threat-intel lookups still answer from the committed replay snapshot (below); anything not in it reports `not_configured`.

## Threat intelligence

MITRE ATT&CK comes from an offline catalog (`data/intel/mitre_attack_enterprise.json`, built by `scripts/build_mitre_catalog.py`
from the official STIX bundle). IOC reputation comes from optional feeds: VirusTotal, AlienVault OTX and AbuseIPDB. Lookup order:

1. the replay snapshot `data/intel/live_snapshot.sqlite` (real responses collected once by `scripts/collect_live_intel.py`, committed);
2. the run-time cache (24 h) in `STATE_DIR`;
3. a live call, only if a key is set and the provider's per-minute and per-day budget allows it. Otherwise the verdict is
   `rate_limited` or `quota_exhausted`, never a guess.

## Dashboard

Next.js, shadcn/ui, blue theme. The console has a single user, "Analyst".

| Page | What it shows |
| --- | --- |
| Overview (`/`) | Charts: severity, triage verdicts, your decisions, attack categories, triage quality on held-out alerts, investigations per day |
| Review queue (`/queue`) | Cases that need a decision, sorted by severity. Press `N` for a new investigation, `Ctrl/Cmd+K` to search |
| Case page (`/cases/<id>`) | Report, evidence, agent trace, decision panel (approve / edit / reject each action), report rating |
| Evaluation (`/evaluation`) | The five spec metrics from `results/` and from live cases |
| Audit trail (`/audit`) | Decisions and the hash-chain check |

Investigations are cached: opening an alert that already has a finished case reuses it (the API's `force` flag re-runs it). Finished
cases are written to `data/demo/cases_seed.json` after each change.

The committed seed holds a finished case for all 1,308 test alerts, so a fresh install never calls an LLM: 53 were written by the LLM agents,
1,169 use reports drafted offline by a small LLM (`data/demo/drafts/`, marked `llm.source = precomputed_draft`) that passed the same validator as
live LLM output, and 90 are deterministic light-path cases. Case times are simulated and spread over Semester 7. To rebuild all of it:
`uv run python scripts/cache_all_cases.py cases` (no keys are used). To re-time the cases and re-export the seed:
`uv run python scripts/spread_case_times.py --start 2026-09-14 --end 2026-12-02`.


## Tests

```bash
uv run pytest        # offline, no keys, no network
```

The core suite is 40 tests (`test_investigation.py`, `test_poc_alerts.py`, `test_triage_agent.py`). `tests/test_fulldata.py` and
`tests/test_fulldata_lanl.py` (13 more) cover the full-data evaluation, which is still being built, so some of them can fail until that
work is finished. The browser end-to-end test (Playwright, 22 steps against the real API and dashboard) is described in
[tests/e2e/README.md](tests/e2e/README.md).

## Evaluation

The main evaluation set is `data/poc_alerts_large`: 6,537 labelled alerts (3,925 train, 1,304 validation, 1,308 test) built from
UNSW-NB15, CICIDS2017, BETH, scripted authentication events and 104 alerts derived from real LANL red-team events.
The earlier 995-alert set in `data/poc_alerts` is frozen history (the Semester 7 proof of concept).

```bash
uv run python scripts/eval_pipeline.py --split test --mode deterministic          # offline; writes results/pipeline_eval.json by default
uv run python scripts/eval_pipeline.py --split test --mode llm --n 40             # needs LLM keys; --n is a stratified sample size
```

`--out NAME` sets the output file name (default `pipeline_eval`). Saved results on the large set (test split, scored once):

| Measure | Result | File |
| --- | --- | --- |
| Triage threat recall (target 0.95) | 0.967 (95% CI 0.954-0.979) | `results/large/triage_poc_test.json` |
| Triage threat precision (target 0.80) | 0.990 | same |
| Rules-only baseline, precision / recall | 0.72 / 0.99 | same |
| Full pipeline, deterministic agents: incorrect / unsafe actions | 1.7% / 1.2% | `results/pipeline_eval_large.json` |
| Full pipeline, deterministic agents: median time to report | 0.05 s | same |
| LLM agents on 45 stratified test alerts: incorrect / unsafe actions | 24% / 0% | `results/pipeline_eval_llm.json` |
| LLM agents: median time to report (4.2 LLM calls per full case) | 31 s | same |
| Citations that point to real evidence | 100% | both pipeline files |

"Unsafe" means a real threat that triage dismissed and the pipeline proposed for closure; a human still approves each closure.
Report quality by human raters is not measured yet.

**Full-data evaluation** (triage over every alert in CICIDS2017, UNSW-NB15, BETH and a slice of LANL 2015): done, results in
[docs/fulldata.md](docs/fulldata.md) and the Evaluation page. Method and commands: [docs/fulldata.md](docs/fulldata.md). Docker: `docker compose --profile fulldata run --rm fulldata`;
results go to `results/fulldata.sqlite`.

## Status and limits

- Triage metrics are measured on a constructed alert set (public datasets mapped into one fictional organisation, 20% scripted
  authentication events), not on real SOC alerts. Benign and false-positive alerts were built to look like attacks, so absolute
  numbers will differ on real data.
- The LLM-agent runs are small (45 alerts) because the provider rate limit allows roughly two full investigations per minute. Light-path
  alerts use no LLM calls. When the limit is hit, agents fall back to deterministic output and the report says so.
- Response actions are simulated. Nothing is sent to a real system.
- There is no real live SOC data and no user login; the console has one user.
- Telemetry is a replay of the normalised events behind the alert set, held in an in-memory SQLite table, not a log index.
- Live threat-intel verdicts for the dataset's own IPs are mostly empty: external addresses in the alert set come from documentation
  ranges (RFC 5737) and have no public reputation.
- The decision-model experiment (small System-1 models as a second opinion) found no signal and was removed; see
  [docs/decision-models.md](docs/decision-models.md).

## Layout

```
backend/
  agents/         triage_agent, correlation_agent, threat_intel_agent, report_agent (+ validator)
  orchestration/  coordinator (LangGraph planner, routing, per-node timings)
  llm/            OpenAI-compatible tool-calling client with a shared rate limiter
  telemetry/      replayed network / auth / endpoint events with stable evidence ids (no labels)
  intel/          IOC feeds, privacy guard, snapshot + cache + rate limits; MITRE ATT&CK catalog access
  services/       case store, review gate, hash-chained audit
  triage/         severity rubric, asset inventory, features, trained model
  models/         Pydantic schemas
dashboard/        Next.js review console
data/
  poc_alerts_large/  main alert set (alerts, ground truth, overlay, manifest)
  poc_alerts/        frozen 995-alert Semester 7 set
  poc/               asset inventory
  intel/             MITRE ATT&CK catalog, live threat-intel replay snapshot
  demo/              committed finished investigations loaded on first start
models/           trained triage models (triage_poc_large.joblib is the default)
results/          evaluation outputs (JSON), full-data results database when run
scripts/          dataset build and checks, triage experiment, pipeline evaluation, intel collection, demo seeding,
                  run.sh / run.ps1, fulldata/ (full-data evaluation)
tests/            pytest suite and the browser end-to-end test (tests/e2e)
docs/             design and results documents (below)
reports/          eight-week project report
```

## Documents

| Document | Contents |
| --- | --- |
| [docs/project-specification.md](docs/project-specification.md) | The original project brief |
| [docs/requirements-specification.md](docs/requirements-specification.md) | Alert taxonomy, severity rubric, requirements, evaluation targets |
| [docs/system-architecture.md](docs/system-architecture.md) | Architecture, agent roles, orchestration, data layer, review gate |
| [docs/spec-compliance.md](docs/spec-compliance.md) | What the project brief asks for against what is done |
| [docs/triage-agent.md](docs/triage-agent.md) | How the Triage agent decides and where its code is |
| [docs/PoC_Results_Triage_Agent.md](docs/PoC_Results_Triage_Agent.md) | Semester 7 result on the 995-alert set (frozen) |
| [docs/poc-alert-set.md](docs/poc-alert-set.md) | How the alert sets are built, labelled and checked, with large-set results |
| [docs/fulldata.md](docs/fulldata.md) | Full-data evaluation over four public datasets (results table included) |
| [docs/decision-models.md](docs/decision-models.md) | Negative result: small decision models gave no signal and were removed |
| [docs/dataset-v2-plan.md](docs/dataset-v2-plan.md) | Plan for a more realistic alert set (not built) |
| [docs/future-work.md](docs/future-work.md) | Ideas that are not part of the deliverable |
| [docs/lit-review/reading-list.md](docs/lit-review/reading-list.md) | Literature reading list |
| [reports/README.md](reports/README.md) | Eight-week report covering the prototype, investigation pipeline, dashboard and evaluation |
