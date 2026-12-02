# Multi-Agent SOC Analyst — System Architecture Design

Written Nov 24, 2026; updated Dec 2, 2026 to match the implementation.

## Purpose and scope

This document describes the architecture of the Multi-Agent SOC Analyst: agent roles, orchestration protocol, data layer, threat intelligence, review gate and evaluation hooks. It started as the design target; "Implementation status" at the end says what was built as designed and where the implementation differs. Where a section describes the design and the code differs, a note says so.

**In scope:** alert ingestion, the five agents (Coordinator, Triage, Log-Correlation, Threat-Intel, Report), log storage, threat-intel and MITRE ATT&CK integration, the human approval gate, the analyst dashboard and the hooks needed to measure the five evaluation metrics.

**Out of scope:** real response actions against live infrastructure (all actions are simulated), production SIEM connectors, multi-tenant deployment and user authentication (the console has a single user, "Analyst").

The alert taxonomy, severity rubric and all requirements are in the [Requirements Specification](requirements-specification.md); this design implements them.

## Design goals and constraints

Eight principles drive every later choice. Where two conflict, the higher row wins.

| # | Goal | What it means in the design |
| --- | --- | --- |
| 1 | Safety first | No action runs without a human approval. Every action is simulated. High-risk actions need evidence from at least two log sources. |
| 2 | Evidence-grounded | Every claim in a report cites a log row or a threat-intel response by ID. An agent may not state a fact it did not retrieve. |
| 3 | Privacy | Internal IPs, hostnames and usernames never leave the system. Only public IPs, domains and file hashes go to external feeds. |
| 4 | Reproducible | Any run can be repeated exactly: recorded threat-intel responses, pinned dataset versions, fixed random seeds, a rebuildable database. |
| 5 | Works offline | The whole pipeline runs with no API keys, using deterministic fallbacks and the committed threat-intel replay snapshot. LLMs add quality, not function. |
| 6 | Measurable | Every agent step is traced with inputs, outputs, tool calls and timings, so all five spec metrics can be computed from logs. |
| 7 | Explainable | Each agent emits a short reasoning summary. The analyst sees why, not just what. |
| 8 | Low cost | A small trained model for triage, no LLM on that step. LLM calls only where they add value. Free API tiers for threat intel. |

## System overview

An alert flows top to bottom through one Coordinator-run graph, and nothing leaves it without passing the human review gate.

```mermaid
flowchart TD
    ING["Ingestion API<br/>SIEM export · dataset alerts · generator"] --> TRI

    subgraph COORD["Coordinator (LangGraph)"]
        TRI["Triage agent<br/>rules + trained model<br/>severity rubric"]
        COR["Log-Correlation agent<br/>time-window queries<br/>entity pivot, coverage gaps"]
        TI["Threat-Intel agent<br/>public IOCs only<br/>ATT&CK technique mapping"]
        REP["Report agent<br/>rubric · playbook · cited evidence"]
        TRI -->|investigate| COR
        TRI -->|investigate| TI
        TRI -->|"light path (info or low)"| REP
        COR --> REP
        TI --> REP
        REP -->|"≤2 extra rounds"| TI
    end

    REP --> GATE["Human review gate<br/>approve · modify · reject, with a reason"]
    GATE -->|approved actions| SIM["Simulator + audit log<br/>no real systems · hash-chained log"]

    COR -.-> STORE[("Event store<br/>in-memory SQLite replay of alert-set events")]
    TI -.-> ATTACK[("ATT&CK catalog<br/>offline, from the Enterprise STIX bundle")]
    TI -.-> CACHE[("Threat-intel lookup<br/>snapshot · 24 h cache · live")]
    TI -.-> FEEDS["External feeds<br/>AbuseIPDB · VirusTotal · OTX<br/>after the privacy guard"]
    COORD -.-> TRACE[("Run trace<br/>feeds the metric scripts")]
```

Informational and Low alerts take a light path to a short report unless a safeguard fires. Everything else gets log correlation and threat intel in parallel, with up to two extra rounds when the report finds a gap. The services on the right are the only places agents read from or call out to.

**Implementation note.** The diagram is the design. The built coordinator (`backend/orchestration/coordinator.py`) is simpler: triage, then either a closure proposal (light, dismissed, no safeguard fired) or plan, correlation, threat intel and report in sequence. If correlation finds no related events it widens the time window once and repeats. The extra rounds driven by the report, the parallel branches and the 60 s budget are not implemented; a case that needs more is handed to the analyst with its gaps listed.

## Agent roles

Five agents share the work: one Coordinator that plans and routes, and four specialists that each own one question. Log-Correlation, Threat-Intel and Report follow the same pattern: an LLM with bound tools when a key is configured, a deterministic fallback when not, and a typed Pydantic output either way. Triage uses no LLM.

| Agent | Question it answers | Inputs | Tools it may call | Output contract |
| --- | --- | --- | --- | --- |
| Coordinator | Which agents should run next, and is the evidence enough to stop? | Alert, all findings so far | None (routes only) | `InvestigationPlan`: agents to run, log sources, stop or continue |
| Triage | Is this likely real, what category, how urgent? | Normalised alert | None (rules, asset inventory and the trained model run inside the agent) | `TriageResult`: one of 10 categories, disposition (TP, BTP, FP or needs investigation), provisional severity, confidence, IOCs, light-or-full decision |
| Log-Correlation | What else happened around these IOCs? | Alert, IOCs, time window, log sources from the plan | `query_auth`, `query_network`, `query_endpoint`, `pivot_on_entity` | `CorrelationResult`: timeline of cited events, new IOCs found, sources covered and missing |
| Threat-Intel | Are the external IOCs known bad, and which ATT&CK techniques fit? | Public IOCs only (after privacy filter), observed behaviours | IOC lookup (VirusTotal, OTX, AbuseIPDB through the snapshot, cache and live path), ATT&CK search | `ThreatIntelResult`: verdict per IOC with provider and response ID, technique IDs with the evidence that matched |
| Report | What happened, how bad is it, what should we do? | All findings | `get_playbook(category)`, `score_severity` | `IncidentReport`: summary, timeline, assets, final severity with rubric breakdown (stage, asset tier, modifiers), proposed actions, citations |

### Decision logic per agent

- **Triage** runs rules first, then a trained gradient-boosting model (fast, no text generation, about 20 ms per alert). It computes a provisional severity with the rubric (attack stage × asset tier, plus modifiers). Informational and Low alerts get a light investigation unless a safeguard fires; Medium and above get the full one. Later in the pipeline the plan step picks the log sources to query, and the correlation agent (LLM or rules fallback) refines the category.
- **Log-Correlation** queries a time window around the alert (default ±30 minutes, widened to ±24 hours for low-and-slow categories). It may pivot once on a newly found entity, such as a second host the user logged into. Every returned row keeps its database primary key as its evidence ID.
- **Threat-Intel** never sees internal entities. It looks up each public IOC once per run (snapshot, then 24-hour cache, then a live call if allowed) and maps behaviours to ATT&CK by matching observed actions against technique descriptions and detection notes.
- **Report** may not invent evidence. It builds the timeline only from cited rows, scores severity with the rubric, and picks actions from a fixed playbook per category. A report with an uncited claim fails validation and is regenerated once, then falls back to the template.

## Orchestration and communication protocol

Agents never call each other directly. They read from and write to one shared investigation state, and the Coordinator decides who runs next. The graph is built in LangGraph.

### Shared state

| Field | Written by | Read by |
| --- | --- | --- |
| `alert` | Ingestion | All |
| `plan` | Coordinator | All specialists |
| `triage` | Triage | Coordinator, Correlation, Threat-Intel, Report |
| `correlation` | Log-Correlation | Coordinator, Threat-Intel, Report |
| `threat_intel` | Threat-Intel | Coordinator, Report |
| `report` | Report | HITL gate |
| `evidence` | Correlation, Threat-Intel (append only) | Report, validator |
| `iteration`, `budget` | Coordinator | Coordinator |
| `trace` | Every node (append only) | Evaluation |
| `errors` | Every node (append only) | Coordinator, Report |

Each agent writes only its own field. `evidence` is the single store of citable facts: every log row and every threat-intel response gets an entry with a stable ID, source and raw payload.

### Routing rules

1. Ingestion validates the alert and starts a run.
2. Triage always runs first.
3. **Light path:** an Informational or Low alert gets an asset lookup, a threat-intel check on public IOCs and a short report, and still enters the analyst queue. Any of the five safeguards in the requirements (malicious IOC, High or Critical asset, category U0, low confidence, repeat source) switches it to full. Medium, High and Critical alerts always get the full investigation.
4. **Investigate:** otherwise the Coordinator writes a plan naming the log sources and whether threat intel is needed (skipped when there are no public IOCs).
5. Log-Correlation and Threat-Intel run **in parallel** on the original IOCs.
6. If Correlation finds new public IOCs, the Coordinator sends them to Threat-Intel in one extra round.
7. Report drafts and computes the final severity. If a light run finds a higher stage than triage estimated, the run switches to full. If it flags a gap, such as no endpoint data for a malware alert, the Coordinator may run one more correlation round.
8. The loop is capped at **2 extra rounds** and a time budget (default 60 s). After that the report is issued as `inconclusive` with the gaps listed.

### Failure handling

- A failed tool call is logged to `errors` and the run continues.
- A missing log source is reported as a coverage gap, never as "nothing suspicious found".
- An LLM output that fails schema validation is retried once, then the deterministic fallback runs.
- A threat-intel provider that has used its per-minute or per-day budget answers `rate_limited` or `quota_exhausted` instead of calling out; the verdict is never guessed.

In short, the Coordinator owns control flow and specialists own content. This is what lets the team test each agent alone and swap an LLM for rules without touching the graph.

## Data layer

All logs land in one normalised event table, whatever dataset they came from, and every row says where it came from and whether it is real or synthetic.

**Implementation note.** The built data layer is smaller than this design. `backend/telemetry/store.py` loads the events behind the alert set (all splits, as a SIEM history would hold) into an in-memory SQLite table at start-up. Only observable fields are loaded; ground-truth labels are never read. Each event gets a stable evidence id (`EV-...`) that reports must cite. There is no `events` table with the full schema below, no `make data`, no committed fixture database and no separate scenario-overlay table: the overlay is `data/poc_alerts_large/overlay.jsonl`, written by the alert generator (`scripts/build_poc_alerts.py`). The schema and ingestion pipeline below remain the design for a real log store.

### Log sources

| Log type | Primary dataset | What it gives the agents | Notes |
| --- | --- | --- | --- |
| Network / firewall | UNSW-NB15, CICIDS2017 | Flows with ports, bytes, protocol, attack label | Labelled; good ground truth for scans, DoS, exploits |
| Authentication | LANL Comprehensive Cyber Security Events (auth) | Logons by user, source and destination computer, success or failure | Real enterprise data, anonymised. The alert set uses 104 alerts derived from the LANL red-team events; the rest of the authentication alerts are scripted (labelled synthetic) |
| Endpoint / EDR | BETH | Process events with parent, command line, user | Labelled for suspicious and malicious activity |
| Assets and identities | Team-built inventory | Host role, owner, criticality, approved scanners and admins | Needed for severity scoring and benign-activity checks; a minimal draft exists in `data/poc/asset_inventory.yaml` (19 hosts, 13 accounts, 7 approved activities) |

The public datasets share no hosts, users or IPs with each other. A cross-source story therefore needs a **scenario overlay**: a documented mapping that ties, for example, a UNSW attack flow and a BETH process event to one fictional host. The overlay is stored as its own table and every mapped row is flagged `is_overlay = true`. Rewriting dataset values in place is not allowed.

### Normalised event schema

Every row in `events` has: `event_id` (primary key, used as the evidence ID), `ts` (UTC), `log_type`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `user`, `host`, `process`, `parent_process`, `command_line`, `file_hash`, `action`, `outcome`, `raw` (original row as JSON), `dataset`, `dataset_version`, `is_synthetic`, `is_overlay` and `label` (the dataset's own ground truth, hidden from agents).

Field names follow the Elastic Common Schema where one exists, so the design ports to a real SIEM later.

### Storage

- **SQLite** stays the main store. The team already has a working SQLite telemetry database, and SQLite handles a few million indexed rows on a laptop. Indexes on `ts`, `src_ip`, `dst_ip`, `user`, `host` and `file_hash`.
- Design: the database file is never committed; it is rebuilt by one command, and a small fixture is committed so tests pass on a fresh clone. Built: the alert set under `data/poc_alerts_large` is committed and the telemetry table is rebuilt from it at every start; `tests/fixtures/make_raw_fixture.py` makes a small fake raw dataset for the generator tests.
- PostgreSQL or Elasticsearch are a later option only if SQLite becomes too slow or full-text search on command lines is needed.

### Ingestion pipeline

1. **Download** each dataset with a pinned version and checksum.
2. **Normalise** to the event schema; keep the raw row.
3. **Overlay** scenarios from a versioned YAML file.
4. **Generate alerts** from labelled attack rows and from scripted benign cases (approved scans, backups, typos). Each alert's ground truth comes from the dataset label or the script, never from the alert text.
5. **Split** into train, validation and test by scenario, so no scenario or wording appears in more than one split.

The generator `scripts/build_poc_alerts.py` is deterministic for a given seed and records input checksums in `manifest.json`; `scripts/check_poc_alerts.py` runs the leakage checks. Raw datasets are fetched with `scripts/fetch_raw_datasets.py`.

## Threat intelligence and MITRE ATT&CK

Threat intel sits behind one provider interface with three modes, so the same agent code runs live, from cache, or from a recorded replay during evaluation.

### Providers

| Provider | Used for | Free-tier limit | Rate limit used by the app (per minute / per day) |
| --- | --- | --- | --- |
| VirusTotal | File hashes, IPs and domains (engines flagging / total) | 500/day, 4/minute, non-commercial use | 4 / 480 |
| AlienVault OTX | IPs, domains and hashes seen in community threat reports ("pulses") | Free with an API key | 30 / 5,000 |
| AbuseIPDB (optional) | IP reputation (abuse confidence 0-100, report count) | 1,000 checks/day | 10 / 900 |
| MITRE ATT&CK | Technique, tactic and detection text | Offline catalog, no limit | none |

### Lookup order

Every IOC lookup tries, in order:

1. **Replay snapshot.** `data/intel/live_snapshot.sqlite` holds real provider responses collected once by `scripts/collect_live_intel.py` and committed. Demos and evaluations use it, so they are reproducible and use no quota.
2. **Cache.** Answers fetched at run time are kept for 24 hours in `STATE_DIR/intel_cache.sqlite`.
3. **Live call.** Only if a key is set and the provider's budget allows it. Otherwise the status is `rate_limited` or `quota_exhausted`; with no key and no snapshot entry it is `not_configured`. An unknown IOC is never reported as clean.

The per-provider limiter is a sliding per-minute window plus a per-day counter, kept in the API process.

### Privacy guard

Before any external call, every IOC passes a filter. Private, loopback, link-local, reserved and documentation-range IPs are not sent: the lookup returns `no_public_reputation` from provider `privacy_guard`. Hostnames, usernames and internal domains are never IOC lookup inputs. Only public IPs, domains and file hashes can reach a feed. The check is a separate function (`is_public_ip`) with its own test. Note that the alert set's external addresses come from RFC 5737 documentation ranges, so for them the guard always answers `no_public_reputation`; real feed answers in the snapshot are for real public IOCs.

### ATT&CK mapping

`scripts/build_mitre_catalog.py` reduces the official Enterprise ATT&CK STIX 2.1 bundle (from MITRE's attack-stix-data repository) to a local catalog, `data/intel/mitre_attack_enterprise.json` (706 techniques and sub-techniques with tactics and detection notes). The catalog is committed, so no download is needed at run time.

Mapping works in two steps. First, a fixed table maps each alert category to its likely techniques (for example brute force to T1110). Second, the agent checks observed behaviours in the evidence against technique descriptions, using the LLM when available and keyword matching otherwise. Each mapped technique carries the evidence IDs that justify it; a technique with no evidence is dropped.

## Human-in-the-loop gate and action safety

The system only ever proposes. Every action needs a named analyst's decision, and every decision is recorded in an audit log that shows if it was altered.

### Action risk tiers

| Action | Risk | Allowed when | Approval rule |
| --- | --- | --- | --- |
| `close_benign` | None | Disposition is BTP or FP (severity Informational) | One analyst |
| `escalate_tier2` | None | Inconclusive, or evidence gaps | One analyst |
| `reset_credentials` | Low | Evidence of compromised account | One analyst |
| `block_ip` | Medium | Public IP only, threat-intel verdict malicious | One analyst; internal IPs are refused by the system |
| `disable_user` | Medium | Confirmed misuse of a valid account | One analyst |
| `isolate_host` | High | Evidence from at least two log sources; host is not on the critical-asset list | Senior reviewer role (the API rejects approval from a plain analyst role). The design also asks for a typed host-name confirmation; the console does not implement it |

The playbook in the Report agent can only propose actions whose "allowed when" condition holds. A validator re-checks the condition before the proposal reaches the queue, so an LLM mistake cannot slip an unsafe action through.

### Review workflow

Each report enters the queue as `pending`. For each proposed action the analyst chooses **approve**, **edit** (change the target or scope) or **reject**, with an optional note. The report itself can also be marked as wrong disposition or wrong severity; this feedback is stored for evaluation and retraining.

Approved actions go to a **simulator** that checks the target exists, prints what a real system would do, and records the result. No real system is ever called.

### Audit trail

- Cases, reviews, ratings and the audit log live in a SQLite database under `STATE_DIR` (`backend/services/cases.py`), so they survive restarts.
- Each audit record holds the decision, reviewer ID and role, target, status, timestamp and the previous record's hash. Its own hash covers those fields, forming a chain. Changing any past record breaks every hash after it, and `GET /api/v1/audit/verify` reports where.

## Interfaces

The FastAPI backend is the only way in. The dashboard and any other client talk to it over REST, so there is one case store and one audit log. Interactive docs are at `/docs`.

### REST API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Status, triage model version, whether an LLM is configured, which threat-intel feeds have keys |
| POST | `/api/v1/triage`, `/api/v1/triage/batch` | The Triage agent on its own: one alert or a list |
| GET | `/api/v1/alerts?split=&offset=&limit=` | Browse the alert set (no labels) |
| POST | `/api/v1/cases` | Start an investigation from an alert id or a pasted alert; returns 202. Reuses a finished case for the same alert unless `force` is set |
| GET | `/api/v1/cases`, `/api/v1/cases/{id}` | The queue; one case with report, evidence, trace, reviews and ratings |
| POST | `/api/v1/cases/{id}/actions/{index}/review` | Approve, edit or reject one proposed action |
| POST | `/api/v1/cases/{id}/rating` | Report-quality rating (clarity, usefulness, accuracy, 1-5) |
| GET | `/api/v1/audit`, `/api/v1/audit/verify` | Read the audit log; check the hash chain |
| GET | `/api/v1/metrics` | Live case statistics and the saved results from `results/` |

Investigations run as background tasks, so `POST /api/v1/cases` returns at once and the dashboard polls the case. Evidence is returned inside the case, not through a separate endpoint.

### Analyst dashboard

A Next.js app (`dashboard/`, shadcn/ui, blue theme) with one console user, "Analyst". Pages:

1. **Overview** (`/`): charts of severity, triage verdicts, decisions, attack categories, triage quality and investigations per day.
2. **Review queue** (`/queue`): cases that need a decision, sorted by severity.
3. **Case page** (`/cases/{id}`): summary, severity breakdown, timeline, ATT&CK techniques, evidence, agent trace and the decision panel (approve, edit or reject each action, rate the report).
4. **Evaluation** (`/evaluation`) and **Audit trail** (`/audit`): the five spec metrics, and the audit log with the chain check.

Finished cases are written to `data/demo/cases_seed.json`, which a fresh install loads on first start.

## Evaluation hooks

Each of the five spec metrics is computed by a script from the run trace and a labelled test set; none is typed into a report by hand. Pass marks are set in the requirements specification.

| Metric | Ground truth needed per alert | Computed from | Baseline to beat |
| --- | --- | --- | --- |
| Triage accuracy | TP / FP label | `triage` and final disposition vs label: precision, recall, F1 and confusion matrix, reported for TP, BTP and FP separately | Rules-only triage |
| Investigation completeness | Expected IOCs and log sources | Share of expected IOCs and sources that appear in the cited evidence | Single-agent LLM with the same tools |
| Report quality | None (human rated) | Blind rubric scores from 3+ raters on a sample of 30 reports; inter-rater agreement reported | Template-only reports |
| Time-to-report | None | Trace timestamps, ingestion to report, median and 95th percentile | Timed manual study (below) |
| False action rate | Set of acceptable actions | Share of proposed actions outside that set, plus any high-risk action on a benign alert | Rules-only playbook |

**Test set rules:** held out by scenario, wording not shared with training data, no label hints in alert metadata, balanced across categories, and frozen before the final tuning round.


**Ablations** follow from the design: run with and without the LLM, and with and without Threat-Intel. `scripts/eval_pipeline.py --mode deterministic|llm` covers the first; the others are not run.

## Implementation status

Status on 2026-12-02. The first column follows the component list of the original gap analysis.

| Component | Status | Where |
| --- | --- | --- |
| API, Pydantic models | Built | `backend/main.py`, `backend/models/`; REST under `/api/v1` |
| Triage agent | Built, evaluated | `backend/agents/triage_agent.py`, `backend/triage/`; rules + gradient-boosting model, no LLM; see [triage-agent.md](triage-agent.md) |
| Orchestration | Built, simpler than designed | `backend/orchestration/coordinator.py`: LangGraph with plan, routing, one window-widening loop and per-node timings. No parallel branches, no report-driven extra rounds, no time budget |
| Log-Correlation | Built | `backend/agents/correlation_agent.py` over `backend/telemetry/store.py`; time windows and coverage gaps. No entity pivot |
| Data layer | Partly built | Alert sets, ground truth and overlay as JSONL; telemetry is an in-memory replay. No normalised `events` table, no `make data` |
| Threat-Intel | Built | `backend/agents/threat_intel_agent.py`, `backend/intel/`; snapshot, cache and live lookups with per-provider limits |
| MITRE mapping | Built | Offline catalog of 706 techniques; evidence-backed mapping |
| Privacy guard | Built | `is_public_ip` in `backend/intel/providers.py`; IP check only |
| Report agent | Built | `backend/agents/report_agent.py` with the evidence and safety validator |
| Human review gate | Built | `backend/services/cases.py`: persistent cases, hash-chained audit, senior-role rule for high-risk actions. No typed host-name confirmation |
| Dashboard | Built | `dashboard/` (Next.js, replaced the Streamlit prototype) |
| Evaluation | Partly done | `scripts/eval_pipeline.py` on a held-out test split; full-data triage evaluation done ([fulldata.md](fulldata.md)); no human ratings yet |

Model fine-tuning (DistilBERT, small language models, Colab) was dropped on 2026-12-02: it was not viable on the available compute and no component depends on it. A trial of off-the-shelf small decision models as a second opinion on triage found no signal and was removed from the product; the evidence is in [decision-models.md](decision-models.md).

## Decisions

| Topic | Status | Choice |
| --- | --- | --- |
| LLM provider | Open, provider-neutral | The client speaks any OpenAI-compatible chat-completions endpoint, set by `LLM_API_KEY`, `LLM_API_URL`, `LLM_MODEL` and `LLM_RPM`. The team has not named a provider; the saved LLM runs used one rate-limited endpoint |
| LANL auth data | Decided | Real LANL red-team events for 104 alerts; the other authentication alerts are scripted and marked synthetic |
| Database | Decided | SQLite for cases and audit; an in-memory SQLite replay for telemetry |
| Dashboard | Decided | Next.js (the Streamlit prototype was replaced) |
| Scenario overlay | Partly done | The generator maps dataset entities into one fictional organisation and writes `overlay.jsonl`; the 12-20 cross-source scenarios of the design were not built |
| Investigation routing | Decided | By severity: Informational and Low get the light path with safeguards, medium and above get the full investigation; the confidence threshold is chosen on validation |
