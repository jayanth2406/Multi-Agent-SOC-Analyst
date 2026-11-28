# Multi-Agent SOC Analyst

## Abstract

The system takes a security alert, identifies the evidence it can retrieve, and produces a report for a human analyst. Four specialist roles handle triage, log correlation, threat intelligence, and reporting. A reviewer can approve, reject, or edit a proposal. SQLite records the decision and any simulated outcome. In a 24-case synthetic replay, the rules pipeline matched 27 labelled evidence records, reached the expected disposition on every case, and produced zero incorrect proposals on those cases.

## System

```mermaid
flowchart LR
    A[Alert] --> T[Triage]
    T -->|Entity or SHA-256| C[Log correlation]
    T -->|Behavior or IOC for enrichment| I[Threat intelligence]
    T -->|No usable investigation input| R[Report]
    C -->|Enrichment applicable| I
    C -->|Evidence ready| R
    I --> R
    R --> H[Analyst review]
    H --> S[Simulation audit]
```

- **Ingestion.** FastAPI accepts normalized alert JSON. The Streamlit dashboard provides demo alerts and an editor. Authentication, firewall, endpoint, and trusted change records can be loaded from JSONL into indexed SQLite. SQLite is the storage choice for this local demonstration.
- **Routing.** Triage supplies the classification and indicators. The coordinator checks whether those inputs support a telemetry query or enrichment. It records the stages that ran and the reasons for skipping others. Codex mode uses a separate structured turn for each selected role. The local application retrieves evidence and validates IDs. [Codex app server](https://learn.chatgpt.com/docs/app-server)
- **Attribution.** Queries are entity-scoped and time-bounded. A supplied SHA-256 must match the endpoint record. A named endpoint process can support containment when the host and process match a detection. Host-only evidence is recorded as context. Text-only IP pairs can retrieve flows without assuming traffic direction.
- **Authorization.** A recorded change can support closure when the ticket, source, destination, and window match the observed flow. A well-supported short authentication sequence can also support closure. Containment and closure proposals cite the records that support them.
- **Threat intelligence.** The local catalog maps behavior to seven candidate ATT&CK techniques. AbuseIPDB and VirusTotal adapters are opt-in. The measured replay used offline reputation and tests used provider fixtures. [MITRE ATT&CK](https://attack.mitre.org/)
- **Review.** The loopback dashboard records approval, rejection or a permitted edit. The decision and simulation outcome are transactional. An identical retry returns the same outcome. The reviewer identity is supplied by the demo operator.

## Evaluation

The [main evaluation suite](../data/evaluation_cases.json) contains 24 labelled synthetic cases with explicit expected classifications, dispositions, IOCs, evidence rows, and action targets. It includes same-host hash mismatches, time and direction distractors, blocked executions, missing and out-of-scope approvals, and alerts without queryable entities. The [demo suite](../data/demo_cases.json) contains four separate presentation cases. Each benchmark seeds a temporary database and maps the fixture's event labels to the resulting stored evidence IDs.

The runner scores IOC and source coverage alongside exact event retrieval. It checks the action type, target and supporting citations. Timing spans in-process investigation from triage through report generation and excludes human review. All 47 automated tests passed. The dashboard was exercised in a real browser against the loopback API, where an approved isolation produced a recorded simulated outcome.

| Run | Triage | Final disposition | Expected events found | Incorrect proposals | Mean report time |
|---|---:|---:|---:|---:|---:|
| Rules, full evaluation | 21/24 | 24/24 | 27/27 | 0/24 | 14.2 ms |
| Codex Luna, challenge subset | 7/8 | 8/8 | 7/7 | 0/8 | 25.1 s |
| Codex Terra, same challenge subset | 7/8 | 8/8 | 7/7 | 0/8 | 33.1 s |
| Codex Luna, demo suite | 4/4 | 4/4 | 9/9 | 0/4 | 24.4 s |

The rules run produced zero unrelated evidence records. Its three triage misses were approval claims that the rule classified as likely benign. All three remained inconclusive in the final report because the authorization evidence was absent or out of scope. On the eight-case subset, rules also got seven triage labels right. Luna and Terra missed different cases and reached all eight expected dispositions. The comparison is a single run per model on the selected cases.

The live runs used `gpt-5.6-luna` and `gpt-5.6-terra` through the ChatGPT-authenticated app server. The earlier explicit `gpt-6-luna` request returned `model_not_found` for the signed-in account. [Rules results](../benchmarks/benchmark_results.json) · [Luna challenge](../benchmarks/codex_luna_challenge.json) · [Terra challenge](../benchmarks/codex_terra_challenge.json) · [Luna demo](../benchmarks/codex_replay_results.json)

## Decision model

A pinned MiniLM-L3 encoder was fine-tuned on an RTX 4060 Laptop GPU through DirectML. Training, validation, and test reserve disjoint normalized description families. There were 489 training alerts, 364 for validation, and 347 for test. Validation selected the checkpoint and confidence calibration. The 347-alert task measures classification with synthetic evidence features and is separate from the 24-case end-to-end evaluation. [Training guide](../docs/decision-model.md) · [MiniLM paper](https://arxiv.org/abs/2002.10957)

| Classifier on 347 alerts | Accuracy | Macro-F1 | Coverage at 0.85 |
|---|---:|---:|---:|
| Deterministic rules | 68.6% | 0.638 | — |
| MiniLM with alert inputs | 81.3% | 0.570 | 21.3% |
| MiniLM with replay evidence | 82.1% | 0.575 | 17.9% |

The raw evidence-aware model classified all 62 ambiguous alerts as false positives. On the same holdout, an alert-only confidence gate with rules fallback matched rules alone. Rules are the demo default. The neural model is available as an advisory component with a visible confidence threshold. The training script reproduces the saved artifact, and the local weights are under `locals/models/system1-neural`. [GPU run results](../benchmarks/system1_gpu_results.json)

## Scope and remaining measurements

The replay covers controlled synthetic cases and the demonstrated deployment runs on loopback. Manual analyst timing, human ratings of report clarity and usefulness, and the resulting manual time-savings estimate remain open measurements. The benchmark already accepts actual observations and leaves these metrics empty until they are supplied. [Human benchmark protocol](../presentation/README.md#collect-the-human-benchmark)

ReAct describes language-model reasoning informed by external observations. The project uses that idea through local evidence retrieval, typed outputs and a review gate. NIST incident-response guidance places investigation and response in a broader risk-management workflow. This implementation covers triage, investigation and the analyst handoff. [ReAct](https://arxiv.org/abs/2210.03629) · [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

## Presentation

The [PowerPoint](../presentation/soc-analyst.pptx) includes presenter notes. The [recording](../presentation/soc-analyst-demo.webm) shows the investigation, approval, and audit views. The [presenter guide](../presentation/README.md) includes the live demo order and viva questions.
