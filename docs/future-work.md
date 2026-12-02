# Future work and ideas (not built)

Ideas we explored or discussed. None of this is part of the current deliverable.

## 1. Live application + attack lab (purple-team demo)
Deploy an intentionally vulnerable shop (for example OWASP Juice Shop) behind nginx with ModSecurity in an isolated lab; turn WAF and web-log events into alerts
in our format; attack it with open tools (ZAP, sqlmap, nuclei) or an LLM pentest agent; measure time to detect, time to triage and false blocks; let an approved
`block_ip` act on the lab firewall only.
- Needs: new web-alert rules and inventory entries; labelled web alerts (attack windows give labels for free) because the current triage model was trained on flow/auth/EDR alerts;
  grouping alerts into incidents, because a provider rate limit of about 10 requests per minute allows only a few investigations per minute.
- Rules: only a lab you own; never third-party hosts; check the LLM provider's terms for attack-style prompts.
- LLM attack agents: ARTEX's README describes an LLM multi-agent pentest system (Go backend, Next.js UI) but it is a fork of an upstream that the README says is unreachable, so its provenance
  is unverified; run any such tool isolated, review it first and give it no real keys. PentestGPT/HackSynth/AutoPenBench-style agents or plain ZAP/sqlmap are safer starting points.
- Effort: minimal demo about 4-6 hours, measured version 1-2 days.

## 2. Case memory with embeddings (RAG) for the reports
Idea: retrieve similar past cases (with the analyst's decision) and give them to the report LLM as examples.
Assessment: the missed threats are single events that look ordinary, and the decision-model trial (a negative result, see [decision-models.md](decision-models.md)) showed alert text carries almost no signal (AUC about 0.5), so embeddings of alert text will not fix recall.
It can help consistency of reports and a feedback loop from analyst approvals and rejections. Cheap test before building: a k-nearest-neighbour baseline on embeddings; if it is at chance, retrieval cannot help.
Better recall levers: neighbour and window features (repeat-source counts, entity history), incident context (dataset v2), and a lower dismiss cutoff with a safety margin.

## 3. PostgreSQL (for example Neon)
The spec lists PostgreSQL/Elasticsearch as options. SQLite is enough for one analyst. Postgres adds an external dependency, credentials and latency for little demo value.
If wanted: move cases, audit and the telemetry event table behind a `DATABASE_URL`, keep SQLite for tests (about half a day).

## 4. Threat intelligence on alerts with real public addresses
Feed lookups are built (snapshot, cache, live; see the README). The remaining gap is data: the alert set's external IPs are documentation addresses (RFC 5737) with no real reputation, so feeds return nothing useful for them. Alerts that carry real public addresses (dataset v2 or the lab) would exercise the enrichment path end to end. A key is only needed for live calls: `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY`.

## 5. Tried and dropped
Small System-1 decision models as an advisory second opinion on triage: no signal (AUC about 0.5), removed; see [decision-models.md](decision-models.md). A tuned prompt, a fine-tuned model or a 27B model were not tried.

## 6. Not planned
Model fine-tuning (Colab or otherwise), real response actions, multi-user authentication.
