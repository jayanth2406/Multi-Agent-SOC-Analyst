# Week 4 — Investigation routing and log correlation

We connected triage to an investigation coordinator in LangGraph. A low-risk alert that triage dismisses can get a short closure proposal. A threat, an unclear alert or an alert with a safeguard gets the full investigation. Both paths produce a report for review.

For the full path, the correlation agent searches network, authentication and endpoint records by IP address, host, account or process. The current telemetry store replays normalised alerts in SQLite. It assigns an evidence ID to each event and returns matches in time order. The coordinator starts with a six-hour window on either side of most alerts and uses 24 hours for credential and account cases. If it finds only the trigger, it widens the window once. The optional language model can call the query tool. Without that model, predefined searches gather the evidence. Events that share an entity and time window are leads for the analyst to inspect.

[Architecture](../docs/system-architecture.md) · [Coordinator](../backend/orchestration/coordinator.py) · [Telemetry store](../backend/telemetry/store.py)
