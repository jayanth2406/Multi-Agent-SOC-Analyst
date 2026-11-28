# Multi-Agent SOC Analyst

A local SOC analyst for investigating alerts, matching telemetry, enriching indicators, and sending evidence-linked response proposals to a human reviewer. Review decisions and simulated outcomes are recorded in SQLite.

For the presentation, open the [slides](presentation/soc-analyst.pptx), [demo recording](presentation/soc-analyst-demo.webm), and [presenter guide](presentation/README.md). The [project report](reports/project-verification.md) contains the methods, results, and evaluation limits.

## Run on Windows

From the repository root with Python 3.12 and uv:

```powershell
uv venv --python 3.12 .venv
uv pip install --python .venv/Scripts/python.exe -r requirements.txt
.venv/Scripts/python.exe -m scripts.seed_demo_telemetry
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
.venv/Scripts/python.exe -m streamlit run ui/app.py --server.address 127.0.0.1
```

Open [the dashboard](http://127.0.0.1:8501) and investigate `DEMO-MALWARE`. The [API documentation](http://127.0.0.1:8000/docs) lists the endpoints for sending alerts and recording reviews. To submit your own alert through the dashboard, select **Paste alert JSON**. The demo identity field records the reviewer's supplied name. Keep the API and UI on loopback.

## Run through Codex

Ensure `codex login status` reports a ChatGPT login. The API uses the installed Codex app server over stdio. Each selected specialist gets an ephemeral structured-output turn. An unavailable configured model or failed required turn returns a service-unavailable response. Use the verified Luna model ID:

```powershell
$env:TRIAGE_MODE = 'llm'
$env:CODEX_MODEL = 'gpt-5.6-luna'
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Set `CODEX_MODEL=gpt-6-luna` in a Codex session with that model available. The API includes the model ID used by each stage in `agent_models`. The app server uses the ChatGPT login. Alert and evidence excerpts passed to `llm` and `hybrid` mode are sent to Codex. Use synthetic or approved telemetry for those modes. [Codex app-server documentation](https://learn.chatgpt.com/docs/app-server)

| Mode | Triage | Remaining stages |
|---|---|---|
| `rules` | Deterministic rules | Local correlation, enrichment, and report policy |
| `llm` | Codex | Codex assesses results from local tools and writes the report narrative |
| `system1` | Local classifier with a rules fallback below the confidence threshold | Local pipeline with an evidence-aware assessment when the neural model is selected |
| `hybrid` | Local classifier above threshold, Codex otherwise | Same Codex stages as `llm`, with the optional local evidence-aware assessment |

## Evidence and review

Triage directs the graph to correlation, threat intelligence, or report generation based on the available entities, indicator types, and alert classification. Reports record which agents ran and why others were skipped. Correlation queries indexed SQLite tables in a configurable window of 30 minutes on either side of the alert. Endpoint containment requires an exact SHA-256 match or a matched host and process for an endpoint alert. A change ticket must match an imported authorization and an observed flow within its valid window. Reports cite the stored rows behind proposals. Repeating an identical review decision returns the original simulation record.

`python -m scripts.seed_demo_telemetry` loads nine synthetic evidence records for four demo scenarios. For other data, import normalized logs and trusted change records from JSONL with explicit provenance:

```powershell
.venv/Scripts/python.exe -m scripts.import_telemetry auth path/to/events.jsonl --source 'my-siem-auth'
.venv/Scripts/python.exe -m scripts.import_telemetry network path/to/flows.jsonl --source 'my-firewall'
.venv/Scripts/python.exe -m scripts.import_telemetry endpoint path/to/edr.jsonl --source 'my-edr'
.venv/Scripts/python.exe -m scripts.import_telemetry change path/to/approved-changes.jsonl --source 'my-change-register'
```

Required fields and formats are defined in [the importer](scripts/import_telemetry.py). A change row uses `ticket`, `src_ip`, `dst_ip`, `timestamp` (start), and `valid_until`. Import changes from the team's trusted approval register. An invalid row rolls back its import. Reimporting the same file for the same named source skips it.

Offline public IOC reputation is unknown. Set `THREAT_INTEL_LIVE=true` and provide an AbuseIPDB or VirusTotal credential to use that feed. Public requests contain only the selected public IP or file digest. The bundled ATT&CK subset supports local behavior mapping.

## Train and evaluate

[Decision model guide](docs/decision-model.md) covers local GPU installation, the grouped data split, confidence calibration, and runtime configuration. To run the 24-case investigation benchmark and automated checks:

```powershell
.venv/Scripts/python.exe -m scripts.benchmark_runner
.venv/Scripts/python.exe -m pytest -q
```

The benchmark records triage precision and recall, IOC and source coverage, event-level retrieval, time to report, and proposal errors. Run `--suite demo` for the four presentation cases or repeat `--case ALERT_ID` to select a subset. The [presenter guide](presentation/README.md) includes the human benchmark protocol and input format.

See the [project specification](docs/project-specification.md) for the original requirements.
