# Presenting the Multi-Agent SOC Analyst

Open [the PowerPoint](soc-analyst.pptx) in presenter mode. The speaker notes cover a six-minute walkthrough. Keep the [demo recording](soc-analyst-demo.webm) available for playback.

## Rehearse the demo

From the repository root, use the [README setup](../README.md#run-on-windows) to start the API and dashboard. For an internet-independent rehearsal, use the default rules mode. To show live Codex, set `TRIAGE_MODE=llm` and `CODEX_MODEL=gpt-5.6-luna` in the API terminal before starting it. The live runs use the ChatGPT account, and the mode and model are shown in the investigation report.

1. Load **DEMO-MALWARE** and run it. Point out the three matched telemetry sources and the endpoint record that supports the simulated isolation proposal.
2. Open **Review queue** and approve the proposal as the demo reviewer. Show the resulting **Audit history** entry. Rejection and revision are also available.
3. Load **DEMO-UNKNOWN**. It remains inconclusive. Show why correlation and enrichment were skipped when the alert had no usable investigation inputs.
4. If there is time, use **DEMO-CHANGE**. The matched network flow and scoped change authorization support a closure proposal. Mention that an unverified ticket never supplied that support in the evaluation.

## Talking points for questions

| Question | Answer |
|---|---|
| What makes this multi-agent? | Triage, correlation, intelligence, and reporting have distinct inputs and outputs. The coordinator invokes applicable specialist stages. Codex mode uses separate structured turns. |
| How do you constrain model claims? | Local queries determine which rows and IOC lookups exist. Codex can interpret these results. The application validates cited IDs, chooses the action and requires review before simulation. |
| How did you fix the false isolation case? | A supplied SHA-256 must match the endpoint record. An isolated same-host detection for a different file stays outside the case timeline. Host-only context gives insufficient support for containment. |
| Why use rules by default? | Rules are reproducible and fast. On the grouped holdout they classified the ambiguous cases better. The optional fine-tuned model abstains below its confidence threshold. |
| What can you claim from the benchmark? | The report establishes behavior on labelled synthetic cases and documents limits. Manual speedup and human report quality require the analyst study below. |

## Collect the human benchmark

Use the [24 labelled cases](../data/evaluation_cases.json). For each given case, give the analyst the alert and telemetry only. Retain the expected labels for scoring. Start a timer when the analyst receives the evidence and stop it when they submit a report with a disposition, timeline, and proposed next step. Ask a reviewer to score anonymized reports. Vary case order where practical and record who measured what in your study notes.

| Score | Clarity | Usefulness |
|---|---|---|
| 1 | Disposition or timeline is missing or misleading | No actionable next step and no supporting evidence |
| 3 | The disposition is clear with some missing context | Action is plausible with partial support or asset context |
| 5 | Disposition, timeline, and uncertainty are clear | Action and target are specific and supported by the evidence |

Pass the actual observations as a JSON array. Use the keys `alert_id`, `manual_seconds`, `clarity`, and `usefulness` for each case. Use one observation per alert and integer ratings from 1 to 5.

```powershell
.venv/Scripts/python.exe -m scripts.benchmark_runner --analyst-measurements locals/analyst-measurements.json
```

Record the sample size, the measured timings and ratings, and the mode evaluated in the [project report](../reports/project-verification.md). The shipped study has zero human observations.
