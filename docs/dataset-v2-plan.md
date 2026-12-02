# Dataset v2 plan (5-10k alerts, realistic, with incident chains)

Status: **plan only** (2026-12-02). Not built: the event stream, incident chains, noise, realistic prevalence and the extended ground truth. Done so far: the LANL download (step 0) and a larger set of the same kind as the PoC set, `data/poc_alerts_large` (6,537 alerts, 57% threats, single events, constructed negatives), made with the existing generator at `--scale 7`. That set answers the size goal only; see [poc-alert-set.md](poc-alert-set.md).
Why: the PoC set (995 alerts, 60% threats, single events, constructed negatives) cannot test correlation, noise suppression or realistic precision, and neither can the large set.

## Goals and how each is tested

| Goal | What changes in the data | How we measure it |
| --- | --- | --- |
| 5-10k alerts | rebuild with new seeds, more rows from the same public files, more templates | rule/model sanity vs PoC; per-split counts |
| **Realistic prevalence** | test split at about 3% real threats, 7% approved activity, 90% false/noise (train can be re-balanced, test must not be) | precision at that prevalence, alerts per analyst-day, PR curve |
| **Noise that must be ignored** | benign bursts (patch window, backups, scanners, load tests), flapping/duplicate alerts, service-account failures, missing fields, out-of-order times | noise-suppression rate, false-escalation rate |
| **Multi-event incident chains with labelled related events** | kill-chain templates of 3-12 events over hours across network/auth/endpoint; ground truth lists `incident_id` and `related_evidence` | incident-level recall, chain-reconstruction F1, did triage escalate at least one alert of every chain |
| **Real auth data (LANL)** | real authentication events plus the red-team ground truth as true lateral-movement chains | chain recall on real compromise logons |
| **Mordor/OTRF or BOTSv3** | technique-labelled Windows/endpoint logs as realistic C3/C5 chains and hard negatives | per-technique recall |
| **Hard cases** | low-and-slow brute force, living-off-the-land commands, admin look-alikes, attacker inside a maintenance window, paraphrased wording | recall on the hard slice reported separately |

## Design changes (the important part)
1. **Separate events from alerts.** Today every alert is also the only event. v2 keeps an *event stream* (background + attack events) and derives alerts by detection rules over it. Correlation then has real neighbours to find, and "related events" has a ground truth.
2. **Ground truth additions:** `incident_id`, `chain_role` (first, pivot, impact), `related_evidence` (event ids), `is_noise`, `hard_case_tag`.
3. **Splits by incident and by day** (temporal), never by random alert, so a chain cannot straddle splits.
4. **Leakage checker extended:** no field present only for threats; chain templates split-disjoint; background noise generated from the same process for every label.
5. **LLM only for wording.** Paraphrase alert descriptions in batches (about 50 per call; at the key's 10 requests/min that is roughly 10 minutes for 5k), then run the leakage checker. Labels never come from the LLM.

## Sources and what to verify first
| Source | Use | Status |
| --- | --- | --- |
| LANL 2015 (CC0) | real auth chains | **downloaded**: `redteam.txt.gz` (749 compromise events) and the first 4 days of `auth.txt` on the sandbox (`/data/soc/raw/lanl/`), via the Hugging Face mirror `Taqui/lanl-cyber-datasets` (claims byte-identical copies; LANL's own download is request-based) |
| CICIDS2017, UNSW-NB15, BETH | network/endpoint attacks and benign background | already used; re-fetch with `scripts/fetch_raw_datasets.py` |
| OTRF Security-Datasets (Mordor) | technique-labelled endpoint logs | **check licence and sizes before use** |
| Splunk BOTSv3 | multi-source scenarios | **check licence and size**; likely optional |

## Steps and honest estimates
0. LANL fetched (done).
1. Event-stream + detection refactor of `build_poc_alerts.py`: about 1 day.
2. LANL builder (auth chains from red-team events plus matched benign windows): about half a day.
3. Chain templates and ground-truth fields: about 1 day.
4. Noise and hard-case generators, prevalence control: about half a day.
5. Extended checker, rebuild on the sandbox, retrain the triage model, re-run all evaluations, add chain metrics to the dashboard: about 1 day.
Minimum useful slice (about 6-8 hours): scale to 5k, realistic prevalence, noise, LANL chains; defer Mordor/BOTS and the LLM paraphrase.

## Risks
- Changing the data invalidates the PoC numbers; keep v1 frozen next to v2 and report both.
- Synthetic chains can leak through templates; the split-disjoint templates and checker mitigate, not eliminate.
- LANL names are anonymised; mapping to the fictional organisation needs the overlay (already how the PoC works).
- Disk: the sandbox has about 12 GB free; raw files must be fetched and deleted in turn.

## What I need from you
- Go-ahead on the minimum slice vs the full plan.
- Confirm licence acceptance for OTRF/BOTS before I download them.
