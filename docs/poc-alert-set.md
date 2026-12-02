# Proof-of-concept alert set

The Triage agent is trained and scored on labelled alert sets built by `scripts/build_poc_alerts.py` from public datasets. The Semester 7 proof of concept used a set of 995 alerts (`data/poc_alerts`, frozen). The default set since 2026-12-02 is the 6,537-alert large set (`data/poc_alerts_large`, see the last section). This page explains how to build them, what is in them, and every labelling assumption the generator makes, so reviewers can challenge them. Sections up to "Known follow-ups" describe the 995-alert build; the large set uses the same generator with `--scale 7`.

It implements requirements DR-4 to DR-8 in [the requirements specification](requirements-specification.md).

## Building it

1. Download the official dataset files and place them under `data/raw/` (this folder is git-ignored):

   ```
   data/raw/unsw_nb15/*.csv          UNSW-NB15 training/testing-set CSVs (with header row)
   data/raw/cicids2017/*.csv         CICIDS2017 CSVs (MachineLearningCVE or GeneratedLabelledFlows)
   data/raw/beth/*.csv               BETH labelled_*_data.csv files
   data/raw/lanl/redteam.txt.gz      optional: LANL red-team events
   ```

   `scripts/fetch_raw_datasets.py` downloads the UNSW-NB15 and BETH copies from Hugging Face (needs `uv sync --extra data`). The CICIDS2017 and LANL files are placed by hand; the large set used the Hugging Face copy `c01dsnap/CIC-IDS2017`.

2. Build and check:

   ```
   uv run python scripts/build_poc_alerts.py
   uv run python scripts/check_poc_alerts.py data/poc_alerts
   ```

The build is deterministic for a given seed (`--seed`, default 2026) and records the SHA-256 of every input file in `manifest.json`.

## What comes out

| File | Who reads it | Contents |
| --- | --- | --- |
| `alerts_{train,val,test}.jsonl` | The agents | One alert per line. No labels, no dataset names, no provenance. |
| `ground_truth_{train,val,test}.jsonl` | Evaluation only | The answer key per `alert_id`: category, disposition, stage, asset tier, modifiers, final severity, investigation depth, expected IOCs, expected log sources, acceptable actions, provenance. |
| `overlay.jsonl` | Audit | Every dataset value that was mapped into the fictional organisation: original IPs, hosts, users and times, and what they became. |
| `manifest.json` | Audit | Seed, input checksums, counts per split, category and disposition, and any warnings. |

## Composition (995 alerts)

| Disposition | Alerts | Where they come from |
| --- | --- | --- |
| TP | 595 | 85 per attack category C1–C7, from rows the datasets label as attacks |
| BTP | 220 | 110 B1 (authorised activity: approved scans, load tests, backups, admin maintenance, patching, helpdesk support, an announced penetration test) and 110 B2 (user error: password typos, forgotten-password lockouts, remote VPN typos, mistyped URLs) |
| FP | 180 | Deliberately loose detection rules run over rows the datasets label benign, matched to look like their TP counterparts |

Splits are roughly 60 / 20 / 20 (about 600 / 200 / 200), made separately for each (category, disposition) pair so every split has every category. The designed total is 995 (595 + 220 + 180). If a source pool runs short, the build prints a warning and the total drops.

## How leakage is prevented

- **Separate answer key.** Alerts carry no label-like field; the checker fails the build if one appears (DR-7).
- **Rules shared across dispositions.** Every detection rule produces TP alerts and BTP or FP alerts, so a rule name never gives away the answer. The checker enforces this.
- **No field gives the answer away.** Within each rule, the checker fails the build if any field is present only for TP or only for non-TP alerts.
- **Wording per split.** Each rule has ten description templates; train uses six, validation two, test two. No description or wording skeleton appears in two splits (DR-6).
- **Source groups stay in one split.** Rows from one source session (for UNSW-NB15, one attacker/victim pair within one minute; for CICIDS2017 files without IPs, a block of 20 consecutive rows) are used by only one builder, so they cannot appear in both train and test.
- **FP alerts look like TP alerts.** Each FP pool is narrowed to benign rows from the same dataset, with the same service and the same presence of a port as its TP counterpart, so which fields are filled in cannot reveal the label. The checker also fails a build if, within a rule, TP and other alerts never share a `service`, `protocol` or `source_system` value.
- **Same IP ranges for every label.** External IPs come from the IETF documentation ranges (RFC 5737) for TP, BTP and FP alike, and about a quarter of inbound TP and FP alerts come from internal hosts. No IP range correlates with the label, and an external source is a clue, not an answer: on the test build about a quarter of external-source alerts were not threats (remote-user VPN typos, the announced penetration test, the offsite backup, and FPs).
- **Real behaviour for benign activity.** Approved scans and load tests reuse real attack-behaviour rows, re-attributed to the approved scanner or test host through the overlay. The only difference from a TP scan is the context the inventory provides, which is exactly what triage must learn to check.

## Labelling assumptions

These are judgement calls. Each is applied the same way to every alert, but the team should review them.

1. **Stage from network data alone.** A flow record cannot show whether an exploit worked, so network C4 alerts are stage 1 (attempt). The exceptions are CICIDS Heartbleed, stage 2 (memory contents were returned), and Infiltration, stage 3 (the dataset labels a successful infiltration).
2. **Malware is stage 3.** BETH `evil` rows and UNSW Backdoor and Worms flows mean code is already running. Worms also set the spread modifier.
3. **Bot traffic is stage 4.** CICIDS Bot rows are command-and-control traffic from an infected host.
4. **DoS is stage 2.** The flood is happening; whether the service went down is not in the data.
5. **Modifiers.** Spread applies only from stage 2 up, to lateral-movement alerts (3–6 hosts reached) and worms. Ongoing is always false, because no dataset says whether activity continued.
6. **FP category.** An FP alert keeps the category its rule claimed (for example C1 for a port-scan rule), with disposition FP, stage 0 and severity Informational.
7. **U0 is never an answer.** U0 is something triage may output when unsure, not a ground-truth category.
8. **Acceptable actions.** Non-threats accept only `close_benign`. Threats always accept `escalate_tier2`, plus `block_ip` for an external source (or destination, for C6), credential actions for C2 and C3, and `isolate_host` from stage 3 unless the host is on the critical-asset list.
9. **Synthetic alerts.** All authentication alerts are scripted (about 24% of the set) unless a LANL red-team file is supplied, in which case 55 of the C3 alerts come from it. Both TP and BTP authentication alerts are scripted the same way, so being synthetic does not correlate with the label. The answer key marks each one `is_synthetic`.

## Known follow-ups

- **Requirements fix (done).** The requirements once listed `close_benign` as a default action for Low alerts. Low alerts are always real threats (stage 1 attempts), so the requirements now say `escalate_tier2`, or `block_ip` for a confirmed-malicious external source. The answer key never accepted `close_benign` for a threat.
- **Privacy guard (built).** The privacy guard drops reserved IP ranges before any external lookup, and the documentation ranges used here are reserved. Alerts in this set therefore get `no_public_reputation` from the threat-intel step, not a feed verdict. The replay snapshot holds real public IOCs from OTX and VirusTotal instead.
- **Asset inventory.** `data/poc/asset_inventory.yaml` is a minimal draft (19 hosts, 13 accounts, 7 approved activities) so severity can be scored. It has not grown into the full inventory listed under "To be done" in the requirements.

## Testing without the real data

`tests/fixtures/make_raw_fixture.py` writes a few thousand made-up rows in the real column formats, plus a marker file. The generator refuses to write fixture-based output to `data/poc_alerts`, and the manifest and checker both flag it. `tests/test_poc_alerts.py` builds from the fixture, runs every check, confirms the build is deterministic and tests the rubric against the five worked examples in the requirements.

## Large set: `data/poc_alerts_large` (the default since 2026-12-02)

Built by the same generator from the same raw files with `--scale 7` (every builder's target count x7) and the LANL red-team file present.
For scale > 1 the false-positive pools are widened (a larger share of the "looks like an attack" benign rows, more rows per source group), so false positives
grow with the rest instead of running dry. The original 995-alert set (`data/poc_alerts`, `models/triage_poc.joblib`) is kept unchanged as the frozen Semester-7 PoC.

```
uv run python scripts/build_poc_alerts.py --scale 7 --out data/poc_alerts_large     # needs the raw files, see "Building it"
uv run python scripts/check_poc_alerts.py data/poc_alerts_large                      # leakage checks: all passed
uv run python scripts/triage_experiment.py --split val                               # choices on validation (defaults point at the large set)
uv run python scripts/triage_experiment.py --split test                              # once
```

| | Original PoC | Large set |
| --- | --- | --- |
| Alerts (train / val / test) | 995 (597 / 202 / 196) | **6,537 (3,925 / 1,304 / 1,308)** |
| Threats / approved / false positives | 595 / 220 / 180 (60% / 22% / 18%) | 3,737 / 1,540 / 1,260 (57% / 24% / 19%) |
| Real LANL alerts | 0 | 104 (from the real red-team compromise events) |
| Synthetic (scripted auth) | 24% | 20% |
| Source of rows | UNSW-NB15, CICIDS2017, BETH | same, plus LANL; CICIDS2017 from the Hugging Face copy `c01dsnap/CIC-IDS2017` (same file names) |

Two source pools are still small and cap the set: `tp_remote` (104 real LANL-derived rows of 385 wanted) and `tp_edr` (238 BETH rows of 385 wanted).
Prevalence is still unrealistic (57% threats); a realistic mix is dataset v2 ([dataset-v2-plan.md](dataset-v2-plan.md)).

### Results (test split scored once; thresholds chosen on validation)

| Hybrid Triage agent | Original (196 test alerts) | Large (1,308 test alerts) |
| --- | --- | --- |
| Threat recall (target 0.95) | 0.915 (0.86-0.96) | **0.967 (0.954-0.979)** |
| Threat precision (target 0.80) | 0.955 | **0.990 (0.983-0.996)** |
| Disposition macro F1 | 0.91 | 0.970 |
| False-positive recall | 0.86 | 0.964 |
| Category accuracy | 1.00 | 0.994 |
| Rules only: precision / recall | 0.74 / 1.00 | 0.72 / 0.99 |
| Full pipeline (deterministic agents): incorrect / unsafe actions | 5.3% / 3.1% | **1.7% / 1.2%** |
| Full pipeline: time to report (median) | 0.02 s | 0.05 s |

More training data (3,925 vs 597 alerts) is the main reason; the test split is 6.7x larger, so the intervals are much tighter. The rules-only baseline stays far behind on precision (0.72).
Raw files: `results/large/`, `results/pipeline_eval_large.json`.
