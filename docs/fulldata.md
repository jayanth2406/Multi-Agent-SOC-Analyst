# Full-data evaluation

This runs the deterministic triage agent over every alert in four public security datasets, not just the small
proof-of-concept set. It answers one question: how well does triage separate real threats from benign activity on
data it was not tuned on?

**What it is not:** it is triage only. No LLM is called, so no investigation, correlation, threat-intel or report
step runs. Metrics describe the triage decision, nothing more.

## The datasets

| Dataset | What it is | Download size |
| --- | --- | --- |
| CICIDS2017 | Labelled network flows (benign and several attack classes) | ~0.9 GB |
| UNSW-NB15 | Labelled network flows with attack categories | ~0.25 GB |
| BETH | Labelled Linux host events (process, file and login activity), with suspicious and benign rows | ~0.3 GB |
| LANL 2015 | Enterprise authentication, network flow and DNS events with a red-team label | ~4.5 GB in total: a bounded slice (red-team labels, an authentication prefix of ~2.5 GB, flows ~1.1 GB, DNS ~0.2 GB) |

Total download is about 8.5 GB. Plan for about **20 GB of free disk** (downloads plus the working copies and the
results database).

The LANL data is large, so the run uses a **prefix slice** of the authentication log, not the whole file. The
results therefore cover that slice only.

## How alerts are built

Each dataset is a table of rows or events, not a stream of alerts. The adapters in `scripts/fulldata/adapters/`
turn each row (or group of related events) into one alert in the shape the triage agent already reads. Each alert
keeps the dataset's own label as its ground truth. The exact field mapping for each dataset is in its adapter.

## Splits

Every dataset is run as train, validation and test splits (see `scripts/fulldata/` for how they are cut). Use the
test split for the numbers you quote; the others are there for development.

## Metrics

- **Positive = threat.** An alert whose ground truth is a threat (attack, malicious or red-team activity) is a positive.
- **Confusion matrix:** true positives, false positives, true negatives, false negatives, per dataset and split.
- **Precision, recall, F1, accuracy** are computed from that matrix.
- Results are per dataset, so a weak dataset cannot hide behind a strong one.

## How to run

The commands below use Docker, because it needs no Python setup. Downloads are sequential and resumable: if a run
stops, run it again and finished files are skipped.

Run everything, one dataset after another:

```bash
docker compose --profile fulldata run --rm fulldata
```

Run one dataset (`cicids2017`, `unsw_nb15`, `beth` or `lanl`):

```bash
docker compose --profile fulldata run --rm -e DATASETS=beth fulldata
```

The same thing written out by hand, without the environment variable:

```bash
docker compose --profile fulldata run --rm fulldata sh -c "python -m scripts.fulldata.fetch beth --raw-dir /data/raw && python -m scripts.fulldata.run_eval beth --raw-dir /data/raw --out results/fulldata.sqlite"
```

Without Docker (needs [uv](https://docs.astral.sh/uv/) and about 20 GB free):

```bash
uv sync --extra fulldata
uv run python -m scripts.fulldata.fetch all --raw-dir ./data/raw
uv run python -m scripts.fulldata.run_eval all --raw-dir ./data/raw --out results/fulldata.sqlite
```

Downloads are kept in the Docker volume `fulldata-raw` (or `./data/raw` when run without Docker). Delete the volume
with `docker volume rm multi-agent-soc-analyst_fulldata-raw` to free the space once you are done.

## Where results go

Results are written to **`results/fulldata.sqlite`** in the repository. Docker mounts `./results` into the container,
so the file appears on your machine straight away.

To look at it:

```bash
sqlite3 results/fulldata.sqlite ".tables"          # list tables
sqlite3 -header -column results/fulldata.sqlite "SELECT * FROM ..."   # query a table named in .tables
```

Any SQLite browser (for example DB Browser for SQLite) also opens the file.

## Results

<!-- FULLDATA_TABLE -->
Threat = a true positive in the dataset; negative = false positive or benign true positive. A threat counts as predicted when Triage
does not close the alert as benign. Train rows are in-sample. The dismiss cutoff is chosen on validation only; test was never tuned on.

| Dataset | Split | Alerts | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | MCC |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| UNSW-NB15 | train | 1,368,240 | 66,200 | 10,861 | 1,291,171 | 8 | 0.992 | 0.859 | 1.000 | 0.924 | 0.923 |
| UNSW-NB15 | val | 455,890 | 100,007 | 6,913 | 348,955 | 15 | 0.985 | 0.935 | 1.000 | 0.967 | 0.958 |
| UNSW-NB15 | test | 455,960 | 86,496 | 9,973 | 359,465 | 26 | 0.978 | 0.897 | 1.000 | 0.945 | 0.934 |
| CICIDS2017 | train | 1,668,530 | 266,507 | 1,402,023 | 0 | 0 | 0.160 | 0.160 | 1.000 | 0.275 | 0.000 |
| CICIDS2017 | val | 458,968 | 2,216 | 456,752 | 0 | 0 | 0.005 | 0.005 | 1.000 | 0.010 | 0.000 |
| CICIDS2017 | test | 703,245 | 288,923 | 414,322 | 0 | 0 | 0.411 | 0.411 | 1.000 | 0.582 | 0.000 |
| BETH (original split) | train | 763,144 | 0 | 763,144 | 0 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| BETH (original split) | val | 188,967 | 0 | 188,967 | 0 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| BETH (original split) | test | 188,967 | 158,432 | 30,535 | 0 | 0 | 0.838 | 0.838 | 1.000 | 0.912 | 0.000 |
| BETH (stratified split) | train | 684,647 | 94,344 | 664 | 588,924 | 715 | 0.998 | 0.993 | 0.992 | 0.993 | 0.992 |
| BETH (stratified split) | val | 228,216 | 31,408 | 233 | 196,296 | 279 | 0.998 | 0.993 | 0.991 | 0.992 | 0.991 |
| BETH (stratified split) | test | 228,215 | 31,421 | 237 | 196,292 | 265 | 0.998 | 0.993 | 0.992 | 0.992 | 0.991 |
| LANL 2015 (auth prefix) | train | 19,429 | 202 | 6,127 | 13,100 | 0 | 0.685 | 0.032 | 1.000 | 0.062 | 0.147 |
| LANL 2015 (auth prefix) | val | 1,903 | 57 | 911 | 934 | 1 | 0.521 | 0.059 | 0.983 | 0.111 | 0.168 |
| LANL 2015 (auth prefix) | test | 10,124 | 50 | 2,427 | 7,625 | 22 | 0.758 | 0.020 | 0.694 | 0.039 | 0.089 |
| LANL 2015 (shipped model, no LANL training) | train | 19,429 | 202 | 19,227 | 0 | 0 | 0.010 | 0.010 | 1.000 | 0.021 | 0.000 |
| LANL 2015 (shipped model, no LANL training) | val | 1,903 | 58 | 1,845 | 0 | 0 | 0.030 | 0.030 | 1.000 | 0.059 | 0.000 |
| LANL 2015 (shipped model, no LANL training) | test | 10,124 | 72 | 10,052 | 0 | 0 | 0.007 | 0.007 | 1.000 | 0.014 | 0.000 |

How to read these:

- **UNSW-NB15** (chronological 60/20/20 split) generalises well: test recall 1.000, precision 0.897.
- **CICIDS2017** (Mon-Wed train, Thu validation, Fri test): the dismiss cutoff could not reach 0.95 recall on Thursday, so the agent never closes an alert and flags every flow. The model alone (no cutoff) on Friday has recall 0.31 and precision 0.97: it misses attack families it never saw in training.
- **BETH (original split)** is not a valid result. The training and validation files contain no attack events, so no threat class is learned.
- **BETH (stratified split)** pools all files and re-splits 60/20/20 on the label. It is a random row split, so events from the same host and process appear in every split; treat the near-perfect scores as optimistic.
- **LANL 2015** is a 2.3 GB prefix (about 19 days) with our own 10-minute alert aggregation. Negatives are thinned, so about 1% of alerts are threats; real prevalence is far lower and precision here does not carry over to a deployment. The shipped model, never trained on LANL, flags everything.


## Limitations

- **Triage only.** No LLM, no correlation, no threat intel, no report. These numbers say nothing about the full investigation.
- **LANL is a slice.** It uses a ~2.5 GB prefix of the authentication data, so it is not the whole 2015 dataset.
- **Alerts are constructed.** Each alert is one row or a group of events from a public dataset, not a real SOC alert.
  Real alerts carry more context than these do.
- **Public datasets age.** They reflect the traffic and attacks of their years, not today's.
- **Labels are the dataset's.** Where a dataset's labels are wrong or coarse, the metrics inherit that.
