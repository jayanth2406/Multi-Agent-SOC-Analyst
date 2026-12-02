"""Train the project's triage model per dataset and score EVERY alert of train / val / test.

    python -m scripts.fulldata.run_eval <cicids2017|unsw_nb15|beth|all> --raw-dir DIR --out results/fulldata.sqlite
                                        [--max-train 300000] [--model-dir DIR] [--max-rows N]

Per dataset:
  1. pass 1 over train+val: stratified capped samples (train <= --max-train for fitting, val <= --max-calib to
     choose the dismiss cutoff exactly as scripts/triage_experiment.py does: lowest cutoff keeping threat recall
     >= 0.95 on val). Test is not touched in pass 1.
  2. fit backend.triage.model.TriageModel (rules + HistGradientBoosting). FullTriageModel only differs in how the
     training matrix is built (rare categorical values/command tokens are pruned and the matrix is float32) so
     high-cardinality ports/commands fit in memory; decisions use the unchanged TriageModel.decide.
  3. pass 2 over all rows: batch scoring (model.scores + decide + route_one = what TriageAgent.triage does,
     minus the stateful repeat-source safeguard, which only changes routing depth) and confusion matrices.
Metric definition (same as scripts/triage_experiment.py): threat = truth TP; a prediction is 'threat' unless
triage closes it as benign (TP or needs_investigation); negative = FP + BTP.
The train split is scored in-sample. The val split is where the cutoff is chosen. Test is never used to tune.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.feature_extraction import DictVectorizer

from backend.triage.features import Context, features, route_one
from backend.triage.inventory import Inventory
from backend.triage.model import TriageModel
from scripts.fulldata.common import (INVENTORY, ROOT, SPLITS, SplitAcc, StratSampler, connect, set_meta,
                                     write_run)
from scripts.triage_experiment import DISMISS_CUTOFFS, TARGET_THREAT_RECALL

DATASETS = ["beth", "beth_stratified", "unsw_nb15", "cicids2017"]  # "all" runs these
CHUNK = 10_000
MIN_CAT_COUNT = 50
MAX_TOKENS = 300


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


class FullTriageModel(TriageModel):
    """TriageModel with a memory-safe training matrix (see module docstring). Prediction code is inherited."""

    def fit(self, alerts, truth):
        rows = [features(a, self.ctx) for a in alerts]
        cmd, cat = defaultdict(int), defaultdict(int)
        for r in rows:
            for k, v in r.items():
                if k.startswith("cmd="):
                    cmd[k] += 1
                elif isinstance(v, str):
                    cat[(k, v)] += 1
        keep_cmd = {k for k, n in sorted(cmd.items(), key=lambda kv: -kv[1])[:MAX_TOKENS] if n >= self.MIN_TOKEN_COUNT}
        rows = [{k: v for k, v in r.items()
                 if (k in keep_cmd if k.startswith("cmd=") else not isinstance(v, str) or cat[(k, v)] >= MIN_CAT_COUNT)}
                for r in rows]
        self.vec = DictVectorizer(sparse=False, dtype=np.float32)
        X = self.vec.fit_transform(rows)
        del rows
        log(f"  training matrix {X.shape}")
        self.cat.fit(X, [g["category"] for g in truth])
        self.disp.fit(X, [g["disposition"] for g in truth])
        return self


def score_chunk(model: FullTriageModel, alerts):
    """(category, disposition, severity, argmax_disposition) per alert, in batch."""
    scores = model.scores(alerts)
    pd_, dc = scores[0], scores[1]
    decisions = model.decide_all(alerts, scores)
    out = []
    for a, d, row in zip(alerts, decisions, pd_):
        cat, disp, conf = d[0], d[1], d[2]
        level = route_one(a, cat, disp, conf, model.ctx, model.confidence_threshold)[2]
        out.append((cat, disp, level, dc[int(row.argmax())]))
    return out


def run_dataset(name, raw_dir, con, max_train, max_calib, model_dir, max_rows):
    mod = importlib.import_module(f"scripts.fulldata.adapters.{name}")
    t_start = time.time()
    ctx = Context(Inventory(INVENTORY))

    # ---- pass 1: samples for fitting and for choosing the cutoff
    log(f"[{name}] pass 1: sampling train (<= {max_train}) and val (<= {max_calib})")
    train_s, val_s = StratSampler(max_train, seed=1), StratSampler(max_calib, seed=2)
    n_seen = defaultdict(int)
    for i, a in enumerate(mod.iter_alerts(raw_dir, splits=("train", "val"))):
        if max_rows and i >= max_rows:
            break
        t = a["_truth"]
        (train_s if t["split"] == "train" else val_s).add((t["disposition"], t["category"]), a)
        n_seen[t["split"]] += 1
        if i and i % 500_000 == 0:
            log(f"  pass 1: {i} rows")
    train, val = train_s.all(), val_s.all()
    log(f"[{name}] pass 1 done in {time.time() - t_start:.0f}s: train sample {len(train)} of {n_seen['train']}, "
        f"val sample {len(val)} of {n_seen['val']}")
    if not train:
        raise SystemExit("no train alerts")
    strip = lambda xs: [{k: v for k, v in a.items() if k != "_truth"} for a in xs]  # noqa: E731

    # ---- fit + calibrate
    t0 = time.time()
    model = FullTriageModel(ctx, seed=2026)
    model.fit(strip(train), [a["_truth"] for a in train])
    fit_s = time.time() - t0
    log(f"[{name}] fitted in {fit_s:.0f}s on {len(train)} alerts")
    if val:
        model.calibrate(strip(val), [a["_truth"] for a in val], TARGET_THREAT_RECALL, DISMISS_CUTOFFS)
    log(f"[{name}] dismiss cutoff {model.dismiss_cutoff} (target recall met on val: {model.dismiss_cutoff_met})")
    model_dir.mkdir(parents=True, exist_ok=True)
    model.save(model_dir / f"{name}.joblib", trained_on=f"fulldata:{name}", n_train=len(train))
    trained_on_n = len(train)
    del train, val, train_s, val_s

    # ---- pass 2: score every alert
    log(f"[{name}] pass 2: scoring every alert")
    acc = {s: SplitAcc() for s in SPLITS}
    buf = defaultdict(list)
    count = defaultdict(int)
    t1 = time.time()

    def flush(split):
        items = buf[split]
        if not items:
            return
        alerts = strip(items)
        for a, al, (cat, disp, level, am) in zip(items, alerts, score_chunk(model, alerts)):
            acc[split].add(al, a["_truth"], disp, cat, level, am)
        buf[split] = []

    for i, a in enumerate(mod.iter_alerts(raw_dir)):
        if max_rows and i >= max_rows:
            break
        s = a["_truth"]["split"]
        buf[s].append(a)
        count[s] += 1
        if len(buf[s]) >= CHUNK:
            flush(s)
        if i and i % 200_000 == 0:
            el = time.time() - t1
            log(f"  pass 2: {i} rows, {i / el:.0f} rows/s")
    for s in SPLITS:
        flush(s)
    score_s = time.time() - t1
    total = sum(count.values())
    log(f"[{name}] scored {total} alerts in {score_s:.0f}s ({total / max(score_s, 1e-9):.0f} rows/s)")

    # ---- write
    for s in SPLITS:
        if not count[s]:
            continue
        m = acc[s].result()
        notes = {"in_sample": s == "train", "dismiss_cutoff": model.dismiss_cutoff,
                 "dismiss_cutoff_met_on_val": model.dismiss_cutoff_met,
                 "cutoff_chosen_on": "val sample (target threat recall 0.95)",
                 "model_only_argmax": acc[s].s, "fit_seconds": round(fit_s), "score_seconds": round(score_s),
                 "rows_per_second": round(total / max(score_s, 1e-9)),
                 "train_sample": f"<= {max_train} stratified by (disposition, category); pruning: categorical values "
                                 f"< {MIN_CAT_COUNT} rows and all but top {MAX_TOKENS} command tokens dropped",
                 "truncated_for_test": bool(max_rows)}
        write_run(con, name, s, m, trained_on_n, notes, acc[s].samples())
        log(f"[{name}/{s}] n={m['n']} tp={m['tp']} fp={m['fp']} tn={m['tn']} fn={m['fn']} acc={m['accuracy']:.4f} "
            f"prec={m['precision']:.4f} rec={m['recall']:.4f} spec={m['specificity']:.4f} f1={m['f1']:.4f} "
            f"mcc={m['mcc']:.4f}")
    info = {}
    fj = Path(raw_dir) / ("beth" if name.startswith("beth") else name) / "_fetch.json"
    if fj.exists():
        info = json.loads(fj.read_text())
    set_meta(con, **{f"{name}.rows": dict(count), f"{name}.fetch": info,
                     f"{name}.runtime_seconds": round(time.time() - t_start),
                     f"{name}.split_rule": {"beth": "own train/validation/test files",
                                            "cicids2017": "Mon-Wed train, Thu val, Fri test", "beth_stratified": "pooled, 60/20/20 stratified on evil, seed 2026",
                                            "unsw_nb15": "chronological by Stime 60/20/20"}.get(name, "")})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", choices=[*DATASETS, "all"])
    ap.add_argument("--raw-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "results" / "fulldata.sqlite")
    ap.add_argument("--max-train", type=int, default=300_000)
    ap.add_argument("--max-calib", type=int, default=150_000)
    ap.add_argument("--model-dir", type=Path, default=ROOT / "results" / "fulldata_models")
    ap.add_argument("--max-rows", type=int, default=0, help="testing/benchmark only: stop each pass after N rows")
    a = ap.parse_args(argv)
    con = connect(a.out)
    set_meta(con, harness="scripts/fulldata (rules+HistGradientBoosting triage, no LLM)",
             metric_definition="threat = truth TP; predicted threat unless triage closes it as benign; "
                               "negative = FP + BTP")
    for name in (DATASETS if a.dataset == "all" else [a.dataset]):
        run_dataset(name, a.raw_dir, con, a.max_train, a.max_calib, a.model_dir, a.max_rows)
    con.close()


if __name__ == "__main__":
    sys.exit(main())
