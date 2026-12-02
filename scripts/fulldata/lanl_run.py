"""Standalone LANL run: build alerts from the downloaded slice, train/calibrate/score exactly like run_eval.

    python -m scripts.fulldata.lanl_run --raw-dir /data/soc/raw --out results/fulldata.sqlite [--no-fetch]

Rows go to the `lanl` dataset (model trained on the LANL train split, cutoff chosen on val, test untouched) and, as a
zero-shot reference, to `lanl_zeroshot` (the project's shipped PoC triage model, never trained on LANL).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from backend.config import get_settings
from backend.triage.features import Context, route_one
from backend.triage.inventory import Inventory
from backend.triage.model import TriageModel
from scripts.fulldata import run_eval
from scripts.fulldata.adapters import lanl
from scripts.fulldata.common import INVENTORY, ROOT, SPLITS, SplitAcc, connect, set_meta, write_run


def zero_shot(raw_dir: Path, con) -> None:
    """Score every kept alert with the shipped PoC model (no LANL training)."""
    ctx = Context(Inventory(INVENTORY))
    mp = Path(get_settings().triage_model_path)
    mp = mp if mp.is_absolute() else ROOT / mp
    model = TriageModel.load(mp, ctx)
    acc = {s: SplitAcc() for s in SPLITS}
    alerts = list(lanl.iter_alerts(raw_dir))
    strip = lambda a: {k: v for k, v in a.items() if k != "_truth"}  # noqa: E731
    for i in range(0, len(alerts), 5000):
        chunk = alerts[i:i + 5000]
        plain = [strip(a) for a in chunk]
        scores = model.scores(plain)
        for a, al, d, row in zip(chunk, plain, model.decide_all(plain, scores), scores[0]):
            level = route_one(al, d[0], d[1], d[2], ctx, model.confidence_threshold)[2]
            acc[a["_truth"]["split"]].add(al, a["_truth"], d[1], d[0], level, scores[1][int(row.argmax())])
    n_train = model.info.get("n_train")
    for s in SPLITS:
        m = acc[s].result()
        if m["n"]:
            write_run(con, "lanl_zeroshot", s, m, int(n_train or 0),
                      {"model": mp.name, "note": "shipped PoC model, not trained on LANL", "dismiss_cutoff": model.dismiss_cutoff,
                       "model_only_argmax": acc[s].s}, acc[s].samples())
            print(f"[lanl_zeroshot/{s}]", {k: (round(v, 4) if isinstance(v, float) else v) for k, v in m.items()}, flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw-dir", type=Path, required=True, help="raw root containing lanl/ (or the lanl folder itself)")
    ap.add_argument("--out", type=Path, default=ROOT / "results" / "fulldata.sqlite")
    ap.add_argument("--model-dir", type=Path, default=ROOT / "results" / "fulldata_models")
    ap.add_argument("--max-train", type=int, default=300_000)
    ap.add_argument("--max-calib", type=int, default=150_000)
    ap.add_argument("--no-fetch", action="store_true", help="skip the (resumable) download step")
    a = ap.parse_args(argv)
    d = lanl.dataset_dir(a.raw_dir)
    t0 = time.time()
    if not a.no_fetch:
        from scripts.fulldata import lanl_fetch
        info = lanl_fetch.fetch(d)
        fj = d / "_fetch.json"
        old = json.loads(fj.read_text()) if fj.exists() else {}
        fj.write_text(json.dumps({**old, "files": info}, indent=1))
    n = sum(1 for _ in lanl.iter_alerts(a.raw_dir))   # builds + caches the alerts (the one pass over the auth prefix)
    print(f"{n} alerts built in {time.time() - t0:.0f}s; {json.dumps(lanl.STATS, default=str)}", flush=True)
    con = connect(a.out)
    set_meta(con, **{"lanl.note": "alerts are our own aggregation of LANL auth events (10-min windows), labels from the red-team file"})
    run_eval.run_dataset("lanl", a.raw_dir, con, a.max_train, a.max_calib, a.model_dir, 0)
    zero_shot(a.raw_dir, con)
    set_meta(con, **{"lanl.total_runtime_seconds": round(time.time() - t0)})
    con.close()


if __name__ == "__main__":
    sys.exit(main())
