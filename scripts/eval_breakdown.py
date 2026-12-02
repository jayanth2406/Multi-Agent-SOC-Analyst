"""Break the Triage agent down into its parts and write results/triage_breakdown_<split>.json for the Evaluation page.

  uv run python scripts/eval_breakdown.py --split test

Ground truth is read from data/poc_alerts_large/ground_truth_<split>.jsonl and is used only here, after the agent has decided.
Parts measured, all on the same alerts:
  rules      the hand-written rules alone (backend/triage/features.py rules_predict)
  model      the trained gradient-boosting model alone (argmax of its disposition scores)
  final      the real Triage agent: rules for approved/user-error cases, model for the rest, then routing safeguards
Positive class = threat (truth TP; predicted TP or needs_investigation), as in scripts/eval_pipeline.py.
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.agents.triage_agent import get_triage_agent  # noqa: E402
from backend.config import get_settings  # noqa: E402
from backend.models.schemas import SocAlert  # noqa: E402
from backend.triage.features import rules_predict  # noqa: E402

DISP = ["TP", "BTP", "FP"]
PRED = ["TP", "BTP", "FP", "needs_investigation"]
SEV = ["Informational", "Low", "Medium", "High", "Critical"]
THREAT = {"TP", "needs_investigation"}


def binary(rows, key):
    tp = sum(1 for r in rows if r["truth"] == "TP" and r[key] in THREAT)
    fn = sum(1 for r in rows if r["truth"] == "TP" and r[key] not in THREAT)
    fp = sum(1 for r in rows if r["truth"] != "TP" and r[key] in THREAT)
    tn = sum(1 for r in rows if r["truth"] != "TP" and r[key] not in THREAT)
    n = tp + fp + tn + fn
    p, rc, sp = tp / max(tp + fp, 1), tp / max(tp + fn, 1), tn / max(tn + fp, 1)
    f1 = 2 * p * rc / max(p + rc, 1e-9)
    den = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": n, "accuracy": (tp + tn) / max(n, 1), "precision": p, "recall": rc,
            "specificity": sp, "f1": f1, "balanced_accuracy": (rc + sp) / 2, "mcc": (tp * tn - fp * fn) / den if den else 0.0}


def matrix(rows, key, cols):
    m = {t: {c: 0 for c in cols} for t in DISP}
    for r in rows:
        m[r["truth"]][r[key] if r[key] in cols else cols[-1]] += 1
    return m


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["val", "test"])
    a = ap.parse_args()
    s = get_settings()
    d = s.path(s.poc_data_dir)
    alerts = [json.loads(x) for x in (d / f"alerts_{a.split}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    truth = {g["alert_id"]: g for g in (json.loads(x) for x in (d / f"ground_truth_{a.split}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip())}
    agent = get_triage_agent()
    model = agent.model
    rows = []
    for al in alerts:
        sa = SocAlert(**al)
        dec = agent.triage(sa)
        norm = sa.model_dump(mode="json", exclude_none=True)
        rcat, rdisp, _ = rules_predict(norm, agent.ctx)
        mcat = mdisp = None
        if model is not None:
            p_disp, dc, p_cat, cc = model.scores([norm])
            mdisp = dc[int(p_disp[0].argmax())]
            mcat = cc[int(p_cat[0].argmax())]
        g = truth[al["alert_id"]]
        rows.append({"id": al["alert_id"], "rule": al.get("rule_id", "?"), "truth": g["disposition"], "truth_cat": g["category"],
                     "truth_sev": g["final_severity"], "truth_depth": g["investigation_depth"], "final": dec.disposition,
                     "final_cat": dec.category, "sev": dec.severity, "depth": dec.investigation, "conf": dec.confidence,
                     "by": dec.decided_by, "fired": dec.safeguards_fired, "rules": rdisp, "rules_cat": rcat, "model": mdisp, "model_cat": mcat})

    threats = [r for r in rows if r["truth"] == "TP"]
    cats = sorted({r["truth_cat"] for r in rows} | {r["final_cat"] for r in rows})
    by_cat = []
    for c in cats:
        t = [r for r in rows if r["truth_cat"] == c]
        pr = [r for r in rows if r["final_cat"] == c]
        hit = sum(1 for r in t if r["final_cat"] == c)
        by_cat.append({"category": c, "n": len(t), "recall": hit / max(len(t), 1), "precision": sum(1 for r in pr if r["truth_cat"] == c) / max(len(pr), 1)})
    by_rule = []
    for rid in sorted({r["rule"] for r in rows}):
        t = [r for r in rows if r["rule"] == rid]
        b = binary(t, "final")
        by_rule.append({"rule": rid, "n": len(t), "threats": sum(1 for r in t if r["truth"] == "TP"), "recall": b["recall"], "precision": b["precision"], "fp": b["fp"], "fn": b["fn"]})
    by_decider = []
    for who in sorted({r["by"] for r in rows}):
        t = [r for r in rows if r["by"] == who]
        by_decider.append({"decided_by": who, "n": len(t), "share": len(t) / len(rows),
                           "disposition_accuracy": sum(1 for r in t if r["final"] == r["truth"] or (r["final"] == "needs_investigation" and r["truth"] == "TP")) / len(t),
                           "category_accuracy_on_threats": (sum(1 for r in t if r["truth"] == "TP" and r["final_cat"] == r["truth_cat"]) / max(sum(1 for r in t if r["truth"] == "TP"), 1))})
    fired = Counter(f for r in rows for f in r["fired"])
    fired_rows = []
    for f, n in fired.most_common():
        t = [r for r in rows if f in r["fired"]]
        fired_rows.append({"safeguard": f, "fired": n, "on_real_threats": sum(1 for r in t if r["truth"] == "TP"), "on_dismissible": sum(1 for r in t if r["truth"] != "TP")})
    routing = {"truth_full": sum(1 for r in rows if r["truth_depth"] == "full"),
               "routed_full": sum(1 for r in rows if r["depth"] == "full"),
               "under_investigated": sum(1 for r in rows if r["truth_depth"] == "full" and r["depth"] == "light"),
               "over_investigated": sum(1 for r in rows if r["truth_depth"] == "light" and r["depth"] == "full")}
    sev = {t: {p: 0 for p in SEV} for t in SEV}
    for r in threats:
        sev[r["truth_sev"]][r["sev"]] += 1
    bins = defaultdict(lambda: [0, 0])
    for r in rows:
        b = min(int(r["conf"] * 10), 9)
        bins[b][0] += 1
        bins[b][1] += int(r["final"] == r["truth"] or (r["final"] == "needs_investigation" and r["truth"] == "TP"))
    calib = [{"bin": f"{b / 10:.1f}-{(b + 1) / 10:.1f}", "n": v[0], "accuracy": v[1] / v[0]} for b, v in sorted(bins.items())]

    out = {"split": a.split, "n": len(rows), "truth_counts": dict(Counter(r["truth"] for r in rows)),
           "model_version": agent.model_version,
           "binary": {"rules": binary(rows, "rules"), "model": binary(rows, "model") if model is not None else None, "final": binary(rows, "final")},
           "matrix": {"final": matrix(rows, "final", PRED), "rules": matrix(rows, "rules", PRED), "model": matrix(rows, "model", PRED) if model is not None else None},
           "category_accuracy_on_threats": {"rules": sum(1 for r in threats if r["rules_cat"] == r["truth_cat"]) / max(len(threats), 1),
                                            "model": (sum(1 for r in threats if r["model_cat"] == r["truth_cat"]) / max(len(threats), 1)) if model is not None else None,
                                            "final": sum(1 for r in threats if r["final_cat"] == r["truth_cat"]) / max(len(threats), 1)},
           "by_category": by_cat, "by_rule": by_rule, "by_decider": by_decider, "safeguards": fired_rows, "routing": routing,
           "severity_matrix": sev, "calibration": calib}
    dst = Path("results") / f"triage_breakdown_{a.split}.json"
    dst.write_text(json.dumps(out, indent=1), encoding="utf-8")
    f = out["binary"]
    for k in ("rules", "model", "final"):
        if f[k]:
            print(k, {x: round(v, 3) if isinstance(v, float) else v for x, v in f[k].items()})
    print("wrote", dst)


if __name__ == "__main__":
    main()
