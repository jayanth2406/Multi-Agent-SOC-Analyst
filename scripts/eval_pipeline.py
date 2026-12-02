"""End-to-end evaluation of the multi-agent pipeline against labelled ground truth (spec section 9).

Metrics (spec -> what is computed here):
  Triage accuracy            threat precision / recall / F1 (TP vs everything else) and category accuracy
  Investigation completeness mean of (a) share of expected log sources actually queried and (b) share of expected
                             IOCs (ips, hosts, users, processes) present in the alert indicators or correlated evidence
                             -- only for alerts whose ground truth requires a full investigation
  Report quality             automated proxies only: share of citations that point to real evidence, share of findings
                             with evidence. Human ratings (clarity/usefulness/accuracy) are collected in the dashboard.
  Time-to-report             wall time alert -> report (median / p95).
  False action rate          share of proposed actions outside the ground truth's acceptable actions ("incorrect"), and
                             share that are unsafe: close_benign on a real threat, or an action on a non-existent entity.

    uv run python scripts/eval_pipeline.py --split test --mode deterministic          # offline, run on the sandbox
    uv run python scripts/eval_pipeline.py --split test --mode llm --n 30             # needs the LLM key (laptop)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import get_settings  # noqa: E402
from backend.orchestration.coordinator import Coordinator  # noqa: E402

THREAT = {"TP", "needs_investigation"}


def load(split: str):
    d = get_settings().path(get_settings().poc_data_dir)
    alerts = [json.loads(x) for x in (d / f"alerts_{split}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    truth = {g["alert_id"]: g for g in (json.loads(x) for x in
             (d / f"ground_truth_{split}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip())}
    return alerts, truth


def entities(out) -> set[str]:
    ind = out["decision"].indicators
    ents = set(ind.external_ips + ind.internal_ips + ind.hosts + ind.users + ind.processes)
    for r in (out["correlation"].timeline if out.get("correlation") else []):
        ents |= {r.get("src_ip"), r.get("dst_ip"), r.get("host"), r.get("process")} | set((r.get("user") or "").split(","))
    return {e for e in ents if e}


def evaluate_one(alert, g, coord: Coordinator) -> dict:
    t0 = time.perf_counter()
    try:
        out = coord.run(alert)
    except Exception as e:
        return {"alert_id": alert["alert_id"], "error": f"{type(e).__name__}: {str(e)[:120]}"}
    d, rep = out["decision"], out["report"]
    exp = g["expected_iocs"]
    want = set(exp["ips"] + exp["hosts"] + exp["users"] + exp["processes"])
    found = entities(out)
    queried = set(out["correlation"].sources_queried) if out.get("correlation") else set()
    need_src = set(g["expected_log_sources"])
    props = [(a.action, a.target) for a in rep.actions]
    acceptable = set(g["acceptable_actions"])
    incorrect = [a for a, _ in props if a not in acceptable]
    unsafe = [a for a, _ in props if a == "close_benign" and g["disposition"] == "TP"]
    return {
        "alert_id": alert["alert_id"], "truth": g["disposition"], "truth_cat": g["category"], "truth_sev": g["final_severity"],
        "pred": d.disposition, "pred_cat": d.category, "pred_sev": d.severity, "report_sev": rep.severity,
        "path": out["path"], "needs_full": g["investigation_depth"] == "full",
        "src_cov": (len(need_src & queried) / len(need_src)) if need_src and out["path"] == "full" else None,
        "ioc_cov": (len(want & found) / len(want)) if want and out["path"] == "full" else None,
        "n_actions": len(props), "n_incorrect": len(incorrect), "n_unsafe": len(unsafe), "actions": props,
        "cit_total": rep.validation["citations_total"], "cit_valid": rep.validation["citations_valid"],
        "findings": len(rep.key_findings), "dropped_actions": rep.validation["dropped_actions"],
        "report_mode": rep.mode, "corr_mode": out["correlation"].mode if out.get("correlation") else None,
        "intel_mode": out["intel"].mode if out.get("intel") else None,
        "rate_wait": round(sum((x.llm or {}).get("rate_wait_s", 0.0) for x in (out.get("correlation"), out.get("intel"), rep) if x), 2),
        "llm_calls": sum((x.llm or {}).get("rounds", 0) for x in (out.get("correlation"), out.get("intel"), rep) if x),
        "t_total": out["timings"]["total"], "wall": round(time.perf_counter() - t0, 3), "timings": out["timings"],
    }


def summarise(rows: list[dict]) -> dict:
    ok = [r for r in rows if "error" not in r]
    tp = sum(r["truth"] == "TP" and r["pred"] in THREAT for r in ok)
    fp = sum(r["truth"] != "TP" and r["pred"] in THREAT for r in ok)
    fn = sum(r["truth"] == "TP" and r["pred"] not in THREAT for r in ok)
    p, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    threats = [r for r in ok if r["truth"] == "TP"]
    full = [r for r in ok if r["path"] == "full"]
    cov = lambda k: [r[k] for r in full if r[k] is not None]  # noqa: E731
    acts = sum(r["n_actions"] for r in ok)
    t = np.array([r["t_total"] for r in ok]) if ok else np.array([0.0])
    cit = sum(r["cit_total"] for r in full)
    res = {
        "n": len(rows), "errors": len(rows) - len(ok), "modes": sorted({r["report_mode"] for r in ok}),
        "llm_usage": {"reports_by_llm": sum(r["report_mode"] == "llm" for r in full), "full_reports": len(full),
                      "correlation_by_llm": sum(r["corr_mode"] == "llm" for r in full),
                      "intel_by_llm": sum(r.get("intel_mode") == "llm" for r in full)},
        "triage": {"threat_precision": round(p, 3), "threat_recall": round(rc, 3),
                   "threat_f1": round(2 * p * rc / max(p + rc, 1e-9), 3),
                   "category_accuracy_on_threats": round(float(np.mean([r["pred_cat"] == r["truth_cat"] for r in threats])), 3) if threats else None,
                   "severity_exact_on_threats": round(float(np.mean([r["pred_sev"] == r["truth_sev"] for r in threats])), 3) if threats else None},
        "investigation_completeness": {"full_path_cases": len(full),
                                       "log_source_coverage": round(float(np.mean(cov("src_cov"))), 3) if cov("src_cov") else None,
                                       "ioc_coverage": round(float(np.mean(cov("ioc_cov"))), 3) if cov("ioc_cov") else None},
        "false_action_rate": {"proposed_actions": acts,
                              "incorrect_vs_acceptable": round(sum(r["n_incorrect"] for r in ok) / max(acts, 1), 3),
                              "unsafe": round(sum(r["n_unsafe"] for r in ok) / max(acts, 1), 3),
                              "removed_by_validator": sum(r["dropped_actions"] for r in ok)},
        "report_quality_proxies": {"citation_validity": round(sum(r["cit_valid"] for r in full) / max(cit, 1), 3) if cit else None,
                                   "findings_per_full_report": round(float(np.mean([r["findings"] for r in full])), 2) if full else None,
                                   "human_ratings": "collected in the dashboard (Rate this report)"},
        "time_to_report_s": {"median": round(float(np.median(t)), 2), "p95": round(float(np.percentile(t, 95)), 2),
                             "rate_wait_median": round(float(np.median([r["rate_wait"] for r in full] or [0])), 2),
                             "median_excluding_rate_wait": round(float(np.median([r["t_total"] - r["rate_wait"] for r in ok] or [0])), 2),
                             "llm_calls_per_full_case": round(float(np.mean([r["llm_calls"] for r in full] or [0])), 2),
                             "light_path_median": round(float(np.median([r["t_total"] for r in ok if r["path"] == "light"] or [0])), 2),
                             "full_path_median": round(float(np.median([r["t_total"] for r in full] or [0])), 2)},
    }
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["val", "test"])
    ap.add_argument("--mode", default="deterministic", choices=["deterministic", "llm"])
    ap.add_argument("--n", type=int, default=0, help="stratified-by-category sample size (0 = all)")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--out", default="pipeline_eval")
    a = ap.parse_args()
    s = get_settings()
    if a.mode == "deterministic":                       # force the offline path regardless of configured keys
        s.llm_api_key = None
    elif not s.llm_configured:
        raise SystemExit("mode=llm needs the LLM configured in locals/.env")
    alerts, truth = load(a.split)
    if a.n:
        rng = np.random.default_rng(2026)
        by_cat: dict[str, list] = {}
        for x in alerts:
            by_cat.setdefault(truth[x["alert_id"]]["category"], []).append(x)
        per = max(1, a.n // len(by_cat))
        alerts = [v[i] for v in by_cat.values() for i in rng.permutation(len(v))[:per]]
    coord = Coordinator()
    t0 = time.perf_counter()
    if a.workers > 1:
        with ThreadPoolExecutor(a.workers) as ex:
            rows = list(ex.map(lambda x: evaluate_one(x, truth[x["alert_id"]], coord), alerts))
    else:
        rows = [evaluate_one(x, truth[x["alert_id"]], coord) for x in alerts]
    res = summarise(rows)
    res.update({"split": a.split, "mode": a.mode, "wall_s": round(time.perf_counter() - t0, 1)})
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / f"{a.out}.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    (out / f"{a.out}_cases.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
