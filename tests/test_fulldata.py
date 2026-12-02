"""Offline tests for scripts/fulldata on tiny synthetic fixtures (made-up rows, not the real datasets)."""

import json
import sqlite3
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.models.schemas import SocAlert  # noqa: E402
from scripts.fulldata import common, run_eval  # noqa: E402
from scripts.fulldata.adapters import beth, cicids2017, unsw_nb15  # noqa: E402

N = 30


def make_cicids(raw):
    d = raw / "cicids2017"
    d.mkdir(parents=True)
    cols = [" Destination Port", " Flow Duration", " Total Fwd Packets", " Total Backward Packets",
            "Total Length of Fwd Packets", " Total Length of Bwd Packets", " Flow Packets/s", " Label"]
    for day in ("Monday-WorkingHours", "Tuesday-WorkingHours", "Wednesday-workingHours",
                "Thursday-WorkingHours-Morning-WebAttacks", "Friday-WorkingHours-Afternoon-PortScan"):
        rows = []
        for i in range(N):
            atk = i % 3 == 0
            rows.append([22 if atk else 443, 1000 + i, 1 if atk else 20, 0 if atk else 15, 40 if atk else 9000,
                         0 if atk else 3000, 5.0 if i % 7 else float("inf"),
                         "SSH-Patator" if atk else "BENIGN"])
        pd.DataFrame(rows, columns=cols).to_csv(d / f"{day}.pcap_ISCX.csv", index=False)


def make_unsw(raw):
    d = raw / "unsw_nb15"
    d.mkdir(parents=True)
    rows = []
    for i in range(N * 2):
        atk = i % 3 == 0
        rows.append({"srcip": "1.2.3.4", "dsport": "80" if atk else "0x000b", "proto": "tcp", "service": "http" if atk else "-",
                     "dur": 0.5 + i, "sbytes": 100 * i, "dbytes": 10, "Spkts": 5, "Dpkts": 5,
                     "Stime": 1_421_927_000 + i * 1000, "attack_cat": "Exploits" if atk else "", "label": int(atk)})
    df = pd.DataFrame(rows)
    df.iloc[:N].to_parquet(d / "train-00000-of-00002.parquet")
    df.iloc[N:].to_parquet(d / "train-00001-of-00002.parquet")


def make_beth(raw):
    d = raw / "beth"
    d.mkdir(parents=True)
    for name in beth.FILES.values():
        rows = []
        for i in range(N):
            evil = i % 3 == 0
            rows.append({"timestamp": 100.0 + i, "processId": i, "threadId": i, "parentProcessId": 1, "userId": 0,
                         "mountNamespace": 1, "processName": "nc" if evil else "sshd", "hostName": f"ip-10-0-0-{i % 4}",
                         "eventId": 1, "eventName": "execve" if evil else "read", "stackAddresses": "[]", "argsNum": 1,
                         "returnValue": 0, "args": "[{'name': 'pathname', 'value': '/tmp/x'}]" if evil else "[]",
                         "sus": int(evil or i % 5 == 0), "evil": int(evil)})
        pd.DataFrame(rows).to_csv(d / name, index=False)


@pytest.fixture(scope="module")
def raw(tmp_path_factory):
    r = tmp_path_factory.mktemp("fulldata_raw")
    make_cicids(r)
    make_unsw(r)
    make_beth(r)
    return r


@pytest.mark.parametrize("mod,total", [(cicids2017, 5 * N), (unsw_nb15, 2 * N), (beth, 3 * N)])
def test_every_row_is_one_valid_alert(raw, mod, total):
    alerts = list(mod.iter_alerts(raw))
    assert len(alerts) == total
    assert len({a["alert_id"] for a in alerts}) == total
    for a in alerts:
        t = a["_truth"]
        assert t["disposition"] in ("TP", "FP", "BTP") and t["split"] in common.SPLITS
        SocAlert.model_validate({k: v for k, v in a.items() if k != "_truth"})
    assert {a["_truth"]["disposition"] for a in alerts} >= {"TP", "BTP"}


def test_splits(raw):
    c = {a["_truth"]["split"] for a in cicids2017.iter_alerts(raw, splits=("val",))}
    assert c == {"val"}
    u = [a["_truth"]["split"] for a in unsw_nb15.iter_alerts(raw)]
    assert {u.count(s) for s in ("train", "val", "test")} and u.count("train") > u.count("val") > 0 and u.count("test") > 0
    assert {a["_truth"]["split"] for a in beth.iter_alerts(raw, splits=("test",))} == {"test"}


def test_label_not_in_alert(raw):
    for a in cicids2017.iter_alerts(raw):
        assert "Patator" not in json.dumps({k: v for k, v in a.items() if k != "_truth"})


def test_metrics():
    m = common.metrics_from_counts(tp=8, fp=2, tn=88, fn=2)
    assert m["n"] == 100 and m["recall"] == 0.8 and m["precision"] == 0.8 and m["specificity"] == pytest.approx(88 / 90)
    assert common.metrics_from_counts(0, 0, 0, 0)["mcc"] == 0.0


def test_sampler_keeps_rare_strata():
    s = common.StratSampler(100)
    for i in range(5000):
        s.add("benign", i)
    for i in range(7):
        s.add("attack", i)
    out = s.all()
    assert sum(1 for x in out if x in range(7)) >= 7 and len(out) <= 150


def test_run_eval_end_to_end(raw, tmp_path):
    db = tmp_path / "f.sqlite"
    run_eval.main(["beth", "--raw-dir", str(raw), "--out", str(db), "--model-dir", str(tmp_path / "m"), "--max-train", "50"])
    run_eval.main(["unsw_nb15", "--raw-dir", str(raw), "--out", str(db), "--model-dir", str(tmp_path / "m"), "--max-train", "50"])
    run_eval.main(["cicids2017", "--raw-dir", str(raw), "--out", str(db), "--model-dir", str(tmp_path / "m"), "--max-train", "50"])
    con = sqlite3.connect(db)
    rows = con.execute("select dataset, split, n, tp+fp+tn+fn, trained_on_n from runs").fetchall()
    assert len(rows) == 9
    assert all(r[2] == r[3] for r in rows)
    assert sum(r[2] for r in rows if r[0] == "cicids2017") == 5 * N
    assert con.execute("select count(*) from sample_alerts").fetchone()[0] > 0
    assert con.execute("select count(*) from meta").fetchone()[0] > 2
    # merge-safe: a second run replaces, not duplicates
    run_eval.main(["beth", "--raw-dir", str(raw), "--out", str(db), "--model-dir", str(tmp_path / "m"), "--max-train", "50"])
    assert con.execute("select count(*) from runs").fetchone()[0] == 9


def test_batch_decision_matches_triage_agent(raw, tmp_path):
    from backend.agents.triage_agent import TriageAgent
    from backend.triage.features import Context
    from backend.triage.inventory import Inventory
    alerts = list(beth.iter_alerts(raw))
    plain = [{k: v for k, v in a.items() if k != "_truth"} for a in alerts]
    ctx = Context(Inventory(common.INVENTORY))
    m = run_eval.FullTriageModel(ctx, seed=1).fit(plain, [a["_truth"] for a in alerts])
    m.calibrate(plain, [a["_truth"] for a in alerts], 0.95, run_eval.DISMISS_CUTOFFS)
    p = tmp_path / "m.joblib"
    m.save(p, n_train=len(plain))
    agent = TriageAgent(common.INVENTORY, p)
    batch = run_eval.score_chunk(m, plain)
    for a, (cat, disp, level, _) in list(zip(plain, batch))[:25]:
        d = agent.triage(SocAlert.model_validate(a))
        assert (d.category, d.disposition, d.severity) == (cat, disp, level)


def test_beth_stratified_split(raw):
    from scripts.fulldata.adapters import beth_stratified
    al = list(beth_stratified.iter_alerts(raw))
    assert len(al) == 3 * N and len({a["alert_id"] for a in al}) == 3 * N
    for s in common.SPLITS:
        tp = [a for a in al if a["_truth"]["split"] == s and a["_truth"]["disposition"] == "TP"]
        assert tp, s  # every split has attacks
    assert [a["_truth"]["split"] for a in al] == [a["_truth"]["split"] for a in beth_stratified.iter_alerts(raw)]
