"""Offline tests for the LANL adapter and the scoring helpers, using a tiny fake auth/redteam fixture."""

import gzip

from scripts.fulldata.adapters import lanl


def _write(tmp_path, truncate=0):
    (tmp_path / "redteam.txt.gz").write_bytes(gzip.compress(b"172900,U9@DOM1,C1,C2\n"))
    ev = [
        (100, "U4@DOM1", "C8", "C9", "Network", "LogOn", "Success"),            # warm-up: pair (U4, C8) becomes known
        (172900, "U9@DOM1", "C1", "C2", "Network", "LogOn", "Success"),         # red-team event
        (172950, "U9@DOM1", "C1", "C3", "Network", "LogOn", "Success"),
        (172990, "U9@DOM1", "C1", "C4", "Network", "LogOn", "Success"),
        (200000, "U3@DOM1", "C5", "C6", "Network", "LogOn", "Fail"),            # failed-logon burst, not red team
        (200010, "U3@DOM1", "C5", "C6", "Network", "LogOn", "Fail"),
        (200020, "U3@DOM1", "C5", "C6", "Network", "LogOn", "Fail"),
        (200030, "U3@DOM1", "C5", "C6", "Network", "LogOff", "Success"),        # ignored (not LogOn)
        (250000, "U4@DOM1", "C8", "C9", "Network", "LogOn", "Success"),         # known pair: no alert
        (260000, "U4@DOM1", "C10", "C9", "Network", "LogOn", "Success"),        # first-seen source: FP
        (300000, "C7$@DOM1", "C20", "C21", "Network", "LogOn", "Success"),      # machine account to 3 hosts: BTP
        (300001, "C7$@DOM1", "C20", "C22", "Network", "LogOn", "Success"),
        (300002, "C7$@DOM1", "C20", "C23", "Network", "LogOn", "Success"),
        (400000, "U5@DOM1", "C30", "C30", "Interactive", "LogOn", "Success"),   # local logon: nothing
        (500000, "U5@DOM1", "C30", "C30", "Interactive", "LogOn", "Success"),
    ]
    lines = "".join(f"{t},{u},{u},{s},{d},NTLM,{lt},{o},{ok}\n" for t, u, s, d, lt, o, ok in ev).encode()
    gz = gzip.compress(lines)
    (tmp_path / "auth_prefix.txt.gz").write_bytes(gz[: len(gz) - truncate] if truncate else gz)


def _run(tmp_path):
    alerts = list(lanl.iter_alerts(tmp_path, fp_rate=1.0, btp_rate=1.0))
    return alerts, {(a["rule_id"], a["_truth"]["disposition"]) for a in alerts}


def test_labels_and_rules(tmp_path):
    _write(tmp_path)
    alerts, kinds = _run(tmp_path)
    assert ("R-AUTH-REMOTE", "TP") in kinds
    assert ("R-AUTH-FAIL", "FP") in kinds
    assert ("R-AUTH-REMOTE", "FP") in kinds      # the first-seen source
    assert ("R-AUTH-REMOTE", "BTP") in kinds
    tp = next(a for a in alerts if a["_truth"]["disposition"] == "TP")
    assert tp["user"] == "U9@DOM1" and tp["_truth"]["category"] == "C3" and tp["observables"]["n_hosts"] == 3
    assert all(a["_truth"]["split"] in ("train", "val", "test") for a in alerts)
    assert lanl.STATS["redteam_in_range"] == 1


def test_alerts_are_triageable(tmp_path):
    from backend.models.schemas import SocAlert
    _write(tmp_path)
    alerts, _ = _run(tmp_path)
    for a in alerts:
        SocAlert.model_validate({k: v for k, v in a.items() if k != "_truth"})
    assert len({a["alert_id"] for a in alerts}) == len(alerts)


def test_truncated_gzip_is_tolerated(tmp_path):
    _write(tmp_path, truncate=12)
    alerts, kinds = _run(tmp_path)
    assert ("R-AUTH-REMOTE", "TP") in kinds


def test_negative_thinning_is_deterministic(tmp_path):
    _write(tmp_path)
    a = [x["alert_id"] for x in lanl.iter_alerts(tmp_path, fp_rate=0.0, btp_rate=0.0)]
    b = [x["alert_id"] for x in lanl.iter_alerts(tmp_path, fp_rate=0.0, btp_rate=0.0)]
    assert a == b and len(a) == 1                  # only the TP survives
