"""LANL 2015 authentication events -> labelled SOC alerts (our own aggregation, not LANL's).

LANL publishes raw events, not alerts. This adapter streams `auth_prefix.txt.gz` once (never decompressed to disk) and
builds alerts with two auth rules over 10-minute windows:

  R-AUTH-FAIL    >= FAIL_MIN failed logons (orientation LogOn, status Fail) from one source computer in a window.
  R-AUTH-REMOTE  one account makes successful remote logons (source computer != destination computer) to
                 >= REMOTE_HOSTS distinct destination computers in a window, OR logs on remotely from a source computer
                 it has never been seen on before (first-seen pair, after a one-day warm-up).

Ground truth comes only from the red-team file: an alert is TP iff some red-team event (time, user, src, dst) has the
same user in the alert, the alert's source computers contain its src or its destination computers contain its dst,
and the red-team time lies within +-15 min of the alert window. Everything else is a negative: BTP when the account
is a machine account (name ends in '$', routine machine-to-machine logons), otherwise FP.
All TP alerts are kept; negatives are thinned with a deterministic hash so the set stays small enough to triage
(rates are recorded in STATS). Splits are by time over the range actually covered by the downloaded prefix:
cut at the 60 % / 80 % quantiles of the red-team event times inside that range (train before, val between, test after).

Dataset values are kept (user and computer names); computers get a deterministic internal IP (10.10.100.0 and up,
outside the asset inventory's addresses) and LANL seconds are anchored at 2026-11-02 00:00 UTC (a Monday).

    python -m scripts.fulldata.adapters.lanl --raw-dir DIR --stats      # counts only, no alerts
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import sys
import zlib
from collections import Counter
from pathlib import Path

WINDOW = 600
FAIL_MIN = 3
REMOTE_HOSTS = 3
WARMUP = 86_400                 # seconds without alerts, used to learn which (user, source) pairs are normal
RT_SLACK = 900                  # +-15 min
FP_RATE = 0.01                  # share of FP candidates kept (hash-thinned)
BTP_RATE = 0.005                # share of BTP candidates kept
SPLITS = (("train", 0.6), ("val", 0.2), ("test", 0.2))
ANCHOR = dt.datetime(2026, 11, 2, tzinfo=dt.timezone.utc)
RULES = {"R-AUTH-FAIL": ("Multiple failed logins", "auth_monitor"),
         "R-AUTH-REMOTE": ("Suspicious remote logon", "auth_monitor")}
STATS: dict = {}


# --------------------------------------------------------------------------- inputs

def load_redteam(path: Path) -> dict[str, list[tuple[int, str, str]]]:
    by_user: dict[str, list] = {}
    with gzip.open(path, "rt") as f:
        for line in f:
            p = line.strip().split(",")
            if len(p) == 4:
                by_user.setdefault(p[1], []).append((int(p[0]), p[2], p[3]))
    return by_user


def find_auth(raw_dir: Path) -> Path:
    for name in ("auth_prefix.txt.gz", "auth_first4days.txt.gz", "auth.txt.gz", "auth.txt"):
        if (raw_dir / name).exists():
            return raw_dir / name
    raise FileNotFoundError(f"no LANL auth file under {raw_dir}")


def iter_lines(path: Path, chunk: int = 4 << 20):
    """Yield complete lines (bytes) of a gz or plain file; a truncated gzip tail and a partial last line are dropped."""
    gz = path.suffix == ".gz"
    d = zlib.decompressobj(16 + zlib.MAX_WBITS) if gz else None
    rest = b""
    with open(path, "rb") as f:
        while True:
            raw = f.read(chunk)
            if not raw:
                break
            while raw:
                if d is None:
                    data, raw = raw, b""
                else:
                    try:
                        data = d.decompress(raw)
                    except zlib.error:
                        STATS["stream_ended_by_zlib_error"] = True   # corrupt bytes after a complete member
                        return
                    raw = d.unused_data if d.eof else b""
                    if d.eof:
                        d = zlib.decompressobj(16 + zlib.MAX_WBITS)  # next gzip member, if any
                data = rest + data
                lines = data.split(b"\n")
                rest = lines.pop()
                yield from lines


# --------------------------------------------------------------------------- helpers

def machine_account(user: str) -> bool:
    return user.split("@", 1)[0].endswith("$")


def comp_ip(c: str) -> str:
    digits = c[1:] if c[:1] == "C" and c[1:].isdigit() else None
    n = int(digits) if digits else int(hashlib.md5(c.encode()).hexdigest()[:6], 16) % 30000
    return f"10.10.{100 + n // 250}.{n % 250 + 1}"


def stamp(t: int) -> str:
    return (ANCHOR + dt.timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%SZ")


def keep_negative(key: str, rate: float) -> bool:
    return zlib.crc32(key.encode()) % 1_000_000 < rate * 1_000_000


def is_tp(rt_by_user, users, srcs, dsts, t0, t1) -> bool:
    for u in users:
        for t, s, d in rt_by_user.get(u, ()):
            if t0 - RT_SLACK <= t <= t1 + RT_SLACK and (s in srcs or d in dsts):
                return True
    return False


def _auth_name(counter: Counter) -> str:
    a = counter.most_common(1)[0][0].decode("latin-1").lower() if counter else "?"
    return "unknown" if a in ("?", "") else a


# --------------------------------------------------------------------------- aggregation

def candidates(raw_dir: Path, rt_by_user):
    """Stream the auth file. Yields (kind, fields) per closed window, plus a final ('end', last_closed_window_start)."""
    path = find_auth(raw_dir)
    fail: dict = {}      # src_comp -> [count, set(users), set(dsts), Counter(auth)]
    failu: Counter = Counter()      # user -> failures in this window
    remote: dict = {}    # user -> [set(dsts), set(srcs), Counter(auth), first_t, newpair(src,dst)|None]
    seen: set = set()
    cur = None
    first_t = None
    n_lines = 0
    last_t = 0

    def close(w):
        t0, t1 = w * WINDOW, w * WINDOW + WINDOW - 1
        if t0 >= WARMUP:
            for src, (cnt, users, dsts, auth) in fail.items():
                if cnt >= FAIL_MIN:
                    yield "R-AUTH-FAIL", {"t0": t0, "t1": t1, "srcs": {src}, "dsts": dsts, "users": users, "auth": _auth_name(auth),
                                          "failures": cnt}
            for user, (dsts, srcs, auth, ft, newpair) in remote.items():
                if len(dsts) >= REMOTE_HOSTS or newpair:
                    yield "R-AUTH-REMOTE", {"t0": t0, "t1": t1, "srcs": srcs, "dsts": dsts, "users": {user}, "auth": _auth_name(auth),
                                            "failures": failu.get(user, 0), "newpair": newpair is not None,
                                            "t": ft}

    for line in iter_lines(path):
        f = line.split(b",")
        if len(f) < 9:
            continue
        if f[7] != b"LogOn":
            continue
        try:
            t = int(f[0])
        except ValueError:
            continue
        n_lines += 1
        w = t // WINDOW
        if cur is None:
            cur, first_t = w, t
        elif w > cur:
            yield from close(cur)
            fail.clear(); failu.clear(); remote.clear()
            cur = w
        last_t = t
        user, sc, dc, ok = f[1], f[3], f[4], f[8]
        if ok == b"Fail":
            sk = sc.decode("latin-1")
            e = fail.get(sk)
            if e is None:
                e = fail[sk] = [0, set(), set(), Counter()]
            e[0] += 1
            e[1].add(user.decode("latin-1")); e[2].add(dc.decode("latin-1")); e[3][f[5]] += 1
            failu[user.decode("latin-1")] += 1
        elif ok == b"Success" and sc != dc and user[:9] != b"ANONYMOUS":
            u = user.decode("latin-1")
            e = remote.get(u)
            if e is None:
                e = remote[u] = [set(), set(), Counter(), t, None]
            e[0].add(dc.decode("latin-1")); e[1].add(sc.decode("latin-1")); e[2][f[5]] += 1
            pair = hash((user, sc))
            if pair not in seen:
                seen.add(pair)
                if e[4] is None and t >= WARMUP:
                    e[4] = (sc.decode("latin-1"), dc.decode("latin-1"))
    STATS.update({"auth_file": path.name, "logon_lines": n_lines, "first_t": first_t, "last_t": last_t,
                  "seen_pairs": len(seen)})
    yield "end", {"last_closed_start": (cur or 0) * WINDOW}   # the window in progress at the cut is dropped


def build_alert(rule, c, label, category):
    t = c.get("t", c["t0"])
    users = sorted(c["users"])[:20]
    srcs, dsts = sorted(c["srcs"]), sorted(c["dsts"])
    src, host = srcs[0], dsts[0]
    obs = {"auth": c["auth"], "failures": c["failures"], "minutes": WINDOW // 60, "n_hosts": len(dsts),
           "success_after": rule == "R-AUTH-REMOTE", "lockout": False}
    if rule == "R-AUTH-FAIL":
        desc = (f"{c['failures']} failed {c['auth']} logons from {src} against {len(dsts)} host(s) incl. {host}, "
                f"{len(c['users'])} account(s), {WINDOW // 60} min.")
        t = c["t0"]
    else:
        why = "first logon from this source" if c.get("newpair") else f"{len(dsts)} hosts reached in {WINDOW // 60} min"
        desc = f"{users[0]} remote {c['auth']} logon to {host} from {src} ({why})."
    aid = "LANL-" + hashlib.sha1(f"{rule}|{c['t0']}|{users[0]}|{src}|{host}".encode()).hexdigest()[:12].upper()
    name, sys_ = RULES[rule]
    return {"alert_id": aid, "timestamp": stamp(t), "rule_id": rule, "rule_name": name, "source_system": sys_,
            "description": desc, "src_ip": comp_ip(src), "dst_ip": comp_ip(host), "host": host,
            "user": users[0], "users": users, "observables": obs,
            "_truth": {"disposition": label, "category": category, "split": None, "t": t}}


def _build(raw_dir: Path, fp_rate: float, btp_rate: float) -> list[dict]:
    rt = load_redteam(raw_dir / "redteam.txt.gz")
    kept, cand = [], Counter()
    end = 0
    for kind, c in candidates(raw_dir, rt):
        if kind == "end":
            end = c["last_closed_start"]
            continue
        users = c["users"]
        tp = is_tp(rt, users, c["srcs"], c["dsts"], c["t0"], c["t1"])
        if tp:
            label, cat = "TP", ("C2" if kind == "R-AUTH-FAIL" else "C3")
        elif all(machine_account(u) for u in users):
            label, cat = "BTP", "B1"
        else:
            label, cat = "FP", ("C2" if kind == "R-AUTH-FAIL" else "C3")
        cand[(kind, label)] += 1
        ident = f"{kind}{c['t0']}{sorted(users)[0]}{sorted(c['srcs'])[0]}"
        if label == "FP" and not keep_negative(ident, fp_rate):
            continue
        if label == "BTP" and not keep_negative(ident, btp_rate):
            continue
        kept.append(build_alert(kind, c, label, cat))
    # time split over the covered range [WARMUP, end): cut at the 60 % and 80 % quantiles of the red-team event times
    # inside that range, so every split holds attack activity (the red team is very bursty in time)
    lo, hi = WARMUP, max(end, WARMUP + 1)
    rt_all = [e for v in rt.values() for e in v]
    rts = sorted(e[0] for e in rt_all if lo <= e[0] < hi)
    if rts:
        cuts = [float(rts[int(len(rts) * 0.6)]), float(rts[int(len(rts) * 0.8)])]
    else:
        cuts = [lo + (hi - lo) * 0.6, lo + (hi - lo) * 0.8]
    rt_split = Counter()
    for t, _, _ in rt_all:
        if lo <= t < hi:
            rt_split["train" if t < cuts[0] else "val" if t < cuts[1] else "test"] += 1
    kept.sort(key=lambda a: a["_truth"]["t"])
    for a in kept:
        t = a["_truth"].pop("t")
        a["_truth"]["split"] = "train" if t < cuts[0] else "val" if t < cuts[1] else "test"
    STATS.update({"candidates": {f"{k}|{l}": n for (k, l), n in sorted(cand.items())}, "fp_rate": fp_rate,
                  "btp_rate": btp_rate, "range": [lo, hi], "cuts": cuts, "redteam_total": len(rt_all),
                  "redteam_in_range": sum(rt_split.values()), "redteam_by_split": dict(rt_split),
                  "alerts_kept": len(kept),
                  "kept_by_split_label": dict(Counter(f"{a['_truth']['split']}|{a['_truth']['disposition']}" for a in kept))})
    return kept


def dataset_dir(raw_dir) -> Path:
    raw_dir = Path(raw_dir)
    return raw_dir / "lanl" if (raw_dir / "lanl").is_dir() else raw_dir


def iter_alerts(raw_dir, splits=None, fp_rate: float = FP_RATE, btp_rate: float = BTP_RATE):
    """Yield alert dicts (SocAlert fields + `_truth`), ordered by time; STATS holds counts, coverage and rates.

    raw_dir is the raw root (with a lanl/ folder) or the lanl folder itself. The single streaming pass over the auth
    prefix is cached as lanl_alerts.jsonl (+ lanl_stats.json) in the lanl folder, so later calls are instant.
    """
    d = dataset_dir(raw_dir)
    cache, stats_f = d / "lanl_alerts.jsonl", d / "lanl_stats.json"
    cached = json.loads(stats_f.read_text()) if cache.exists() and stats_f.exists() else None
    if cached and cached.get("fp_rate") == fp_rate and cached.get("btp_rate") == btp_rate:
        STATS.update(cached)
        with open(cache, encoding="utf-8") as f:
            alerts = [json.loads(x) for x in f]
    else:
        alerts = _build(d, fp_rate, btp_rate)
        tmp = cache.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in alerts), encoding="utf-8")
        stats_f.write_text(json.dumps(STATS, indent=1, default=str))
        tmp.replace(cache)
        fj = d / "_fetch.json"
        info = json.loads(fj.read_text()) if fj.exists() else {}
        info["alert_construction"] = STATS
        fj.write_text(json.dumps(info, indent=1, default=str))
    for a in alerts:
        if not splits or a["_truth"]["split"] in splits:
            yield a


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", required=True)
    ap.add_argument("--stats", action="store_true", help="print the aggregate statistics and exit")
    ap.add_argument("--fp-rate", type=float, default=FP_RATE)
    ap.add_argument("--btp-rate", type=float, default=BTP_RATE)
    a = ap.parse_args()
    n = sum(1 for _ in iter_alerts(a.raw_dir, None, a.fp_rate, a.btp_rate))
    print(json.dumps(STATS, indent=1, default=str))
    sys.exit(0)
