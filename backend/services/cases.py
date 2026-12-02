"""Case store and human-in-the-loop review gate (spec section 5, item 6).

Persists every investigation (survives restarts, unlike the old in-memory queue), enforces that an action proposal
only "executes" (in simulation) after an explicit human decision, and writes a hash-chained audit trail: each record
includes the hash of the previous one, so editing history breaks the chain (`verify_audit`).

Nothing in this module performs a real response action. Approved actions are recorded as SIMULATED.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.models.investigation import ACTIONS

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, alert_id TEXT, created_at TEXT, finished_at TEXT, status TEXT,
  stage TEXT, path TEXT, alert TEXT, decision TEXT, correlation TEXT, intel TEXT, report TEXT,
  timings TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, action_index INTEGER,
  decision TEXT, reviewer_id TEXT, reviewer_role TEXT, notes TEXT, edited TEXT, ts TEXT, UNIQUE(case_id, action_index));
CREATE TABLE IF NOT EXISTS ratings(case_id TEXT, clarity INTEGER, usefulness INTEGER, accuracy INTEGER,
  notes TEXT, reviewer_id TEXT, ts TEXT, PRIMARY KEY(case_id, reviewer_id));
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, case_id TEXT, action TEXT, target TEXT,
  decision TEXT, reviewer_id TEXT, reviewer_role TEXT, status TEXT, is_simulation INTEGER, prev_hash TEXT, hash TEXT);
"""
JSON_COLS = ("alert", "decision", "correlation", "intel", "report", "timings")
SENIOR = "senior_analyst"


class ReviewError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CaseStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    # ------------------------------------------------------------------------------ cases

    def create(self, alert: dict[str, Any]) -> str:
        cid = "CASE-" + uuid.uuid4().hex[:10].upper()
        with self.lock:
            self.db.execute("INSERT INTO cases(id, alert_id, created_at, status, stage, alert) VALUES (?,?,?,?,?,?)",
                            (cid, alert["alert_id"], _now(), "running", "queued", json.dumps(alert)))
            self.db.commit()
        return cid

    def update(self, cid: str, **fields: Any) -> None:
        cols, vals = [], []
        for k, v in fields.items():
            cols.append(f"{k}=?")
            vals.append(json.dumps(v, default=str) if k in JSON_COLS and v is not None else v)
        with self.lock:
            self.db.execute(f"UPDATE cases SET {', '.join(cols)} WHERE id=?", vals + [cid])
            self.db.commit()

    def _row(self, r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        for k in JSON_COLS:
            d[k] = json.loads(d[k]) if d.get(k) else None
        return d

    def get(self, cid: str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
            if not r:
                return None
            d = self._row(r)
            d["reviews"] = [dict(x) | {"edited": json.loads(x["edited"]) if x["edited"] else None}
                            for x in self.db.execute("SELECT * FROM reviews WHERE case_id=? ORDER BY action_index", (cid,))]
            d["ratings"] = [dict(x) for x in self.db.execute("SELECT * FROM ratings WHERE case_id=? ORDER BY ts", (cid,))]
        return d

    def list(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        q = "SELECT id, alert_id, created_at, finished_at, status, stage, path, alert, decision, report, timings FROM cases"
        args: list[Any] = []
        if status:
            q += " WHERE status=?"
            args.append(status)
        q += " ORDER BY created_at DESC LIMIT ?"
        with self.lock:
            rows = self.db.execute(q, args + [limit]).fetchall()
            out = []
            for r in rows:
                d = self._row(r)
                rep = d.get("report") or {}
                acts = rep.get("actions") or []
                done = {x["action_index"] for x in self.db.execute("SELECT action_index FROM reviews WHERE case_id=?", (d["id"],))}
                d["summary"] = {"severity": rep.get("severity"), "disposition": (d.get("decision") or {}).get("disposition"),
                                "category": (d.get("decision") or {}).get("category_name"),
                                "actions": len(acts), "reviewed": len(done),
                                "needs_review": any(a["index"] not in done for a in acts)}
                al = d.pop("alert") or {}
                d["title"] = al.get("rule_name") or al.get("rule_id") or d["alert_id"]
                d["host"] = al.get("host")
                d["description"] = (al.get("description") or "")[:160]
                d["rated"] = bool(self.db.execute("SELECT 1 FROM ratings WHERE case_id=? LIMIT 1", (d["id"],)).fetchone())
                d.pop("report"), d.pop("decision")
                out.append(d)
        return out

    # ------------------------------------------------------------------------------ cache + seed (demo sync)

    def find_done(self, alert: dict[str, Any]) -> str | None:
        """Newest finished case for exactly this alert: lets the UI reopen a past run instead of paying for another."""
        with self.lock:
            for r in self.db.execute("SELECT id, alert FROM cases WHERE alert_id=? AND status='done' ORDER BY created_at DESC",
                                     (alert["alert_id"],)):
                if json.loads(r["alert"]) == alert:
                    return r["id"]
        return None

    def count(self) -> int:
        with self.lock:
            return self.db.execute("SELECT COUNT(*) c FROM cases").fetchone()["c"]

    def respread_timestamps(self, days: int = 10, seed: int = 7, start: str | None = None, end: str | None = None) -> int:
        """DEMO ONLY: give finished cases created_at/finished_at spread over the last `days` days, with a bursty,
        exponentially growing volume (a few quiet days, then spikes), so the Overview chart looks like a real week.
        The times are simulated; the reports, reviews and audit chain are not touched."""
        import math
        import random
        rng = random.Random(seed)
        now = datetime.now(timezone.utc)
        if end:                                   # optional window: start/end are YYYY-MM-DD (end day included)
            now = datetime.fromisoformat(end).replace(tzinfo=timezone.utc, hour=23, minute=59, second=0)
            if start:
                days = (now.date() - datetime.fromisoformat(start).date()).days + 1
        weights = [math.exp(2.8 * d / days) * rng.uniform(0.35, 1.9) for d in range(days)]          # d = 0 oldest .. days-1 today
        with self.lock:
            rows = self.db.execute("SELECT id, timings FROM cases WHERE status='done' ORDER BY id").fetchall()
            for r in rows:
                d = rng.choices(range(days), weights)[0]
                sec = int(min(max(rng.gauss(14 * 3600, 4.5 * 3600), 0), 86399))
                base = (now - timedelta(days=days - 1 - d)).replace(hour=0, minute=0, second=0, microsecond=0)
                t = base + timedelta(seconds=sec)
                if t > now:
                    t = now - timedelta(minutes=rng.randint(1, 90))
                took = (json.loads(r["timings"]).get("total") if r["timings"] else None) or 5.0
                self.db.execute("UPDATE cases SET created_at=?, finished_at=? WHERE id=?",
                                (t.isoformat(timespec="seconds"), (t + timedelta(seconds=took)).isoformat(timespec="seconds"), r["id"]))
            self.db.commit()
        return len(rows)

    def export_seed(self, path: Path) -> None:
        """Write finished cases + their reviews, ratings and the audit chain to one JSON file that is committed to git."""
        with self.lock:
            data = {t: [dict(r) for r in self.db.execute(q)] for t, q in (
                ("cases", "SELECT * FROM cases WHERE status='done' ORDER BY created_at"),
                ("reviews", "SELECT * FROM reviews WHERE case_id IN (SELECT id FROM cases WHERE status='done') ORDER BY id"),
                ("ratings", "SELECT * FROM ratings WHERE case_id IN (SELECT id FROM cases WHERE status='done')"),
                ("audit", "SELECT * FROM audit ORDER BY seq"))}
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
        tmp.replace(path)

    def import_seed(self, path: Path) -> int:
        data = json.loads(path.read_text(encoding="utf-8"))
        with self.lock:
            for table in ("cases", "reviews", "ratings", "audit"):
                for row in data.get(table, []):
                    cols = list(row)
                    self.db.execute(f"INSERT OR IGNORE INTO {table}({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                                    [row[c] for c in cols])
            self.db.commit()
        return len(data.get("cases", []))

    # ------------------------------------------------------------------------------ review gate

    def review(self, cid: str, index: int, decision: str, reviewer_id: str, reviewer_role: str = "analyst",
               notes: str = "", edited: dict[str, Any] | None = None) -> dict[str, Any]:
        if decision not in ("approve", "reject", "edit"):
            raise ReviewError("decision must be approve, reject or edit")
        if not reviewer_id.strip():
            raise ReviewError("reviewer_id is required")
        case = self.get(cid)
        if not case or not case.get("report"):
            raise ReviewError("case not found or not finished")
        actions = case["report"]["actions"]
        if not (0 <= index < len(actions)):
            raise ReviewError("action index out of range")
        act = dict(actions[index])
        if any(r["action_index"] == index for r in case["reviews"]):
            raise ReviewError("this action was already reviewed")
        if decision in ("approve", "edit") and act["requires_senior_approval"] and reviewer_role != SENIOR:
            raise ReviewError("this action is high risk and needs a senior analyst")
        if decision == "edit":
            if not edited or edited.get("action") not in ACTIONS or not str(edited.get("target", "")).strip():
                raise ReviewError("edit needs a valid action and target")
            if edited["action"] != act["action"] and edited["action"] in ("isolate_host", "disable_user") \
                    and reviewer_role != SENIOR:
                raise ReviewError("changing to a disruptive action needs a senior analyst")
            act.update(action=edited["action"], target=str(edited["target"]).strip())
        status = "REJECTED" if decision == "reject" else "SIMULATED_EXECUTED"
        with self.lock:
            self.db.execute("INSERT INTO reviews(case_id, action_index, decision, reviewer_id, reviewer_role, notes, edited, ts)"
                            " VALUES (?,?,?,?,?,?,?,?)", (cid, index, decision, reviewer_id.strip(), reviewer_role, notes[:1000],
                                                          json.dumps(edited) if edited else None, _now()))
            rec = self._audit(cid, act["action"], act["target"], decision, reviewer_id.strip(), reviewer_role, status)
            self.db.commit()
        return rec

    def _audit(self, cid, action, target, decision, reviewer, role, status) -> dict[str, Any]:
        prev = self.db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = prev["hash"] if prev else "GENESIS"
        ts = _now()
        body = json.dumps([ts, cid, action, target, decision, reviewer, role, status, 1, prev_hash])
        h = hashlib.sha256(body.encode()).hexdigest()
        cur = self.db.execute("INSERT INTO audit(ts, case_id, action, target, decision, reviewer_id, reviewer_role, status,"
                              " is_simulation, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              (ts, cid, action, target, decision, reviewer, role, status, 1, prev_hash, h))
        return {"seq": cur.lastrowid, "ts": ts, "case_id": cid, "action": action, "target": target, "decision": decision,
                "reviewer_id": reviewer, "reviewer_role": role, "status": status, "is_simulation": True,
                "prev_hash": prev_hash, "hash": h}

    def audit(self, limit: int = 200) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))]

    def verify_audit(self) -> dict[str, Any]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM audit ORDER BY seq ASC").fetchall()
        prev = "GENESIS"
        for r in rows:
            body = json.dumps([r["ts"], r["case_id"], r["action"], r["target"], r["decision"], r["reviewer_id"],
                               r["reviewer_role"], r["status"], 1, prev])
            if r["prev_hash"] != prev or hashlib.sha256(body.encode()).hexdigest() != r["hash"]:
                return {"ok": False, "broken_at_seq": r["seq"], "records": len(rows)}
            prev = r["hash"]
        return {"ok": True, "records": len(rows)}

    # ------------------------------------------------------------------------------ ratings and metrics

    def rate(self, cid: str, clarity: int, usefulness: int, accuracy: int, reviewer_id: str, notes: str = "") -> None:
        for v in (clarity, usefulness, accuracy):
            if not 1 <= v <= 5:
                raise ReviewError("ratings are 1-5")
        with self.lock:
            if not self.db.execute("SELECT 1 FROM cases WHERE id=?", (cid,)).fetchone():
                raise ReviewError("case not found")
            self.db.execute("INSERT OR REPLACE INTO ratings VALUES (?,?,?,?,?,?,?)",
                            (cid, clarity, usefulness, accuracy, notes[:500], reviewer_id, _now()))
            self.db.commit()

    def stats(self) -> dict[str, Any]:
        with self.lock:
            n = self.db.execute("SELECT COUNT(*) c FROM cases").fetchone()["c"]
            done = self.db.execute("SELECT COUNT(*) c FROM cases WHERE status='done'").fetchone()["c"]
            rv = {r["decision"]: r["c"] for r in self.db.execute("SELECT decision, COUNT(*) c FROM reviews GROUP BY decision")}
            rt = self.db.execute("SELECT COUNT(*) c, AVG(clarity) a, AVG(usefulness) b, AVG(accuracy) d FROM ratings").fetchone()
            tm = [json.loads(r["timings"]).get("total") for r in
                  self.db.execute("SELECT timings FROM cases WHERE status='done' AND timings IS NOT NULL")]
        tm = sorted(x for x in tm if x is not None)
        return {"cases": n, "done": done, "reviews": rv,
                "ratings": {"count": rt["c"], "clarity": rt["a"], "usefulness": rt["b"], "accuracy": rt["d"]},
                "time_to_report_s": {"median": tm[len(tm) // 2] if tm else None, "max": tm[-1] if tm else None}}
