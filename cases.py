"""Case history stored in SQLite.

Each analysis becomes a case with a reference number (EHA-2026-0001), a SHA-256
hash of the exact evidence analysed, and an audit log, which supports the chain of custody.
"""

import hashlib
import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_ref      TEXT UNIQUE,
    created_at    TEXT NOT NULL,
    investigator  TEXT,
    source        TEXT,          -- 'pasted' or the uploaded file name
    notes         TEXT DEFAULT '',
    subject       TEXT,
    from_address  TEXT,
    origin_ip     TEXT,
    score         INTEGER,
    verdict       TEXT,
    level         TEXT,
    sha256        TEXT NOT NULL, -- hash of the original evidence bytes
    evidence      BLOB NOT NULL, -- exactly what was pasted/uploaded
    raw_headers   TEXT NOT NULL, -- header section, for display
    result_json   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id   INTEGER NOT NULL REFERENCES cases(id),
    at        TEXT NOT NULL,
    action    TEXT NOT NULL,
    by_whom   TEXT
);
"""


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def sha256_of(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _to_json(result):
    def default(obj):
        if isinstance(obj, datetime):
            return {"__dt__": obj.isoformat()}
        raise TypeError(type(obj))
    return json.dumps(result, default=default)


def _from_json(text):
    def hook(obj):
        if set(obj) == {"__dt__"}:
            return datetime.fromisoformat(obj["__dt__"])
        return obj
    return json.loads(text, object_hook=hook)


class CaseStore:
    def __init__(self, path):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def _log(self, conn, case_id, action, by_whom):
        conn.execute("INSERT INTO audit_log (case_id, at, action, by_whom) VALUES (?,?,?,?)",
                     (case_id, _now(), action, by_whom or "unknown"))

    def create(self, result, raw_headers, evidence, investigator=None, source="pasted"):
        """evidence = the original bytes (uploaded file or pasted text)."""
        p, risk = result["parsed"], result["risk"]
        evidence_hash = sha256_of(evidence)
        with self._conn() as c:
            cur = c.execute(
                """INSERT INTO cases (created_at, investigator, source, subject, from_address, origin_ip,
                                      score, verdict, level, sha256, evidence, raw_headers, result_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (_now(), investigator, source, p["subject"], p["from_address"], p["origin_ip"],
                 risk["score"], risk["verdict"], risk["level"], evidence_hash, evidence, raw_headers,
                 _to_json(result)))
            case_id = cur.lastrowid
            ref = f"EHA-{datetime.now().year}-{case_id:04d}"
            c.execute("UPDATE cases SET case_ref=? WHERE id=?", (ref, case_id))
            self._log(c, case_id, f"Case created from {source}; evidence SHA-256 {evidence_hash}", investigator)
        return case_id

    def get(self, case_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
            if not row:
                return None
            case = dict(row)
            case["result"] = _from_json(case.pop("result_json"))
            case["audit"] = [dict(r) for r in c.execute(
                "SELECT * FROM audit_log WHERE case_id=? ORDER BY id", (case_id,))]
        case["integrity_ok"] = sha256_of(case["evidence"]) == case["sha256"]
        case["evidence_size"] = len(case.pop("evidence"))
        return case

    def list(self, search=None):
        sql = "SELECT id, case_ref, created_at, investigator, subject, from_address, origin_ip, score, verdict, level FROM cases"
        args = ()
        if search:
            sql += " WHERE case_ref LIKE ? OR subject LIKE ? OR from_address LIKE ? OR origin_ip LIKE ?"
            args = (f"%{search}%",) * 4
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql + " ORDER BY id DESC", args)]

    def stats(self, weeks=8, top=8, today=None):
        """Summary figures for the charts on the cases page."""
        today = today or datetime.now(timezone.utc).date()
        this_monday = today - timedelta(days=today.weekday())
        per_week = {this_monday - timedelta(weeks=i): 0 for i in reversed(range(weeks))}
        levels = {"high": 0, "medium": 0, "low": 0}
        flags = Counter()
        with self._conn() as c:
            rows = c.execute("SELECT created_at, level, result_json FROM cases").fetchall()
        for row in rows:
            day = datetime.strptime(row["created_at"][:10], "%Y-%m-%d").date()
            monday = day - timedelta(days=day.weekday())
            if monday in per_week:
                per_week[monday] += 1
            levels[row["level"]] = levels.get(row["level"], 0) + 1
            findings = _from_json(row["result_json"])["risk"]["findings"]
            # Count each red flag once per case; low-severity notes aren't red flags
            flags.update({f["title"] for f in findings if f["severity"] != "low"})
        ranked = sorted(flags.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
        return {
            "total": len(rows),
            "levels": levels,
            "weeks": [{"label": f"{d.day} {d:%b}", "count": n} for d, n in per_week.items()],
            "week_max": max(per_week.values(), default=0),
            "flags": [{"title": t, "count": n} for t, n in ranked],
        }

    def get_evidence(self, case_id):
        with self._conn() as c:
            row = c.execute("SELECT evidence, source, case_ref FROM cases WHERE id=?", (case_id,)).fetchone()
        return dict(row) if row else None

    def update_notes(self, case_id, notes, by_whom=None):
        with self._conn() as c:
            c.execute("UPDATE cases SET notes=? WHERE id=?", (notes, case_id))
            self._log(c, case_id, "Investigator notes updated", by_whom)

    def log_action(self, case_id, action, by_whom=None):
        with self._conn() as c:
            self._log(c, case_id, action, by_whom)

    def delete(self, case_id):
        with self._conn() as c:
            c.execute("DELETE FROM audit_log WHERE case_id=?", (case_id,))
            c.execute("DELETE FROM cases WHERE id=?", (case_id,))
