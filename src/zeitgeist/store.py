"""Event store: SQLite, append-only, hash-chained (tamper-evident)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    host       TEXT NOT NULL,
    source     TEXT NOT NULL,
    category   TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'info',
    outcome    TEXT,
    actor_json TEXT,
    target_json TEXT,
    details_json TEXT,
    raw        TEXT,
    tags       TEXT,
    fingerprint TEXT,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_cat ON events(category, ts);
CREATE INDEX IF NOT EXISTS idx_events_fp ON events(fingerprint);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    rule       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    title      TEXT NOT NULL,
    detail     TEXT,
    fingerprint TEXT,
    status     TEXT NOT NULL DEFAULT 'open',
    note       TEXT,
    event_id   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, ts);
"""

GENESIS = "0" * 64


def _h(prev: str, payload: str) -> str:
    return hashlib.sha256(f"{prev}:{payload}".encode()).hexdigest()


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self.host = os.uname().nodename if hasattr(os, "uname") else "unknown"

    # -- events ---------------------------------------------------------
    def add_event(self, *, source, category, event_type, severity="info",
                  outcome=None, actor=None, target=None, details=None,
                  raw=None, tags=None, ts=None) -> int:
        ts = ts or time.time()
        details = details or {}
        actor = actor or {}
        target = target or {}
        tags = tags or []
        fingerprint = _h("", f"{category}|{event_type}|{json.dumps(target, sort_keys=True)}")[:16]
        payload = json.dumps({
            "ts": ts, "source": source, "category": category,
            "event_type": event_type, "severity": severity,
            "actor": actor, "target": target, "details": details,
        }, sort_keys=True, default=str)
        with self.lock:
            row = self.conn.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            digest = _h(prev, payload)
            cur = self.conn.execute(
                """INSERT INTO events(ts,host,source,category,event_type,severity,outcome,
                   actor_json,target_json,details_json,raw,tags,fingerprint,prev_hash,hash)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, self.host, source, category, event_type, severity, outcome,
                 json.dumps(actor, default=str), json.dumps(target, default=str),
                 json.dumps(details, default=str), (raw or "")[:8192],
                 ",".join(tags), fingerprint, prev, digest))
            self.conn.commit()
            return cur.lastrowid

    def query_events(self, *, category=None, q=None, limit=100, since=None, before_id=None):
        sql, args = "SELECT * FROM events WHERE 1=1", []
        if category:
            sql += " AND category=?"; args.append(category)
        if since:
            sql += " AND ts>=?"; args.append(since)
        if before_id:
            sql += " AND id<?"; args.append(before_id)
        if q:
            sql += " AND (event_type LIKE ? OR details_json LIKE ? OR raw LIKE ? OR target_json LIKE ?)"
            args += [f"%{q}%"] * 4
        sql += " ORDER BY id DESC LIMIT ?"; args.append(int(limit))
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        return [self._row(r) for r in rows]

    @staticmethod
    def _row(r) -> dict:
        d = dict(r)
        for k in ("actor_json", "target_json", "details_json"):
            try:
                d[k.replace("_json", "")] = json.loads(d.pop(k) or "{}")
            except Exception:
                d[k.replace("_json", "")] = {}
        d["tags"] = [t for t in (d.get("tags") or "").split(",") if t]
        return d

    def count(self, category=None) -> int:
        with self.lock:
            if category:
                return self.conn.execute("SELECT COUNT(*) FROM events WHERE category=?", (category,)).fetchone()[0]
            return self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def verify_chain(self, limit=100000) -> dict:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id,ts,source,category,event_type,severity,actor_json,target_json,details_json,prev_hash,hash "
                "FROM events ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
        prev = GENESIS
        broken = []
        for r in rows:
            payload = json.dumps({
                "ts": r["ts"], "source": r["source"], "category": r["category"],
                "event_type": r["event_type"], "severity": r["severity"],
                "actor": json.loads(r["actor_json"] or "{}"),
                "target": json.loads(r["target_json"] or "{}"),
                "details": json.loads(r["details_json"] or "{}"),
            }, sort_keys=True, default=str)
            # NOTE: actor/target/details were dumped with default=str at insert;
            # verify recomputes from stored JSON text semantics via stored strings.
            expect = _h(prev, payload)
            if expect != r["hash"] or r["prev_hash"] != prev:
                broken.append(r["id"])
                if len(broken) > 20:
                    break
            prev = r["hash"]
        return {"checked": len(rows), "broken": broken, "ok": not broken}

    # -- alerts ---------------------------------------------------------
    def add_alert(self, *, rule, severity, title, detail="", fingerprint="", event_id=None):
        with self.lock:
            # dedup open alerts with same fingerprint+rule in last hour
            row = self.conn.execute(
                "SELECT id FROM alerts WHERE rule=? AND fingerprint=? AND status='open' AND ts>? ORDER BY id DESC LIMIT 1",
                (rule, fingerprint, time.time() - 3600)).fetchone()
            if row:
                return row[0]
            cur = self.conn.execute(
                "INSERT INTO alerts(ts,rule,severity,title,detail,fingerprint,status,event_id) VALUES (?,?,?,?,?,?, 'open', ?)",
                (time.time(), rule, severity, title, detail, fingerprint, event_id))
            self.conn.commit()
            return cur.lastrowid

    def query_alerts(self, *, status=None, limit=100):
        sql, args = "SELECT * FROM alerts WHERE 1=1", []
        if status:
            sql += " AND status=?"; args.append(status)
        sql += " ORDER BY id DESC LIMIT ?"; args.append(int(limit))
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def set_alert_status(self, alert_id: int, status: str, note: str = ""):
        with self.lock:
            self.conn.execute("UPDATE alerts SET status=?, note=? WHERE id=?", (status, note, alert_id))
            self.conn.commit()

    def open_alert_count(self) -> int:
        with self.lock:
            return self.conn.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]

    def kv_get(self, k):
        with self.lock:
            r = self.conn.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
            return r[0] if r else None

    def kv_set(self, k, v):
        with self.lock:
            self.conn.execute("INSERT INTO kv(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
            self.conn.commit()
