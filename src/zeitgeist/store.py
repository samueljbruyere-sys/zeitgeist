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

    def stats(self, hours=24) -> dict:
        """Aggregates for the dashboard charts."""
        import time as _t
        with self.lock:
            cats = self.conn.execute(
                "SELECT category, COUNT(*) c FROM events GROUP BY category ORDER BY c DESC").fetchall()
            sevs = self.conn.execute(
                "SELECT severity, COUNT(*) c FROM events GROUP BY severity ORDER BY c DESC").fetchall()
            alert_sevs = self.conn.execute(
                "SELECT severity, COUNT(*) c FROM alerts WHERE status='open' GROUP BY severity ORDER BY c DESC").fetchall()
            since = _t.time() - hours * 3600
            hourly_rows = self.conn.execute(
                "SELECT strftime('%H', ts, 'unixepoch', 'localtime') h, COUNT(*) c FROM events WHERE ts>=? GROUP BY h",
                (since,)).fetchall()
            top_dns = self.conn.execute(
                "SELECT json_extract(target_json,'$.domain') d, COUNT(*) c FROM events "
                "WHERE event_type='net.dns' AND d IS NOT NULL GROUP BY d ORDER BY c DESC LIMIT 8").fetchall()
            top_exec = self.conn.execute(
                "SELECT json_extract(actor_json,'$.exe') e, COUNT(*) c FROM events "
                "WHERE event_type='audit.execve' AND e IS NOT NULL GROUP BY e ORDER BY c DESC LIMIT 8").fetchall()
            dest_rows = self.conn.execute(
                "SELECT json_extract(target_json,'$.a') a, json_extract(target_json,'$.b') b, COUNT(*) c, "
                "COALESCE(SUM(json_extract(details_json,'$.bytes')),0) by FROM events "
                "WHERE event_type='net.flow' GROUP BY a, b").fetchall()
            agg = {}
            for r in dest_rows:
                a, b = r["a"] or "", r["b"] or ""
                remote = b if a.startswith("192.168.50.50:") else a
                e = agg.setdefault(remote, {"name": remote, "count": 0, "bytes": 0})
                e["count"] += r["c"]; e["bytes"] += r["by"] or 0
            top_dest = sorted(agg.values(), key=lambda x: -x["bytes"])[:8]
            auth = self.conn.execute(
                "SELECT event_type, COUNT(*) c FROM events WHERE category='auth' GROUP BY event_type ORDER BY c DESC").fetchall()
        now_h = _t.localtime()
        by_hour = {r["h"]: r["c"] for r in hourly_rows} if hourly_rows and "h" in hourly_rows[0].keys() else {}
        hourly = []
        for i in range(hours - 1, -1, -1):
            h = (_t.localtime(_t.time() - i * 3600).tm_hour)
            hourly.append({"hour": f"{h:02d}:00", "count": by_hour.get(f"{h:02d}", 0)})
        return {
            "categories": [{"name": r["category"], "count": r["c"]} for r in cats],
            "severities": [{"name": r["severity"], "count": r["c"]} for r in sevs],
            "alert_severities_open": [{"name": r["severity"], "count": r["c"]} for r in alert_sevs],
            "hourly_24h": hourly,
            "top_dns": [{"name": r["d"], "count": r["c"]} for r in top_dns],
            "top_exec": [{"name": r["e"], "count": r["c"]} for r in top_exec],
            "top_destinations": top_dest,
            "auth": [{"name": r["event_type"], "count": r["c"]} for r in auth],
        }

    def events_since(self, event_type, seconds=600, limit=500):
        sql = "SELECT * FROM events WHERE event_type=? AND ts>=? ORDER BY id DESC LIMIT ?"
        with self.lock:
            rows = self.conn.execute(sql, (event_type, time.time() - seconds, int(limit))).fetchall()
        return [self._row(r) for r in rows]

    def count_where(self, sql_where, args=()):
        with self.lock:
            return self.conn.execute(f"SELECT COUNT(*) FROM events WHERE {sql_where}", args).fetchone()[0]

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
