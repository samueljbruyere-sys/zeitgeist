"""Import the GNOME Zeitgeist activity DB into our store (takeover step)."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from .store import Store


def main():
    src = Path.home() / ".local/share/zeitgeist/activity.sqlite"
    if not src.exists():
        print(f"nothing to import: {src} not found")
        return 0
    store = Store(Path.home() / ".local/share/zeitgeist/zeitgeist.db")
    conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    n = 0
    try:
        rows = conn.execute("SELECT * FROM event ORDER BY id").fetchall()
    except Exception as e:  # noqa: BLE001
        print(f"import failed: {e}")
        return 1
    for r in rows:
        d = dict(r)
        store.add_event(source="gnome-zeitgeist", category="system",
                        event_type="activity.imported", severity="info",
                        details=d, raw=str(d)[:1000])
        n += 1
    print(f"imported {n} events from {src}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
