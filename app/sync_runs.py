"""Source health: one row per run of each vulnerability-data sync (table ``sync_runs``).

Every sync calls ``run(source)`` as a context manager; the row is written when the run starts (so a run in progress
shows), and finished with ok / items / error at the end. The newest ``KEEP`` rows per source are kept.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Iterator

from app.db import get_db, now

log = logging.getLogger("eos.sync_runs")

KEEP = 200
SOURCES = ("cvelist", "cvelist-backfill", "nvd", "epss", "kev", "cwe", "capec", "attack", "ctid", "d3fend", "ghsa", "cpe-refill", "msf", "edb")


class Run:
    def __init__(self, source: str) -> None:
        self.source = source
        self.items = 0
        self.error: str | None = None
        self.id: int | None = None

    def fail(self, message: str) -> None:
        self.error = (self.error + "; " if self.error else "") + str(message)[:300]


@contextmanager
def run(source: str) -> Iterator[Run]:
    r = Run(source)
    try:
        with get_db() as db:
            r.id = db.execute("INSERT INTO sync_runs (source, started_at) VALUES (?, ?)", (source[:60], now())).lastrowid
    except Exception:  # health logging must never stop a sync
        log.exception("sync_runs: could not record the start of %s", source)
    try:
        yield r
    except Exception as exc:
        r.fail(f"{type(exc).__name__}: {exc}")
        raise
    finally:
        finish(r)


def finish(r: Run) -> None:
    if r.id is None:
        return
    try:
        with get_db() as db:
            db.execute("UPDATE sync_runs SET finished_at = ?, ok = ?, items = ?, error = ? WHERE id = ?",
                       (now(), 0 if r.error else 1, int(r.items), (r.error or None) and r.error[:500], r.id))
            db.execute("DELETE FROM sync_runs WHERE source = ? AND id NOT IN "
                       "(SELECT id FROM sync_runs WHERE source = ? ORDER BY started_at DESC, id DESC LIMIT ?)",
                       (r.source, r.source, KEEP))
    except Exception:
        log.exception("sync_runs: could not record the end of %s", r.source)


def latest(db) -> list[dict]:
    """The newest run of every source, plus how many of its last 10 runs failed."""
    out = []
    for row in db.execute("SELECT s.* FROM sync_runs s JOIN (SELECT source, MAX(id) AS id FROM sync_runs GROUP BY source) m "
                          "ON m.id = s.id ORDER BY s.source"):
        d = dict(row)
        d["recent_failures"] = db.execute(
            "SELECT COUNT(*) FROM (SELECT ok, finished_at FROM sync_runs WHERE source = ? ORDER BY id DESC LIMIT 10) "
            "WHERE ok = 0 AND finished_at IS NOT NULL", (d["source"],)).fetchone()[0]
        last_ok = db.execute("SELECT MAX(finished_at) FROM sync_runs WHERE source = ? AND ok = 1", (d["source"],)).fetchone()[0]
        d["last_ok"] = last_ok
        out.append(d)
    return out


def record(source: str, started_at: int, ok: bool, items: int = 0, error: str | None = None) -> None:
    """Write a finished run in one go (for syncs that keep their own start time)."""
    r = Run(source)
    try:
        with get_db() as db:
            r.id = db.execute("INSERT INTO sync_runs (source, started_at) VALUES (?, ?)", (source[:60], started_at)).lastrowid
    except Exception:
        log.exception("sync_runs: could not record %s", source)
        return
    r.items, r.error = items, (None if ok else (error or "failed"))
    finish(r)
