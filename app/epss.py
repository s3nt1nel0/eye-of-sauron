"""FIRST EPSS (Exploit Prediction Scoring System): the daily probability that a CVE is exploited in the next 30 days.

Source: FIRST's daily bulk file, https://epss.empiricalsecurity.com/epss_scores-current.csv.gz (it redirects to the
dated file; FIRST asks bulk users to read this CSV rather than the API). First line ``#model_version:...,
score_date:...``, then ``cve,epss,percentile`` (both 0-1). EPSS model v5 (v2026.06.15) is in use since 2026-06-15;
scores before that date came from an older model and are not directly comparable.

Stored: ``cves.epss`` / ``epss_pct`` / ``epss_date`` (the newest), and ``epss_history`` - a row whenever a CVE's score
moves by 0.01 or more since its last row (the first row is the baseline; scores under 0.01 start no history),
kept for 180 days (each CVE's newest row is always kept). Read once a day.
"""

from __future__ import annotations

import logging
import re
import zlib

from app import netguard
from app.config import get_settings
from app.cve_sync import CVE_ID_RE, SyncError, get_state, set_state
from app.db import get_db

log = logging.getLogger("eos.epss")

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MAX_GZ = 40 * 1024 * 1024
MAX_CSV = 200 * 1024 * 1024
MOVE = 0.01
KEEP_DAYS = 180
CHUNK = 20000
HEAD_RE = re.compile(r"model_version:([\w.\-]{1,40}),\s*score_date:(\d{4}-\d{2}-\d{2})")


def parse(blob: bytes) -> tuple[str, str, list[tuple[str, float, float]]]:
    """(model version, score date, [(cve, epss, percentile)]) from the gzip file; bounded decompression."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    text = d.decompress(blob, MAX_CSV + 1)
    if len(text) > MAX_CSV or d.unconsumed_tail:
        raise SyncError("EPSS file too large")
    lines = text.decode("utf-8", "replace").splitlines()
    if len(lines) < 3:
        raise SyncError("EPSS file is empty")
    m = HEAD_RE.search(lines[0])
    if not m:
        raise SyncError("EPSS file: unexpected first line")
    if lines[1].strip().lower() != "cve,epss,percentile":
        raise SyncError("EPSS file: unexpected columns")
    rows = []
    for line in lines[2:]:
        parts = line.split(",")
        if len(parts) != 3 or not CVE_ID_RE.match(parts[0]):
            continue
        try:
            e, p = float(parts[1]), float(parts[2])
        except ValueError:
            continue
        if 0 <= e <= 1 and 0 <= p <= 1:
            rows.append((parts[0], e, p))
    if len(rows) < 1000:
        raise SyncError("EPSS file looks incomplete")
    return m.group(1), m.group(2), rows


def store(model: str, day: str, rows: list[tuple[str, float, float]]) -> dict:
    with get_db() as db:
        db.execute("CREATE TEMP TABLE IF NOT EXISTS epss_new (cve_id TEXT PRIMARY KEY, epss REAL, pct REAL) WITHOUT ROWID")
        db.execute("DELETE FROM epss_new")
        db.executemany("INSERT OR REPLACE INTO epss_new (cve_id, epss, pct) VALUES (?, ?, ?)", rows)
        ids = sorted(r[0] for r in rows)  # text order, so BETWEEN chunks partition the set
        updated = 0
        for start in range(0, len(ids), CHUNK):  # short write transactions
            lo, hi = ids[start], ids[min(start + CHUNK, len(ids)) - 1]
            updated += db.execute(
                "UPDATE cves SET epss = n.epss, epss_pct = n.pct, epss_date = ? FROM epss_new n "
                "WHERE cves.id = n.cve_id AND n.cve_id BETWEEN ? AND ? "
                "AND (cves.epss IS NOT n.epss OR cves.epss_pct IS NOT n.pct OR cves.epss_date IS NOT ?)",
                (day, min(lo, hi), max(lo, hi), day)).rowcount
            db.commit()
        moved = db.execute(
            "INSERT OR REPLACE INTO epss_history (cve_id, day, epss, epss_pct) "
            "SELECT n.cve_id, ?, n.epss, n.pct FROM epss_new n WHERE ABS(n.epss - COALESCE("
            "(SELECT h.epss FROM epss_history h WHERE h.cve_id = n.cve_id AND h.day < ? ORDER BY h.day DESC LIMIT 1), 0)) >= ?",
            (day, day, MOVE)).rowcount
        db.commit()
        pruned = db.execute(
            "DELETE FROM epss_history WHERE day < date(?, ?) AND day < "
            "(SELECT MAX(x.day) FROM epss_history x WHERE x.cve_id = epss_history.cve_id)",
            (day, f"-{KEEP_DAYS} days")).rowcount
        db.execute("DROP TABLE IF EXISTS epss_new")
        set_state(db, "epss_day", day)
        set_state(db, "epss_model", model)
    return {"day": day, "model": model, "scores": len(rows), "updated": updated, "history_rows": moved, "pruned": pruned}


def sync(force: bool = False) -> dict:
    resp = netguard.request("GET", URL, headers={"User-Agent": get_settings().user_agent}, timeout=120, max_bytes=MAX_GZ)
    if resp.status_code != 200:
        raise SyncError(f"EPSS: HTTP {resp.status_code}")
    model, day, rows = parse(resp.content)
    with get_db() as db:
        if not force and get_state(db, "epss_day", "") == day:
            return {"day": day, "model": model, "scores": len(rows), "updated": 0, "unchanged": True}
    out = store(model, day, rows)
    log.info("EPSS %s (%s): %d scores, %d CVEs updated, %d history rows", day, model, len(rows), out["updated"], out["history_rows"])
    return out
