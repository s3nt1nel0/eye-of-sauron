"""Type-ahead lookups for the 🔎 CVEs filters: every weakness (CWE) by number or name, and vendors / products by any
part of their name (asked 2026-12-16: "filter CWEs by name or number, all of them" and "filter by vendor and/or
product"). Reads ``cwe_entries``, ``cve_cwes`` and ``cve_products``; writes nothing.

The lists are small enough to hold in memory (about 1,500 CWEs; the distinct vendor / product pairs), so a "contains"
search is a scan of a Python list instead of a 1 s LIKE '%x%' over 1.2 million ``cve_products`` rows. Each list is
rebuilt when its table's row count or newest rowid changes, checked at most once a minute.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time

log = logging.getLogger(__name__)

TTL = 60  # seconds between checks that the tables changed
LIMIT = 12
_lock = threading.Lock()
_cache: dict[str, dict] = {}
KEY_RE = re.compile(r"[^a-z0-9]+")
CWE_TEXT = re.compile(r"^\s*(?:cwe)?[-\s]*(\d{1,5})\s*$", re.I)


def _norm(text: str) -> str:
    return KEY_RE.sub("", (text or "").lower())


def _words(text: str) -> str:
    """Lower case, punctuation as spaces, padded: "Cross-site" and "cross site" match alike."""
    return " " + " ".join(KEY_RE.sub(" ", (text or "").lower()).split()) + " "


def _stamp(db: sqlite3.Connection, table: str) -> tuple:
    return tuple(db.execute(f"SELECT COUNT(*), MAX(rowid) FROM {table}").fetchone())  # nosec B608 - fixed table names


def _cached(db: sqlite3.Connection, name: str, table: str, build) -> list:
    t = time.monotonic()
    with _lock:
        c = _cache.get(name)
        if c and t - c["at"] < TTL:
            return c["data"]
    stamp = _stamp(db, table)
    with _lock:
        c = _cache.get(name)
        if c and c["stamp"] == stamp:
            c["at"] = t
            return c["data"]
    data = build(db)
    with _lock:
        _cache[name] = {"at": t, "stamp": stamp, "data": data}
    return data


def _terms(details: str | None) -> list[str]:
    """MITRE's alternate terms for a weakness ("Cross-site Scripting", "XSS", "SQLi"), first ones first."""
    try:
        d = json.loads(details or "{}")
    except ValueError:
        return []
    terms = d.get("alternate_terms") if isinstance(d, dict) else None
    return [str(t.get("term", ""))[:80] for t in (terms or []) if isinstance(t, dict) and t.get("term")][:8]


def _cwe_list(db: sqlite3.Connection) -> list[dict]:
    counts = {int(k): v for k, v in db.execute("SELECT cwe_id, COUNT(*) FROM cve_cwes GROUP BY cwe_id")}
    seen, out = set(), []
    for i, name, details in db.execute("SELECT id, COALESCE(name, ''), details FROM cwe_entries ORDER BY id"):
        i = int(i)
        seen.add(i)
        terms = _terms(details)
        out.append({"id": i, "name": name, "aka": terms[0] if terms else "", "n": counts.get(i, 0),
                    "k": _words(" ".join([name, *terms]))})
    for i, n in counts.items():  # a CWE on a CVE that the catalogue lacks
        if i not in seen:
            out.append({"id": i, "name": "", "aka": "", "n": n, "k": " "})
    return out


def cwes(db: sqlite3.Connection, text: str) -> list[dict]:
    """CWEs whose number starts with the digits typed ("79", "CWE-79") or whose name or MITRE alternate terms contain
    the words typed ("xss", "cross site", "sqli"), those with the most CVEs first; with nothing typed, the most common."""
    rows = _cached(db, "cwe", "cwe_entries", _cwe_list)
    text = (text or "").strip()
    m = CWE_TEXT.match(text)
    if m:
        digits = m.group(1)
        hits = [r for r in rows if str(r["id"]).startswith(digits)]
        hits.sort(key=lambda r: (str(r["id"]) != digits, -r["n"], r["id"]))
    elif text:
        words = _words(text).split()[:6]
        if not words:  # only punctuation typed
            return []
        hits = [r for r in rows if all(f" {w}" in r["k"] for w in words)]  # each word starts a word of the name
        hits.sort(key=lambda r: (-r["n"], r["id"]))
    else:
        hits = sorted(rows, key=lambda r: (-r["n"], r["id"]))
    return [{"id": r["id"], "name": r["name"], "aka": r["aka"], "n": r["n"]} for r in hits[:LIMIT]]


def _products(db: sqlite3.Connection) -> list[dict]:
    return [{"vk": r[0], "pk": r[1], "vl": r[2] or r[0], "pl": r[3] or r[1], "n": r[4]} for r in db.execute(
        "SELECT vendor_key, product_key, MIN(vendor_label), MIN(product_label), COUNT(*) FROM cve_products "  # MIN: "Fortinet" before "fortinet"
        "GROUP BY vendor_key, product_key")]


def _vendors(db: sqlite3.Connection) -> list[dict]:
    totals: dict[str, dict] = {}
    for r in db.execute("SELECT vendor_key, MIN(vendor_label), COUNT(DISTINCT cve_id) FROM cve_products GROUP BY vendor_key"):  # capitalised spelling first
        totals[r[0]] = {"key": r[0], "label": r[1] or r[0], "n": r[2]}
    return sorted(totals.values(), key=lambda v: -v["n"])


def vendors(db: sqlite3.Connection, text: str) -> list[dict]:
    """Vendors whose name contains the text typed (any part, spaces and punctuation ignored), most CVEs first; names
    that start with it come first."""
    rows = _cached(db, "vendors", "cve_products", _vendors)
    k = _norm(text)
    hits = [v for v in rows if k in v["key"]] if k else rows
    if k:
        hits = sorted(hits, key=lambda v: (not v["key"].startswith(k), -v["n"]))
    return [dict(v) for v in hits[:LIMIT]]


def products(db: sqlite3.Connection, text: str, vendor: str = "") -> list[dict]:
    """Products whose name contains the text typed, within one vendor when one is chosen, most CVEs first; with a
    vendor and nothing typed, that vendor's products."""
    rows = _cached(db, "products", "cve_products", _products)
    k, v = _norm(text), _norm(vendor)
    if not k and not v:
        return []
    hits = [p for p in rows if (not v or p["vk"] == v) and (not k or k in p["pk"])]
    hits.sort(key=lambda p: (bool(k) and not p["pk"].startswith(k), -p["n"]))
    return [{"vendor_key": p["vk"], "vendor_label": p["vl"], "key": p["pk"], "label": p["pl"], "n": p["n"]} for p in hits[:LIMIT]]


def warm() -> None:
    """Build the vendor and product lists in the background (about 3 s on 1.2 million rows) so the first keystroke in
    the 🔎 CVEs filters doesn't wait. Called when the CVE explorer loads its filter choices."""
    with _lock:
        if _cache.get("warming") or ("products" in _cache and "vendors" in _cache):
            return
        _cache["warming"] = {"at": time.monotonic()}

    def run() -> None:
        from app.db import get_db
        try:
            with get_db() as db:
                _cached(db, "vendors", "cve_products", _vendors)
                _cached(db, "products", "cve_products", _products)
        except Exception:  # noqa: BLE001 - a warm-up only; the first lookup builds the lists itself
            log.warning("vendor / product list warm-up failed", exc_info=True)
        finally:
            with _lock:
                _cache.pop("warming", None)

    threading.Thread(target=run, name="cve-lookup-warm", daemon=True).start()
