"""Security advisories as structured data: CISA's CSAF 2.0 documents (ICS, medical-device, IT and vulnerability advisories).

Source: CISA's official CSAF repository, https://github.com/cisagov/CSAF (``csaf_files/{OT,IT,VA}/white/``). Each folder
has ``changes.csv`` (``"<year>/<file>.json","<timestamp>"``, newest first): only files changed since the last read are
downloaded (oldest first, so an interrupted first read resumes where it stopped), every 6 hours. The first read takes
the whole archive (~4,700 advisories since 2010) in the background, politely paced, in runs of MAX_PER_RUN files
10 minutes apart until it is done (about an hour).

Stored per advisory (table ``advisories``, id = CISA's tracking ID such as ``ICSA-26-335-01``): title, summary,
release / revision dates, vendor(s), products, critical-infrastructure sectors, the highest CVSS score, the advisory's
page, an environment estimate, and its CVEs (``advisory_cves``). The CVEs then count as OT in their environment score.
Every file is untrusted: paths are pattern-checked and built here, sizes capped, text length-capped and stored as
plain text, URLs normalised.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
import time

from app import cve_env, netguard
from app.config import get_settings
from app.cve_sync import CVE_ID_RE, SyncError, _text, _ts, get_state, set_state
from app.db import get_db

log = logging.getLogger("eos.advisories")

RAW = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/"
FOLDERS = (("OT", "ics"), ("IT", "it"), ("VA", "it"))
PATH_RE = re.compile(r"^\d{4}/[a-z0-9][a-z0-9\-]{2,60}\.json$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-:._]{2,60}$")
MAX_DOC = 25 * 1024 * 1024
PAUSE = 0.25          # seconds between file downloads (politeness on the first, large read)
MAX_PER_RUN = 1500    # files per run; the rest follow on the next runs


def _get(url: str, max_bytes: int) -> bytes:
    resp = netguard.request("GET", url, headers={"User-Agent": get_settings().user_agent}, timeout=60, max_bytes=max_bytes)
    if resp.status_code != 200:
        raise SyncError(f"{url.rsplit('/', 1)[-1]}: HTTP {resp.status_code}")
    return resp.content


def changes(folder: str) -> list[tuple[str, str]]:
    """[(path, timestamp)] from the folder's changes.csv (paths validated)."""
    text = _get(f"{RAW}{folder}/white/changes.csv", 20 * 1024 * 1024).decode("utf-8", "replace")
    out = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and PATH_RE.match(row[0].strip()):
            out.append((row[0].strip(), row[1].strip()[:40]))
    return out


def _branches(tree: dict) -> tuple[list[str], list[str]]:
    vendors: list[str] = []
    products: list[str] = []

    def walk(nodes, depth=0):
        for b in nodes or []:
            if not isinstance(b, dict) or depth > 8:
                continue
            cat, name = b.get("category"), _text(b.get("name"), 160)
            if cat == "vendor" and name and name not in vendors:
                vendors.append(name)
            elif cat == "product_name" and name and name not in products and len(products) < 60:
                products.append(name)
            walk(b.get("branches"), depth + 1)

    walk((tree or {}).get("branches"))
    return vendors, products


def parse(doc: dict, kind: str) -> dict | None:
    d = (doc or {}).get("document") or {}
    tracking = d.get("tracking") or {}
    adv_id = str(tracking.get("id") or "").strip()
    if not ID_RE.match(adv_id):
        return None
    notes = [n for n in d.get("notes") or [] if isinstance(n, dict)]
    summary = next((n.get("text") for n in notes if n.get("category") == "summary"), "") or ""
    sectors_text = next((n.get("text") for n in notes if str(n.get("title", "")).lower().startswith("critical infrastructure sector")), "")
    sectors = [s.strip()[:60] for s in str(sectors_text or "").split(",") if s.strip()][:20]
    vendors, products = _branches(doc.get("product_tree") or {})
    cves, scores = [], []
    for v in doc.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cve") or "")
        if CVE_ID_RE.match(cid) and cid not in cves:
            cves.append(cid)
        for s in v.get("scores") or []:
            for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                sc = ((s or {}).get(key) or {}).get("baseScore")
                if isinstance(sc, (int, float)) and not isinstance(sc, bool) and 0 <= sc <= 10:
                    scores.append(float(sc))
    url = ""
    for r in d.get("references") or []:
        if isinstance(r, dict) and r.get("category") == "self":
            try:
                url = netguard.normalize_url(str(r.get("url") or ""))
            except (netguard.UnsafeURLError, ValueError):
                url = ""
            if url:
                break
    medical = adv_id.upper().startswith("ICSMA")
    title = _text(d.get("title"), 300) or adv_id
    vendor_keys = {re.sub(r"[^a-z0-9]", "", v.lower()) for v in vendors}
    env = cve_env.score(f"{title}. {summary}", vendor_keys, (), "", ("medical" if medical else "ics") if kind == "ics" else "")
    publisher = d.get("publisher") or {}
    issuer = _text(publisher.get("name"), 40) or "CISA"
    return {"id": adv_id, "issuer": issuer, "kind": kind, "region": "US" if issuer.upper() == "CISA" else "",
            "title": title, "summary": _text(summary, 2000), "published": _ts(tracking.get("initial_release_date")),
            "updated": _ts(tracking.get("current_release_date")), "vendor": ", ".join(vendors)[:200],
            "products": products, "sectors": sectors, "env": env, "max_score": max(scores) if scores else None,
            "url": url, "cves": cves}


def store(db, a: dict, path: str) -> None:
    db.execute(
        "INSERT INTO advisories (id, issuer, kind, region, title, summary, published, updated, vendor, products, sectors, env, "
        "max_score, url, source_path) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
        "issuer = excluded.issuer, kind = excluded.kind, region = excluded.region, title = excluded.title, "
        "summary = excluded.summary, published = COALESCE(excluded.published, advisories.published), updated = excluded.updated, "
        "vendor = excluded.vendor, products = excluded.products, sectors = excluded.sectors, env = excluded.env, "
        "max_score = excluded.max_score, url = excluded.url, source_path = excluded.source_path",
        (a["id"], a["issuer"], a["kind"], a["region"], a["title"], a["summary"], a["published"], a["updated"], a["vendor"],
         json.dumps(a["products"]), json.dumps(a["sectors"]), cve_env.to_json(a["env"]), a["max_score"], a["url"], path))
    db.execute("DELETE FROM advisory_cves WHERE advisory_id = ?", (a["id"],))
    db.executemany("INSERT OR IGNORE INTO advisory_cves (advisory_id, cve_id) VALUES (?, ?)", [(a["id"], c) for c in a["cves"]])


def sync(stop=None) -> dict:
    """Read every CSAF file changed since the last run (at most MAX_PER_RUN). Returns counts per folder."""
    out: dict[str, int] = {}
    budget = MAX_PER_RUN
    touched_cves: set[str] = set()
    errors: list[str] = []
    for folder, kind in FOLDERS:
        listed = changes(folder)
        with get_db() as db:
            cur_ts, _, cur_path = (get_state(db, f"csaf_cursor:{folder}", "") or "").partition("|")
        todo = sorted((ts, path) for path, ts in listed if (ts, path) > (cur_ts, cur_path))  # many files share a timestamp
        stored = 0
        for ts, path in todo:
            if budget <= 0 or (stop is not None and stop.is_set()):
                break
            budget -= 1
            try:
                doc = json.loads(_get(f"{RAW}{folder}/white/{path}", MAX_DOC))
                a = parse(doc, kind)
            except (SyncError, netguard.FetchError, netguard.UnsafeURLError, ValueError) as exc:
                errors.append(f"{path}: {exc}")
                a = None
            with get_db() as db:
                if a:
                    store(db, a, f"{folder}/{path}")
                    touched_cves.update(a["cves"])
                    stored += 1
                set_state(db, f"csaf_cursor:{folder}", f"{ts}|{path}")  # oldest first: a stop resumes after this file
            time.sleep(PAUSE)
        out[folder] = stored
    if touched_cves:
        ids = sorted(touched_cves)
        with get_db() as db:
            have = [r[0] for r in db.execute(f"SELECT id FROM cves WHERE id IN ({','.join('?' * len(ids))})", ids)] if len(ids) < 900 else None  # nosec B608
        if have is None:
            with get_db() as db:
                known = {r[0] for r in db.execute("SELECT id FROM cves")}
            have = [i for i in ids if i in known]
        for start in range(0, len(have), 2000):
            with get_db() as db:
                cve_env.score_cves(db, have[start : start + 2000])
    out["errors"] = len(errors)
    if errors:
        log.warning("CISA CSAF: %d files could not be read (first: %s)", len(errors), errors[0])
    return {"stored": out, "errors": errors[:5], "more": budget <= 0}
