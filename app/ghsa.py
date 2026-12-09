"""GitHub Advisory Database (github.com/advisories, CC-BY 4.0): GitHub-reviewed advisories and malware advisories.

Read with GitHub's REST endpoint ``GET /advisories`` (``type=reviewed`` / ``type=malware``, ``sort=updated``,
oldest first, 100 a page, cursor paging through the ``Link`` header). Unreviewed advisories (copies of NVD records
without package data) are not read: the CVE List covers them.

Budget: the same GitHub budget as 📦 Repos (``app.github``: the optional token stored under Repos → ⚙ Sources, and the
shared rate-limit record). A run only spends while more than ``FLOOR`` requests are left (``FLOOR_TOKEN`` with a token),
so Repos keeps headroom. Without a token the first read (~1,700 pages) takes about 40 hours spread out; with one, minutes.

Order and state, per type (``reviewed`` first, ``malware`` after the reviewed first read is complete):
* ``ghsa_next_<type>`` - the next page URL of an unfinished read (resumes after a restart or a spent budget);
* ``ghsa_mark_<type>`` - the newest ``updated_at`` stored (the next delta starts there);
* ``ghsa_done_<type>`` - set when the first read reached the end. After that a delta runs at most once a day.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from app import github, netguard, sync_runs
from app.cve_sync import get_state, set_state
from app.db import get_db, now, placeholders

log = logging.getLogger("eos.ghsa")

TYPES = ("reviewed", "malware")
BASE = "https://api.github.com/advisories"
FLOOR, FLOOR_TOKEN = 20, 200
MAX_PAGES_PER_RUN = 400
MAX_PAGE_BYTES = 20 * 1024 * 1024
DELTA_EVERY = 86400
GHSA_RE = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE_RE = re.compile(r"^CWE-(\d{1,5})$")
ECO_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,40}$")
SEVERITIES = {"critical", "high", "medium", "moderate", "low", "unknown"}
NEXT_RE = re.compile(r'<(https://api\.github\.com/advisories\?[^>\s]{1,1000})>;\s*rel="next"')


class GhsaError(github.GitHubError):
    pass


def _epoch(v: Any) -> int | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        return int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _txt(v: Any, limit: int) -> str:
    return str(v or "")[:limit].strip()


def _https(v: Any, limit: int = 500) -> str:
    v = str(v or "").strip()
    return v if v.startswith("https://") and len(v) <= limit and not any(c.isspace() for c in v) else ""


def parse(item: Any) -> dict | None:
    """One advisory from the API -> a row dict plus its packages, CWEs and aliases (None when it isn't valid)."""
    if not isinstance(item, dict):
        return None
    gid = str(item.get("ghsa_id") or "")
    kind = str(item.get("type") or "")
    if not GHSA_RE.match(gid) or kind not in TYPES:
        return None
    cve = str(item.get("cve_id") or "").upper()
    sev = str(item.get("severity") or "unknown").lower()
    cv = item.get("cvss_severities") if isinstance(item.get("cvss_severities"), dict) else {}

    def score(key: str) -> tuple[float | None, str]:
        s = cv.get(key) if isinstance(cv.get(key), dict) else {}
        val = s.get("score")
        vec = _txt(s.get("vector_string"), 200)
        return (float(val) if isinstance(val, (int, float)) and 0 < val <= 10 else None), vec

    s3, v3 = score("cvss_v3")
    s4, v4 = score("cvss_v4")
    packages = []
    for v in item.get("vulnerabilities") or []:
        pkg = (v or {}).get("package") or {}
        eco, name = _txt(pkg.get("ecosystem"), 40), _txt(pkg.get("name"), 300)
        if ECO_RE.match(eco) and name:
            packages.append((gid, eco, name, _txt(v.get("vulnerable_version_range"), 300), _txt(v.get("first_patched_version"), 120)))
    cwes = sorted({int(m.group(1)) for c in item.get("cwes") or [] for m in [CWE_RE.match(str((c or {}).get("cwe_id") or ""))] if m})
    aliases = sorted({_txt(i.get("value"), 100) for i in item.get("identifiers") or []
                      if isinstance(i, dict) and i.get("type") not in ("GHSA", "CVE") and _txt(i.get("value"), 100)})
    refs = [u for u in (_https(r) for r in item.get("references") or []) if u][:30]
    credits = [{"login": _txt(((c or {}).get("user") or {}).get("login"), 60), "type": _txt((c or {}).get("type"), 40)}
               for c in item.get("credits") or [] if isinstance(c, dict)][:30]
    html = _https(item.get("html_url"))
    return {
        "row": (gid, cve if CVE_RE.match(cve) else None, kind, sev if sev in SEVERITIES else "unknown",
                _txt(item.get("summary"), 500), _txt(item.get("description"), 20000), s3, v3, s4, v4,
                _epoch(item.get("published_at")), _epoch(item.get("updated_at")), _epoch(item.get("github_reviewed_at")),
                _epoch(item.get("withdrawn_at")), _https(item.get("source_code_location")),
                html if html.startswith("https://github.com/advisories/") else "",
                json.dumps(refs), json.dumps(credits), ",".join(sorted({p[1] for p in packages}))[:300]),
        "packages": sorted(set(packages)), "cwes": cwes, "aliases": aliases,
    }


def store(db, items: list[dict]) -> int:
    if not items:
        return 0
    ids = [i["row"][0] for i in items]
    for table in ("ghsa_packages", "ghsa_cwes", "ghsa_aliases"):
        db.execute(f"DELETE FROM {table} WHERE ghsa_id IN ({placeholders(len(ids))})", ids)  # nosec B608 - fixed names
    db.executemany(
        "INSERT OR REPLACE INTO ghsa_advisories (id, cve_id, type, severity, summary, description, cvss3_score, cvss3_vector, "
        "cvss4_score, cvss4_vector, published, updated, reviewed, withdrawn, source_repo, url, refs, credits, ecosystems) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [i["row"] for i in items])
    db.executemany("INSERT OR IGNORE INTO ghsa_packages (ghsa_id, ecosystem, name, vulnerable_range, first_patched) VALUES (?, ?, ?, ?, ?)",
                   [p for i in items for p in i["packages"]])
    db.executemany("INSERT OR IGNORE INTO ghsa_cwes (ghsa_id, cwe_id) VALUES (?, ?)", [(i["row"][0], c) for i in items for c in i["cwes"]])
    db.executemany("INSERT OR IGNORE INTO ghsa_aliases (ghsa_id, alias) VALUES (?, ?)", [(i["row"][0], a) for i in items for a in i["aliases"]])
    return len(items)


def _page(url: str, token: str | None) -> tuple[list, str | None]:
    """One page through the shared GitHub budget: (items, next page URL)."""
    github._check_budget("core")
    try:
        resp = netguard.request("GET", url, headers=github._headers(token), max_bytes=MAX_PAGE_BYTES, timeout=60.0, max_redirects=0)
    except (netguard.FetchError, netguard.UnsafeURLError) as exc:
        raise GhsaError(f"GitHub couldn't be reached: {str(exc)[:150]}") from None
    github._note_rate(resp, "core")
    if resp.status_code == 401:
        raise GhsaError("GitHub refused the token (expired or revoked?) - replace or remove it in Repos → ⚙ Sources.")
    if resp.status_code in (403, 429):
        rate = github.rate_status()
        reset, spent = int(rate.get("reset") or 0), rate.get("remaining") == 0
        retry = resp.headers.get("retry-after")
        if spent or (retry and retry.isdigit()) or resp.status_code == 429:
            raise github.RateLimited(reset if spent and reset > time.time() else int(time.time()) + int(retry if retry and retry.isdigit() else 60))
        raise GhsaError("GitHub refused the request (403).")
    if resp.status_code != 200:
        raise GhsaError(f"GitHub answered {resp.status_code}.")
    try:
        data = json.loads(resp.content)
    except ValueError:
        raise GhsaError("GitHub sent something that isn't JSON.") from None
    if not isinstance(data, list):
        raise GhsaError("GitHub sent an unexpected answer.")
    m = NEXT_RE.search(resp.headers.get("link") or "")
    return data, (m.group(1) if m else None)


def _start_url(kind: str, mark: int | None) -> str:
    params = {"type": kind, "sort": "updated", "direction": "asc", "per_page": "100"}
    if mark:
        params["updated"] = f">={_iso(mark)}"
    return f"{BASE}?{urlencode(params)}"


def _budget_ok(token: str | None) -> bool:
    left = github.rate_status().get("remaining")
    return left is None or left > (FLOOR_TOKEN if token else FLOOR)


def due() -> bool:
    """Is there anything to read: an unfinished first read, or a type whose daily delta is due?"""
    with get_db() as db:
        for kind in TYPES:
            if not get_state(db, f"ghsa_done_{kind}", "") or get_state(db, f"ghsa_next_{kind}", ""):
                return True
            if now() - int(get_state(db, f"ghsa_delta_{kind}", "0") or 0) >= DELTA_EVERY:
                return True
    return False


def sync(stop: threading.Event | None = None, max_pages: int = MAX_PAGES_PER_RUN) -> dict:
    """Continue the first reads (reviewed, then malware) or run the daily deltas, within the shared budget.
    Writes only the ghsa_* tables, sync_state and sync_runs - never articles, feeds or anything that notifies."""
    stop = stop or threading.Event()
    with sync_runs.run("ghsa") as run:
        token = github._token()
        pages = stored = 0
        out: dict[str, Any] = {}
        for kind in TYPES:
            with get_db() as db:
                done = get_state(db, f"ghsa_done_{kind}", "")
                nxt = get_state(db, f"ghsa_next_{kind}", "")
                mark = int(get_state(db, f"ghsa_mark_{kind}", "0") or 0)
                last_delta = int(get_state(db, f"ghsa_delta_{kind}", "0") or 0)
                reviewed_done = get_state(db, "ghsa_done_reviewed", "")
            if kind == "malware" and not reviewed_done:
                break  # reviewed first: the CVE-linked advisories arrive before the malware backfill starts
            if done and not nxt and now() - last_delta < DELTA_EVERY:
                continue
            url = nxt if nxt.startswith(BASE + "?") else _start_url(kind, mark or None)
            n_kind = 0
            while url and pages < max_pages and not stop.is_set():
                if not _budget_ok(token):
                    out["paused"] = "budget"
                    break
                try:
                    items, nxt_url = _page(url, token)
                except github.RateLimited:
                    out["paused"] = "rate limited"
                    break
                pages += 1
                parsed = [p for p in (parse(i) for i in items) if p]
                with get_db() as db:
                    n_kind += store(db, parsed)
                    newest = max((p["row"][11] or 0 for p in parsed), default=0)
                    if newest > mark:
                        mark = newest
                        set_state(db, f"ghsa_mark_{kind}", str(mark))
                    set_state(db, f"ghsa_next_{kind}", nxt_url or "")
                    if not nxt_url:
                        set_state(db, f"ghsa_done_{kind}", str(now()))
                        set_state(db, f"ghsa_delta_{kind}", str(now()))
                url = nxt_url
            stored += n_kind
            out[kind] = n_kind
            if out.get("paused"):
                break
        with get_db() as db:
            counts = dict(db.execute("SELECT type, COUNT(*) FROM ghsa_advisories GROUP BY type").fetchall())
            state = {k: bool(get_state(db, f"ghsa_done_{k}", "")) for k in TYPES}
            note = (f"{counts.get('reviewed', 0):,} reviewed + {counts.get('malware', 0):,} malware advisories; "
                    + ("first read complete" if all(state.values()) else
                       f"first read in progress ({'malware' if state['reviewed'] else 'reviewed'})"
                       + ("" if token else " - a GitHub token (Repos → ⚙ Sources) makes it minutes instead of ~40 hours")))
            set_state(db, "ghsa_note", note)
        run.items = stored
        log.info("GHSA: %d pages, %d advisories stored; %s", pages, stored, note)
        return {"pages": pages, "stored": stored, **out, "note": note}
