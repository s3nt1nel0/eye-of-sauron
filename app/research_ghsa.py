"""📦 GitHub Advisory Database (GHSA) in 🔬 Research: a tracker of GitHub-reviewed advisories and malware, a package
pivot, an advisory page linked both ways with CVE pages, and the GHSA section of a CVE's details.

Asked 2026-12-09 ("I want it as cve/malware tracker in the research tab") and 2026-12-13 ("correlate the CVEs to it").
Reads only the ``ghsa_*`` tables (``app/ghsa.py``) and, through ``cve_id``, our ``cves`` (KEV, EPSS,
NVD's score), ``cve_cwes`` and ``cwe_entries``. Writes nothing. GitHub Advisory Database, CC-BY 4.0.

GitHub's terms are kept (GHSA ID, ecosystem, vulnerable version range, first patched version, GitHub-reviewed, malware);
its API says "medium" where its website says "Moderate", so pages show "Moderate".
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass

from app.dash_views import Schema
from app.db import placeholders

TYPES = ("reviewed", "malware")
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
ECOSYSTEMS = ("npm", "pip", "maven", "composer", "go", "rubygems", "rust", "nuget", "erlang", "actions", "pub", "swift", "other")
ECOSYSTEM_LABEL = {"npm": "npm", "pip": "pip (PyPI)", "maven": "Maven", "composer": "Composer", "go": "Go", "rubygems": "RubyGems",
                   "rust": "Rust (crates.io)", "nuget": "NuGet", "erlang": "Erlang (Hex)", "actions": "GitHub Actions", "pub": "Pub (Dart)",
                   "swift": "Swift", "other": "Other"}
GHSA_RE = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
SORTS = {  # fixed ORDER BY fragments
    "newest": "a.published DESC, a.id",
    "updated": "a.updated DESC, a.id",
    "severity": "CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, a.published DESC, a.id",
    "epss": "COALESCE(c.epss, -1) DESC, a.published DESC, a.id",
    "cvss": "MAX(COALESCE(a.cvss4_score, -1), COALESCE(a.cvss3_score, -1)) DESC, a.published DESC, a.id",
}
PKG_SORTS = ("advisories", "kev", "unpatched", "newest", "name")
PKG_CACHE_MAX = 16
PAGE_PACKAGES = 12  # packages listed per advisory row

_lock = threading.Lock()
_pkg_cache: dict = {}
_facet_cache: dict = {}


def available(db: sqlite3.Connection) -> bool:
    if not Schema.probe(db).has("ghsa_advisories", "ghsa_packages"):
        return False
    try:
        return db.execute("SELECT 1 FROM ghsa_advisories LIMIT 1").fetchone() is not None
    except sqlite3.Error:
        return False


_key_memo: dict = {"at": 0.0, "key": None}
KEY_TTL = 60  # seconds: the sync adds advisories at most hourly


def _data_key(db: sqlite3.Connection) -> tuple:
    """What the caches are valid for: the advisory count and the newest update (a withdrawal updates too). Read at most
    once a minute; both come from indexes."""
    t = time.monotonic()
    with _lock:
        if _key_memo["key"] is not None and t - _key_memo["at"] < KEY_TTL:
            return _key_memo["key"]
    key = (db.execute("SELECT MAX(rowid) FROM ghsa_advisories").fetchone()[0], db.execute("SELECT MAX(updated) FROM ghsa_advisories").fetchone()[0])
    with _lock:
        _key_memo.update(at=t, key=key)
    return key


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _json_list(raw: str | None) -> list:
    try:
        v = json.loads(raw or "[]")
    except ValueError:
        return []
    return v if isinstance(v, list) else []


@dataclass
class Query:
    """Filters of the advisory list (validated by the route)."""
    type: str = "reviewed"
    q: str = ""
    ecosystem: str = ""
    severity: str = ""
    cvss_min: float = 0.0
    epss_min: float = 0.0
    kev: bool = False
    has_cve: bool = False
    withdrawn: bool = False  # include withdrawn advisories (hidden by default)
    days: int = 0
    since: int = 0  # published after this epoch ("new since your last visit")
    sort: str = "newest"

    def where(self) -> tuple[list[str], list]:
        where, args = ["a.type = ?"], [self.type]
        if not self.withdrawn:
            where.append("a.withdrawn IS NULL")
        if self.ecosystem:
            where.append("EXISTS (SELECT 1 FROM ghsa_packages p WHERE p.ghsa_id = a.id AND p.ecosystem = ?)")
            args.append(self.ecosystem)
        if self.severity:
            where.append("a.severity = ?")
            args.append(self.severity)
        if self.cvss_min:
            where.append("(a.cvss3_score >= ? OR a.cvss4_score >= ?)")
            args += [self.cvss_min, self.cvss_min]
        if self.epss_min:
            where.append("c.epss >= ?")
            args.append(self.epss_min)
        if self.kev:
            where.append("c.kev = 1")
        if self.has_cve:
            where.append("a.cve_id IS NOT NULL")
        if self.days:
            where.append("a.published >= strftime('%s', 'now') - ? * 86400")
            args.append(self.days)
        if self.since:
            where.append("a.published > ?")
            args.append(self.since)
        q = self.q.strip()
        if q:
            up = q.upper()
            if re.fullmatch(r"GHSA(-[0-9A-Z]{4}){3}", up):  # a GHSA ID, whatever its case
                where.append("a.id = ?")
                args.append("GHSA" + q[4:].lower())
            elif CVE_RE.match(up):
                where.append("a.cve_id = ?")
                args.append(up)
            else:
                # one pass over the package names (IN), not one probe per advisory (EXISTS): 0.2 s instead of 1.4 s over the malware
                where.append("(a.summary LIKE ? ESCAPE '\\' OR a.id IN (SELECT ghsa_id FROM ghsa_packages WHERE name LIKE ? ESCAPE '\\'))")
                args += [_like(q), _like(q)]
        return where, args


def _packages(db: sqlite3.Connection, ids: list[str]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    if not ids:
        return out
    for gid, eco, name, rng, patched in db.execute(
            f"SELECT ghsa_id, ecosystem, name, vulnerable_range, first_patched FROM ghsa_packages WHERE ghsa_id IN ({placeholders(len(ids))}) "  # nosec B608 - placeholders only
            "ORDER BY ghsa_id, ecosystem, name, vulnerable_range", ids):
        out.setdefault(gid, []).append({"ecosystem": eco, "name": name, "vulnerable_range": rng, "first_patched": patched})
    return out


CVE_COLS = "c.id AS c_id, c.kev AS c_kev, c.kev_ransomware AS c_ransom, c.epss AS c_epss, c.epss_pct AS c_epss_pct, c.score AS c_score, c.severity AS c_severity"


def _cve_part(r: sqlite3.Row) -> dict | None:
    """The correlated CVE as we hold it (KEV, EPSS, NVD's / the preferred score), or None when it is not stored."""
    if not r["c_id"]:
        return None
    return {"id": r["c_id"], "kev": bool(r["c_kev"]), "ransomware": bool(r["c_ransom"]), "epss": r["c_epss"], "epss_pct": r["c_epss_pct"],
            "score": r["c_score"], "severity": r["c_severity"]}


def advisories(db: sqlite3.Connection, qy: Query, offset: int, limit: int) -> dict:
    where, args = qy.where()
    cond = " AND ".join(where)
    join = "LEFT JOIN cves c ON c.id = a.cve_id"
    total = db.execute(f"SELECT COUNT(*) FROM ghsa_advisories a {join} WHERE {cond}", args).fetchone()[0]  # nosec B608 - fixed parts
    rows = db.execute(
        "SELECT a.id, a.cve_id, a.type, a.severity, a.summary, a.cvss3_score, a.cvss4_score, a.published, a.updated, a.withdrawn, "
        f"{CVE_COLS} FROM ghsa_advisories a {join} WHERE {cond} ORDER BY {SORTS.get(qy.sort, SORTS['newest'])} LIMIT ? OFFSET ?",  # nosec B608
        [*args, limit, offset]).fetchall()
    pk = _packages(db, [r["id"] for r in rows])
    items = []
    for r in rows:
        pkgs = pk.get(r["id"], [])
        items.append({"id": r["id"], "cve_id": r["cve_id"], "type": r["type"], "severity": r["severity"], "summary": r["summary"],
                      "cvss3": r["cvss3_score"], "cvss4": r["cvss4_score"], "published": r["published"], "updated": r["updated"],
                      "withdrawn": r["withdrawn"], "cve": _cve_part(r), "packages": pkgs[:PAGE_PACKAGES], "packages_total": len(pkgs)})
    return {"total": total, "offset": offset, "items": items, "sort": qy.sort if qy.sort in SORTS else "newest"}


def facets(db: sqlite3.Connection) -> dict:
    """Counts per type, ecosystem and severity (withdrawn left out), cached until the data changes."""
    key = _data_key(db)
    with _lock:
        if _facet_cache.get("key") == key:
            return _facet_cache["data"]
    eco: dict[str, dict[str, int]] = {t: {} for t in TYPES}
    for t, e, n in db.execute("SELECT a.type, p.ecosystem, COUNT(DISTINCT a.id) FROM ghsa_packages p JOIN ghsa_advisories a ON a.id = p.ghsa_id "
                              "WHERE a.withdrawn IS NULL GROUP BY a.type, p.ecosystem"):
        if t in eco:
            eco[t][e] = n
    sev: dict[str, dict[str, int]] = {t: {} for t in TYPES}
    totals: dict[str, int] = {}
    for t, s, n in db.execute("SELECT type, severity, COUNT(*) FROM ghsa_advisories WHERE withdrawn IS NULL GROUP BY type, severity"):
        if t in sev:
            sev[t][s] = n
            totals[t] = totals.get(t, 0) + n
    with_cve = db.execute("SELECT COUNT(*) FROM ghsa_advisories WHERE type = 'reviewed' AND withdrawn IS NULL AND cve_id IS NOT NULL").fetchone()[0]
    kev = db.execute("SELECT COUNT(*) FROM ghsa_advisories a JOIN cves c ON c.id = a.cve_id WHERE a.type = 'reviewed' AND a.withdrawn IS NULL AND c.kev = 1").fetchone()[0]
    newest = {t: db.execute("SELECT MAX(published) FROM ghsa_advisories WHERE type = ?", (t,)).fetchone()[0] for t in TYPES}
    data = {"totals": totals, "ecosystems": {t: sorted(([k, v] for k, v in eco[t].items()), key=lambda x: -x[1]) for t in TYPES},
            "severities": sev, "with_cve": with_cve, "kev": kev, "newest": newest, "labels": ECOSYSTEM_LABEL}
    with _lock:
        _facet_cache.update(key=key, data=data)
    return data


def _package_rows(db: sqlite3.Connection, ecosystem: str) -> list[dict]:
    """Every package with GitHub-reviewed advisories (in one ecosystem, or all), with its counts; cached per data state."""
    key = (_data_key(db), ecosystem)
    with _lock:
        hit = _pkg_cache.get(key)
    if hit is not None:
        return hit
    cond, args = ("AND p.ecosystem = ?", [ecosystem]) if ecosystem else ("", [])
    out = [dict(r) for r in db.execute(
        "SELECT p.ecosystem, p.name, COUNT(DISTINCT a.id) AS advisories, COUNT(DISTINCT a.cve_id) AS cves, "
        "COUNT(DISTINCT CASE WHEN c.kev = 1 THEN a.id END) AS kev, COUNT(DISTINCT CASE WHEN a.severity = 'critical' THEN a.id END) AS critical, "
        "COUNT(DISTINCT CASE WHEN p.first_patched = '' THEN a.id END) AS unpatched, MAX(a.published) AS newest "
        "FROM ghsa_packages p JOIN ghsa_advisories a ON a.id = p.ghsa_id LEFT JOIN cves c ON c.id = a.cve_id "
        f"WHERE a.type = 'reviewed' AND a.withdrawn IS NULL {cond} GROUP BY p.ecosystem, p.name", args)]  # nosec B608 - fixed parts
    with _lock:
        if len(_pkg_cache) >= PKG_CACHE_MAX:
            _pkg_cache.pop(next(iter(_pkg_cache)))
        _pkg_cache[key] = out
    return out


def packages(db: sqlite3.Connection, ecosystem: str, q: str, sort: str, offset: int, limit: int) -> dict:
    rows = _package_rows(db, ecosystem)
    needle = q.strip().lower()
    if needle:
        rows = [r for r in rows if needle in r["name"].lower()]
    order = {"advisories": lambda r: (-r["advisories"], -r["kev"], r["name"].lower()), "kev": lambda r: (-r["kev"], -r["critical"], -r["advisories"], r["name"].lower()),
             "unpatched": lambda r: (-r["unpatched"], -r["advisories"], r["name"].lower()), "newest": lambda r: (-(r["newest"] or 0), r["name"].lower()),
             "name": lambda r: (r["name"].lower(), r["ecosystem"])}[sort if sort in PKG_SORTS else "advisories"]
    rows = sorted(rows, key=order)
    return {"total": len(rows), "offset": offset, "items": rows[offset:offset + limit], "sort": sort if sort in PKG_SORTS else "advisories"}


def package(db: sqlite3.Connection, ecosystem: str, name: str) -> dict | None:
    """One package: every advisory (reviewed and malware) with its vulnerable range and first patched version, and its CVEs."""
    rows = db.execute(
        "SELECT a.id, a.cve_id, a.type, a.severity, a.summary, a.cvss3_score, a.cvss4_score, a.published, a.withdrawn, "
        f"p.vulnerable_range, p.first_patched, {CVE_COLS} FROM ghsa_packages p JOIN ghsa_advisories a ON a.id = p.ghsa_id "  # nosec B608 - fixed parts
        "LEFT JOIN cves c ON c.id = a.cve_id WHERE p.ecosystem = ? AND p.name = ? "
        "ORDER BY a.withdrawn IS NOT NULL, a.published DESC, a.id, p.vulnerable_range", (ecosystem, name)).fetchall()
    if not rows:
        return None
    items: dict[str, dict] = {}
    for r in rows:
        it = items.get(r["id"])
        if it is None:
            it = items[r["id"]] = {"id": r["id"], "cve_id": r["cve_id"], "type": r["type"], "severity": r["severity"], "summary": r["summary"],
                                   "cvss3": r["cvss3_score"], "cvss4": r["cvss4_score"], "published": r["published"], "withdrawn": r["withdrawn"],
                                   "cve": _cve_part(r), "ranges": []}
        it["ranges"].append({"vulnerable_range": r["vulnerable_range"], "first_patched": r["first_patched"]})
    live = [x for x in items.values() if not x["withdrawn"]]
    ids = [x["id"] for x in live]
    cwes = [{"id": r[0], "name": r[1] or "", "n": r[2]} for r in db.execute(
        f"SELECT g.cwe_id, MAX(e.name), COUNT(*) FROM ghsa_cwes g LEFT JOIN cwe_entries e ON e.id = g.cwe_id WHERE g.ghsa_id IN ({placeholders(len(ids))}) "  # nosec B608
        "GROUP BY g.cwe_id ORDER BY 3 DESC, 1 LIMIT 20", ids)] if ids and Schema.probe(db).has("ghsa_cwes", "cwe_entries") else []
    return {"ecosystem": ecosystem, "ecosystem_label": ECOSYSTEM_LABEL.get(ecosystem, ecosystem), "name": name, "advisories": list(items.values()),
            "stats": {"advisories": len(live), "reviewed": sum(x["type"] == "reviewed" for x in live), "malware": sum(x["type"] == "malware" for x in live),
                      "cves": len({x["cve_id"] for x in live if x["cve_id"]}), "kev": sum(bool(x["cve"] and x["cve"]["kev"]) for x in live),
                      "unpatched": sum(any(not g["first_patched"] for g in x["ranges"]) for x in live if x["type"] == "reviewed"),
                      "withdrawn": len(items) - len(live)},
            "cwes": cwes, "url": _package_url(ecosystem, name)}


def _package_url(ecosystem: str, name: str) -> str:
    """github.com/advisories filtered to the package (GitHub's own search syntax)."""
    from urllib.parse import quote
    return f"https://github.com/advisories?query={quote(f'ecosystem:{ecosystem} {name}', safe='')}"


def advisory(db: sqlite3.Connection, gid: str) -> dict | None:
    r = db.execute(f"SELECT a.*, {CVE_COLS} FROM ghsa_advisories a LEFT JOIN cves c ON c.id = a.cve_id WHERE a.id = ?", (gid,)).fetchone()  # nosec B608
    if r is None:
        return None
    sc = Schema.probe(db)
    pkgs = _packages(db, [gid]).get(gid, [])
    gh_cwes = [{"id": x[0], "name": x[1] or ""} for x in db.execute(
        "SELECT g.cwe_id, e.name FROM ghsa_cwes g LEFT JOIN cwe_entries e ON e.id = g.cwe_id WHERE g.ghsa_id = ? ORDER BY g.cwe_id", (gid,))] \
        if sc.has("ghsa_cwes", "cwe_entries") else []
    aliases = [x[0] for x in db.execute("SELECT alias FROM ghsa_aliases WHERE ghsa_id = ? ORDER BY alias", (gid,))] if sc.has("ghsa_aliases") else []
    cve = None
    if r["cve_id"]:
        cve = {"id": r["cve_id"], "stored": bool(r["c_id"])}
        if r["c_id"]:
            c = db.execute("SELECT description, published, kev_added, exploitation, COALESCE(NULLIF(title, ''), '') AS title FROM cves WHERE id = ?", (r["cve_id"],)).fetchone()
            cve.update(_cve_part(r) or {})
            cve.update({"title": c["title"], "description": (c["description"] or "")[:600], "published": c["published"], "kev_added": c["kev_added"],
                        "exploitation": c["exploitation"],
                        "cwes": [{"id": x[0], "name": x[1] or ""} for x in db.execute(
                            "SELECT w.cwe_id, e.name FROM cve_cwes w LEFT JOIN cwe_entries e ON e.id = w.cwe_id WHERE w.cve_id = ? ORDER BY w.cwe_id", (r["cve_id"],))]})
            from app import research  # local import: research is heavy and imports this module's neighbours

            cve.update({k: v for k, v in research.cve_scores(db, [r["cve_id"]]).get(r["cve_id"], {}).items()})
        cve["others"] = [{"id": x[0], "summary": x[1], "severity": x[2]} for x in db.execute(
            "SELECT id, summary, severity FROM ghsa_advisories WHERE cve_id = ? AND id <> ? ORDER BY published DESC LIMIT 20", (r["cve_id"], gid))]
    return {"id": r["id"], "type": r["type"], "severity": r["severity"], "summary": r["summary"], "description": r["description"],
            "cvss3": r["cvss3_score"], "cvss3_vector": r["cvss3_vector"], "cvss4": r["cvss4_score"], "cvss4_vector": r["cvss4_vector"],
            "published": r["published"], "updated": r["updated"], "reviewed": r["reviewed"], "withdrawn": r["withdrawn"],
            "source_repo": r["source_repo"], "url": r["url"] or f"https://github.com/advisories/{r['id']}",
            "refs": [u for u in _json_list(r["refs"]) if isinstance(u, str)][:30],
            "credits": [{"login": str(x.get("login", ""))[:80], "type": str(x.get("type", ""))[:40]} for x in _json_list(r["credits"]) if isinstance(x, dict)][:40],
            "packages": pkgs, "cwes": gh_cwes, "aliases": aliases, "cve": cve,
            "ecosystem_labels": ECOSYSTEM_LABEL}


def for_cve(db: sqlite3.Connection, cve_id: str) -> list[dict] | None:
    """A CVE's GitHub-reviewed advisories with their packages, for its details (None while there is no GHSA data)."""
    if not Schema.probe(db).has("ghsa_advisories", "ghsa_packages"):
        return None
    rows = db.execute("SELECT id, severity, summary, withdrawn, url FROM ghsa_advisories WHERE cve_id = ? ORDER BY withdrawn IS NOT NULL, published DESC LIMIT 20",
                      (cve_id,)).fetchall()
    pk = _packages(db, [r["id"] for r in rows])
    return [{"id": r["id"], "severity": r["severity"], "summary": r["summary"], "withdrawn": r["withdrawn"],
             "url": r["url"] or f"https://github.com/advisories/{r['id']}", "packages": pk.get(r["id"], [])[:30]} for r in rows]
