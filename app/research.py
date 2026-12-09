"""🔬 Research: pivot between CVEs, weaknesses (CWE), attack patterns (CAPEC), ATT&CK techniques and vendors.

Read-only. Every link is labelled by how it is known:
  * curated  - a person mapped it (CTID's KEV / CVE -> ATT&CK mappings, CISA KEV);
  * derived  - worked out through the weakness: CVE -> CWE -> CAPEC -> ATT&CK (MITRE's CWE <-> CAPEC <-> ATT&CK links).

Counting distinct CVEs per attack pattern straight in SQL means joining millions of rows (13 s on the live data), so
the pivots run over a small in-memory index instead: the set of CVE rowids per weakness and per curated technique,
plus the sets of CVEs in KEV / with EPSS >= 10% / critical. It is rebuilt at most every 10 minutes (about 1 s); a
pivot is then set intersections. CVE lists and entity pages are ordinary bound-parameter SQL.
"""

from __future__ import annotations

import array
import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass

from app import research_d3fend, threat_actors
from app.attack_path import attack_path
from app.dash_actors import EXPLOITS
from app.dash_views import Schema, parent_id
from app.db import get_db, now, placeholders

KINDS = ("cwe", "capec", "technique", "vendor")
SORTS = ("kev", "cves", "epss", "name")
CVE_SORTS = {  # fixed ORDER BY fragments
    "risk": "c.kev DESC, COALESCE(c.epss, 0) DESC, COALESCE(c.score, 0) DESC, c.published DESC",
    "epss": "COALESCE(c.epss, 0) DESC, c.kev DESC, c.published DESC",
    "score": "COALESCE(c.score, 0) DESC, c.kev DESC, c.published DESC",
    "newest": "c.published DESC, c.id DESC",
}
EPSS_CHOICES = (0.0, 0.01, 0.1, 0.5)
CWE_ABSTRACTIONS = ("Pillar", "Class", "Base", "Variant", "Compound")
CAPEC_ABSTRACTIONS = ("Meta", "Standard", "Detailed")
STATUSES = ("Stable", "Usable", "Draft", "Incomplete", "Deprecated", "Obsolete")
LEVELS = ("Very High", "High", "Medium", "Low", "Very Low")  # CAPEC Likelihood Of Attack / Typical Severity
TREE_SORTS = ("kev", "cves", "id", "name")
ENVS = ("it", "ot", "iot", "cloud")
DAY = 86400
TECH_ID = re.compile(r"^(?:AML\.)?T\d{4}(?:\.\d{3})?$")
INDEX_TTL = 600
_lock = threading.Lock()
_index: dict = {"key": None, "at": 0.0, "data": None}
_vendor_cache: dict = {}
_filter_cache: dict = {}  # Filters.key() -> CVE rowids passing it (cleared with the index; a few entries at most)
_vendor_ix: dict = {"key": None, "data": None}  # vendor_key -> sorted CVE rowids, built on the first vendor pivot
_tree_cache: dict = {}  # (kind, node, Filters.key()) -> rolled-up counts of a tree node (cleared with the index)
TREE_CACHE_MAX = 4000
FILTER_CACHE_MAX = 8
_warming = threading.Event()


@dataclass
class Filters:
    kev: bool = False
    epss_min: float = 0.0
    env: str = ""
    days: int = 0  # published in the last N days; 0 = any time

    def key(self) -> tuple:
        return (self.kev, self.epss_min, self.env, self.days)

    def sql(self) -> tuple[list[str], list]:
        """WHERE parts over `cves c` (fixed fragments, bound values)."""
        where = ["c.status <> 'Rejected'", "COALESCE(c.record_state, '') <> 'REJECTED'"]
        args: list = []
        if self.kev:
            where.append("c.kev = 1")
        if self.epss_min:
            where.append("c.epss >= ?")
            args.append(self.epss_min)
        if self.env in ENVS:
            where.append(f"c.env_{self.env} >= 50")  # env is one of four fixed names
        if self.days:
            where.append("c.published >= ?")
            args.append(now() - self.days * DAY)
        return where, args


@dataclass
class Catalog:
    """Extra filters for browsing the CWE / CAPEC catalogues like their own sites (pivot kinds cwe and capec)."""
    all: bool = False  # include entries that have no CVEs yet
    abstraction: str = ""  # CWE Pillar / Class / Base / Variant / Compound; CAPEC Meta / Standard / Detailed
    status: str = ""  # Stable, Usable, Draft, Incomplete, Deprecated, Obsolete ("" = every Status; lists tag Deprecated ones, as MITRE's views count them)
    nvd: bool = False  # CWE: only weaknesses in CWE-1003 (the view NVD and CNAs map to)
    likelihood: str = ""  # CAPEC Likelihood Of Attack
    severity: str = ""  # CAPEC Typical Severity
    view: str = ""  # CWE: "1003" (NVD's mapping view), "top25" (the newest CWE Top 25), "699", "1194", "1400" (categorised views)
    category: int = 0  # CWE: a category of that view (MemberOf)
    mechanism: int = 0  # CAPEC: a category of view 1000, Mechanisms of Attack
    domain: int = 0  # CAPEC: a category of view 3000, Domains of Attack

    def keeps(self, info: dict) -> bool:
        if self.abstraction and info.get("abstraction") != self.abstraction:
            return False
        if self.status and info.get("status") != self.status:
            return False
        if self.likelihood and info.get("likelihood") != self.likelihood:
            return False
        return not (self.severity and info.get("severity") != self.severity)


# ============================================================================ the in-memory index
def _build(db: sqlite3.Connection) -> dict:
    by_cwe: dict[int, set[int]] = {}
    for rid, cwe in db.execute("SELECT c.rowid, w.cwe_id FROM cve_cwes w JOIN cves c ON c.id = w.cve_id "
                               "WHERE c.status <> 'Rejected' AND COALESCE(c.record_state, '') <> 'REJECTED'"):
        by_cwe.setdefault(cwe, set()).add(rid)
    curated: dict[str, set[int]] = {}
    for rid, tid in db.execute("SELECT c.rowid, a.technique_id FROM cve_attack_curated a JOIN cves c ON c.id = a.cve_id"):
        curated.setdefault(tid, set()).add(rid)
    cwe_tech: dict[str, set[int]] = {}
    for cwe, tid in db.execute("SELECT cwe_id, technique_id FROM cwe_attack"):
        cwe_tech.setdefault(tid, set()).add(cwe)
    capec_cwes: dict[int, set[int]] = {}
    for cap, cwe in db.execute("SELECT capec_id, cwe_id FROM capec_cwes"):
        capec_cwes.setdefault(cap, set()).add(cwe)
    children: dict[str, dict[int, set[int]]] = {"cwe": {}, "capec": {}}
    parents: dict[str, dict[int, set[int]]] = {"cwe": {}, "capec": {}}
    for kind, sql in (("cwe", "SELECT cwe_id, parent_id FROM cwe_relations WHERE view_id = 1000 AND nature = 'ChildOf'"),
                      ("capec", "SELECT capec_id, related_id FROM capec_relations WHERE nature = 'ChildOf'")):
        try:
            for child, parent in db.execute(sql):
                children[kind].setdefault(parent, set()).add(child)
                parents[kind].setdefault(child, set()).add(parent)
        except sqlite3.Error:  # the hierarchy tables are not there yet
            pass
    exploit: dict[int, set[int]] = {}  # CVE rowid -> actors (one id per actor) that exploit it: curated / stated links only
    try:
        primary = threat_actors._clusters(db)["primary"]  # noqa: SLF001 - the one place that knows which entities are one actor
        for rid, aid in db.execute("SELECT c.rowid, x.actor_id FROM cve_actors x JOIN cves c ON c.id = x.cve_id "
                                   f"WHERE x.confidence IN ({placeholders(len(EXPLOITS))})", EXPLOITS):  # nosec B608 - placeholders only
            pid = primary.get(aid)
            if pid is not None:
                exploit.setdefault(rid, set()).add(pid)
    except sqlite3.Error:
        pass
    sets = {
        "kev": {r[0] for r in db.execute("SELECT rowid FROM cves WHERE kev = 1")},
        "epss_hi": {r[0] for r in db.execute("SELECT rowid FROM cves WHERE epss >= 0.1")},
        "critical": {r[0] for r in db.execute("SELECT rowid FROM cves WHERE severity = 'CRITICAL'")},
    }
    cvss3, cvss4 = _cvss_arrays(db)
    return {"by_cwe": by_cwe, "curated": curated, "cwe_tech": cwe_tech, "capec_cwes": capec_cwes, "sets": sets, "children": children,
            "parents": parents, "exploit": exploit, "cvss3": cvss3, "cvss4": cvss4, "built": now()}


CVSS_SOURCE_RANK = {"nvd": 3, "cna": 2, "adp": 1}  # one score per CVE and CVSS version: NVD's, else the CNA's, else an ADP's


def _cvss_arrays(db: sqlite3.Connection) -> tuple[array.array, array.array]:
    """CVSS v3 (3.1, else 3.0) and v4.0 base score per CVE row number (-1 = none), from cve_scores. About 1 s, 3.6 MB."""
    top = db.execute("SELECT COALESCE(MAX(rowid), 0) FROM cves").fetchone()[0]
    v3, v4 = array.array("f", [-1.0]) * (top + 1), array.array("f", [-1.0]) * (top + 1)
    r3, r4 = bytearray(top + 1), bytearray(top + 1)
    try:
        rows = db.execute("SELECT c.rowid, s.version, s.score, s.source FROM cve_scores s JOIN cves c ON c.id = s.cve_id "
                          "WHERE s.version IN ('3.0', '3.1', '4.0')")
        for rid, ver, score, src in rows:
            if rid > top:
                continue
            rank = CVSS_SOURCE_RANK.get(src, 0) * 2 + (ver != "3.0")
            arr, rk = (v4, r4) if ver == "4.0" else (v3, r3)
            if rank >= rk[rid]:
                rk[rid] = rank
                arr[rid] = score
    except sqlite3.Error:
        pass
    return v3, v4


def _cvss_avg(ix: dict, s: set[int], base: set[int] | None) -> dict:
    """Average CVSS v3 / v4 base score of these CVEs (those scored in that version), with how many were scored."""
    if base is not None:
        s = s & base
    out = {}
    for k in ("cvss3", "cvss4"):
        arr = ix.get(k)
        vals = [v for v in (arr[i] for i in s if i < len(arr)) if v >= 0] if arr is not None else []
        out[k] = round(sum(vals) / len(vals), 1) if vals else None
        out[f"{k}_n"] = len(vals)
    return out


def cve_scores(db: sqlite3.Connection, ids: list[str]) -> dict[str, dict]:
    """CVSS v3 and v4 base score and severity per CVE ID, by the same rule as the index (NVD, else CNA, else ADP)."""
    out: dict[str, dict] = {}
    if not ids:
        return out
    best: dict[tuple[str, str], tuple[int, float, str]] = {}
    try:
        for cid, ver, score, sev, src in db.execute(
                f"SELECT cve_id, version, score, severity, source FROM cve_scores WHERE cve_id IN ({placeholders(len(ids))}) "  # nosec B608 - placeholders only
                "AND version IN ('3.0', '3.1', '4.0')", ids):
            fam = "cvss4" if ver == "4.0" else "cvss3"
            rank = CVSS_SOURCE_RANK.get(src, 0) * 2 + (ver != "3.0")
            if rank >= best.get((cid, fam), (-1, 0.0, ""))[0]:
                best[(cid, fam)] = (rank, score, sev)
    except sqlite3.Error:
        return out
    for (cid, fam), (_r, score, sev) in best.items():
        out.setdefault(cid, {})[fam] = score
        out[cid][f"{fam}_sev"] = (sev or "").upper()
    return out


def _key(db: sqlite3.Connection) -> tuple:
    row = db.execute("PRAGMA database_list").fetchone()
    stamp = db.execute("SELECT MAX(rowid), COALESCE(MAX(fetched_at), 0) FROM cves").fetchone()
    try:  # actor links and the hierarchy change without touching the CVE table
        extra = db.execute("SELECT (SELECT COUNT(*) FROM cve_actors), (SELECT COUNT(*) FROM cwe_relations), (SELECT COUNT(*) FROM capec_relations)").fetchone()[:]
    except sqlite3.Error:
        extra = ()
    return (row[2] if row else "", stamp[0], stamp[1], *extra)


def _swap(key: tuple, data: dict) -> None:
    with _lock:
        _index.update(key=key, at=time.monotonic(), data=data)
        _vendor_cache.clear()
        _filter_cache.clear()
        _tree_cache.clear()
        _vendor_ix.update(key=None, data=None)


def index(db: sqlite3.Connection) -> dict:
    """The in-memory index. Fresh (under 10 minutes old): no query. Older but the CVEs changed: the old index is still
    served while a background thread builds the new one, so no click waits for a rebuild. Only the very first build
    (or one for another database file) runs in the request."""
    row = db.execute("PRAGMA database_list").fetchone()
    path = row[2] if row else ""
    with _lock:  # fresh enough: no query at all
        if _index["data"] is not None and _index["key"] and _index["key"][0] == path and time.monotonic() - _index["at"] < INDEX_TTL:
            return _index["data"]
    key = _key(db)
    with _lock:
        same_db = _index["data"] is not None and _index["key"] and _index["key"][0] == path
        if same_db and _index["key"] == key:  # unchanged since the last build: keep it another round
            _index["at"] = time.monotonic()
            return _index["data"]
        stale = _index["data"] if same_db else None
    if stale is not None:
        _start_rebuild()
        return stale
    data = _build(db)
    _swap(key, data)
    return data


def _rebuild() -> None:
    try:
        with get_db() as db:
            key = _key(db)
            data = _build(db)
        _swap(key, data)
    except (sqlite3.Error, RuntimeError):
        with _lock:  # try again on the next request
            _index["at"] = float("-inf")  # expired whatever the uptime (monotonic can be under the TTL after a boot)
    finally:
        _warming.clear()


def _start_rebuild() -> None:
    with _lock:
        if _warming.is_set():
            return
        _warming.set()
        _index["at"] = time.monotonic()  # serve the old index meanwhile without asking again on every request
    threading.Thread(target=_rebuild, name="research-index", daemon=True).start()


def _warm() -> None:
    try:
        with get_db() as db:
            key = _key(db)
            data = _build(db)
            _swap(key, data)
            _vendors(db, Filters())
    except (sqlite3.Error, RuntimeError):
        pass  # a later request builds it instead
    finally:
        _warming.clear()


def start_warm() -> bool:
    """Build the index (and the unfiltered vendor list) in a background thread when there is none yet, so the first
    pivot after a restart doesn't wait for it. Called by /research/status, which the page asks on load."""
    with _lock:
        if _index["data"] is not None or _warming.is_set():
            return False
        _warming.set()
    threading.Thread(target=_warm, name="research-warm", daemon=True).start()
    return True


def _filter_set(db: sqlite3.Connection, f: Filters) -> set[int] | None:
    """CVE rowids that pass the filters (None = no filter: everything)."""
    if not (f.kev or f.epss_min or f.env or f.days):
        return None
    key = f.key()
    with _lock:
        hit = _filter_cache.get(key)
    if hit is not None:
        return hit
    where, args = f.sql()
    out = {r[0] for r in db.execute(f"SELECT c.rowid FROM cves c WHERE {' AND '.join(where)}", args)}  # nosec B608 - fixed parts
    with _lock:
        if len(_filter_cache) >= FILTER_CACHE_MAX:
            _filter_cache.pop(next(iter(_filter_cache)))
        _filter_cache[key] = out
    return out


def _stats(s: set[int], base: set[int] | None, ix: dict) -> dict:
    if base is not None:
        s = s & base
    st = ix["sets"]
    return {"cves": len(s), "kev": len(s & st["kev"]), "epss_hi": len(s & st["epss_hi"]), "critical": len(s & st["critical"])}


def _actor_count(s: set[int], base: set[int] | None, ix: dict) -> int:
    """How many actors exploit at least one of these CVEs (curated / stated links, as in 🎭 Actors)."""
    found: set[int] = set()
    for rid, actors in ix["exploit"].items():
        if rid in s and (base is None or rid in base):
            found |= actors
    return len(found)


def _derived(ix: dict, tid: str) -> set[int]:
    out: set[int] = set()
    for cwe in ix["cwe_tech"].get(tid, ()):
        out |= ix["by_cwe"].get(cwe, set())
    return out


def _capec_set(ix: dict, cap: int) -> set[int]:
    out: set[int] = set()
    for cwe in ix["capec_cwes"].get(cap, ()):
        out |= ix["by_cwe"].get(cwe, set())
    return out


# ============================================================================ pivot
def _names(db: sqlite3.Connection, sql: str, ids: list) -> dict:
    out: dict = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        out.update({r[0]: r[1] for r in db.execute(sql.format(ph=placeholders(len(chunk))), chunk)})
    return out


def _entries(db: sqlite3.Connection, kind: str, terms: bool = False) -> dict[int, dict]:
    """Every CWE weakness or CAPEC attack pattern with the fields the catalogue filters and searches use.

    ``terms``: also read each entry's Alternate Terms (XSS, SQLi…) from the ``details`` column when it exists, so a
    search finds them as the CWE / CAPEC sites do. Only for searches: it parses JSON.
    """
    table = "cwe_entries" if kind == "cwe" else "capec_patterns"
    cols = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}  # nosec B608 - fixed table name
    if kind == "cwe":
        extra = ", ".join(c for c in ("abstraction", "status", "description") if c in cols)
        out = {r["id"]: dict(r) for r in db.execute(f"SELECT id, name, kind{', ' + extra if extra else ''} FROM cwe_entries")}  # nosec B608 - fixed names
    else:
        out = {r["id"]: dict(r) for r in db.execute("SELECT id, name, abstraction, status, likelihood, severity, description FROM capec_patterns")}
    if terms and "details" in cols:
        for eid, details in db.execute(f"SELECT id, details FROM {table} WHERE details LIKE '%alternate_terms%'"):  # nosec B608 - fixed table name
            try:
                alt = json.loads(details).get("alternate_terms") or []
            except (ValueError, AttributeError):
                continue
            if eid in out:
                out[eid]["terms"] = " ".join(str(a.get("term") or "") for a in alt if isinstance(a, dict))
    return out


def _matches(needle: str, label: str, info: dict) -> bool:
    """Search like the CWE / CAPEC sites: the ID (79, CWE-79), the name, an Alternate Term, or words in the description."""
    if not needle:
        return True
    if re.fullmatch(r"(?:cwe|capec)-\d{1,5}", needle):  # an ID: that entry only (CWE-79, not CWE-790)
        return needle == label
    hay = f"{label} {info.get('name') or ''} {info.get('terms') or ''} {info.get('description') or ''}".lower()
    return all(w in hay for w in needle.split())


CWE_VIEWS = {"1003": 1003, "699": 699, "1194": 1194, "1400": 1400}  # plus "top25", found by name (the newest list)
CAPEC_VIEWS = {1000: "Mechanisms of Attack", 3000: "Domains of Attack"}  # CAPEC's own view names


def _top25(db: sqlite3.Connection) -> int | None:
    """The newest CWE Top 25 view that has members (MITRE gives each year's list a new view ID)."""
    try:
        row = db.execute("SELECT e.id FROM cwe_entries e WHERE e.kind = 'view' AND e.name LIKE '%CWE Top 25%' "
                         "AND EXISTS (SELECT 1 FROM cwe_relations r WHERE r.view_id = e.id) ORDER BY e.id DESC LIMIT 1").fetchone()
    except sqlite3.Error:
        return None
    return row[0] if row else None


TOP_LIST_RE = re.compile(r"Top 25|Top Ten|Most Important Hardware|Top 20", re.I)  # MITRE's External Mappings that are ranked lists
_YEAR_RE = re.compile(r"\b(?:19|20)\d\d\b")


def _list_year(name: str) -> int:
    m = _YEAR_RE.search(name or "")
    return int(m.group(0)) if m else 0


def _views_here(db: sqlite3.Connection) -> dict[int, dict]:
    """CWE views that have members here: {view id: {name, categorised}} (categorised = members come through categories)."""
    try:
        rows = db.execute(
            "SELECT r.view_id, COALESCE(v.name, ''), MAX(r.parent_id <> r.view_id) FROM cwe_relations r "
            "JOIN cwe_entries v ON v.id = r.view_id AND v.kind = 'view' WHERE r.nature = 'MemberOf' GROUP BY r.view_id").fetchall()
    except sqlite3.Error:
        return {}
    return {r[0]: {"name": r[1], "categorised": bool(r[2]) and r[0] not in (1003,)} for r in rows}


def cwe_views(db: sqlite3.Connection) -> list[dict]:
    """The CWE views a weakness can be browsed by, with MITRE's names, only those that have members here.
    Groups: "Top lists" (the CWE Top 25s, OWASP Top Tens, Most Important Hardware Weaknesses…, newest first), "Views"
    (CWE-1003 and the categorised 699 / 1194 / 1400) and "External mappings" (the other lists MITRE maps CWEs to).
    The newest CWE Top 25 keeps the id "top25"; the others are addressed by their view ID."""
    have = _views_here(db)
    top = _top25(db)
    out = []
    for vid, v in have.items():
        name = v["name"]
        if vid == top:
            key, group = "top25", "Top lists"
        elif vid in (1003, 699, 1194, 1400):
            key, group = str(vid), "Views"
        else:
            key, group = str(vid), "Top lists" if TOP_LIST_RE.search(name) else "External mappings"
        out.append({"id": key, "view_id": vid, "name": name, "group": group, "categorised": v["categorised"], "year": _list_year(name)})
    rank = {"Top lists": 0, "Views": 1, "External mappings": 2}
    fixed = {"1003": 0, "699": 1, "1194": 2, "1400": 3}
    out.sort(key=lambda x: (rank[x["group"]], fixed.get(x["id"], 9), -(x["id"] == "top25"), -x["year"], x["name"].lower()))
    return out


def _view_id(db: sqlite3.Connection, view: str) -> int | None:
    if view == "top25":
        return _top25(db)
    if view in CWE_VIEWS:
        return CWE_VIEWS[view]
    if view.isdigit() and int(view) in _views_here(db):
        return int(view)
    return None


def _top25_years(db: sqlite3.Connection) -> dict[int, list[int]]:
    """Per weakness, the years of the CWE Top 25 lists (and the earlier CWE/SANS Top 25) it is in, newest first."""
    out: dict[int, list[int]] = {}
    lists = {vid: _list_year(v["name"]) for vid, v in _views_here(db).items() if "Top 25" in v["name"]}
    if not lists:
        return out
    try:
        for vid, cwe in db.execute(f"SELECT DISTINCT view_id, cwe_id FROM cwe_relations WHERE view_id IN ({placeholders(len(lists))})", list(lists)):  # nosec B608
            out.setdefault(cwe, []).append(lists[vid])
    except sqlite3.Error:
        return {}
    for v in out.values():
        v.sort(reverse=True)
    return out


def _view_members(db: sqlite3.Connection, cat: Catalog) -> set[int] | None:
    """Weaknesses in the chosen CWE view (and category), or None when no view is chosen."""
    view = cat.view or ("1003" if cat.nvd else "")
    if not view:
        return None
    vid = _view_id(db, view)
    if vid is None:
        return set()
    try:
        if cat.category:
            return {r[0] for r in db.execute("SELECT cwe_id FROM cwe_relations WHERE view_id = ? AND parent_id = ? AND nature = 'MemberOf'",
                                             (vid, cat.category))}
        return {r[0] for r in db.execute("SELECT cwe_id FROM cwe_relations WHERE view_id = ?", (vid,))}
    except sqlite3.Error:
        return set()


def cwe_categories(db: sqlite3.Connection, view: str) -> list[dict]:
    """The categories of a categorised CWE view (699 / 1194 / 1400) with how many weaknesses each has."""
    vid = _view_id(db, view)
    if vid is None or not _views_here(db).get(vid, {}).get("categorised"):
        return []
    try:
        return [dict(r) for r in db.execute(
            "SELECT r.parent_id AS id, COALESCE(e.name, '') AS name, COUNT(*) AS n FROM cwe_relations r JOIN cwe_entries e ON e.id = r.parent_id "
            "JOIN cwe_entries m ON m.id = r.cwe_id AND m.kind = 'weakness' "
            "WHERE r.view_id = ? AND r.nature = 'MemberOf' AND r.parent_id <> ? GROUP BY r.parent_id ORDER BY e.name COLLATE NOCASE", (vid, vid))]
    except sqlite3.Error:
        return []


def capec_categories(db: sqlite3.Connection) -> dict[int, list[dict]]:
    """CAPEC's categories per view (1000 Mechanisms of Attack, 3000 Domains of Attack), with how many patterns each has."""
    out: dict[int, list[dict]] = {v: [] for v in CAPEC_VIEWS}
    try:
        for r in db.execute("SELECT c.view_id, c.id, c.name, COUNT(m.capec_id) AS n FROM capec_categories c "
                            "LEFT JOIN capec_memberships m ON m.category_id = c.id AND m.view_id = c.view_id GROUP BY c.view_id, c.id ORDER BY c.id"):
            if r["view_id"] in out:
                out[r["view_id"]].append({"id": r["id"], "name": r["name"], "n": r["n"]})
    except sqlite3.Error:
        pass
    return out


def _capec_members(db: sqlite3.Connection, view: int, category: int) -> set[int]:
    try:
        return {r[0] for r in db.execute("SELECT capec_id FROM capec_memberships WHERE view_id = ? AND category_id = ?", (view, category))}
    except sqlite3.Error:
        return set()


def _details(db: sqlite3.Connection, table: str, ident: int) -> dict | None:
    """MITRE's detail sections of a weakness / attack pattern (JSON in `details`): None until the column exists."""
    if table not in ("cwe_entries", "capec_patterns"):  # fixed names only
        return None
    try:
        row = db.execute(f"SELECT details FROM {table} WHERE id = ?", (ident,)).fetchone()  # nosec B608 - fixed table name
    except sqlite3.Error:
        return None
    if row is None or not row[0]:
        return {}
    try:
        d = json.loads(row[0])
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def view_name(db: sqlite3.Connection, vid: int) -> str:
    try:
        row = db.execute("SELECT name FROM cwe_entries WHERE id = ? AND kind = 'view'", (vid,)).fetchone()
    except sqlite3.Error:
        return ""
    return row[0] if row else ""


def pivot(db: sqlite3.Connection, kind: str, q: str, f: Filters, sort: str, offset: int, limit: int, cat: Catalog | None = None) -> dict:
    sc = Schema.probe(db)
    ix = index(db)
    base = _filter_set(db, f)
    cat = cat or Catalog()
    needle = q.strip().lower()
    if re.fullmatch(r"\d{1,5}", needle):  # a bare number is an ID
        needle = f"{kind}-{needle}" if kind in ("cwe", "capec") else needle
    rows: list[dict] = []
    if kind == "cwe":
        info = _entries(db, "cwe", bool(needle))
        members = _view_members(db, cat) if sc.has("cwe_relations") else None
        ids = [i for i, e in info.items() if e.get("kind") == "weakness"] if cat.all else list(ix["by_cwe"])
        caps_of: dict[int, list[int]] = {}
        for cap, cwes in ix["capec_cwes"].items():
            for cwe in cwes:
                caps_of.setdefault(cwe, []).append(cap)
        top_years = _top25_years(db)
        newest = max((y for ys in top_years.values() for y in ys), default=0)
        techs_of: dict[int, int] = {}
        for _tid, cwes in ix["cwe_tech"].items():
            for cwe in cwes:
                techs_of[cwe] = techs_of.get(cwe, 0) + 1
        for cwe in ids:
            e = info.get(cwe, {})
            if not cat.keeps(e) or (members is not None and cwe not in members) or not _matches(needle, f"cwe-{cwe}", e):
                continue
            s = ix["by_cwe"].get(cwe, set())
            rows.append({"_s": s, "id": cwe, "label": f"CWE-{cwe}", "name": e.get("name", ""), "abstraction": e.get("abstraction") or "",
                         "status": e.get("status") or "", **_stats(s, base, ix), "actors": _actor_count(s, base, ix),
                         "capecs": len(caps_of.get(cwe, ())), "techniques": techs_of.get(cwe, 0),
                         "top25": newest if newest and newest in top_years.get(cwe, ()) else 0, "top25_years": top_years.get(cwe, [])})
    elif kind == "capec":
        info = _entries(db, "capec", bool(needle))
        techs: dict[int, int] = {r[0]: r[1] for r in db.execute("SELECT capec_id, COUNT(*) FROM capec_attack GROUP BY capec_id")}
        ids = list(info) if cat.all else list(ix["capec_cwes"])
        if cat.mechanism:
            ids = [i for i in ids if i in _capec_members(db, 1000, cat.mechanism)]
        if cat.domain:
            dom = _capec_members(db, 3000, cat.domain)
            ids = [i for i in ids if i in dom]
        for cap in ids:
            p = info.get(cap, {})
            if not cat.keeps(p) or not _matches(needle, f"capec-{cap}", p):
                continue
            s = _capec_set(ix, cap)
            rows.append({"_s": s, "id": cap, "label": f"CAPEC-{cap}", "name": p.get("name", ""), "abstraction": p.get("abstraction") or "",
                         "status": p.get("status") or "", "severity": p.get("severity") or "", "likelihood": p.get("likelihood") or "",
                         **_stats(s, base, ix), "actors": _actor_count(s, base, ix), "cwes": len(ix["capec_cwes"].get(cap, ())),
                         "techniques": techs.get(cap, 0)})
    elif kind == "technique":
        tids = sorted(set(ix["curated"]) | set(ix["cwe_tech"]))
        names = _names(db, "SELECT id, name FROM attack_techniques WHERE id IN ({ph})", tids)  # nosec B608
        groups = {r[0]: r[1] for r in db.execute("SELECT technique_id, COUNT(DISTINCT group_id) FROM attack_group_techniques GROUP BY technique_id")}
        att = _attack_meta(db)
        for tid in tids:
            name = names.get(tid, "")
            if needle and needle not in f"{tid} {name}".lower():
                continue
            cur, der = ix["curated"].get(tid, set()), _derived(ix, tid)
            st = _stats(cur | der, base, ix)
            m = att["meta"].get(tid, {})
            par = parent_id(tid) if "." in tid else None
            rows.append({"_s": cur | der, "id": tid, "label": tid, "name": name, **st, "actors": _actor_count(cur | der, base, ix),
                         "curated": len(cur & base) if base is not None else len(cur),
                         "derived": len((der - cur) & base) if base is not None else len(der - cur), "groups": groups.get(tid, 0),
                         "tactics": m.get("tactics", []), "tactic_ids": m.get("tactic_ids", []), "domain": m.get("domain", ""),
                         "parent": par, "parent_name": att["meta"].get(par, {}).get("name", "") if par else "",
                         "sub_count": len(att["subs"].get(tid, ()))})
    else:  # vendor
        for r in _vendors(db, f):
            if needle and needle not in f"{r['id']} {r['name']}".lower():
                continue
            rows.append({**r, "label": r["name"] or r["id"]})
    if not cat.all:
        rows = [r for r in rows if r["cves"]] if (base is not None or not needle) else rows
    order = {
        "kev": lambda r: (-r["kev"], -r["epss_hi"], -r["cves"], str(r["label"])),
        "cves": lambda r: (-r["cves"], -r["kev"], str(r["label"])),
        "epss": lambda r: (-r["epss_hi"], -r["kev"], -r["cves"], str(r["label"])),
        "name": lambda r: (str(r["name"] or r["label"]).lower(),),
    }[sort if sort in SORTS else "kev"]
    rows.sort(key=order)
    items = rows[offset:offset + limit]
    vix = _vendor_index(db) if kind == "vendor" and items else {}
    shown = {id(r) for r in items}
    for r in rows:
        r_set = r.pop("_s", None)
        if id(r) in shown:
            if r_set is None and kind == "vendor" and r["id"] in vix:
                r_set = set(vix[r["id"]][2])
            r.update(_cvss_avg(ix, r_set or set(), base))
    if kind == "technique":  # the page's techniques get their sub-techniques, each with its own counts
        for r in items:
            r["subs"] = _subtechniques(db, ix, r["id"], base, att)
    return {"kind": kind, "total": len(rows), "offset": offset, "items": items,
            "filters": {"kev": f.kev, "epss_min": f.epss_min, "env": f.env, "days": f.days, "all": cat.all, "abstraction": cat.abstraction,
                        "status": cat.status, "nvd": cat.nvd, "likelihood": cat.likelihood, "severity": cat.severity, "view": cat.view,
                        "category": cat.category, "mechanism": cat.mechanism, "domain": cat.domain},
            "views": cwe_views(db) if kind == "cwe" else None,
            "categories": cwe_categories(db, cat.view) if kind == "cwe" and cat.view else None,
            "capec_views": {str(v): {"name": n, "categories": c} for v, n, c in ((v, CAPEC_VIEWS[v], cs) for v, cs in capec_categories(db).items())}
            if kind == "capec" else None,
            "index_built": ix["built"], "data": sc.flags()}


def _vendor_index(db: sqlite3.Connection) -> dict:
    """vendor_key -> (label, products, sorted CVE rowids as a compact array). About 2 s and 11 MB for 52,000 vendors /
    1 million product rows; built once per index (CROSS JOIN reads the CVEs first, then their products by key)."""
    with _lock:
        if _vendor_ix["data"] is not None and _vendor_ix["key"] == _index["key"]:
            return _vendor_ix["data"]
        key = _index["key"]
    rows: dict[str, set[int]] = {}
    for rid, vk in db.execute("SELECT c.rowid, p.vendor_key FROM cves c CROSS JOIN cve_products p ON p.cve_id = c.id "
                              "WHERE c.status <> 'Rejected' AND COALESCE(c.record_state, '') <> 'REJECTED'"):
        s = rows.get(vk)
        if s is None:
            rows[vk] = s = set()
        s.add(rid)
    meta = {r[0]: (r[1], r[2]) for r in db.execute(
        "SELECT vendor_key, MIN(vendor_label), COUNT(DISTINCT product_key) FROM cve_products GROUP BY vendor_key")}
    data = {vk: (meta.get(vk, (vk, 0))[0], meta.get(vk, (vk, 0))[1], array.array("q", sorted(s))) for vk, s in rows.items()}
    with _lock:
        _vendor_ix.update(key=key, data=data)
    return data


def _vendors(db: sqlite3.Connection, f: Filters) -> list[dict]:
    """Every vendor with its CVE counts under the filters (cached per filter until the index is rebuilt).

    Set intersections over the vendor index: 0.5-0.7 s per new filter instead of 2-4 s of SQL (live data,
    2026-12-08). `products` counts every product of the vendor with CVEs, whatever the filters."""
    key = f.key()
    with _lock:
        cached = _vendor_cache.get(key)
    if cached is not None:
        return cached
    ix = index(db)
    vix = _vendor_index(db)
    base = _filter_set(db, f)
    st = ix["sets"]
    out = []
    for vk, (label, products, rids) in vix.items():
        s = base.intersection(rids) if base is not None else set(rids)
        if s:
            out.append({"id": vk, "name": label, "cves": len(s), "kev": len(s & st["kev"]), "epss_hi": len(s & st["epss_hi"]),
                        "critical": len(s & st["critical"]), "products": products})
    with _lock:
        _vendor_cache[key] = out
    return out


# ============================================================================ the CWE / CAPEC hierarchy as a tree
def _own(ix: dict, kind: str, node: int) -> set[int]:
    return ix["by_cwe"].get(node, set()) if kind == "cwe" else _capec_set(ix, node)


def _descendants(ix: dict, kind: str, node: int) -> set[int]:
    kids = ix["children"][kind]
    out: set[int] = set()
    stack = [node]
    while stack:
        for c in kids.get(stack.pop(), ()):
            if c not in out:
                out.add(c)
                stack.append(c)
    return out


def tree(db: sqlite3.Connection, kind: str, parent: int, f: Filters, sort: str = "kev") -> dict:
    """One level of the ChildOf hierarchy: CWE-1000 Research Concepts (Pillar → Class → Base → Variant) or CAPEC
    (Meta → Standard → Detailed). parent 0 = the top level (CWE Pillars / CAPEC Meta patterns without a parent).

    Each node carries its own CVEs and the CVEs of everything below it (rolled up), filtered; counts are cached
    per node and filter until the index is rebuilt. Deprecated and Obsolete entries are left out, as on the sites."""
    ix = index(db)
    base = _filter_set(db, f)
    info = _entries(db, kind)
    kids, pars = ix["children"][kind], ix["parents"][kind]
    if parent:
        ids = sorted(kids.get(parent, ()))
    else:
        ids = sorted(i for i, e in info.items() if i not in pars and (kind == "capec" or e.get("kind") == "weakness"))
    gone = {i for i, e in info.items() if e.get("status") in ("Deprecated", "Obsolete")}
    rows = []
    for node in ids:
        e = info.get(node, {})
        if node in gone:
            continue
        key = (kind, node, f.key())
        with _lock:
            counts = _tree_cache.get(key)
        if counts is None:
            own = _own(ix, kind, node)
            below = _descendants(ix, kind, node) - gone
            roll = set(own)
            for d in below:
                roll |= _own(ix, kind, d)
            counts = {"own": _stats(own, base, ix), **_stats(roll, base, ix), "actors": _actor_count(roll, base, ix), "below": len(below)}
            with _lock:
                if len(_tree_cache) >= TREE_CACHE_MAX:
                    _tree_cache.clear()
                _tree_cache[key] = counts
        rows.append({"id": node, "label": f"{'CWE' if kind == 'cwe' else 'CAPEC'}-{node}", "name": e.get("name", ""),
                     "abstraction": e.get("abstraction") or "", "status": e.get("status") or "", "children": len(kids.get(node, set()) - gone),
                     "parents": len(pars.get(node, ())), **counts})
    order = {"kev": lambda r: (-r["kev"], -r["cves"], r["id"]), "cves": lambda r: (-r["cves"], -r["kev"], r["id"]),
             "id": lambda r: r["id"], "name": lambda r: (r["name"] or "").lower()}[sort if sort in TREE_SORTS else "kev"]
    rows.sort(key=order)
    return {"kind": kind, "parent": parent, "items": rows, "view": f"CWE-1000 {view_name(db, 1000)}".strip() if kind == "cwe" else "CAPEC ChildOf hierarchy",
            "data": Schema.probe(db).flags()}


# ============================================================================ CVE lists for one entity
def _entity_cte(kind: str, ident) -> tuple[str, list] | None:
    """SQL selecting (cve_id, via) for an entity; `via` says how the CVE is linked."""
    if kind == "cwe":
        return "SELECT cve_id, 'CWE-' || cwe_id AS via FROM cve_cwes WHERE cwe_id = ?", [ident]
    if kind == "capec":
        return ("SELECT w.cve_id, 'CWE-' || MIN(w.cwe_id) AS via FROM capec_cwes cc JOIN cve_cwes w ON w.cwe_id = cc.cwe_id "
                "WHERE cc.capec_id = ? GROUP BY w.cve_id"), [ident]
    if kind == "technique":
        return ("SELECT cve_id, CASE WHEN MAX(confidence = 'curated') = 1 THEN 'curated' ELSE 'derived' END AS via "
                "FROM cve_attack WHERE technique_id = ? GROUP BY cve_id"), [ident]
    if kind == "vendor":
        return "SELECT cve_id, MIN(product_label) AS via FROM cve_products WHERE vendor_key = ? GROUP BY cve_id", [ident]
    if kind == "d3fend":  # CVEs behind the ATT&CK techniques a D3FEND Defensive Technique counters (ident = its d3f: ID)
        return ("SELECT cve_id, MIN(technique_id) || CASE WHEN MAX(confidence = 'curated') = 1 THEN ' · curated' ELSE ' · derived' END AS via "
                "FROM cve_attack WHERE technique_id IN (SELECT DISTINCT attack_id FROM d3fend_attack_map WHERE defensive_id = ?) GROUP BY cve_id"), [ident]
    return None


def cves_for(db: sqlite3.Connection, kind: str, ident, f: Filters, sort: str, offset: int, limit: int) -> dict:
    sub = _entity_cte(kind, ident)
    if sub is None:
        return {"total": 0, "items": []}
    sql_sub, sub_args = sub
    where, args = f.sql()
    cond = " AND ".join(where)
    total = db.execute(f"SELECT COUNT(*) FROM ({sql_sub}) e JOIN cves c ON c.id = e.cve_id WHERE {cond}", [*sub_args, *args]).fetchone()[0]  # nosec B608
    order = CVE_SORTS.get(sort, CVE_SORTS["risk"])
    items = [dict(r) for r in db.execute(
        "SELECT c.id, c.score, c.severity, c.kev, c.kev_ransomware, c.epss, c.epss_pct, c.published, e.via, "
        "SUBSTR(COALESCE(NULLIF(c.title, ''), c.description), 1, 220) AS summary "
        f"FROM ({sql_sub}) e JOIN cves c ON c.id = e.cve_id WHERE {cond} ORDER BY {order} LIMIT ? OFFSET ?",  # nosec B608 - fixed parts
        [*sub_args, *args, limit, offset])]
    scores = cve_scores(db, [r["id"] for r in items])
    for r in items:
        r.update({"cvss3": None, "cvss3_sev": "", "cvss4": None, "cvss4_sev": ""}, **scores.get(r["id"], {}))
    return {"total": total, "offset": offset, "items": items, "sort": sort if sort in CVE_SORTS else "risk"}


# ============================================================================ entity pages
def _actors_for(db: sqlite3.Connection, sql_sub: str, sub_args: list, base: set[int] | None = None, limit: int = 15) -> list[dict] | None:
    """Threat actors linked to these CVEs, one row per actor (all of its names / list entries counted once, as in
    🎭 Actors and the pivot / tree Actors counts). Every actor that exploits one (curated / stated link) comes first;
    then up to `limit` that are only named alongside them. Same CVEs as the page's counts: rejected ones left out,
    and only those passing the filters (`base`, CVE rowids) when one is set."""
    sc = Schema.probe(db)
    if not sc.data("actors"):
        return None
    clusters = threat_actors._clusters(db)  # noqa: SLF001 - the one place that knows which entities are one actor
    primary, info = clusters["primary"], clusters["info"]
    agg: dict[int, dict] = {}
    for actor_id, cve_id, confidence, rid in db.execute(
            f"SELECT x.actor_id, x.cve_id, x.confidence, c.rowid FROM ({sql_sub}) s JOIN cve_actors x ON x.cve_id = s.cve_id "  # nosec B608 - fixed parts
            "JOIN cves c ON c.id = x.cve_id WHERE c.status <> 'Rejected' AND COALESCE(c.record_state, '') <> 'REJECTED'", sub_args):
        if base is not None and rid not in base:
            continue
        a = agg.setdefault(primary.get(actor_id, actor_id), {"cves": set(), "exploited": set(), "confidence": set()})
        a["cves"].add(cve_id)
        a["confidence"].add(confidence or "")
        if confidence in EXPLOITS:
            a["exploited"].add(cve_id)
    return _actor_rows(db, agg, info, limit)


def _actor_rows(db: sqlite3.Connection, agg: dict[int, dict], info: dict, limit: int) -> list[dict]:
    if not agg:
        return []
    missing = [i for i in agg if i not in info]
    names = {i: info[i]["name"] for i in agg if i in info}
    for chunk in (missing[i:i + 500] for i in range(0, len(missing), 500)):
        names.update({r[0]: r[1] for r in db.execute(f"SELECT id, name FROM entities WHERE id IN ({placeholders(len(chunk))})", chunk)})  # nosec B608
    rows = [{"id": pid, "name": names.get(pid, f"#{pid}"), "cves": len(a["cves"]), "exploited": len(a["exploited"]),
             "exploits": bool(a["exploited"]), "confidence": ",".join(sorted(a["confidence"] - {""}))} for pid, a in agg.items()]
    rows.sort(key=lambda r: (-r["exploited"], -r["cves"], r["name"].lower()))
    return [r for r in rows if r["exploits"]][:200] + [r for r in rows if not r["exploits"]][:limit]


def _vendors_for(db: sqlite3.Connection, sql_sub: str, sub_args: list, limit: int = 10) -> list[dict]:
    return [dict(r) for r in db.execute(
        "SELECT p.vendor_key AS id, MIN(p.vendor_label) AS name, COUNT(DISTINCT p.cve_id) AS cves "
        f"FROM ({sql_sub}) s JOIN cve_products p ON p.cve_id = s.cve_id GROUP BY p.vendor_key ORDER BY cves DESC LIMIT ?",  # nosec B608
        [*sub_args, limit])]


def _has_rows(db: sqlite3.Connection, sc: Schema, table: str) -> bool:
    if table not in ("cwe_relations", "capec_relations") or not sc.has(table):  # fixed names only
        return False
    try:
        return db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None  # nosec B608 - fixed table name
    except sqlite3.Error:
        return False


def _cwe_relations(db: sqlite3.Connection, sc: Schema, cwe: int) -> dict | None:
    """The weakness family from the Articles chat's cwe_relations (None until it has rows).

    parents  = ChildOf in view 1000 (Research Concepts), the 'Primary' parent first;
    children = weaknesses that are ChildOf this one in view 1000;
    nvd      = where NVD's simplified view 1003 puts it (ChildOf / MemberOf);
    related  = the other natures in view 1000 (CanPrecede, PeerOf, CanAlsoBe, Requires, Overlaps, StartsWith)."""
    if not _has_rows(db, sc, "cwe_relations"):
        return None
    try:
        q = ("SELECT r.{other} AS id, COALESCE(e.name, '') AS name, r.nature, COALESCE(r.ordinal, '') AS ordinal FROM cwe_relations r "
             "LEFT JOIN cwe_entries e ON e.id = r.{other} WHERE r.{me} = ? AND r.view_id = ? AND {cond} ORDER BY COALESCE(r.ordinal, '') <> 'Primary', r.{other} LIMIT 200")
        rows = lambda other, me, cond, view: [dict(r) for r in db.execute(q.format(other=other, me=me, cond=cond), (cwe, view))]  # noqa: E731 - fixed parts
        parents = rows("parent_id", "cwe_id", "r.nature = 'ChildOf'", 1000)
        children = rows("cwe_id", "parent_id", "r.nature = 'ChildOf'", 1000)
        nvd = [x for x in rows("parent_id", "cwe_id", "r.nature IN ('ChildOf', 'MemberOf')", 1003) if x["id"] != 1003]
        related = rows("parent_id", "cwe_id", "r.nature NOT IN ('ChildOf', 'MemberOf')", 1000)
    except sqlite3.Error:  # columns not as expected yet
        return None
    return {"parents": parents, "children": children, "nvd": nvd, "related": related}


def _capec_relations(db: sqlite3.Connection, sc: Schema, cap: int) -> dict | None:
    """Parent / child / related attack patterns from capec_relations (None until it has rows)."""
    if not _has_rows(db, sc, "capec_relations"):
        return None
    try:
        parents = [dict(r) for r in db.execute(
            "SELECT r.related_id AS id, COALESCE(p.name, '') AS name FROM capec_relations r LEFT JOIN capec_patterns p ON p.id = r.related_id "
            "WHERE r.capec_id = ? AND r.nature = 'ChildOf' ORDER BY r.related_id", (cap,))]
        children = [dict(r) for r in db.execute(
            "SELECT r.capec_id AS id, COALESCE(p.name, '') AS name FROM capec_relations r LEFT JOIN capec_patterns p ON p.id = r.capec_id "
            "WHERE r.related_id = ? AND r.nature = 'ChildOf' ORDER BY r.capec_id LIMIT 200", (cap,))]
        related = [dict(r) for r in db.execute(
            "SELECT r.related_id AS id, COALESCE(p.name, '') AS name, r.nature FROM capec_relations r LEFT JOIN capec_patterns p ON p.id = r.related_id "
            "WHERE r.capec_id = ? AND r.nature <> 'ChildOf' ORDER BY r.nature, r.related_id LIMIT 100", (cap,))]
    except sqlite3.Error:
        return None
    return {"parents": parents, "children": children, "related": related}


def cwe_page(db: sqlite3.Connection, cwe: int, f: Filters) -> dict | None:
    sc = Schema.probe(db)
    ix = index(db)
    cols = {r[1] for r in db.execute("PRAGMA table_info(cwe_entries)")}
    extra = ", ".join(c for c in ("abstraction", "status", "description") if c in cols)
    entry = db.execute(f"SELECT id, name, kind{', ' + extra if extra else ''} FROM cwe_entries WHERE id = ?", (cwe,)).fetchone()  # nosec B608
    if entry is None and cwe not in ix["by_cwe"]:
        return None
    base = _filter_set(db, f)
    sub, sub_args = _entity_cte("cwe", cwe)
    capecs = [dict(r) for r in db.execute(
        "SELECT p.id, p.name, p.abstraction, p.severity, p.likelihood FROM capec_cwes cc JOIN capec_patterns p ON p.id = cc.capec_id "
        "WHERE cc.cwe_id = ? ORDER BY p.id", (cwe,))]
    techniques = [{**dict(r), "capecs": json.loads(r["capecs"] or "[]"), "confidence": "derived"} for r in db.execute(
        "SELECT a.technique_id AS id, t.name, t.domain, a.capecs FROM cwe_attack a LEFT JOIN attack_techniques t ON t.id = a.technique_id "
        "WHERE a.cwe_id = ? ORDER BY a.technique_id", (cwe,))]
    owasp = [dict(r) for r in db.execute("SELECT edition, code, name FROM cwe_owasp WHERE cwe_id = ? ORDER BY edition DESC", (cwe,))]
    return {"kind": "cwe", "id": cwe, "label": f"CWE-{cwe}", "name": entry["name"] if entry else "",
            "abstraction": entry["abstraction"] if entry and "abstraction" in cols else None,
            "description": entry["description"] if entry and "description" in cols else None,
            "status": entry["status"] if entry and "status" in cols else None,
            "stats": _stats(ix["by_cwe"].get(cwe, set()), base, ix), "all": _stats(ix["by_cwe"].get(cwe, set()), None, ix),
            "relations": _cwe_relations(db, sc, cwe), "owasp": owasp, "capecs": capecs, "techniques": techniques,
            "actors": _actors_for(db, sub, sub_args, base), "vendors": _vendors_for(db, sub, sub_args),
            "details": _details(db, "cwe_entries", cwe), "memberships": _cwe_memberships(db, cwe), "examples": _cwe_examples(db, cwe),
            "views": {"1000": view_name(db, 1000), "1003": view_name(db, 1003)},
            "url": f"https://cwe.mitre.org/data/definitions/{cwe}.html", "data": sc.flags()}


def _cwe_memberships(db: sqlite3.Connection, cwe: int) -> list[dict] | None:
    """Where CWE's categorised views put the weakness (MemberOf): Software Development (699), Hardware Design (1194),
    Comprehensive Categorization (1400) and the newest CWE Top 25. None until those rows exist."""
    top = _top25(db)
    views = [v for v in _views_here(db) if v != 1003] or [699, 1194, 1400]
    try:
        rows = [dict(r) for r in db.execute(
            "SELECT r.view_id, COALESCE(v.name, '') AS view, r.parent_id AS id, COALESCE(e.name, '') AS name, COALESCE(e.kind, '') AS kind "
            "FROM cwe_relations r LEFT JOIN cwe_entries v ON v.id = r.view_id LEFT JOIN cwe_entries e ON e.id = r.parent_id "
            f"WHERE r.cwe_id = ? AND r.nature = 'MemberOf' AND r.view_id IN ({placeholders(len(views))}) ORDER BY r.view_id, r.parent_id",  # nosec B608
            [cwe, *views])]
    except sqlite3.Error:
        return None
    for r in rows:
        r["top25"] = bool(top) and r["view_id"] == top
    return rows


def _cwe_examples(db: sqlite3.Connection, cwe: int) -> list[dict] | None:
    """The CVEs CWE lists as Observed Examples of the weakness, with KEV / EPSS / severity when the CVE is stored."""
    try:
        return [dict(r) for r in db.execute(
            "SELECT x.cve_id AS id, c.id IS NOT NULL AS known, COALESCE(c.kev, 0) AS kev, c.epss, c.severity, c.score "
            "FROM cwe_examples x LEFT JOIN cves c ON c.id = x.cve_id WHERE x.cwe_id = ? ORDER BY x.cve_id DESC LIMIT 100", (cwe,))]
    except sqlite3.Error:
        return None


def capec_page(db: sqlite3.Connection, cap: int, f: Filters) -> dict | None:
    sc = Schema.probe(db)
    ix = index(db)
    p = db.execute("SELECT id, name, abstraction, status, likelihood, severity, description FROM capec_patterns WHERE id = ?", (cap,)).fetchone()
    if p is None:
        return None
    base = _filter_set(db, f)
    sub, sub_args = _entity_cte("capec", cap)
    names = _names(db, "SELECT id, name FROM cwe_entries WHERE id IN ({ph})", sorted(ix["capec_cwes"].get(cap, ())))  # nosec B608
    cwes = sorted(({"id": c, "label": f"CWE-{c}", "name": names.get(c, ""), **_stats(ix["by_cwe"].get(c, set()), base, ix)}
                   for c in ix["capec_cwes"].get(cap, ())), key=lambda x: (-x["kev"], -x["cves"], x["id"]))
    techniques = [dict(r) for r in db.execute(
        "SELECT a.technique_id AS id, t.name, t.domain FROM capec_attack a LEFT JOIN attack_techniques t ON t.id = a.technique_id "
        "WHERE a.capec_id = ? ORDER BY a.technique_id", (cap,))]
    s = _capec_set(ix, cap)
    return {"kind": "capec", "id": cap, "label": f"CAPEC-{cap}", **{k: p[k] for k in ("name", "abstraction", "status", "likelihood", "severity")},
            "description": (p["description"] or "")[:4000], "stats": _stats(s, base, ix), "all": _stats(s, None, ix),
            "cwes": cwes, "techniques": techniques, "relations": _capec_relations(db, sc, cap),
            "actors": _actors_for(db, sub, sub_args, base), "vendors": _vendors_for(db, sub, sub_args),
            "details": _details(db, "capec_patterns", cap), "categories": _capec_page_categories(db, cap),
            "url": f"https://capec.mitre.org/data/definitions/{cap}.html", "data": sc.flags()}


def _capec_page_categories(db: sqlite3.Connection, cap: int) -> list[dict] | None:
    """The attack pattern's categories in CAPEC's views 1000 (Mechanisms of Attack) and 3000 (Domains of Attack)."""
    try:
        rows = [dict(r) for r in db.execute(
            "SELECT c.view_id, c.id, c.name FROM capec_memberships m JOIN capec_categories c ON c.id = m.category_id AND c.view_id = m.view_id "
            "WHERE m.capec_id = ? ORDER BY c.view_id, c.id", (cap,))]
    except sqlite3.Error:
        return None
    for r in rows:
        r["view"] = CAPEC_VIEWS.get(r["view_id"], "")
    return rows


def _attack_meta(db: sqlite3.Connection) -> dict:
    """Every ATT&CK technique's name, tactics and domain, and each technique's sub-techniques (as attack.mitre.org lists them)."""
    meta: dict[str, dict] = {}
    subs: dict[str, list[str]] = {}
    try:  # tactic name -> TA-ID per domain, so a row can show "TA0002 Execution"
        tac_ids = {(d, n): i for i, n, d in db.execute("SELECT id, name, domain FROM attack_tactics")}
    except sqlite3.Error:
        tac_ids = {}
    for tid, name, tactics, domain, is_sub in db.execute("SELECT id, name, tactics, domain, is_subtechnique FROM attack_techniques"):
        try:
            tac = json.loads(tactics or "[]")
        except ValueError:
            tac = []
        tac = tac if isinstance(tac, list) else []
        meta[tid] = {"name": name, "tactics": tac, "tactic_ids": [tac_ids.get((domain, n), "") for n in tac], "domain": domain}
        if is_sub and "." in tid:
            subs.setdefault(parent_id(tid), []).append(tid)
    for v in subs.values():
        v.sort()
    return {"meta": meta, "subs": subs}


def _subtechniques(db: sqlite3.Connection, ix: dict, tid: str, base: set[int] | None, att: dict | None = None) -> list[dict]:
    """A technique's sub-techniques (all of them, in ID order) with their CVE counts (curated + derived)."""
    att = att or _attack_meta(db)
    out = []
    for sid in att["subs"].get(tid, ()):
        s = ix["curated"].get(sid, set()) | _derived(ix, sid)
        out.append({"id": sid, "name": att["meta"].get(sid, {}).get("name", ""), **_stats(s, base, ix)})
    return out


def technique_page(db: sqlite3.Connection, tid: str, f: Filters) -> dict | None:
    sc = Schema.probe(db)
    ix = index(db)
    t = db.execute("SELECT id, name, tactics, domain, is_subtechnique, url FROM attack_techniques WHERE id = ?", (tid,)).fetchone()
    if t is None:
        return None
    base = _filter_set(db, f)
    sub, sub_args = _entity_cte("technique", tid)
    cur, der = ix["curated"].get(tid, set()), _derived(ix, tid)
    cwe_ids = sorted(ix["cwe_tech"].get(tid, ()))
    names = _names(db, "SELECT id, name FROM cwe_entries WHERE id IN ({ph})", cwe_ids)  # nosec B608
    cwes = sorted(({"id": c, "label": f"CWE-{c}", "name": names.get(c, ""), **_stats(ix["by_cwe"].get(c, set()), base, ix)} for c in cwe_ids),
                  key=lambda x: (-x["kev"], -x["cves"], x["id"]))
    capecs = [dict(r) for r in db.execute(
        "SELECT p.id, p.name, p.abstraction, p.severity FROM capec_attack a JOIN capec_patterns p ON p.id = a.capec_id "
        "WHERE a.technique_id = ? ORDER BY p.id", (tid,))]
    groups = [dict(r) for r in db.execute(
        "SELECT g.id, g.name, MIN(m.entity_id) AS entity_id FROM attack_group_techniques x JOIN attack_groups g ON g.id = x.group_id "
        "LEFT JOIN threat_actor_meta m ON m.attack_id = g.id WHERE x.technique_id = ? OR x.technique_id LIKE ? "
        "GROUP BY g.id ORDER BY g.name COLLATE NOCASE LIMIT 200", (tid, tid + ".%"))]
    curated_n = len(cur & base) if base is not None else len(cur)
    derived_n = len((der - cur) & base) if base is not None else len(der - cur)
    return {"kind": "technique", "id": tid, "label": tid, "name": t["name"], "tactics": json.loads(t["tactics"] or "[]"),
            "domain": t["domain"], "parent": parent_id(tid) if t["is_subtechnique"] else None, "url": t["url"],
            "parent_name": _names(db, "SELECT id, name FROM attack_techniques WHERE id IN ({ph})", [parent_id(tid)]).get(parent_id(tid), "")  # nosec B608
            if t["is_subtechnique"] else "",
            "subtechniques": _subtechniques(db, ix, tid, base), "path": attack_path(db, tid),
            "stats": {**_stats(cur | der, base, ix), "curated": curated_n, "derived": derived_n}, "all": _stats(cur | der, None, ix),
            "cwes": cwes, "capecs": capecs, "groups": groups, "actors": _actors_for(db, sub, sub_args, base),
            "vendors": _vendors_for(db, sub, sub_args), "d3fend": research_d3fend.countermeasures(db, [tid]), "data": sc.flags()}


# ============================================================================ 🛡 D3FEND Defensive Technique page
def d3fend_page(db: sqlite3.Connection, key: str, f: Filters) -> dict | None:
    """A D3FEND Defensive Technique (research_d3fend.technique) with what it reaches here: the CVEs behind the ATT&CK
    techniques it counters (curated + derived, as on technique pages), and the actors exploiting those CVEs.

    The CVE set is built from the index (curated rows, plus every weakness of those techniques once) and kept per
    technique until the index is rebuilt; actors come from `cve_actors` (small) matched against that set."""
    page = research_d3fend.technique(db, key)
    if page is None:
        return None
    ix = index(db)
    base = _filter_set(db, f)
    ck = ("d3fend", page["d3f_id"])
    with _lock:
        cves = _tree_cache.get(ck)
    if cves is None:
        tids = {x["id"] for fw in page["frameworks"] if fw["id"] in ("enterprise", "ics", "mobile") for x in fw["items"] if x["known"]}
        cves = set()
        cwes: set[int] = set()
        for tid in tids:
            cves |= ix["curated"].get(tid, set())
            cwes |= ix["cwe_tech"].get(tid, set())
        for cwe in cwes:
            cves |= ix["by_cwe"].get(cwe, set())
        with _lock:
            if len(_tree_cache) >= TREE_CACHE_MAX:
                _tree_cache.clear()
            _tree_cache[ck] = cves
    page.update(stats=_stats(cves, base, ix), all=_stats(cves, None, ix), actors=_actors_in(db, cves, base), data=Schema.probe(db).flags())
    return page


def _actors_in(db: sqlite3.Connection, rowids: set[int], base: set[int] | None, limit: int = 15) -> list[dict] | None:
    """`_actors_for` over a set of CVE row numbers: the same one-row-per-actor rule, read from the (small) cve_actors table."""
    sc = Schema.probe(db)
    if not sc.data("actors"):
        return None
    clusters = threat_actors._clusters(db)  # noqa: SLF001 - the one place that knows which entities are one actor
    primary, info = clusters["primary"], clusters["info"]
    agg: dict[int, dict] = {}
    for actor_id, cve_id, confidence, rid in db.execute(
            "SELECT x.actor_id, x.cve_id, x.confidence, c.rowid FROM cve_actors x JOIN cves c ON c.id = x.cve_id "
            "WHERE c.status <> 'Rejected' AND COALESCE(c.record_state, '') <> 'REJECTED'"):
        if rid not in rowids or (base is not None and rid not in base):
            continue
        a = agg.setdefault(primary.get(actor_id, actor_id), {"cves": set(), "exploited": set(), "confidence": set()})
        a["cves"].add(cve_id)
        a["confidence"].add(confidence or "")
        if confidence in EXPLOITS:
            a["exploited"].add(cve_id)
    return _actor_rows(db, agg, info, limit)
