"""Dashboards views: the CVE explorer, the MITRE matrix views, data-source health and "since your last visit".

Read-only queries over the stored data. Every SQL fragment is a fixed string with "?" placeholders: values are
always bound and only placeholder *counts* are interpolated. Data that another sync adds later (EPSS, scores from
each source, CAPEC, CVE -> ATT&CK, advisories, sync_runs; agreed on 2026-12-07) is used when
its table or column exists, and the answer says which parts are still missing so the screens can show "no data yet".
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass, field

from app import atlas_sync, attack_sync
from app.attack_path import attack_path
from app.db import now, placeholders
from app.search import fts_query

CVE_FULL = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
CVE_PART = re.compile(r"^CVE-\d{4}(-\d{0,7})?$", re.IGNORECASE)
KEY_RE = re.compile(r"[^a-z0-9]")
TECH_ID = re.compile(r"^(?:AML\.)?T\d{4}(?:\.\d{3})?$")
ENTITY_TTP = re.compile(r"\(((?:AML\.)?T\d{4}(?:\.\d{3})?)\)$")  # technique or sub-technique entity name
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNSCORED")
ENVS = ("it", "ot", "iot", "cloud")
ENV_RELEVANT = 50  # agreed threshold: env_* >= 50 means "relevant"
DOMAINS = {"enterprise": "enterprise-attack", "ics": "ics-attack", "mobile": "mobile-attack", "atlas": "atlas"}
DAY = 86400


# ============================================================================ schema probes
def _tables(db: sqlite3.Connection) -> set[str]:
    return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")}


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    if not re.fullmatch(r"[a-z_]{1,40}", table):  # only ever called with fixed names; belt and braces for the PRAGMA
        return set()
    return {r[1] for r in db.execute(f"PRAGMA table_info({table})")}


_PRESENT_TTL = 60
_present_cache: dict = {"at": 0.0, "db": None, "flags": None}


def _any(db: sqlite3.Connection, sql: str) -> bool:
    try:
        return db.execute(sql).fetchone() is not None
    except sqlite3.Error:  # table / column not there (older database)
        return False


def _present(db: sqlite3.Connection, tables: set[str], cve_cols: set[str]) -> dict:
    """Which optional data actually has rows yet (the tables may exist empty until the syncs run). Cached a minute."""
    row = db.execute("PRAGMA database_list").fetchone()
    key = (row[2] if row else "", len(tables), len(cve_cols))
    if _present_cache["flags"] is not None and _present_cache["db"] == key and time.monotonic() - _present_cache["at"] < _PRESENT_TTL:
        return _present_cache["flags"]
    has = lambda t: t in tables  # noqa: E731
    f = {
        "epss": "epss" in cve_cols and _any(db, "SELECT 1 FROM cves WHERE epss IS NOT NULL LIMIT 1"),
        "env": {f"env_{e}" for e in ENVS} <= cve_cols and any(
            _any(db, sql) for sql in ("SELECT 1 FROM cves WHERE env_it > 0 LIMIT 1", "SELECT 1 FROM cves WHERE env_ot > 0 LIMIT 1",
                                      "SELECT 1 FROM cves WHERE env_iot > 0 LIMIT 1", "SELECT 1 FROM cves WHERE env_cloud > 0 LIMIT 1")),
        "ssvc": "ssvc_automatable" in cve_cols and _any(db, "SELECT 1 FROM cves WHERE ssvc_automatable IS NOT NULL LIMIT 1"),
        "scores": has("cve_scores") and _any(db, "SELECT 1 FROM cve_scores WHERE source <> 'nvd' LIMIT 1"),  # more than NVD's copy
        "capec": has("capec_patterns") and has("capec_cwes") and _any(db, "SELECT 1 FROM capec_cwes LIMIT 1"),
        "attack": has("cve_attack") and _any(db, "SELECT 1 FROM cve_attack LIMIT 1"),
        "advisories": has("advisories") and has("advisory_cves") and _any(db, "SELECT 1 FROM advisories LIMIT 1"),
        "actors": has("cve_actors") and _any(db, "SELECT 1 FROM cve_actors LIMIT 1"),
        "epss_history": has("epss_history") and _any(db, "SELECT 1 FROM epss_history LIMIT 1"),
        "sync_runs": has("sync_runs") and _any(db, "SELECT 1 FROM sync_runs LIMIT 1"),
        "software": has("attack_software_techniques") and _any(db, "SELECT 1 FROM attack_software_techniques LIMIT 1"),
        "mitigations": has("attack_technique_mitigations") and _any(db, "SELECT 1 FROM attack_technique_mitigations LIMIT 1"),
        "article_cves": has("article_cves") and _any(db, "SELECT 1 FROM article_cves LIMIT 1"),
    }
    _present_cache.update(at=time.monotonic(), db=key, flags=f)
    return f


@dataclass
class Schema:
    """Which optional data (from the vulnerability syncs) exists yet: tables / columns, and whether they have rows."""
    tables: set[str]
    cve_cols: set[str]
    present: dict = field(default_factory=dict)

    @classmethod
    def probe(cls, db: sqlite3.Connection) -> Schema:
        tables, cols = _tables(db), _columns(db, "cves")
        return cls(tables, cols, _present(db, tables, cols))

    @property
    def epss(self) -> bool:
        return self.present.get("epss", False)

    @property
    def env(self) -> bool:
        return self.present.get("env", False)

    @property
    def ssvc(self) -> bool:
        return self.present.get("ssvc", False)

    def has(self, *names: str) -> bool:
        return all(n in self.tables for n in names)

    def data(self, name: str) -> bool:
        return self.present.get(name, False)

    def flags(self) -> dict:
        return dict(self.present)


SUB_SUFFIX = re.compile(r"\.\d{3}$")


def parent_id(tid: str) -> str:
    """T1566.001 -> T1566, AML.T0002.002 -> AML.T0002 (a technique is its own parent)."""
    return SUB_SUFFIX.sub("", tid)


def _key(text: str) -> str:
    return KEY_RE.sub("", text.lower())[:80]


# ============================================================================ CVE explorer: search
@dataclass
class CveQuery:
    q: str = ""
    vendor: str = ""          # normalised vendor_key
    product: str = ""         # normalised product_key
    severity: list[str] = field(default_factory=list)
    kev: bool = False
    ransomware: bool = False
    exploited: bool = False   # KEV or SSVC "active"
    epss_min: float | None = None
    env: str = ""
    cwe: int | None = None
    capec: int | None = None
    technique: str = ""
    category: str = ""
    date_from: int | None = None
    date_to: int | None = None
    rejected: bool = False
    exploit: str = ""         # "" | any | msf | edb | both: public exploits (cve_exploits)
    sort: str = "newest"
    offset: int = 0
    limit: int = 50


SORTS = {"newest": "c.published DESC, c.id DESC", "oldest": "c.published ASC, c.id ASC",
         "score": "c.score IS NULL, c.score DESC, c.published DESC", "kev_added": "c.kev_added IS NULL, c.kev_added DESC, c.id DESC",
         "modified": "c.last_modified DESC, c.id DESC", "epss": "c.epss IS NULL, c.epss DESC, c.published DESC"}


def _where(q: CveQuery, sc: Schema) -> tuple[list[str], list, list[str]]:
    """WHERE fragments + params, and the filters that were ignored because their data isn't there yet."""
    where: list[str] = []
    params: list = []
    ignored: list[str] = []
    if not q.rejected:
        where.append("c.status <> 'Rejected'")
        if "record_state" in sc.cve_cols:
            where.append("COALESCE(c.record_state, '') <> 'REJECTED'")
    text = q.q.strip()
    if text:
        if CVE_FULL.match(text):
            where.append("c.id = ?")
            params.append(text.upper())
        elif CVE_PART.match(text):
            where.append("c.id LIKE ?")
            params.append(text.upper().rstrip("-") + "%")
        else:
            parts = []
            match = fts_query(text)
            if match is not None:
                parts.append("c.rowid IN (SELECT rowid FROM cves_fts WHERE cves_fts MATCH ?)")
                params.append(match)
            k = _key(text)
            if k:
                parts.append("EXISTS (SELECT 1 FROM cve_products p WHERE p.cve_id = c.id AND (p.vendor_key = ? OR p.product_key = ?))")
                params += [k, k]
            where.append("(" + " OR ".join(parts) + ")" if parts else "0")
    if q.vendor:
        where.append("EXISTS (SELECT 1 FROM cve_products p WHERE p.cve_id = c.id AND p.vendor_key = ?"
                     + (" AND p.product_key = ?)" if q.product else ")"))
        params += [q.vendor, q.product] if q.product else [q.vendor]
    elif q.product:
        where.append("EXISTS (SELECT 1 FROM cve_products p WHERE p.cve_id = c.id AND p.product_key = ?)")
        params.append(q.product)
    if q.severity:
        where.append(f"c.severity IN ({placeholders(len(q.severity))})")
        params += q.severity
    if q.kev:
        where.append("c.kev = 1")
    if q.ransomware:
        where.append("c.kev_ransomware = 1")
    if q.exploited:
        where.append("(c.kev = 1 OR c.exploitation = 'active')")
    if q.epss_min is not None:
        if sc.epss:
            where.append("c.epss >= ?")
            params.append(q.epss_min)
        else:
            ignored.append("epss")
    if q.env:
        if sc.env:
            where.append({"it": "c.env_it >= ?", "ot": "c.env_ot >= ?", "iot": "c.env_iot >= ?", "cloud": "c.env_cloud >= ?"}[q.env])
            params.append(ENV_RELEVANT)
        else:
            ignored.append("env")
    if q.cwe is not None:
        where.append("EXISTS (SELECT 1 FROM cve_cwes w WHERE w.cve_id = c.id AND w.cwe_id = ?)")
        params.append(q.cwe)
    if q.capec is not None:
        if sc.data("capec"):
            where.append("EXISTS (SELECT 1 FROM cve_cwes w JOIN capec_cwes k ON k.cwe_id = w.cwe_id WHERE w.cve_id = c.id AND k.capec_id = ?)")
            params.append(q.capec)
        else:
            ignored.append("capec")
    if q.technique:
        if sc.data("attack"):
            where.append("EXISTS (SELECT 1 FROM cve_attack t WHERE t.cve_id = c.id AND (t.technique_id = ? OR t.technique_id LIKE ?))")
            params += [q.technique, q.technique + ".%"]
        else:
            ignored.append("technique")
    if q.category:
        where.append("EXISTS (SELECT 1 FROM cve_category_map m JOIN cve_categories k ON k.id = m.category_id "
                     "WHERE m.cve_id = c.id AND k.slug = ?)")
        params.append(q.category)
    if q.exploit:
        from app import cve_exploits  # Metasploit / Exploit-DB; ignored until the table exists
        if q.exploit in cve_exploits.FILTERS and cve_exploits.has_table_cached():
            where.append(cve_exploits.FILTERS[q.exploit])
        else:
            ignored.append("exploits")
    if q.date_from is not None:
        where.append("c.published >= ?")
        params.append(q.date_from)
    if q.date_to is not None:
        where.append("c.published < ?")
        params.append(q.date_to)
    return where, params, ignored


def search(db: sqlite3.Connection, q: CveQuery) -> dict:
    sc = Schema.probe(db)
    where, params, ignored = _where(q, sc)
    sort = q.sort if q.sort in SORTS and (q.sort != "epss" or sc.epss) else "newest"
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.execute(f"SELECT COUNT(*) FROM cves c{clause}", params).fetchone()[0]
    extra = ", c.epss, c.epss_pct" if sc.epss else ""
    extra += "".join(f", c.env_{e}" for e in ENVS) if sc.env else ""
    rows = db.execute(
        "SELECT c.id, c.published, c.last_modified, c.status, c.score, c.severity, c.cvss_version, c.kev, c.kev_added, c.kev_due, "
        f"c.kev_ransomware, c.kev_name, c.exploitation, substr(c.description, 1, 320) AS description{extra} "
        f"FROM cves c{clause} ORDER BY {SORTS[sort]} LIMIT ? OFFSET ?", [*params, q.limit, q.offset]).fetchall()
    items = [dict(r) for r in rows]
    if items:
        ids = [i["id"] for i in items]
        vendors: dict[str, list[str]] = {}
        for r in db.execute(f"SELECT cve_id, vendor_label, product_label FROM cve_products WHERE cve_id IN ({placeholders(len(ids))}) "
                            "ORDER BY vendor_label, product_label", ids):
            lst = vendors.setdefault(r["cve_id"], [])
            if len(lst) < 3:
                lst.append(f"{r['vendor_label']} {r['product_label']}".strip())
        cwes: dict[str, list[int]] = {}
        for r in db.execute(f"SELECT cve_id, cwe_id FROM cve_cwes WHERE cve_id IN ({placeholders(len(ids))})", ids):
            cwes.setdefault(r["cve_id"], []).append(r["cwe_id"])
        from app.research import cve_scores  # here, not at the top: research imports this module
        scores = cve_scores(db, ids)
        from app import cve_exploits  # public exploits per CVE; absent until the table exists
        xp = cve_exploits.counts(db, ids) if cve_exploits.has_table_cached() else None
        for i in items:
            i.update({"cvss3": None, "cvss3_sev": "", "cvss4": None, "cvss4_sev": ""}, **scores.get(i["id"], {}))
            i["products"] = vendors.get(i["id"], [])
            i["cwes"] = sorted(cwes.get(i["id"], []))
            if xp is not None:
                i["exploits"] = xp.get(i["id"], {"msf": 0, "msf_rank": "", "edb": 0, "edb_verified": 0})
            if sc.env:
                i["env"] = {e: i.pop(f"env_{e}") for e in ENVS}
    from app import cve_exploits
    return {"items": items, "total": total, "offset": q.offset, "limit": q.limit, "sort": sort,
            "ignored": ignored, "data": {**sc.flags(), "exploits": cve_exploits.has_table_cached()}}


def suggest(db: sqlite3.Connection, text: str) -> dict:
    """Vendors and products whose name starts with the text (for the search box), most CVEs first."""
    k = _key(text)
    if len(k) < 2:
        return {"vendors": [], "products": []}
    like = k + "%"
    vendors = [dict(r) for r in db.execute(
        "SELECT vendor_key AS key, MAX(vendor_label) AS label, COUNT(DISTINCT cve_id) AS n FROM cve_products "
        "WHERE vendor_key >= ? AND vendor_key < ? GROUP BY vendor_key ORDER BY n DESC LIMIT 8", (k, k + "~"))]
    products = [dict(r) for r in db.execute(
        "SELECT vendor_key, product_key AS key, MAX(vendor_label) AS vendor_label, MAX(product_label) AS label, COUNT(*) AS n "
        "FROM cve_products WHERE product_key LIKE ? GROUP BY vendor_key, product_key ORDER BY n DESC LIMIT 8", (like,))]
    return {"vendors": vendors, "products": products}


def facets(db: sqlite3.Connection) -> dict:
    """Choices for the filter menus: CWEs that occur, categories, and what optional data exists."""
    sc = Schema.probe(db)
    cwes = [dict(r) for r in db.execute(
        "SELECT w.cwe_id AS id, COALESCE(e.name, '') AS name, COUNT(*) AS n FROM cve_cwes w LEFT JOIN cwe_entries e ON e.id = w.cwe_id "
        "GROUP BY w.cwe_id ORDER BY n DESC LIMIT 60")]
    cats = [dict(r) for r in db.execute("SELECT slug, name FROM cve_categories WHERE enabled = 1 ORDER BY position, name")]
    capec = [dict(r) for r in db.execute("SELECT id, name FROM capec_patterns ORDER BY id LIMIT 1000")] if sc.data("capec") else []
    from app import cve_exploits, cve_lookup  # exploit data flag; warm the vendor / product type-ahead
    cve_lookup.warm()
    return {"cwes": cwes, "categories": cats, "capec": capec, "severities": list(SEVERITIES), "envs": list(ENVS),
            "env_threshold": ENV_RELEVANT, "data": {**sc.flags(), "exploits": cve_exploits.has_table_cached(), "lookup": True}}


# ============================================================================ CVE explorer: detail
def _articles_for(db: sqlite3.Connection, cve_id: str, limit: int = 25, linked: bool = False) -> tuple[list[dict], int]:
    """Stored articles / videos / posts that name the CVE: from article_cves once it is filled, else a phrase match
    in the full-text index."""
    if linked:
        total = db.execute("SELECT COUNT(*) FROM article_cves WHERE cve_id = ?", (cve_id,)).fetchone()[0]
        rows = db.execute(
            "SELECT a.id, a.title, a.url, a.sort_ts, f.id AS feed_id, COALESCE(NULLIF(f.title, ''), f.url) AS feed, f.kind "
            "FROM article_cves x JOIN articles a ON a.id = x.article_id JOIN feeds f ON f.id = a.feed_id "
            "WHERE x.cve_id = ? ORDER BY a.sort_ts DESC LIMIT ?", (cve_id, limit)).fetchall()
        return [dict(r) for r in rows], total
    phrase = '"' + cve_id.replace('"', "") + '"'
    total = db.execute("SELECT COUNT(*) FROM articles_fts WHERE articles_fts MATCH ?", (phrase,)).fetchone()[0]
    rows = db.execute(
        "SELECT a.id, a.title, a.url, a.sort_ts, f.id AS feed_id, COALESCE(NULLIF(f.title, ''), f.url) AS feed, f.kind "
        "FROM articles a JOIN feeds f ON f.id = a.feed_id "
        "WHERE a.id IN (SELECT rowid FROM articles_fts WHERE articles_fts MATCH ?) ORDER BY a.sort_ts DESC LIMIT ?",
        (phrase, limit)).fetchall()
    return [dict(r) for r in rows], total


def detail(db: sqlite3.Connection, cve_id: str) -> dict | None:
    sc = Schema.probe(db)
    row = db.execute("SELECT * FROM cves WHERE id = ?", (cve_id,)).fetchone()
    if row is None:
        return None
    c = dict(row)
    try:
        c["refs"] = json.loads(c.get("refs") or "[]")[:60]
    except ValueError:
        c["refs"] = []
    for k in ("kev_cwes",):
        if isinstance(c.get(k), str):
            try:
                c[k] = json.loads(c[k])
            except ValueError:
                c[k] = []
    c["products"] = [dict(r) for r in db.execute(
        "SELECT vendor_key, product_key, vendor_label, product_label FROM cve_products WHERE cve_id = ? ORDER BY vendor_label, product_label LIMIT 200",
        (cve_id,))]
    from app import cve_cpe  # the CVE's CPEs (None until the cve_cpes table exists)

    c["cpes"] = cve_cpe.for_cve(db, cve_id)
    from app import research_ghsa  # the GitHub-reviewed advisories about this CVE (None until there is GHSA data)

    c["ghsa"] = research_ghsa.for_cve(db, cve_id)
    from app import cve_exploits  # its Metasploit modules and Exploit-DB entries (None until there is exploit data)
    c["exploits"] = cve_exploits.for_cve(db, cve_id)
    c["cwes"] = [dict(r) for r in db.execute(
        "SELECT w.cwe_id AS id, COALESCE(e.name, '') AS name FROM cve_cwes w LEFT JOIN cwe_entries e ON e.id = w.cwe_id WHERE w.cve_id = ? ORDER BY w.cwe_id",
        (cve_id,))]
    c["owasp"] = [dict(r) for r in db.execute(
        "SELECT DISTINCT o.edition, o.code, o.name FROM cve_cwes w JOIN cwe_owasp o ON o.cwe_id = w.cwe_id WHERE w.cve_id = ? ORDER BY o.edition DESC, o.code",
        (cve_id,))]
    c["categories"] = [dict(r) for r in db.execute(
        "SELECT k.slug, k.name FROM cve_category_map m JOIN cve_categories k ON k.id = m.category_id WHERE m.cve_id = ? ORDER BY k.position",
        (cve_id,))]
    # Scores side by side: every source once the CVE List / ADP data lands, otherwise the one stored score (from NVD).
    if sc.has("cve_scores"):  # NVD's score is copied here too; the CNA / ADP ones arrive with the CVE List data
        c["scores"] = [dict(r) for r in db.execute(
            "SELECT source, provider, version, score, severity, vector FROM cve_scores WHERE cve_id = ? "
            "ORDER BY CASE source WHEN 'cna' THEN 0 WHEN 'adp' THEN 1 ELSE 2 END, provider, version DESC", (cve_id,))]
    else:
        c["scores"] = []
    if not c["scores"] and c.get("score") is not None:
        c["scores"] = [{"source": "nvd", "provider": "nvd@nist.gov", "version": c.get("cvss_version"), "score": c["score"],
                        "severity": c["severity"], "vector": c.get("vector")}]
    c["epss_history"] = [dict(r) for r in db.execute(
        "SELECT day, epss, epss_pct FROM epss_history WHERE cve_id = ? ORDER BY day LIMIT 400", (cve_id,))] if sc.data("epss_history") else []
    # Weakness -> attack pattern -> technique chain (CAPEC links), plus direct CVE -> ATT&CK mappings.
    chain: list[dict] = []
    if sc.data("capec") and c["cwes"]:
        ids = [w["id"] for w in c["cwes"]]
        caps = db.execute(
            f"SELECT k.cwe_id, p.id, p.name, p.likelihood, p.severity FROM capec_cwes k JOIN capec_patterns p ON p.id = k.capec_id "
            f"WHERE k.cwe_id IN ({placeholders(len(ids))}) ORDER BY p.id LIMIT 60", ids).fetchall()
        techs: dict[int, list[dict]] = {}
        if caps and sc.has("capec_attack"):
            cids = list({r["id"] for r in caps})
            for r in db.execute(
                    f"SELECT ca.capec_id, t.id, t.name, t.domain FROM capec_attack ca JOIN attack_techniques t ON t.id = ca.technique_id "
                    f"WHERE ca.capec_id IN ({placeholders(len(cids))}) ORDER BY t.id", cids):
                techs.setdefault(r["capec_id"], []).append({"id": r["id"], "name": r["name"], "domain": r["domain"]})
        for r in caps:
            chain.append({"cwe_id": r["cwe_id"], "capec_id": r["id"], "capec_name": r["name"], "likelihood": r["likelihood"],
                          "severity": r["severity"], "techniques": techs.get(r["id"], [])})
    c["chain"] = chain
    c["attack"] = [dict(r) for r in db.execute(
        "SELECT ca.technique_id AS id, COALESCE(t.name, '') AS name, COALESCE(t.domain, '') AS domain, ca.confidence, ca.source, ca.mapping_type "
        "FROM cve_attack ca LEFT JOIN attack_techniques t ON t.id = ca.technique_id WHERE ca.cve_id = ? ORDER BY ca.technique_id LIMIT 80",
        (cve_id,))] if sc.data("attack") else []
    c["advisories"] = [dict(r) for r in db.execute(
        "SELECT a.id, a.issuer, a.kind, a.region, a.title, a.published, a.url FROM advisory_cves x JOIN advisories a ON a.id = x.advisory_id "
        "WHERE x.cve_id = ? ORDER BY a.published DESC LIMIT 30", (cve_id,))] if sc.data("advisories") else []
    c["actors"] = [dict(r) for r in db.execute(
        "SELECT x.actor_id AS entity_id, e.name, x.source, x.confidence FROM cve_actors x JOIN entities e ON e.id = x.actor_id "
        "WHERE x.cve_id = ? ORDER BY CASE x.confidence WHEN 'curated' THEN 0 WHEN 'stated' THEN 1 ELSE 2 END, e.name LIMIT 40",
        (cve_id,))] if sc.data("actors") else []
    if sc.env:
        c["env"] = {e: c.pop(f"env_{e}", None) for e in ENVS}
    c["articles"], c["article_total"] = _articles_for(db, cve_id, linked=sc.data("article_cves"))
    c["links"] = {"nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "cve_org": f"https://www.cve.org/CVERecord?id={cve_id}",
                  "epss": f"https://api.first.org/data/v1/epss?cve={cve_id}"}
    if c.get("kev"):
        c["links"]["kev"] = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    c["data"] = sc.flags()
    c["env_threshold"] = ENV_RELEVANT
    return c


# ============================================================================ MITRE matrix views
def _tech_entities(db: sqlite3.Connection, domain: str) -> dict[str, int]:
    """Technique / sub-technique ID -> entity id (the watchlist entities that articles are tagged with)."""
    slug = atlas_sync.SLUG if domain == "atlas" else attack_sync.TECH_SLUG
    out: dict[str, int] = {}
    for r in db.execute("SELECT e.id, e.name FROM entities e JOIN watchlists w ON w.id = e.watchlist_id WHERE w.slug = ?", (slug,)):
        m = ENTITY_TTP.search(r["name"])
        if m:
            out[m.group(1)] = r["id"]
    return out


def matrix(db: sqlite3.Connection, domain_key: str, heat: str, days: int) -> dict:
    """Tactics (MITRE's order) with every technique listed under each of its tactics, as on MITRE's matrix pages.

    heat: articles (stored articles naming the technique or a sub-technique), groups (ATT&CK groups that use it),
    cves (CVEs mapped to it; needs the CVE -> ATT&CK data)."""
    domain = DOMAINS[domain_key]
    sc = Schema.probe(db)
    tactics = [dict(r) for r in db.execute(
        "SELECT id, name, url FROM attack_tactics WHERE domain = ? ORDER BY position, id", (domain,))]
    rows = db.execute("SELECT id, name, tactics, is_subtechnique, url FROM attack_techniques WHERE domain = ? ORDER BY id",
                      (domain,)).fetchall()
    parent_of = {r["id"]: parent_id(r["id"]) for r in rows}
    counts: dict[str, int] = {}
    available = True
    if heat == "groups":
        for r in db.execute("SELECT g.technique_id, COUNT(DISTINCT g.group_id) AS n FROM attack_group_techniques g "
                            "JOIN attack_techniques t ON t.id = g.technique_id WHERE t.domain = ? GROUP BY g.technique_id", (domain,)):
            counts[r["technique_id"]] = r["n"]
        parent_groups: dict[str, set] = {}  # a technique's heat counts groups using it or any sub-technique (distinct)
        for r in db.execute("SELECT g.technique_id, g.group_id FROM attack_group_techniques g JOIN attack_techniques t ON t.id = g.technique_id "
                            "WHERE t.domain = ?", (domain,)):
            parent_groups.setdefault(parent_of.get(r["technique_id"], r["technique_id"]), set()).add(r["group_id"])
        roll = {k: len(v) for k, v in parent_groups.items()}
    elif heat == "cves":
        if sc.data("attack"):
            for r in db.execute("SELECT technique_id, COUNT(DISTINCT cve_id) AS n FROM cve_attack GROUP BY technique_id"):
                counts[r["technique_id"]] = r["n"]
            fam: dict[str, set] = {}
            for r in db.execute("SELECT technique_id, cve_id FROM cve_attack"):
                fam.setdefault(parent_id(r["technique_id"]), set()).add(r["cve_id"])
            roll = {k: len(v) for k, v in fam.items()}
        else:
            available = False
            roll = {}
    else:
        heat = "articles"
        ents = _tech_entities(db, domain)
        by_entity = {v: k for k, v in ents.items()}
        if ents:
            since = now() - days * DAY if days else 0
            eids = list(by_entity)
            parent_articles: dict[str, set] = {}
            for start in range(0, len(eids), 500):
                chunk = eids[start:start + 500]
                sql = (f"SELECT ae.entity_id, ae.article_id FROM article_entities ae JOIN articles a ON a.id = ae.article_id "
                       f"WHERE ae.entity_id IN ({placeholders(len(chunk))})" + (" AND a.sort_ts >= ?" if since else ""))
                for r in db.execute(sql, [*chunk, *([since] if since else [])]):
                    tid = by_entity[r["entity_id"]]
                    counts[tid] = counts.get(tid, 0) + 1
                    parent_articles.setdefault(parent_id(tid), set()).add(r["article_id"])
            roll = {k: len(v) for k, v in parent_articles.items()}
        else:
            roll = {}
    subs: dict[str, list[dict]] = {}
    for r in rows:
        if r["is_subtechnique"]:
            subs.setdefault(parent_of[r["id"]], []).append({"id": r["id"], "name": r["name"], "n": counts.get(r["id"], 0)})
    columns: dict[str, list[dict]] = {t["name"].lower(): [] for t in tactics}
    distinct = 0
    for r in rows:
        if r["is_subtechnique"]:
            continue
        distinct += 1
        cell = {"id": r["id"], "name": r["name"], "n": roll.get(r["id"], 0), "subs": subs.get(r["id"], [])}
        for t in json.loads(r["tactics"] or "[]"):
            col = columns.get(t.lower())
            if col is not None:
                col.append(cell)
    out = []
    for t in tactics:
        techs = sorted(columns[t["name"].lower()], key=lambda x: x["name"].lower())  # MITRE lists each column alphabetically
        out.append({**t, "count": len(techs), "techniques": techs})
    vkey = "atlas_version" if domain == "atlas" else f"attack_version:{domain}"
    version = db.execute("SELECT value FROM sync_state WHERE key = ?", (vkey,)).fetchone()
    nsubs = sum(1 for r in rows if r["is_subtechnique"])
    return {"domain": domain_key, "heat": heat, "days": days, "available": available, "version": version[0] if version else None,
            "techniques": distinct, "subtechniques": nsubs, "max": max([c["n"] for t in out for c in t["techniques"]] or [0]),
            "tactics": out, "data": sc.flags()}


def technique(db: sqlite3.Connection, tid: str, days: int) -> dict | None:
    sc = Schema.probe(db)
    r = db.execute("SELECT id, name, tactics, domain, is_subtechnique, url, description FROM attack_techniques WHERE id = ?", (tid,)).fetchone()
    if r is None:
        return None
    t = dict(r)
    t["tactics"] = json.loads(t["tactics"] or "[]")
    t["description"] = attack_sync.CITATION.sub("", t["description"] or "").strip()[:4000]
    pid = parent_id(tid)
    t["parent"] = dict(db.execute("SELECT id, name FROM attack_techniques WHERE id = ?", (pid,)).fetchone() or {}) if t["is_subtechnique"] else None
    t["subtechniques"] = [dict(x) for x in db.execute(
        "SELECT id, name FROM attack_techniques WHERE id LIKE ? ORDER BY id", (pid + ".%",))] if not t["is_subtechnique"] else []
    family = [tid] + [s["id"] for s in t["subtechniques"]]
    t["groups"] = [dict(x) for x in db.execute(
        f"SELECT g.id, g.name, g.url, MIN(m.entity_id) AS entity_id, GROUP_CONCAT(DISTINCT gt.technique_id) AS via "
        f"FROM attack_group_techniques gt JOIN attack_groups g ON g.id = gt.group_id "
        f"LEFT JOIN threat_actor_meta m ON m.attack_id = g.id WHERE gt.technique_id IN ({placeholders(len(family))}) "
        f"GROUP BY g.id ORDER BY g.name LIMIT 300", family)]
    ents = _tech_entities(db, t["domain"])
    t["entity_id"] = ents.get(tid)
    eids = [ents[x] for x in family if x in ents]
    t["articles"], t["article_total"] = [], 0
    if eids:
        since = now() - days * DAY if days else 0
        cond = f"ae.entity_id IN ({placeholders(len(eids))})" + (" AND a.sort_ts >= ?" if since else "")
        args = [*eids, *([since] if since else [])]
        t["article_total"] = db.execute(f"SELECT COUNT(DISTINCT ae.article_id) FROM article_entities ae JOIN articles a ON a.id = ae.article_id WHERE {cond}",
                                        args).fetchone()[0]
        t["articles"] = [dict(x) for x in db.execute(
            f"SELECT DISTINCT a.id, a.title, a.url, a.sort_ts, COALESCE(NULLIF(f.title, ''), f.url) AS feed FROM article_entities ae "
            f"JOIN articles a ON a.id = ae.article_id JOIN feeds f ON f.id = a.feed_id WHERE {cond} ORDER BY a.sort_ts DESC LIMIT 15", args)]
    t["cves"], t["cve_total"] = [], 0
    if sc.data("attack"):
        t["cve_total"] = db.execute(f"SELECT COUNT(DISTINCT cve_id) FROM cve_attack WHERE technique_id IN ({placeholders(len(family))})",
                                    family).fetchone()[0]
        t["cves"] = [dict(x) for x in db.execute(
            f"SELECT DISTINCT c.id, c.score, c.severity, c.kev, c.published FROM cve_attack ca JOIN cves c ON c.id = ca.cve_id "
            f"WHERE ca.technique_id IN ({placeholders(len(family))}) ORDER BY c.kev DESC, c.score IS NULL, c.score DESC LIMIT 25", family)]
    t["software"] = _linked(db, sc, "software", family, t["domain"]) or []
    t["mitigations"] = _linked(db, sc, "mitigations", family, t["domain"]) or []
    t["data"] = sc.flags()
    t["path"] = attack_path(db, tid)  # Tactic › Technique › Sub-techniques, as attack.mitre.org shows them
    return t


def _linked(db: sqlite3.Connection, sc: Schema, kind: str, family: list[str], domain: str) -> list[dict] | None:
    """Software / mitigations linked to the technique (None = not stored yet)."""
    ph = placeholders(len(family))
    if kind == "software":
        if not sc.data("software"):
            return None
        return [dict(x) for x in db.execute(
            f"SELECT DISTINCT s.id, s.name, s.kind, s.url FROM attack_software_techniques l JOIN attack_software s ON s.id = l.software_id AND s.domain = ? "
            f"WHERE l.technique_id IN ({ph}) ORDER BY s.name LIMIT 150", [domain, *family])]
    if not sc.data("mitigations"):
        return None
    return [dict(x) for x in db.execute(
        f"SELECT DISTINCT m.id, m.name, m.url FROM attack_technique_mitigations l JOIN attack_mitigations m ON m.id = l.mitigation_id AND m.domain = l.domain "
        f"WHERE l.technique_id IN ({ph}) AND l.domain = ? ORDER BY m.id LIMIT 100", [*family, domain])]


# ============================================================================ data-source health
def _state(db: sqlite3.Connection, key: str) -> str | None:
    r = db.execute("SELECT value FROM sync_state WHERE key = ?", (key,)).fetchone()
    return r[0] if r else None


def _int(v) -> int | None:
    try:
        return int(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _status(last: int | None, every_s: int, error: str | None = None) -> str:
    if error:
        return "failing"
    if not last:
        return "never"
    return "stale" if now() - last > every_s * 3 else "ok"


OBS_LABELS = {"nvd_months": ("NVD monthly counts", "Public panels"), "rw_recent": ("ransomware.live victims", "Public panels"),
              "rw_months": ("ransomware.live monthly", "Public panels"), "isc_ports": ("SANS ISC top ports", "Public panels"),
              "isc_sources": ("SANS ISC top sources", "Public panels"), "isc_ip": ("SANS ISC IP lookups", "Public panels"),
              "asndrop": ("Spamhaus ASN-DROP", "Public panels")}


def sources(db: sqlite3.Connection) -> dict:
    sc = Schema.probe(db)
    t = now()
    out: list[dict] = []
    # --- CVE data (app/cve_sync.py)
    err = _state(db, "last_error") or None
    nvd_at = _int(_state(db, "nvd_synced")) or _int(_state(db, "last_finished"))
    cve_total, cve_newest = db.execute("SELECT COUNT(*), MAX(published) FROM cves").fetchone()
    out.append({"key": "nvd", "group": "Vulnerabilities", "label": "NVD CVE API", "last_run": nvd_at, "items": cve_total,
                "newest": cve_newest, "status": _status(nvd_at, 6 * 3600, err), "error": err, "every": "every 1–2 hours"})
    kev_at = _int(_state(db, "kev_synced"))
    kev_n, kev_newest = db.execute("SELECT COUNT(*), MAX(kev_added) FROM cves WHERE kev = 1").fetchone()
    out.append({"key": "kev", "group": "Vulnerabilities", "label": "CISA KEV catalog", "last_run": kev_at, "items": kev_n,
                "newest": kev_newest, "status": _status(kev_at, 2 * DAY), "error": None, "every": "daily"})
    cwe_at = _int(_state(db, "cwe_synced"))
    cwe_n = db.execute("SELECT COUNT(*) FROM cwe_entries").fetchone()[0]
    out.append({"key": "cwe", "group": "Vulnerabilities", "label": "MITRE CWE catalog", "last_run": cwe_at, "items": cwe_n,
                "newest": None, "status": _status(cwe_at, 14 * DAY), "error": None, "every": "weekly"})
    # --- MITRE
    att_at = _int(_state(db, "attack_checked_at")) or _int(_state(db, "attack_synced_at"))
    try:
        att_res = json.loads(_state(db, "attack_last_result") or "{}")
    except ValueError:
        att_res = {}
    att_err = att_res.get("error") if att_res.get("status") == "error" else None
    att_n = db.execute("SELECT COUNT(*) FROM attack_techniques WHERE domain <> 'atlas'").fetchone()[0]
    ver = _state(db, "attack_version:enterprise-attack")
    out.append({"key": "attack", "group": "MITRE", "label": f"MITRE ATT&CK{f' v{ver}' if ver else ''}", "last_run": att_at, "items": att_n,
                "newest": None, "status": _status(att_at, 21 * DAY, att_err), "error": att_err, "every": "weekly"})
    atl_at = _int(_state(db, "atlas_checked_at")) or _int(_state(db, "atlas_synced_at"))
    atl_n = db.execute("SELECT COUNT(*) FROM attack_techniques WHERE domain = 'atlas'").fetchone()[0]
    aver = _state(db, "atlas_version")
    out.append({"key": "atlas", "group": "MITRE", "label": f"MITRE ATLAS{f' {aver}' if aver else ''}", "last_run": atl_at, "items": atl_n,
                "newest": None, "status": _status(atl_at, 21 * DAY), "error": None, "every": "weekly"})
    # --- public panels (app/observatory.py cache)
    for r in db.execute("SELECT key, fetched_at, length(data) AS size FROM observatory_cache ORDER BY key"):
        label, group = OBS_LABELS.get(r["key"], (r["key"], "Public panels"))
        out.append({"key": f"obs:{r['key']}", "group": group, "label": label, "last_run": r["fetched_at"], "items": None,
                    "newest": None, "status": _status(r["fetched_at"], 2 * DAY), "error": None, "every": "a few times a day"})
    # --- the vulnerability syncs: one row per source, the newest run
    if sc.data("sync_runs"):
        known = {o["key"] for o in out}
        for r in db.execute("SELECT s.source, s.started_at, s.finished_at, s.ok, s.items, s.error FROM sync_runs s "
                            "JOIN (SELECT source, MAX(id) AS id FROM sync_runs GROUP BY source) m ON m.id = s.id ORDER BY s.source"):
            last = r["finished_at"] or r["started_at"]
            row = {"key": r["source"], "group": "Vulnerabilities" if not str(r["source"]).startswith("advisories") else "Advisories",
                   "label": str(r["source"]), "last_run": last, "items": r["items"], "newest": None,
                   "status": "failing" if not r["ok"] else _status(last, 3 * DAY), "error": (r["error"] or None) if not r["ok"] else None,
                   "every": ""}
            if r["source"] in known:  # a newer, more precise record of a source listed above
                out = [row if o["key"] == r["source"] else o for o in out]
            else:
                out.append(row)
    # --- feeds (all kinds), summarised; the failing ones listed
    kinds = [dict(r) for r in db.execute(
        "SELECT kind, COUNT(*) AS total, SUM(enabled) AS enabled, SUM(enabled = 1 AND error_count > 0) AS failing, "
        "SUM(enabled = 1 AND error_count = 0 AND (last_fetched IS NULL OR last_fetched < ? - refresh_minutes * 60 * 4)) AS stale, "
        "MAX(last_fetched) AS last_run FROM feeds GROUP BY kind ORDER BY total DESC", (t,))]
    failing = [dict(r) for r in db.execute(
        "SELECT f.id, COALESCE(NULLIF(f.title, ''), f.url) AS title, f.kind, f.error_count, substr(COALESCE(f.last_error, ''), 1, 200) AS last_error, "
        "f.last_fetched, COALESCE(d.name, '') AS folder FROM feeds f LEFT JOIN folders d ON d.id = f.folder_id "
        "WHERE f.enabled = 1 AND f.error_count > 0 ORDER BY f.error_count DESC, f.title LIMIT 200")]
    articles_24h = db.execute("SELECT COUNT(*) FROM articles WHERE sort_ts >= ?", (t - DAY,)).fetchone()[0]
    summary = {s: sum(1 for o in out if o["status"] == s) for s in ("ok", "stale", "failing", "never")}
    summary["feeds_failing"] = sum(k["failing"] or 0 for k in kinds)
    return {"sources": out, "feeds": {"kinds": kinds, "failing": failing, "articles_24h": articles_24h}, "summary": summary,
            "data": sc.flags(), "now": t}


# ============================================================================ pulse: KPI header + since your last visit
VISIT_GAP = 30 * 60  # a new visit starts after 30 minutes away


def _visit_key(user_key: str) -> str:
    return f"dash_visit:{user_key}"


def record_visit(db: sqlite3.Connection, user_key: str) -> int:
    """Note a visit; return the time of the previous visit (what "since your last visit" counts from)."""
    t = now()
    try:
        v = json.loads(_state(db, _visit_key(user_key)) or "{}")
    except ValueError:
        v = {}
    last, prev = _int(v.get("last")), _int(v.get("prev"))
    if not last:
        prev = t - 7 * DAY  # first visit: show the past week
    elif t - last > VISIT_GAP:
        prev = last
    prev = prev or t - 7 * DAY
    db.execute("INSERT INTO sync_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
               (_visit_key(user_key), json.dumps({"prev": prev, "last": t})))
    return prev


def mark_seen(db: sqlite3.Connection, user_key: str) -> int:
    t = now()
    db.execute("INSERT INTO sync_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
               (_visit_key(user_key), json.dumps({"prev": t, "last": t})))
    return t


def pulse(db: sqlite3.Connection, since: int) -> dict:
    t = now()
    since = max(t - 365 * DAY, min(since, t))
    one = lambda sql, *a: db.execute(sql, a).fetchone()[0]  # noqa: E731
    live = "status <> 'Rejected'"
    kpis = [
        {"key": "cves", "label": "New CVEs", "period": "7 days", "value": one(f"SELECT COUNT(*) FROM cves WHERE {live} AND published >= ?", t - 7 * DAY),
         "since": one(f"SELECT COUNT(*) FROM cves WHERE {live} AND published >= ?", since), "go": {"view": "cves", "sort": "newest"}},
        {"key": "critical", "label": "Critical CVEs", "period": "7 days",
         "value": one(f"SELECT COUNT(*) FROM cves WHERE {live} AND severity = 'CRITICAL' AND published >= ?", t - 7 * DAY),
         "since": one(f"SELECT COUNT(*) FROM cves WHERE {live} AND severity = 'CRITICAL' AND published >= ?", since),
         "go": {"view": "cves", "severity": "CRITICAL"}},
        {"key": "kev", "label": "Added to KEV", "period": "30 days", "value": one("SELECT COUNT(*) FROM cves WHERE kev = 1 AND kev_added >= ?", t - 30 * DAY),
         "since": one("SELECT COUNT(*) FROM cves WHERE kev = 1 AND kev_added >= ?", since), "go": {"view": "cves", "kev": True, "sort": "kev_added"}},
        {"key": "ransomware", "label": "KEV · ransomware", "period": "90 days",
         "value": one("SELECT COUNT(*) FROM cves WHERE kev = 1 AND kev_ransomware = 1 AND kev_added >= ?", t - 90 * DAY),
         "since": one("SELECT COUNT(*) FROM cves WHERE kev = 1 AND kev_ransomware = 1 AND kev_added >= ?", since),
         "go": {"view": "cves", "ransomware": True, "sort": "kev_added"}},
        {"key": "articles", "label": "New articles", "period": "24 hours", "value": one("SELECT COUNT(*) FROM articles WHERE sort_ts >= ?", t - DAY),
         "since": one("SELECT COUNT(*) FROM articles WHERE sort_ts >= ?", since), "go": {"mode": "reader"}},
        {"key": "feeds", "label": "Failing feeds", "period": "now", "value": one("SELECT COUNT(*) FROM feeds WHERE enabled = 1 AND error_count > 0"),
         "since": None, "go": {"view": "sources"}},
    ]
    newest_kev = [dict(r) for r in db.execute(
        "SELECT id, kev_name, kev_added, kev_ransomware, score, severity FROM cves WHERE kev = 1 AND kev_added >= ? ORDER BY kev_added DESC, id LIMIT 5", (since,))]
    newest_crit = [dict(r) for r in db.execute(
        f"SELECT id, score, severity, published, substr(description, 1, 140) AS description FROM cves WHERE {live} AND severity = 'CRITICAL' "
        "AND published >= ? ORDER BY score DESC, published DESC LIMIT 5", (since,))]
    return {"since": since, "now": t, "kpis": kpis, "kev": newest_kev, "critical": newest_crit}
