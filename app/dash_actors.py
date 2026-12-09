"""Dashboards views: threat-actor directory and actor pages (plan item 7, 2026-12-08).

One actor = one cluster of watchlist entities (app/threat_actors.py joins APT28 / FANCY BEAR / Forest Blizzard into
one). Everything here is read-only: MITRE's group profile (techniques, software), what the stored articles name next
to the actor (malware, sectors, countries, techniques, other actors, CVEs), and the actor <-> CVE links once the
Articles chat's `cve_actors` has rows. Values are always bound; only placeholder counts and fixed fragments are
interpolated into SQL.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass

from app import attack_sync, research_d3fend, threat_actors
from app.dash_views import DAY, ENTITY_TTP, Schema, parent_id
from app.db import now, placeholders

GROUP_IN_NAME = re.compile(r"\((G\d{4})\)\s*$")
CVE_IN_TEXT = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
KIND_SQL = ("CASE WHEN COALESCE(f.kind, 'rss') = 'youtube' THEN 'video' WHEN f.kind = 'podcast' THEN 'podcast' "
            "WHEN f.social_platform IS NOT NULL THEN 'post' ELSE 'article' END")  # fixed fragment
KINDS = ("state", "crime", "hacktivist", "")
ENVS = ("it", "ot", "mobile", "ai")
SOURCES = ("MITRE ATT&CK", "MITRE ATLAS", "Microsoft", "CrowdStrike", "Dragos", "MISP galaxy", "Your list")
SORTS = ("mentions", "trend", "recent", "name", "techniques", "cves")
# watchlists whose entities a page groups as "named alongside it"
MALWARE_SLUGS = ("malware-families", "ics-malware")
SECTOR_SLUGS = ("sectors", "ot-sectors")
COUNTRY_SLUGS = ("countries",)
TECH_SLUGS = (attack_sync.TECH_SLUG, "mitre-atlas-techniques")
CO_SAMPLE = 2000  # co-mentions are counted over the actor's newest 2,000 items in the period
CVE_SAMPLE = 400  # CVE IDs are read from the text of its newest 400 articles (until article_cves is filled)
EXPLOITS = ("curated", "stated")  # cve_actors links that say the actor exploited the CVE (co-mentions are left out)
TOP_N = 3  # weaknesses / attack patterns shown per actor in the directory
_TTL = 300  # the key also holds the newest article id, so new articles still show at once
_lock = threading.Lock()
_base_cache: dict = {}


# ============================================================================ helpers
def _label(name: str) -> str:
    """APT28 (G0007) -> APT28: the group ID is shown on its own."""
    return threat_actors.PAREN.sub("", name) or name


def _group_ids(db: sqlite3.Connection, members: dict[int, list[int]]) -> dict[int, str]:
    """Actor (primary entity id) -> its MITRE ATT&CK group ID, from the groups watchlist names or the catalogue."""
    by_entity: dict[int, str] = {}
    for r in db.execute("SELECT entity_id, attack_id FROM threat_actor_meta WHERE attack_id IS NOT NULL AND attack_id <> ''"):
        by_entity[r["entity_id"]] = r["attack_id"]
    for r in db.execute("SELECT e.id, e.name FROM entities e JOIN watchlists w ON w.id = e.watchlist_id WHERE w.slug = ?",
                        (threat_actors.GROUPS_SLUG,)):
        m = GROUP_IN_NAME.search(r["name"])
        if m:
            by_entity[r["id"]] = m.group(1)
    out: dict[int, str] = {}
    for pid, ids in members.items():
        for i in ids:
            if i in by_entity:
                out[pid] = by_entity[i]
                break
    return out


def _slug_members(db: sqlite3.Connection, slugs: tuple[str, ...]) -> set[int]:
    return {r[0] for r in db.execute(
        f"SELECT e.id FROM entities e JOIN watchlists w ON w.id = e.watchlist_id WHERE w.slug IN ({placeholders(len(slugs))})",  # nosec B608
        slugs)}


def _buckets(days: int) -> tuple[int, int]:
    """(step seconds, number of bars) for a period's activity chart; all time = 24 months of months."""
    if days == 0:
        return 30 * DAY, 24
    if days <= 30:
        return DAY, days
    if days <= 90:
        return 7 * DAY, -(-days // 7)
    return 30 * DAY, -(-days // 30)


# ============================================================================ the directory
def _base(db: sqlite3.Connection, days: int) -> dict:
    """Every actor with its mentions in the period and in the period before it (cached 5 minutes per period, or until a new article arrives)."""
    row = db.execute("PRAGMA database_list").fetchone()
    stamp = db.execute("SELECT COALESCE(MAX(id), 0) FROM articles").fetchone()[0]
    c = threat_actors._clusters(db)  # noqa: SLF001 - the one place that knows which entities are one actor
    key = (row[2] if row else "", days, stamp, len(c["primary"]))
    with _lock:
        hit = _base_cache.get(days)
        if hit and hit[0] == key and time.monotonic() - hit[1] < _TTL:
            return hit[2]
    t = now()
    window = days or 90  # "all time" still shows a trend: the last 90 days against the 90 before
    cur_from, prev_from = t - window * DAY, t - 2 * window * DAY
    step, bars = _buckets(days)
    spark_from = t - step * bars
    ids = list(c["primary"])
    cur: dict[int, set[int]] = {}
    prev: dict[int, set[int]] = {}
    total: dict[int, set[int]] = {}
    last: dict[int, int] = {}
    spark: dict[int, dict[int, set[int]]] = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        for r in db.execute(
                "SELECT ae.entity_id, ae.article_id, a.sort_ts FROM article_entities ae JOIN articles a ON a.id = ae.article_id "
                f"WHERE ae.entity_id IN ({placeholders(len(chunk))})", chunk):  # nosec B608 - placeholders only
            pid = c["primary"][r["entity_id"]]
            ts, aid = r["sort_ts"], r["article_id"]
            if ts > last.get(pid, 0):
                last[pid] = ts
            if days == 0 or ts >= cur_from:
                total.setdefault(pid, set()).add(aid)
            if ts >= cur_from:
                cur.setdefault(pid, set()).add(aid)
            elif ts >= prev_from:
                prev.setdefault(pid, set()).add(aid)
            if ts >= spark_from:
                b = min(bars - 1, (ts - spark_from) // step)
                spark.setdefault(pid, {}).setdefault(int(b), set()).add(aid)
    gids = _group_ids(db, c["members"])
    techs = {r["group_id"]: r["n"] for r in db.execute("SELECT group_id, COUNT(*) AS n FROM attack_group_techniques GROUP BY group_id")}
    domains = {r["id"]: json.loads(r["domains"] or "[]") for r in db.execute("SELECT id, domains FROM attack_groups")}
    ot_list = _slug_members(db, ("ot-threat-actors",))
    actors = []
    for pid, inf in c["info"].items():
        gid = gids.get(pid)
        doms = domains.get(gid, []) if gid else []
        env = set()
        if "enterprise-attack" in doms:
            env.add("it")
        if "ics-attack" in doms or "Dragos" in inf["sources"] or any(i in ot_list for i in c["members"][pid]):
            env.add("ot")
        if "mobile-attack" in doms:
            env.add("mobile")
        if "MITRE ATLAS" in inf["sources"]:
            env.add("ai")
        if not env:
            env.add("it")
        n, p = len(cur.get(pid, ())), len(prev.get(pid, ()))
        sp = spark.get(pid, {})
        actors.append({
            "id": pid, "name": _label(inf["name"]), "country": inf["country"], "kind": inf["kind"], "sources": inf["sources"],
            "also": inf["also"], "attack_id": gid, "env": sorted(env, key=ENVS.index), "members": len(c["members"][pid]),
            "n": len(total.get(pid, ())), "cur": n, "prev": p, "trend": n - p, "last_seen": last.get(pid),
            "techniques": techs.get(gid, 0) if gid else 0, "spark": [len(sp.get(i, ())) for i in range(bars)],
        })
    out = {"actors": actors, "window": window, "step": step, "spark_from": spark_from}
    with _lock:
        _base_cache[days] = (key, time.monotonic(), out)
    return out


def _chunks(ids: list, size: int = 500):
    for start in range(0, len(ids), size):
        yield ids[start:start + size]


def cve_profile(db: sqlite3.Connection, primary: dict[int, int]) -> dict[int, dict]:
    """Per actor (cluster primary id): the CVEs it exploits (curated / stated `cve_actors` links), how many are in CISA
    KEV, and its most frequent weaknesses (CWE, from `cve_cwes`) and attack patterns (CAPEC, through `capec_cwes`).

    A weakness counts the actor's CVEs that have it; an attack pattern counts the actor's CVEs reachable through any of
    its weaknesses (derived). Small: a few hundred links on the live data, about 2 ms. Empty until cve_actors has rows."""
    if not Schema.probe(db).data("actors"):
        return {}
    cves_of: dict[int, set[str]] = {}
    kev: set[str] = set()
    for r in db.execute("SELECT x.actor_id, x.cve_id, COALESCE(c.kev, 0) AS kev FROM cve_actors x LEFT JOIN cves c ON c.id = x.cve_id "
                        f"WHERE x.confidence IN ({placeholders(len(EXPLOITS))})", EXPLOITS):  # nosec B608 - placeholders only
        pid = primary.get(r["actor_id"])
        if pid is None:
            continue
        cves_of.setdefault(pid, set()).add(r["cve_id"])
        if r["kev"]:
            kev.add(r["cve_id"])
    if not cves_of:
        return {}
    every = sorted(set().union(*cves_of.values()))
    cwes_of: dict[str, set[int]] = {}
    for chunk in _chunks(every):
        for r in db.execute(f"SELECT cve_id, cwe_id FROM cve_cwes WHERE cve_id IN ({placeholders(len(chunk))})", chunk):  # nosec B608
            cwes_of.setdefault(r["cve_id"], set()).add(r["cwe_id"])
    all_cwes = sorted(set().union(*cwes_of.values())) if cwes_of else []
    capecs_of: dict[int, set[int]] = {}
    for chunk in _chunks(all_cwes):
        for r in db.execute(f"SELECT cwe_id, capec_id FROM capec_cwes WHERE cwe_id IN ({placeholders(len(chunk))})", chunk):  # nosec B608
            capecs_of.setdefault(r["cwe_id"], set()).add(r["capec_id"])
    raw: dict[int, dict] = {}
    for pid, cves in cves_of.items():
        cwe_n: dict[int, int] = {}
        cwe_kev: dict[int, int] = {}
        cap_n: dict[int, int] = {}
        for cve in cves:
            caps: set[int] = set()
            for cwe in cwes_of.get(cve, ()):
                cwe_n[cwe] = cwe_n.get(cwe, 0) + 1
                cwe_kev[cwe] = cwe_kev.get(cwe, 0) + (cve in kev)
                caps |= capecs_of.get(cwe, set())
            for cap in caps:
                cap_n[cap] = cap_n.get(cap, 0) + 1
        # Same order as the actor page (_weakness_breakdown): CVEs, then KEV (weaknesses only), then ID.
        top_cwes = sorted(cwe_n.items(), key=lambda kv: (-kv[1], -cwe_kev[kv[0]], kv[0]))[:TOP_N]
        top_caps = sorted(cap_n.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_N]
        raw[pid] = {"cves": len(cves), "kev": len(cves & kev), "cwes": top_cwes, "capecs": top_caps}
    want_cwe = sorted({i for v in raw.values() for i, _ in v["cwes"]})
    want_cap = sorted({i for v in raw.values() for i, _ in v["capecs"]})
    cwe_names = {r[0]: r[1] for r in db.execute(f"SELECT id, name FROM cwe_entries WHERE id IN ({placeholders(len(want_cwe))})", want_cwe)} if want_cwe else {}  # nosec B608
    cap_names = {r[0]: r[1] for r in db.execute(f"SELECT id, name FROM capec_patterns WHERE id IN ({placeholders(len(want_cap))})", want_cap)} if want_cap else {}  # nosec B608
    return {pid: {"cves": v["cves"], "kev": v["kev"],
                  "cwes": [{"id": i, "name": cwe_names.get(i, ""), "n": n} for i, n in v["cwes"]],
                  "capecs": [{"id": i, "name": cap_names.get(i, ""), "n": n} for i, n in v["capecs"]]} for pid, v in raw.items()}


@dataclass
class ActorQuery:
    q: str = ""
    country: str = ""
    kind: str | None = None  # None = any; "" = unknown
    env: str = ""
    source: str = ""
    mitre: bool = False
    active: bool = True
    days: int = 90
    sort: str = "mentions"
    limit: int = 60
    offset: int = 0


def directory(db: sqlite3.Connection, aq: ActorQuery) -> dict:
    base = _base(db, aq.days)
    needle = threat_actors._key(aq.q)  # noqa: SLF001 - same name normalisation as the actor list
    rows = base["actors"]
    tracked = len(rows)

    def keep(a: dict, skip: str = "") -> bool:
        if needle and needle not in threat_actors._key(a["name"]) and not any(needle in threat_actors._key(x) for x in a["also"]):  # noqa: SLF001
            return False
        if aq.active and not needle and not a["n"]:
            return False
        if skip != "country" and aq.country and a["country"] != aq.country:
            return False
        if skip != "kind" and aq.kind is not None and a["kind"] != aq.kind:
            return False
        if skip != "env" and aq.env and aq.env not in a["env"]:
            return False
        if skip != "source" and aq.source and aq.source not in a["sources"]:
            return False
        return not (aq.mitre and not a["attack_id"])

    hits = [a for a in rows if keep(a)]
    profile = cve_profile(db, threat_actors._clusters(db)["primary"])  # noqa: SLF001
    none = {"cves": 0, "kev": 0, "cwes": [], "capecs": []}
    order = {
        "mentions": lambda a: (-a["n"], -a["trend"], a["name"].lower()),
        "trend": lambda a: (-a["trend"], -a["cur"], a["name"].lower()),
        "recent": lambda a: (-(a["last_seen"] or 0), a["name"].lower()),
        "name": lambda a: a["name"].lower(),
        "techniques": lambda a: (-a["techniques"], -a["n"], a["name"].lower()),
        "cves": lambda a: (-profile.get(a["id"], none)["cves"], -profile.get(a["id"], none)["kev"], -a["n"], a["name"].lower()),
    }[aq.sort if aq.sort in SORTS else "mentions"]
    hits.sort(key=order)

    def facet(field: str, values) -> list[dict]:
        counts: dict[str, int] = {}
        for a in rows:
            if not keep(a, field):
                continue
            for v in values(a):
                counts[v] = counts.get(v, 0) + 1
        return [{"value": k, "n": v} for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    page = hits[aq.offset:aq.offset + aq.limit]
    return {
        "tracked": tracked, "total": len(hits), "offset": aq.offset, "days": aq.days, "window": base["window"],
        "step": base["step"], "spark_from": base["spark_from"],
        "items": [{k: v for k, v in a.items() if k != "also"} | {"also": a["also"][:8], "cve": profile.get(a["id"], none)} for a in page],
        "cve_profile": bool(profile) or Schema.probe(db).data("actors"),  # the CVEs / CWEs / CAPEC columns have data
        "facets": {
            "country": facet("country", lambda a: [a["country"]] if a["country"] else []),
            "kind": facet("kind", lambda a: [a["kind"]]),
            "env": facet("env", lambda a: a["env"]),
            "source": facet("source", lambda a: a["sources"]),
        },
    }


# ============================================================================ one actor's page
def _co_mentions(db: sqlite3.Connection, members: list[int], since: int) -> list[sqlite3.Row]:
    marks = placeholders(len(members))
    return db.execute(
        "SELECT e.id, e.name, w.slug, COUNT(DISTINCT ae.article_id) AS n FROM article_entities ae "
        "JOIN entities e ON e.id = ae.entity_id JOIN watchlists w ON w.id = e.watchlist_id "
        "WHERE ae.article_id IN (SELECT x.article_id FROM article_entities x JOIN articles a ON a.id = x.article_id "
        f"WHERE x.entity_id IN ({marks}) AND a.sort_ts >= ? ORDER BY a.sort_ts DESC LIMIT {CO_SAMPLE}) "  # nosec B608
        f"AND ae.entity_id NOT IN ({marks}) GROUP BY e.id ORDER BY n DESC, e.name COLLATE NOCASE LIMIT 600",
        (*members, since, *members)).fetchall()


def _cves_named(db: sqlite3.Connection, sc: Schema, members: list[int], since: int) -> tuple[list[dict], str]:
    """CVEs the actor's articles name: article_cves once filled, else the IDs in its newest articles' text."""
    marks = placeholders(len(members))
    counts: dict[str, int] = {}
    if sc.data("article_cves"):
        how = "linked"
        for r in db.execute(
                "SELECT ac.cve_id, COUNT(DISTINCT ac.article_id) AS n FROM article_cves ac WHERE ac.article_id IN "
                f"(SELECT x.article_id FROM article_entities x JOIN articles a ON a.id = x.article_id WHERE x.entity_id IN ({marks}) "  # nosec B608
                "AND a.sort_ts >= ?) GROUP BY ac.cve_id ORDER BY n DESC LIMIT 200", (*members, since)):
            counts[r["cve_id"].upper()] = r["n"]
    else:
        how = "text"
        for r in db.execute(
                "SELECT DISTINCT a.id, a.title, a.text_content FROM article_entities x JOIN articles a ON a.id = x.article_id "
                f"WHERE x.entity_id IN ({marks}) AND a.sort_ts >= ? AND (instr(a.text_content, 'CVE-') > 0 OR instr(a.title, 'CVE-') > 0) "  # nosec B608
                f"ORDER BY a.sort_ts DESC LIMIT {CVE_SAMPLE}", (*members, since)):
            found = {f"CVE-{m.group(1)}-{m.group(2)}" for m in CVE_IN_TEXT.finditer(f"{r['title']}\n{r['text_content'][:60_000]}")}
            for cid in found:
                counts[cid] = counts.get(cid, 0) + 1
    if not counts:
        return [], how
    top = sorted(counts, key=lambda k: (-counts[k], k))[:200]
    info = {r["id"]: dict(r) for r in db.execute(
        f"SELECT id, score, severity, kev, published FROM cves WHERE id IN ({placeholders(len(top))})", top)}  # nosec B608
    out = [{"id": k, "articles": counts[k], **{f: info.get(k, {}).get(f) for f in ("score", "severity", "kev", "published")},
            "known": k in info} for k in top]
    out.sort(key=lambda x: (-x["articles"], -(x["kev"] or 0), -(x["score"] or 0), x["id"]))
    return out[:40], how


def actor_page(db: sqlite3.Connection, entity_id: int, days: int) -> dict | None:
    c = threat_actors._clusters(db)  # noqa: SLF001
    pid = c["primary"].get(entity_id)
    if pid is None:
        return None
    sc = Schema.probe(db)
    inf = c["info"][pid]
    members = list(c["members"][pid])
    marks = placeholders(len(members))
    t = now()
    since = t - days * DAY if days else 0
    gid = _group_ids(db, {pid: members}).get(pid)
    group = dict(db.execute("SELECT id, name, aliases, description, domains, url, created, modified FROM attack_groups WHERE id = ?",
                            (gid,)).fetchone() or {}) if gid else {}
    if group:
        group["description"] = attack_sync.CITATION.sub("", group["description"] or "").strip()[:5000]
        group["domains"] = json.loads(group["domains"] or "[]")
        group["aliases"] = json.loads(group["aliases"] or "[]")
    base = next((a for a in _base(db, days)["actors"] if a["id"] == pid), None) or {}

    seen = db.execute("SELECT MIN(a.sort_ts) AS first, MAX(a.sort_ts) AS last, COUNT(DISTINCT a.id) AS n FROM article_entities ae "
                      f"JOIN articles a ON a.id = ae.article_id WHERE ae.entity_id IN ({marks})", members).fetchone()  # nosec B608
    totals = {r["kind"]: r["n"] for r in db.execute(
        f"SELECT {KIND_SQL} AS kind, COUNT(DISTINCT a.id) AS n FROM article_entities ae JOIN articles a ON a.id = ae.article_id "  # nosec B608
        f"JOIN feeds f ON f.id = a.feed_id WHERE ae.entity_id IN ({marks}) AND a.sort_ts >= ? GROUP BY kind", (*members, since))}

    step, bars = _buckets(days)
    start = t - step * bars
    counts = {int(r["b"]): r["n"] for r in db.execute(
        "SELECT (a.sort_ts - ?) / ? AS b, COUNT(DISTINCT a.id) AS n FROM article_entities ae JOIN articles a ON a.id = ae.article_id "
        f"WHERE ae.entity_id IN ({marks}) AND a.sort_ts >= ? GROUP BY b", (start, step, *members, start))}  # nosec B608
    timeline = [{"ts": start + i * step, "n": counts.get(i, 0) + (counts.get(bars, 0) if i == bars - 1 else 0)} for i in range(bars)]

    latest = [dict(r) for r in db.execute(
        f"SELECT DISTINCT a.id, a.title, a.url, a.sort_ts, {KIND_SQL} AS kind, COALESCE(NULLIF(f.title, ''), f.url) AS feed "  # nosec B608
        f"FROM article_entities ae JOIN articles a ON a.id = ae.article_id JOIN feeds f ON f.id = a.feed_id "
        f"WHERE ae.entity_id IN ({marks}) AND a.sort_ts >= ? ORDER BY a.sort_ts DESC, a.id DESC LIMIT 15", (*members, since))]

    # --- what its articles name next to it
    co = _co_mentions(db, members, since)
    malware_ids, sector_ids, country_ids = (_slug_members(db, s) for s in (MALWARE_SLUGS, SECTOR_SLUGS, COUNTRY_SLUGS))
    tech_slug = set(TECH_SLUGS)
    alongside: dict[str, list[dict]] = {"malware": [], "sectors": [], "countries": [], "techniques": []}
    other_actors: dict[int, dict] = {}
    for r in co:
        item = {"entity_id": r["id"], "name": r["name"], "n": r["n"]}
        if r["id"] in c["primary"]:
            opid = c["primary"][r["id"]]
            if opid != pid:
                o = other_actors.setdefault(opid, {"id": opid, "name": _label(c["info"][opid]["name"]), "country": c["info"][opid]["country"], "n": 0})
                o["n"] = max(o["n"], r["n"])
        elif r["id"] in malware_ids:
            alongside["malware"].append(item)
        elif r["id"] in sector_ids:
            alongside["sectors"].append(item)
        elif r["id"] in country_ids:
            alongside["countries"].append(item)
        elif r["slug"] in tech_slug:
            m = ENTITY_TTP.search(r["name"])
            if m:
                alongside["techniques"].append({**item, "id": m.group(1)})
    for k in alongside:
        alongside[k] = alongside[k][:16 if k != "techniques" else 24]

    # --- MITRE's profile: techniques by matrix and tactic, software, look-alike groups
    profile: list[dict] = []
    used: set[str] = set()
    software = None
    similar: list[dict] = []
    if gid:
        rows = db.execute(
            "SELECT t.id, t.name, t.tactics, t.domain, t.is_subtechnique FROM attack_group_techniques g "
            "JOIN attack_techniques t ON t.id = g.technique_id WHERE g.group_id = ? ORDER BY t.id", (gid,)).fetchall()
        used = {r["id"] for r in rows}
        parents = sorted({parent_id(x) for x in used}) or [""]
        names = {r["id"]: r["name"] for r in db.execute(
            f"SELECT id, name FROM attack_techniques WHERE id IN ({placeholders(len(parents))})", parents)}  # nosec B608
        art = {a["id"]: a["n"] for a in alongside["techniques"]}
        by_domain: dict[str, dict[str, dict[str, dict]]] = {}
        for r in rows:
            p = parent_id(r["id"])
            for tac in json.loads(r["tactics"] or "[]"):
                cell = by_domain.setdefault(r["domain"], {}).setdefault(tac.lower(), {}).setdefault(
                    p, {"id": p, "name": names.get(p, p), "used": False, "subs": [], "articles": art.get(p, 0)})
                if r["is_subtechnique"]:
                    cell["subs"].append({"id": r["id"], "name": r["name"], "articles": art.get(r["id"], 0)})
                else:
                    cell["used"] = True
        for domain, cols in by_domain.items():
            tactics = db.execute("SELECT id, name FROM attack_tactics WHERE domain = ? ORDER BY position, id", (domain,)).fetchall()
            profile.append({"domain": domain, "tactics": [
                {"id": tc["id"], "name": tc["name"],
                 "techniques": sorted(cols.get(tc["name"].lower(), {}).values(), key=lambda x: x["name"].lower())}
                for tc in tactics if cols.get(tc["name"].lower())]})
        profile.sort(key=lambda d: ("enterprise-attack", "ics-attack", "mobile-attack").index(d["domain"])
                     if d["domain"] in ("enterprise-attack", "ics-attack", "mobile-attack") else 9)
        if sc.has("attack_group_software", "attack_software") and _has_rows(db, "attack_group_software"):
            software = [dict(r) for r in db.execute(
                "SELECT s.id, s.name, s.kind, MIN(s.url) AS url, GROUP_CONCAT(DISTINCT s.domain) AS domains FROM attack_group_software l "
                "JOIN attack_software s ON s.id = l.software_id WHERE l.group_id = ? GROUP BY s.id ORDER BY s.name COLLATE NOCASE LIMIT 120",
                (gid,))]
        # look-alikes: other ATT&CK groups by shared techniques (Jaccard over MITRE's profiles; parents and subs alike)
        mine = used
        sets: dict[str, set[str]] = {}
        for r in db.execute("SELECT group_id, technique_id FROM attack_group_techniques"):
            sets.setdefault(r["group_id"], set()).add(r["technique_id"])
        scored = []
        for og, s in sets.items():
            if og == gid or not s:
                continue
            shared = len(mine & s)
            if shared >= 3:
                scored.append((shared / len(mine | s), shared, og))
        scored.sort(reverse=True)
        gnames = {r["id"]: r["name"] for r in db.execute("SELECT id, name FROM attack_groups")}
        group_actor: dict[str, int] = {}
        for opid, ogid in _group_ids(db, c["members"]).items():
            group_actor.setdefault(ogid, opid)
        similar = [{"attack_id": og, "name": gnames.get(og, og), "id": group_actor.get(og), "shared": shared,
                    "score": round(j, 3)} for j, shared, og in scored[:8]]
    for a in alongside["techniques"]:
        a["in_profile"] = a["id"] in used

    cves, how = _cves_named(db, sc, members, since)
    linked = None
    if sc.data("actors"):
        linked = [dict(r) for r in db.execute(
            "SELECT x.cve_id AS id, GROUP_CONCAT(DISTINCT x.source) AS source, GROUP_CONCAT(DISTINCT x.confidence) AS confidence, "
            "c.score, c.severity, c.kev, c.published FROM cve_actors x LEFT JOIN cves c ON c.id = x.cve_id "
            f"WHERE x.actor_id IN ({marks}) GROUP BY x.cve_id ORDER BY c.kev DESC, c.score IS NULL, c.score DESC LIMIT 60", members)]  # nosec B608
    weaknesses = None  # the weaknesses / attack patterns behind the CVEs it exploits (curated / stated links only)
    if linked is not None:
        weaknesses = _weakness_breakdown(db, [x["id"] for x in linked if set((x["confidence"] or "").split(",")) & set(EXPLOITS)])
    advisories = None
    cve_ids = list(dict.fromkeys([x["id"] for x in (linked or [])] + [x["id"] for x in cves]))[:200]
    if sc.data("advisories") and cve_ids:
        advisories = [dict(r) for r in db.execute(
            "SELECT DISTINCT a.id, a.issuer, a.kind, a.title, a.published, a.url FROM advisory_cves ac JOIN advisories a ON a.id = ac.advisory_id "
            f"WHERE ac.cve_id IN ({placeholders(len(cve_ids))}) ORDER BY a.published DESC LIMIT 20", cve_ids)]  # nosec B608

    return {
        "id": pid, "name": _label(inf["name"]), "country": inf["country"], "kind": inf["kind"], "sources": inf["sources"],
        "also": inf["also"], "env": base.get("env", ["it"]), "members": len(members), "attack_id": gid, "group": group or None,
        "days": days, "n": base.get("cur", 0) if days else seen["n"], "prev": base.get("prev", 0), "trend": base.get("trend", 0),
        "window": days or 90, "all_time": seen["n"], "first_seen": seen["first"], "last_seen": seen["last"],
        "totals": totals, "step": step, "timeline": timeline, "latest": latest,
        "alongside": alongside, "actors": sorted(other_actors.values(), key=lambda o: (-o["n"], o["name"].lower()))[:12],
        "profile": profile, "profile_count": len(used), "software": software, "similar": similar,
        # D3FEND countermeasures for its MITRE profile techniques, top 8 per Defensive Tactic (None without D3FEND data)
        "d3fend": research_d3fend.countermeasures(db, sorted(used), per_tactic=8) if used else research_d3fend.countermeasures(db, []),
        "attack_group": gid or None,
        "cves": cves, "cves_from": how, "cve_links": linked, "weaknesses": weaknesses, "advisories": advisories, "data": sc.flags(),
    }


def _weakness_breakdown(db: sqlite3.Connection, cve_ids: list[str]) -> dict:
    """Every weakness (CWE) behind the CVEs an actor exploits, with its CVEs and how many are in KEV, and the attack
    patterns (CAPEC) those weaknesses lead to (derived), with the ATT&CK techniques CAPEC maps them to."""
    if not cve_ids:
        return {"cwes": [], "capecs": []}
    ids = cve_ids[:200]
    marks = placeholders(len(ids))
    cwes = [dict(r) for r in db.execute(
        "SELECT w.cwe_id AS id, COALESCE(e.name, '') AS name, COUNT(DISTINCT w.cve_id) AS cves, "
        "COUNT(DISTINCT CASE WHEN c.kev = 1 THEN w.cve_id END) AS kev, GROUP_CONCAT(DISTINCT w.cve_id) AS cve_ids "
        f"FROM cve_cwes w LEFT JOIN cwe_entries e ON e.id = w.cwe_id LEFT JOIN cves c ON c.id = w.cve_id WHERE w.cve_id IN ({marks}) "  # nosec B608
        "GROUP BY w.cwe_id ORDER BY cves DESC, kev DESC, w.cwe_id LIMIT 40", ids)]
    for w in cwes:
        w["cve_ids"] = sorted((w["cve_ids"] or "").split(","))[:12]
    capecs = [dict(r) for r in db.execute(
        "SELECT p.id, p.name, p.abstraction, COUNT(DISTINCT w.cve_id) AS cves, GROUP_CONCAT(DISTINCT cc.cwe_id) AS via, "
        "(SELECT GROUP_CONCAT(a.technique_id) FROM capec_attack a WHERE a.capec_id = p.id) AS techniques "
        "FROM cve_cwes w JOIN capec_cwes cc ON cc.cwe_id = w.cwe_id JOIN capec_patterns p ON p.id = cc.capec_id "
        f"WHERE w.cve_id IN ({marks}) GROUP BY p.id ORDER BY cves DESC, p.id LIMIT 30", ids)]  # nosec B608
    for cp in capecs:
        cp["via"] = sorted(int(x) for x in (cp["via"] or "").split(",") if x)
        cp["techniques"] = sorted(set((cp["techniques"] or "").split(",")) - {""})[:8]
    return {"cwes": cwes, "capecs": capecs}


def _has_rows(db: sqlite3.Connection, table: str) -> bool:
    if table not in ("attack_group_software",):  # fixed names only
        return False
    try:
        return db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None  # nosec B608 - fixed table name
    except sqlite3.Error:
        return False


def techniques_of(db: sqlite3.Connection, entity_id: int) -> dict | None:
    """The ATT&CK techniques (and sub-techniques) MITRE lists for an actor: the matrix view's overlay."""
    c = threat_actors._clusters(db)  # noqa: SLF001
    pid = c["primary"].get(entity_id)
    if pid is None:
        return None
    gid = _group_ids(db, {pid: list(c["members"][pid])}).get(pid)
    ids = [r[0] for r in db.execute("SELECT technique_id FROM attack_group_techniques WHERE group_id = ?", (gid,))] if gid else []
    return {"id": pid, "name": _label(c["info"][pid]["name"]), "attack_id": gid, "techniques": ids}
