"""🛡 MITRE D3FEND in 🔬 Research: the D3FEND Matrix, Defensive Technique pages, and the countermeasures for an ATT&CK
technique or for the techniques of a threat actor.

Reads the Articles chat's ``d3fend_*`` tables (``app/d3fend.py``): the D3FEND ontology's Defensive Tactics, Defensive
Techniques and Digital Artifacts, and every inferred mapping d3fend.mitre.org shows (``d3fend_attack_map``: Defensive
Technique → Digital Artifact ← Offensive Technique), per framework: ATT&CK Enterprise, ATT&CK for ICS, ATT&CK Mobile,
MITRE ATLAS and SPARTA. Counts are distinct offensive techniques, as on the site. Labels are D3FEND's own terms.
Read only; all SQL is fixed text with bound values.
"""

from __future__ import annotations

import re
import sqlite3
import threading

from app.db import placeholders

FRAMEWORKS = ("enterprise", "ics", "sparta", "mobile", "atlas")
FRAMEWORK_LABEL = {"enterprise": "ATT&CK Enterprise", "ics": "ATT&CK for ICS", "mobile": "ATT&CK Mobile", "atlas": "MITRE ATLAS", "sparta": "SPARTA"}
COLOURS = ("counters", "groups", "group")  # matrix colouring: techniques countered, ATT&CK Groups using them, one group's techniques
_SUFFIX = re.compile(r"\s+-\s+(?:ATTACK ICS|ATTACK Mobile|ATTACK Enterprise|ATLAS|SPARTA)$")
KEY_RE = re.compile(r"^(?:D3-[A-Z0-9]{1,16}|[A-Za-z][A-Za-z0-9_-]{0,79})$")  # a page key: D3FEND ID (D3-FH) or the d3f: name

_lock = threading.Lock()
_cache: dict = {"key": None, "data": None}


def available(db: sqlite3.Connection) -> bool:
    try:
        return db.execute("SELECT 1 FROM d3fend_techniques LIMIT 1").fetchone() is not None
    except sqlite3.Error:
        return False


def _state(db: sqlite3.Connection, key: str) -> str:
    try:
        row = db.execute("SELECT value FROM sync_state WHERE key = ?", (key,)).fetchone()
    except sqlite3.Error:
        return ""
    return str(row[0]) if row and row[0] is not None else ""


def _key(db: sqlite3.Connection) -> tuple:
    row = db.execute("SELECT (SELECT COUNT(*) FROM d3fend_techniques), (SELECT COUNT(*) FROM d3fend_attack_map)").fetchone()
    try:
        groups = db.execute("SELECT COUNT(*) FROM attack_group_techniques").fetchone()[0]
    except sqlite3.Error:
        groups = 0
    return (*row, groups, _state(db, "d3fend_version"))


def page_key(t: dict) -> str:
    """How a technique is addressed in the page and the API: its D3FEND ID, else its d3f: name (one has no ID)."""
    return t["d3fend_id"] or t["id"].split(":", 1)[-1]


def clean_name(name: str) -> str:
    return _SUFFIX.sub("", name or "")


def _base(db: sqlite3.Connection) -> dict:
    """Tactics, techniques with their children, and per Defensive Technique the offensive techniques it counters per
    framework, plus which ATT&CK Groups use each offensive technique. Built once per data version (about 50 ms)."""
    key = _key(db)
    with _lock:
        if _cache["key"] == key:
            return _cache["data"]
    tactics = [dict(r) for r in db.execute("SELECT id, name, ordinal, description FROM d3fend_tactics ORDER BY ordinal, name")]
    techs = {r["id"]: dict(r) for r in db.execute("SELECT id, d3fend_id, name, tactic_id, parent_id, definition, url FROM d3fend_techniques")}
    kids: dict[str, list[str]] = {}
    for t in techs.values():
        if t["parent_id"] in techs:
            kids.setdefault(t["parent_id"], []).append(t["id"])
    for v in kids.values():
        v.sort(key=lambda i: techs[i]["name"].lower())
    counters: dict[str, dict[str, set[str]]] = {}
    for d, a, fw in db.execute("SELECT DISTINCT defensive_id, attack_id, framework FROM d3fend_attack_map"):
        counters.setdefault(d, {}).setdefault(fw, set()).add(a)
    users: dict[str, set[str]] = {}
    try:
        for g, t in db.execute("SELECT group_id, technique_id FROM attack_group_techniques"):
            users.setdefault(t, set()).add(g)
    except sqlite3.Error:
        pass
    by_key = {page_key(t): tid for tid, t in techs.items()}
    listed = {r[0]: r[1] for r in db.execute("SELECT framework, COUNT(*) FROM d3fend_offensive GROUP BY framework")}
    data = {"tactics": tactics, "techs": techs, "kids": kids, "counters": counters, "users": users, "by_key": by_key, "listed": listed,
            "version": _state(db, "d3fend_version"), "released": _state(db, "d3fend_release_date")}
    with _lock:
        _cache.update(key=key, data=data)
    return data


def _resolve(b: dict, key: str) -> str | None:
    if not KEY_RE.match(key or ""):
        return None
    return b["by_key"].get(key) or (f"d3f:{key}" if f"d3f:{key}" in b["techs"] else None)


def matrix(db: sqlite3.Connection, framework: str = "enterprise", group: str = "") -> dict | None:
    """The D3FEND Matrix: the 7 Defensive Tactics in the site's order, each with its techniques nested under their parents
    (names in A–Z order, as on d3fend.mitre.org), and per technique how many offensive techniques of `framework` it counters,
    how many ATT&CK Groups use those, and (with `group`, an ATT&CK Group ID) how many of that group's techniques it counters."""
    if not available(db):
        return None
    b = _base(db)
    techs, kids = b["techs"], b["kids"]
    fw = framework if framework in FRAMEWORKS else "enterprise"
    gset = {t for t, gs in b["users"].items() if group in gs} if group else None

    def node(tid: str) -> dict:
        t = techs[tid]
        c = b["counters"].get(tid, {})
        mine = c.get(fw, set())
        groups = set().union(*(b["users"].get(a, set()) for a in mine)) if mine else set()
        out = {"key": page_key(t), "id": t["d3fend_id"] or "", "name": t["name"], "definition": (t["definition"] or "")[:280],
               "counters": len(mine), "groups": len(groups), "by": {k: len(v) for k, v in c.items()},
               "children": [node(k) for k in kids.get(tid, [])]}
        if gset is not None:
            out["group"] = len(mine & gset)
        return out

    tops: dict[str, list[str]] = {}
    count: dict[str, int] = {}
    for tid, t in techs.items():
        count[t["tactic_id"]] = count.get(t["tactic_id"], 0) + 1
        if t["parent_id"] not in techs:
            tops.setdefault(t["tactic_id"], []).append(tid)
    cols = [{"id": tc["id"], "name": tc["name"], "description": tc["description"] or "", "count": count.get(tc["id"], 0),
             "items": [node(i) for i in sorted(tops.get(tc["id"], []), key=lambda i: techs[i]["name"].lower())]} for tc in b["tactics"]]
    pairs = {f: 0 for f in FRAMEWORKS}
    defensive = {f: 0 for f in FRAMEWORKS}
    countered: dict[str, set[str]] = {f: set() for f in FRAMEWORKS}
    for c in b["counters"].values():
        for f, s in c.items():
            if f in pairs:
                pairs[f] += len(s)
                defensive[f] += 1
                countered[f] |= s
    group_info = None
    if group:
        row = db.execute("SELECT id, name FROM attack_groups WHERE id = ?", (group,)).fetchone()
        group_info = {"id": group, "name": row["name"] if row else group, "techniques": len(gset or ()),
                      "countered": len((gset or set()) & countered[fw])}
    return {"version": b["version"], "released": b["released"], "framework": fw, "tactics": cols, "total": len(techs),
            "frameworks": [{"id": f, "label": FRAMEWORK_LABEL[f], "listed": b["listed"].get(f, 0), "countered": len(countered[f]),
                            "defensive": defensive[f], "pairs": pairs[f]} for f in FRAMEWORKS],
            "group": group_info}


def technique(db: sqlite3.Connection, key: str) -> dict | None:
    """One Defensive Technique: its place in the matrix, definition, Digital Artifacts, and the offensive techniques it
    counters per framework (each with the artifacts the mapping goes through), plus the ATT&CK Groups using those."""
    if not available(db):
        return None
    b = _base(db)
    tid = _resolve(b, key)
    if tid is None:
        return None
    techs = b["techs"]
    t = techs[tid]
    tactic = next((x for x in b["tactics"] if x["id"] == t["tactic_id"]), {"id": t["tactic_id"], "name": ""})
    ref = lambda i: {"key": page_key(techs[i]), "id": techs[i]["d3fend_id"] or "", "name": techs[i]["name"]}  # noqa: E731
    trail, p = [], t["parent_id"]
    while p in techs and len(trail) < 8:
        trail.insert(0, ref(p))
        p = techs[p]["parent_id"]
    arts: dict[tuple[str, str], str] = {}
    for rel, aid, name in db.execute(
            "SELECT x.relation, x.artifact_id, COALESCE(a.name, '') FROM d3fend_technique_artifacts x "
            "LEFT JOIN d3fend_artifacts a ON a.id = x.artifact_id WHERE x.technique_id = ?", (tid,)):
        arts[(rel or "", aid)] = name
    for rel, aid, name in db.execute(
            "SELECT DISTINCT m.def_relation, m.def_artifact_id, COALESCE(a.name, '') FROM d3fend_attack_map m "
            "LEFT JOIN d3fend_artifacts a ON a.id = m.def_artifact_id WHERE m.defensive_id = ?", (tid,)):
        arts[(rel or "", aid)] = name
    artifacts = sorted(({"relation": r, "id": a, "name": n or a.split(":", 1)[-1]} for (r, a), n in arts.items()),
                       key=lambda x: (x["relation"], x["name"].lower()))
    off: dict[str, dict[str, dict]] = {}
    for r in db.execute(
            "SELECT m.framework, m.attack_id, m.off_relation, COALESCE(oa.name, m.off_artifact_id) AS off_artifact, "
            "COALESCE(t.name, o.name, '') AS name, t.id IS NOT NULL AS known, COALESCE(t.domain, '') AS domain "
            "FROM d3fend_attack_map m LEFT JOIN d3fend_artifacts oa ON oa.id = m.off_artifact_id "
            "LEFT JOIN attack_techniques t ON t.id = m.attack_id "
            "LEFT JOIN d3fend_offensive o ON o.attack_id = m.attack_id AND o.framework = m.framework "
            "WHERE m.defensive_id = ? ORDER BY m.attack_id", (tid,)):
        e = off.setdefault(r["framework"], {}).setdefault(r["attack_id"], {"id": r["attack_id"], "name": clean_name(r["name"]),
                                                                           "known": bool(r["known"]), "via": []})
        via = f"{r['off_relation']} {r['off_artifact']}".strip()
        if via and via not in e["via"] and len(e["via"]) < 6:
            e["via"].append(via)
    attack_ids = sorted({a for f in ("enterprise", "ics", "mobile") for a in off.get(f, {})})
    groups, group_total = [], 0
    if attack_ids:
        try:
            group_total = db.execute(f"SELECT COUNT(DISTINCT group_id) FROM attack_group_techniques WHERE technique_id IN ({placeholders(len(attack_ids))})",  # nosec B608
                                     attack_ids).fetchone()[0]
            groups = [dict(r) for r in db.execute(
                "SELECT g.id, g.name, MIN(m.entity_id) AS entity_id, COUNT(DISTINCT x.technique_id) AS n FROM attack_group_techniques x "
                "JOIN attack_groups g ON g.id = x.group_id LEFT JOIN threat_actor_meta m ON m.attack_id = g.id "
                f"WHERE x.technique_id IN ({placeholders(len(attack_ids))}) GROUP BY g.id ORDER BY n DESC, g.name COLLATE NOCASE LIMIT 24",  # nosec B608
                attack_ids)]
        except sqlite3.Error:
            groups, group_total = [], 0
    return {"key": page_key(t), "id": t["d3fend_id"] or "", "name": t["name"], "definition": t["definition"] or "", "url": t["url"],
            "tactic": {"id": tactic["id"], "name": tactic["name"]}, "trail": trail,
            "children": [ref(k) for k in b["kids"].get(tid, [])], "artifacts": artifacts,
            "frameworks": [{"id": f, "label": FRAMEWORK_LABEL[f], "items": list(off.get(f, {}).values()), "listed": b["listed"].get(f, 0)}
                           for f in FRAMEWORKS],
            "groups": groups, "group_total": group_total, "d3f_id": tid, "version": b["version"]}


def countermeasures(db: sqlite3.Connection, attack_ids: list[str], per_tactic: int = 0) -> dict | None:
    """The Defensive Techniques that counter any of these offensive techniques (an ATT&CK technique, or an actor's
    techniques), by Defensive Tactic in the matrix order; each with how many of the given techniques it counters.
    None when there is no D3FEND data. `per_tactic` > 0 keeps only the top ones per tactic."""
    if not available(db):
        return None
    if not attack_ids:
        return {"tactics": [], "total": 0, "countered": 0, "given": 0}
    b = _base(db)
    want = set(attack_ids)
    hits: dict[str, set[str]] = {}
    for d, c in b["counters"].items():
        for s in c.values():
            common = s & want
            if common:
                hits.setdefault(d, set()).update(common)
    by_tactic: dict[str, list[dict]] = {}
    for d, s in hits.items():
        t = b["techs"].get(d)
        if t:
            by_tactic.setdefault(t["tactic_id"], []).append({"key": page_key(t), "id": t["d3fend_id"] or "", "name": t["name"], "n": len(s)})
    tactics = []
    for tc in b["tactics"]:
        items = sorted(by_tactic.get(tc["id"], []), key=lambda x: (-x["n"], x["name"].lower()))
        if items:
            tactics.append({"id": tc["id"], "name": tc["name"], "total": len(items), "items": items[:per_tactic] if per_tactic else items})
    return {"tactics": tactics, "total": len(hits), "countered": len(set().union(*hits.values())) if hits else 0, "given": len(want),
            "version": b["version"]}


def resolve(db: sqlite3.Connection, key: str) -> str | None:
    """A page key (D3-FH or the d3f: name) → the technique's d3f: ID, or None."""
    return _resolve(_base(db), key) if available(db) else None
