"""CVE -> MITRE ATT&CK, with how sure each link is; plus MITRE CAPEC (attack patterns).

* **Curated** (``confidence = 'curated'``): the Center for Threat-Informed Defense's Mappings Explorer maps CISA KEV
  CVEs to ATT&CK techniques - how the flaw is exploited (``exploitation_technique``) and what it gives the attacker
  (``primary_impact`` / ``secondary_impact``). Source: github.com/center-for-threat-informed-defense/mappings-explorer,
  ``mappings/kev/attack-<version>/kev-<date>/{enterprise,mobile}/*.json``; every published file is read, the newest
  ATT&CK version first (its row wins), stored in ``cve_attack_curated``.
* **Derived** (``confidence = 'derived'``): the chain CVE -> CWE -> CAPEC -> ATT&CK. MITRE CAPEC lists the weaknesses
  each attack pattern exploits and its ATT&CK equivalents. Per weakness (``cwe_attack``) the techniques reached through
  at least one current (not deprecated) CAPEC pattern are kept, at most ``MAX_PER_CWE`` (the best-supported first);
  the broadest weakness classes (MITRE's "pillars" such as CWE-20 / CWE-707) are skipped because they reach almost
  everything. The ``cve_attack`` view joins them to each CVE's CWEs, so a derived link always follows the CVE's
  current CWEs. Only techniques present in the stored ATT&CK release are linked.

CAPEC source: https://capec.mitre.org/data/xml/capec_latest.xml (parsed with defusedxml, size-checked), weekly.
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter, defaultdict

from defusedxml import ElementTree as SafeET

from app import netguard
from app.config import get_settings
from app.cve_sync import CVE_ID_RE, SyncError, set_state
from app.db import get_db, now

log = logging.getLogger("eos.cve_attack")

CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
MAX_CAPEC = 60 * 1024 * 1024
CTID_TREE = "https://api.github.com/repos/center-for-threat-informed-defense/mappings-explorer/git/trees/main?recursive=1"
CTID_RAW = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/"
CTID_PATH = re.compile(r"^mappings/kev/attack-(\d+(?:\.\d+)?)/kev-[\d.]+/(enterprise|mobile)/[\w.\-]+\.json$")
TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
MAPPING_TYPES = {"exploitation_technique", "primary_impact", "secondary_impact", "uncategorized"}
MAX_PER_CWE = 8
# MITRE's pillar / very broad class weaknesses: they reach most CAPEC patterns, so a link through them says nothing.
GENERIC_CWES = {20, 74, 118, 284, 330, 345, 400, 435, 664, 668, 669, 682, 691, 693, 697, 703, 707, 710, 1218, 1229}


def _headers() -> dict[str, str]:
    return {"User-Agent": get_settings().user_agent}


# =========================================================================== CAPEC
CAPEC_NATURES = {"ChildOf", "CanPrecede", "CanFollow", "PeerOf"}  # ParentOf is ChildOf read backwards


CAPEC_CATEGORY_VIEWS = {1000, 3000}  # Mechanisms of Attack, Domains of Attack


def parse_capec(data: bytes) -> tuple[list[tuple], list[tuple[int, int]], list[tuple[int, str]], list[tuple[int, int, str]],
                                      list[tuple[int, str, int]], list[tuple[int, int, int]]]:
    """(patterns [(id, name, abstraction, status, likelihood, severity, description, details JSON)], cwes, attack,
    relations, categories [(id, name, view_id)], memberships [(capec_id, category_id, view_id)])."""
    from app import mitre_details

    root = SafeET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    patterns, cwes, attack, relations = [], [], [], []
    cat_names: dict[int, str] = {}
    cat_members: dict[int, list[int]] = {}
    view_members: dict[int, list[int]] = {}
    for el in root.iter():
        tag = local(el.tag)
        if tag in ("Category", "View") and str(el.get("ID", "")).isdigit():
            members = [int(m.get("CAPEC_ID")) for m in el.iter() if local(m.tag) == "Has_Member" and str(m.get("CAPEC_ID", "")).isdigit()]
            if tag == "Category":
                cat_names[int(el.get("ID"))] = " ".join((el.get("Name") or "").split())[:300]
                cat_members[int(el.get("ID"))] = members
            elif int(el.get("ID")) in CAPEC_CATEGORY_VIEWS:
                view_members[int(el.get("ID"))] = members
    categories = sorted({(c, cat_names[c], v) for v, ms in view_members.items() for c in ms if c in cat_names})
    for el in root.iter():
        if local(el.tag) != "Attack_Pattern":
            continue
        try:
            pid = int(el.get("ID", ""))
        except ValueError:
            continue
        name = " ".join((el.get("Name") or "").split())[:300]
        if not name:
            continue
        desc = likelihood = severity = ""
        for child in el:
            tag = local(child.tag)
            if tag == "Description":
                desc = " ".join("".join(child.itertext()).split())[:1500]
            elif tag == "Likelihood_Of_Attack":
                likelihood = (child.text or "").strip()[:20]
            elif tag == "Typical_Severity":
                severity = (child.text or "").strip()[:20]
            elif tag == "Related_Weaknesses":
                for w in child:
                    try:
                        cwes.append((pid, int(w.get("CWE_ID", ""))))
                    except ValueError:
                        continue
            elif tag == "Related_Attack_Patterns":
                for r in child:
                    if r.get("Nature") in CAPEC_NATURES and str(r.get("CAPEC_ID", "")).isdigit():
                        relations.append((pid, int(r.get("CAPEC_ID")), r.get("Nature")))
            elif tag == "Taxonomy_Mappings":
                for m in child:
                    if m.get("Taxonomy_Name") != "ATTACK":
                        continue
                    entry = next((c.text for c in m if local(c.tag) == "Entry_ID"), "") or ""
                    tid = "T" + entry.strip() if entry.strip()[:1].isdigit() else entry.strip()
                    if TECH.match(tid):
                        attack.append((pid, tid))
        patterns.append((pid, name, (el.get("Abstraction") or "")[:20], (el.get("Status") or "")[:20], likelihood, severity, desc,
                         mitre_details.capec_details(el)))
    if len(patterns) < 100:
        raise SyncError("CAPEC catalog looks incomplete")
    # A category lists only its top patterns; every other pattern belongs to it through its ChildOf parents (as on
    # capec.mitre.org's views 1000 / 3000), so each pattern gets the categories of itself and its ancestors.
    parents: dict[int, set[int]] = {}
    for pid, rid, nature in relations:
        if nature == "ChildOf":
            parents.setdefault(pid, set()).add(rid)
    direct: dict[int, set[tuple[int, int]]] = {}
    for c, _n, v in categories:
        for m in cat_members.get(c, []):
            direct.setdefault(m, set()).add((c, v))
    memberships_set: set[tuple[int, int, int]] = set()
    for pid, *_rest in patterns:
        todo, seen = [pid], set()
        while todo:
            q = todo.pop()
            if q in seen:
                continue
            seen.add(q)
            memberships_set.update((pid, c, v) for c, v in direct.get(q, ()))
            todo.extend(parents.get(q, ()))
    return patterns, cwes, attack, relations, categories, sorted(memberships_set)


def sync_capec() -> dict:
    resp = netguard.request("GET", CAPEC_URL, headers=_headers(), timeout=120, max_bytes=MAX_CAPEC)
    if resp.status_code != 200:
        raise SyncError(f"CAPEC: HTTP {resp.status_code}")
    patterns, cwes, attack, relations, categories, memberships = parse_capec(resp.content)
    with get_db() as db:
        db.execute("DELETE FROM capec_categories")
        db.execute("DELETE FROM capec_memberships")
        db.executemany("INSERT OR IGNORE INTO capec_categories (id, name, view_id) VALUES (?, ?, ?)", categories)
        db.executemany("INSERT OR IGNORE INTO capec_memberships (capec_id, category_id, view_id) VALUES (?, ?, ?)", memberships)
        db.execute("DELETE FROM capec_patterns")
        db.execute("DELETE FROM capec_cwes")
        db.execute("DELETE FROM capec_attack")
        db.execute("DELETE FROM capec_relations")
        db.executemany("INSERT OR IGNORE INTO capec_relations (capec_id, related_id, nature) VALUES (?, ?, ?)", relations)
        db.executemany("INSERT OR REPLACE INTO capec_patterns (id, name, abstraction, status, likelihood, severity, description, details) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", patterns)
        db.executemany("INSERT OR IGNORE INTO capec_cwes (capec_id, cwe_id) VALUES (?, ?)", cwes)
        db.executemany("INSERT OR IGNORE INTO capec_attack (capec_id, technique_id) VALUES (?, ?)", attack)
        derived = derive(db)
        set_state(db, "capec_synced", str(now()))
    return {"patterns": len(patterns), "cwe_links": len(cwes), "attack_links": len(attack), "relations": len(relations),
            "categories": len(categories), "memberships": len(memberships),
            "cwe_attack": derived}


def derive(db) -> int:
    """Rebuild cwe_attack: CWE -> techniques through current CAPEC patterns (see the module docstring)."""
    live = {r[0] for r in db.execute("SELECT id FROM capec_patterns WHERE status NOT IN ('Deprecated', 'Obsolete')")}
    known = {r[0] for r in db.execute("SELECT id FROM attack_techniques WHERE domain = 'enterprise-attack'")}
    by_capec: dict[int, set[str]] = defaultdict(set)
    for capec, tech in db.execute("SELECT capec_id, technique_id FROM capec_attack"):
        if capec in live and (tech in known or not known):
            by_capec[capec].add(tech)
    per_cwe: dict[int, Counter] = defaultdict(Counter)
    via: dict[tuple[int, str], list[int]] = defaultdict(list)
    for capec, cwe in db.execute("SELECT capec_id, cwe_id FROM capec_cwes"):
        if cwe in GENERIC_CWES:
            continue
        for tech in by_capec.get(capec, ()):
            per_cwe[cwe][tech] += 1
            via[(cwe, tech)].append(capec)
    rows = []
    for cwe, counts in per_cwe.items():
        for tech, _n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_PER_CWE]:
            rows.append((cwe, tech, json.dumps(sorted(via[(cwe, tech)])[:20])))
    db.execute("DELETE FROM cwe_attack")
    db.executemany("INSERT OR REPLACE INTO cwe_attack (cwe_id, technique_id, capecs) VALUES (?, ?, ?)", rows)
    return len(rows)


# =========================================================================== CTID (curated)
def ctid_files() -> list[tuple[str, str, str]]:
    """[(path, attack version, domain)] newest ATT&CK version first."""
    resp = netguard.request("GET", CTID_TREE, headers={**_headers(), "Accept": "application/vnd.github+json"},
                            timeout=60, max_bytes=20 * 1024 * 1024)
    if resp.status_code != 200:
        raise SyncError(f"CTID file list: HTTP {resp.status_code}")
    tree = json.loads(resp.content).get("tree") or []
    out = []
    for t in tree:
        path = str((t or {}).get("path") or "")
        m = CTID_PATH.match(path)
        if m and t.get("type") == "blob" and ".." not in path:
            out.append((path, m.group(1), m.group(2)))
    out.sort(key=lambda x: tuple(int(p) for p in x[1].split(".")), reverse=True)
    return out


def parse_ctid(doc: dict) -> list[tuple[str, str, str]]:
    rows = []
    for m in (doc or {}).get("mapping_objects") or []:
        if not isinstance(m, dict):
            continue
        cve, tech, kind = str(m.get("capability_id") or ""), str(m.get("attack_object_id") or ""), str(m.get("mapping_type") or "")
        if CVE_ID_RE.match(cve) and TECH.match(tech) and str(m.get("status") or "complete") != "non_mappable":
            rows.append((cve, tech, kind if kind in MAPPING_TYPES else "uncategorized"))
    return rows


def sync_ctid() -> dict:
    files = ctid_files()
    if not files:
        raise SyncError("CTID: no KEV mapping files found")
    rows: dict[tuple[str, str], str] = {}
    for path, _version, _domain in files:
        resp = netguard.request("GET", CTID_RAW + path, headers=_headers(), timeout=60, max_bytes=30 * 1024 * 1024)
        if resp.status_code != 200:
            raise SyncError(f"CTID {path.rsplit('/', 1)[-1]}: HTTP {resp.status_code}")
        for cve, tech, kind in parse_ctid(json.loads(resp.content)):
            rows.setdefault((cve, tech), kind)  # newest ATT&CK version first: its mapping type wins
    with get_db() as db:
        db.execute("DELETE FROM cve_attack_curated WHERE source = 'ctid'")
        db.executemany("INSERT OR IGNORE INTO cve_attack_curated (cve_id, technique_id, source, mapping_type) VALUES (?, ?, 'ctid', ?)",
                       [(c, t, k) for (c, t), k in rows.items()])
        set_state(db, "ctid_synced", str(now()))
    return {"files": len(files), "mappings": len(rows), "cves": len({c for c, _ in rows})}
