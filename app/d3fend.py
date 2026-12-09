"""MITRE D3FEND (d3fend.mitre.org): defensive tactics, defensive techniques, digital artifacts and the inferred mappings
from defensive techniques to the offensive techniques they counter.

Sources (both from d3fend.mitre.org, MIT licence, MITRE Terms of Use):
* ``/ontologies/d3fend.json`` - the ontology (JSON-LD, ~5 MB): its version, the 7 Defensive Tactics (site order from
  ``d3f:display-order``: Model, Harden, Detect, Isolate, Deceive, Evict, Restore), every Defensive Technique (the nodes
  under ``d3f:DefensiveTechnique``, 272 in 1.6.0, most with a ``d3f:d3fend-id`` such as D3-FH; parent = the technique
  it is a subclass of; tactic = the tactic it or its nearest ancestor ``enables``), the Digital Artifacts (subclasses of ``d3f:Artifact``), the artifacts each technique acts on
  (``analyzes``, ``hardens``, ``isolates`` ...) and the offensive techniques D3FEND knows per framework.
* ``/ontologies/d3fend/<version>/d3fend-full-mappings.csv`` (~15 MB) - every inferred mapping the website shows:
  defensive technique -> its artifact <- offensive artifact <- offensive technique. Read only when the version changes.

Frameworks kept: every one D3FEND maps - ATT&CK Enterprise, ICS, Mobile, MITRE ATLAS and SPARTA (space systems; IDs such
as EX-0001.01). In 1.6.0 Mobile and ATLAS techniques are in the ontology but have no artifact links, so they have no
mappings. ATT&CK IDs D3FEND maps that
are not in the local ATT&CK release are kept as published and counted in the note.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
import tempfile
from collections import Counter
from typing import Any, Iterable

from app import netguard, sync_runs
from app.config import get_settings
from app.cve_sync import SyncError, get_state, set_state
from app.db import get_db

log = logging.getLogger("eos.d3fend")

BASE = "https://d3fend.mitre.org/ontologies"
ONTO_URL = f"{BASE}/d3fend.json"
MAP_URL = BASE + "/d3fend/{version}/d3fend-full-mappings.csv"
MAX_ONTO = 40 * 1024 * 1024
MAX_MAP = 150 * 1024 * 1024
OWL = "http://d3fend.mitre.org/ontologies/d3fend.owl#"
VERSION_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")
ID_RE = re.compile(r"^d3f:[A-Za-z0-9_.\-]{1,120}$")
D3FEND_ID_RE = re.compile(r"^D3[A-Z]?-[A-Z0-9]{1,12}$")
ATTACK_ID_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?|[A-Z]{2,4}-\d{4}(?:\.\d{2})?)$")  # ATT&CK | ATLAS | SPARTA
FRAMEWORKS = {"ATTACKEnterpriseTechnique": "enterprise", "ATTACKICSTechnique": "ics",
              "ATTACKMobileTechnique": "mobile", "ATLASTechnique": "atlas", "SPARTATechnique": "sparta"}
SKIPPED: dict[str, str] = {}  # frameworks left out on purpose (none since 2026-12-08: SPARTA is wanted)
ARTIFACT_ROOT = "d3f:Artifact"
NOT_RELATIONS = {"d3f:d3fend-id", "d3f:definition", "d3f:display-order", "d3f:display-priority", "d3f:kb-article",
                 "d3f:kb-reference", "d3f:attack-id", "d3f:synonym", "d3f:display-baseurl", "d3f:release-date"}


class D3fendError(SyncError):
    pass


def _ids(v: Any) -> list[str]:
    v = v if isinstance(v, list) else [v]
    return [x["@id"] for x in v if isinstance(x, dict) and isinstance(x.get("@id"), str)]


def _text(v: Any, limit: int) -> str:
    if isinstance(v, list):
        v = next((x for x in v if isinstance(x, str)), "")
    if isinstance(v, dict):
        v = v.get("@value", "")
    return " ".join(str(v or "").split())[:limit]


def _iri(v: str) -> str:
    """'http://d3fend.mitre.org/ontologies/d3fend.owl#Harden' -> 'd3f:Harden' ('' when not a D3FEND IRI)."""
    if not v.startswith(OWL):
        return ""
    out = "d3f:" + v[len(OWL):]
    return out if ID_RE.match(out) else ""


def parse_ontology(data: bytes) -> dict:
    try:
        graph = json.loads(data)["@graph"]
    except (ValueError, KeyError, TypeError) as exc:
        raise D3fendError(f"D3FEND ontology: not the expected JSON-LD ({exc.__class__.__name__})") from exc
    by = {n["@id"]: n for n in graph if isinstance(n, dict) and isinstance(n.get("@id"), str)}
    head = by.get("http://d3fend.mitre.org/ontologies/d3fend.owl", {})
    version = _text(head.get("owl:versionInfo"), 20)
    if not VERSION_RE.match(version):
        raise D3fendError("D3FEND ontology: no version")

    def parents(i: str) -> list[str]:
        return [p for p in _ids(by.get(i, {}).get("rdfs:subClassOf", [])) if not p.startswith("_:")]

    def restrictions(i: str) -> list[tuple[str, str]]:
        out = []
        for b in _ids(by.get(i, {}).get("rdfs:subClassOf", [])):
            if b.startswith("_:"):
                node = by.get(b, {})
                prop, obj = _ids(node.get("owl:onProperty")), _ids(node.get("owl:someValuesFrom"))
                if prop and obj:
                    out.append((prop[0], obj[0]))
        return out

    def live(n: dict) -> bool:
        return n.get("owl:deprecated") not in (True, "true")

    def ancestors(i: str) -> set[str]:
        seen: set[str] = set()
        todo = parents(i)
        while todo:
            p = todo.pop()
            if p not in seen:
                seen.add(p)
                todo.extend(parents(p))
        return seen

    types = lambda n: n.get("@type") if isinstance(n.get("@type"), list) else [n.get("@type")]  # noqa: E731
    tactics = sorted(((i, _text(n.get("rdfs:label"), 80), n.get("d3f:display-order"), _text(n.get("d3f:definition"), 600))
                      for i, n in by.items() if "d3f:DefensiveTactic" in types(n) and ID_RE.match(i) and live(n)),
                     key=lambda t: (t[2] if isinstance(t[2], int) else 99, t[0]))
    tactic_ids = {t[0] for t in tactics}
    # Defensive Techniques = every live subclass of d3f:DefensiveTechnique (272 in 1.6.0, as on the site's matrix). The
    # ontology's "D3A-" analytic techniques (clustering, logic ...) are a separate taxonomy and are left out.
    tech = {i: n for i, n in by.items() if ID_RE.match(i) and live(n) and "d3f:DefensiveTechnique" in ancestors(i)}

    def tech_parent(i: str) -> str | None:
        return next((p for p in parents(i) if p in tech), None)

    def tactic_of(i: str) -> str | None:
        """The tactic the technique (or the nearest ancestor that says so) ``enables``."""
        todo, seen = [i], set()
        while todo:
            j = todo.pop(0)
            if j in seen:
                continue
            seen.add(j)
            direct = [t for t in _ids(by.get(j, {}).get("d3f:enables", [])) if t in tactic_ids]
            via = [o for p, o in restrictions(j) if p == "d3f:enables" and o in tactic_ids]
            if direct or via:
                return (direct or via)[0]
            todo.extend(parents(j))
        return None

    artifacts_set = {i for i in by if ID_RE.match(i) and ARTIFACT_ROOT in ancestors(i) and live(by[i])} | {ARTIFACT_ROOT}
    techniques, tech_artifacts, label_to_tech = [], set(), {}
    for i, n in tech.items():
        name = _text(n.get("rdfs:label"), 200)
        order = n.get("d3f:display-order")
        d3id = _text(n.get("d3f:d3fend-id"), 20)
        techniques.append((i, d3id if D3FEND_ID_RE.match(d3id) else None, name, tactic_of(i), tech_parent(i),
                           _text(n.get("d3f:definition"), 1500), f"https://d3fend.mitre.org/technique/{i}/",
                           order if isinstance(order, int) else None))
        label_to_tech.setdefault(name, i)
        for prop, val in n.items():
            if prop.startswith("d3f:") and prop not in NOT_RELATIONS:
                for o in _ids(val):
                    if o in artifacts_set:
                        tech_artifacts.add((i, o, prop[4:64]))
        for prop, o in restrictions(i):
            if o in artifacts_set and prop.startswith("d3f:") and prop not in NOT_RELATIONS:
                tech_artifacts.add((i, o, prop[4:64]))
    artifacts = []
    for i in sorted(artifacts_set):
        n = by.get(i, {})
        parent = next((p for p in parents(i) if p in artifacts_set), None)
        artifacts.append((i, _text(n.get("rdfs:label"), 200) or i[4:], parent, _text(n.get("d3f:definition"), 1500)))
    offensive = []
    for i, n in by.items():
        aid = _text(n.get("d3f:attack-id"), 30)
        if not ATTACK_ID_RE.match(aid) or not ID_RE.match(i) or not live(n):
            continue
        anc = ancestors(i)
        fw = next((f for root, f in FRAMEWORKS.items() if f"d3f:{root}" in anc), None)
        if fw:
            offensive.append((aid, fw, _text(n.get("rdfs:label"), 200)))
    if len(tactics) < 5 or len(techniques) < 100:
        raise D3fendError("D3FEND ontology looks incomplete")
    return {"version": version, "release_date": _text(head.get("d3f:release-date"), 40), "tactics": tactics,
            "techniques": techniques, "artifacts": artifacts, "technique_artifacts": sorted(tech_artifacts),
            "offensive": sorted(set(offensive)), "label_to_tech": label_to_tech}


def parse_mappings(lines: Iterable[str], label_to_tech: dict[str, str]) -> tuple[list[tuple], Counter]:
    """Rows (defensive_id, attack_id, framework, def_artifact_id, off_artifact_id, def_relation, off_relation) and a
    counter of what was skipped (a framework in SKIPPED / unknown framework / bad IDs) or resolved by fallback."""
    csv.field_size_limit(1_000_000)
    rows: set[tuple] = set()
    skipped: Counter = Counter()
    reader = csv.DictReader(lines)
    need = {"query_def_tech_label", "def_tech", "def_artifact", "off_artifact", "off_tech_id", "framework_root_iri"}
    if not need <= set(reader.fieldnames or []):
        raise D3fendError("D3FEND mappings: unexpected columns")
    for r in reader:
        root = (r.get("framework_root_iri") or "").rsplit("#", 1)[-1]
        if root in SKIPPED:
            skipped[SKIPPED[root]] += 1
            continue
        fw = FRAMEWORKS.get(root)
        attack_id = (r.get("off_tech_id") or "").strip()
        if not fw or not ATTACK_ID_RE.match(attack_id):
            skipped["unknown"] += 1
            continue
        defensive = label_to_tech.get((r.get("query_def_tech_label") or "").strip())
        if not defensive:
            defensive = _iri(r.get("def_tech") or "")
            skipped["by_parent"] += 1  # the technique's own name was not found: its parent (def_tech) is used
        def_art, off_art = _iri(r.get("def_artifact") or ""), _iri(r.get("off_artifact") or "")
        if not (defensive and def_art and off_art):
            skipped["bad"] += 1
            continue
        rows.add((defensive, attack_id, fw, def_art, off_art,
                  (r.get("def_artifact_rel_label") or "")[:40], (r.get("off_artifact_rel_label") or "")[:40]))
    return sorted(rows), skipped


def store(db, onto: dict, rows: list[tuple]) -> None:
    for table in ("d3fend_attack_map", "d3fend_technique_artifacts", "d3fend_techniques", "d3fend_artifacts",
                  "d3fend_tactics", "d3fend_offensive"):
        db.execute(f"DELETE FROM {table}")  # nosec B608 - fixed table names
    db.executemany("INSERT INTO d3fend_tactics (id, name, ordinal, description) VALUES (?, ?, ?, ?)", onto["tactics"])
    db.executemany("INSERT OR IGNORE INTO d3fend_techniques (id, d3fend_id, name, tactic_id, parent_id, definition, url, ordinal) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", onto["techniques"])
    db.executemany("INSERT OR IGNORE INTO d3fend_artifacts (id, name, parent_id, definition) VALUES (?, ?, ?, ?)", onto["artifacts"])
    db.executemany("INSERT OR IGNORE INTO d3fend_technique_artifacts (technique_id, artifact_id, relation) VALUES (?, ?, ?)",
                   onto["technique_artifacts"])
    db.executemany("INSERT OR IGNORE INTO d3fend_offensive (attack_id, framework, name) VALUES (?, ?, ?)", onto["offensive"])
    db.executemany("INSERT OR IGNORE INTO d3fend_attack_map (defensive_id, attack_id, framework, def_artifact_id, off_artifact_id, "
                   "def_relation, off_relation) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)


def _get(url: str, max_bytes: int, sink=None):
    resp = netguard.request("GET", url, headers={"User-Agent": get_settings().user_agent}, timeout=120,
                            max_bytes=max_bytes, sink=sink, total_seconds=900)
    if resp.status_code != 200:
        raise D3fendError(f"D3FEND: HTTP {resp.status_code} for {url.rsplit('/', 1)[-1]}")
    return resp


def sync(force: bool = False) -> dict:
    """Weekly: read the ontology; when its version is new (or ``force``), read the mappings and replace every table."""
    with sync_runs.run("d3fend") as run:
        onto = parse_ontology(_get(ONTO_URL, MAX_ONTO).content)
        with get_db() as db:
            have = get_state(db, "d3fend_version", "")
            filled = db.execute("SELECT 1 FROM d3fend_attack_map LIMIT 1").fetchone() is not None
        if have == onto["version"] and filled and not force:
            run.items = 0
            return {"version": have, "changed": False}
        with tempfile.TemporaryFile() as fh:
            _get(MAP_URL.format(version=onto["version"]), MAX_MAP, sink=fh)
            fh.seek(0)
            rows, skipped = parse_mappings(io.TextIOWrapper(fh, encoding="utf-8", newline=""), onto["label_to_tech"])
        if len(rows) < 1000:
            raise D3fendError(f"D3FEND mappings look incomplete ({len(rows)} rows)")
        with get_db() as db:
            store(db, onto, rows)
            stored = db.execute("SELECT COUNT(*) FROM d3fend_attack_map").fetchone()[0]
            if stored != len(rows):
                log.warning("D3FEND: %d mappings parsed, %d stored", len(rows), stored)
            unknown = db.execute(
                "SELECT COUNT(DISTINCT m.attack_id) FROM d3fend_attack_map m WHERE m.framework IN ('enterprise', 'ics', 'mobile') "
                "AND NOT EXISTS (SELECT 1 FROM attack_techniques t WHERE t.id = m.attack_id)").fetchone()[0]
            set_state(db, "d3fend_version", onto["version"])
            set_state(db, "d3fend_release_date", onto["release_date"])
            per_fw = dict(db.execute("SELECT framework, COUNT(*) FROM d3fend_attack_map GROUP BY framework").fetchall())
            note = (f"D3FEND {onto['version']}: {stored} mappings ("
                    + ", ".join(f"{k} {per_fw[k]}" for k in ("enterprise", "ics", "mobile", "atlas", "sparta") if per_fw.get(k))
                    + f"); {unknown} mapped ATT&CK IDs not in the local ATT&CK release"
                    + (f"; {skipped['unknown'] + skipped['bad']} rows skipped" if skipped["unknown"] + skipped["bad"] else ""))
            set_state(db, "d3fend_note", note)
        run.items = stored
        log.info("%s", note)
        return {"version": onto["version"], "changed": True, "mappings": stored, "techniques": len(onto["techniques"]),
                "artifacts": len(onto["artifacts"]), "per_framework": per_fw, "skipped": skipped["unknown"] + skipped["bad"], "unknown_attack_ids": unknown,
                "by_parent": skipped.get("by_parent", 0)}
