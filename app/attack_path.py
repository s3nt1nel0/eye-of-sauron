"""Where an ATT&CK / ATLAS technique sits: its tactic(s), its technique (the parent of a sub-technique) and that
technique's sub-techniques, as attack.mitre.org shows them. Read-only over attack_tactics / attack_techniques.

Used by the 🔬 Research technique page, the ▦ ATT&CK technique drawer and the entity pages opened from articles, so
the same "Tactic › Technique › Sub-technique" box is drawn everywhere (FW.attackPath in static/explorer.js).
"""

from __future__ import annotations

import json
import sqlite3

from app import atlas_sync


def _entity(db: sqlite3.Connection, tid: str) -> int | None:
    """The watchlist entity (its page of articles, videos…) of a technique or Enterprise tactic, if it has one."""
    try:
        return atlas_sync.entity_for(db, tid)
    except sqlite3.Error:
        return None


def attack_path(db: sqlite3.Connection, tid: str) -> dict | None:
    """{tactics: [{id, name, url, entity_id}], technique: {id, name, entity_id}, current, is_sub,
    subtechniques: [{id, name, entity_id}]} for a technique or sub-technique ID, or None when it is unknown."""
    try:
        row = db.execute("SELECT id, name, tactics, domain, is_subtechnique FROM attack_techniques WHERE id = ?", (tid,)).fetchone()
        if row is None:
            return None
        is_sub = bool(row["is_subtechnique"]) and atlas_sync.parent_id(tid) != tid
        top_id = atlas_sync.parent_id(tid) if is_sub else tid
        top = db.execute("SELECT id, name FROM attack_techniques WHERE id = ?", (top_id,)).fetchone() if is_sub else row
        names = json.loads(row["tactics"] or "[]")
        tac_rows = {r["name"]: r for r in db.execute("SELECT id, name, url, position FROM attack_tactics WHERE domain = ?", (row["domain"],))}
        tactics = sorted(({"id": tac_rows[n]["id"], "name": n, "url": tac_rows[n]["url"], "position": tac_rows[n]["position"]}
                          if n in tac_rows else {"id": "", "name": n, "url": "", "position": 999} for n in names),
                         key=lambda t: (t["position"], t["name"]))
        subs = db.execute("SELECT id, name FROM attack_techniques WHERE id LIKE ? ESCAPE '\\' AND is_subtechnique = 1 ORDER BY id",
                          (top_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + ".%",)).fetchall()
    except (sqlite3.Error, ValueError):
        return None
    return {
        "tactics": [{"id": t["id"], "name": t["name"], "url": t["url"], "entity_id": _entity(db, t["id"]) if t["id"] else None} for t in tactics],
        "technique": {"id": top_id, "name": top["name"] if top else "", "entity_id": _entity(db, top_id)},
        "current": tid, "is_sub": is_sub,
        "subtechniques": [{"id": s["id"], "name": s["name"], "entity_id": _entity(db, s["id"])} for s in subs],
    }
