"""A CVE's CPEs for its details drawer .

Reads only ``cve_cpes`` (filled by the CVE syncs from NVD's configurations and the CVE List's CNA / ADP
CPEs). ``None`` while that table is missing, so the drawer can say the data is still to come.
"""

from __future__ import annotations

import re
import sqlite3

from app import cpe, cve_classify

PARTS = {"a": "Application", "o": "Operating system", "h": "Hardware"}
LIMIT = 900  # every row the sync keeps: at most 300 per CVE and source (nvd, cna, adp)
SOURCE_CAP = 300  # the sync's cap per CVE and source (app/cpe.py)


def label(field: str) -> str:
    """A CPE field as people write it: "http_server" -> "http server", "\\!" -> "!"."""
    return re.sub(r"\\(.)", r"\1", field or "").replace("_", " ").strip()


def range_label(version: str, si: str, se: str, ei: str, ee: str) -> str:
    """NVD's version fields as one line: "2.4.0 ≤ version < 2.4.50", "version 1.2", "every version"."""
    if si or se or ei or ee:
        start = f"{si} ≤ " if si else f"{se} < " if se else ""
        end = f" ≤ {ei}" if ei else f" < {ee}" if ee else ""
        return f"{start}version{end}"
    if version in ("*", ""):
        return "every version"
    return "no version given" if version == "-" else f"version {version}"


def has_table(db: sqlite3.Connection) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cve_cpes'").fetchone() is not None


def _update(cpe_str: str) -> str:
    """The CPE's update field ("h1" in pan-os:10.2.0:h1), "" when it is * or -."""
    f = cpe.split(cpe_str)
    return f[6] if len(f) == 13 and f[6] not in ("*", "-", "") else ""


def _natural(text: str) -> list:
    """Sort key that orders 6.0.2 before 6.0.10 (numbers as numbers)."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.findall(r"\d+|\D+", text)]


def for_cve(db: sqlite3.Connection, cve_id: str) -> dict | None:
    """{groups, total}: one group per product (and vulnerable / "running on" flag) with its affected versions in version
    order, the sources that list it and its full CPE strings. None while there is no cve_cpes table."""
    if not has_table(db):
        return None
    per_source = dict(db.execute("SELECT source, COUNT(*) FROM cve_cpes WHERE cve_id = ? GROUP BY source", (cve_id,)).fetchall())
    total = sum(per_source.values())
    capped = [s for s in ("nvd", "cna", "adp") if per_source.get(s, 0) >= SOURCE_CAP]  # that source lists more than were kept
    # The publisher's own names where the CVE's products have them ("Palo Alto Networks PAN-OS", not "paloaltonetworks pan-os").
    names: dict[tuple[str, str], tuple[str, str]] = {}
    vendors: dict[str, str] = {}
    for vk, pk, vl, pl in db.execute("SELECT vendor_key, product_key, vendor_label, product_label FROM cve_products WHERE cve_id = ?", (cve_id,)):
        names[(vk, pk)] = (vl, pl)
        if vk not in vendors or (vendors[vk].islower() and not vl.islower()):  # "Citrix" over "citrix"
            vendors[vk] = vl
    groups: dict[tuple, dict] = {}
    for r in db.execute("SELECT part, vendor, product, version, vs_incl, vs_excl, ve_incl, ve_excl, vulnerable, source, cpe FROM cve_cpes "
                        "WHERE cve_id = ? ORDER BY vulnerable DESC LIMIT ?", (cve_id, LIMIT)):
        vk, pk = cve_classify.norm_key(r["vendor"]), cve_classify.norm_key(r["product"])
        g = groups.get((r["part"], vk, pk, r["vulnerable"]))
        if g is None:
            vl, pl = names.get((vk, pk), (vendors.get(vk) or label(r["vendor"]), label(r["product"])))
            if vl.islower() and not vendors.get(vk, vl).islower():
                vl = vendors[vk]
            g = groups[(r["part"], vk, pk, r["vulnerable"])] = {
                "part": r["part"], "part_label": PARTS.get(r["part"], r["part"]), "vendor_label": vl, "product_label": pl,
                "vendor_key": vk, "product_key": pk, "vulnerable": bool(r["vulnerable"]), "sources": set(), "versions": set(), "cpes": set()}
        ranged = r["vs_incl"] or r["vs_excl"] or r["ve_incl"] or r["ve_excl"]
        if ranged or r["version"] in ("*", "", "-"):
            v = range_label(r["version"], r["vs_incl"], r["vs_excl"], r["ve_incl"], r["ve_excl"])
        else:  # an exact version: just the number, with its update ("10.2.0 h1")
            v = " ".join(x for x in (label(r["version"]), label(_update(r["cpe"]))) if x)
        g["versions"].add(v)
        g["sources"].add(r["source"])
        g["cpes"].add(r["cpe"])
    out = []
    for g in groups.values():
        g["versions"] = sorted(g["versions"], key=_natural)
        g["sources"] = [s for s in ("nvd", "cna", "adp") if s in g["sources"]]
        g["cpes"] = sorted(g["cpes"], key=_natural)
        out.append(g)
    out.sort(key=lambda g: (not g["vulnerable"], g["vendor_label"].lower(), g["product_label"].lower(), g["part"]))
    return {"groups": out, "total": total, "shown": min(total, LIMIT), "capped": capped}
