"""CPE 2.3 names of the products each CVE affects (table ``cve_cpes``).

Sources:
  * ``nvd`` - NVD's analysis: ``configurations[].nodes[].cpeMatch[]`` with its version ranges
    (versionStart/EndIncluding/Excluding) and ``vulnerable`` (false = NVD's "running on / with" platform rows);
  * ``cna`` / ``adp`` - the CVE List record: ``affected[].cpes`` of the CNA container and of the ADP containers
    (mostly CISA's Vulnrichment). These are bare CPE names, without ranges.

A CPE must be a well-formed ``cpe:2.3`` formatted string: 13 fields (``\\:`` inside a field is an escaped colon),
part ``a`` (application), ``o`` (operating system) or ``h`` (hardware). Each source's rows for a CVE are replaced as a
whole when that source sends the CVE again. At most ``CAP`` rows per CVE and source: vulnerable rows first (some Cisco
CVEs list thousands of CPEs).
"""

from __future__ import annotations

from typing import Any

CAP = 300
JUNK = {"na", "unknown", "none", "nothing", "notapplicable", "unspecified", "various", "multiple", "vendor", "product",
        "n/a", "-", "*"}
COLS = ("cve_id", "source", "cpe", "part", "vendor", "product", "version",
        "vs_incl", "vs_excl", "ve_incl", "ve_excl", "vulnerable")


def split(cpe: str) -> list[str]:
    """Split a CPE 2.3 formatted string on colons that are not escaped with a backslash."""
    out, cur, esc = [], [], False
    for ch in cpe:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            cur.append(ch)
            esc = True
        elif ch == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def parse(cpe: Any) -> tuple[str, str, str, str] | None:
    """(part, vendor, product, version) of a valid cpe:2.3 name, else None."""
    if not isinstance(cpe, str) or len(cpe) > 300 or not cpe.startswith("cpe:2.3:"):
        return None
    f = split(cpe)
    if len(f) != 13 or f[2] not in ("a", "o", "h"):
        return None
    vendor, product = f[3].lower(), f[4].lower()
    if not vendor or not product or vendor in JUNK or product in JUNK or len(vendor) > 100 or len(product) > 150:
        return None
    if any(ord(c) < 32 for c in cpe):
        return None
    return f[2], vendor, product, (f[5] or "*")[:100]


def _ver(value: Any) -> str:
    return value[:100] if isinstance(value, str) else ""


def nvd_rows(cve: dict) -> list[tuple]:
    """Rows (cpe, part, vendor, product, version, vs_incl, vs_excl, ve_incl, ve_excl, vulnerable) from an NVD record."""
    seen: dict[tuple, tuple] = {}
    for conf in cve.get("configurations") or []:
        for node in (conf or {}).get("nodes") or [] if isinstance(conf, dict) else []:
            for m in (node or {}).get("cpeMatch") or [] if isinstance(node, dict) else []:
                if not isinstance(m, dict):
                    continue
                p = parse(m.get("criteria"))
                if p is None:
                    continue
                ranges = (_ver(m.get("versionStartIncluding")), _ver(m.get("versionStartExcluding")),
                          _ver(m.get("versionEndIncluding")), _ver(m.get("versionEndExcluding")))
                key = (m["criteria"], *ranges)
                vulnerable = 1 if m.get("vulnerable") is True else 0
                if key not in seen or vulnerable > seen[key][-1]:
                    seen[key] = (m["criteria"], *p, *ranges, vulnerable)
    rows = sorted(seen.values(), key=lambda r: -r[-1])      # vulnerable rows first, then NVD's order
    return rows[:CAP]


def cvelist_rows(containers: list[tuple[str, dict]]) -> dict[str, list[tuple]]:
    """{"cna": rows, "adp": rows} from (source, container) pairs of a CVE List record. No ranges: bare names."""
    out: dict[str, dict[str, tuple]] = {"cna": {}, "adp": {}}
    for source, c in containers:
        for item in (c or {}).get("affected") or [] if isinstance(c, dict) else []:
            if not isinstance(item, dict):
                continue
            for name in item.get("cpes") or []:
                p = parse(name)
                if p is not None and name not in out[source] and len(out[source]) < CAP:
                    out[source][name] = (name, *p, "", "", "", "", 1)
    return {k: list(v.values()) for k, v in out.items()}


def replace(db, cve_id: str, source: str, rows: list[tuple]) -> None:
    """Replace one source's CPE rows for a CVE."""
    db.execute("DELETE FROM cve_cpes WHERE cve_id = ? AND source = ?", (cve_id, source))
    if rows:
        db.executemany(f"INSERT OR IGNORE INTO cve_cpes ({', '.join(COLS)}) VALUES ({', '.join('?' * len(COLS))})",  # nosec B608 - fixed column names
                       [(cve_id, source, *r) for r in rows[:CAP]])


def replace_existing(db, items: list[tuple[str, str, list[tuple]]]) -> int:
    """Refill helper: (cve_id, source, rows) for CVEs that are stored; others are skipped. Returns CVEs written."""
    if not items:
        return 0
    ids = list({i[0] for i in items})
    have: set[str] = set()
    for n in range(0, len(ids), 500):
        part = ids[n:n + 500]
        have |= {r[0] for r in db.execute(f"SELECT id FROM cves WHERE id IN ({','.join('?' * len(part))})", part)}  # nosec B608
    written = 0
    for cve_id, source, rows in items:
        if cve_id in have:
            replace(db, cve_id, source, rows)
            written += 1
    return written
