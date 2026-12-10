"""CVE ingestion from official sources.

Since 2026-12-08 the official CVE List (app/cvelist.py) is the source of truth for CVE records; NVD enriches them
(its analysis status, its own CVSS, CPE configurations, CWEs). A record NVD has that the CVE List hasn't sent yet is
stored from NVD until the CVE List copy arrives.

* **NVD CVE API 2.0** (https://services.nvd.nist.gov/rest/json/cves/2.0) - the source NIST
  recommends since retiring its RSS and legacy JSON feeds. Back-fill by publication date, then
  incremental sync by last-modified date. Public rate limit: 5 requests / 30 s (50 with a free
  API key in EOS_NVD_API_KEY), so requests are spaced accordingly.
* **CISA Known Exploited Vulnerabilities** JSON catalog - exploited-in-the-wild flag, date added,
  due date, known ransomware use. KEV CVEs missing locally are fetched from NVD (``hasKev``).
* **MITRE CWE catalog** (cwec_latest.xml.zip) - weakness names and the official OWASP Top Ten
  2021 / 2025 category mappings.

Every request goes through netguard (SSRF policy, size/time limits). All payloads are
untrusted: IDs are pattern-checked, text is length-capped and stored as plain text, URLs are
normalised, the CWE XML is parsed with defusedxml from a size-checked zip member.
"""

from __future__ import annotations

import io
import json
import logging
import re
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlencode

from defusedxml import ElementTree as SafeET

from app import app_settings, cpe, cve_classify, netguard, sync_runs
from app.config import get_settings
from app.db import get_db, now

log = logging.getLogger("eos.cve")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE_RE = re.compile(r"^CWE-(\d{1,5})$")
OWASP_RE = re.compile(r"OWASP Top Ten (20\d\d) Category (A\d\d):20\d\d\s*-\s*(.+)$")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNSCORED")
PAGE_SIZE = 1000
HISTORY_PAGE_SIZE = 2000   # NVD's maximum; used by the one-time history read
HISTORY_START = datetime(1999, 1, 1, tzinfo=timezone.utc)
MAX_PAGES_PER_RUN = 300
MAX_WINDOW_DAYS = 119  # NVD allows at most 120 days per date range
KEV_INTERVAL = 6 * 3600
CWE_INTERVAL = 7 * 86400
MAX_CWE_XML = 120 * 1024 * 1024


class SyncError(Exception):
    pass


# =========================================================================== state
def get_state(db, key: str, default: str | None = None) -> str | None:
    row = db.execute("SELECT value FROM sync_state WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_state(db, key: str, value: str) -> None:
    db.execute("INSERT INTO sync_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
               (key, value))


# =========================================================================== parsing
def _ts(value: Any) -> int | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        text = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(value[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _text(value: Any, limit: int) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _pick_metric(metrics: dict) -> tuple[float | None, str | None, str, str | None]:
    """Preferred CVSS: v3.1, then v4.0, v3.0, v2. Within a version prefer NVD's Primary score."""
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        entry = next((e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"), entries[0])
        if not isinstance(entry, dict):
            continue
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        if not isinstance(score, (int, float)) or not 0 <= score <= 10:
            continue
        severity = severity.upper() if isinstance(severity, str) and severity.upper() in SEVERITIES else _severity_for(score)
        vector = data.get("vectorString")
        return float(score), version, severity, vector[:200] if isinstance(vector, str) else None
    return None, None, "UNSCORED", None


def _severity_for(score: float) -> str:
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def _cpe_parts(cpe: str) -> tuple[str, str] | None:
    parts = cpe.split(":")
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
        return parts[3], parts[4]
    return None


_JUNK = {"na", "unknown", "none", "nothing", "notapplicable", "unspecified", "various", "multiple", "vendor", "product"}


def _products(cve: dict) -> dict[tuple[str, str], tuple[str, str]]:
    found: dict[tuple[str, str], tuple[str, str]] = {}

    def add(vendor: str, product: str) -> None:
        vk, pk = cve_classify.norm_key(vendor), cve_classify.norm_key(product)
        if not vk or not pk or vk in _JUNK or pk in _JUNK or len(found) >= 60:
            return
        label = (_text(vendor, 80).replace("_", " "), _text(product, 120).replace("_", " "))
        # Prefer human labels ("Palo Alto Networks") over CPE keys ("paloaltonetworks").
        if (vk, pk) not in found or (" " in label[0] and " " not in found[(vk, pk)][0]):
            found[(vk, pk)] = label

    for block in cve.get("affected") or []:
        for item in (block or {}).get("affectedData") or []:
            if not isinstance(item, dict):
                continue
            versions = item.get("versions") or []
            affected = item.get("defaultStatus") == "affected" or any(
                isinstance(v, dict) and v.get("status") == "affected" for v in versions)
            if not affected and not item.get("cpes"):
                continue
            if isinstance(item.get("vendor"), str) and isinstance(item.get("product"), str):
                add(item["vendor"], item["product"])
            for cpe in item.get("cpes") or []:
                parts = _cpe_parts(cpe) if isinstance(cpe, str) else None
                if parts:
                    add(*parts)
    for conf in cve.get("configurations") or []:
        for node in (conf or {}).get("nodes") or []:
            for match in (node or {}).get("cpeMatch") or []:
                if isinstance(match, dict) and match.get("vulnerable") and isinstance(match.get("criteria"), str):
                    parts = _cpe_parts(match["criteria"])
                    if parts:
                        add(*parts)
    return found


def parse_nvd(item: dict) -> dict | None:
    cve = (item or {}).get("cve") or {}
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not CVE_ID_RE.match(cve_id):
        return None
    desc = next((d.get("value") for d in cve.get("descriptions") or []
                 if isinstance(d, dict) and d.get("lang") == "en"), "")
    score, version, severity, vector = _pick_metric(cve.get("metrics") or {})
    cwes: set[int] = set()
    for w in cve.get("weaknesses") or []:
        for d in (w or {}).get("description") or []:
            m = CWE_RE.match(str((d or {}).get("value", "")))
            if m:
                cwes.add(int(m.group(1)))
    exploitation = None
    for s in (cve.get("metrics") or {}).get("ssvcV203") or []:
        for opt in ((s or {}).get("ssvcData") or {}).get("options") or []:
            if isinstance(opt, dict) and isinstance(opt.get("exploitation"), str):
                exploitation = opt["exploitation"].lower()[:10]
    refs = []
    for r in cve.get("references") or []:
        try:
            refs.append(netguard.normalize_url(r.get("url", "")))
        except (netguard.UnsafeURLError, AttributeError):
            continue
        if len(refs) >= 8:
            break
    kev_added = _ts(cve.get("cisaExploitAdd"))
    nvd_scores = []
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for entry in (cve.get("metrics") or {}).get(key) or []:
            if not isinstance(entry, dict) or entry.get("type") != "Primary":
                continue
            data = entry.get("cvssData") or {}
            sc = data.get("baseScore")
            if isinstance(sc, bool) or not isinstance(sc, (int, float)) or not 0 <= sc <= 10:
                continue
            sev = str(data.get("baseSeverity") or entry.get("baseSeverity") or "").upper()
            vec = data.get("vectorString")
            nvd_scores.append({"version": ver, "provider": _text(entry.get("source"), 60) or "nvd@nist.gov", "score": float(sc),
                               "severity": sev if sev in SEVERITIES[:5] else _severity_for(float(sc)),
                               "vector": vec[:200] if isinstance(vec, str) else None})
            break
    return {
        "id": cve_id, "published": _ts(cve.get("published")), "last_modified": _ts(cve.get("lastModified")),
        "status": _text(cve.get("vulnStatus"), 40), "description": _text(desc, 4000), "score": score,
        "cvss_version": version, "severity": severity, "vector": vector,
        "kev": 1 if kev_added else 0, "kev_added": kev_added, "kev_due": _ts(cve.get("cisaActionDue")),
        "kev_name": _text(cve.get("cisaVulnerabilityName"), 300) or None,
        "exploitation": exploitation, "refs": json.dumps(refs), "cwes": cwes, "products": _products(cve),
        "nvd_scores": nvd_scores, "cpes": cpe.nvd_rows(cve),
    }


def _enrich(db, r: dict) -> None:
    """NVD data for a record the CVE List already gave us: NVD's status, scores, CWEs and products are added; the CVE
    List's description, references, CNA/ADP scores and state stay."""
    db.execute(
        "UPDATE cves SET nvd_status = ?, last_modified = MAX(COALESCE(last_modified, 0), COALESCE(?, 0)), "
        "status = CASE WHEN record_state = 'REJECTED' THEN 'Rejected' WHEN ? IN ('', 'Rejected') THEN status ELSE ? END, "
        "kev = MAX(kev, ?), kev_added = COALESCE(kev_added, ?), kev_due = COALESCE(?, kev_due), kev_name = COALESCE(kev_name, ?), "
        "exploitation = COALESCE(exploitation, ?) WHERE id = ?",
        (r["status"] or None, r["last_modified"], r["status"] or "", r["status"], r["kev"], r["kev_added"], r["kev_due"],
         r["kev_name"], r["exploitation"], r["id"]))


def upsert(db, records: Iterable[dict], source: str = "nvd") -> list[str]:
    from app import cvelist

    ids: list[str] = []
    ts = now()
    for r in records:
        have = db.execute("SELECT source FROM cves WHERE id = ?", (r["id"],)).fetchone()
        if have is not None and have["source"] == "cvelist" and source == "nvd":
            _enrich(db, r)
            db.execute("DELETE FROM cve_scores WHERE cve_id = ? AND source = 'nvd'", (r["id"],))
            db.executemany("INSERT OR REPLACE INTO cve_scores (cve_id, source, provider, version, score, severity, vector) "
                           "VALUES (?, 'nvd', ?, ?, ?, ?, ?)",
                           [(r["id"], s["provider"], s["version"], s["score"], s["severity"], s["vector"]) for s in r.get("nvd_scores") or []])
            db.executemany("INSERT OR IGNORE INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)", [(r["id"], c) for c in r["cwes"]])
            db.executemany(
                "INSERT OR IGNORE INTO cve_products (cve_id, vendor_key, product_key, vendor_label, product_label) VALUES (?,?,?,?,?)",
                [(r["id"], vk, pk, vl, pl) for (vk, pk), (vl, pl) in r["products"].items()])
            cpe.replace(db, r["id"], "nvd", r.get("cpes") or [])
            cvelist.refresh_best(db, r["id"])
            ids.append(r["id"])
            continue
        if have is not None and have["source"] == "cvelist":
            continue  # a KEV placeholder never replaces a CVE List record
        db.execute(
            "INSERT INTO cves (id, published, last_modified, status, description, score, cvss_version, severity, vector, "
            "kev, kev_added, kev_due, kev_name, exploitation, refs, source, fetched_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "published = COALESCE(excluded.published, cves.published), last_modified = excluded.last_modified, "
            "status = excluded.status, description = excluded.description, score = excluded.score, "
            "cvss_version = excluded.cvss_version, severity = excluded.severity, vector = excluded.vector, "
            "kev = MAX(cves.kev, excluded.kev), kev_added = COALESCE(excluded.kev_added, cves.kev_added), "
            "kev_due = COALESCE(excluded.kev_due, cves.kev_due), kev_name = COALESCE(excluded.kev_name, cves.kev_name), "
            "exploitation = excluded.exploitation, refs = excluded.refs, source = excluded.source, "
            "fetched_at = excluded.fetched_at",
            (r["id"], r["published"], r["last_modified"], r["status"], r["description"], r["score"], r["cvss_version"],
             r["severity"], r["vector"], r["kev"], r["kev_added"], r["kev_due"], r["kev_name"], r["exploitation"],
             r["refs"], source, ts),
        )
        if source == "nvd":
            db.execute("UPDATE cves SET nvd_status = ? WHERE id = ?", (r["status"] or None, r["id"]))
            db.execute("DELETE FROM cve_scores WHERE cve_id = ? AND source = 'nvd'", (r["id"],))
            db.executemany("INSERT OR REPLACE INTO cve_scores (cve_id, source, provider, version, score, severity, vector) "
                           "VALUES (?, 'nvd', ?, ?, ?, ?, ?)",
                           [(r["id"], s["provider"], s["version"], s["score"], s["severity"], s["vector"]) for s in r.get("nvd_scores") or []])
        db.execute("DELETE FROM cve_cwes WHERE cve_id = ?", (r["id"],))
        db.executemany("INSERT OR IGNORE INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)", [(r["id"], c) for c in r["cwes"]])
        db.execute("DELETE FROM cve_products WHERE cve_id = ?", (r["id"],))
        db.executemany(
            "INSERT OR IGNORE INTO cve_products (cve_id, vendor_key, product_key, vendor_label, product_label) VALUES (?,?,?,?,?)",
            [(r["id"], vk, pk, vl, pl) for (vk, pk), (vl, pl) in r["products"].items()])
        if source == "nvd":
            cpe.replace(db, r["id"], "nvd", r.get("cpes") or [])
        ids.append(r["id"])
    return ids


# =========================================================================== HTTP
class NvdClient:
    def __init__(self) -> None:
        self.key = get_settings().nvd_api_key
        self.spacing = 0.8 if self.key else 6.5  # stay under 50 / 5 requests per rolling 30 s
        self._last = 0.0

    def get(self, params: dict[str, str]) -> dict:
        headers = {"User-Agent": get_settings().user_agent, "Accept": "application/json"}
        if self.key:
            headers["apiKey"] = self.key  # header, never the query string
        url = f"{NVD_URL}?{urlencode(params)}"
        for attempt in range(4):
            wait = self.spacing - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            try:
                resp = netguard.request("GET", url, headers=headers, timeout=60, max_bytes=32 * 1024 * 1024)
            except (netguard.FetchError, netguard.UnsafeURLError) as exc:
                if attempt == 3:
                    raise SyncError(f"NVD request failed: {exc}") from None
                time.sleep(10 * (attempt + 1))
                continue
            if resp.status_code in (403, 429, 500, 502, 503, 504):
                if attempt == 3:
                    raise SyncError(f"NVD API HTTP {resp.status_code} (rate limited or unavailable)")
                time.sleep(30 * (attempt + 1))
                continue
            if resp.status_code != 200:
                raise SyncError(f"NVD API HTTP {resp.status_code}")
            try:
                data = json.loads(resp.content)
            except ValueError:
                raise SyncError("NVD API returned invalid JSON") from None
            if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
                raise SyncError("NVD API returned an unexpected document")
            return data
        raise SyncError("NVD request failed")

    def iterate(self, params: dict[str, str], stop: threading.Event, progress, page_size: int = PAGE_SIZE) -> Iterable[list[dict]]:
        start, pages = 0, 0
        while not stop.is_set() and pages < MAX_PAGES_PER_RUN:
            data = self.get({**params, "resultsPerPage": str(page_size), "startIndex": str(start)})
            batch = [r for r in (parse_nvd(v) for v in data["vulnerabilities"]) if r]
            yield batch
            total = int(data.get("totalResults") or 0)
            start += int(data.get("resultsPerPage") or len(data["vulnerabilities"]) or PAGE_SIZE)
            pages += 1
            progress(min(start, total), total)
            if start >= total or not data["vulnerabilities"]:
                break


def _iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    out, cur = [], start
    while cur < end:
        nxt = min(cur + timedelta(days=MAX_WINDOW_DAYS), end)
        out.append((cur, nxt))
        cur = nxt
    return out


def _fetch_json(url: str, max_bytes: int) -> Any:
    resp = netguard.request("GET", url, headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
                            timeout=60, max_bytes=max_bytes)
    if resp.status_code != 200:
        raise SyncError(f"HTTP {resp.status_code}")
    return json.loads(resp.content)


# =========================================================================== CWE catalog
CWE_VIEWS = {"1000": 1000, "1003": 1003}      # Research Concepts (every nature); simplified mapping (ChildOf only)
CWE_NATURES = {"ChildOf", "CanPrecede", "PeerOf", "CanAlsoBe", "Requires", "Overlaps", "StartsWith"}
# Views whose categories / members become 'MemberOf' rows: every view that isn't Deprecated / Obsolete (2026-12-09, for
# filtering by Top lists as cwe.mitre.org's External Mappings do: CWE Top 25s, OWASP Top Tens, hardware lists, SEI CERT,
# CISQ, ISA/IEC 62443...). Slice views list their members directly; graph views list categories, whose members carry
# the view's ID. These are always kept, even if MITRE marks them otherwise: Software Development, Hardware Design,
# Comprehensive Categorization.
CWE_MEMBER_VIEWS = {699, 1194, 1400}
CWE_SKIP_VIEW_STATUS = {"deprecated"}   # Obsolete views (2009-2011 CWE/SANS Top 25, OWASP 2004-2013...) are kept
# Implicit views are defined by an XPath Filter, not a member list. Three simple forms are recognised by pattern (no XPath
# is evaluated): a taxonomy mapping (ISA/IEC 62443), a language (C, C++, Java, PHP) and a technology class (Mobile).
CWE_FILTERS = {
    "taxonomy": re.compile(r"^/Weakness_Catalog/Weaknesses/Weakness\[\./Taxonomy_Mappings/Taxonomy_Mapping/@Taxonomy_Name='([^'\]]{1,80})'\]$"),
    "language": re.compile(r"^/Weakness_Catalog/Weaknesses/Weakness\[\./Applicable_Platforms/Language/@Name='([^'\]]{1,40})'\]$"),
    "technology": re.compile(r"^/Weakness_Catalog/Weaknesses/Weakness\[\./Applicable_Platforms/Technology/@Class='([^'\]]{1,40})'\]$"),
}
TOP25_RE = re.compile(r"\b(\d{4}) CWE Top 25\b")


def parse_cwe_zip(blob: bytes) -> tuple[list[tuple], list[tuple[int, str, str, str]], list[tuple[int, int, str, int, str]], list[tuple[int, str]]]:
    """Return (entries [(id, name, kind, abstraction, status, description, details JSON)], owasp [(cwe_id, edition, code,
    name)], relations [(cwe_id, parent_id, nature, view_id, ordinal)], examples [(cwe_id, cve_id)]) from cwec_latest.xml.zip.
    kind = weakness | grouping (category) | view."""
    from app import mitre_details

    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        members = [i for i in zf.infolist() if i.filename.lower().endswith(".xml") and "/" not in i.filename.strip("/")]
        if len(members) != 1:
            raise SyncError("CWE archive: expected exactly one XML file")
        info = members[0]
        if info.file_size > MAX_CWE_XML or (info.compress_size and info.file_size / info.compress_size > 200):
            raise SyncError("CWE archive: XML too large / suspicious compression ratio")  # zip-bomb guard
        with zf.open(info) as fh:
            data = fh.read(MAX_CWE_XML + 1)
    if len(data) > MAX_CWE_XML:
        raise SyncError("CWE archive: XML too large")
    root = SafeET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    entries: list[tuple] = []
    owasp: list[tuple[int, str, str, str]] = []
    relations: list[tuple[int, int, str, int, str]] = []
    examples: list[tuple[int, str]] = []

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    views = [el for el in root.iter() if local(el.tag) == "View" and str(el.get("ID", "")).isdigit()
             and (el.get("Status") or "").lower() not in CWE_SKIP_VIEW_STATUS]
    member_views = CWE_MEMBER_VIEWS | {int(el.get("ID")) for el in views}
    implicit: dict[tuple[str, str], list[int]] = {}   # (filter kind, value) -> implicit view IDs
    for el in views:
        flt = next((" ".join("".join(c.itertext()).split()) for c in el if local(c.tag) == "Filter"), "")
        for fkind, rx in CWE_FILTERS.items():
            fm = rx.match(flt)
            if fm:
                implicit.setdefault((fkind, fm.group(1)), []).append(int(el.get("ID")))
    for el in root.iter():
        kind = local(el.tag)
        if kind == "View":
            if not str(el.get("ID", "")).isdigit():
                continue
            vid = int(el.get("ID"))
            objective = next((c for c in el if local(c.tag) == "Objective"), None)
            entries.append((vid, (el.get("Name") or "")[:300], "view", "", (el.get("Status") or "")[:20],
                            " ".join("".join(objective.itertext()).split())[:600] if objective is not None else "", ""))
            if vid == 1003 or vid in member_views:  # the view's top-level entries
                for m in el.iter():
                    if local(m.tag) == "Has_Member" and str(m.get("CWE_ID", "")).isdigit():
                        relations.append((int(m.get("CWE_ID")), vid, "MemberOf", vid, ""))
            continue
        if kind not in ("Weakness", "Category", "Grouping"):  # CWE 5.0 renamed Category -> Grouping
            continue
        try:
            cid = int(el.get("ID", ""))
        except ValueError:
            continue
        name = (el.get("Name") or "")[:300]
        desc = ""
        details = ""
        if kind == "Weakness":
            details, cves = mitre_details.cwe_details(el)
            examples.extend((cid, c) for c in cves)
            if implicit:
                have = {("taxonomy", t.get("Taxonomy_Name") or "") for t in el.iter() if local(t.tag) == "Taxonomy_Mapping"}
                for ap in (c for c in el if local(c.tag) == "Applicable_Platforms"):
                    have |= {("language", x.get("Name") or "") for x in ap if local(x.tag) == "Language"}
                    have |= {("technology", x.get("Class") or "") for x in ap if local(x.tag) == "Technology"}
                for key in have & implicit.keys():
                    relations.extend((cid, vid, "MemberOf", vid, "") for vid in implicit[key])
        else:  # a category: its members in the views we keep
            for m in el.iter():
                if local(m.tag) == "Has_Member" and str(m.get("CWE_ID", "")).isdigit() and str(m.get("View_ID", "")).isdigit() \
                        and int(m.get("View_ID")) in member_views:
                    relations.append((int(m.get("CWE_ID")), cid, "MemberOf", int(m.get("View_ID")), ""))
        for child in el:
            tag = local(child.tag)
            if tag in ("Description", "Summary") and not desc:
                desc = " ".join("".join(child.itertext()).split())[:600]
            elif tag == "Related_Weaknesses":
                for rel in child:
                    nature, view = rel.get("Nature", ""), CWE_VIEWS.get(rel.get("View_ID", ""))
                    if view is None or nature not in CWE_NATURES or (view == 1003 and nature != "ChildOf"):
                        continue
                    if str(rel.get("CWE_ID", "")).isdigit():
                        relations.append((cid, int(rel.get("CWE_ID")), nature, view, (rel.get("Ordinal") or "")[:20]))
        entries.append((cid, name, kind.lower(), (el.get("Abstraction") or "")[:20], (el.get("Status") or "")[:20], desc, details))
        if kind in ("Category", "Grouping"):
            m = OWASP_RE.match(name)
            if m:
                edition, code, title = m.group(1), m.group(2), m.group(3).strip()[:120]
                for rel in el.iter():
                    if local(rel.tag) == "Has_Member":
                        try:
                            owasp.append((int(rel.get("CWE_ID", "")), edition, code, title))
                        except ValueError:
                            continue
    if len(entries) < 50:
        raise SyncError("CWE catalog looks empty")
    return entries, owasp, sorted(set(relations)), sorted(set(examples))


def sync_cwe() -> str:
    resp = netguard.request("GET", CWE_URL, headers={"User-Agent": get_settings().user_agent},
                            timeout=120, max_bytes=40 * 1024 * 1024)
    if resp.status_code != 200:
        raise SyncError(f"CWE download HTTP {resp.status_code}")
    entries, owasp, relations, examples = parse_cwe_zip(resp.content)
    with get_db() as db:
        db.execute("DELETE FROM cwe_entries")
        db.executemany("INSERT OR REPLACE INTO cwe_entries (id, name, kind, abstraction, status, description, details) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", entries)
        db.execute("DELETE FROM cwe_examples")
        db.executemany("INSERT OR IGNORE INTO cwe_examples (cwe_id, cve_id) VALUES (?, ?)", examples)
        db.execute("DELETE FROM cwe_owasp")
        db.executemany("INSERT OR IGNORE INTO cwe_owasp (cwe_id, edition, code, name) VALUES (?, ?, ?, ?)", owasp)
        db.execute("DELETE FROM cwe_relations")
        db.executemany("INSERT OR IGNORE INTO cwe_relations (cwe_id, parent_id, nature, view_id, ordinal) VALUES (?, ?, ?, ?, ?)",
                       relations)
        set_state(db, "cwe_synced", str(now()))
    return f"{len(entries)} CWE entries, {len(owasp)} OWASP mappings, {len(relations)} relations, {len(examples)} observed examples"


# =========================================================================== KEV
def apply_kev(doc: dict) -> tuple[int, list[str]]:
    """Mark KEV entries; returns (count, ids missing locally)."""
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list):
        raise SyncError("KEV catalog: unexpected format")
    missing: list[str] = []
    count = 0
    with get_db() as db:
        known = {r[0] for r in db.execute("SELECT id FROM cves")}
        for v in vulns:
            if not isinstance(v, dict) or not CVE_ID_RE.match(str(v.get("cveID", ""))):
                continue
            cid = v["cveID"]
            added, due = _ts(v.get("dateAdded")), _ts(v.get("dueDate"))
            ransomware = 1 if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" else 0
            name = _text(v.get("vulnerabilityName"), 300) or None
            action = _text(v.get("requiredAction"), 600) or None
            notes = _text(v.get("notes"), 2000) or None
            kev_cwes = sorted({int(m.group(1)) for c in v.get("cwes") or [] for m in [CWE_RE.match(str(c))] if m})
            if cid not in known:
                # Placeholder until NVD enrichment (hasKev) fills in scores/CWEs/products.
                rec = {"id": cid, "published": added, "last_modified": added, "status": "KEV",
                       "description": _text(v.get("shortDescription"), 4000), "score": None, "cvss_version": None,
                       "severity": "UNSCORED", "vector": None, "kev": 1, "kev_added": added, "kev_due": due,
                       "kev_name": name, "exploitation": "active", "refs": "[]", "cwes": set(), "products": {}}
                for c in v.get("cwes") or []:
                    m = CWE_RE.match(str(c))
                    if m:
                        rec["cwes"].add(int(m.group(1)))
                vendor, product = _text(v.get("vendorProject"), 80), _text(v.get("product"), 120)
                if cve_classify.norm_key(vendor) and cve_classify.norm_key(product):
                    rec["products"] = {(cve_classify.norm_key(vendor), cve_classify.norm_key(product)): (vendor, product)}
                upsert(db, [rec], source="kev")
                missing.append(cid)
            db.execute(
                "UPDATE cves SET kev = 1, kev_added = COALESCE(?, kev_added), kev_due = COALESCE(?, kev_due), "
                "kev_ransomware = ?, kev_name = COALESCE(?, kev_name), kev_action = ?, kev_notes = ?, kev_cwes = ? WHERE id = ?",
                (added, due, ransomware, name, action, notes, json.dumps(kev_cwes), cid))
            db.executemany("INSERT OR IGNORE INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)", [(cid, c) for c in kev_cwes])
            count += 1
        set_state(db, "kev_synced", str(now()))
        set_state(db, "kev_count", str(count))
    return count, missing


# =========================================================================== orchestration
class CveSync:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.progress: dict[str, Any] = {"phase": "idle"}

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        self._stop.set()

    def start(self, force: bool = False) -> bool:
        with self._lock:
            if self.running:
                return False
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, args=(force,), name="cve-sync", daemon=True)
            self._thread.start()
            return True

    def maybe_start(self) -> None:
        """Scheduler hook: start a sync when enabled and due."""
        if self.running:
            return
        with get_db() as db:
            prefs = app_settings.get_all(db)
            last = int(get_state(db, "nvd_run_at", "0") or 0)
        if prefs["cve_enabled"] and now() - last >= prefs["cve_sync_minutes"] * 60:
            self.start()

    def _set(self, **kw: Any) -> None:
        self.progress = {**self.progress, **kw}

    def _run(self, force: bool) -> None:
        started = now()
        errors: list[str] = []
        self.progress = {"phase": "starting", "started": started}
        try:
            with get_db() as db:
                cve_classify.seed_builtin(db)
                prefs = app_settings.get_all(db)
                cwe_at = int(get_state(db, "cwe_synced", "0") or 0)
                kev_at = int(get_state(db, "kev_synced", "0") or 0)
            if force or now() - cwe_at >= CWE_INTERVAL:
                self._set(phase="CWE catalog")
                with sync_runs.run("cwe") as run:
                    try:
                        msg = sync_cwe()
                        run.items = int(msg.split()[0])
                        log.info("CWE catalog updated: %s", msg)
                    except (SyncError, netguard.FetchError, netguard.UnsafeURLError, zipfile.BadZipFile,
                            SafeET.ParseError, ValueError) as exc:
                        errors.append(f"CWE: {exc}")
                        run.fail(str(exc))
            client = NvdClient()
            with sync_runs.run("nvd") as run:
                before = len(errors)
                run.items = self._sync_nvd(client, prefs["cve_backfill_days"], errors)
                for e in errors[before:]:
                    run.fail(e)
            with get_db() as db:
                history_due = not get_state(db, "nvd_history_done") and bool(get_state(db, "cvelist_backfill_done"))
            if history_due and not self._stop.is_set():
                with sync_runs.run("nvd") as run:
                    before = len(errors)
                    run.items = self._sync_nvd_history(client, prefs["cve_backfill_days"], errors)
                    for e in errors[before:]:
                        run.fail(e)
            with get_db() as db:
                cpe_due = bool(get_state(db, "nvd_history_done")) and not get_state(db, "nvd_cpe_done")
            if cpe_due and not self._stop.is_set():
                with sync_runs.run("cpe-refill") as run:
                    before = len(errors)
                    run.items = self._refill_nvd_cpes(client, errors)
                    for e in errors[before:]:
                        run.fail(e)
            if force or now() - kev_at >= KEV_INTERVAL:
                self._set(phase="CISA KEV")
                with sync_runs.run("kev") as run:
                    run.items = self._sync_kev(client, errors)
                    for e in errors:
                        if e.startswith("KEV"):
                            run.fail(e)
        except Exception as exc:  # never kill the scheduler
            log.exception("CVE sync crashed")
            errors.append(f"Unexpected error: {type(exc).__name__}")
        finally:
            with get_db() as db:
                set_state(db, "nvd_run_at", str(started))
                set_state(db, "last_error", "; ".join(errors)[:500])
                set_state(db, "last_finished", str(now()))
            self.progress = {"phase": "idle", "errors": errors}

    def _store(self, batch: list[dict], source: str = "nvd", alert: bool = True) -> int:
        if not batch:
            return 0
        from app import cve_env

        with get_db() as db:
            ids = upsert(db, batch, source)
            cve_classify.classify(db, ids)
            cve_env.score_cves(db, ids)
        if alert:
            from app import alerts  # local import: alerts -> ai -> integrations

            alerts.check_cves(ids)  # new high-severity / matching CVEs -> instant alerts (exactly once per rule)
        return len(ids)

    def _sync_nvd_history(self, client: NvdClient, backfill_days: int, errors: list[str]) -> int:
        """Once, after the CVE List's full download: NVD's analysis (scores, CPEs, CWEs) for every older CVE, by
        publication date in 119-day windows from 1999, resumable (``nvd_history_cursor``). Most CVEs before ~2023 have no
        score from their publisher, only NVD's. No alerts: these are old records."""
        with get_db() as db:
            cursor = get_state(db, "nvd_history_cursor")
        start = datetime.fromisoformat(cursor) if cursor else HISTORY_START
        end = datetime.now(timezone.utc) - timedelta(days=backfill_days)
        stored = 0
        try:
            for a, b in _windows(start, end):
                if self._stop.is_set():
                    return stored
                self._set(phase=f"NVD history {a:%Y-%m-%d} → {b:%Y-%m-%d}")
                for batch in client.iterate({"pubStartDate": _iso(a), "pubEndDate": _iso(b)}, self._stop,
                                            lambda d, t: self._set(done=d, total=t), page_size=HISTORY_PAGE_SIZE):
                    stored += self._store(batch, alert=False)
                if self._stop.is_set():
                    return stored
                with get_db() as db:
                    set_state(db, "nvd_history_cursor", b.isoformat())
            with get_db() as db:
                set_state(db, "nvd_history_done", str(now()))
                set_state(db, "nvd_cpe_done", str(now()))      # the history read stored the CPEs too
            log.info("NVD history read done (%d records this run)", stored)
        except SyncError as exc:
            errors.append(f"NVD history: {exc}")
            log.warning("NVD history: %s (stored %d before the error)", exc, stored)
        return stored

    def _refill_nvd_cpes(self, client: NvdClient, errors: list[str]) -> int:
        """Once (2026-12-10): NVD's CPEs for CVEs stored before ``cve_cpes`` existed. Same windows as the history read
        (resumable, ``nvd_cpe_cursor``), but only ``cve_cpes`` is written: no other field, no classification, no alerts."""
        with get_db() as db:
            cursor = get_state(db, "nvd_cpe_cursor")
        start = datetime.fromisoformat(cursor) if cursor else HISTORY_START
        end = datetime.now(timezone.utc)
        stored = 0
        try:
            for a, b in _windows(start, end):
                if self._stop.is_set():
                    return stored
                self._set(phase=f"NVD CPEs {a:%Y-%m-%d} → {b:%Y-%m-%d}")
                for batch in client.iterate({"pubStartDate": _iso(a), "pubEndDate": _iso(b)}, self._stop,
                                            lambda d, t: self._set(done=d, total=t), page_size=HISTORY_PAGE_SIZE):
                    with get_db() as db:
                        stored += cpe.replace_existing(db, [(r["id"], "nvd", r.get("cpes") or []) for r in batch])
                if self._stop.is_set():
                    return stored
                with get_db() as db:
                    set_state(db, "nvd_cpe_cursor", b.isoformat())
            with get_db() as db:
                set_state(db, "nvd_cpe_done", str(now()))
            log.info("NVD CPE refill done (%d CVEs this run)", stored)
        except SyncError as exc:
            errors.append(f"NVD CPEs: {exc}")
            log.warning("NVD CPE refill: %s (stored %d before the error)", exc, stored)
        return stored

    def _sync_nvd(self, client: NvdClient, backfill_days: int, errors: list[str]) -> int:
        end = datetime.now(timezone.utc)
        with get_db() as db:
            cursor = get_state(db, "nvd_last_mod")
        stored = 0
        try:
            last = datetime.fromisoformat(cursor) if cursor else None
            if last is None or end - last > timedelta(days=MAX_WINDOW_DAYS):
                # First run (or long outage): back-fill by publication date.
                start = end - timedelta(days=backfill_days)
                for a, b in _windows(start, end):
                    self._set(phase=f"NVD back-fill {a:%Y-%m-%d} → {b:%Y-%m-%d}")
                    for batch in client.iterate({"pubStartDate": _iso(a), "pubEndDate": _iso(b)}, self._stop,
                                                lambda d, t: self._set(done=d, total=t)):
                        stored += self._store(batch)
            else:
                start = last - timedelta(minutes=10)  # small overlap; upserts are idempotent
                self._set(phase="NVD changes since last sync")
                for batch in client.iterate({"lastModStartDate": _iso(start), "lastModEndDate": _iso(end)}, self._stop,
                                            lambda d, t: self._set(done=d, total=t)):
                    stored += self._store(batch)
            if not self._stop.is_set():
                with get_db() as db:
                    set_state(db, "nvd_last_mod", end.isoformat())
                    set_state(db, "nvd_synced", str(now()))
            log.info("NVD sync stored %d CVE records", stored)
        except SyncError as exc:
            errors.append(str(exc))
            log.warning("NVD sync: %s (stored %d before the error)", exc, stored)
        return stored

    def _sync_kev(self, client: NvdClient, errors: list[str]) -> int:
        doc = None
        for url in (KEV_URL, KEV_MIRROR):
            try:
                doc = _fetch_json(url, 20 * 1024 * 1024)
                break
            except (SyncError, netguard.FetchError, netguard.UnsafeURLError, ValueError) as exc:
                errors.append(f"KEV ({url.split('/')[2]}): {exc}")
        if doc is None:
            return 0
        count = 0
        try:
            count, missing = apply_kev(doc)
            errors[:] = [e for e in errors if not e.startswith("KEV")]  # mirror worked
            if missing:
                self._set(phase=f"NVD details for {len(missing)} KEV entries")
                for batch in client.iterate({"hasKev": ""}, self._stop, lambda d, t: self._set(done=d, total=t)):
                    self._store(batch)
            with get_db() as db:
                cve_classify.classify(db, missing)
                recent_kev = [r[0] for r in db.execute("SELECT id FROM cves WHERE kev_added >= ?", (now() - 3 * 86400,))]
            from app import alerts

            alerts.check_cves(recent_kev)  # "added to KEV" alerts; alerts_sent dedupes repeats
            log.info("CISA KEV: %d entries (%d new locally)", count, len(missing))
        except SyncError as exc:
            errors.append(f"KEV: {exc}")
        return count


cve_sync = CveSync()
