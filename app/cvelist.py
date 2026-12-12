"""The official CVE List (CVE Record Format 5.x) as the source of truth for CVE records.

Source: the CVE Program's cvelistV5 repository (https://github.com/CVEProject/cvelistV5), which CVE Services
updates about every 7 minutes. cve.org: "CVE and NVD are separate programs ... The CVE List feeds NVD", so records
come from here first and NVD only adds its own analysis (app/cve_sync.py).

* **Fresh changes** (every 10 minutes): ``cves/delta.json`` lists the records changed in the last few minutes; each
  is read from the repository by its ID (the URL is built here, never taken from the file).
* **Hourly catch-up**: every hourly release carries a zip of all records changed since midnight UTC (and an
  ``at_end_of_day`` release one for the whole day). Each day's newest one not yet read is applied, so a missed
  10-minute poll never loses a change. A gap longer than the release list reaches asks for a new full download.
* **Full download** (once, then only after a long outage): the release's ``all_CVEs_at_midnight`` archive
  (~0.7 GB, a zip inside a zip) is streamed to disk under the data folder, read member by member in short
  transactions (resumable), then deleted.

Per record: the CNA container (description, title, CVSS, CWE, affected products) and every ADP container -
CISA's Vulnrichment ADP adds SSVC (exploitation / automatable / technical impact), its own CVSS / CWE / CPEs and a
KEV flag. Every score is kept with who gave it (``cve_scores``); ``cves.score`` / ``severity`` are the best one:
the CNA's, else an ADP's, else NVD's; CVSS 3.1 first, then 4.0, 3.0, 2.0 (the scale the rest of the app uses).
A record only replaces a stored one with an older or equal ``dateUpdated``.

All payloads are untrusted: IDs are pattern-checked, text is length-capped and stored as plain text, URLs are
normalised, archives are size- and ratio-checked and members are read with a size cap.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from app import cpe, cve_classify, netguard
from app.config import get_settings
from app.cve_sync import CVE_ID_RE, CWE_RE, SyncError, _severity_for, _text, _ts, get_state, set_state
from app.db import get_db, now

log = logging.getLogger("eos.cvelist")

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
DELTA_URL = RAW + "cves/delta.json"
RELEASES_URL = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
ASSET_PREFIX = "https://github.com/CVEProject/cvelistV5/releases/download/"
TAG_RE = re.compile(r"^cve_(\d{4}-\d{2}-\d{2})_(\d{4}Z|at_end_of_day)$")
MAX_RECORD = 4 * 1024 * 1024          # one CVE record (JSON)
MAX_DELTA_ZIP = 200 * 1024 * 1024
MAX_FULL_ZIP = 1536 * 1024 * 1024      # the outer archive (~0.7 GB today)
MAX_INNER_ZIP = 2048 * 1024 * 1024
MAX_RATIO = 60
BATCH = 400
SOURCE_RANK = {"cna": 0, "adp": 1, "nvd": 2}
VERSION_RANK = {"3.1": 0, "4.0": 1, "3.0": 2, "2.0": 3}
METRIC_KEYS = (("cvssV3_1", "3.1"), ("cvssV4_0", "4.0"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0"))
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
_JUNK = {"na", "n/a", "unknown", "none", "nothing", "notapplicable", "unspecified", "various", "multiple", "vendor", "product"}


def _headers() -> dict[str, str]:
    return {"User-Agent": get_settings().user_agent, "Accept": "application/json"}


def record_url(cve_id: str) -> str:
    """The raw-file URL of a record in cvelistV5 (cves/<year>/<n // 1000>xxx/<id>.json)."""
    if not CVE_ID_RE.match(cve_id):
        raise ValueError("not a CVE ID")
    _, year, num = cve_id.split("-")
    return f"{RAW}cves/{year}/{int(num) // 1000}xxx/{cve_id}.json"


# =========================================================================== parsing
def _short(value: Any, limit: int = 60) -> str:
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def _metric_scores(metrics: Any, source: str, provider: str) -> list[dict]:
    out: dict[str, dict] = {}
    for m in metrics if isinstance(metrics, list) else []:
        if not isinstance(m, dict):
            continue
        for key, version in METRIC_KEYS:
            data = m.get(key)
            if not isinstance(data, dict) or version in out:
                continue
            score = data.get("baseScore")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                continue
            sev = str(data.get("baseSeverity") or "").upper()
            vector = data.get("vectorString")
            out[version] = {"source": source, "provider": provider, "version": version, "score": float(score),
                            "severity": sev if sev in SEVERITIES else _severity_for(float(score)),
                            "vector": vector[:200] if isinstance(vector, str) else None}
    return list(out.values())


def _other(metrics: Any, kind: str) -> list[dict]:
    return [m["other"].get("content") for m in metrics if isinstance(m, dict) and isinstance(m.get("other"), dict)
            and m["other"].get("type") == kind and isinstance(m["other"].get("content"), dict)] if isinstance(metrics, list) else []


def _cwes(container: dict) -> set[int]:
    found: set[int] = set()
    for pt in container.get("problemTypes") or []:
        for d in (pt or {}).get("descriptions") or []:
            if not isinstance(d, dict):
                continue
            m = CWE_RE.match(str(d.get("cweId") or ""))
            if m:
                found.add(int(m.group(1)))
    return found


def _add_product(found: dict, vendor: str, product: str) -> None:
    vk, pk = cve_classify.norm_key(vendor), cve_classify.norm_key(product)
    if not vk or not pk or vk in _JUNK or pk in _JUNK or len(found) >= 60:
        return
    label = (_text(vendor, 80).replace("_", " "), _text(product, 120).replace("_", " "))
    if (vk, pk) not in found or (" " in label[0] and " " not in found[(vk, pk)][0]):
        found[(vk, pk)] = label


def _products(containers: list[dict], cpe_parts: set[str]) -> dict[tuple[str, str], tuple[str, str]]:
    found: dict[tuple[str, str], tuple[str, str]] = {}
    for c in containers:
        for item in c.get("affected") or []:
            if not isinstance(item, dict):
                continue
            versions = item.get("versions") or []
            affected = item.get("defaultStatus") == "affected" or any(
                isinstance(v, dict) and v.get("status") == "affected" for v in versions) or not versions
            cpes = [x for x in item.get("cpes") or [] if isinstance(x, str)]
            if not affected and not cpes:
                continue
            if isinstance(item.get("vendor"), str) and isinstance(item.get("product"), str):
                _add_product(found, item["vendor"], item["product"])
            for cpe in cpes[:40]:
                parts = cpe.split(":")
                if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
                    cpe_parts.add(parts[2][:1])
                    _add_product(found, parts[3], parts[4])
    return found


def parse_record(doc: Any) -> dict | None:
    """One CVE JSON 5.x record -> the fields stored, or None when it isn't a usable record."""
    if not isinstance(doc, dict) or doc.get("dataType") != "CVE_RECORD":
        return None
    meta = doc.get("cveMetadata") or {}
    cve_id = meta.get("cveId")
    if not isinstance(cve_id, str) or not CVE_ID_RE.match(cve_id):
        return None
    state = str(meta.get("state") or "").upper()
    if state not in ("PUBLISHED", "REJECTED"):
        return None
    containers = doc.get("containers") or {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adps = [a for a in containers.get("adp") or [] if isinstance(a, dict)]
    assigner = _short(meta.get("assignerShortName")) or _short((cna.get("providerMetadata") or {}).get("shortName"))
    texts = cna.get("rejectedReasons") if state == "REJECTED" else cna.get("descriptions")
    desc = next((d.get("value") for d in texts or [] if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en")), "")
    if not desc:
        desc = next((d.get("value") for d in texts or [] if isinstance(d, dict) and isinstance(d.get("value"), str)), "")
    scores = _metric_scores(cna.get("metrics"), "cna", assigner)
    cwes = _cwes(cna)
    exploitation = automatable = impact = None
    kev_added = None
    refs: list[str] = []
    for c in [cna, *adps]:
        for r in c.get("references") or []:
            if len(refs) >= 8:
                break
            try:
                u = netguard.normalize_url(r.get("url", "")) if isinstance(r, dict) else None
            except (netguard.UnsafeURLError, AttributeError, ValueError):
                u = None
            if u and u not in refs:
                refs.append(u)
    for a in adps:
        provider = _short((a.get("providerMetadata") or {}).get("shortName")) or "ADP"
        if provider == "CVE":
            continue  # the CVE Program container only carries references
        scores += _metric_scores(a.get("metrics"), "adp", provider)
        cwes |= _cwes(a)
        for ssvc in _other(a.get("metrics"), "ssvc"):
            for opt in ssvc.get("options") or []:
                if not isinstance(opt, dict):
                    continue
                for k, v in opt.items():
                    v = str(v).strip().lower()[:12]
                    if k.lower() == "exploitation" and v in ("none", "poc", "active"):
                        exploitation = v
                    elif k.lower() == "automatable" and v in ("yes", "no"):
                        automatable = v
                    elif k.lower() == "technical impact" and v in ("partial", "total"):
                        impact = v
        for kev in _other(a.get("metrics"), "kev"):
            kev_added = _ts(kev.get("dateAdded")) or kev_added
    cpe_parts: set[str] = set()
    products = _products([cna, *adps], cpe_parts)
    return {
        "id": cve_id, "state": state, "assigner": assigner, "published": _ts(meta.get("datePublished")),
        "updated": _ts(meta.get("dateUpdated")) or _ts(meta.get("dateRejected")) or _ts(meta.get("datePublished")),
        "description": _text(desc, 4000), "title": _text(cna.get("title"), 300) or None, "scores": scores,
        "cwes": cwes, "products": products, "cpe_parts": sorted(cpe_parts), "refs": refs,
        "cpes": cpe.cvelist_rows([("cna", cna), *(("adp", a) for a in adps)]),
        "exploitation": exploitation, "automatable": automatable, "impact": impact, "kev_added": kev_added,
    }


# =========================================================================== storing
def best_score(rows: Iterable[dict]) -> dict | None:
    ranked = sorted(rows, key=lambda r: (SOURCE_RANK.get(r["source"], 9), VERSION_RANK.get(r["version"], 9)))
    return ranked[0] if ranked else None


def refresh_best(db, cve_id: str) -> None:
    """cves.score / cvss_version / severity / vector = the best stored score (CNA > ADP > NVD; 3.1 > 4.0 > 3.0 > 2.0)."""
    rows = [dict(r) for r in db.execute("SELECT source, version, score, severity, vector FROM cve_scores WHERE cve_id = ?", (cve_id,))]
    b = best_score(rows)
    if b:
        db.execute("UPDATE cves SET score = ?, cvss_version = ?, severity = ?, vector = ? WHERE id = ?",
                   (b["score"], b["version"], b["severity"], b["vector"], cve_id))
    else:
        db.execute("UPDATE cves SET score = NULL, cvss_version = NULL, severity = 'UNSCORED', vector = NULL WHERE id = ?", (cve_id,))


def store(db, records: Iterable[dict]) -> tuple[list[str], list[str]]:
    """Upsert parsed records. Returns (changed ids, ids that were new). A stored record that is newer wins."""
    changed: list[str] = []
    new: list[str] = []
    ts = now()
    for r in records:
        row = db.execute("SELECT record_updated, description FROM cves WHERE id = ?", (r["id"],)).fetchone()
        if row is not None and row["record_updated"] and r["updated"] and r["updated"] < row["record_updated"]:
            continue
        if row is None:
            # ON CONFLICT: the NVD sync (its own connection) can insert the same CVE between the SELECT above and this
            # INSERT (2026-12-09: "UNIQUE constraint failed: cves.id" stopped an hourly delta). Then it isn't new here,
            # and the CVE List's description and fields are applied below as for any stored record.
            cur = db.execute("INSERT INTO cves (id, published, last_modified, status, description, severity, refs, source, fetched_at) "
                             "VALUES (?, ?, ?, ?, ?, 'UNSCORED', '[]', 'cvelist', ?) ON CONFLICT(id) DO NOTHING",
                             (r["id"], r["published"], r["updated"], "Rejected" if r["state"] == "REJECTED" else "Published",
                              r["description"], ts))
            if cur.rowcount == 1:
                new.append(r["id"])
            elif r["description"]:
                db.execute("UPDATE cves SET description = ? WHERE id = ? AND description IS NOT ?", (r["description"], r["id"], r["description"]))
        elif r["description"] and r["description"] != row["description"]:
            db.execute("UPDATE cves SET description = ? WHERE id = ?", (r["description"], r["id"]))  # FTS trigger only on change
        db.execute(
            "UPDATE cves SET published = COALESCE(?, published), last_modified = MAX(COALESCE(last_modified, 0), COALESCE(?, 0)), "
            "record_state = ?, assigner = ?, record_updated = ?, title = ?, refs = ?, source = 'cvelist', fetched_at = ?, "
            "status = CASE WHEN ? = 'REJECTED' THEN 'Rejected' WHEN nvd_status IS NULL OR nvd_status IN ('', 'Rejected') "
            "  THEN 'Published' ELSE nvd_status END, "
            "exploitation = COALESCE(?, exploitation), ssvc_automatable = COALESCE(?, ssvc_automatable), "
            "ssvc_impact = COALESCE(?, ssvc_impact), "
            "kev = CASE WHEN ? IS NOT NULL THEN 1 ELSE kev END, kev_added = COALESCE(kev_added, ?) WHERE id = ?",
            (r["published"], r["updated"], r["state"], r["assigner"] or None, r["updated"], r["title"], json.dumps(r["refs"]), ts,
             r["state"], r["exploitation"], r["automatable"], r["impact"], r["kev_added"], r["kev_added"], r["id"]))
        db.execute("DELETE FROM cve_scores WHERE cve_id = ? AND source IN ('cna', 'adp')", (r["id"],))
        db.executemany("INSERT OR REPLACE INTO cve_scores (cve_id, source, provider, version, score, severity, vector) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)",
                       [(r["id"], s["source"], s["provider"], s["version"], s["score"], s["severity"], s["vector"]) for s in r["scores"]])
        db.executemany("INSERT OR IGNORE INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)", [(r["id"], c) for c in sorted(r["cwes"])])
        db.executemany(
            "INSERT OR IGNORE INTO cve_products (cve_id, vendor_key, product_key, vendor_label, product_label) VALUES (?,?,?,?,?)",
            [(r["id"], vk, pk, vl, pl) for (vk, pk), (vl, pl) in r["products"].items()])
        for source, rows in (r.get("cpes") or {}).items():
            cpe.replace(db, r["id"], source, rows)
        refresh_best(db, r["id"])
        changed.append(r["id"])
    return changed, new


def apply(records: list[dict], *, alerts: bool = True) -> tuple[int, int]:
    """Store a batch in one short transaction, classify it, score environments; alert on new / changed CVEs."""
    if not records:
        return 0, 0
    from app import cve_env

    with get_db() as db:
        changed, new = store(db, records)
        if changed:
            cve_classify.classify(db, changed)
            cve_env.score_cves(db, changed, {r["id"]: r.get("cpe_parts") or [] for r in records})
    if alerts and changed:
        from app import alerts as alert_mod  # local import: alerts -> ai -> integrations

        alert_mod.check_cves(changed)
    return len(changed), len(new)


# =========================================================================== HTTP helpers
def _get(url: str, max_bytes: int, timeout: float = 60) -> bytes:
    resp = netguard.request("GET", url, headers=_headers(), timeout=timeout, max_bytes=max_bytes)
    if resp.status_code != 200:
        raise SyncError(f"{url.split('/')[2]}: HTTP {resp.status_code}")
    return resp.content


def fetch_record(cve_id: str) -> dict | None:
    try:
        return parse_record(json.loads(_get(record_url(cve_id), MAX_RECORD)))
    except ValueError:
        return None


def releases(page: int = 1, per_page: int = 100) -> list[dict]:
    """[{tag, day, assets: {name: url}}] newest first, asset URLs restricted to the repository's release downloads."""
    data = json.loads(_get(f"{RELEASES_URL}?per_page={int(per_page)}&page={int(page)}", 20 * 1024 * 1024))
    out = []
    for rel in data if isinstance(data, list) else []:
        tag = str((rel or {}).get("tag_name") or "")
        m = TAG_RE.match(tag)
        if not m:
            continue
        assets = {}
        for a in rel.get("assets") or []:
            url, name = str(a.get("browser_download_url") or ""), str(a.get("name") or "")
            if url.startswith(ASSET_PREFIX + tag + "/") and ".." not in url and name:
                assets[name] = url
        out.append({"tag": tag, "day": m.group(1), "assets": assets})
    return out


def _zip_members(zf: zipfile.ZipFile, max_total: int) -> list[zipfile.ZipInfo]:
    members = [i for i in zf.infolist() if i.filename.lower().endswith(".json") and not i.is_dir()
               and ".." not in i.filename and CVE_ID_RE.match(i.filename.rsplit("/", 1)[-1][:-5])]
    total = sum(i.file_size for i in members)
    if total > max_total:
        raise SyncError("CVE archive: content too large")
    for i in members:
        if i.file_size > MAX_RECORD or (i.compress_size and i.file_size / i.compress_size > MAX_RATIO * 4):
            raise SyncError("CVE archive: suspicious member")  # zip-bomb guard (JSON compresses ~10:1)
    return members


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict | None:
    with zf.open(info) as fh:
        data = fh.read(MAX_RECORD + 1)
    if len(data) > MAX_RECORD:
        return None
    try:
        return parse_record(json.loads(data))
    except ValueError:
        return None


# =========================================================================== the sync
class CveListSync:
    """The 10-minute delta, the hourly catch-up and the one-time full download (its own thread)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.backfill_thread: threading.Thread | None = None
        self.progress: dict[str, Any] = {"phase": "idle"}

    # ------------------------------------------------------------------ fresh changes
    def sync_delta(self) -> int:
        from app import sync_runs

        self._stop.clear()  # a stop only aborts the run in progress (shutdown)
        with sync_runs.run("cvelist") as run:
            doc = json.loads(_get(DELTA_URL, 10 * 1024 * 1024))
            fetched = str(doc.get("fetchTime") or "")
            with get_db() as db:
                seen = get_state(db, "cvelist_delta_seen", "")
            if fetched and fetched == seen:
                return 0
            ids: list[tuple[str, int | None]] = []
            for key in ("new", "updated"):
                for item in doc.get(key) or []:
                    cid = str((item or {}).get("cveId") or "")
                    if CVE_ID_RE.match(cid):
                        ids.append((cid, _ts(item.get("dateUpdated"))))
            ids = list(dict.fromkeys(ids))[:500]
            with get_db() as db:
                stored = {r["id"]: r["record_updated"] for r in db.execute(
                    f"SELECT id, record_updated FROM cves WHERE id IN ({','.join('?' * len(ids))})", [i for i, _ in ids])} if ids else {}  # nosec B608 - placeholders only
            todo = [cid for cid, upd in ids if not (stored.get(cid) and upd and upd <= stored[cid])]
            records = []
            for cid in todo:
                if self._stop.is_set():
                    break
                try:
                    rec = fetch_record(cid)
                except (SyncError, netguard.FetchError, netguard.UnsafeURLError) as exc:
                    run.fail(f"{cid}: {exc}")
                    continue
                if rec:
                    records.append(rec)
            changed, _new = apply(records)
            run.items = changed
            with get_db() as db:
                set_state(db, "cvelist_delta_seen", fetched)
                set_state(db, "cvelist_delta_at", str(now()))
            return changed

    # ------------------------------------------------------------------ hourly catch-up
    def sync_hourly(self) -> int:
        from app import sync_runs

        self._stop.clear()
        with sync_runs.run("cvelist") as run:
            with get_db() as db:
                last = get_state(db, "cvelist_last_tag", "")
            if not last:
                last = f"cve_{datetime.now(timezone.utc):%Y-%m-%d}_"  # first run: today's changes (the full download covers the rest)
            listed: list[dict] = []
            for page in (1, 2, 3):
                got = releases(page)
                listed += got
                if not got or got[-1]["tag"] <= last:
                    break
            newer = [r for r in listed if r["tag"] > last]
            if listed and newer and listed[-1]["tag"] > last and len(listed) >= 250:
                with get_db() as db:
                    set_state(db, "cvelist_backfill_done", "")  # a gap longer than the release list: download everything again
                run.fail("gap longer than the release list - a full download is queued")
                newer = newer[:48]
            per_day: dict[str, dict] = {}
            for r in newer:
                if r["day"] not in per_day or r["tag"] > per_day[r["day"]]["tag"]:
                    per_day[r["day"]] = r
            total = 0
            for day in sorted(per_day):
                rel = per_day[day]
                url = next((u for n, u in rel["assets"].items() if "_delta_CVEs_" in n and n.endswith(".zip")), None)
                if url is None:
                    continue
                total += self._apply_delta_zip(url)
                with get_db() as db:
                    set_state(db, "cvelist_last_tag", rel["tag"])
            run.items = total
            with get_db() as db:
                set_state(db, "cvelist_hourly_at", str(now()))
            return total

    def _apply_delta_zip(self, url: str) -> int:
        import io

        blob = _get(url, MAX_DELTA_ZIP, timeout=120)
        changed = 0
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            members = _zip_members(zf, 2 * MAX_DELTA_ZIP)
            batch: list[dict] = []
            for info in members:
                if self._stop.is_set():
                    break
                rec = _read_member(zf, info)
                if rec:
                    batch.append(rec)
                if len(batch) >= BATCH:
                    changed += apply(batch)[0]
                    batch = []
            changed += apply(batch)[0]
        return changed

    # ------------------------------------------------------------------ full download
    def backfill_due(self) -> bool:
        with get_db() as db:
            return not get_state(db, "cvelist_backfill_done", "")

    def cpe_refill_due(self) -> bool:
        """Once (2026-12-10): CPEs of the CNA / ADP containers for records stored before ``cve_cpes`` existed."""
        with get_db() as db:
            return bool(get_state(db, "cvelist_backfill_done", "")) and not get_state(db, "cvelist_cpe_done", "")

    def start_backfill(self, cpe_only: bool = False) -> bool:
        with self._lock:
            if self.backfill_thread and self.backfill_thread.is_alive():
                return False
            self._stop.clear()
            self.backfill_thread = threading.Thread(target=self._backfill_safe, args=(cpe_only,),
                                                    name="cvelist-cpes" if cpe_only else "cvelist-backfill", daemon=True)
            self.backfill_thread.start()
            return True

    @property
    def backfilling(self) -> bool:
        return bool(self.backfill_thread and self.backfill_thread.is_alive())

    def stop(self) -> None:
        self._stop.set()

    def _backfill_safe(self, cpe_only: bool = False) -> None:
        try:
            self.backfill(cpe_only)
        except Exception:
            log.exception("CVE List full download failed")
        finally:
            self.progress = {"phase": "idle"}

    def backfill(self, cpe_only: bool = False) -> int:
        """The full archive: every record stored (``cpe_only``: only the CNA / ADP CPEs of records already stored, for
        the one-time CPE refill; its own resume keys and download folder)."""
        from app import sync_runs

        key = "cvelist_cpe" if cpe_only else "cvelist_backfill"
        work = get_settings().db_path.parent / ("cvelist-cpes-download" if cpe_only else "cvelist-download")
        with sync_runs.run("cpe-refill" if cpe_only else "cvelist-backfill") as run:
            rel = next((r for r in releases(1, 30) if any(n.endswith("_all_CVEs_at_midnight.zip.zip") for n in r["assets"])), None)
            if rel is None:
                raise SyncError("no release with the full archive found")
            name, url = next((n, u) for n, u in rel["assets"].items() if n.endswith("_all_CVEs_at_midnight.zip.zip"))
            work.mkdir(parents=True, exist_ok=True)
            outer, inner = work / "all.zip.zip", work / "all.zip"
            with get_db() as db:
                resume_tag = get_state(db, f"{key}_tag", "")
                done_members = int(get_state(db, f"{key}_members", "0") or 0)
            if resume_tag != rel["tag"] or not inner.exists():
                done_members = 0
                for p in (outer, inner):
                    p.unlink(missing_ok=True)
                self.progress = {"phase": f"downloading {name}"}
                log.info("CVE List: downloading the full archive %s", name)
                tmp = work / "all.zip.zip.part"
                with open(tmp, "wb") as fh:
                    resp = netguard.request("GET", url, headers={"User-Agent": get_settings().user_agent}, timeout=120,
                                            max_bytes=MAX_FULL_ZIP, sink=fh, total_seconds=4 * 3600)
                if resp.status_code != 200:
                    tmp.unlink(missing_ok=True)
                    raise SyncError(f"full archive: HTTP {resp.status_code}")
                tmp.replace(outer)
                self.progress = {"phase": "unpacking"}
                with zipfile.ZipFile(outer) as zf:
                    zips = [i for i in zf.infolist() if i.filename.lower().endswith(".zip") and ".." not in i.filename]
                    if len(zips) != 1 or zips[0].file_size > MAX_INNER_ZIP:
                        raise SyncError("full archive: expected one inner zip")
                    with zf.open(zips[0]) as src, open(inner, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
                outer.unlink(missing_ok=True)
                with get_db() as db:
                    set_state(db, f"{key}_tag", rel["tag"])
                    set_state(db, f"{key}_members", "0")
            total_changed = 0
            store_batch = _apply_cpes if cpe_only else (lambda b: apply(b, alerts=False)[0])
            with zipfile.ZipFile(inner) as zf:
                members = _zip_members(zf, 12 * MAX_INNER_ZIP)
                members.sort(key=lambda i: i.filename)
                batch: list[dict] = []
                for n, info in enumerate(members):
                    if n < done_members:
                        continue
                    if self._stop.is_set():
                        break
                    rec = _read_member(zf, info)
                    if rec:
                        batch.append(rec)
                    if len(batch) >= BATCH or n == len(members) - 1:
                        total_changed += store_batch(batch)
                        batch = []
                        with get_db() as db:
                            set_state(db, f"{key}_members", str(n + 1))
                        self.progress = {"phase": "storing records", "done": n + 1, "total": len(members)}
                        time.sleep(0.02)  # let the app's own writes in between batches
                if batch:
                    total_changed += store_batch(batch)
                finished = not self._stop.is_set()
            run.items = total_changed
            if finished:
                inner.unlink(missing_ok=True)
                shutil.rmtree(work, ignore_errors=True)
                with get_db() as db:
                    set_state(db, "cvelist_cpe_done", rel["tag"])       # a full read stores the CPEs too
                    set_state(db, f"{key}_members", "0")
                    if cpe_only:
                        log.info("CVE List CPE refill done: %d records", total_changed)
                        return total_changed
                    set_state(db, "cvelist_backfill_done", rel["tag"])
                    if not get_state(db, "cvelist_last_tag", ""):
                        set_state(db, "cvelist_last_tag", f"cve_{rel['day']}_")  # the hourly catch-up starts at that midnight
                    set_state(db, "epss_day", "")          # EPSS again now, for all the CVEs that just arrived
                    set_state(db, "vuln_job:epss", "0")
                log.info("CVE List full download done: %d records stored or updated", total_changed)
            return total_changed


cvelist_sync = CveListSync()


def _apply_cpes(records: list[dict]) -> int:
    """CPE refill: replace the CNA / ADP CPE rows of stored records (no other field is touched)."""
    with get_db() as db:
        return cpe.replace_existing(db, [(r["id"], s, rows) for r in records for s, rows in (r.get("cpes") or {}).items()]) // 2


def cleanup_download_dir(data_dir: Path) -> None:
    """Called at startup when no full download is in progress: remove a half-downloaded archive."""
    for folder in ("cvelist-download", "cvelist-cpes-download"):
        (data_dir / folder / "all.zip.zip.part").unlink(missing_ok=True)
