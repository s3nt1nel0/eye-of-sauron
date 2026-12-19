"""Runs the vulnerability-intelligence syncs on their own schedules (one background worker; the full CVE List download
has its own thread). Only while CVE tracking is on (Settings → CVE tracking).

    job              every       what
    cvelist          10 min      CVE List records changed in the last minutes (cves/delta.json)
    cvelist-hourly   1 h         the newest daily delta archive not read yet (never loses a change)
    cvelist-backfill once        the full CVE List (again only after a gap longer than the release list)
    epss             6 h         FIRST EPSS (a new score day once a day)
    advisories       6 h         CISA CSAF advisories changed since the last read
    capec            7 days      MITRE CAPEC + the derived CWE -> ATT&CK links
    ctid             7 days      CTID Mappings Explorer (KEV CVE -> ATT&CK)
    msf / edb        1 day       Metasploit modules / Exploit-DB entries per CVE (lists only, never exploit code)
    articles         30 min      article -> CVE links, article environments, actor -> CVE links, ICS tactic filing
NVD (enrichment), CISA KEV and the CWE catalog stay in app/cve_sync.py; ATT&CK in app/attack_sync.py.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

from app import app_settings, netguard
from app.cve_sync import SyncError, get_state, set_state
from app.db import get_db, now

log = logging.getLogger("eos.vuln")

UPGRADE_REV = "1"   # one-time work after an update (scores, links, environments for what is already stored)


def _cvelist_delta() -> int:
    from app.cvelist import cvelist_sync

    return cvelist_sync.sync_delta()


def _cvelist_hourly() -> int:
    from app.cvelist import cvelist_sync

    return cvelist_sync.sync_hourly()


def _epss() -> int:
    from app import epss, sync_runs

    with sync_runs.run("epss") as run:
        out = epss.sync()
        run.items = out.get("updated", 0)
        return run.items


def _advisories(stop: threading.Event) -> int:
    from app import advisories, sync_runs

    with sync_runs.run("advisories:CISA") as run:
        out = advisories.sync(stop)
        with get_db() as db:
            set_state(db, "csaf_backlog", "1" if out.get("more") else "")
        run.items = sum(v for k, v in out["stored"].items() if k != "errors")
        for e in out["errors"]:
            run.fail(e)
        return run.items


def _capec() -> int:
    from app import cve_attack, sync_runs

    with sync_runs.run("capec") as run:
        out = cve_attack.sync_capec()
        run.items = out["patterns"]
        return run.items


def _ctid() -> int:
    from app import cve_attack, sync_runs

    with sync_runs.run("ctid") as run:
        out = cve_attack.sync_ctid()
        run.items = out["mappings"]
        return run.items


def _d3fend() -> int:
    from app import d3fend

    return int(d3fend.sync().get("mappings", 0))  # writes its own sync_runs row ("d3fend")


def _msf() -> int:
    from app import exploit_sync

    return exploit_sync.sync("msf")   # writes its own sync_runs row ("msf"); lists only, never exploit code


def _edb() -> int:
    from app import exploit_sync

    return exploit_sync.sync("edb")   # writes its own sync_runs row ("edb")


def _ghsa(stop: threading.Event | None = None) -> int:
    """GitHub Advisory Database: continue the first read (reviewed, then malware) or the daily delta.
    Only the ghsa_* tables are written - advisories never become articles."""
    from app import ghsa, github

    if not ghsa.due():
        return 0
    try:
        return int(ghsa.sync(stop).get("stored", 0))  # writes its own sync_runs row ("ghsa")
    except github.GitHubError as exc:
        raise SyncError(str(exc)) from None


def _articles() -> int:
    """New articles: CVE links, environments; then actor links and the ICS tactic filing."""
    from app import cve_env, cve_links, ttp_filing

    with get_db() as db:
        before = int(get_state(db, "article_env_upto", "0") or 0)
    cve_links.link_articles()
    with get_db() as db:
        ids = [r[0] for r in db.execute("SELECT id FROM articles WHERE id > ? ORDER BY id", (before,))]
    for start in range(0, len(ids), 2000):
        with get_db() as db:
            cve_env.score_articles(db, ids[start : start + 2000])
            set_state(db, "article_env_upto", str(ids[min(start + 2000, len(ids)) - 1]))
    cve_links.rebuild_actor_links()
    if ids:
        ttp_filing.refile_all()
    return len(ids)


JOBS: dict[str, tuple[int, Callable[..., int]]] = {
    "cvelist": (600, _cvelist_delta),
    "cvelist-hourly": (3600, _cvelist_hourly),
    "epss": (6 * 3600, _epss),
    "advisories": (6 * 3600, _advisories),
    "capec": (7 * 86400, _capec),
    "ctid": (7 * 86400, _ctid),
    "d3fend": (7 * 86400, _d3fend),
    "ghsa": (3600, _ghsa),
    "msf": (86400, _msf),
    "edb": (86400, _edb),
    "articles": (1800, _articles),
}


def upgrade() -> dict:
    """Once per UPGRADE_REV: environments for every stored CVE and article, article -> CVE links for all articles."""
    from app import cve_env, cve_links

    out: dict[str, Any] = {"cves": cve_env.rescore_all()}
    out["article_cve_links"] = cve_links.link_articles(full=True)
    with get_db() as db:
        ids = [r[0] for r in db.execute("SELECT id FROM articles ORDER BY id")]
    for start in range(0, len(ids), 2000):
        with get_db() as db:
            cve_env.score_articles(db, ids[start : start + 2000])
    from app import collection_packs, ttp_filing

    with get_db() as db:
        set_state(db, "article_env_upto", str(ids[-1] if ids else 0))
        # once: databases with the ATT&CK pack get the ATT&CK for ICS collections too (removing them later is respected)
        if ttp_filing.installed(db, "attack") and not ttp_filing.installed(db, "ics") and not get_state(db, "ics_pack_added"):
            first = collection_packs.ATTACK_ICS[0]
            db.execute("INSERT OR IGNORE INTO tags (name, color) VALUES (?, ?)", (first["name"], first["color"]))
            out["ics_collections"] = True
        set_state(db, "ics_pack_added", "1")
        set_state(db, "vuln_upgrade_rev", UPGRADE_REV)
    ttp_filing.refile_all()
    out["articles"] = len(ids)
    log.info("Vulnerability intelligence: %s", out)
    return out


class VulnSync:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.phase = ""
        self.forced: set[str] = set()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        self._stop.set()
        from app.cvelist import cvelist_sync

        cvelist_sync.stop()

    def due(self) -> list[str]:
        with get_db() as db:
            last = {k: int(get_state(db, f"vuln_job:{k}", "0") or 0) for k in JOBS}
        t = now()
        return [k for k, (every, _fn) in JOBS.items() if k in self.forced or t - last[k] >= every]

    def maybe_start(self) -> None:
        """Scheduler hook (every 30 s)."""
        if self.running:
            return
        with get_db() as db:
            if not app_settings.get_all(db)["cve_enabled"]:
                return
            upgraded = get_state(db, "vuln_upgrade_rev", "") == UPGRADE_REV
        from app.cvelist import cvelist_sync

        if cvelist_sync.backfill_due() and not cvelist_sync.backfilling:
            cvelist_sync.start_backfill()
        elif cvelist_sync.cpe_refill_due() and not cvelist_sync.backfilling:
            cvelist_sync.start_backfill(cpe_only=True)     # once: CNA / ADP CPEs of the stored records
        jobs = self.due()
        if jobs or not upgraded:
            self.start(jobs, upgrade_first=not upgraded)

    def run_now(self, job: str) -> bool:
        if job not in JOBS and job != "cvelist-backfill":
            raise ValueError("unknown job")
        if job == "cvelist-backfill":
            from app.cvelist import cvelist_sync

            with get_db() as db:
                set_state(db, "cvelist_backfill_done", "")
            return cvelist_sync.start_backfill()
        self.forced.add(job)
        if self.running:
            return False
        self.start([job])
        return True

    def start(self, jobs: list[str], upgrade_first: bool = False) -> bool:
        with self._lock:
            if self.running:
                return False
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, args=(jobs, upgrade_first), name="vuln-sync", daemon=True)
            self._thread.start()
            return True

    def _run(self, jobs: list[str], upgrade_first: bool) -> None:
        try:
            if upgrade_first:
                self.phase = "first-time scoring of stored CVEs and articles"
                try:
                    upgrade()
                except Exception:
                    log.exception("Vulnerability intelligence upgrade failed")
            for job in jobs:
                if self._stop.is_set():
                    break
                self.phase = job
                self.forced.discard(job)
                _every, fn = JOBS[job]
                try:
                    n = fn(self._stop) if job in ("advisories", "ghsa") else fn()
                    log.info("Vulnerability sync %s: %s", job, n)
                except (SyncError, netguard.FetchError, netguard.UnsafeURLError, ValueError) as exc:
                    log.warning("Vulnerability sync %s failed: %s", job, exc)
                except Exception:
                    log.exception("Vulnerability sync %s crashed", job)
                finally:
                    with get_db() as db:
                        at = now()
                        if job == "advisories" and get_state(db, "csaf_backlog", ""):
                            at = now() - JOBS[job][0] + 600  # first read not finished: the next part in 10 minutes
                        set_state(db, f"vuln_job:{job}", str(at))
        finally:
            self.phase = ""


vuln_sync = VulnSync()


def status() -> dict:
    from app import sync_runs
    from app.cvelist import cvelist_sync

    with get_db() as db:
        runs = sync_runs.latest(db)
        last = {k: int(get_state(db, f"vuln_job:{k}", "0") or 0) for k in JOBS}
        counts = db.execute(
            "SELECT COUNT(*) AS cves, COALESCE(SUM(source = 'cvelist'), 0) AS from_cve_list, "
            "COALESCE(SUM(epss IS NOT NULL), 0) AS with_epss, COALESCE(SUM(env_ot >= 50), 0) AS ot, "
            "COALESCE(SUM(env_iot >= 50), 0) AS iot, COALESCE(SUM(env_cloud >= 50), 0) AS cloud FROM cves").fetchone()
        extra = {
            "capec_patterns": db.execute("SELECT COUNT(*) FROM capec_patterns").fetchone()[0],
            "curated_attack_links": db.execute("SELECT COUNT(*) FROM cve_attack_curated").fetchone()[0],
            "derived_cwe_links": db.execute("SELECT COUNT(*) FROM cwe_attack").fetchone()[0],
            "advisories": db.execute("SELECT COUNT(*) FROM advisories").fetchone()[0],
            "actor_links": db.execute("SELECT COUNT(*) FROM cve_actors").fetchone()[0],
            "epss_day": get_state(db, "epss_day"), "epss_model": get_state(db, "epss_model"),
            "backfill_done": get_state(db, "cvelist_backfill_done", ""),
            "d3fend_version": get_state(db, "d3fend_version", ""), "d3fend_note": get_state(db, "d3fend_note", ""),
            "ghsa_note": get_state(db, "ghsa_note", ""),
            "msf_note": get_state(db, "exploits_msf_note", ""), "edb_note": get_state(db, "exploits_edb_note", ""),
            "ghsa_ecosystems": [dict(r) for r in db.execute(
                "SELECT p.ecosystem, a.type, COUNT(DISTINCT p.ghsa_id) AS n FROM ghsa_packages p "
                "JOIN ghsa_advisories a ON a.id = p.ghsa_id WHERE a.withdrawn IS NULL "
                "GROUP BY p.ecosystem, a.type ORDER BY n DESC LIMIT 40")],
        }
    return {"running": vuln_sync.running, "phase": vuln_sync.phase, "backfilling": cvelist_sync.backfilling,
            "backfill_progress": cvelist_sync.progress, "jobs": {k: {"every": JOBS[k][0], "last": last[k] or None,
                                                                      "next": (last[k] + JOBS[k][0]) if last[k] else None} for k in JOBS},
            "runs": runs, "counts": dict(counts), **extra}
