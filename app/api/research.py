"""🔬 Research API: pivot and entity pages over CVEs, weaknesses (CWE), attack patterns (CAPEC), techniques, vendors."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from app import research, research_d3fend, research_ghsa
from app.api.common import not_found
from app.db import get_db
from app.security import Principal, rate_limit, require_read

router = APIRouter(prefix="/research", tags=["research"])

EpssMin = Literal["0", "0.01", "0.1", "0.5"]
Env = Literal["", "it", "ot", "iot", "cloud"]
PERIODS = (0, 30, 90, 365)
TechniqueId = Annotated[str, Path(max_length=20, pattern=r"^(AML\.)?T\d{4}(\.\d{3})?$")]
D3fendKey = Annotated[str, Path(max_length=80, pattern=r"^(D3-[A-Z0-9]{1,16}|[A-Za-z][A-Za-z0-9_-]{0,79})$")]


def _filters(kev: bool, epss_min: str, env: str, days: int) -> research.Filters:
    if days not in PERIODS:
        raise HTTPException(status_code=422, detail="days must be 0, 30, 90 or 365")
    return research.Filters(kev=kev, epss_min=float(epss_min), env=env, days=days)


def common(kev: bool = False, epss_min: EpssMin = "0", env: Env = "",
           days: Annotated[int, Query(ge=0, le=365)] = 0) -> research.Filters:
    return _filters(kev, epss_min, env, days)


Filters = Annotated[research.Filters, Depends(common)]


Abstraction = Literal["", "Pillar", "Class", "Base", "Variant", "Compound", "Meta", "Standard", "Detailed"]
Status = Literal["", "Stable", "Usable", "Draft", "Incomplete", "Deprecated", "Obsolete"]
Level = Literal["", "Very High", "High", "Medium", "Low", "Very Low"]


CweView = Annotated[str, Query(max_length=5, pattern=r"^(|top25|\d{1,5})$")]  # "top25" = the newest CWE Top 25, else a view ID
Category = Annotated[int, Query(ge=0, le=99_999)]


def catalog(all: bool = False, abstraction: Abstraction = "", status: Status = "", nvd: bool = False,  # noqa: A002 - query name
            likelihood: Level = "", severity: Level = "", view: CweView = "", category: Category = 0, mechanism: Category = 0,
            domain: Category = 0) -> research.Catalog:
    return research.Catalog(all=all, abstraction=abstraction, status=status, nvd=nvd, likelihood=likelihood, severity=severity,
                            view=view, category=category, mechanism=mechanism, domain=domain)


@router.get("/pivot", dependencies=[Depends(rate_limit("research", 240))])
def pivot(f: Filters, cat: Annotated[research.Catalog, Depends(catalog)], kind: Literal["cwe", "capec", "technique", "vendor"] = "cwe",
          q: Annotated[str, Query(max_length=80)] = "", sort: Literal["kev", "cves", "epss", "name"] = "kev",
          offset: Annotated[int, Query(ge=0, le=50_000)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 50,
          _: Principal = Depends(require_read)) -> dict:
    """Weaknesses, attack patterns, techniques or vendors with their CVEs, KEV, EPSS >= 10%, critical and actor counts;
    CWE / CAPEC can also be browsed in full and filtered by Abstraction, Status, CWE-1003, Likelihood Of Attack, Typical Severity."""
    with get_db() as db:
        return research.pivot(db, kind, q, f, sort, offset, limit, cat)


@router.get("/tree", dependencies=[Depends(rate_limit("research", 240))])
def tree(f: Filters, kind: Literal["cwe", "capec"] = "cwe", parent: Annotated[int, Query(ge=0, le=99_999)] = 0,
         sort: Literal["kev", "cves", "id", "name"] = "kev", _: Principal = Depends(require_read)) -> dict:
    """One level of the ChildOf hierarchy (CWE-1000 / CAPEC), each node with its own and rolled-up CVE, KEV and actor counts."""
    with get_db() as db:
        return research.tree(db, kind, parent, f, sort)


def _cves(kind: str, ident, f: research.Filters, sort: str, offset: int, limit: int) -> dict:
    with get_db() as db:
        return research.cves_for(db, kind, ident, f, sort, offset, limit)


CveSort = Literal["risk", "epss", "score", "newest"]
Offset = Annotated[int, Query(ge=0, le=10_000)]
Limit = Annotated[int, Query(ge=1, le=100)]


@router.get("/cwe/{cwe_id}", dependencies=[Depends(rate_limit("research", 240))])
def cwe(cwe_id: Annotated[int, Path(ge=1, le=99_999)], f: Filters, _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        out = research.cwe_page(db, cwe_id, f)
    if out is None:
        raise not_found("Weakness")
    return out


@router.get("/cwe/{cwe_id}/cves", dependencies=[Depends(rate_limit("research", 240))])
def cwe_cves(cwe_id: Annotated[int, Path(ge=1, le=99_999)], f: Filters, sort: CveSort = "risk", offset: Offset = 0, limit: Limit = 50,
             _: Principal = Depends(require_read)) -> dict:
    return _cves("cwe", cwe_id, f, sort, offset, limit)


@router.get("/capec/{capec_id}", dependencies=[Depends(rate_limit("research", 240))])
def capec(capec_id: Annotated[int, Path(ge=1, le=99_999)], f: Filters, _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        out = research.capec_page(db, capec_id, f)
    if out is None:
        raise not_found("Attack pattern")
    return out


@router.get("/capec/{capec_id}/cves", dependencies=[Depends(rate_limit("research", 240))])
def capec_cves(capec_id: Annotated[int, Path(ge=1, le=99_999)], f: Filters, sort: CveSort = "risk", offset: Offset = 0, limit: Limit = 50,
               _: Principal = Depends(require_read)) -> dict:
    return _cves("capec", capec_id, f, sort, offset, limit)


@router.get("/technique/{tid}", dependencies=[Depends(rate_limit("research", 240))])
def technique(tid: TechniqueId, f: Filters, _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        out = research.technique_page(db, tid, f)
    if out is None:
        raise not_found("Technique")
    return out


@router.get("/technique/{tid}/cves", dependencies=[Depends(rate_limit("research", 240))])
def technique_cves(tid: TechniqueId, f: Filters, sort: CveSort = "risk", offset: Offset = 0, limit: Limit = 50,
                   _: Principal = Depends(require_read)) -> dict:
    return _cves("technique", tid, f, sort, offset, limit)


@router.get("/vendor/{vendor}/cves", dependencies=[Depends(rate_limit("research", 240))])
def vendor_cves(vendor: Annotated[str, Path(max_length=80, pattern=r"^[a-z0-9]+$")], f: Filters, sort: CveSort = "risk", offset: Offset = 0,
                limit: Limit = 50, _: Principal = Depends(require_read)) -> dict:
    return _cves("vendor", vendor, f, sort, offset, limit)


@router.get("/d3fend", dependencies=[Depends(rate_limit("research", 240))])
def d3fend_matrix(framework: Literal["enterprise", "ics", "sparta", "mobile", "atlas"] = "enterprise",
                  group: Annotated[str, Query(max_length=6, pattern=r"^(G\d{4})?$")] = "", _: Principal = Depends(require_read)) -> dict:
    """The MITRE D3FEND Matrix: Defensive Tactics → Defensive Techniques, each with the offensive techniques of `framework`
    it counters and the ATT&CK Groups using them (and, with `group`, how many of that group's techniques)."""
    with get_db() as db:
        out = research_d3fend.matrix(db, framework, group)
    if out is None:
        raise not_found("D3FEND data")
    return out


@router.get("/d3fend/{key}", dependencies=[Depends(rate_limit("research", 240))])
def d3fend_technique(key: D3fendKey, f: Filters, _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        out = research.d3fend_page(db, key, f)
    if out is None:
        raise not_found("Defensive Technique")
    return out


@router.get("/d3fend/{key}/cves", dependencies=[Depends(rate_limit("research", 240))])
def d3fend_cves(key: D3fendKey, f: Filters, sort: CveSort = "risk", offset: Offset = 0, limit: Limit = 50,
                _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        tid = research_d3fend.resolve(db, key)
    if tid is None:
        raise not_found("Defensive Technique")
    return _cves("d3fend", tid, f, sort, offset, limit)


# ============================================================================ 📦 GitHub Advisory Database (CC-BY 4.0)
GhsaId = Annotated[str, Path(max_length=19, pattern=r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")]
Ecosystem = Literal["", "npm", "pip", "maven", "composer", "go", "rubygems", "rust", "nuget", "erlang", "actions", "pub", "swift", "other"]
Severity = Literal["", "critical", "high", "medium", "low", "unknown"]
# A package name as registries write it: npm @scope/name, Go module paths, Maven group:artifact. No control characters.
PackageName = Annotated[str, Query(min_length=1, max_length=300, pattern=r"^[^\x00-\x1f\x7f]+$")]


def _ghsa_ready(db) -> None:
    if not research_ghsa.available(db):
        raise not_found("GitHub Advisory Database data")


@router.get("/ghsa", dependencies=[Depends(rate_limit("research", 240))])
def ghsa_list(type: Literal["reviewed", "malware"] = "reviewed", q: Annotated[str, Query(max_length=120)] = "",  # noqa: A002 - query name
              ecosystem: Ecosystem = "", severity: Severity = "", cvss_min: Annotated[float, Query(ge=0, le=10)] = 0,
              epss_min: Literal["0", "0.01", "0.1", "0.5"] = "0", kev: bool = False, has_cve: bool = False, withdrawn: bool = False,
              days: Literal[0, 7, 30, 90, 365] = 0, since: Annotated[int, Query(ge=0, le=4_102_444_800)] = 0, sort: Literal["newest", "updated", "severity", "epss", "cvss"] = "newest",
              offset: Annotated[int, Query(ge=0, le=200_000)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 50,
              _: Principal = Depends(require_read)) -> dict:
    """GitHub-reviewed advisories or malware, newest first, each with its packages and the CVE it is about (KEV, EPSS)."""
    with get_db() as db:
        _ghsa_ready(db)
        return research_ghsa.advisories(db, research_ghsa.Query(type=type, q=q, ecosystem=ecosystem, severity=severity, cvss_min=cvss_min,
                                                                epss_min=float(epss_min), kev=kev, has_cve=has_cve, withdrawn=withdrawn,
                                                                days=days, since=since, sort=sort), offset, limit)


@router.get("/ghsa/facets", dependencies=[Depends(rate_limit("research", 240))])
def ghsa_facets(_: Principal = Depends(require_read)) -> dict:
    """Advisory counts per type, ecosystem and severity (withdrawn left out), how many have a CVE and how many are in KEV."""
    with get_db() as db:
        _ghsa_ready(db)
        return research_ghsa.facets(db)


@router.get("/ghsa/packages", dependencies=[Depends(rate_limit("research", 240))])
def ghsa_packages(ecosystem: Ecosystem = "", q: Annotated[str, Query(max_length=120)] = "",
                  sort: Literal["advisories", "kev", "unpatched", "newest", "name"] = "advisories",
                  offset: Annotated[int, Query(ge=0, le=200_000)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 50,
                  _: Principal = Depends(require_read)) -> dict:
    """Packages with GitHub-reviewed advisories: advisories, CVEs, KEV, critical, still unpatched, newest."""
    with get_db() as db:
        _ghsa_ready(db)
        return research_ghsa.packages(db, ecosystem, q, sort, offset, limit)


@router.get("/ghsa/package", dependencies=[Depends(rate_limit("research", 240))])
def ghsa_package(ecosystem: Literal["npm", "pip", "maven", "composer", "go", "rubygems", "rust", "nuget", "erlang", "actions", "pub", "swift", "other"],
                 name: PackageName, _: Principal = Depends(require_read)) -> dict:
    """One package: every advisory with its vulnerable version range and first patched version, its CVEs and weaknesses."""
    with get_db() as db:
        _ghsa_ready(db)
        out = research_ghsa.package(db, ecosystem, name)
    if out is None:
        raise not_found("Package")
    return out


@router.get("/ghsa/{ghsa_id}", dependencies=[Depends(rate_limit("research", 240))])
def ghsa_advisory(ghsa_id: GhsaId, _: Principal = Depends(require_read)) -> dict:
    """One advisory in GitHub's terms, with the CVE it is about as we hold it (KEV, EPSS, scores, weaknesses)."""
    with get_db() as db:
        _ghsa_ready(db)
        out = research_ghsa.advisory(db, ghsa_id)
    if out is None:
        raise not_found("Advisory")
    return out


@router.get("/status", dependencies=[Depends(rate_limit("research", 240))])
def status(_: Principal = Depends(require_read)) -> dict:
    """Cheap check the 🔬 Research tab makes before it shows itself; says which optional data has rows."""
    with get_db() as db:
        flags = research.Schema.probe(db).flags()
        d3 = research_d3fend.available(db)
        gh = research_ghsa.available(db)
    research.start_warm()  # build the index now, in the background, so the first pivot is quick
    return {"ok": True, "data": flags, "d3fend": d3, "ghsa": gh}
