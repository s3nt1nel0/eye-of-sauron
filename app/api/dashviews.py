"""Dashboards views API: CVE explorer, MITRE matrix views, threat actors, data-source health, "since your last visit"."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from app import cve_lookup, dash_actors, dash_views
from app.api.common import not_found
from app.db import get_db
from app.security import Principal, rate_limit, require_read, require_write

router = APIRouter(prefix="/dash", tags=["dashboards"])

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNSCORED"]
KeyStr = Annotated[str, Query(max_length=80, pattern=r"^[a-z0-9]*$")]
Days = Annotated[int, Query(ge=0, le=365)]
PERIODS = (0, 7, 30, 90, 365)


def _cve_id(cve_id: str) -> str:
    cve_id = cve_id.strip().upper()
    if not dash_views.CVE_FULL.match(cve_id):
        raise HTTPException(status_code=422, detail="Not a CVE identifier")
    return cve_id


def _period(days: int) -> int:
    if days not in PERIODS:
        raise HTTPException(status_code=422, detail="days must be 0, 7, 30, 90 or 365")
    return days


def _user_key(p: Principal) -> str:
    if p.user_id is not None:
        return f"u{int(p.user_id)}"
    return f"t{int(p.token_id or 0)}"


# ============================================================================ CVE explorer
@router.get("/cves", dependencies=[Depends(rate_limit("dash_read", 240))])
def search_cves(
    q: Annotated[str, Query(max_length=120)] = "",
    vendor: KeyStr = "",
    product: KeyStr = "",
    severity: Annotated[list[Severity], Query(max_length=6)] = [],  # noqa: B006 - FastAPI copies query defaults
    kev: bool = False,
    ransomware: bool = False,
    exploited: bool = False,
    epss_min: Annotated[float | None, Query(ge=0, le=1)] = None,
    env: Literal["", "it", "ot", "iot", "cloud"] = "",
    cwe: Annotated[int | None, Query(ge=1, le=99999)] = None,
    capec: Annotated[int | None, Query(ge=1, le=99999)] = None,
    technique: Annotated[str, Query(max_length=20, pattern=r"^((AML\.)?T\d{4}(\.\d{3})?)?$")] = "",
    category: Annotated[str, Query(max_length=40, pattern=r"^[a-z0-9-]*$")] = "",
    date_from: Annotated[int | None, Query(ge=0, le=4_102_444_800)] = None,
    date_to: Annotated[int | None, Query(ge=0, le=4_102_444_800)] = None,
    rejected: bool = False,
    exploit: Literal["", "any", "msf", "edb", "both"] = "",
    sort: Literal["newest", "oldest", "score", "kev_added", "modified", "epss"] = "newest",
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    _: Principal = Depends(require_read),
) -> dict:
    query = dash_views.CveQuery(q=q, vendor=vendor, product=product, severity=list(dict.fromkeys(severity)), kev=kev, ransomware=ransomware,
                                exploited=exploited, epss_min=epss_min, env=env, cwe=cwe, capec=capec, technique=technique, category=category,
                                date_from=date_from, date_to=date_to, rejected=rejected, exploit=exploit, sort=sort, offset=offset, limit=limit)
    with get_db() as db:
        return dash_views.search(db, query)


@router.get("/cves/suggest", dependencies=[Depends(rate_limit("dash_suggest", 600))])
def suggest(q: Annotated[str, Query(max_length=80)] = "", _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return dash_views.suggest(db, q)


LookupText = Annotated[str, Query(max_length=80, pattern=r"^[^\x00-\x1f\x7f]*$")]


@router.get("/cves/lookup/cwes", dependencies=[Depends(rate_limit("dash_suggest", 600))])
def lookup_cwes(q: LookupText = "", _: Principal = Depends(require_read)) -> dict:
    """Every weakness (CWE) by number, name or MITRE's alternate terms, for the Weakness filter."""
    with get_db() as db:
        return {"items": cve_lookup.cwes(db, q)}


@router.get("/cves/lookup/vendors", dependencies=[Depends(rate_limit("dash_suggest", 600))])
def lookup_vendors(q: LookupText = "", _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return {"items": cve_lookup.vendors(db, q)}


@router.get("/cves/lookup/products", dependencies=[Depends(rate_limit("dash_suggest", 600))])
def lookup_products(q: LookupText = "", vendor: KeyStr = "", _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return {"items": cve_lookup.products(db, q, vendor)}


@router.get("/cves/facets", dependencies=[Depends(rate_limit("dash_read", 240))])
def facets(_: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return dash_views.facets(db)


@router.get("/cves/{cve_id}", dependencies=[Depends(rate_limit("dash_read", 240))])
def cve_detail(cve_id: str, _: Principal = Depends(require_read)) -> dict:
    cve_id = _cve_id(cve_id)
    with get_db() as db:
        out = dash_views.detail(db, cve_id)
    if out is None:
        raise not_found("CVE")
    return out


# ============================================================================ MITRE matrices
@router.get("/matrix", dependencies=[Depends(rate_limit("dash_read", 240))])
def matrix(domain: Literal["enterprise", "ics", "mobile", "atlas"] = "enterprise",
           heat: Literal["articles", "groups", "cves"] = "articles", days: Days = 90,
           _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return dash_views.matrix(db, domain, heat, _period(days))


@router.get("/techniques/{tid}", dependencies=[Depends(rate_limit("dash_read", 240))])
def technique(tid: str, days: Days = 90, _: Principal = Depends(require_read)) -> dict:
    days = _period(days)
    if not dash_views.TECH_ID.match(tid):
        raise HTTPException(status_code=422, detail="Not a technique ID")
    with get_db() as db:
        out = dash_views.technique(db, tid, days)
    if out is None:
        raise not_found("Technique")
    return out


# ============================================================================ threat actors
ActorSource = Literal["", "MITRE ATT&CK", "MITRE ATLAS", "Microsoft", "CrowdStrike", "Dragos", "MISP galaxy", "Your list"]


@router.get("/actors", dependencies=[Depends(rate_limit("dash_read", 240))])
def actors(
    q: Annotated[str, Query(max_length=80)] = "",
    country: Annotated[str, Query(max_length=2, pattern=r"^([A-Z]{2})?$")] = "",
    kind: Literal["any", "state", "crime", "hacktivist", "unknown"] = "any",
    env: Literal["", "it", "ot", "mobile", "ai"] = "",
    source: ActorSource = "",
    mitre: bool = False,
    active: bool = True,
    days: Days = 90,
    sort: Literal["mentions", "trend", "recent", "name", "techniques", "cves"] = "mentions",
    offset: Annotated[int, Query(ge=0, le=5000)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 60,
    _: Principal = Depends(require_read),
) -> dict:
    """Threat-actor directory: every tracked actor (one entry per actor, whatever its names), filtered and sorted."""
    query = dash_actors.ActorQuery(q=q.strip(), country=country, kind=None if kind == "any" else ("" if kind == "unknown" else kind),
                                   env=env, source=source, mitre=mitre, active=active, days=_period(days), sort=sort,
                                   offset=offset, limit=limit)
    with get_db() as db:
        return dash_actors.directory(db, query)


@router.get("/actors/{entity_id}", dependencies=[Depends(rate_limit("dash_read", 240))])
def actor(entity_id: Annotated[int, Path(ge=1, le=2**53)], days: Days = 90, _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        out = dash_actors.actor_page(db, entity_id, _period(days))
    if out is None:
        raise not_found("Threat actor")
    return out


@router.get("/actors/{entity_id}/techniques", dependencies=[Depends(rate_limit("dash_read", 240))])
def actor_techniques(entity_id: Annotated[int, Path(ge=1, le=2**53)], _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        out = dash_actors.techniques_of(db, entity_id)
    if out is None:
        raise not_found("Threat actor")
    return out


# ============================================================================ data-source health
@router.get("/sources", dependencies=[Depends(rate_limit("dash_read", 240))])
def sources(_: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return dash_views.sources(db)


# ============================================================================ KPI header + since your last visit
@router.get("/pulse", dependencies=[Depends(rate_limit("dash_read", 240))])
def pulse(since: Annotated[int, Query(ge=0, le=4_102_444_800)], _: Principal = Depends(require_read)) -> dict:
    with get_db() as db:
        return dash_views.pulse(db, since)


@router.post("/visit", dependencies=[Depends(rate_limit("dash_visit", 60))])
def visit(p: Principal = Depends(require_write)) -> dict:
    """Record a visit to Dashboards and return the pulse since the previous visit."""
    with get_db() as db:
        since = dash_views.record_visit(db, _user_key(p))
        return dash_views.pulse(db, since)


@router.post("/visit/seen", dependencies=[Depends(rate_limit("dash_visit", 60))])
def seen(p: Principal = Depends(require_write)) -> dict:
    with get_db() as db:
        since = dash_views.mark_seen(db, _user_key(p))
        return dash_views.pulse(db, since)
