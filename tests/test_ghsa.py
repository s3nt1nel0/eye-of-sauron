"""GitHub Advisory Database: parsing, the resumable per-type first read (reviewed, then malware), the shared GitHub
budget, the daily delta, and the rule that advisories never become articles."""

import json
from unittest import mock

import httpx
import pytest

from app import ghsa, github, netguard
from app.cve_sync import get_state, set_state
from app.db import get_db, now


def adv(n, kind="reviewed", updated="2026-01-01T00:00:00Z", **extra):
    a = "23456789cfghjmpqrvwx"
    gid = f"GHSA-{a[n % 20]}{a[n // 20 % 20]}22-mmmm-wwww"
    item = {
        "ghsa_id": gid, "type": kind, "cve_id": f"CVE-2026-{1000 + n}" if kind == "reviewed" else None,
        "severity": "high" if kind == "reviewed" else "critical", "summary": f"Advisory {n}", "description": "Some **markdown**",
        "cvss_severities": {"cvss_v3": {"score": 7.5, "vector_string": "CVSS:3.1/AV:N"}, "cvss_v4": {"score": 0, "vector_string": None}},
        "cwes": [{"cwe_id": "CWE-79", "name": "XSS"}],
        "identifiers": [{"type": "GHSA", "value": gid}, {"type": "CVE", "value": f"CVE-2026-{1000 + n}"}, {"type": "PYSEC", "value": f"PYSEC-2026-{n}"}],
        "references": ["https://example.org/a", "javascript:alert(1)", "http://plain.example/b"],
        "credits": [{"user": {"login": "finder"}, "type": "reporter"}],
        "published_at": "2025-12-01T00:00:00Z", "updated_at": updated, "github_reviewed_at": "2025-12-02T00:00:00Z",
        "withdrawn_at": None, "source_code_location": "https://github.com/acme/lib",
        "html_url": f"https://github.com/advisories/{gid}",
        "vulnerabilities": [{"package": {"ecosystem": "npm" if kind == "malware" else "pip", "name": f"pkg{n}"},
                             "vulnerable_version_range": "< 1.2.3", "first_patched_version": "1.2.3" if kind == "reviewed" else None}],
    }
    item.update(extra)
    return item


def resp(items, url, nxt=None, remaining=50, status=200):
    headers = {"x-ratelimit-remaining": str(remaining), "x-ratelimit-limit": "60", "x-ratelimit-reset": str(now() + 3600)}
    if nxt:
        headers["link"] = f'<{nxt}>; rel="next", <https://api.github.com/advisories?before=x>; rel="prev"'
    return netguard.SafeResponse(status, httpx.Headers(headers), json.dumps(items).encode(), url)


@pytest.fixture(autouse=True)
def fresh_budget():
    github.reset_rate()
    yield
    github.reset_rate()


def test_parse_keeps_githubs_fields_and_drops_unsafe_values():
    p = ghsa.parse(adv(1))
    row = dict(zip(("id", "cve_id", "type", "severity", "summary", "description", "cvss3_score", "cvss3_vector", "cvss4_score",
                    "cvss4_vector", "published", "updated", "reviewed", "withdrawn", "source_repo", "url", "refs", "credits",
                    "ecosystems"), p["row"]))
    assert row["id"] == "GHSA-3222-mmmm-wwww" and row["cve_id"] == "CVE-2026-1001" and row["severity"] == "high"
    assert row["cvss3_score"] == 7.5 and row["cvss4_score"] is None and row["withdrawn"] is None
    assert json.loads(row["refs"]) == ["https://example.org/a"]                      # javascript: and http: dropped
    assert json.loads(row["credits"]) == [{"login": "finder", "type": "reporter"}]
    assert row["url"].startswith("https://github.com/advisories/") and row["ecosystems"] == "pip"
    assert p["cwes"] == [79] and p["aliases"] == ["PYSEC-2026-1"]                     # GHSA / CVE IDs not repeated
    assert p["packages"] == [(row["id"], "pip", "pkg1", "< 1.2.3", "1.2.3")]
    m = ghsa.parse(adv(2, kind="malware"))
    assert m["row"][1] is None and m["row"][2] == "malware" and m["packages"][0][4] == ""
    assert ghsa.parse(adv(3, html_url="https://evil.example/x", cve_id="CVE-bad", severity="??"))["row"][1:4:2] == (None, "unknown")
    assert ghsa.parse(adv(3, html_url="https://evil.example/x"))["row"][15] == ""
    for bad in (adv(4, ghsa_id="GHSA-xxxx"), adv(5, type="unreviewed"), "nope", None, adv(6, ghsa_id="GHSA-2222-2222-2222'--")):
        assert ghsa.parse(bad) is None
    long = ghsa.parse(adv(7, description="x" * 50_000, summary="y" * 2000))
    assert len(long["row"][5]) == 20_000 and len(long["row"][4]) == 500


def test_first_read_goes_reviewed_then_malware_and_never_touches_articles(client):
    base = ghsa.BASE
    r1 = f"{base}?type=reviewed&sort=updated&direction=asc&per_page=100"
    r2 = f"{base}?type=reviewed&sort=updated&direction=asc&per_page=100&after=abc"
    m1 = f"{base}?type=malware&sort=updated&direction=asc&per_page=100"
    pages = {r1: ([adv(1, updated="2026-01-01T00:00:00Z"), adv(2, updated="2026-02-01T00:00:00Z")], r2),
             r2: ([adv(3, updated="2026-03-01T00:00:00Z"), {"bad": 1}], None),
             m1: ([adv(10, kind="malware", updated="2026-04-01T00:00:00Z")], None)}
    seen = []

    def fake(method, url, **kw):
        seen.append(url)
        items, nxt = pages[url]
        return resp(items, url, nxt)

    with get_db() as db:
        articles = db.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
        feeds = db.execute("SELECT COUNT(*) FROM feeds").fetchone()[0]
    with mock.patch("app.ghsa.netguard.request", side_effect=fake):
        out = ghsa.sync()
        assert not ghsa.due()                                                       # both first reads complete, deltas fresh
    assert seen == [r1, r2, m1] and out["stored"] == 4 and out["reviewed"] == 3 and out["malware"] == 1
    with get_db() as db:
        counts = {t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]  # noqa: S608 - fixed names
                  for t in ("ghsa_advisories", "ghsa_packages", "ghsa_cwes", "ghsa_aliases")}
        assert counts == {"ghsa_advisories": 4, "ghsa_packages": 4, "ghsa_cwes": 4, "ghsa_aliases": 4}
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == articles  # the user's rule: no articles
        assert db.execute("SELECT COUNT(*) FROM feeds").fetchone()[0] == feeds
        assert get_state(db, "ghsa_next_reviewed") == "" and get_state(db, "ghsa_done_malware")
        assert int(get_state(db, "ghsa_mark_reviewed")) < int(get_state(db, "ghsa_mark_malware"))
        assert "3 reviewed + 1 malware" in get_state(db, "ghsa_note") and "complete" in get_state(db, "ghsa_note")
        assert [tuple(r) for r in db.execute("SELECT ok, items FROM sync_runs WHERE source = 'ghsa'")] == [(1, 4)]
        set_state(db, "ghsa_delta_reviewed", "1")                                   # a day later: the delta
    delta = []
    with mock.patch("app.ghsa.netguard.request", side_effect=lambda m, url, **kw: (delta.append(url), resp([adv(2, updated="2026-05-01T00:00:00Z")], url))[1]):
        ghsa.sync()
    assert len(delta) == 1 and "type=reviewed" in delta[0] and "updated=%3E%3D2026-03-01T00%3A00%3A00Z" in delta[0]
    with get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM ghsa_advisories").fetchone()[0] == 4    # updated in place
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == articles


def test_budget_pause_resumes_from_the_saved_page_and_malware_waits(client):
    r2 = f"{ghsa.BASE}?type=reviewed&after=next1"
    calls = []

    def fake(method, url, **kw):
        calls.append(url)
        return resp([adv(len(calls))], url, r2 if len(calls) == 1 else None, remaining=20)  # at the floor after one page

    with mock.patch("app.ghsa.netguard.request", side_effect=fake):
        out = ghsa.sync()
    assert out["paused"] == "budget" and len(calls) == 1 and "malware" not in out
    with get_db() as db:
        assert get_state(db, "ghsa_next_reviewed") == r2 and not get_state(db, "ghsa_done_reviewed")
        assert "first read in progress (reviewed)" in get_state(db, "ghsa_note") and "token" in get_state(db, "ghsa_note")
    github.reset_rate()
    with mock.patch("app.ghsa.netguard.request", side_effect=fake):
        ghsa.sync(max_pages=1)
    assert calls[1] == r2                                                           # resumed where it stopped
    with get_db() as db:
        assert get_state(db, "ghsa_done_reviewed") and not get_state(db, "ghsa_done_malware")


def test_foreign_next_links_and_refusals(client):
    def evil(method, url, **kw):
        assert url.startswith("https://api.github.com/advisories?")
        r = resp([adv(1)], url)
        r.headers["link"] = '<https://evil.example/advisories?x=1>; rel="next"'
        return r

    with mock.patch("app.ghsa.netguard.request", side_effect=evil):
        ghsa.sync(max_pages=3)
    with get_db() as db:
        set_state(db, "ghsa_next_malware", "https://evil.example/advisories?type=malware")  # a bad saved URL is ignored too
    with mock.patch("app.ghsa.netguard.request", side_effect=evil):
        ghsa.sync(max_pages=1)
    with mock.patch("app.ghsa.netguard.request", return_value=resp([], "x", status=401)), pytest.raises(ghsa.GhsaError):
        _force_and_sync()
    with mock.patch("app.ghsa.netguard.request", return_value=resp({"not": "a list"}, "x")), pytest.raises(ghsa.GhsaError):
        _force_and_sync()
    with mock.patch("app.ghsa.netguard.request", return_value=resp([], "x", status=403, remaining=0)):
        assert _force_and_sync()["paused"] == "rate limited"
    with get_db() as db:
        assert [r[0] for r in db.execute("SELECT ok FROM sync_runs WHERE source = 'ghsa' ORDER BY id")][-3:] == [0, 0, 1]


def _force_and_sync():
    with get_db() as db:
        for k in ghsa.TYPES:
            set_state(db, f"ghsa_delta_{k}", "0")
    github.reset_rate()
    return ghsa.sync(max_pages=1)


def test_sources_card_and_run_now(authed):
    with get_db() as db:
        ghsa.store(db, [ghsa.parse(adv(1)), ghsa.parse(adv(2, kind="malware"))])
        set_state(db, "ghsa_note", "1 reviewed + 1 malware advisories")
    src = authed.get("/api/v1/cves/sources").json()
    assert src["ghsa_note"].startswith("1 reviewed") and src["jobs"]["ghsa"]["every"] == 3600
    assert {(r["ecosystem"], r["type"], r["n"]) for r in src["ghsa_ecosystems"]} == {("pip", "reviewed", 1), ("npm", "malware", 1)}
    with mock.patch("app.vuln_sync.VulnSync.start", return_value=True):
        assert authed.post("/api/v1/cves/sources/ghsa/run").status_code == 200
