"""Dashboards views: CVE explorer (search, suggest, detail), MITRE matrix views, data-source health, pulse / visits."""

import json
import time

import pytest

from app import dash_views

NOW = int(time.time())
DAY = 86400


def _reset_present():
    dash_views._present_cache.update(flags=None, at=0.0, db=None)


@pytest.fixture()
def seeded(authed):
    from app.db import get_db

    _reset_present()
    with get_db() as db:
        rows = [
            ("CVE-2026-1000", NOW - 2 * DAY, "Analyzed", "Command injection in the SSL VPN portal.", 9.8, "CRITICAL", 1, NOW - DAY, 1),
            ("CVE-2026-1001", NOW - 10 * DAY, "Analyzed", "Cross-site scripting in the admin page.", 6.1, "MEDIUM", 0, None, 0),
            ("CVE-2026-1002", NOW - 40 * DAY, "Received", "Heap overflow in the PLC firmware parser.", 7.8, "HIGH", 0, None, 0),
            ("CVE-2025-9999", NOW - 400 * DAY, "Rejected", "** REJECT ** duplicate.", None, "UNSCORED", 0, None, 0),
        ]
        for cid, pub, status, desc, score, sev, kev, kev_added, rw in rows:
            db.execute("INSERT INTO cves (id, published, last_modified, status, description, score, cvss_version, severity, vector, kev, kev_added, "
                       "kev_ransomware, refs, fetched_at) VALUES (?, ?, ?, ?, ?, ?, '3.1', ?, 'CVSS:3.1/AV:N', ?, ?, ?, '[\"https://vendor.example/a\"]', ?)",
                       (cid, pub, pub, status, desc, score, sev, kev, kev_added, rw, NOW))
        db.executemany("INSERT INTO cve_products (cve_id, vendor_key, product_key, vendor_label, product_label) VALUES (?, ?, ?, ?, ?)",
                       [("CVE-2026-1000", "fortinet", "fortios", "Fortinet", "FortiOS"), ("CVE-2026-1001", "fortinet", "fortimanager", "Fortinet", "FortiManager"),
                        ("CVE-2026-1002", "siemens", "simatics7", "Siemens", "SIMATIC S7")])
        db.executemany("INSERT INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)", [("CVE-2026-1000", 78), ("CVE-2026-1001", 79)])
        db.execute("INSERT OR REPLACE INTO cwe_entries (id, name) VALUES (78, 'OS Command Injection')")
        # an article naming CVE-2026-1000 (found through the full-text index)
        db.execute("INSERT INTO folders (name) VALUES ('Test')")
        fid = db.execute("INSERT INTO feeds (title, url, folder_id, created_at) VALUES ('Feed A', 'https://feed.example/rss', 1, ?)", (NOW,)).lastrowid
        db.execute("INSERT INTO articles (feed_id, guid, title, url, text_content, published, fetched_at, sort_ts) VALUES (?, 'g1', ?, 'https://feed.example/1', ?, ?, ?, ?)",
                   (fid, "Patch CVE-2026-1000 now", "Attackers exploit CVE-2026-1000 in the wild.", NOW - DAY, NOW - DAY, NOW - DAY))
    return authed


# ============================================================================ CVE explorer
def test_requires_login(client):
    assert client.get("/api/v1/dash/cves").status_code == 401
    assert client.get("/api/v1/dash/matrix").status_code == 401
    assert client.post("/api/v1/dash/visit").status_code in (401, 403)


def test_search_by_id_partial_vendor_and_text(seeded):
    c = seeded
    r = c.get("/api/v1/dash/cves", params={"q": "cve-2026-1000"}).json()
    assert [i["id"] for i in r["items"]] == ["CVE-2026-1000"] and r["items"][0]["products"] == ["Fortinet FortiOS"]
    assert r["items"][0]["cwes"] == [78]
    assert {i["id"] for i in c.get("/api/v1/dash/cves", params={"q": "CVE-2026-10"}).json()["items"]} == {"CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"}
    assert c.get("/api/v1/dash/cves", params={"q": "fortinet"}).json()["total"] == 2  # vendor name as words
    assert c.get("/api/v1/dash/cves", params={"q": "heap overflow"}).json()["items"][0]["id"] == "CVE-2026-1002"
    r = c.get("/api/v1/dash/cves", params={"vendor": "fortinet", "product": "fortimanager"}).json()
    assert [i["id"] for i in r["items"]] == ["CVE-2026-1001"]


def test_filters_sorts_and_rejected(seeded):
    c = seeded
    get = lambda **p: c.get("/api/v1/dash/cves", params=p).json()  # noqa: E731
    assert get()["total"] == 3  # rejected hidden by default
    assert get(rejected="true")["total"] == 4
    assert [i["id"] for i in get(kev="true")["items"]] == ["CVE-2026-1000"]
    assert [i["id"] for i in get(ransomware="true")["items"]] == ["CVE-2026-1000"]
    assert {i["id"] for i in c.get("/api/v1/dash/cves", params=[("severity", "HIGH"), ("severity", "MEDIUM")]).json()["items"]} == {"CVE-2026-1001", "CVE-2026-1002"}
    assert [i["id"] for i in get(cwe=79)["items"]] == ["CVE-2026-1001"]
    assert get(date_from=NOW - 15 * DAY)["total"] == 2
    assert [i["id"] for i in get(sort="score")["items"]][0] == "CVE-2026-1000"
    r = get(epss_min=0.5, env="ot", capec=66, technique="T1190", sort="epss")
    assert set(r["ignored"]) == {"epss", "env", "capec", "technique"} and r["total"] == 3 and r["sort"] == "newest"  # no data yet: ignored
    assert r["data"]["epss"] is False and r["data"]["attack"] is False


def test_search_input_is_validated_and_bound(seeded):
    c = seeded
    for q in ['" OR 1=1 --', "'; DROP TABLE cves; --", "NEAR(a b)", "*", "\"\"\""]:
        r = c.get("/api/v1/dash/cves", params={"q": q})
        assert r.status_code == 200 and r.json()["total"] == 0, q
    assert c.get("/api/v1/dash/cves", params={"vendor": "Forti net"}).status_code == 422
    assert c.get("/api/v1/dash/cves", params={"technique": "T1190; x"}).status_code == 422
    assert c.get("/api/v1/dash/cves", params={"limit": 1000}).status_code == 422
    assert c.get("/api/v1/dash/cves", params={"severity": "EVIL"}).status_code == 422
    assert c.get("/api/v1/dash/cves", params={"q": "x" * 200}).status_code == 422
    from app.db import get_db
    with get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 4


def test_suggest_and_facets(seeded):
    r = seeded.get("/api/v1/dash/cves/suggest", params={"q": "Forti"}).json()
    assert r["vendors"][0]["key"] == "fortinet" and r["vendors"][0]["n"] == 2
    assert {p["key"] for p in r["products"]} == {"fortios", "fortimanager"}
    assert seeded.get("/api/v1/dash/cves/suggest", params={"q": "f"}).json() == {"vendors": [], "products": []}
    f = seeded.get("/api/v1/dash/cves/facets").json()
    assert {w["id"] for w in f["cwes"]} == {78, 79} and f["env_threshold"] == 50


def test_detail(seeded):
    c = seeded
    assert c.get("/api/v1/dash/cves/not-a-cve").status_code == 422
    assert c.get("/api/v1/dash/cves/CVE-2020-0001").status_code == 404
    d = c.get("/api/v1/dash/cves/cve-2026-1000").json()
    assert d["id"] == "CVE-2026-1000" and d["kev"] == 1
    assert d["article_total"] == 1 and d["articles"][0]["title"] == "Patch CVE-2026-1000 now"
    assert d["scores"][0]["provider"] == "nvd@nist.gov" and d["scores"][0]["score"] == 9.8
    assert d["cwes"] == [{"id": 78, "name": "OS Command Injection"}]
    assert d["chain"] == [] and d["attack"] == [] and d["advisories"] == [] and d["actors"] == []
    assert d["data"]["scores"] is False  # only NVD's score so far


def test_detail_uses_new_data_once_it_lands(seeded):
    from app.db import get_db
    with get_db() as db:
        db.execute("UPDATE cves SET epss = 0.42, epss_pct = 0.97, env_ot = 80 WHERE id = 'CVE-2026-1002'")
        db.execute("INSERT INTO cve_scores (cve_id, source, provider, version, score, severity, vector) VALUES "
                   "('CVE-2026-1002', 'cna', 'siemens', '4.0', 9.3, 'CRITICAL', 'CVSS:4.0/AV:N')")
        db.execute("INSERT INTO capec_patterns (id, name, abstraction, status, likelihood, severity, description) VALUES (88, 'OS Command Injection', '', '', '', '', '')")
        db.execute("INSERT INTO capec_cwes (capec_id, cwe_id) VALUES (88, 78)")
    _reset_present()
    d = seeded.get("/api/v1/dash/cves/CVE-2026-1002").json()
    assert d["data"]["epss"] and d["data"]["env"] and d["data"]["scores"] and d["data"]["capec"]
    assert d["env"]["ot"] == 80 and d["epss"] == 0.42
    assert [s["source"] for s in d["scores"]][0] == "cna"
    r = seeded.get("/api/v1/dash/cves", params={"epss_min": 0.4, "env": "ot"}).json()
    assert r["ignored"] == [] and [i["id"] for i in r["items"]] == ["CVE-2026-1002"]
    assert seeded.get("/api/v1/dash/cves", params={"capec": 88}).json()["items"][0]["id"] == "CVE-2026-1000"
    chain = seeded.get("/api/v1/dash/cves/CVE-2026-1000").json()["chain"]
    assert chain[0]["capec_id"] == 88



def test_cve_detail_lists_its_cpes(seeded):
    """The CVE's CPEs (cve_cpes, from NVD / the CVE List): one group per product, vulnerable first, the publisher's names,
    versions in version order with their update ("7.2.10 h1"), ranges as one line, every source and full CPE string."""
    from app.db import get_db
    rows = [("nvd", "cpe:2.3:h:fortinet:fortigate_60f:-:*:*:*:*:*:*:*", "h", "fortinet", "fortigate_60f", "-", "", "", 0),
            ("nvd", "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "o", "fortinet", "fortios", "*", "7.0.0", "7.0.14", 1),
            ("cna", "cpe:2.3:o:fortinet:fortios:7.2.10:h1:*:*:*:*:*:*", "o", "fortinet", "fortios", "7.2.10", "", "", 1),
            ("cna", "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*", "o", "fortinet", "fortios", "7.2.4", "", "", 1)]
    with get_db() as db:
        db.executemany("INSERT INTO cve_cpes (cve_id, source, cpe, part, vendor, product, version, vs_incl, ve_excl, vulnerable) "
                       "VALUES ('CVE-2026-1000', ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    cp = seeded.get("/api/v1/dash/cves/CVE-2026-1000").json()["cpes"]
    assert cp["total"] == 4 and cp["shown"] == 4
    fortios, gate = cp["groups"]
    assert fortios["vulnerable"] and not gate["vulnerable"]
    assert (fortios["vendor_label"], fortios["product_label"]) == ("Fortinet", "FortiOS")  # the publisher's names, not "fortinet fortios"
    assert fortios["versions"] == ["7.0.0 \u2264 version < 7.0.14", "7.2.4", "7.2.10 h1"]  # 7.2.4 before 7.2.10
    assert fortios["sources"] == ["nvd", "cna"] and len(fortios["cpes"]) == 3
    assert gate["product_label"] == "fortigate 60f" and gate["part_label"] == "Hardware" and gate["versions"] == ["no version given"]
    assert cp["capped"] == []
    assert seeded.get("/api/v1/dash/cves/CVE-2026-1001").json()["cpes"] == {"groups": [], "total": 0, "shown": 0, "capped": []}
    with get_db() as db:  # 300 rows from one source = the sync's cap: the page says that source lists more
        db.executemany("INSERT INTO cve_cpes (cve_id, source, cpe, part, vendor, product, version) VALUES ('CVE-2026-1001', 'nvd', ?, 'o', 'cisco', 'ios', ?)",
                       [(f"cpe:2.3:o:cisco:ios:{i}:*:*:*:*:*:*:*", str(i)) for i in range(300)])
    cp = seeded.get("/api/v1/dash/cves/CVE-2026-1001").json()["cpes"]
    assert cp["capped"] == ["nvd"] and cp["total"] == 300 and cp["groups"][0]["versions"][:3] == ["0", "1", "2"]


# ============================================================================ matrices
@pytest.fixture()
def ics(authed):
    from app.db import get_db

    _reset_present()
    with get_db() as db:
        db.execute("DELETE FROM attack_tactics WHERE domain = 'ics-attack'")
        db.executemany("INSERT OR REPLACE INTO attack_tactics (id, name, domain, position, url) VALUES (?, ?, 'ics-attack', ?, '')",
                       [("TA0108", "Initial Access", 0), ("TA0104", "Execution", 1), ("TA0107", "Inhibit Response Function", 2)])
        db.executemany("INSERT OR REPLACE INTO attack_techniques (id, name, tactics, domain, is_subtechnique, url, description) VALUES (?, ?, ?, 'ics-attack', ?, '', ?)",
                       [("T0883", "Internet Accessible Device", '["Initial Access"]', 0, "Reach it. (Citation: X)"),
                        ("T0807", "Command-Line Interface", '["Execution"]', 0, ""),
                        ("T0800", "Activate Firmware Update Mode", '["Inhibit Response Function", "Execution"]', 0, ""),
                        ("T0800.001", "Sub one", '["Inhibit Response Function"]', 1, "")])
        db.execute("INSERT OR REPLACE INTO attack_groups (id, name, domains, url) VALUES ('G1000', 'VOLTZITE', '[\"ics-attack\"]', 'https://attack.mitre.org/groups/G1000')")
        db.executemany("INSERT OR REPLACE INTO attack_group_techniques (group_id, technique_id) VALUES ('G1000', ?)", [("T0883",), ("T0800.001",)])
    return authed


def test_matrix_columns_follow_mitre(ics):
    m = ics.get("/api/v1/dash/matrix", params={"domain": "ics", "heat": "groups"}).json()
    assert [t["name"] for t in m["tactics"]] == ["Initial Access", "Execution", "Inhibit Response Function"]
    assert [t["count"] for t in m["tactics"]] == [1, 2, 1]  # a technique sits under each of its tactics, like MITRE's page
    assert m["techniques"] == 3 and m["subtechniques"] == 1
    cells = {c["id"]: c for t in m["tactics"] for c in t["techniques"]}
    assert cells["T0883"]["n"] == 1 and cells["T0800"]["n"] == 1  # a group using a sub-technique counts for the technique
    assert cells["T0800"]["subs"] == [{"id": "T0800.001", "name": "Sub one", "n": 1}]
    assert ics.get("/api/v1/dash/matrix", params={"domain": "ics", "heat": "cves"}).json()["available"] is False
    assert ics.get("/api/v1/dash/matrix", params={"domain": "ics", "days": 5}).status_code == 422
    assert ics.get("/api/v1/dash/matrix", params={"domain": "nope"}).status_code == 422


def test_technique_page(ics):
    assert ics.get("/api/v1/dash/techniques/../../etc").status_code in (404, 422)
    assert ics.get("/api/v1/dash/techniques/T9999").status_code == 404
    assert ics.get("/api/v1/dash/techniques/T0883", params={"days": 3}).status_code == 422
    t = ics.get("/api/v1/dash/techniques/T0800", params={"days": 0}).json()
    assert t["subtechniques"] == [{"id": "T0800.001", "name": "Sub one"}]
    assert [g["id"] for g in t["groups"]] == ["G1000"]
    assert ics.get("/api/v1/dash/techniques/T0883").json()["description"] == "Reach it."
    sub = ics.get("/api/v1/dash/techniques/T0800.001").json()
    assert sub["parent"] == {"id": "T0800", "name": "Activate Firmware Update Mode"}


def test_parent_id_handles_atlas():
    assert dash_views.parent_id("T1566.001") == "T1566"
    assert dash_views.parent_id("AML.T0051.002") == "AML.T0051"
    assert dash_views.parent_id("AML.T0051") == "AML.T0051"


# ============================================================================ sources + pulse
def test_sources(seeded):
    from app.db import get_db
    with get_db() as db:
        db.execute("UPDATE feeds SET error_count = 3, last_error = 'HTTP 403' WHERE id = 1")
        db.execute("INSERT INTO sync_runs (source, started_at, finished_at, ok, items, error) VALUES ('epss', ?, ?, 0, 0, 'timeout')", (NOW - 60, NOW))
    _reset_present()
    s = seeded.get("/api/v1/dash/sources").json()
    keys = {x["key"]: x for x in s["sources"]}
    assert {"nvd", "kev", "cwe", "attack", "atlas", "epss"} <= set(keys)
    assert keys["epss"]["status"] == "failing" and keys["epss"]["error"] == "timeout"
    assert s["feeds"]["failing"][0]["last_error"] == "HTTP 403" and s["summary"]["feeds_failing"] == 1


def test_visit_and_pulse(seeded):
    c = seeded
    no_csrf = c.headers.pop("X-CSRF-Token")
    assert c.post("/api/v1/dash/visit").status_code == 403  # a write: needs the CSRF token
    c.headers["X-CSRF-Token"] = no_csrf
    p = c.post("/api/v1/dash/visit").json()
    assert abs(p["since"] - (NOW - 7 * DAY)) < 120  # first visit: the past week
    kpi = {k["key"]: k for k in p["kpis"]}
    assert kpi["cves"]["since"] == 1 and kpi["kev"]["since"] == 1 and kpi["critical"]["value"] == 1
    assert [x["id"] for x in p["kev"]] == ["CVE-2026-1000"]
    assert c.post("/api/v1/dash/visit").json()["since"] == p["since"]  # same visit (< 30 minutes later)
    seen = c.post("/api/v1/dash/visit/seen").json()
    assert seen["since"] >= NOW and all(not k["since"] for k in seen["kpis"])
    g = c.get("/api/v1/dash/pulse", params={"since": NOW - 3 * DAY}).json()
    assert {k["key"]: k["since"] for k in g["kpis"]}["cves"] == 1
    assert c.get("/api/v1/dash/pulse").status_code == 422
    from app.db import get_db
    with get_db() as db:
        v = json.loads(db.execute("SELECT value FROM sync_state WHERE key LIKE 'dash_visit:%'").fetchone()[0])
    assert set(v) == {"prev", "last"}


def test_detail_articles_from_article_cves_once_filled(seeded):
    from app.db import get_db
    with get_db() as db:
        aid = db.execute("SELECT id FROM articles LIMIT 1").fetchone()[0]
        db.execute("INSERT INTO article_cves (article_id, cve_id) VALUES (?, 'CVE-2026-1002')", (aid,))
    _reset_present()
    d = seeded.get("/api/v1/dash/cves/CVE-2026-1002").json()  # the article text names 1000, but the link table says 1002
    assert d["data"]["article_cves"] and d["article_total"] == 1 and d["articles"][0]["id"] == aid
    assert seeded.get("/api/v1/dash/cves/CVE-2026-1000").json()["article_total"] == 0


# ============================================================================ type-ahead filters and public exploits
def _reset_lookups():
    from app import cve_exploits, cve_lookup

    cve_lookup._cache.clear()
    cve_exploits._flag.update(at=float("-inf"), on=False)


def test_lookups_need_login_and_validate(client):
    for path in ("/api/v1/dash/cves/lookup/cwes", "/api/v1/dash/cves/lookup/vendors", "/api/v1/dash/cves/lookup/products"):
        assert client.get(path).status_code == 401, path


def test_cwe_vendor_product_lookups(seeded):
    c = seeded
    _reset_lookups()
    from app.db import get_db

    with get_db() as db:
        db.execute("INSERT OR REPLACE INTO cwe_entries (id, name, details) VALUES (79, 'Improper Neutralization of Input During Web Page Generation', ?)",
                   (json.dumps({"alternate_terms": [{"term": "Cross-site Scripting"}, {"term": "XSS"}]}),))
        db.execute("INSERT OR REPLACE INTO cwe_entries (id, name) VALUES (1333, 'Inefficient Regular Expression Complexity')")  # on no CVE
    cw = lambda q: c.get("/api/v1/dash/cves/lookup/cwes", params={"q": q}).json()["items"]  # noqa: E731
    assert cw("79")[0] == {"id": 79, "name": "Improper Neutralization of Input During Web Page Generation", "aka": "Cross-site Scripting", "n": 1}
    assert cw("CWE-79")[0]["id"] == 79 and cw("xss")[0]["id"] == 79 and cw("cross site")[0]["id"] == 79  # number, MITRE term, words
    assert cw("1333")[0] == {"id": 1333, "name": "Inefficient Regular Expression Complexity", "aka": "", "n": 0}  # every CWE, not only those in use
    assert cw("%_") == [] and cw("zzzz") == []
    assert c.get("/api/v1/dash/cves", params={"cwe": 79}).json()["total"] == 1
    v = c.get("/api/v1/dash/cves/lookup/vendors", params={"q": "tinet"}).json()["items"]  # any part of the name
    assert v == [{"key": "fortinet", "label": "Fortinet", "n": 2}]
    p = c.get("/api/v1/dash/cves/lookup/products", params={"q": "manager", "vendor": "fortinet"}).json()["items"]
    assert [x["key"] for x in p] == ["fortimanager"] and p[0]["vendor_label"] == "Fortinet"
    assert [x["key"] for x in c.get("/api/v1/dash/cves/lookup/products", params={"vendor": "fortinet"}).json()["items"]] == ["fortimanager", "fortios"] or \
        {x["key"] for x in c.get("/api/v1/dash/cves/lookup/products", params={"vendor": "fortinet"}).json()["items"]} == {"fortimanager", "fortios"}
    assert c.get("/api/v1/dash/cves/lookup/products", params={"q": "simatic"}).json()["items"][0]["vendor_key"] == "siemens"  # any vendor
    assert c.get("/api/v1/dash/cves", params={"vendor": "fortinet", "product": "fortios"}).json()["total"] == 1
    for bad in ({"q": "a" * 81}, {"q": "x\ny"}):
        assert c.get("/api/v1/dash/cves/lookup/cwes", params=bad).status_code == 422
    assert c.get("/api/v1/dash/cves/lookup/products", params={"vendor": "Forti Net"}).status_code == 422
    assert c.get("/api/v1/dash/cves/facets").json()["data"]["lookup"] is True


def test_public_exploits_once_the_table_lands(seeded):
    c = seeded
    _reset_lookups()
    r = c.get("/api/v1/dash/cves", params={"exploit": "any"}).json()
    assert r["total"] == 0 and r["ignored"] == [] and r["data"]["exploits"] is True  # the table is there, still empty
    assert c.get("/api/v1/dash/cves/CVE-2026-1000").json()["exploits"] == {"msf": [], "edb": [], "msf_total": 0, "edb_total": 0}
    from app.db import get_db

    with get_db() as db:
        db.executemany("INSERT INTO cve_exploits VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
            ("CVE-2026-1000", "msf", "exploit/linux/http/fortios_rce", "FortiOS <img src=x onerror=1> RCE", "exploit", "linux", 600, None, NOW - DAY,
             "https://www.rapid7.com/db/modules/exploit/linux/http/fortios_rce/", "javascript:alert(1)"),
            ("CVE-2026-1000", "msf", "auxiliary/scanner/http/fortios_check", "FortiOS check", "auxiliary", "", 300, None, NOW - DAY, "", ""),
            ("CVE-2026-1000", "edb", "51234", "FortiOS 7.2 - RCE", "remote", "hardware", None, 1, NOW - 2 * DAY, "https://www.exploit-db.com/exploits/51234", ""),
            ("CVE-2026-1001", "edb", "51235", "FortiManager XSS", "webapps", "php", None, 0, NOW, "https://www.exploit-db.com/exploits/51235", "")])
    _reset_lookups()
    ids = lambda **kw: {i["id"] for i in c.get("/api/v1/dash/cves", params=kw).json()["items"]}  # noqa: E731
    assert ids(exploit="any") == {"CVE-2026-1000", "CVE-2026-1001"} and ids(exploit="msf") == {"CVE-2026-1000"}
    assert ids(exploit="edb") == {"CVE-2026-1000", "CVE-2026-1001"} and ids(exploit="both") == {"CVE-2026-1000"}
    rows = {i["id"]: i["exploits"] for i in c.get("/api/v1/dash/cves").json()["items"]}
    assert rows["CVE-2026-1000"] == {"msf": 2, "msf_rank": "Excellent", "edb": 1, "edb_verified": 1}
    assert rows["CVE-2026-1002"] == {"msf": 0, "msf_rank": "", "edb": 0, "edb_verified": 0}
    x = c.get("/api/v1/dash/cves/CVE-2026-1000").json()["exploits"]
    assert x["msf_total"] == 2 and x["msf"][0]["rank"] == "Excellent" and x["msf"][0]["title"] == "FortiOS <img src=x onerror=1> RCE"  # text, as stored
    assert x["edb"][0] == {"ref": "51234", "title": "FortiOS 7.2 - RCE", "kind": "remote", "platform": "hardware", "published": NOW - 2 * DAY,
                           "url": "https://www.exploit-db.com/exploits/51234", "source_url": "", "verified": True}
    assert c.get("/api/v1/dash/cves", params={"exploit": "metasploit"}).status_code == 422
