"""🔬 Research: pivot (weaknesses, attack patterns, techniques, vendors), entity pages and CVE lists (/api/v1/research/*)."""

import json
import time

import pytest

from app import dash_views, research

NOW = int(time.time())
DAY = 86400


@pytest.fixture()
def rs(authed):
    from app.db import get_db

    dash_views._present_cache.update(flags=None, at=0.0, db=None)
    research._index.update(key=None, at=0.0, data=None)
    research._vendor_cache.clear()
    research._filter_cache.clear()
    research._vendor_ix.update(key=None, data=None)
    research._tree_cache.clear()
    with get_db() as db:
        cves = [  # id, published, severity, score, kev, epss, env_ot, status
            ("CVE-2026-0001", NOW - 5 * DAY, "CRITICAL", 9.8, 1, 0.97, 80, "Analyzed"),
            ("CVE-2026-0002", NOW - 50 * DAY, "HIGH", 8.1, 0, 0.30, 0, "Analyzed"),
            ("CVE-2026-0003", NOW - 400 * DAY, "MEDIUM", 5.0, 0, 0.002, 0, "Analyzed"),
            ("CVE-2026-0004", NOW - 3 * DAY, "HIGH", 7.5, 1, 0.12, 0, "Analyzed"),
            ("CVE-2026-0005", NOW - 3 * DAY, "UNSCORED", None, 0, None, 0, "Rejected"),
        ]
        for cid, pub, sev, score, kev, epss, ot, status in cves:
            db.execute("INSERT INTO cves (id, published, last_modified, status, description, score, cvss_version, severity, vector, kev, refs, fetched_at, epss, env_ot) "
                       "VALUES (?, ?, ?, ?, ?, ?, '3.1', ?, '', ?, '[]', ?, ?, ?)", (cid, pub, pub, status, f"Flaw {cid}", score, sev, kev, NOW, epss, ot))
        db.executemany("INSERT INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)",
                       [("CVE-2026-0001", 502), ("CVE-2026-0002", 502), ("CVE-2026-0003", 79), ("CVE-2026-0004", 89), ("CVE-2026-0004", 502),
                        ("CVE-2026-0005", 502)])
        db.executemany("INSERT OR REPLACE INTO cwe_entries (id, name) VALUES (?, ?)",
                       [(502, "Deserialization of Untrusted Data"), (79, "Cross-site Scripting"), (89, "SQL Injection")])
        db.executemany("INSERT INTO capec_patterns (id, name, abstraction, severity) VALUES (?, ?, ?, ?)",
                       [(586, "Object Injection", "Standard", "High"), (66, "SQL Injection", "Standard", "High")])
        db.executemany("INSERT INTO capec_cwes (capec_id, cwe_id) VALUES (?, ?)", [(586, 502), (66, 89), (66, 502)])
        db.execute("INSERT OR REPLACE INTO attack_techniques (id, name, tactics, domain, is_subtechnique) VALUES ('T1190', 'Exploit Public-Facing Application', '[\"Initial Access\"]', 'enterprise-attack', 0)")
        db.execute("INSERT OR REPLACE INTO attack_techniques (id, name, tactics, domain, is_subtechnique) VALUES ('T1059', 'Command and Scripting Interpreter', '[\"Execution\"]', 'enterprise-attack', 0)")
        db.execute("INSERT INTO capec_attack (capec_id, technique_id) VALUES (66, 'T1190')")
        db.execute("INSERT INTO cwe_attack (cwe_id, technique_id, capecs) VALUES (89, 'T1190', '[66]')")
        db.execute("INSERT INTO cve_attack_curated (cve_id, technique_id, source, mapping_type) VALUES ('CVE-2026-0001', 'T1190', 'ctid', 'exploitation_technique')")
        db.executemany("INSERT INTO cve_products (cve_id, vendor_key, product_key, vendor_label, product_label) VALUES (?, ?, ?, ?, ?)",
                       [("CVE-2026-0001", "acme", "gateway", "Acme", "Gateway"), ("CVE-2026-0002", "acme", "portal", "Acme", "Portal"),
                        ("CVE-2026-0004", "globex", "erp", "Globex", "ERP")])
    return authed


def _rows(c, **p):
    return {r["id"]: r for r in c.get("/api/v1/research/pivot", params=p).json()["items"]}


def test_research_requires_login(client):
    for path in ("/api/v1/research/status", "/api/v1/research/pivot", "/api/v1/research/cwe/79", "/api/v1/research/cwe/79/cves",
                 "/api/v1/research/capec/66", "/api/v1/research/technique/T1190", "/api/v1/research/vendor/acme/cves"):
        assert client.get(path).status_code == 401, path


def test_pivot_counts_and_filters(rs):
    c = rs
    cwe = _rows(c, kind="cwe")
    assert cwe[502]["cves"] == 3 and cwe[502]["kev"] == 2 and cwe[502]["epss_hi"] == 3 and cwe[502]["critical"] == 1  # the rejected CVE is left out
    assert cwe[502]["name"] == "Deserialization of Untrusted Data" and cwe[502]["capecs"] == 2
    assert list(_rows(c, kind="cwe"))[0] == 502  # most in KEV first
    assert set(_rows(c, kind="cwe", kev="true")) == {502, 89}
    assert _rows(c, kind="cwe", epss_min="0.5")[502]["cves"] == 1
    assert set(_rows(c, kind="cwe", env="ot")) == {502}
    assert set(_rows(c, kind="cwe", days=30)) == {502, 89}
    assert set(_rows(c, kind="cwe", q="injection")) == {89}
    cap = _rows(c, kind="capec")
    assert cap[66]["cves"] == 3 and cap[66]["kev"] == 2 and cap[66]["cwes"] == 2 and cap[66]["techniques"] == 1  # distinct CVEs across its weaknesses
    assert cap[586]["cves"] == 3
    tech = _rows(c, kind="technique")
    assert tech["T1190"]["curated"] == 1 and tech["T1190"]["derived"] == 1 and tech["T1190"]["cves"] == 2  # CVE-0001 curated, CVE-0004 via CWE-89
    ven = _rows(c, kind="vendor")
    assert ven["acme"]["cves"] == 2 and ven["acme"]["kev"] == 1 and ven["acme"]["products"] == 2 and ven["globex"]["kev"] == 1


def test_pivot_input_is_validated(rs):
    c = rs
    for bad in ({"kind": "actor"}, {"sort": "random"}, {"epss_min": "0.2"}, {"env": "space"}, {"days": 7}, {"limit": 500}, {"offset": -1}, {"q": "x" * 81}):
        assert c.get("/api/v1/research/pivot", params=bad).status_code == 422, bad
    assert c.get("/api/v1/research/pivot", params={"kind": "cwe", "q": "' OR 1=1 --"}).json()["total"] == 0
    for path in ("/api/v1/research/cwe/0", "/api/v1/research/cwe/abc", "/api/v1/research/capec/100000", "/api/v1/research/technique/T19O",
                 "/api/v1/research/technique/1190", "/api/v1/research/vendor/Acme%20Corp/cves", "/api/v1/research/cwe/79/cves?sort=random"):
        assert c.get(path).status_code == 422, path


def test_entity_pages(rs):
    c = rs
    p = c.get("/api/v1/research/cwe/502").json()
    assert p["label"] == "CWE-502" and p["stats"] == {"cves": 3, "kev": 2, "epss_hi": 3, "critical": 1}
    assert [x["id"] for x in p["capecs"]] == [66, 586] and p["techniques"] == [] and p["relations"] is None  # no hierarchy data yet
    assert c.get("/api/v1/research/capec/66").json()["relations"] is None
    assert {v["id"] for v in p["vendors"]} == {"acme", "globex"} and p["actors"] is None
    assert c.get("/api/v1/research/cwe/502", params={"kev": "true"}).json()["stats"]["cves"] == 2
    assert c.get("/api/v1/research/cwe/89").json()["techniques"][0] == {"id": "T1190", "name": "Exploit Public-Facing Application", "domain": "enterprise-attack",
                                                                       "capecs": [66], "confidence": "derived"}
    cap = c.get("/api/v1/research/capec/66").json()
    assert cap["name"] == "SQL Injection" and [w["id"] for w in cap["cwes"]] == [502, 89] and [t["id"] for t in cap["techniques"]] == ["T1190"]
    t = c.get("/api/v1/research/technique/T1190").json()
    assert t["stats"]["curated"] == 1 and t["stats"]["derived"] == 1 and [w["id"] for w in t["cwes"]] == [89] and t["capecs"][0]["id"] == 66
    assert c.get("/api/v1/research/cwe/12345").status_code == 404
    assert c.get("/api/v1/research/capec/12345").status_code == 404
    assert c.get("/api/v1/research/technique/T9999").status_code == 404


def test_cve_lists_sort_kev_then_epss_and_label_links(rs):
    c = rs
    r = c.get("/api/v1/research/cwe/502/cves").json()
    assert [x["id"] for x in r["items"]] == ["CVE-2026-0001", "CVE-2026-0004", "CVE-2026-0002"] and r["total"] == 3  # KEV first, then EPSS
    assert [x["id"] for x in c.get("/api/v1/research/cwe/502/cves", params={"sort": "newest"}).json()["items"]][0] in ("CVE-2026-0004",)
    t = {x["id"]: x["via"] for x in c.get("/api/v1/research/technique/T1190/cves").json()["items"]}
    assert t == {"CVE-2026-0001": "curated", "CVE-2026-0004": "derived"}
    cap = c.get("/api/v1/research/capec/66/cves").json()
    assert cap["total"] == 3 and {x["via"] for x in cap["items"]} <= {"CWE-89", "CWE-502"}
    v = c.get("/api/v1/research/vendor/acme/cves", params={"kev": "true"}).json()
    assert [x["id"] for x in v["items"]] == ["CVE-2026-0001"] and v["items"][0]["via"] == "Gateway"
    page2 = c.get("/api/v1/research/cwe/502/cves", params={"limit": 1, "offset": 1}).json()
    assert [x["id"] for x in page2["items"]] == ["CVE-2026-0004"]


def test_hierarchy_and_actors_once_they_land(rs):
    from app.db import get_db

    c = rs
    with get_db() as db:
        db.execute("INSERT OR REPLACE INTO cwe_entries (id, name) VALUES (913, 'Improper Control of Dynamically-Managed Code Resources')")
        db.execute("INSERT OR REPLACE INTO cwe_entries (id, name) VALUES (20, 'Improper Input Validation')")
        db.executemany("INSERT INTO cwe_relations (cwe_id, parent_id, nature, view_id, ordinal) VALUES (?, ?, ?, ?, ?)",
                       [(502, 913, "ChildOf", 1000, "Primary"), (502, 20, "CanPrecede", 1000, ""), (502, 913, "ChildOf", 1003, ""),
                        (913, 1003, "MemberOf", 1003, "")])
        db.executemany("INSERT INTO capec_relations (capec_id, related_id, nature) VALUES (?, ?, ?)", [(586, 66, "ChildOf"), (586, 66, "PeerOf")])
        wid = db.execute("SELECT id FROM watchlists LIMIT 1").fetchone()[0]
        eid = db.execute("INSERT INTO entities (watchlist_id, name, aliases) VALUES (?, 'TestActor', '[]')", (wid,)).lastrowid
        db.execute("INSERT INTO cve_actors (cve_id, actor_id, source, confidence) VALUES ('CVE-2026-0001', ?, 'kev', 'stated')", (eid,))
    dash_views._present_cache.update(flags=None, at=0.0, db=None)
    p = c.get("/api/v1/research/cwe/502").json()
    rel = p["relations"]
    assert [(x["id"], x["ordinal"]) for x in rel["parents"]] == [(913, "Primary")] and rel["children"] == []
    assert [x["id"] for x in rel["nvd"]] == [913] and [(x["id"], x["nature"]) for x in rel["related"]] == [(20, "CanPrecede")]
    top = c.get("/api/v1/research/cwe/913").json()["relations"]
    assert [x["id"] for x in top["children"]] == [502] and top["nvd"] == []  # MemberOf 1003 (the view itself) is not shown
    cap = c.get("/api/v1/research/capec/586").json()["relations"]
    assert [x["id"] for x in cap["parents"]] == [66] and [x["nature"] for x in cap["related"]] == ["PeerOf"]
    assert [x["id"] for x in c.get("/api/v1/research/capec/66").json()["relations"]["children"]] == [586]
    assert p["actors"][0]["name"] == "TestActor" and p["actors"][0]["cves"] == 1
    assert c.get("/api/v1/research/status").json()["ok"] is True


def test_filtered_vendors_and_caches(rs):
    """Vendor counts come from the in-memory vendor index under any filter; filter sets are cached per filter."""
    c = rs
    ven = _rows(c, kind="vendor", kev="true")
    assert set(ven) == {"acme", "globex"} and ven["acme"]["cves"] == 1 and ven["acme"]["products"] == 2  # products: all of the vendor's
    assert set(_rows(c, kind="vendor", days=30)) == {"acme", "globex"}
    assert set(_rows(c, kind="vendor", epss_min="0.5")) == {"acme"}
    assert (True, 0.0, "", 0) in research._filter_cache and research._vendor_ix["data"] is not None


def test_index_is_served_stale_while_it_rebuilds(rs):
    """Once built, a changed CVE table doesn't make a request wait: the old index answers, a thread builds the new one."""
    from app.db import get_db

    c = rs
    assert _rows(c, kind="cwe")[502]["cves"] == 3
    with get_db() as db:
        db.execute("INSERT INTO cves (id, published, last_modified, status, description, score, cvss_version, severity, vector, kev, refs, fetched_at) "
                   "VALUES ('CVE-2026-0009', ?, ?, 'Analyzed', 'x', 9.0, '3.1', 'CRITICAL', '', 0, '[]', ?)", (NOW, NOW, NOW + 5))
        db.execute("INSERT INTO cve_cwes (cve_id, cwe_id) VALUES ('CVE-2026-0009', 502)")
    research._index["at"] = float("-inf")  # older than the TTL, even right after a boot (monotonic starts near 0)
    assert _rows(c, kind="cwe")[502]["cves"] == 3  # the old index, at once
    for _ in range(100):  # the background rebuild swaps the new one in
        if not research._warming.is_set():
            break
        time.sleep(0.05)
    assert _rows(c, kind="cwe")[502]["cves"] == 4


def test_status_warms_the_index_in_the_background(rs):
    c = rs
    research._index.update(key=None, at=0.0, data=None)
    assert c.get("/api/v1/research/status").status_code == 200
    for _ in range(100):
        if research._index["data"] is not None and not research._warming.is_set():
            break
        time.sleep(0.05)
    assert research._index["data"] is not None and research._vendor_cache  # index and the unfiltered vendor list are ready
    assert research.start_warm() is False  # already warm: no second thread


def _actor(db, slug, name):
    row = db.execute("SELECT id FROM watchlists WHERE slug = ?", (slug,)).fetchone()
    wid = row[0] if row else db.execute("INSERT INTO watchlists (name, slug) VALUES (?, ?)", (slug, slug)).lastrowid
    return db.execute("INSERT INTO entities (watchlist_id, name, aliases) VALUES (?, ?, '[]')", (wid, name)).lastrowid


def _catalogue(db):
    """CWE / CAPEC fields as their sites publish them, plus entries without CVEs and a Deprecated one."""
    db.executemany("UPDATE cwe_entries SET abstraction = ?, status = ?, description = ? WHERE id = ?",
                   [("Base", "Draft", "Deserializes untrusted data", 502), ("Base", "Stable", "Neutralizes web page input badly", 79),
                    ("Base", "Stable", "Builds SQL from input", 89)])
    db.executemany("INSERT OR REPLACE INTO cwe_entries (id, name, kind, abstraction, status, description) VALUES (?, ?, 'weakness', ?, ?, ?)",
                   [(664, "Improper Control of a Resource Through its Lifetime", "Pillar", "Draft", "Pillar"),
                    (913, "Improper Control of Dynamically-Managed Code Resources", "Class", "Incomplete", "Class"),
                    (790, "Improper Filtering of Special Elements", "Class", "Draft", "Filtering"),
                    (777, "Old Entry", "Base", "Deprecated", "Gone")])
    db.executemany("INSERT INTO cwe_relations (cwe_id, parent_id, nature, view_id, ordinal) VALUES (?, ?, ?, ?, ?)",
                   [(913, 664, "ChildOf", 1000, "Primary"), (502, 913, "ChildOf", 1000, "Primary"), (777, 913, "ChildOf", 1000, ""),
                    (502, 913, "ChildOf", 1003, "")])
    db.executemany("UPDATE capec_patterns SET abstraction = ?, likelihood = ?, severity = ?, status = 'Draft' WHERE id = ?",
                   [("Meta", "High", "High", 66), ("Standard", "Medium", "Very High", 586)])
    db.execute("INSERT INTO capec_relations (capec_id, related_id, nature) VALUES (586, 66, 'ChildOf')")


def test_catalogue_filters_and_search_like_the_sites(rs):
    from app.db import get_db

    c = rs
    with get_db() as db:
        _catalogue(db)
    d = c.get("/api/v1/research/pivot", params={"kind": "cwe"}).json()
    assert d["filters"]["all"] is False and {r["id"]: r["abstraction"] for r in d["items"]} == {502: "Base", 79: "Base", 89: "Base"}
    rows = {r["id"]: r for r in c.get("/api/v1/research/pivot", params={"kind": "cwe", "all": "true", "limit": 100}).json()["items"]}
    assert set(rows) == {502, 79, 89, 664, 913, 790, 777} and rows[777]["status"] == "Deprecated"  # the whole catalogue, Deprecated listed (tagged)
    assert set(_rows(c, kind="cwe", status="Deprecated", all="true")) == {777}
    assert set(_rows(c, kind="cwe", abstraction="Class", all="true")) == {913, 790} and not _rows(c, kind="cwe", abstraction="Class")
    assert set(_rows(c, kind="cwe", nvd="true")) == {502}  # in CWE-1003, the view NVD maps CVEs to
    assert set(_rows(c, kind="cwe", q="79", all="true")) == {79} and set(_rows(c, kind="cwe", q="CWE-79", all="true")) == {79}  # not CWE-790
    assert set(_rows(c, kind="cwe", q="untrusted data")) == {502}  # words of the description
    with get_db() as db:  # Alternate Terms (from the details MITRE publishes) are searched too
        db.execute("UPDATE cwe_entries SET details = ? WHERE id = 79", (json.dumps({"alternate_terms": [{"term": "XSS", "description": "Cross-site"}]}),))
    assert set(_rows(c, kind="cwe", q="xss")) == {79}
    cap = _rows(c, kind="capec")
    assert cap[66]["abstraction"] == "Meta" and cap[66]["likelihood"] == "High" and cap[586]["severity"] == "Very High"
    assert set(_rows(c, kind="capec", likelihood="High")) == {66} and set(_rows(c, kind="capec", severity="Very High")) == {586}
    assert set(_rows(c, kind="capec", q="66")) == {66}
    for bad in ({"abstraction": "Foo"}, {"status": "Gone"}, {"likelihood": "Extreme"}, {"severity": "Huge"}, {"all": "maybe"}):
        assert c.get("/api/v1/research/pivot", params={"kind": "cwe", **bad}).status_code == 422, bad


def test_tree_follows_childof_and_rolls_counts_up(rs):
    from app.db import get_db

    c = rs
    with get_db() as db:
        _catalogue(db)
        zeta = _actor(db, "threat-actors", "Zeta Spider")
        db.execute("INSERT INTO cve_actors (cve_id, actor_id, source, confidence) VALUES ('CVE-2026-0001', ?, 'kev', 'stated')", (zeta,))

    def level(**p):
        r = c.get("/api/v1/research/tree", params=p)
        assert r.status_code == 200, r.text
        return {n["id"]: n for n in r.json()["items"]}

    roots = level(kind="cwe", parent=0)
    assert 664 in roots and not {502, 913, 777} & set(roots)  # weaknesses without a ChildOf parent in CWE-1000
    top = roots[664]
    assert top["cves"] == 3 and top["kev"] == 2 and top["own"]["cves"] == 0 and top["children"] == 1 and top["below"] == 2 and top["actors"] == 1
    mid = level(kind="cwe", parent=664)
    assert list(mid) == [913] and mid[913]["children"] == 1  # ParentOf counts what opens: the Deprecated child is not counted
    kids = level(kind="cwe", parent=913)
    assert list(kids) == [502] and kids[502]["children"] == 0 and kids[502]["parents"] == 1  # the Deprecated child is left out
    assert level(kind="cwe", parent=664, kev="true")[913]["cves"] == 2  # filters apply to the rolled-up counts
    assert set(level(kind="capec", parent=0)) == {66} and list(level(kind="capec", parent=66)) == [586]
    assert c.get("/api/v1/research/tree", params={"kind": "capec", "parent": 0}).json()["view"] == "CAPEC ChildOf hierarchy"
    for bad in ({"kind": "technique"}, {"kind": "cwe", "parent": -1}, {"kind": "cwe", "parent": 100000}, {"kind": "cwe", "sort": "random"}):
        assert c.get("/api/v1/research/tree", params=bad).status_code == 422, bad


def test_tree_requires_login(client):
    assert client.get("/api/v1/research/tree", params={"kind": "cwe"}).status_code == 401


def test_actors_split_exploiting_from_named_alongside(rs):
    """Pages, pivot and tree count actors the same way: one actor however many lists name it; exploiting = curated /
    stated links; the rest only named alongside; rejected CVEs and filtered-out CVEs left out."""
    from app.db import get_db

    c = rs
    with get_db() as db:
        zeta = _actor(db, "threat-actors", "Zeta Spider")
        zeta2 = _actor(db, "ransomware-groups", "Zeta Spider")  # the same actor in another list
        panda = _actor(db, "threat-actors", "Quiet Panda")
        db.executemany("INSERT INTO cve_actors (cve_id, actor_id, source, confidence) VALUES (?, ?, ?, ?)",
                       [("CVE-2026-0001", zeta, "kev", "stated"), ("CVE-2026-0002", zeta2, "article", "stated"),
                        ("CVE-2026-0004", panda, "article", "co-mention"), ("CVE-2026-0005", panda, "article", "stated")])  # 0005 is rejected
    rows = c.get("/api/v1/research/cwe/502").json()["actors"]
    assert [(a["id"], a["name"], a["exploits"], a["exploited"], a["cves"]) for a in rows] == [
        (zeta, "Zeta Spider", True, 2, 2), (panda, "Quiet Panda", False, 0, 1)]
    assert _rows(c, kind="cwe")[502]["actors"] == 1
    kev = c.get("/api/v1/research/cwe/502", params={"kev": "true"}).json()["actors"]
    assert [(a["name"], a["exploited"]) for a in kev] == [("Zeta Spider", 1), ("Quiet Panda", 0)]
    hot = c.get("/api/v1/research/cwe/502", params={"epss_min": "0.5"}).json()["actors"]
    assert [a["name"] for a in hot] == ["Zeta Spider"] and _rows(c, kind="cwe", epss_min="0.5")[502]["actors"] == 1
    cap = c.get("/api/v1/research/capec/66").json()["actors"]
    assert [a["name"] for a in cap if a["exploits"]] == ["Zeta Spider"]


def _d3fend(db):
    db.executemany("INSERT INTO d3fend_tactics (id, name, ordinal, description) VALUES (?, ?, ?, '')",
                   [("d3f:Detect", "Detect", 1), ("d3f:Model", "Model", -1), ("d3f:Harden", "Harden", 0)])
    db.executemany("INSERT INTO d3fend_techniques (id, d3fend_id, name, tactic_id, parent_id, definition, url) VALUES (?, ?, ?, ?, ?, ?, '')",
                   [("d3f:FileAnalysis", "D3-FA", "File Analysis", "d3f:Detect", None, "Analyzing files."),
                    ("d3f:FileHashing", "D3-FH", "File Hashing", "d3f:Detect", "d3f:FileAnalysis", "Employing file hash comparisons."),
                    ("d3f:ApplicationHardening", "D3-AH", "Application Hardening", "d3f:Harden", None, "Hardening applications."),
                    ("d3f:AssetInventory", "D3-AI", "Asset Inventory", "d3f:Model", None, "")])
    db.executemany("INSERT INTO d3fend_attack_map (defensive_id, attack_id, framework, def_artifact_id, off_artifact_id, def_relation, off_relation) "
                   "VALUES (?, ?, ?, 'd3f:File', 'd3f:File', 'analyzes', 'accesses')",
                   [("d3f:FileHashing", "T1190", "enterprise"), ("d3f:FileHashing", "T1059", "enterprise"), ("d3f:FileHashing", "T0866", "ics"),
                    ("d3f:FileHashing", "T9999", "enterprise"), ("d3f:ApplicationHardening", "T1190", "enterprise")])
    db.executemany("INSERT INTO d3fend_offensive (attack_id, framework, name) VALUES (?, ?, ?)",
                   [("T1190", "enterprise", "Exploit Public-Facing Application"), ("T0866", "ics", "Exploitation of Remote Services - ATTACK ICS"),
                    ("T9999", "enterprise", "Retired Technique")])
    db.execute("INSERT OR REPLACE INTO sync_state (key, value) VALUES ('d3fend_version', '1.6.0')")


def test_d3fend_requires_login(client):
    for path in ("/api/v1/research/d3fend", "/api/v1/research/d3fend/D3-FH", "/api/v1/research/d3fend/D3-FH/cves"):
        assert client.get(path).status_code == 401, path


def test_d3fend_matrix_pages_and_countermeasures(rs):
    from app import research_d3fend
    from app.db import get_db

    c = rs
    research_d3fend._cache.update(key=None, data=None)
    assert c.get("/api/v1/research/status").json()["d3fend"] is False
    assert c.get("/api/v1/research/d3fend").status_code == 404  # no data yet: the view stays hidden
    assert c.get("/api/v1/research/technique/T1190").json()["d3fend"] is None
    with get_db() as db:
        _d3fend(db)
    assert c.get("/api/v1/research/status").json()["d3fend"] is True

    m = c.get("/api/v1/research/d3fend").json()
    assert [t["name"] for t in m["tactics"]] == ["Model", "Harden", "Detect"] and m["total"] == 4 and m["version"] == "1.6.0"
    detect = m["tactics"][2]
    assert detect["count"] == 2 and [i["key"] for i in detect["items"]] == ["D3-FA"]  # File Hashing sits under File Analysis
    fh = detect["items"][0]["children"][0]
    assert fh["key"] == "D3-FH" and fh["counters"] == 3 and fh["by"] == {"enterprise": 3, "ics": 1}
    ent = {f["id"]: f for f in m["frameworks"]}
    assert ent["enterprise"]["countered"] == 3 and ent["enterprise"]["defensive"] == 2 and ent["ics"]["countered"] == 1
    assert c.get("/api/v1/research/d3fend", params={"framework": "ics"}).json()["tactics"][2]["items"][0]["children"][0]["counters"] == 1

    p = c.get("/api/v1/research/d3fend/D3-FH").json()
    assert p["name"] == "File Hashing" and p["tactic"]["name"] == "Detect" and [t["key"] for t in p["trail"]] == ["D3-FA"]
    fws = {f["id"]: f for f in p["frameworks"]}
    items = {i["id"]: i for i in fws["enterprise"]["items"]}
    assert items["T1190"]["known"] and not items["T9999"]["known"] and items["T1190"]["via"] == ["accesses d3f:File"]
    assert fws["ics"]["items"][0]["name"] == "Exploitation of Remote Services"  # the framework suffix is dropped
    assert p["artifacts"] == [{"relation": "analyzes", "id": "d3f:File", "name": "File"}]
    assert p["stats"]["cves"] == 2 and p["stats"]["kev"] == 2  # CVE-0001 curated for T1190, CVE-0004 through CWE-89 → T1190
    assert c.get("/api/v1/research/d3fend/FileHashing").json()["key"] == "D3-FH"  # the d3f: name works too
    cv = c.get("/api/v1/research/d3fend/D3-FH/cves").json()
    assert {r["id"] for r in cv["items"]} == {"CVE-2026-0001", "CVE-2026-0004"}

    cm = c.get("/api/v1/research/technique/T1190").json()["d3fend"]
    assert cm["total"] == 2 and cm["countered"] == 1 and [t["name"] for t in cm["tactics"]] == ["Harden", "Detect"]

    for bad in ("/api/v1/research/d3fend/D3-NOPE", "/api/v1/research/d3fend/D3-NOPE/cves"):
        assert c.get(bad).status_code == 404, bad
    for bad in ({"framework": "space"}, {"group": "APT28"}):
        assert c.get("/api/v1/research/d3fend", params=bad).status_code == 422, bad
    assert c.get("/api/v1/research/d3fend/'%20OR%201=1").status_code in (404, 422)


def test_cwe_top_lists_and_views(rs):
    """Every CWE view with members is a filter; Top lists come first; rows say which CWE Top 25 years they are in."""
    from app.db import get_db

    c = rs
    with get_db() as db:
        db.executemany("INSERT OR REPLACE INTO cwe_entries (id, name, kind) VALUES (?, ?, 'view')",
                       [(1435, "Weaknesses in the 2025 CWE Top 25 Most Dangerous Software Weaknesses"),
                        (1430, "Weaknesses in the 2024 CWE Top 25 Most Dangerous Software Weaknesses"),
                        (1344, "Weaknesses in OWASP Top Ten (2021)"), (1154, "Weaknesses Addressed by the SEI CERT C Coding Standard")])
        db.execute("INSERT OR REPLACE INTO cwe_entries (id, name, kind) VALUES (1347, 'OWASP Top Ten 2021 Category A03:2021 - Injection', 'category')")
        db.executemany("INSERT INTO cwe_relations (cwe_id, parent_id, nature, view_id, ordinal) VALUES (?, ?, 'MemberOf', ?, '')",
                       [(502, 1435, 1435), (79, 1435, 1435), (79, 1430, 1430), (89, 1430, 1430),
                        (89, 1347, 1344), (79, 1347, 1344), (89, 1154, 1154)])
    d = c.get("/api/v1/research/pivot", params={"kind": "cwe"}).json()
    views = {v["id"]: v for v in d["views"]}
    assert views["top25"]["view_id"] == 1435 and views["1430"]["group"] == "Top lists" and views["1344"]["group"] == "Top lists"
    assert views["1154"]["group"] == "External mappings" and views["1344"]["categorised"] and not views["top25"]["categorised"]
    assert [v["id"] for v in d["views"]][:3] == ["top25", "1430", "1344"]  # newest Top 25 first
    rows = {r["id"]: r for r in d["items"]}
    assert rows[79]["top25"] == 2025 and rows[79]["top25_years"] == [2025, 2024]
    assert rows[89]["top25"] == 0 and rows[89]["top25_years"] == [2024]
    assert set(_rows(c, kind="cwe", view="top25")) == {502, 79}
    assert set(_rows(c, kind="cwe", view="1430")) == {79, 89}
    owasp = c.get("/api/v1/research/pivot", params={"kind": "cwe", "view": "1344"}).json()
    assert owasp["categories"] == [{"id": 1347, "name": "OWASP Top Ten 2021 Category A03:2021 - Injection", "n": 2}]
    assert set(_rows(c, kind="cwe", view="1344", category=1347)) == {79, 89}
    assert _rows(c, kind="cwe", view="9999") == {}  # a view with no members here lists nothing
    for bad in ("top", "123456", "1435;", "abc"):
        assert c.get("/api/v1/research/pivot", params={"kind": "cwe", "view": bad}).status_code == 422, bad


def test_attack_rows_show_tactics_and_subtechniques(rs):
    from app.db import get_db

    c = rs
    with get_db() as db:
        db.executemany("INSERT OR REPLACE INTO attack_techniques (id, name, tactics, domain, is_subtechnique) VALUES (?, ?, ?, 'enterprise-attack', 1)",
                       [("T1059.001", "PowerShell", '["Execution"]'), ("T1059.004", "Unix Shell", '["Execution"]')])
        db.execute("INSERT INTO cve_attack_curated (cve_id, technique_id, source, mapping_type) VALUES ('CVE-2026-0002', 'T1059.004', 'ctid', 'exploitation_technique')")
        db.execute("INSERT INTO cve_attack_curated (cve_id, technique_id, source, mapping_type) VALUES ('CVE-2026-0002', 'T1059', 'ctid', 'exploitation_technique')")
    rows = {r["id"]: r for r in c.get("/api/v1/research/pivot", params={"kind": "technique"}).json()["items"]}
    assert rows["T1190"]["tactics"] == ["Initial Access"] and rows["T1190"]["sub_count"] == 0 and rows["T1190"]["subs"] == []
    t = rows["T1059"]
    assert t["tactics"] == ["Execution"] and t["sub_count"] == 2 and [s["id"] for s in t["subs"]] == ["T1059.001", "T1059.004"]
    assert t["subs"][1]["cves"] == 1 and t["subs"][0]["cves"] == 0
    sub = rows["T1059.004"]
    assert sub["parent"] == "T1059" and sub["parent_name"] == "Command and Scripting Interpreter"
    p = c.get("/api/v1/research/technique/T1059").json()
    assert [s["id"] for s in p["subtechniques"]] == ["T1059.001", "T1059.004"] and p["parent"] is None
    s = c.get("/api/v1/research/technique/T1059.004").json()
    assert s["parent"] == "T1059" and s["parent_name"] == "Command and Scripting Interpreter" and s["subtechniques"] == []


def test_kev_only_cve_list(rs):
    c = rs
    all_ = c.get("/api/v1/research/cwe/502/cves").json()
    kev = c.get("/api/v1/research/cwe/502/cves", params={"kev": "true"}).json()
    assert all_["total"] == 3 and kev["total"] == 2 and all(r["kev"] for r in kev["items"])


def test_cvss_v3_v4_on_rows_and_cves(rs):
    """Rows carry the average CVSS v3 / v4 of their CVEs; each CVE its v3 and v4 score (NVD, else CNA, else ADP)."""
    from app.db import get_db

    c = rs
    with get_db() as db:
        db.executemany("INSERT INTO cve_scores (cve_id, source, provider, version, score, severity, vector) VALUES (?, ?, ?, ?, ?, ?, '')",
                       [("CVE-2026-0001", "nvd", "nvd@nist.gov", "3.1", 9.8, "CRITICAL"), ("CVE-2026-0001", "cna", "Acme", "3.1", 7.0, "HIGH"),
                        ("CVE-2026-0001", "cna", "Acme", "4.0", 9.3, "CRITICAL"), ("CVE-2026-0002", "adp", "CISA-ADP", "3.1", 8.2, "HIGH"),
                        ("CVE-2026-0002", "nvd", "nvd@nist.gov", "2.0", 5.0, "MEDIUM")])
    row = _rows(c, kind="cwe")[502]
    assert row["cvss3"] == 9.0 and row["cvss3_n"] == 2 and row["cvss4"] == 9.3 and row["cvss4_n"] == 1  # (9.8 + 8.2) / 2
    assert _rows(c, kind="cwe")[79]["cvss3"] is None
    items = {r["id"]: r for r in c.get("/api/v1/research/cwe/502/cves").json()["items"]}
    assert items["CVE-2026-0001"]["cvss3"] == 9.8 and items["CVE-2026-0001"]["cvss3_sev"] == "CRITICAL" and items["CVE-2026-0001"]["cvss4"] == 9.3
    assert items["CVE-2026-0002"]["cvss3"] == 8.2 and items["CVE-2026-0002"]["cvss4"] is None
    assert items["CVE-2026-0004"]["cvss3"] is None


def test_cve_explorer_sends_cvss_v3_and_v4(rs):
    """The 🔎 CVEs search gives each CVE its CVSS v3 and v4 score apart, for the explorer's columns."""
    from app.db import get_db

    with get_db() as db:
        db.executemany("INSERT INTO cve_scores (cve_id, source, provider, version, score, severity, vector) VALUES (?, ?, ?, ?, ?, ?, '')",
                       [("CVE-2026-0001", "nvd", "nvd@nist.gov", "3.1", 9.8, "CRITICAL"), ("CVE-2026-0001", "cna", "Acme", "4.0", 9.3, "CRITICAL")])
    items = {r["id"]: r for r in rs.get("/api/v1/dash/cves", params={"limit": 100}).json()["items"]}
    assert items["CVE-2026-0001"]["cvss3"] == 9.8 and items["CVE-2026-0001"]["cvss4"] == 9.3 and items["CVE-2026-0001"]["cvss4_sev"] == "CRITICAL"
    assert items["CVE-2026-0002"]["cvss3"] is None and items["CVE-2026-0002"]["cvss4"] is None


def test_attack_path_tactic_technique_subtechniques(rs):
    """Technique pages (Research, the ATT&CK drawer) carry Tactic › Technique › Sub-techniques, as attack.mitre.org shows it."""
    from app.db import get_db

    c = rs
    with get_db() as db:
        db.execute("INSERT OR REPLACE INTO attack_tactics (id, name, domain, position, url) VALUES ('TA0002', 'Execution', 'enterprise-attack', 3, 'https://attack.mitre.org/tactics/TA0002')")
        db.executemany("INSERT OR REPLACE INTO attack_techniques (id, name, tactics, domain, is_subtechnique) VALUES (?, ?, ?, 'enterprise-attack', 1)",
                       [("T1059.001", "PowerShell", '["Execution"]'), ("T1059.004", "Unix Shell", '["Execution"]')])
    p = c.get("/api/v1/research/technique/T1059").json()["path"]
    assert [t["id"] for t in p["tactics"]] == ["TA0002"] and p["tactics"][0]["name"] == "Execution"
    assert p["technique"]["id"] == "T1059" and p["current"] == "T1059" and p["is_sub"] is False
    assert [s["id"] for s in p["subtechniques"]] == ["T1059.001", "T1059.004"]
    s = c.get("/api/v1/research/technique/T1059.004").json()["path"]
    assert s["is_sub"] is True and s["current"] == "T1059.004" and s["technique"]["name"] == "Command and Scripting Interpreter"
    assert [x["id"] for x in s["subtechniques"]] == ["T1059.001", "T1059.004"]  # its siblings, itself highlighted in the page
    assert c.get("/api/v1/dash/techniques/T1059.001").json()["path"]["technique"]["id"] == "T1059"


# ============================================================================ 📦 GitHub Advisory Database
def _ghsa_seed():
    from app import research_ghsa
    from app.db import get_db

    research_ghsa._facet_cache.clear()
    research_ghsa._pkg_cache.clear()
    research_ghsa._key_memo.update(at=0.0, key=None)
    with get_db() as db:
        rows = [  # id, cve, type, severity, summary, cvss3, published, withdrawn
            ("GHSA-2222-3333-4444", "CVE-2026-0001", "reviewed", "critical", "Deserialization in log4z", 9.8, NOW - 2 * DAY, None),
            ("GHSA-5555-6666-7777", "CVE-2026-0002", "reviewed", "medium", "Regex DoS in left-pad <script>", 5.3, NOW - 9 * DAY, None),
            ("GHSA-8888-9999-cccc", None, "reviewed", "low", "Info leak in tinylib", None, NOW - 20 * DAY, None),
            ("GHSA-ffff-gggg-hhhh", "CVE-2026-0003", "reviewed", "high", "Withdrawn duplicate", 7.0, NOW - 30 * DAY, NOW - DAY),
            ("GHSA-jjjj-mmmm-pppp", None, "malware", "critical", "Malicious code in evil-pkg (npm)", None, NOW - DAY, None),
        ]
        for gid, cve, typ, sev, summ, c3, pub, wd in rows:
            db.execute("INSERT INTO ghsa_advisories (id, cve_id, type, severity, summary, description, cvss3_score, published, updated, withdrawn, url, refs, credits, ecosystems) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')", (gid, cve, typ, sev, summ, "## Impact\nBad.\n```\ncode()\n```", c3, pub, pub, wd,
                                                                            f"https://github.com/advisories/{gid}", json.dumps(["https://example.org/fix"]), json.dumps([{"login": "alice", "type": "finder"}])))
        db.executemany("INSERT INTO ghsa_packages (ghsa_id, ecosystem, name, vulnerable_range, first_patched) VALUES (?, ?, ?, ?, ?)", [
            ("GHSA-2222-3333-4444", "maven", "org.example:log4z", "< 2.17.0", "2.17.0"),
            ("GHSA-2222-3333-4444", "maven", "org.example:log4z", ">= 3.0.0, < 3.0.2", ""),
            ("GHSA-5555-6666-7777", "npm", "left-pad", "<= 1.3.0", "1.3.1"),
            ("GHSA-8888-9999-cccc", "pip", "tinylib", "< 0.4", "0.4"),
            ("GHSA-ffff-gggg-hhhh", "npm", "left-pad", "< 1.0", "1.0"),
            ("GHSA-jjjj-mmmm-pppp", "npm", "evil-pkg", ">= 0", "")])
        db.executemany("INSERT INTO ghsa_cwes (ghsa_id, cwe_id) VALUES (?, ?)", [("GHSA-2222-3333-4444", 502), ("GHSA-5555-6666-7777", 1333)])


def test_ghsa_requires_login(client):
    for path in ("/api/v1/research/ghsa", "/api/v1/research/ghsa/facets", "/api/v1/research/ghsa/packages",
                 "/api/v1/research/ghsa/package?ecosystem=npm&name=x", "/api/v1/research/ghsa/GHSA-2222-3333-4444"):
        assert client.get(path).status_code == 401, path


def test_ghsa_tracker_correlates_cves(rs):
    _ghsa_seed()
    r = rs.get("/api/v1/research/ghsa").json()
    assert [i["id"] for i in r["items"]] == ["GHSA-2222-3333-4444", "GHSA-5555-6666-7777", "GHSA-8888-9999-cccc"]  # newest first, withdrawn hidden
    top = r["items"][0]
    assert top["cve"]["kev"] is True and top["cve"]["epss"] == 0.97 and len(top["packages"]) == 2  # the CVE as we hold it
    assert r["items"][2]["cve"] is None and r["items"][2]["cve_id"] is None
    assert [i["id"] for i in rs.get("/api/v1/research/ghsa", params={"kev": "true"}).json()["items"]] == ["GHSA-2222-3333-4444"]
    assert rs.get("/api/v1/research/ghsa", params={"withdrawn": "true"}).json()["total"] == 4
    assert rs.get("/api/v1/research/ghsa", params={"ecosystem": "npm"}).json()["total"] == 1
    assert rs.get("/api/v1/research/ghsa", params={"q": "CVE-2026-0002"}).json()["items"][0]["id"] == "GHSA-5555-6666-7777"
    assert rs.get("/api/v1/research/ghsa", params={"q": "ghsa-2222-3333-4444"}).json()["total"] == 1  # an ID in any case
    assert rs.get("/api/v1/research/ghsa", params={"q": "left-pad"}).json()["total"] == 1  # a package name
    assert rs.get("/api/v1/research/ghsa", params={"q": "100%_"}).json()["total"] == 0  # LIKE wildcards are literal
    assert rs.get("/api/v1/research/ghsa", params={"since": NOW - 5 * DAY}).json()["total"] == 1  # new since the last visit
    assert rs.get("/api/v1/research/ghsa", params={"sort": "epss"}).json()["items"][0]["id"] == "GHSA-2222-3333-4444"
    mal = rs.get("/api/v1/research/ghsa", params={"type": "malware"}).json()
    assert [i["id"] for i in mal["items"]] == ["GHSA-jjjj-mmmm-pppp"] and mal["items"][0]["packages"][0]["name"] == "evil-pkg"
    f = rs.get("/api/v1/research/ghsa/facets").json()
    assert f["totals"] == {"reviewed": 3, "malware": 1} and f["with_cve"] == 2 and f["kev"] == 1
    assert dict(f["ecosystems"]["reviewed"]) == {"maven": 1, "npm": 1, "pip": 1}


def test_ghsa_packages_advisory_page_and_cve_details(rs):
    _ghsa_seed()
    pk = rs.get("/api/v1/research/ghsa/packages", params={"sort": "kev"}).json()
    assert pk["items"][0] == {"ecosystem": "maven", "name": "org.example:log4z", "advisories": 1, "cves": 1, "kev": 1, "critical": 1, "unpatched": 1,
                              "newest": NOW - 2 * DAY}
    one = rs.get("/api/v1/research/ghsa/package", params={"ecosystem": "npm", "name": "left-pad"}).json()
    assert one["stats"]["advisories"] == 1 and one["stats"]["withdrawn"] == 1 and one["advisories"][0]["ranges"][0]["first_patched"] == "1.3.1"
    assert rs.get("/api/v1/research/ghsa/package", params={"ecosystem": "npm", "name": "nope"}).status_code == 404
    a = rs.get("/api/v1/research/ghsa/GHSA-2222-3333-4444").json()
    assert a["cve"]["id"] == "CVE-2026-0001" and a["cve"]["kev"] is True and a["cve"]["cwes"][0]["id"] == 502
    assert [p["first_patched"] for p in a["packages"]] == ["2.17.0", ""] and a["cwes"][0]["id"] == 502
    assert a["refs"] == ["https://example.org/fix"] and a["credits"] == [{"login": "alice", "type": "finder"}]
    assert rs.get("/api/v1/research/ghsa/GHSA-5555-6666-7777").json()["summary"] == "Regex DoS in left-pad <script>"  # text, as stored
    d = rs.get("/api/v1/dash/cves/CVE-2026-0001").json()["ghsa"]  # the CVE's details list its GitHub advisories
    assert d[0]["id"] == "GHSA-2222-3333-4444" and d[0]["packages"][0]["name"] == "org.example:log4z"
    assert rs.get("/api/v1/research/status").json()["ghsa"] is True


def test_ghsa_input_is_validated(rs):
    _ghsa_seed()
    bad = [("/api/v1/research/ghsa/GHSA-0000-0000-0000", 422), ("/api/v1/research/ghsa/../../etc", 404), ("/api/v1/research/ghsa?type=unreviewed", 422),
           ("/api/v1/research/ghsa?ecosystem=apt", 422), ("/api/v1/research/ghsa?cvss_min=11", 422), ("/api/v1/research/ghsa?limit=1000", 422),
           ("/api/v1/research/ghsa?q=" + "x" * 121, 422), ("/api/v1/research/ghsa/package?ecosystem=npm&name=%0Aevil", 422),
           ("/api/v1/research/ghsa/package?ecosystem=npm&name=" + "a" * 301, 422), ("/api/v1/research/ghsa?sort=id;drop", 422)]
    for path, code in bad:
        assert rs.get(path).status_code == code, path
    assert rs.get("/api/v1/research/ghsa/GHSA-wwww-xxxx-vvvv").status_code == 404  # valid shape, not stored
