"""Dashboards → 🎭 Actors: the threat-actor directory, actor pages and the matrix overlay (/api/v1/dash/actors*)."""

import json
import time

import pytest

from app import dash_actors, dash_views

NOW = int(time.time())
DAY = 86400


def _watchlist(db, slug, name):
    row = db.execute("SELECT id FROM watchlists WHERE slug = ?", (slug,)).fetchone()
    if row:
        return row[0]
    return db.execute("INSERT INTO watchlists (name, slug) VALUES (?, ?)", (name, slug)).lastrowid


def _entity(db, slug, wl_name, name, aliases=()):
    wid = _watchlist(db, slug, wl_name)
    row = db.execute("SELECT id FROM entities WHERE watchlist_id = ? AND name = ?", (wid, name)).fetchone()
    if row:  # a built-in list entry
        return row[0]
    return db.execute("INSERT INTO entities (watchlist_id, name, aliases) VALUES (?, ?, ?)", (wid, name, json.dumps(list(aliases)))).lastrowid


@pytest.fixture()
def actors(authed):
    from app.db import get_db

    dash_views._present_cache.update(flags=None, at=0.0, db=None)
    dash_actors._base_cache.clear()
    ids = {}
    with get_db() as db:
        ids["group"] = _entity(db, "mitre-attack-groups", "MITRE ATT&CK groups", "APT99 (G9999)", ["Fancy Test", "G9999"])
        ids["mine"] = _entity(db, "threat-actors", "Threat actors & APTs", "Fancy Test", ["Fancy Test"])  # the same actor, another list
        ids["other"] = _entity(db, "mitre-attack-groups", "MITRE ATT&CK groups", "OtherGroup (G8888)", ["OtherGroup"])
        ids["lock"] = _entity(db, "ransomware-groups", "Ransomware groups", "LockTest", ["LockTest"])
        ids["russia"] = _entity(db, "countries", "Countries & regions", "Russia", ["Russia"])
        ids["energy"] = _entity(db, "sectors", "Sectors & industries", "Energy", ["Energy"])
        ids["cobalt"] = _entity(db, "malware-families", "Malware families", "Cobalt Strike", ["Cobalt Strike"])
        db.execute("INSERT OR REPLACE INTO threat_actor_meta (entity_id, key, country, kind, sources, names, attack_id) VALUES (?, 'apt99', 'RU', 'state', '[\"MITRE ATT&CK\"]', '[]', 'G9999')",
                   (ids["group"],))
        db.execute("INSERT OR REPLACE INTO attack_groups (id, name, aliases, description, domains, url) VALUES ('G9999', 'APT99', '[]', ?, ?, 'https://attack.mitre.org/groups/G9999/')",
                   ("APT99 is a test group. (Citation: Some Vendor 2026)", json.dumps(["enterprise-attack", "ics-attack"])))
        db.execute("INSERT OR REPLACE INTO attack_groups (id, name, aliases, description, domains, url) VALUES ('G8888', 'OtherGroup', '[]', '', '[\"enterprise-attack\"]', '')")
        db.execute("INSERT OR REPLACE INTO attack_tactics (id, name, domain, position) VALUES ('TA0001', 'Initial Access', 'enterprise-attack', 3)")
        for tid, name, sub in (("T1566", "Phishing", 0), ("T1566.001", "Spearphishing Attachment", 1), ("T1190", "Exploit Public-Facing Application", 0)):
            db.execute("INSERT OR REPLACE INTO attack_techniques (id, name, tactics, domain, is_subtechnique) VALUES (?, ?, '[\"Initial Access\"]', 'enterprise-attack', ?)",
                       (tid, name, sub))
            for g in ("G9999", "G8888"):
                db.execute("INSERT OR IGNORE INTO attack_group_techniques (group_id, technique_id) VALUES (?, ?)", (g, tid))
        db.execute("INSERT INTO cves (id, published, last_modified, status, description, score, cvss_version, severity, vector, kev, refs, fetched_at) "
                   "VALUES ('CVE-2026-1000', ?, ?, 'Analyzed', 'VPN bug', 9.8, '3.1', 'CRITICAL', '', 1, '[]', ?)", (NOW, NOW, NOW))
        db.execute("INSERT INTO folders (name) VALUES ('Test')")
        fid = db.execute("INSERT INTO feeds (title, url, folder_id, created_at) VALUES ('Feed A', 'https://feed.example/rss', 1, ?)", (NOW,)).lastrowid
        a1 = db.execute("INSERT INTO articles (feed_id, guid, title, url, text_content, published, fetched_at, sort_ts) VALUES (?, 'a1', ?, 'https://feed.example/1', ?, ?, ?, ?)",
                        (fid, "Fancy Test hits energy firms", "APT99 exploits CVE-2026-1000 and drops Cobalt Strike in Russia-linked attacks.", NOW - 3 * DAY, NOW, NOW - 3 * DAY)).lastrowid
        a2 = db.execute("INSERT INTO articles (feed_id, guid, title, url, text_content, published, fetched_at, sort_ts) VALUES (?, 'a2', 'LockTest returns', 'https://feed.example/2', '', ?, ?, ?)",
                        (fid, NOW - 200 * DAY, NOW, NOW - 200 * DAY)).lastrowid
        db.executemany("INSERT INTO article_entities (article_id, entity_id) VALUES (?, ?)",
                       [(a1, ids["group"]), (a1, ids["mine"]), (a1, ids["russia"]), (a1, ids["energy"]), (a1, ids["cobalt"]), (a2, ids["lock"])])
    authed.ids = ids
    return authed


def _find(items, name):
    return [i for i in items if i["name"] == name]


def test_actors_require_login(client):
    assert client.get("/api/v1/dash/actors").status_code == 401
    assert client.get("/api/v1/dash/actors/1").status_code == 401
    assert client.get("/api/v1/dash/actors/1/techniques").status_code == 401


def test_directory_joins_names_and_filters(actors):
    c = actors
    get = lambda **p: c.get("/api/v1/dash/actors", params=p).json()  # noqa: E731
    r = get()
    apt = _find(r["items"], "APT99")
    assert len(apt) == 1, "the group and the same actor on your own list are one entry"
    a = apt[0]
    assert a["n"] == 1 and a["cur"] == 1 and a["attack_id"] == "G9999" and a["country"] == "RU" and a["kind"] == "state"
    assert a["techniques"] == 3 and a["env"] == ["it", "ot"] and a["members"] == 2 and sum(a["spark"]) == 1
    assert not _find(r["items"], "LockTest"), "not mentioned in the last 90 days"
    assert _find(get(active="false")["items"], "LockTest")
    assert _find(get(days=365)["items"], "LockTest")[0]["n"] == 1
    assert [i["name"] for i in get(q="fancy test")["items"]] == ["APT99"]  # any of its names
    assert _find(get(country="RU")["items"], "APT99") and not _find(get(country="CN")["items"], "APT99")
    assert _find(get(kind="state")["items"], "APT99")
    assert _find(get(kind="unknown", active="false")["items"], "LockTest")
    assert _find(get(env="ot")["items"], "APT99") and not _find(get(env="mobile")["items"], "APT99")
    assert _find(get(source="MITRE ATT&CK")["items"], "APT99")
    assert _find(get(mitre="true", active="false")["items"], "APT99") and not _find(get(mitre="true", active="false")["items"], "LockTest")
    assert {f["value"] for f in r["facets"]["country"]} >= {"RU"}
    assert get(sort="name", active="false")["total"] >= 3


def test_directory_input_is_validated(actors):
    c = actors
    for bad in ({"country": "ru"}, {"country": "RUS"}, {"kind": "nation"}, {"env": "cloud"}, {"days": 5}, {"limit": 500}, {"offset": -1},
                {"sort": "random"}, {"source": "Somebody"}, {"q": "x" * 81}):
        assert c.get("/api/v1/dash/actors", params=bad).status_code == 422, bad
    r = c.get("/api/v1/dash/actors", params={"q": "' OR 1=1 --"}).json()
    assert r["total"] == 0


def test_actor_page(actors):
    c = actors
    ids = c.ids
    p = c.get(f"/api/v1/dash/actors/{ids['mine']}").json()  # any of its entities opens the same page
    assert p["id"] == ids["group"] and p["name"] == "APT99" and p["attack_id"] == "G9999" and p["members"] == 2
    assert p["group"]["description"] == "APT99 is a test group." and "ics-attack" in p["group"]["domains"]
    assert p["n"] == 1 and p["all_time"] == 1 and p["totals"] == {"article": 1}
    assert len(p["timeline"]) == 13 and sum(x["n"] for x in p["timeline"]) == 1
    assert p["latest"][0]["title"] == "Fancy Test hits energy firms"
    al = p["alongside"]
    assert [x["name"] for x in al["malware"]] == ["Cobalt Strike"]
    assert [x["name"] for x in al["sectors"]] == ["Energy"] and [x["name"] for x in al["countries"]] == ["Russia"]
    (dom,) = p["profile"]
    assert dom["domain"] == "enterprise-attack" and dom["tactics"][0]["name"] == "Initial Access"
    cells = {t["id"]: t for t in dom["tactics"][0]["techniques"]}
    assert cells["T1566"]["used"] and [s["id"] for s in cells["T1566"]["subs"]] == ["T1566.001"] and "T1190" in cells
    assert p["profile_count"] == 3
    assert p["similar"][0]["attack_id"] == "G8888" and p["similar"][0]["shared"] == 3 and p["similar"][0]["id"] == ids["other"]
    assert [x["id"] for x in p["cves"]] == ["CVE-2026-1000"] and p["cves"][0]["known"] and p["cves"][0]["kev"] == 1 and p["cves_from"] == "text"
    assert p["cve_links"] is None and p["advisories"] is None  # the Articles chat's tables have no rows yet
    assert p["software"] is None


def test_actor_page_uses_new_data_once_it_lands(actors):
    from app.db import get_db

    c = actors
    ids = c.ids
    with get_db() as db:
        db.execute("INSERT INTO cve_actors (cve_id, actor_id, source, confidence, articles) VALUES ('CVE-2026-1000', ?, 'kev', 'stated', 0)", (ids["group"],))
        db.execute("INSERT INTO article_cves (article_id, cve_id) SELECT id, 'CVE-2026-1000' FROM articles WHERE guid = 'a1'")
        db.execute("INSERT INTO attack_software (id, name, domain, kind, url) VALUES ('S0154', 'Cobalt Strike', 'enterprise-attack', 'tool', 'https://attack.mitre.org/software/S0154/')")
        db.execute("INSERT INTO attack_group_software (group_id, software_id) VALUES ('G9999', 'S0154')")
    dash_views._present_cache.update(flags=None, at=0.0, db=None)
    p = c.get(f"/api/v1/dash/actors/{ids['group']}").json()
    assert [x["id"] for x in p["cve_links"]] == ["CVE-2026-1000"] and p["cve_links"][0]["source"] == "kev"
    assert p["cves_from"] == "linked" and p["cves"][0]["articles"] == 1
    assert [s["name"] for s in p["software"]] == ["Cobalt Strike"]


def test_actor_page_errors_and_overlay(actors):
    c = actors
    ids = c.ids
    assert c.get(f"/api/v1/dash/actors/{ids['russia']}").status_code == 404  # a country, not an actor
    assert c.get("/api/v1/dash/actors/99999999").status_code == 404
    assert c.get("/api/v1/dash/actors/0").status_code == 422
    assert c.get("/api/v1/dash/actors/abc").status_code == 422
    assert c.get(f"/api/v1/dash/actors/{ids['group']}", params={"days": 3}).status_code == 422
    t = c.get(f"/api/v1/dash/actors/{ids['mine']}/techniques").json()
    assert t["name"] == "APT99" and sorted(t["techniques"]) == ["T1190", "T1566", "T1566.001"]
    assert c.get(f"/api/v1/dash/actors/{ids['lock']}/techniques").json()["techniques"] == []


def test_cve_weakness_and_attack_pattern_columns(actors):
    """CVEs it exploits (curated / stated links only), KEV, top weaknesses and attack patterns; the page lists them all."""
    from app.db import get_db

    c = actors
    with get_db() as db:
        db.execute("INSERT INTO cves (id, published, last_modified, status, description, score, cvss_version, severity, vector, kev, refs, fetched_at) "
                   "VALUES ('CVE-2026-1001', ?, ?, 'Analyzed', 'web bug', 6.1, '3.1', 'MEDIUM', '', 0, '[]', ?)", (NOW, NOW, NOW))
        db.executemany("INSERT INTO cve_cwes (cve_id, cwe_id) VALUES (?, ?)", [("CVE-2026-1000", 787), ("CVE-2026-1001", 79), ("CVE-2026-1001", 787)])
        db.executemany("INSERT OR REPLACE INTO cwe_entries (id, name) VALUES (?, ?)", [(787, "Out-of-bounds Write"), (79, "Cross-site Scripting")])
        db.execute("INSERT INTO capec_patterns (id, name, abstraction, severity) VALUES (63, 'Cross-Site Scripting (XSS)', 'Standard', 'Very High')")
        db.execute("INSERT INTO capec_cwes (capec_id, cwe_id) VALUES (63, 79)")
        db.execute("INSERT INTO capec_attack (capec_id, technique_id) VALUES (63, 'T1189')")
        db.executemany("INSERT INTO cve_actors (cve_id, actor_id, source, confidence) VALUES (?, ?, 'article', ?)",
                       [("CVE-2026-1000", c.ids["mine"], "stated"), ("CVE-2026-1001", c.ids["group"], "stated"),
                        ("CVE-2026-1001", c.ids["lock"], "co-mention")])  # co-mentions don't count
    dash_views._present_cache.update(flags=None, at=0.0, db=None)
    d = c.get("/api/v1/dash/actors", params={"active": "false", "sort": "cves"}).json()
    assert d["cve_profile"] is True
    apt = _find(d["items"], "APT99")[0]
    assert d["items"][0]["name"] == "APT99"  # most CVEs first
    assert apt["cve"]["cves"] == 2 and apt["cve"]["kev"] == 1  # both list entries of the one actor count
    assert [w["id"] for w in apt["cve"]["cwes"]] == [787, 79] and apt["cve"]["cwes"][0]["n"] == 2
    assert apt["cve"]["capecs"] == [{"id": 63, "name": "Cross-Site Scripting (XSS)", "n": 1}]
    assert _find(d["items"], "LockTest")[0]["cve"]["cves"] == 0
    p = c.get(f"/api/v1/dash/actors/{c.ids['group']}", params={"days": 0}).json()
    w = p["weaknesses"]
    assert [x["id"] for x in w["cwes"]] == [787, 79] and w["cwes"][0]["kev"] == 1
    assert w["capecs"][0]["id"] == 63 and w["capecs"][0]["via"] == [79] and w["capecs"][0]["techniques"] == ["T1189"]
    assert c.get("/api/v1/dash/actors", params={"sort": "bogus"}).status_code == 422
