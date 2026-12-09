"""Vulnerability intelligence (2026-12-08): the CVE List as the source of truth, NVD as enrichment, EPSS, KEV extras,
CAPEC + CVE -> ATT&CK, CISA CSAF advisories, environment scores, article / actor links, ICS tactic collections."""

import gzip
import io
import json
import zipfile
from unittest import mock

import httpx

from app import advisories, cve_attack, cve_env, cve_links, cvelist, epss, netguard, sync_runs, ttp_filing
from app.cve_sync import parse_nvd, upsert
from app.db import get_db, now


def record(cid="CVE-2026-1001", updated="2026-12-01T10:00:00Z", state="PUBLISHED", cna_score=9.8, adp=True, desc=None):
    cna = {"providerMetadata": {"shortName": "acme"}, "title": "Acme Gateway RCE",
           "descriptions": [{"lang": "en", "value": desc or "Remote code execution in the Acme Gateway web interface."}],
           "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-78", "lang": "en", "description": "OS command"}]}],
           "affected": [{"vendor": "Acme", "product": "Gateway", "versions": [{"status": "affected", "version": "1.0"}]}],
           "references": [{"url": "https://acme.example/psirt/1"}],
           "metrics": ([{"cvssV3_1": {"baseScore": cna_score, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"}}]
                       if cna_score is not None else [])}
    if state == "REJECTED":
        cna = {"providerMetadata": {"shortName": "acme"}, "rejectedReasons": [{"lang": "en", "value": "Duplicate of CVE-2026-1000."}]}
    doc = {"dataType": "CVE_RECORD", "dataVersion": "5.1",
           "cveMetadata": {"cveId": cid, "state": state, "assignerShortName": "acme", "datePublished": "2026-11-30T08:00:00Z", "dateUpdated": updated},
           "containers": {"cna": cna}}
    if adp and state == "PUBLISHED":
        doc["containers"]["adp"] = [
            {"providerMetadata": {"shortName": "CISA-ADP"},
             "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}},
                         {"other": {"type": "kev", "content": {"dateAdded": "2026-12-01"}}},
                         {"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N", "version": "3.1"}}],
             "affected": [{"vendor": "acme", "product": "gateway", "cpes": ["cpe:2.3:h:acme:gateway:1.0:*:*:*:*:*:*:*"], "defaultStatus": "unknown"}]},
            {"providerMetadata": {"shortName": "CVE"}, "references": [{"url": "https://cve.example/x"}]}]
    return doc


def nvd_item(cid="CVE-2026-1001", score=7.5, status="Analyzed"):
    return {"cve": {"id": cid, "published": "2026-11-30T08:00:00.000", "lastModified": "2026-12-02T08:00:00.000", "vulnStatus": status,
                    "descriptions": [{"lang": "en", "value": "NVD's copy of the description."}],
                    "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                                   "cvssData": {"baseScore": score, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/X"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-20"}]}],
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:console:2:*:*:*:*:*:*:*"}]}]}]}}


def test_cve_list_record_is_parsed_with_cna_and_cisa_adp_data(client):
    r = cvelist.parse_record(record())
    assert r["state"] == "PUBLISHED" and r["assigner"] == "acme" and r["title"] == "Acme Gateway RCE"
    assert {(s["source"], s["provider"], s["score"]) for s in r["scores"]} == {("cna", "acme", 9.8), ("adp", "CISA-ADP", 8.8)}
    assert (r["exploitation"], r["automatable"], r["impact"]) == ("active", "yes", "total") and r["kev_added"]
    assert r["cwes"] == {78} and ("acme", "gateway") in r["products"] and r["cpe_parts"] == ["h"]
    assert r["refs"] == ["https://acme.example/psirt/1", "https://cve.example/x"]
    assert cvelist.parse_record({"dataType": "CVE_RECORD", "cveMetadata": {"cveId": "CVE-12-x", "state": "PUBLISHED"}}) is None
    assert cvelist.record_url("CVE-2026-102355").endswith("/cves/2026/102xxx/CVE-2026-102355.json")
    assert cvelist.record_url("CVE-2024-0001").endswith("/cves/2024/0xxx/CVE-2024-0001.json")


def test_best_score_prefers_the_cna_then_adp_then_nvd_and_newer_records_win(client):
    cvelist.apply([cvelist.parse_record(record())], alerts=False)
    with get_db() as db:
        row = db.execute("SELECT * FROM cves WHERE id = 'CVE-2026-1001'").fetchone()
        assert (row["score"], row["severity"], row["source"], row["status"], row["kev"]) == (9.8, "CRITICAL", "cvelist", "Published", 1)
        assert (row["ssvc_automatable"], row["ssvc_impact"], row["exploitation"]) == ("yes", "total", "active")
    # an older copy never replaces the stored one
    cvelist.apply([cvelist.parse_record(record(updated="2026-11-01T00:00:00Z", cna_score=2.0))], alerts=False)
    with get_db() as db:
        assert db.execute("SELECT score FROM cves WHERE id = 'CVE-2026-1001'").fetchone()[0] == 9.8
    # without a CNA score the ADP's counts; a rejected record is hidden like NVD's rejected ones
    cvelist.apply([cvelist.parse_record(record(updated="2026-12-03T00:00:00Z", cna_score=None))], alerts=False)
    cvelist.apply([cvelist.parse_record(record("CVE-2026-1002", state="REJECTED"))], alerts=False)
    with get_db() as db:
        assert db.execute("SELECT score FROM cves WHERE id = 'CVE-2026-1001'").fetchone()[0] == 8.8
        assert tuple(db.execute("SELECT status, record_state FROM cves WHERE id = 'CVE-2026-1002'").fetchone()) == ("Rejected", "REJECTED")


def test_nvd_enriches_a_cve_list_record_without_replacing_it(client):
    cvelist.apply([cvelist.parse_record(record(cna_score=None, adp=False))], alerts=False)
    with get_db() as db:
        upsert(db, [parse_nvd(nvd_item())])
        row = db.execute("SELECT * FROM cves WHERE id = 'CVE-2026-1001'").fetchone()
        assert row["source"] == "cvelist" and row["description"].startswith("Remote code execution")   # the CVE List's text stays
        assert (row["nvd_status"], row["status"], row["score"]) == ("Analyzed", "Analyzed", 7.5)     # NVD's score fills the gap
        assert {r[0] for r in db.execute("SELECT cwe_id FROM cve_cwes WHERE cve_id = 'CVE-2026-1001'")} == {78, 20}
        assert ("acme", "console") in {tuple(r) for r in db.execute("SELECT vendor_key, product_key FROM cve_products WHERE cve_id = 'CVE-2026-1001'")}
        assert [tuple(r) for r in db.execute("SELECT source, provider FROM cve_scores WHERE cve_id = 'CVE-2026-1001'")] == [("nvd", "nvd@nist.gov")]
        # a CVE NVD has before the CVE List: stored from NVD, then the CVE List copy takes over
        upsert(db, [parse_nvd(nvd_item("CVE-2026-1003", 5.0, "Received"))])
        assert db.execute("SELECT source FROM cves WHERE id = 'CVE-2026-1003'").fetchone()[0] == "nvd"
    cvelist.apply([cvelist.parse_record(record("CVE-2026-1003", cna_score=6.1, adp=False))], alerts=False)
    with get_db() as db:
        assert tuple(db.execute("SELECT source, score, status FROM cves WHERE id = 'CVE-2026-1003'").fetchone()) == ("cvelist", 6.1, "Received")


class _RacingConnection:
    """A connection whose 'is it stored?' check is followed by the NVD sync inserting that CVE on its own connection."""

    def __init__(self, conn, cve_id):
        self._conn, self._cve_id, self.raced = conn, cve_id, False

    def execute(self, sql, params=()):
        cur = self._conn.execute(sql, params)
        if sql.startswith("SELECT record_updated") and params[0] == self._cve_id and not self.raced:
            self.raced = True
            with get_db() as other:                       # the NVD sync, committing between the check and the insert
                upsert(other, [parse_nvd(nvd_item(self._cve_id, 5.0, "Received"))])
        return cur

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_cve_list_store_survives_nvd_inserting_the_same_cve_first(client):
    """2026-12-09 live: 'UNIQUE constraint failed: cves.id' stopped an hourly delta while the NVD sync ran."""
    recs = [cvelist.parse_record(record("CVE-2026-1007", cna_score=6.1, adp=False)), cvelist.parse_record(record("CVE-2026-1008"))]
    with get_db() as db:
        racing = _RacingConnection(db, "CVE-2026-1007")
        changed, new = cvelist.store(racing, recs)
    assert racing.raced and changed == ["CVE-2026-1007", "CVE-2026-1008"] and new == ["CVE-2026-1008"]  # the rest of the batch goes on
    with get_db() as db:
        row = db.execute("SELECT source, score, status, description FROM cves WHERE id = 'CVE-2026-1007'").fetchone()
        assert (row["source"], row["score"], row["status"]) == ("cvelist", 6.1, "Received")       # CVE List wins, NVD status kept
        assert row["description"].startswith("Remote code execution")                         # the CVE List's text, not NVD's


def _zip(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_hourly_catch_up_reads_each_days_newest_delta_archive(client):
    rel = [{"tag_name": "cve_2026-12-02_0100Z", "assets": [{"name": "2026-12-02_delta_CVEs_at_0100Z.zip",
            "browser_download_url": "https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-02_0100Z/2026-12-02_delta_CVEs_at_0100Z.zip"}]},
           {"tag_name": "cve_2026-12-01_at_end_of_day", "assets": [{"name": "2026-12-01_delta_CVEs_at_end_of_day.zip",
            "browser_download_url": "https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-01_at_end_of_day/2026-12-01_delta_CVEs_at_end_of_day.zip"}]},
           {"tag_name": "cve_2026-12-01_2300Z", "assets": [{"name": "x.zip", "browser_download_url": "https://evil.example/x.zip"}]}]
    zips = {"0100Z": _zip({"deltaCves/CVE-2026-1001.json": json.dumps(record())}),
            "end_of_day": _zip({"deltaCves/CVE-2026-1004.json": json.dumps(record("CVE-2026-1004")), "deltaCves/../evil.json": "{}"})}
    seen = []

    def fake(method, url, **kw):
        seen.append(url)
        if "api.github.com" in url:
            return netguard.SafeResponse(200, httpx.Headers(), json.dumps(rel if "page=1" in url else []).encode(), url)
        key = "0100Z" if "0100Z" in url else "end_of_day"
        return netguard.SafeResponse(200, httpx.Headers(), zips[key], url)

    with get_db() as db:
        db.execute("INSERT INTO sync_state (key, value) VALUES ('cvelist_last_tag', 'cve_2026-12-01_')")
    with mock.patch("app.cvelist.netguard.request", side_effect=fake), mock.patch("app.alerts.check_cves"):
        n = cvelist.cvelist_sync.sync_hourly()
    assert n == 2 and not any("evil.example" in u for u in seen)            # foreign download URLs are never followed
    with get_db() as db:
        assert db.execute("SELECT value FROM sync_state WHERE key = 'cvelist_last_tag'").fetchone()[0] == "cve_2026-12-02_0100Z"
        assert db.execute("SELECT COUNT(*) FROM cves WHERE id IN ('CVE-2026-1001', 'CVE-2026-1004')").fetchone()[0] == 2
        run = db.execute("SELECT source, ok, items FROM sync_runs ORDER BY id DESC LIMIT 1").fetchone()
    assert tuple(run) == ("cvelist", 1, 2)


def test_epss_scores_history_and_validation(client):
    cvelist.apply([cvelist.parse_record(record()), cvelist.parse_record(record("CVE-2026-1005"))], alerts=False)

    def csv(day, a, b):
        rows = "\n".join(f"CVE-1999-{i:04d},0.0001,0.01" for i in range(1, 1200))
        return gzip.compress(f"#model_version:v2026.06.15,score_date:{day}T12:00:00Z\ncve,epss,percentile\n"
                             f"CVE-2026-1001,{a},0.99\nCVE-2026-1005,{b},0.40\nbogus,1,1\n{rows}\n".encode())

    model, day, rows = epss.parse(csv("2026-12-06", 0.5, 0.004))
    assert (model, day) == ("v2026.06.15", "2026-12-06") and len(rows) == 1201
    epss.store(model, day, rows)
    epss.store(*epss.parse(csv("2026-12-07", 0.505, 0.03))[:3])
    with get_db() as db:
        assert tuple(db.execute("SELECT epss, epss_pct, epss_date FROM cves WHERE id = 'CVE-2026-1001'").fetchone()) == (0.505, 0.99, "2026-12-07")
        hist = [tuple(r) for r in db.execute("SELECT cve_id, day FROM epss_history WHERE cve_id LIKE 'CVE-2026-%' ORDER BY cve_id, day")]
    # 1001: baseline only (moved 0.005 < 0.01); 1005: under 0.01 at first, then a move of 0.026
    assert hist == [("CVE-2026-1001", "2026-12-06"), ("CVE-2026-1005", "2026-12-07")]
    try:
        epss.parse(gzip.compress(b"cve,epss,percentile\nCVE-2026-1,0.1,0.2\n"))
        raise AssertionError("expected a SyncError")
    except Exception as exc:
        assert "EPSS" in str(exc)


def test_kev_stores_required_action_notes_and_cwes(client):
    from app.cve_sync import apply_kev

    apply_kev({"vulnerabilities": [{"cveID": "CVE-2026-1001", "dateAdded": "2026-12-01", "dueDate": "2026-12-22",
                                    "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "Acme RCE",
                                    "requiredAction": "Apply mitigations per vendor instructions.", "notes": "https://acme.example/psirt/1",
                                    "cwes": ["CWE-78", "CWE-xyz"]}]})
    with get_db() as db:
        row = db.execute("SELECT kev, kev_ransomware, kev_action, kev_notes, kev_cwes FROM cves WHERE id = 'CVE-2026-1001'").fetchone()
    assert tuple(row) == (1, 1, "Apply mitigations per vendor instructions.", "https://acme.example/psirt/1", "[78]")


CAPEC_XML = b"""<?xml version="1.0"?><Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3"><Attack_Patterns>""" + b"".join(
    f"""<Attack_Pattern ID="{i}" Name="Pattern {i}" Abstraction="Standard" Status="{'Deprecated' if i == 3 else 'Stable'}">
    <Description>Does thing {i}.</Description><Likelihood_Of_Attack>High</Likelihood_Of_Attack><Typical_Severity>High</Typical_Severity>
    <Related_Weaknesses><Related_Weakness CWE_ID="{78 if i < 4 else 20}"/></Related_Weaknesses>
    <Execution_Flow><Attack_Step><Step>1</Step><Phase>Explore</Phase><Description>Look around.</Description><Technique>Scan</Technique></Attack_Step></Execution_Flow>
    <Skills_Required><Skill Level="Low">Basic.</Skill></Skills_Required>
    <Related_Attack_Patterns><Related_Attack_Pattern Nature="ChildOf" CAPEC_ID="{max(1, i - 1)}"/><Related_Attack_Pattern Nature="ParentOf" CAPEC_ID="9"/>
    <Related_Attack_Pattern Nature="CanPrecede" CAPEC_ID="x"/></Related_Attack_Patterns>
    <Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>{'1059' if i != 2 else '1059.004'}</Entry_ID></Taxonomy_Mapping>
    <Taxonomy_Mapping Taxonomy_Name="WASC"><Entry_ID>31</Entry_ID></Taxonomy_Mapping></Taxonomy_Mappings></Attack_Pattern>""".encode()
    for i in range(1, 121)) + b"""</Attack_Patterns><Categories><Category ID="152" Name="Inject Unexpected Items"><Relationships>
    <Has_Member CAPEC_ID="2"/></Relationships></Category><Category ID="999" Name="Elsewhere"><Relationships><Has_Member CAPEC_ID="1"/>
    </Relationships></Category></Categories><Views><View ID="1000" Name="Mechanisms of Attack"><Members><Has_Member CAPEC_ID="152"/>
    </Members></View></Views></Attack_Pattern_Catalog>"""


def test_capec_and_the_derived_cwe_to_attack_chain(client):
    patterns, cwes, attack, relations, categories, memberships = cve_attack.parse_capec(CAPEC_XML)
    assert categories == [(152, "Inject Unexpected Items", 1000)]                       # category 999 is in no kept view
    assert (2, 152, 1000) in memberships and (5, 152, 1000) in memberships and (1, 152, 1000) not in memberships  # 5 -> 4 -> 3 -> 2
    flow = json.loads(patterns[0][7])
    assert flow["execution_flow"] == [{"step": "1", "phase": "Explore", "description": "Look around.", "techniques": ["Scan"]}]
    assert flow["skills_required"] == [{"level": "Low", "text": "Basic."}]
    assert (2, 1, "ChildOf") in relations and not any(n != "ChildOf" for _p, _r, n in relations)  # ParentOf / bad IDs dropped
    assert len(patterns) == 120 and (1, 78) in cwes and (2, "T1059.004") in attack and all(t.startswith("T") for _c, t in attack)
    cvelist.apply([cvelist.parse_record(record())], alerts=False)                   # CWE-78
    with get_db() as db:
        for tid in ("T1059", "T1059.004", "T1190"):
            db.execute("INSERT INTO attack_techniques (id, name, tactics, domain) VALUES (?, ?, '[\"Execution\"]', 'enterprise-attack')", (tid, tid))
        db.executemany("INSERT INTO capec_patterns (id, name, abstraction, status) VALUES (?, ?, ?, ?)", [(p[0], p[1], p[2], p[3]) for p in patterns])
        db.executemany("INSERT INTO capec_cwes VALUES (?, ?)", cwes)
        db.executemany("INSERT INTO capec_attack VALUES (?, ?)", attack)
        cve_attack.derive(db)
        derived = {tuple(r) for r in db.execute("SELECT technique_id, confidence FROM cve_attack WHERE cve_id = 'CVE-2026-1001'")}
        assert derived == {("T1059", "derived"), ("T1059.004", "derived")}            # CWE-20 (a pillar) reaches nothing
        db.execute("INSERT INTO cve_attack_curated (cve_id, technique_id, source, mapping_type) VALUES ('CVE-2026-1001', 'T1059', 'ctid', 'primary_impact')")
        rows = {tuple(r) for r in db.execute("SELECT technique_id, confidence FROM cve_attack WHERE cve_id = 'CVE-2026-1001'")}
    assert rows == {("T1059", "curated"), ("T1059.004", "derived")}                    # the curated row replaces the derived one


def test_ctid_mapping_objects_are_validated():
    rows = cve_attack.parse_ctid({"mapping_objects": [
        {"capability_id": "CVE-2024-34102", "attack_object_id": "T1190", "mapping_type": "exploitation_technique", "status": "complete"},
        {"capability_id": "CVE-2024-34102", "attack_object_id": "T1059", "mapping_type": "weird"},
        {"capability_id": "not-a-cve", "attack_object_id": "T1190"}, {"capability_id": "CVE-2024-1", "attack_object_id": "T1190; DROP"},
        {"capability_id": "CVE-2024-34102", "attack_object_id": "T1003", "status": "non_mappable"}]})
    assert rows == [("CVE-2024-34102", "T1190", "exploitation_technique"), ("CVE-2024-34102", "T1059", "uncategorized")]


CSAF = {"document": {"title": "WAGO OS Linux", "publisher": {"name": "CISA"},
                     "tracking": {"id": "ICSA-26-335-01", "initial_release_date": "2026-12-01T06:00:00Z", "current_release_date": "2026-12-02T06:00:00Z"},
                     "notes": [{"category": "other", "title": "Critical infrastructure sectors", "text": "Energy, Water and Wastewater Systems"},
                               {"category": "summary", "title": "Advisory Summary", "text": "A low-privileged attacker could inject shell commands."}],
                     "references": [{"category": "self", "url": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-335-01"}]},
        "product_tree": {"branches": [{"category": "vendor", "name": "WAGO", "branches": [{"category": "product_name", "name": "CC100"}]}]},
        "vulnerabilities": [{"cve": "CVE-2026-1001", "scores": [{"cvss_v3": {"baseScore": 8.8}}]}, {"cve": "nope"}]}


def test_csaf_advisory_links_cves_and_makes_them_ot(client):
    a = advisories.parse(CSAF, "ics")
    assert (a["id"], a["vendor"], a["products"], a["sectors"], a["max_score"], a["cves"]) == (
        "ICSA-26-335-01", "WAGO", ["CC100"], ["Energy", "Water and Wastewater Systems"], 8.8, ["CVE-2026-1001"])
    assert a["env"]["ot"] == 95 and a["region"] == "US"
    assert advisories.parse({"document": {"tracking": {"id": "../../etc"}}}, "ics") is None
    cvelist.apply([cvelist.parse_record(record(desc="Command injection in the configuration page."))], alerts=False)
    listing = b'"2026/icsa-26-335-01.json","2026-12-02T06:00:00Z"\n"../evil.json","2026-12-02T07:00:00Z"\n'

    def fake(method, url, **kw):
        if url.endswith("changes.csv"):
            return netguard.SafeResponse(200, httpx.Headers(), listing if "/OT/" in url else b"", url)
        assert url.endswith("/OT/white/2026/icsa-26-335-01.json")
        return netguard.SafeResponse(200, httpx.Headers(), json.dumps(CSAF).encode(), url)

    with mock.patch("app.advisories.netguard.request", side_effect=fake), mock.patch("app.advisories.time.sleep"):
        out = advisories.sync()
        assert out["stored"]["OT"] == 1 and advisories.sync()["stored"]["OT"] == 0     # the cursor remembers the file
    with get_db() as db:
        assert db.execute("SELECT env_ot FROM cves WHERE id = 'CVE-2026-1001'").fetchone()[0] == 95


def test_environment_scores_explain_themselves():
    s = cve_env.score("Stack overflow in the Modbus server of the PLC firmware.", {"siemens"})
    assert s["ot"] == 85 and s["it"] <= 50
    assert cve_env.score("Use-after-free in the SPI controller.", {"linux", "siemens"})["ot"] < 50     # NVD's Siemens-on-Linux lists
    assert cve_env.score("Samba DCs mishandle requests.", set())["ot"] == 0                           # DCs = domain controllers
    assert cve_env.score("Command injection in the web UI.", {"dlink"})["iot"] == 70
    assert cve_env.score("Flaw in Windows Broadcast DVR User Service.", {"microsoft"})["iot"] < 50
    assert cve_env.score("Container escape in the Kubernetes kubelet.", {"kubernetes"})["cloud"] == 85
    assert cve_env.score("The cloud backup page leaks a token.", set())["cloud"] < 50
    assert cve_env.score("SQL injection in a WordPress plugin.", {"acme"})["it"] == 80


def test_article_links_environments_and_actor_links(client):
    with get_db() as db:
        fid = db.execute("INSERT INTO feeds (title, url, created_at) VALUES ('F', 'https://f.example/rss', ?)", (now(),)).lastrowid
        actor = db.execute("INSERT INTO entities (watchlist_id, name, aliases) VALUES ((SELECT id FROM watchlists LIMIT 1), 'Volt Typhoon', '[\"Vanguard Panda\"]')").lastrowid \
            if db.execute("SELECT id FROM watchlists LIMIT 1").fetchone() else None
        if actor is None:
            wl = db.execute("INSERT INTO watchlists (name, slug, created_at) VALUES ('Actors', 'actors-x', ?)", (now(),)).lastrowid
            actor = db.execute("INSERT INTO entities (watchlist_id, name, aliases) VALUES (?, 'Volt Typhoon', '[\"Vanguard Panda\"]')", (wl,)).lastrowid
        db.execute("INSERT INTO threat_actor_meta (entity_id, key) VALUES (?, 'volttyphoon')", (actor,))
        a1 = db.execute("INSERT INTO articles (feed_id, guid, title, text_content, fetched_at, sort_ts) VALUES (?, 'g1', ?, ?, ?, ?)",
                        (fid, "Water utility PLCs hit", "Vanguard Panda exploited CVE-2026-1001 to reach the SCADA network. Other text.", now(), now())).lastrowid
        a2 = db.execute("INSERT INTO articles (feed_id, guid, title, text_content, fetched_at, sort_ts) VALUES (?, 'g2', ?, ?, ?, ?)",
                        (fid, "Weekly roundup", "Volt Typhoon was busy. Separately, cve-2026-1005 got a patch.", now(), now())).lastrowid
        for a in (a1, a2):
            db.execute("INSERT INTO article_entities (article_id, entity_id) VALUES (?, ?)", (a, actor))
    assert cve_links.link_articles() == 2
    out = cve_links.rebuild_actor_links()
    with get_db() as db:
        links = {tuple(r) for r in db.execute("SELECT cve_id, confidence, articles FROM cve_actors")}
        cve_env.score_articles(db, [a1, a2])
        env = {tuple(r) for r in db.execute("SELECT article_id, env FROM article_env WHERE score >= 50")}
    assert links == {("CVE-2026-1001", "stated", 1), ("CVE-2026-1005", "co-mention", 1)} and out["stated"] == 1
    assert (a1, "ot") in env and (a2, "it") in env and (a2, "ot") not in env


def test_articles_carry_cve_chips_kev_first_and_reader_flags_exploited_ones(authed):
    cvelist.apply([cvelist.parse_record(record("CVE-2026-1001", cna_score=5.0, adp=False)),
                   cvelist.parse_record(record("CVE-2026-1002", cna_score=9.8, adp=False))], alerts=False)
    with get_db() as db:
        db.execute("UPDATE cves SET kev = 1 WHERE id = 'CVE-2026-1001'")
        fid = db.execute("INSERT INTO feeds (title, url, created_at) VALUES ('F', 'https://f.example/rss', ?)", (now(),)).lastrowid
        linked = db.execute("INSERT INTO articles (feed_id, guid, title, text_content, fetched_at, sort_ts) VALUES (?, 'c1', ?, ?, ?, ?)",
                            (fid, "Patch day", "CVE-2026-1002 was fixed. Attackers exploited CVE-2026-1001 in the wild. See CVE-2026-9999.",
                             now(), now())).lastrowid
    assert cve_links.link_articles() == 3
    with get_db() as db:  # newer than the link job's last run: read from the text
        fresh = db.execute("INSERT INTO articles (feed_id, guid, title, text_content, fetched_at, sort_ts) VALUES (?, 'c2', ?, ?, ?, ?)",
                           (fid, "New flaw CVE-2026-1002", "Details soon.", now(), now() + 1)).lastrowid
    items = {a["id"]: a for a in authed.get(f"/api/v1/articles?feed_id={fid}").json()["items"]}
    assert [c["id"] for c in items[linked]["cves"]] == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-9999"]  # KEV, then score
    assert items[linked]["cve_total"] == 3 and items[linked]["cves"][2]["known"] is False
    assert [c["id"] for c in items[fresh]["cves"]] == ["CVE-2026-1002"]
    one = authed.get(f"/api/v1/articles/{linked}").json()
    flags = {c["id"]: c["attack"] for c in one["cves"]}
    assert flags == {"CVE-2026-1001": True, "CVE-2026-1002": False, "CVE-2026-9999": False}


def test_ics_tactic_collections_only_take_ot_articles(authed):
    from test_ttp_filing import article, seed

    seed()
    with get_db() as db:
        ttp_filing.store_tactics(db, "ics-attack", [{"id": "TA0107", "name": "Inhibit Response Function", "url": ""},
                                                     {"id": "TA0105", "name": "Impact", "url": ""}])
        db.execute("INSERT INTO tags (name, color) VALUES ('ATT&CK for ICS: Impact', '#b45309')")
        ttp_filing.sync_collections(db)
        names = sorted(r[0] for r in db.execute("SELECT name FROM tags WHERE name LIKE 'ATT&CK for ICS: %'"))
    assert names == ["ATT&CK for ICS: Impact", "ATT&CK for ICS: Inhibit Response Function"]
    it = article("Attackers activate firmware update mode", "A generic IT story.")
    ot = article("Attackers activate firmware update mode on PLCs", "Protection relays at a substation stopped.")
    with get_db() as db:
        cve_env.score_articles(db, [it, ot])
        ttp_filing.file(db, [it, ot])
        filed = {(r[0], r[1]) for r in db.execute("SELECT x.article_id, t.name FROM article_tags x JOIN tags t ON t.id = x.tag_id "
                                                  "WHERE t.name LIKE 'ATT&CK for ICS: %'")}
    assert (ot, "ATT&CK for ICS: Inhibit Response Function") in filed and not any(a == it for a, _ in filed)
    m = authed.get("/api/v1/attack/matrix?framework=ics&days=0").json()
    assert [t["name"] for t in m["tactics"]] == ["Inhibit Response Function", "Impact"]
    assert authed.get("/api/v1/attack/techniques?framework=ics&tactic=Impact").status_code == 200


def test_cve_details_and_source_health_api(authed, client):
    cvelist.apply([cvelist.parse_record(record())], alerts=False)
    with sync_runs.run("epss") as run:
        run.items = 3
    d = authed.get("/api/v1/cves/CVE-2026-1001").json()
    assert {s["source"] for s in d["scores"]} == {"cna", "adp"} and d["env"]["it"] >= 0 and "env_why" in d
    assert d["attack"] == [] and d["advisories"] == [] and d["actors"] == [] and d["article_count"] == 0
    src = authed.get("/api/v1/cves/sources").json()
    assert any(r["source"] == "epss" and r["ok"] == 1 and r["items"] == 3 for r in src["runs"])
    assert authed.post("/api/v1/cves/sources/nope/run").status_code == 422
    with mock.patch("app.vuln_sync.VulnSync.start", return_value=True):
        assert authed.post("/api/v1/cves/sources/epss/run").status_code == 200
    client.cookies.clear()
    assert client.get("/api/v1/cves/sources").status_code == 401                      # signed out


def test_netguard_streams_a_large_download_to_a_file(tmp_path):
    body = b"x" * 300_000

    class Resp:
        status_code, headers = 200, httpx.Headers()

        def iter_raw(self):
            for i in range(0, len(body), 65536):
                yield body[i : i + 65536]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Client:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def stream(self, *a, **k): return Resp()

    with mock.patch("app.netguard.resolve_host", return_value=[__import__("ipaddress").ip_address("93.184.216.34")]), \
            mock.patch("app.netguard.httpx.Client", Client), open(tmp_path / "f.bin", "wb") as fh:
        r = netguard.request("GET", "https://example.com/big.zip", sink=fh, max_bytes=1_000_000)
    assert r.status_code == 200 and r.content == b"" and (tmp_path / "f.bin").read_bytes() == body
