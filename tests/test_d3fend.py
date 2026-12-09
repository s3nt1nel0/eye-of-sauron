"""MITRE D3FEND: ontology parsing (tactics, techniques, artifacts), the full-mappings CSV, and the weekly sync."""

import csv
import io
import json
from unittest import mock

import httpx
import pytest

from app import d3fend, netguard
from app.db import get_db

OWL = "http://d3fend.mitre.org/ontologies/d3fend.owl#"
TACTICS = ["Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"]


def ontology(version="1.6.0", techniques=120):
    g = [{"@id": "http://d3fend.mitre.org/ontologies/d3fend.owl", "@type": "owl:Ontology", "owl:versionInfo": version,
          "d3f:release-date": {"@type": "xsd:dateTime", "@value": "2026-08-31T00:12:00+00:00"}},
         {"@id": "d3f:DefensiveTactic", "@type": "owl:Class"},
         {"@id": "d3f:DefensiveTechnique", "@type": "owl:Class"},
         {"@id": "d3f:Artifact", "@type": "owl:Class", "rdfs:label": "Artifact"},
         {"@id": "d3f:DigitalArtifact", "rdfs:label": "Digital Artifact", "rdfs:subClassOf": {"@id": "d3f:Artifact"}},
         {"@id": "d3f:File", "rdfs:label": "File", "d3f:definition": "A file.", "rdfs:subClassOf": {"@id": "d3f:DigitalArtifact"}},
         {"@id": "d3f:ExecutableFile", "rdfs:label": "Executable File", "rdfs:subClassOf": {"@id": "d3f:File"}},
         {"@id": "d3f:AnalyticTechnique", "@type": "owl:Class"},
         {"@id": "d3f:Clustering", "d3f:d3fend-id": "D3A-CL", "rdfs:label": "Clustering", "rdfs:subClassOf": {"@id": "d3f:AnalyticTechnique"}},
         {"@id": "d3f:ATTACKEnterpriseTechnique"}, {"@id": "d3f:ATTACKMobileTechnique"}, {"@id": "d3f:SPARTATechnique"},
         {"@id": "d3f:T1003", "d3f:attack-id": "T1003", "rdfs:label": "OS Credential Dumping", "rdfs:subClassOf": {"@id": "d3f:ATTACKEnterpriseTechnique"}},
         {"@id": "d3f:T1398", "d3f:attack-id": "T1398", "rdfs:label": "Boot or Logon Initialization Scripts", "rdfs:subClassOf": {"@id": "d3f:ATTACKMobileTechnique"}},
         {"@id": "d3f:DE-0001", "d3f:attack-id": "DE-0001", "rdfs:subClassOf": {"@id": "d3f:SPARTATechnique"}}]
    for n, t in enumerate(TACTICS):
        g.append({"@id": f"d3f:{t}", "@type": ["d3f:DefensiveTactic", "owl:Class"], "rdfs:label": t, "d3f:display-order": n - 1,
                  "d3f:definition": f"The {t.lower()} tactic."})
    # top-level technique per tactic: tactic via an owl restriction (enables some <tactic>)
    for t in TACTICS:
        g.append({"@id": f"_:r{t}", "owl:onProperty": {"@id": "d3f:enables"}, "owl:someValuesFrom": {"@id": f"d3f:{t}"}})
        g.append({"@id": f"d3f:{t}Top", "d3f:d3fend-id": f"D3-{t[:3].upper()}T", "rdfs:label": f"{t} Top",
                  "rdfs:subClassOf": [{"@id": f"_:r{t}"}, {"@id": "d3f:DefensiveTechnique"}]})
    for i in range(techniques):
        t = TACTICS[i % 7]
        g.append({"@id": f"d3f:Tech{i}", "d3f:d3fend-id": f"D3-T{i}", "rdfs:label": f"Technique {i}", "d3f:definition": f"Does {i}.",
                  "d3f:analyzes": {"@id": "d3f:File"} if i == 0 else None, "rdfs:subClassOf": {"@id": f"d3f:{t}Top"}})
    g.append({"@id": "d3f:NoId", "rdfs:label": "No Id Hardening", "rdfs:subClassOf": {"@id": "d3f:HardenTop"}})
    g.append({"@id": "d3f:Old", "d3f:d3fend-id": "D3-OLD", "rdfs:label": "Old", "owl:deprecated": True, "rdfs:subClassOf": {"@id": "d3f:HardenTop"}})
    return json.dumps({"@context": {}, "@graph": g}).encode()


def mappings_csv(n=1100):
    cols = ["query_def_tech_label", "def_tech", "def_artifact", "off_artifact", "off_tech_id", "framework_root_iri",
            "def_artifact_rel_label", "off_artifact_rel_label"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for i in range(n):
        w.writerow([f"Technique {i % 120}", f"{OWL}Tech{i % 120}", f"{OWL}File", f"{OWL}ExecutableFile", f"T{1000 + i}",
                    f"{OWL}ATTACKEnterpriseTechnique", "analyzes", "modifies"])
    w.writerow(["Technique 1", f"{OWL}Tech1", f"{OWL}File", f"{OWL}File", "DE-0001", f"{OWL}SPARTATechnique", "analyzes", "modifies"])
    w.writerow(["Technique 1", f"{OWL}Tech1", f"{OWL}File", f"{OWL}File", "T1003", f"{OWL}SomethingElse", "analyzes", "modifies"])
    w.writerow(["Unknown Name", f"{OWL}Tech2", f"{OWL}File", f"{OWL}File", "T1003", f"{OWL}ATTACKEnterpriseTechnique", "analyzes", "reads"])
    w.writerow(["Technique 3", "javascript:alert(1)", "http://evil.example/x", f"{OWL}File", "T1003", f"{OWL}ATTACKEnterpriseTechnique", "a", "b"])
    w.writerow(["Technique 3", f"{OWL}Tech3", f"{OWL}File", f"{OWL}File", "T1003'; DROP TABLE x;--", f"{OWL}ATTACKEnterpriseTechnique", "a", "b"])
    return buf.getvalue()


def test_ontology_parsing_follows_the_sites_matrix():
    o = d3fend.parse_ontology(ontology())
    assert o["version"] == "1.6.0" and [t[1] for t in o["tactics"]] == TACTICS     # display order
    tech = {t[0]: t for t in o["techniques"]}
    assert "d3f:Clustering" not in tech and "d3f:Old" not in tech                  # analytic / deprecated left out
    assert len(tech) == 7 + 120 + 1                                                 # tops + techniques + the one without an ID
    assert tech["d3f:Tech1"][3] == "d3f:Harden" and tech["d3f:Tech1"][4] == "d3f:HardenTop"  # tactic inherited, parent set
    assert tech["d3f:HardenTop"][4] is None and tech["d3f:NoId"][1] is None
    assert ("d3f:Tech0", "d3f:File", "analyzes") in o["technique_artifacts"]
    arts = {a[0]: a for a in o["artifacts"]}
    assert arts["d3f:ExecutableFile"][2] == "d3f:File" and "d3f:Clustering" not in arts
    assert ("T1003", "enterprise", "OS Credential Dumping") in o["offensive"] and ("T1398", "mobile", "Boot or Logon Initialization Scripts") in o["offensive"]
    assert any(a == "DE-0001" and f == "sparta" for a, f, _n in o["offensive"])   # SPARTA kept (user's choice)
    with pytest.raises(d3fend.D3fendError):
        d3fend.parse_ontology(b"not json")
    with pytest.raises(d3fend.D3fendError):
        d3fend.parse_ontology(ontology(version="x.y"))


def test_mappings_keep_every_framework_and_skip_bad_rows():
    o = d3fend.parse_ontology(ontology())
    rows, skipped = d3fend.parse_mappings(io.StringIO(mappings_csv()), o["label_to_tech"])
    assert skipped["unknown"] == 2 and skipped["bad"] == 1 and skipped["by_parent"] == 1 and "sparta" not in skipped
    assert ("d3f:Tech1", "DE-0001", "sparta", "d3f:File", "d3f:File", "analyzes", "modifies") in rows
    assert ("d3f:Tech0", "T1000", "enterprise", "d3f:File", "d3f:ExecutableFile", "analyzes", "modifies") in rows
    assert ("d3f:Tech2", "T1003", "enterprise", "d3f:File", "d3f:File", "analyzes", "reads") in rows  # by its parent's IRI
    assert all(r[0].startswith("d3f:") and r[3].startswith("d3f:") for r in rows)
    with pytest.raises(d3fend.D3fendError):
        d3fend.parse_mappings(io.StringIO("a,b\n1,2\n"), {})


def test_sync_downloads_mappings_only_for_a_new_version(client):
    seen = []

    def fake(method, url, sink=None, **kw):
        seen.append(url)
        if url == d3fend.ONTO_URL:
            return netguard.SafeResponse(200, httpx.Headers(), ontology(), url)
        assert url == "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.csv"
        sink.write(mappings_csv().encode())
        return netguard.SafeResponse(200, httpx.Headers(), b"", url)

    with get_db() as db:
        db.execute("INSERT INTO attack_techniques (id, name, tactics, domain) VALUES ('T1003', 'OS Credential Dumping', '[]', 'enterprise-attack')")
    with mock.patch("app.d3fend.netguard.request", side_effect=fake):
        out = d3fend.sync()
        again = d3fend.sync()
    assert out["changed"] and out["mappings"] == 1102 and out["per_framework"] == {"enterprise": 1101, "sparta": 1}
    assert out["skipped"] == 3 and out["unknown_attack_ids"] == 1099  # T1000..T2099 minus T1003, which is known
    assert again == {"version": "1.6.0", "changed": False} and len(seen) == 3       # second run: the ontology only
    with get_db() as db:
        counts = {t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]  # noqa: S608 - fixed names
                  for t in ("d3fend_tactics", "d3fend_techniques", "d3fend_artifacts", "d3fend_attack_map", "d3fend_offensive")}
        state = dict(db.execute("SELECT key, value FROM sync_state WHERE key LIKE 'd3fend_%'").fetchall())
        run = db.execute("SELECT source, ok, items FROM sync_runs WHERE source = 'd3fend' ORDER BY id").fetchall()
    assert counts == {"d3fend_tactics": 7, "d3fend_techniques": 128, "d3fend_artifacts": 4, "d3fend_attack_map": 1102, "d3fend_offensive": 3}
    assert state["d3fend_version"] == "1.6.0" and "(enterprise 1101, sparta 1)" in state["d3fend_note"] and "3 rows skipped" in state["d3fend_note"]
    assert [tuple(r) for r in run] == [("d3fend", 1, 1102), ("d3fend", 1, 0)]


def test_sync_refuses_a_failed_or_tiny_download(client):
    def fake(method, url, sink=None, **kw):
        if url == d3fend.ONTO_URL:
            return netguard.SafeResponse(200, httpx.Headers(), ontology(), url)
        sink.write(mappings_csv(5).encode())
        return netguard.SafeResponse(200, httpx.Headers(), b"", url)

    with mock.patch("app.d3fend.netguard.request", side_effect=fake), pytest.raises(d3fend.D3fendError):
        d3fend.sync()
    with mock.patch("app.d3fend.netguard.request", return_value=netguard.SafeResponse(503, httpx.Headers(), b"", "x")), \
            pytest.raises(d3fend.D3fendError):
        d3fend.sync()
    with get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM d3fend_attack_map").fetchone()[0] == 0
        assert [tuple(r) for r in db.execute("SELECT ok FROM sync_runs WHERE source = 'd3fend'")] == [(0,), (0,)]
