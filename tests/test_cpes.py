"""CPE names per CVE (cve_cpes, 2026-12-10): parsing, NVD + CVE List storage, and the one-time refills."""

import io
import json
import zipfile
from unittest import mock

from app import cpe, cve_sync, cvelist
from app.cve_sync import parse_nvd, upsert
from app.db import get_db

from tests.test_vuln_intel import nvd_item, record


def _rows(cid):
    with get_db() as db:
        return [tuple(r) for r in db.execute(
            "SELECT source, cpe, part, vendor, product, version, vs_incl, vs_excl, ve_incl, ve_excl, vulnerable "
            "FROM cve_cpes WHERE cve_id = ? ORDER BY source, cpe", (cid,))]


def _nvd(cid="CVE-2026-1001", matches=None):
    item = nvd_item(cid)
    if matches is not None:
        item["cve"]["configurations"] = [{"nodes": [{"cpeMatch": matches}]}]
    return item


def test_parse_checks_the_cpe_23_format():
    assert cpe.parse("cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*") == \
        ("a", "microsoft", "internet_information_services", "10.0")
    # an escaped colon stays inside its field
    assert cpe.parse(r"cpe:2.3:a:acme:web\:server:*:*:*:*:*:*:*:*") == ("a", "acme", r"web\:server", "*")
    assert cpe.parse("cpe:2.3:x:acme:gw:1:*:*:*:*:*:*:*") is None          # part must be a / o / h
    assert cpe.parse("cpe:2.3:a:acme:gw:1:*:*:*") is None                  # 13 fields
    assert cpe.parse("cpe:/a:acme:gw:1") is None                          # CPE 2.2 URI form
    assert cpe.parse("cpe:2.3:a:n/a:gw:1:*:*:*:*:*:*:*") is None           # junk vendor
    assert cpe.parse("cpe:2.3:a:acme:gw:1:*:*:*:*:*:*:\n") is None         # control characters
    assert cpe.parse(None) is None and cpe.parse("cpe:2.3:" + "a" * 400) is None


def test_nvd_rows_keep_ranges_platforms_and_vulnerable_first():
    matches = [
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:console:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "2.0", "versionEndExcluding": "2.4.1"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:console:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "2.0", "versionEndExcluding": "2.4.1"},              # duplicate
        {"vulnerable": True, "criteria": "not a cpe"},
    ]
    rows = cpe.nvd_rows(_nvd(matches=matches)["cve"])
    assert rows == [("cpe:2.3:a:acme:console:*:*:*:*:*:*:*:*", "a", "acme", "console", "*", "2.0", "", "", "2.4.1", 1),
                    ("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", "o", "linux", "linux_kernel", "-", "", "", "", "", 0)]
    many = [{"vulnerable": i % 2 == 0, "criteria": f"cpe:2.3:o:cisco:ios:{i}:*:*:*:*:*:*:*"} for i in range(1000)]
    capped = cpe.nvd_rows(_nvd(matches=many)["cve"])
    assert len(capped) == cpe.CAP and all(r[-1] == 1 for r in capped)


def test_nvd_upsert_stores_and_replaces_its_cpes(client):
    with get_db() as db:
        upsert(db, [parse_nvd(_nvd())])
    assert _rows("CVE-2026-1001") == [("nvd", "cpe:2.3:a:acme:console:2:*:*:*:*:*:*:*", "a", "acme", "console", "2",
                                       "", "", "", "", 1)]
    newer = _nvd(matches=[{"vulnerable": True, "criteria": "cpe:2.3:a:acme:console:3:*:*:*:*:*:*:*"}])
    with get_db() as db:
        upsert(db, [parse_nvd(newer)])
    assert [r[1] for r in _rows("CVE-2026-1001")] == ["cpe:2.3:a:acme:console:3:*:*:*:*:*:*:*"]


def test_cve_list_and_nvd_cpes_live_side_by_side(client):
    rec = record()
    rec["containers"]["cna"]["affected"][0]["cpes"] = ["cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*", "bogus"]
    with get_db() as db:
        cvelist.store(db, [cvelist.parse_record(rec)])
        upsert(db, [parse_nvd(_nvd())])                       # NVD enriches the CVE List record
    assert {(r[0], r[1]) for r in _rows("CVE-2026-1001")} == {
        ("adp", "cpe:2.3:h:acme:gateway:1.0:*:*:*:*:*:*:*"),
        ("cna", "cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*"),
        ("nvd", "cpe:2.3:a:acme:console:2:*:*:*:*:*:*:*")}
    # a newer CVE List record without CPEs clears only the CNA / ADP rows
    rec2 = record(updated="2026-12-05T10:00:00Z", adp=False)
    with get_db() as db:
        cvelist.store(db, [cvelist.parse_record(rec2)])
    assert [r[0] for r in _rows("CVE-2026-1001")] == ["nvd"]


def test_nvd_cpe_refill_writes_only_cpes_of_stored_cves(client):
    with get_db() as db:
        cvelist.store(db, [cvelist.parse_record(record(adp=False))])
        db.execute("UPDATE cves SET description = 'keep me' WHERE id = 'CVE-2026-1001'")
        cve_sync.set_state(db, "nvd_history_done", "1")
    batch = [parse_nvd(_nvd()), parse_nvd(_nvd("CVE-2026-9999"))]     # the second CVE isn't stored: skipped

    class Client:
        calls = 0

        def iterate(self, params, stop, progress, page_size=0):
            Client.calls += 1
            if Client.calls == 1:
                yield batch

    sync = cve_sync.CveSync()
    errors = []
    assert sync._refill_nvd_cpes(Client(), errors) == 1 and not errors
    assert [r[0] for r in _rows("CVE-2026-1001")] == ["nvd"] and _rows("CVE-2026-9999") == []
    with get_db() as db:
        assert db.execute("SELECT description FROM cves WHERE id = 'CVE-2026-1001'").fetchone()[0] == "keep me"
        assert cve_sync.get_state(db, "nvd_cpe_done") and cve_sync.get_state(db, "nvd_cpe_cursor")


def _archive(records):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        for doc in records:
            cid = doc["cveMetadata"]["cveId"]
            zf.writestr(f"cves/2026/1xxx/{cid}.json", json.dumps(doc))
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("cves.zip", inner.getvalue())
    return outer.getvalue()


def test_cve_list_cpe_refill_reads_the_archive_and_touches_only_cpes(client):
    with get_db() as db:
        cvelist.store(db, [cvelist.parse_record(record())])
        db.execute("DELETE FROM cve_cpes")                                 # as before cve_cpes existed
        db.execute("UPDATE cves SET title = 'keep me' WHERE id = 'CVE-2026-1001'")
        cve_sync.set_state(db, "cvelist_backfill_done", "old-tag")
    assert cvelist.cvelist_sync.cpe_refill_due()
    blob = _archive([record(), record("CVE-2026-1002")])                   # 1002 isn't stored: skipped
    rel = [{"tag": "t2", "day": "2026-12-09", "assets": {"2026-12-09_all_CVEs_at_midnight.zip.zip": "https://example.test/a"}}]

    def fake_request(method, url, **kw):
        kw["sink"].write(blob)
        return mock.Mock(status_code=200)

    cvelist.cvelist_sync._stop.clear()
    with mock.patch.object(cvelist, "releases", return_value=rel), mock.patch.object(cvelist.netguard, "request", fake_request):
        assert cvelist.cvelist_sync.backfill(cpe_only=True) == 1
    assert [r[0] for r in _rows("CVE-2026-1001")] == ["adp"] and _rows("CVE-2026-1002") == []
    with get_db() as db:
        assert db.execute("SELECT title FROM cves WHERE id = 'CVE-2026-1001'").fetchone()[0] == "keep me"
        assert db.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 1
        assert cve_sync.get_state(db, "cvelist_cpe_done") == "t2"
        assert cve_sync.get_state(db, "cvelist_backfill_done") == "old-tag"   # the full read isn't redone
    assert not cvelist.cvelist_sync.cpe_refill_due()


def test_fresh_installs_skip_the_refills(client):
    """A first full read stores CPEs itself, so it marks the refill done."""
    with get_db() as db:
        assert not cve_sync.get_state(db, "cvelist_cpe_done")
    assert not cvelist.cvelist_sync.cpe_refill_due()                         # no full read yet: nothing to refill
