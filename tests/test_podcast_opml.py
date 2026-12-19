"""🎙 Podcasts ⤓ export / ⇪ import: a standard podcast OPML any app reads, Eye of Sauron's own show settings and
(optionally) played / starred episodes, a preview that changes nothing, and an import that only adds ticked shows."""

import json

import pytest

from app import podcast_opml
from app.db import get_db, now

NS = "https://github.com/s3nt1nel0/eye-of-sauron/ns/opml"
CHAN = "UC" + "b" * 22


def _feed(title, url, **cols):
    keys = ["title", "url", "created_at", *cols]
    with get_db() as db:
        return db.execute(f"INSERT INTO feeds ({', '.join(keys)}) VALUES ({', '.join('?' * len(keys))})",
                          [title, url, now(), *cols.values()]).lastrowid


def _episode(feed_id, guid, read=0, starred=0):
    with get_db() as db:
        return db.execute("INSERT INTO articles (feed_id, guid, title, fetched_at, sort_ts, is_read, is_starred) "
                          "VALUES (?, ?, ?, ?, ?, ?, ?)", (feed_id, guid, guid, now(), now(), read, starred)).lastrowid


def _row(url):
    with get_db() as db:
        return db.execute("SELECT * FROM feeds WHERE url = ?", (url,)).fetchone()


@pytest.fixture()
def sync_threads(monkeypatch):
    """Run the import's background thread at once, and fake the show's first download."""
    class Now:
        def __init__(self, target, **_):
            self.target = target

        def start(self):
            self.target()

    monkeypatch.setattr(podcast_opml.threading, "Thread", Now)
    from app import fetcher

    def fake_fetch(feed_id):
        for g in ("n1", "n2", "n3"):
            _episode(feed_id, g)
        return {"new": 3}

    monkeypatch.setattr(fetcher, "fetch_feed", fake_fetch)


def _library():
    a = _feed("Darknet Diaries", "https://feeds.example/darknet.xml", kind="podcast", retention_days=0, refresh_minutes=120,
              custom_title=1, site_url="https://darknet.example/")
    b = _feed("Risky Business", "https://risky.example/feed", kind="podcast", retention_days=365, enabled=0)
    _feed("News", "https://news.example/rss")                       # an article feed: never in the podcast list
    with get_db() as db:
        db.execute("INSERT INTO podcast_youtube (feed_id, sources, how, detected_at) VALUES (?, ?, 'manual', ?)",
                   (a, json.dumps([{"kind": "channel", "id": CHAN, "title": "Darknet <b>"}]), now()))
        db.execute("INSERT INTO podcast_youtube (feed_id, sources, how, detected_at) VALUES (?, '[]', 'none', ?)", (b, now()))
    _episode(a, "d1", read=1)
    _episode(a, "d2", starred=1)
    _episode(a, "d3")
    _episode(b, "r1", read=1, starred=1)
    return a, b


def test_export_is_a_standard_podcast_opml_with_settings(authed):
    _library()
    r = authed.get("/api/v1/podcasts/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/x-opml")
    assert 'filename="podcasts.opml"' in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    xml = r.text
    assert xml.count('type="rss"') == 2 and "news.example" not in xml        # podcasts only
    assert 'xmlUrl="https://feeds.example/darknet.xml"' in xml and 'htmlUrl="https://darknet.example/"' in xml
    assert 'eos:retention="365"' in xml and 'eos:enabled="0"' in xml and 'eos:refresh="120"' in xml
    assert CHAN in xml and "eos:episode" not in xml                          # no history unless asked


def test_export_with_history_lists_only_played_and_starred(authed):
    _library()
    xml = authed.get("/api/v1/podcasts/export?history=true").text
    assert xml.count("<eos:episode") == 3
    assert 'guid="d1" played="1"' in xml and 'guid="d2" starred="1"' in xml and 'guid="r1" played="1" starred="1"' in xml
    assert 'guid="d3"' not in xml


def test_round_trip_restores_shows_settings_youtube_and_history(authed, sync_threads):
    a, b = _library()
    exported = authed.get("/api/v1/podcasts/export?history=true").text
    with get_db() as db:
        db.execute("DELETE FROM feeds WHERE kind = 'podcast'")
    pv = authed.post("/api/v1/podcasts/import", json={"opml": exported, "preview": True}).json()
    assert pv["counts"] == {"new": 2} and pv["has_history"] and pv["from_eos"]
    assert _row("https://feeds.example/darknet.xml") is None                 # the preview wrote nothing
    urls = [s["url"] for s in pv["shows"]]
    r = authed.post("/api/v1/podcasts/import", json={"opml": exported, "urls": urls, "history": True}).json()
    assert r == {"added": 2, "moved": 0, "skipped": 0, "marked": 0, "waiting": 3}
    d, k = _row("https://feeds.example/darknet.xml"), _row("https://risky.example/feed")
    assert d["kind"] == "podcast" and d["retention_days"] == 0 and d["refresh_minutes"] == 120 and d["custom_title"] == 1
    assert d["site_url"] == "https://darknet.example/" and d["title"] == "Darknet Diaries"
    assert k["retention_days"] == 365 and k["enabled"] == 0
    with get_db() as db:
        yt = {r["feed_id"]: (r["how"], json.loads(r["sources"])) for r in db.execute("SELECT * FROM podcast_youtube")}
        assert yt[d["id"]] == ("manual", [{"kind": "channel", "id": CHAN, "title": "Darknet"}])   # title sanitised
        assert yt[k["id"]] == ("none", [])
        # the fake first download made n1..n3 - none of the exported GUIDs, so no marks; now a matching run:
    with get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM articles WHERE is_read = 1 OR is_starred = 1").fetchone()[0] == 0


def test_marks_apply_after_the_first_download(authed, sync_threads):
    opml = (f'<?xml version="1.0"?><opml version="2.0" xmlns:eos="{NS}"><body>'
            '<outline type="rss" text="S" xmlUrl="https://s.example/feed" eos:kind="podcast">'
            '<eos:episode guid="n2" played="1"/><eos:episode guid="n3" starred="1"/><eos:episode guid="gone" played="1"/>'
            "</outline></body></opml>")
    r = authed.post("/api/v1/podcasts/import", json={"opml": opml, "urls": ["https://s.example/feed"], "history": True}).json()
    assert r["added"] == 1 and r["waiting"] == 3
    with get_db() as db:
        marks = {x["guid"]: (x["is_read"], x["is_starred"], x["starred_at"] is not None)
                 for x in db.execute("SELECT guid, is_read, is_starred, starred_at FROM articles")}
    assert marks == {"n1": (0, 0, False), "n2": (1, 0, False), "n3": (0, 1, True)}


def test_history_is_ignored_unless_ticked_and_never_unplays(authed, sync_threads):
    fid = _feed("S", "https://s.example/feed", kind="podcast")
    _episode(fid, "x1", read=1)
    _episode(fid, "x2")
    opml = (f'<opml version="2.0" xmlns:eos="{NS}"><body><outline xmlUrl="https://s.example/feed" eos:kind="podcast">'
            '<eos:episode guid="x2" played="1"/></outline></body></opml>')
    r = authed.post("/api/v1/podcasts/import", json={"opml": opml, "urls": ["https://s.example/feed"]}).json()
    assert r["skipped"] == 1 and r["marked"] == 0                     # already followed, history not ticked
    r = authed.post("/api/v1/podcasts/import", json={"opml": opml, "urls": ["https://s.example/feed"], "history": True}).json()
    assert r["marked"] == 1
    with get_db() as db:
        assert dict(db.execute("SELECT guid, is_read FROM articles").fetchall()) == {"x1": 1, "x2": 1}


def test_other_apps_opml_folders_dupes_and_non_podcasts(authed):
    opml = ('<?xml version="1.0" encoding="utf-8"?><opml version="1.0"><head><title>Pocket Casts</title></head><body>'
            '<outline text="feeds">'
            '<outline type="rss" text="Show A" xmlUrl="https://a.example/rss"/>'
            '<outline text="Security"><outline type="rss" text="Show B" xmlUrl="https://b.example/rss"/></outline>'
            '<outline type="rss" text="Show A again" xmlUrl="https://a.example/rss"/>'
            f'<outline type="rss" text="A channel" xmlUrl="https://www.youtube.com/feeds/videos.xml?channel_id={CHAN}"/>'
            '<outline type="rss" text="Reddit" xmlUrl="https://www.reddit.com/r/netsec/.rss"/>'
            '<outline type="rss" text="Bad" xmlUrl="javascript:alert(1)"/>'
            '<outline type="rss" text="Local" xmlUrl="file:///etc/passwd"/>'
            "</outline></body></opml>")
    pv = authed.post("/api/v1/podcasts/import", json={"opml": opml, "preview": True}).json()
    by_url = {s["url"]: s["status"] for s in pv["shows"]}
    assert by_url["https://a.example/rss"] == "new" and by_url["https://b.example/rss"] == "new"
    assert pv["counts"] == {"new": 2, "not_podcast": 2, "invalid": 2} and not pv["has_history"] and not pv["from_eos"]
    r = authed.post("/api/v1/podcasts/import", json={"opml": opml, "urls": list(by_url), "retention_days": 90}).json()
    assert r["added"] == 2 and r["skipped"] == 4
    a = _row("https://a.example/rss")
    assert a["kind"] == "podcast" and a["retention_days"] == 90 and a["title"] == "Show A" and a["next_fetch"] == 0
    assert _row(f"https://www.youtube.com/feeds/videos.xml?channel_id={CHAN}") is None


def test_only_ticked_shows_are_added_and_article_feeds_move(authed):
    old = _feed("Was an article feed", "https://m.example/rss", kind="rss", retention_days=30)
    with get_db() as db:
        db.execute("INSERT INTO article_tombstones (feed_id, guid, manual, removed_at) VALUES (?, 'g', 0, ?)", (old, now()))
    opml = ('<opml version="2.0"><body><outline xmlUrl="https://m.example/rss" text="M"/>'
            '<outline xmlUrl="https://n.example/rss" text="N"/></body></opml>')
    pv = authed.post("/api/v1/podcasts/import", json={"opml": opml, "preview": True}).json()
    assert {s["url"]: s["status"] for s in pv["shows"]} == {"https://m.example/rss": "move", "https://n.example/rss": "new"}
    r = authed.post("/api/v1/podcasts/import", json={"opml": opml, "urls": ["https://m.example/rss"]}).json()
    assert r["moved"] == 1 and r["added"] == 0 and _row("https://n.example/rss") is None
    m = _row("https://m.example/rss")
    assert m["kind"] == "podcast" and m["retention_days"] == 30
    with get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM article_tombstones WHERE feed_id = ?", (old,)).fetchone()[0] == 0


@pytest.mark.parametrize("doc", [
    '<?xml version="1.0"?><!DOCTYPE opml [<!ENTITY x SYSTEM "file:///etc/passwd">]><opml><body><outline xmlUrl="https://a.example/&x;"/></body></opml>',
    '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><opml><body>&b;</body></opml>',
    "<rss><channel/></rss>",
    "not xml at all",
    "<opml><head/></opml>",
])
def test_unsafe_or_wrong_files_are_refused(authed, doc):
    r = authed.post("/api/v1/podcasts/import", json={"opml": doc, "preview": True})
    assert r.status_code == 422, r.text


def test_import_needs_sign_in_csrf_and_has_a_size_cap(client, authed):
    opml = '<opml><body><outline xmlUrl="https://a.example/rss"/></body></opml>'
    csrf = authed.headers.pop("X-CSRF-Token")
    assert authed.post("/api/v1/podcasts/import", json={"opml": opml, "preview": True}).status_code == 403
    authed.headers["X-CSRF-Token"] = csrf
    huge = "<opml><body>" + "<outline/>" * 700_000 + "</body></opml>"    # > the 5 MB OPML cap
    assert authed.post("/api/v1/podcasts/import", json={"opml": huge, "preview": True}).status_code == 413
    assert authed.post("/api/v1/podcasts/import", json={"opml": opml, "urls": ["x"] * 2001}).status_code == 422
    assert authed.post("/api/v1/podcasts/import", json={"opml": opml, "extra": 1}).status_code == 422   # strict body
    authed.post("/api/v1/auth/logout")
    authed.headers.pop("X-CSRF-Token", None)
    assert authed.get("/api/v1/podcasts/export").status_code == 401
    assert authed.post("/api/v1/podcasts/import", json={"opml": opml}).status_code in (401, 403)


def test_youtube_values_from_a_file_are_validated():
    assert podcast_opml._youtube('{"how":"evil","sources":[]}') is None
    assert podcast_opml._youtube("{not json") is None
    got = podcast_opml._youtube(json.dumps({"how": "manual", "sources": [
        {"kind": "channel", "id": "UCshort"}, {"kind": "playlist", "id": "PL../../x"},
        {"kind": "channel", "id": CHAN, "title": 5}, {"kind": "video", "id": "dQw4w9WgXcQ"}]}))
    assert got == {"how": "manual", "sources": [{"kind": "channel", "id": CHAN, "title": CHAN}]}
