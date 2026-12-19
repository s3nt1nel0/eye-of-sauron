"""📺 Videos ⤓ export / ⤒ import: move a library between apps (OPML with an eos:library section), merging safely."""

import json
import time

from test_video_dedupe import CH, PL

CH2 = "UC" + "B" * 22
HEADERS = {"Content-Type": "text/xml"}


def _library():
    """A small library: a channel and a playlist (in a folder), a saved single video, a group with two videos and the
    playlist filed in it, a channel group, a ★ favourite channel, a custom topic, ★ / ✓ marks."""
    from app.db import get_db

    now = int(time.time())
    with get_db() as db:
        folder = db.execute("INSERT INTO folders (name) VALUES ('Security')").lastrowid
        ch = db.execute("INSERT INTO feeds (folder_id, title, custom_title, url, created_at, kind, source, retention_days, max_articles) "
                        "VALUES (?, 'John Hammond', 1, ?, ?, 'youtube', ?, 365, 0)",
                        (folder, f"https://www.youtube.com/feeds/videos.xml?channel_id={CH}", now,
                         json.dumps({"kind": "youtube", "channel_id": CH}))).lastrowid
        pl = db.execute("INSERT INTO feeds (folder_id, title, custom_title, url, created_at, kind, source, retention_days, max_articles) "
                        "VALUES (?, 'My course', 1, ?, ?, 'youtube', ?, 0, 0)",
                        (folder, f"https://www.youtube.com/feeds/videos.xml?playlist_id={PL}", now,
                         json.dumps({"kind": "youtube", "playlist_id": PL}))).lastrowid
        ids = []
        for i, (feed, cid) in enumerate([(ch, CH), (ch, CH), (ch, CH), (pl, CH2)]):
            vid = f"VIDEO{i:06d}"
            aid = db.execute("INSERT INTO articles (feed_id, guid, title, content_html, fetched_at, sort_ts, published) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?)",
                             (feed, f"yt:video:{vid}", f"Video {i}", f"<p>Line one {i}<br>Line two</p>", now, now - i, now - i)).lastrowid
            db.execute("INSERT INTO videos (article_id, video_id, channel_id, channel_title, duration_s, views, published) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", (aid, vid, cid, "John Hammond" if cid == CH else "Other", 600 + i, 1000 * i, now - i))
            ids.append(aid)
        db.execute("UPDATE articles SET is_starred = 1, starred_at = ? WHERE id = ?", (now, ids[0]))
        db.execute("UPDATE articles SET is_read = 1 WHERE id = ?", (ids[1],))
        g = db.execute("INSERT INTO video_groups (name, description, created_at) VALUES ('Malware', 'RE videos', ?)", (now,)).lastrowid
        db.execute("INSERT INTO video_group_items (group_id, article_id, position, added_at) VALUES (?, ?, 0, ?), (?, ?, 1, ?)",
                   (g, ids[2], now, g, ids[3], now))
        db.execute("INSERT INTO video_group_playlists (feed_id, group_id, added_at) VALUES (?, ?, ?)", (pl, g, now))
        cg = db.execute("INSERT INTO channel_groups (name, created_at) VALUES ('Red team', ?)", (now,)).lastrowid
        db.execute("INSERT INTO channel_group_members (group_id, channel_key) VALUES (?, ?), (?, ?)", (cg, CH, cg, f"feed:{pl}"))
        db.execute("INSERT INTO favorite_channels (channel_key, created_at) VALUES (?, ?)", (CH, now))
        db.execute("INSERT INTO topics (name, keywords, color, enabled) VALUES ('Ghidra', ?, '#112233', 1)", (json.dumps(["ghidra"]),))
    return ch, pl, ids


def _state():
    from app.db import get_db

    with get_db() as db:
        q = lambda sql: sorted(tuple(r) for r in db.execute(sql).fetchall())  # noqa: E731
        return {
            "feeds": q("SELECT f.title, f.url, f.retention_days, fo.name FROM feeds f LEFT JOIN folders fo ON fo.id = f.folder_id "
                       "WHERE f.kind = 'youtube' AND f.url NOT LIKE '%#eye-of-sauron-saved-videos'"),
            "marks": q("SELECT v.video_id, a.is_starred, a.is_read FROM videos v JOIN articles a ON a.id = v.article_id "
                       "WHERE a.is_starred = 1 OR a.is_read = 1"),
            "groups": q("SELECT g.name, g.description, v.video_id, i.position FROM video_groups g JOIN video_group_items i ON i.group_id = g.id "
                        "JOIN videos v ON v.article_id = i.article_id"),
            "group_playlists": q("SELECT g.name, f.url FROM video_group_playlists p JOIN video_groups g ON g.id = p.group_id "
                                 "JOIN feeds f ON f.id = p.feed_id"),
            "channel_groups": q("SELECT g.name, CASE WHEN m.channel_key LIKE 'feed:%' THEN f.url ELSE m.channel_key END "
                                "FROM channel_groups g JOIN channel_group_members m ON m.group_id = g.id "
                                "LEFT JOIN feeds f ON 'feed:' || f.id = m.channel_key"),
            "favorites": q("SELECT channel_key FROM favorite_channels WHERE channel_key LIKE 'UC%'"),
            "topics": q("SELECT name, keywords, color FROM topics WHERE builtin = 0"),
        }


def _wipe():
    from app.db import get_db

    with get_db() as db:
        for sql in ("DELETE FROM video_groups", "DELETE FROM channel_groups", "DELETE FROM favorite_channels",
                    "DELETE FROM topics WHERE builtin = 0", "DELETE FROM feeds WHERE kind = 'youtube'",
                    "DELETE FROM article_tombstones"):
            db.execute(sql)


def test_export_then_import_recreates_the_library(authed):
    _library()
    before = _state()
    r = authed.get("/api/v1/library/export")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    data = r.content
    assert b"<eos:library" in data and b"xmlUrl=\"https://www.youtube.com/feeds/videos.xml?channel_id=" in data
    _wipe()
    empty = _state()
    # the preview tells what would happen and changes nothing
    p = authed.post("/api/v1/library/import", content=data, headers=HEADERS)
    assert p.status_code == 200, p.text
    plan = p.json()
    assert plan["applied"] is False and plan["channels_new"] == 1 and plan["playlists_new"] == 1
    assert plan["groups_new"] == 1 and plan["topics_new"] == 1 and plan["videos_new"] == 4 and plan["starred"] == 1
    assert "_new_feed_ids" not in plan and _state() == empty
    # the import itself
    r = authed.post("/api/v1/library/import?apply=true", content=data, headers=HEADERS)
    assert r.status_code == 200 and r.json()["applied"] is True
    assert _state() == before
    # importing the same file again changes nothing (everything is merged / skipped)
    again = authed.post("/api/v1/library/import?apply=true", content=data, headers=HEADERS).json()
    assert again["channels_new"] == again["playlists_new"] == again["videos_new"] == again["groups_new"] == 0
    assert again["feeds_existing"] == 2 and again["groups_joined"] == 1
    assert _state() == before


def test_import_merges_with_what_is_there(authed):
    _ch, _pl, ids = _library()
    data = authed.get("/api/v1/library/export").content
    from app.db import get_db

    with get_db() as db:  # here: the star is gone, the group has another video, the video 2 was removed with 🗑
        db.execute("UPDATE articles SET is_starred = 0 WHERE id = ?", (ids[0],))
        db.execute("DELETE FROM video_group_items WHERE article_id = ?", (ids[3],))
    assert authed.delete(f"/api/v1/library/videos/{ids[2]}").status_code == 200
    res = authed.post("/api/v1/library/import?apply=true", content=data, headers=HEADERS).json()
    assert res["starred"] == 1 and res["videos_removed"] == 1 and res["group_videos"] == 1
    with get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM videos WHERE video_id = 'VIDEO000002'").fetchone()[0] == 0  # stays removed


def test_import_refuses_unsafe_or_wrong_files(authed):
    bomb = (b'<?xml version="1.0"?><!DOCTYPE opml [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>'
            b"<opml><body><outline text='&b;'/></body></opml>")
    xxe = (b'<?xml version="1.0"?><!DOCTYPE opml [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b"<opml><body><outline text='&x;'/></body></opml>")
    for bad in (bomb, xxe, b"not xml", b"<rss><channel/></rss>", b"<opml version='2.0'/>"):
        assert authed.post("/api/v1/library/import", content=bad, headers=HEADERS).status_code == 422, bad[:30]
    assert authed.post("/api/v1/library/import", content=b"", headers=HEADERS).status_code == 422
    from app.config import get_settings

    big = b"<opml><body>" + b" " * (get_settings().max_opml_bytes + 10) + b"</body></opml>"
    assert authed.post("/api/v1/library/import", content=big, headers=HEADERS).status_code == 413


def test_import_validates_every_value(authed):
    """Hand-made entries: only YouTube ids that pass validation get in; feed addresses are rebuilt from them."""
    ns = 'xmlns:eos="https://github.com/s3nt1nel0/eye-of-sauron/ns/opml"'
    doc = f"""<?xml version="1.0"?><opml version="2.0" {ns}><head><eos:library version="1">
      <eos:favorite channel="UC-not-valid"/>
      <eos:topic name="Bad" keywords="not json"/>
      <eos:topic name="Bad colour" keywords='["x1"]' color="red;background:url(x)"/>
      <eos:video id="javascript:alert(1)" title="x"/>
      <eos:video id="dQw4w9WgXcQ" title="&lt;img src=x onerror=alert(1)&gt;" channelId="nope" published="99999999999999" duration="-5"/>
      <eos:videoGroup name=""><eos:item video="dQw4w9WgXcQ"/></eos:videoGroup>
    </eos:library></head><body>
      <outline type="rss" xmlUrl="https://example.com/feed.xml" title="Blog"/>
      <outline type="rss" xmlUrl="https://www.youtube.com/feeds/videos.xml?channel_id={CH2}" title="Ok" eos:kind="youtube"
               eos:source='{{"kind":"youtube","channel_id":"{CH2}"}}'/>
      <outline type="rss" xmlUrl="http://127.0.0.1/admin" title="Local" eos:kind="youtube" eos:source='{{"kind":"youtube","channel_id":"x"}}'/>
    </body></opml>""".encode()
    r = authed.post("/api/v1/library/import?apply=true", content=doc, headers=HEADERS)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["channels_new"] == 1 and res["not_youtube"] >= 1 and res["invalid"] >= 3 and res["favorites"] == 0
    from app.db import get_db

    with get_db() as db:
        urls = [r[0] for r in db.execute("SELECT url FROM feeds WHERE kind = 'youtube' AND url NOT LIKE '%#eye-of-sauron%'")]
        assert urls == [f"https://www.youtube.com/feeds/videos.xml?channel_id={CH2}"]
        t = db.execute("SELECT color FROM topics WHERE name = 'Bad colour'").fetchone()
        assert t is not None and t[0] == "#64748b"                                   # a bad colour falls back
        v = db.execute("SELECT a.title, a.content_html, v.channel_id, a.published, v.duration_s FROM videos v "
                       "JOIN articles a ON a.id = v.article_id WHERE v.video_id = 'dQw4w9WgXcQ'").fetchone()
        assert v["channel_id"] is None and v["published"] is None and v["duration_s"] is None
        assert "<img src=x" not in (v["content_html"] or "") and "onerror" not in (v["content_html"] or "")
        assert db.execute("SELECT COUNT(*) FROM video_groups").fetchone()[0] == 0


def test_export_and_import_need_sign_in(client):
    assert client.get("/api/v1/library/export").status_code in (401, 403)
    assert client.post("/api/v1/library/import", content=b"<opml/>", headers=HEADERS).status_code in (401, 403)


def test_a_large_library_file_is_accepted_up_to_the_import_limit(authed):
    """The app-wide body limit is small; the Videos import gets the OPML limit (like the other imports)."""
    from app.config import get_settings

    pad = b"<!--" + b"x" * (get_settings().max_body_bytes + 1000) + b"-->"
    doc = b"<?xml version='1.0'?><opml version='2.0'><head>" + pad + b"</head><body/></opml>"
    assert len(doc) < get_settings().max_opml_bytes
    r = authed.post("/api/v1/library/import", content=doc, headers=HEADERS)
    assert r.status_code == 200, r.status_code
