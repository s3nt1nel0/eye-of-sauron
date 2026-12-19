"""⏸ Videos: where you stopped in a video (shared media_progress table with Podcasts) and Status → In progress."""

from test_video_dedupe import _two_feeds_with_videos


def _ids(authed, **params):
    r = authed.get("/api/v1/library/videos", params={"limit": 50, **params})
    assert r.status_code == 200, r.text
    return {v["id"]: v for v in r.json()["items"]}


def test_progress_lists_started_videos_until_finished(authed):
    _ch, _pl, ids = _two_feeds_with_videos(3)
    a, b, c = ids
    # a: started; b: only 5 s in (not counted); c: never played
    r = authed.put(f"/api/v1/library/videos/{a}/progress", json={"position_s": 120, "duration_s": 600})
    assert r.status_code == 200 and r.json() == {"position_s": 120, "duration_s": 600, "finished": False}
    authed.put(f"/api/v1/library/videos/{b}/progress", json={"position_s": 5, "duration_s": 600})
    got = _ids(authed, state="progress")
    assert set(got) == {a}
    assert got[a]["progress_s"] == 120 and got[a]["duration_s"] == 600   # the player's length fills a missing one
    assert _ids(authed, state="all")[c]["progress_s"] is None
    # shelves and topic counts accept the state too
    assert authed.get("/api/v1/library/shelves", params={"state": "progress"}).status_code == 200
    assert authed.get("/api/v1/library/topic-counts", params={"state": "progress"}).status_code == 200
    # reaching the last 30 s marks it watched and takes it off the list; the position is kept
    r = authed.put(f"/api/v1/library/videos/{a}/progress", json={"position_s": 590, "duration_s": 600})
    assert r.json()["finished"] is True
    assert a not in _ids(authed, state="progress") and a in _ids(authed, state="watched")
    # un-marking it: back in progress only if the place is before the end
    authed.patch(f"/api/v1/articles/{a}", json={"is_read": False})
    authed.put(f"/api/v1/library/videos/{a}/progress", json={"position_s": 300})
    assert a in _ids(authed, state="progress")


def test_marking_watched_takes_a_video_off_in_progress(authed):
    _ch, _pl, ids = _two_feeds_with_videos(1)
    authed.put(f"/api/v1/library/videos/{ids[0]}/progress", json={"position_s": 60, "duration_s": 900})
    authed.patch(f"/api/v1/articles/{ids[0]}", json={"is_read": True})
    assert not _ids(authed, state="progress")


def test_progress_validates_input(authed):
    _ch, _pl, ids = _two_feeds_with_videos(1)
    from app.db import get_db

    with get_db() as db:
        feed = db.execute("SELECT feed_id FROM articles WHERE id = ?", (ids[0],)).fetchone()[0]
        other = db.execute("INSERT INTO articles (feed_id, guid, title, fetched_at, sort_ts) VALUES (?, 'x', 'not a video', 1, 1)",
                           (feed,)).lastrowid
    url = f"/api/v1/library/videos/{ids[0]}/progress"
    for bad in ({"position_s": -1}, {"position_s": 10**7}, {"position_s": 10, "duration_s": 0},
                {"position_s": 10, "extra": 1}, {}):
        assert authed.put(url, json=bad).status_code == 422, bad
    assert authed.put(f"/api/v1/library/videos/{other}/progress", json={"position_s": 10}).status_code == 404
    assert authed.put("/api/v1/library/videos/0/progress", json={"position_s": 10}).status_code == 422
    assert authed.get("/api/v1/library/videos", params={"state": "bogus"}).status_code == 422
    # a position past the known length is clamped to it
    assert authed.put(url, json={"position_s": 5000, "duration_s": 100}).json()["position_s"] == 100


def test_progress_needs_a_signed_in_writer(client):
    assert client.put("/api/v1/library/videos/1/progress", json={"position_s": 10}).status_code in (401, 403)


def test_player_reads_only_youtube_frame_messages():
    """The progress listener trusts nothing but YouTube's player frame, and only two numbers from it."""
    import pathlib as _p

    src = (_p.Path(__file__).resolve().parents[1] / "static" / "sources.js").read_text(encoding="utf-8")
    track = src[src.index("function trackProgress("):src.index("// ======================================================================= topics editor")]
    assert 'const YT_ORIGIN = "https://www.youtube-nocookie.com";' in src
    assert "e.origin !== YT_ORIGIN || e.source !== frame.contentWindow" in track
    assert "JSON.parse(e.data)" in track and "innerHTML" not in track and "eval(" not in track
    assert "Number.isFinite(info.currentTime)" in track and "Number.isFinite(info.duration)" in track
    assert "postMessage(JSON.stringify({ event: \"listening\", id: 1, channel: \"widget\" }), YT_ORIGIN)" in track
