"""⏸ In progress: where you stopped in an episode is saved on the server, so the Status filter lists episodes you
started but haven't finished (the rule shared with 📺 Videos: >= 10 s in, more than 30 s from the end, not played)."""

from app.db import get_db, now

POD = "/api/v1/podcasts"


def _show(title="Show", url="https://pod.example/feed.xml"):
    with get_db() as db:
        return db.execute("INSERT INTO feeds (title, url, created_at, kind) VALUES (?, ?, ?, 'podcast')", (title, url, now())).lastrowid


def _ep(feed_id, guid, duration=1800, read=0):
    with get_db() as db:
        aid = db.execute("INSERT INTO articles (feed_id, guid, title, fetched_at, sort_ts, is_read) VALUES (?, ?, ?, ?, ?, ?)",
                         (feed_id, guid, guid, now(), now(), read)).lastrowid
        db.execute("INSERT INTO episodes (article_id, audio_url, duration_s) VALUES (?, ?, ?)", (aid, f"https://pod.example/{guid}.mp3", duration))
        return aid


def _in_progress(client):
    items = client.get(f"{POD}/episodes?state=in_progress").json()["items"]
    return sorted(i["title"] for i in items)


def test_in_progress_lists_started_unfinished_episodes(authed):
    s = _show()
    started, barely, almost, played, untouched, unknown = (_ep(s, "started"), _ep(s, "barely"), _ep(s, "almost"),
                                                           _ep(s, "played", read=1), _ep(s, "untouched"), _ep(s, "unknown", duration=None))
    for aid, pos in ((started, 600), (barely, 5), (played, 600), (unknown, 300)):
        assert authed.put(f"{POD}/episodes/{aid}/progress", json={"position_s": pos}).json()["played"] is False
    r = authed.put(f"{POD}/episodes/{almost}/progress", json={"position_s": 1780, "duration_s": 1800}).json()
    assert r["played"] is True                                   # the last 30 s count as finished
    assert _in_progress(authed) == ["started", "unknown"]
    assert authed.get(f"{POD}/meta").json()["in_progress"] == 2
    items = {i["title"]: i for i in authed.get(f"{POD}/episodes").json()["items"]}
    assert items["started"]["position_s"] == 600 and items["untouched"]["position_s"] is None
    assert items["almost"]["is_read"] is True


def test_marking_played_takes_it_off_and_unmarking_resumes(authed):
    aid = _ep(_show(), "ep")
    authed.put(f"{POD}/episodes/{aid}/progress", json={"position_s": 120, "duration_s": 1800})
    assert _in_progress(authed) == ["ep"]
    authed.patch(f"/api/v1/articles/{aid}", json={"is_read": True})
    assert _in_progress(authed) == []
    authed.patch(f"/api/v1/articles/{aid}", json={"is_read": False})
    assert _in_progress(authed) == ["ep"]                         # the spot was kept


def test_browser_positions_import_once_and_never_overwrite(authed):
    s = _show()
    a, b, c = _ep(s, "a"), _ep(s, "b"), _ep(s, "c")
    authed.put(f"{POD}/episodes/{a}/progress", json={"position_s": 900})
    r = authed.post(f"{POD}/progress/import", json={"items": [{"id": a, "position_s": 30}, {"id": b, "position_s": 200},
                                                               {"id": c, "position_s": 3}, {"id": 999999, "position_s": 50}]}).json()
    assert r == {"saved": 1}
    with get_db() as db:
        got = dict(db.execute("SELECT article_id, position_s FROM media_progress").fetchall())
    assert got == {a: 900, b: 200}


def test_progress_only_for_podcast_episodes_and_validated(authed, client):
    with get_db() as db:
        news = db.execute("INSERT INTO feeds (title, url, created_at) VALUES ('N', 'https://n.example/rss', ?)", (now(),)).lastrowid
        art = db.execute("INSERT INTO articles (feed_id, guid, title, fetched_at, sort_ts) VALUES (?, 'g', 't', ?, ?)", (news, now(), now())).lastrowid
    assert authed.put(f"{POD}/episodes/{art}/progress", json={"position_s": 50}).status_code == 404
    aid = _ep(_show(), "ep")
    for bad in ({"position_s": -1}, {"position_s": 10**9}, {"position_s": 5, "duration_s": 0}, {"position_s": 5, "x": 1}):
        assert authed.put(f"{POD}/episodes/{aid}/progress", json=bad).status_code == 422
    assert authed.post(f"{POD}/progress/import", json={"items": [{"id": 1, "position_s": 1}] * 2001}).status_code == 422
    assert authed.get(f"{POD}/episodes?state=bogus").status_code == 422
    csrf = authed.headers.pop("X-CSRF-Token")
    assert authed.put(f"{POD}/episodes/{aid}/progress", json={"position_s": 50}).status_code == 403
    authed.headers["X-CSRF-Token"] = csrf
