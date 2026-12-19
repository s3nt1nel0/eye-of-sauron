"""📺 Videos export / import: move a video library from one Eye of Sauron app to another (e.g. PC -> Proxmox).

The file is OPML 2.0, so other YouTube apps can read its channel list:

* ``<body>``: one ``<outline type="rss" xmlUrl="https://www.youtube.com/feeds/videos.xml?channel_id=…">`` per followed
  channel or playlist, inside its folder, with the same ``eos:*`` attributes as the Settings OPML export (kind, source,
  retention, custom name…) plus ``eos:favorite`` and ``eos:order``.
* ``<head><eos:library>``: what only Eye of Sauron understands - your video groups (their videos and the playlists
  filed in them), ★ favourite channels, channel groups, your own topics, and the videos that are grouped, ★ starred,
  ✓ watched or saved one by one (with their title, channel, date, length and description, so the importing app can
  recreate them without asking YouTube).

Importing merges: channels and playlists already followed are skipped, groups / channel groups / topics with the same
name are joined, marks are only ever added (never cleared), videos you removed with 🗑 on the importing app stay
removed. The file is untrusted input: parsed with defusedxml (no DTDs, no entities), every value is validated and
capped, feed addresses are rebuilt from validated YouTube ids, and a preview runs the whole import inside a transaction
that is rolled back.
"""

from __future__ import annotations

import json
import re
import sqlite3
import xml.etree.ElementTree as ET  # used only to *build* XML, never to parse untrusted input
from email.utils import formatdate

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from app import netguard, opml, sources, topics
from app.db import now
from app.sanitize import to_text

FORMAT = "1"
MAX_FEEDS = opml.MAX_IMPORT_FEEDS      # 5000
MAX_VIDEOS = 20_000
MAX_GROUPS = 2_000
MAX_GROUP_ENTRIES = 50_000             # videos + playlists filed in groups, all groups together
MAX_CHANNEL_GROUPS = 500
MAX_MEMBERS = 20_000
MAX_TOPICS_IN = 200
MAX_FAVORITES = 5_000
DESCRIPTION_MAX = 5_000
SAMPLE = 200                           # names listed in the preview, per list
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_DURATION_LINE = re.compile(r"^Duration \d+:\d{2}:\d{2}\s*")
_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")


def _q(name: str) -> str:
    return opml._q(name)  # noqa: SLF001 - same namespace as the Settings OPML


# ============================================================================ export
def export_videos(db: sqlite3.Connection) -> bytes:
    from app.api.library import _description_text  # plain text with line breaks (the card's More)

    root = ET.Element("opml", version="2.0")
    head = ET.SubElement(root, "head")
    ET.SubElement(head, "title").text = "Eye of Sauron videos"
    ET.SubElement(head, "dateCreated").text = formatdate(now(), usegmt=True)
    lib = ET.SubElement(head, _q("library"), version=FORMAT)
    body = ET.SubElement(root, "body")

    saved = db.execute("SELECT id FROM feeds WHERE url = ?", (sources.SAVED_VIDEOS_URL,)).fetchone()
    saved_id = saved[0] if saved else None
    favs = {r[0] for r in db.execute("SELECT channel_key FROM favorite_channels")}
    order = {r[0]: r[1] for r in db.execute("SELECT ref, position FROM video_group_order")}
    folders = {r["id"]: r["name"] for r in db.execute("SELECT id, name FROM folders")}
    folder_nodes: dict[int, ET.Element] = {}
    url_of: dict[int, str] = {}

    for feed in db.execute(
            "SELECT id, title, custom_title, url, folder_id, source, refresh_minutes, retention_days, max_articles, "
            "enabled, translate_titles FROM feeds WHERE kind = 'youtube' AND url != ? ORDER BY title COLLATE NOCASE",
            (sources.SAVED_VIDEOS_URL,)):
        url_of[feed["id"]] = feed["url"]
        parent = body
        if feed["folder_id"] in folders:
            if feed["folder_id"] not in folder_nodes:
                name = folders[feed["folder_id"]]
                folder_nodes[feed["folder_id"]] = ET.SubElement(body, "outline", text=name, title=name)
            parent = folder_nodes[feed["folder_id"]]
        attrs = {"type": "rss", "text": feed["title"] or feed["url"], "title": feed["title"] or feed["url"],
                 "xmlUrl": feed["url"], _q("kind"): "youtube"}
        if feed["source"]:
            attrs[_q("source")] = feed["source"]
        for col, name in (("refresh_minutes", "refresh"), ("retention_days", "retention"), ("max_articles", "maxItems")):
            if feed[col] is not None:
                attrs[_q(name)] = str(int(feed[col]))
        if not feed["enabled"]:
            attrs[_q("enabled")] = "0"
        if feed["translate_titles"]:
            attrs[_q("translate")] = "1"
        if feed["custom_title"]:
            attrs[_q("customTitle")] = "1"
        if f"feed:{feed['id']}" in favs:
            attrs[_q("favorite")] = "1"
        if f"p:{feed['id']}" in order:
            attrs[_q("order")] = str(int(order[f"p:{feed['id']}"]))
        ET.SubElement(parent, "outline", attrs)

    for key in sorted(k for k in favs if re.match(sources.CHANNEL_ID, k)):
        ET.SubElement(lib, _q("favorite"), channel=key)

    for g in db.execute("SELECT id, name FROM channel_groups ORDER BY name COLLATE NOCASE"):
        node = ET.SubElement(lib, _q("channelGroup"), name=g["name"])
        for (key,) in db.execute("SELECT channel_key FROM channel_group_members WHERE group_id = ? ORDER BY channel_key", (g["id"],)):
            if re.match(sources.CHANNEL_ID, key):
                ET.SubElement(node, _q("member"), channel=key)
            elif key.startswith("feed:") and key[5:].isdigit() and int(key[5:]) in url_of:
                ET.SubElement(node, _q("member"), feed=url_of[int(key[5:])])

    fav_topics = {r[0] for r in db.execute("SELECT topic_id FROM favorite_topics")}
    for t in db.execute("SELECT id, name, keywords, color, builtin, enabled FROM topics ORDER BY name COLLATE NOCASE"):
        if t["builtin"] and t["id"] not in fav_topics:
            continue  # built-in topics exist in every app: only a ★ on one travels
        attrs = {"name": t["name"]}
        if t["builtin"]:
            attrs["builtin"] = "1"
        else:
            attrs.update(keywords=t["keywords"], color=t["color"], enabled="1" if t["enabled"] else "0")
        if t["id"] in fav_topics:
            attrs["favorite"] = "1"
        ET.SubElement(lib, _q("topic"), attrs)

    for g in db.execute("SELECT id, name, description FROM video_groups ORDER BY name COLLATE NOCASE"):
        attrs = {"name": g["name"]}
        if g["description"]:
            attrs["description"] = g["description"]
        if f"g:{g['id']}" in order:
            attrs["order"] = str(int(order[f"g:{g['id']}"]))
        node = ET.SubElement(lib, _q("videoGroup"), attrs)
        for r in db.execute("SELECT v.video_id, i.position FROM video_group_items i JOIN videos v ON v.article_id = i.article_id "
                            "WHERE i.group_id = ? ORDER BY i.position, i.added_at", (g["id"],)):
            ET.SubElement(node, _q("item"), video=r["video_id"], position=str(int(r["position"] or 0)))
        for (fid,) in db.execute("SELECT feed_id FROM video_group_playlists WHERE group_id = ? ORDER BY added_at", (g["id"],)):
            if fid in url_of:
                ET.SubElement(node, _q("playlist"), feed=url_of[fid])

    rows = db.execute(
        "SELECT a.title, a.content_html, a.text_content, a.is_starred, a.is_read, a.published, a.feed_id, v.video_id, "
        "v.channel_id, v.channel_title, v.duration_s, v.views FROM videos v JOIN articles a ON a.id = v.article_id "
        "WHERE a.is_starred = 1 OR a.is_read = 1 OR a.feed_id = ? "
        "OR a.id IN (SELECT article_id FROM video_group_items) ORDER BY a.id LIMIT ?",
        (saved_id if saved_id is not None else -1, MAX_VIDEOS))
    for r in rows:
        attrs = {"id": r["video_id"], "title": r["title"] or r["video_id"]}
        if r["channel_id"]:
            attrs["channelId"] = r["channel_id"]
        if r["channel_title"]:
            attrs["channel"] = r["channel_title"]
        for col, name in (("published", "published"), ("duration_s", "duration"), ("views", "views")):
            if r[col] is not None:
                attrs[name] = str(int(r[col]))
        if r["is_starred"]:
            attrs["starred"] = "1"
        if r["is_read"]:
            attrs["watched"] = "1"
        if saved_id is not None and r["feed_id"] == saved_id:
            attrs["saved"] = "1"
        node = ET.SubElement(lib, _q("video"), attrs)
        text = _DURATION_LINE.sub("", _description_text(r["content_html"], r["text_content"]))
        if text:
            node.text = text[:DESCRIPTION_MAX]

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


# ============================================================================ import
def _int(value: str | None, lo: int, hi: int) -> int | None:
    value = (value or "").strip()
    if not value.isdigit():
        return None
    n = int(value)
    return n if lo <= n <= hi else None


def _channel(value: str | None) -> str | None:
    value = (value or "").strip()
    return value if re.match(sources.CHANNEL_ID, value) else None


def _desc(text: str | None) -> str:
    return _CONTROL.sub("", (text or "").replace("\r\n", "\n"))[:DESCRIPTION_MAX].strip()


def _parse(data: bytes) -> ET.Element:
    try:
        root = SafeET.fromstring(data, forbid_dtd=True)
    except (DefusedXmlException, ET.ParseError, ValueError) as exc:
        raise ValueError("Not a readable OPML file (or it holds something unsafe)") from exc
    if root.tag.lower() != "opml" or root.find("body") is None:
        raise ValueError("Not an OPML file")
    return root


def import_videos(db: sqlite3.Connection, data: bytes, *, apply: bool) -> dict:
    """Merge an exported video library into this app. With ``apply=False`` nothing is kept (the preview): the work is
    done and rolled back, so the numbers are exactly what an import would do. Returns counts, sample names and, when
    applied, the ids of new feeds / videos / topics (for history loading and tagging)."""
    root = _parse(data)
    ts = now()
    res: dict = {
        "channels_new": 0, "playlists_new": 0, "feeds_existing": 0, "not_youtube": 0, "invalid": 0,
        "videos_new": 0, "videos_existing": 0, "videos_removed": 0, "starred": 0, "watched": 0,
        "groups_new": 0, "groups_joined": 0, "group_videos": 0, "group_playlists": 0,
        "channel_groups_new": 0, "channel_groups_joined": 0, "channel_group_members": 0,
        "favorites": 0, "topics_new": 0, "topics_existing": 0, "truncated": False,
        "new_feeds": [], "new_groups": [], "joined_groups": [], "new_topics": [],
    }
    new_feed_ids: list[int] = []
    new_video_ids: list[int] = []
    new_topic_ids: list[int] = []
    feed_by_url: dict[str, int] = {}

    def resolve_feed(url: str | None) -> int | None:
        if not url:
            return None
        if url in feed_by_url:
            return feed_by_url[url]
        row = db.execute("SELECT id FROM feeds WHERE url = ? AND kind = 'youtube'", (url[:2048],)).fetchone()
        return row[0] if row else None

    def folder_id_for(name: str) -> int | None:
        name = to_text(name, 100)
        if not name:
            return None
        db.execute("INSERT OR IGNORE INTO folders (name) VALUES (?)", (name,))
        return db.execute("SELECT id FROM folders WHERE name = ?", (name,)).fetchone()[0]

    order_rows: list[tuple[str, int]] = []

    # ---- channels and playlists (the OPML body)
    seen = 0

    def walk(node: ET.Element, folder_name: str | None, depth: int) -> None:
        nonlocal seen
        if depth > 10:
            return
        for outline in node.findall("outline"):
            if seen >= MAX_FEEDS:
                res["truncated"] = True
                return
            xml_url = outline.get("xmlUrl") or outline.get("xmlurl")
            label = outline.get("title") or outline.get("text") or ""
            if not xml_url:
                walk(outline, label if depth == 0 else folder_name, depth + 1)
                continue
            seen += 1
            try:
                url = netguard.normalize_url(xml_url)
                feed = opml._described(outline, url) or opml._guessed(url)  # noqa: SLF001 - validated readers
            except (netguard.UnsafeURLError, ValueError, TypeError):
                res["invalid"] += 1
                continue
            if feed is None or feed["kind"] != "youtube":
                res["not_youtube"] += 1
                continue
            try:
                cfg = sources.parse_config(feed["source"])
            except (ValueError, TypeError):
                res["invalid"] += 1
                continue
            if getattr(cfg, "saved", False):
                continue  # the "Saved videos" list travels as single videos
            url = sources.canonical_url(cfg)  # rebuilt from the validated channel / playlist id
            existing = db.execute("SELECT id FROM feeds WHERE url = ?", (url,)).fetchone()
            fid: int | None
            if existing is not None:
                res["feeds_existing"] += 1
                fid = existing[0]
            else:
                title = to_text(label, 300)
                custom = feed["custom_title"] if feed["custom_title"] is not None else bool(title)
                folder = folder_id_for(folder_name) if folder_name else None
                cur = db.execute(
                    "INSERT OR IGNORE INTO feeds (folder_id, title, custom_title, url, created_at, kind, source, "
                    "refresh_minutes, retention_days, max_articles, enabled, translate_titles) "
                    "VALUES (?, ?, ?, ?, ?, 'youtube', ?, ?, ?, ?, ?, ?)",
                    (folder if folder is not None else sources.youtube_folder(db), title or url, 1 if custom and title else 0,
                     url, ts, cfg.model_dump_json(exclude_none=True),
                     feed["refresh_minutes"] or sources.DEFAULT_REFRESH["youtube"],
                     feed["retention_days"] if feed["retention_days"] is not None else 0,
                     feed["max_articles"] if feed["max_articles"] is not None else 0,
                     feed["enabled"], feed["translate_titles"]))
                if cur.rowcount != 1:
                    res["invalid"] += 1
                    continue
                fid = int(cur.lastrowid)
                new_feed_ids.append(fid)
                res["playlists_new" if getattr(cfg, "playlist_id", None) else "channels_new"] += 1
                if len(res["new_feeds"]) < SAMPLE:
                    res["new_feeds"].append(title or url)
            feed_by_url[url] = fid
            feed_by_url[xml_url] = fid
            if outline.get(_q("favorite")) == "1":
                res["favorites"] += db.execute("INSERT OR IGNORE INTO favorite_channels (channel_key, created_at) VALUES (?, ?)",
                                               (f"feed:{fid}", ts)).rowcount
            pos = _int(outline.get(_q("order")), 0, 10**9)
            if pos is not None:
                order_rows.append((f"p:{fid}", pos))

    walk(root.find("body"), None, 0)

    lib = root.find("head/" + _q("library"))
    entries = list(lib) if lib is not None else []

    # ---- ★ favourite channels
    for el in [e for e in entries if e.tag == _q("favorite")][:MAX_FAVORITES]:
        key = _channel(el.get("channel"))
        if key:
            res["favorites"] += db.execute("INSERT OR IGNORE INTO favorite_channels (channel_key, created_at) VALUES (?, ?)",
                                           (key, ts)).rowcount

    # ---- topics (your own keyword topics; a ★ on a built-in one)
    have_topics = db.execute("SELECT COUNT(*) FROM topics").fetchone()[0]
    for el in [e for e in entries if e.tag == _q("topic")][:MAX_TOPICS_IN]:
        name = to_text(el.get("name"), 60)
        if not name:
            res["invalid"] += 1
            continue
        row = db.execute("SELECT id FROM topics WHERE name = ?", (name,)).fetchone()
        if row is None and el.get("builtin") != "1":
            try:
                words = json.loads(el.get("keywords") or "")
                if not isinstance(words, list) or not 1 <= len(words) <= 100 or not all(isinstance(w, str) and 0 < len(w) <= 100 for w in words):
                    raise ValueError("bad keywords")
                words = topics.validate_keywords(words)
            except (ValueError, TypeError):
                res["invalid"] += 1
                continue
            if have_topics >= topics.MAX_TOPICS:
                res["truncated"] = True
                continue
            color = el.get("color") or ""
            cur = db.execute("INSERT INTO topics (name, keywords, color, enabled) VALUES (?, ?, ?, ?)",
                             (name, json.dumps(words), color.lower() if _HEX.match(color) else "#64748b",
                              0 if el.get("enabled") == "0" else 1))
            have_topics += 1
            new_topic_ids.append(int(cur.lastrowid))
            res["topics_new"] += 1
            if len(res["new_topics"]) < SAMPLE:
                res["new_topics"].append(name)
            row = (cur.lastrowid,)
        elif row is not None:
            res["topics_existing"] += 1
        if row is not None and el.get("favorite") == "1":
            db.execute("INSERT OR IGNORE INTO favorite_topics (topic_id, created_at) VALUES (?, ?)", (row[0], ts))

    # ---- channel groups
    members = 0
    for el in [e for e in entries if e.tag == _q("channelGroup")][:MAX_CHANNEL_GROUPS]:
        name = to_text(el.get("name"), 100)
        if not name:
            res["invalid"] += 1
            continue
        row = db.execute("SELECT id FROM channel_groups WHERE name = ?", (name,)).fetchone()
        if row is None:
            gid = int(db.execute("INSERT INTO channel_groups (name, created_at) VALUES (?, ?)", (name, ts)).lastrowid)
            res["channel_groups_new"] += 1
        else:
            gid = row[0]
            res["channel_groups_joined"] += 1
        for m in el.findall(_q("member")):
            if members >= MAX_MEMBERS:
                res["truncated"] = True
                break
            members += 1
            key = _channel(m.get("channel"))
            if key is None:
                fid = resolve_feed(m.get("feed"))
                key = f"feed:{fid}" if fid else None
            if key:
                res["channel_group_members"] += db.execute(
                    "INSERT OR IGNORE INTO channel_group_members (group_id, channel_key) VALUES (?, ?)", (gid, key)).rowcount

    # ---- single videos (grouped, ★ starred, ✓ watched or saved one by one)
    from app.fetcher import store_entries  # local import: the fetcher stack imports a lot

    article_of: dict[str, int] = {}
    saved_feed: int | None = None
    channel_feed: dict[str, int | None] = {}
    video_els = [e for e in entries if e.tag == _q("video")]
    if len(video_els) > MAX_VIDEOS:
        res["truncated"] = True
    for el in video_els[:MAX_VIDEOS]:
        vid = sources.normalize_video_id(el.get("id") or "")
        if not vid:
            res["invalid"] += 1
            continue
        row = db.execute("SELECT article_id FROM videos WHERE video_id = ?", (vid,)).fetchone()
        if row is not None:
            res["videos_existing"] += 1
            aid = row[0]
        else:
            cid = _channel(el.get("channelId"))
            target = None
            if cid:
                if cid not in channel_feed:
                    hit = db.execute("SELECT id FROM feeds WHERE kind = 'youtube' AND json_extract(source, '$.channel_id') = ? "
                                     "ORDER BY id LIMIT 1", (cid,)).fetchone()
                    channel_feed[cid] = hit[0] if hit else None
                target = channel_feed[cid]
            if target is None:
                if saved_feed is None:
                    saved_feed = _saved_feed(db, ts)
                target = saved_feed
            duration = _int(el.get("duration"), 0, 10**7)
            published = _int(el.get("published"), 0, ts + 86400)
            channel_title = to_text(el.get("channel"), 300) or None
            meta = {"video_id": vid, "channel_id": cid, "channel_title": channel_title,
                    "thumbnail": f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg", "duration_s": duration,
                    "views": _int(el.get("views"), 0, 10**13)}
            entry = sources.entry(guid=f"yt:video:{vid}", title=to_text(el.get("title"), 1000) or vid,
                                  link=f"https://www.youtube.com/watch?v={vid}",
                                  html_body=sources.video_html(vid, None, _desc(el.text), duration), ts=published,
                                  author=channel_title)
            ids = store_entries(db, target, [entry], None, ts, video_of=lambda _e, m=meta: m,
                                on_new=lambda d, _e, article_id, pub, m=meta: sources.store_video(d, article_id, m, pub))
            row = db.execute("SELECT article_id FROM videos WHERE video_id = ?", (vid,)).fetchone()
            if row is None:  # removed with 🗑 on this app: stays removed
                res["videos_removed"] += 1
                continue
            aid = row[0]
            if ids:
                new_video_ids.extend(ids)
                res["videos_new"] += 1
            else:
                res["videos_existing"] += 1
        article_of[vid] = aid
        if el.get("starred") == "1":
            res["starred"] += db.execute("UPDATE articles SET is_starred = 1, starred_at = COALESCE(starred_at, ?) "
                                         "WHERE id = ? AND is_starred = 0", (ts, aid)).rowcount
        if el.get("watched") == "1":
            res["watched"] += db.execute("UPDATE articles SET is_read = 1 WHERE id = ? AND is_read = 0", (aid,)).rowcount

    # ---- your video groups
    filed = 0
    for el in [e for e in entries if e.tag == _q("videoGroup")][:MAX_GROUPS]:
        name = to_text(el.get("name"), 100)
        if not name:
            res["invalid"] += 1
            continue
        row = db.execute("SELECT id FROM video_groups WHERE name = ?", (name,)).fetchone()
        if row is None:
            gid = int(db.execute("INSERT INTO video_groups (name, description, created_at) VALUES (?, ?, ?)",
                                 (name, to_text(el.get("description"), 1000), ts)).lastrowid)
            res["groups_new"] += 1
            if len(res["new_groups"]) < SAMPLE:
                res["new_groups"].append(name)
        else:
            gid = row[0]
            res["groups_joined"] += 1
            if len(res["joined_groups"]) < SAMPLE:
                res["joined_groups"].append(name)
        pos = _int(el.get("order"), 0, 10**9)
        if pos is not None:
            order_rows.append((f"g:{gid}", pos))
        for item in el:
            if filed >= MAX_GROUP_ENTRIES:
                res["truncated"] = True
                break
            filed += 1
            if item.tag == _q("item"):
                vid = sources.normalize_video_id(item.get("video") or "")
                aid = article_of.get(vid) if vid else None
                if aid is None and vid:
                    hit = db.execute("SELECT article_id FROM videos WHERE video_id = ?", (vid,)).fetchone()
                    aid = hit[0] if hit else None
                if aid is not None:
                    res["group_videos"] += db.execute(
                        "INSERT OR IGNORE INTO video_group_items (group_id, article_id, position, added_at) VALUES (?, ?, ?, ?)",
                        (gid, aid, _int(item.get("position"), 0, 10**9) or 0, ts)).rowcount
            elif item.tag == _q("playlist"):
                fid = resolve_feed(item.get("feed"))
                if fid is not None:  # a playlist sits in one group: one it is already filed in wins
                    res["group_playlists"] += db.execute(
                        "INSERT OR IGNORE INTO video_group_playlists (feed_id, group_id, added_at) VALUES (?, ?, ?)",
                        (fid, gid, ts)).rowcount

    for ref, pos in order_rows:  # the order you dragged groups and playlists into (yours on this app wins)
        db.execute("INSERT OR IGNORE INTO video_group_order (ref, position) VALUES (?, ?)", (ref, pos))

    if apply:
        res["_new_feed_ids"] = new_feed_ids
        res["_new_video_ids"] = new_video_ids
        res["_new_topic_ids"] = new_topic_ids
    else:
        db.rollback()
    return res


def _saved_feed(db: sqlite3.Connection, ts: int) -> int:
    row = db.execute("SELECT id FROM feeds WHERE url = ?", (sources.SAVED_VIDEOS_URL,)).fetchone()
    if row is not None:
        return int(row[0])
    return int(db.execute(
        "INSERT INTO feeds (title, custom_title, url, refresh_minutes, created_at, kind, source, retention_days, max_articles) "
        "VALUES ('Saved YouTube videos', 0, ?, 10080, ?, 'youtube', ?, 0, 0)",
        (sources.SAVED_VIDEOS_URL, ts, json.dumps({"kind": "youtube", "saved": True}))).lastrowid)
