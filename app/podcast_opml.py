"""🎙 Podcasts ⤓ export / ⇪ import: a podcast OPML list that any podcast app can read and write.

Export: one ``<outline type="rss" xmlUrl=…>`` per show (the standard every podcast app imports), plus Eye of Sauron's own
``eos:*`` attributes (namespace ``app.opml.NS``) with the show's settings: keep time frame, refresh, on/off, its own
title, and its ▶ YouTube channel / playlist. Optionally each show also carries ``<eos:episode guid played starred/>``
for the episodes you played or starred (other apps ignore elements they don't know).

Import: parsed with defusedxml (no DTD, no entities), size-capped by the caller, addresses http(s) only
(``netguard.normalize_url``); nothing is fetched while reading the list. ``preview`` tells, per show, what would
happen; ``apply`` adds only the shows that were ticked. Shows you already follow are skipped, an Articles feed of
the same address moves to Podcasts, and feeds that aren't podcasts (YouTube, social accounts, other Eye of Sauron
kinds) are left out. Played / starred marks are matched by episode GUID: at once for shows already here, and after
the first download for new shows (a background thread).
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import xml.etree.ElementTree as ET  # used only to *build* XML, never to parse untrusted input

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from app import feedkinds, netguard
from app.db import now
from app.opml import NS
from app.sanitize import to_text

log = logging.getLogger(__name__)

MAX_SHOWS = 2000            # shows read from one file
MAX_MARKS = 100_000         # played / starred episodes read from one file
MAX_FEEDS = 5000            # the app's own feed limit (same as ＋ Add)
MAX_DEPTH = 10
PODCAST_FOLDER = "Podcasts"
YT_HOW = ("site", "feed", "videos", "search", "manual", "none")
_CHANNEL = re.compile(r"^UC[A-Za-z0-9_-]{22}$")
_PLAYLIST = re.compile(r"^[A-Za-z0-9_-]{10,64}$")

ET.register_namespace("eos", NS)


def _q(name: str) -> str:
    return f"{{{NS}}}{name}"


# ============================================================================ export
def export(db: sqlite3.Connection, history: bool = False) -> tuple[bytes, dict]:
    """The podcast list as OPML 2.0 bytes, and counts {shows, episodes}."""
    root = ET.Element("opml", version="2.0")
    head = ET.SubElement(root, "head")
    ET.SubElement(head, "title").text = "Eye of Sauron podcasts"
    body = ET.SubElement(root, "body")
    yt = {r["feed_id"]: r for r in db.execute("SELECT feed_id, sources, how FROM podcast_youtube")}
    shows = marks = 0
    for f in db.execute("SELECT id, title, custom_title, url, site_url, refresh_minutes, retention_days, enabled "
                        "FROM feeds WHERE kind = 'podcast' ORDER BY title COLLATE NOCASE"):
        name = f["title"] or f["url"]
        attrs = {"type": "rss", "text": name, "title": name, "xmlUrl": f["url"], _q("kind"): "podcast"}
        if f["site_url"]:
            attrs["htmlUrl"] = f["site_url"]
        for col, key in (("refresh_minutes", "refresh"), ("retention_days", "retention")):
            if f[col] is not None:
                attrs[_q(key)] = str(int(f[col]))
        if not f["enabled"]:
            attrs[_q("enabled")] = "0"
        if f["custom_title"]:
            attrs[_q("customTitle")] = "1"
        y = yt.get(f["id"])
        if y is not None:
            attrs[_q("youtube")] = json.dumps({"how": y["how"], "sources": _yt_sources(y["sources"])}, separators=(",", ":"))
        node = ET.SubElement(body, "outline", attrs)
        shows += 1
        if history:
            for a in db.execute("SELECT guid, is_read, is_starred FROM articles WHERE feed_id = ? "
                                "AND (is_read = 1 OR is_starred = 1) ORDER BY sort_ts", (f["id"],)):
                ep = {"guid": a["guid"]}
                if a["is_read"]:
                    ep["played"] = "1"
                if a["is_starred"]:
                    ep["starred"] = "1"
                ET.SubElement(node, _q("episode"), ep)
                marks += 1
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), {"shows": shows, "episodes": marks}


def _yt_sources(raw) -> list[dict]:
    """A show's YouTube channel / playlist list, validated (from the database or from an imported file)."""
    try:
        items = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return []
    out = []
    for s in items if isinstance(items, list) else []:
        if not isinstance(s, dict):
            continue
        kind, sid = s.get("kind"), s.get("id")
        if not isinstance(sid, str) or not ((kind == "channel" and _CHANNEL.match(sid)) or (kind == "playlist" and _PLAYLIST.match(sid))):
            continue
        out.append({"kind": kind, "id": sid, "title": to_text(s.get("title") if isinstance(s.get("title"), str) else "", 200) or sid})
        if len(out) >= 3:
            break
    return out


# ============================================================================ import
def _int(value: str | None, lo: int, hi: int) -> int | None:
    if value is None or not value.strip().isdigit():
        return None
    n = int(value)
    return n if lo <= n <= hi else None


def _youtube(raw: str | None) -> dict | None:
    if not raw or len(raw) > 4000:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("how") not in YT_HOW:
        return None
    return {"how": data["how"], "sources": _yt_sources(data.get("sources"))}


def parse(data: bytes) -> list[dict]:
    """Every podcast show in the OPML, in file order, each address once. Raises ValueError for a bad document."""
    try:
        root = SafeET.fromstring(data, forbid_dtd=True)
    except (DefusedXmlException, ET.ParseError, ValueError) as exc:
        raise ValueError("That isn't a readable OPML file (or it isn't safe to read)") from exc
    if not isinstance(root.tag, str) or root.tag.lower() != "opml":
        raise ValueError("That isn't an OPML file - export your podcast list as OPML from the other app")
    body = root.find("body")
    if body is None:
        raise ValueError("The OPML file has no shows in it")
    shows: list[dict] = []
    seen: set[str] = set()
    marks = 0

    def walk(node, depth: int) -> None:
        nonlocal marks
        if depth > MAX_DEPTH:
            return
        for o in node.findall("outline"):
            if len(shows) >= MAX_SHOWS:
                return
            raw = o.get("xmlUrl") or o.get("xmlurl") or o.get("url")
            if not raw:
                walk(o, depth + 1)   # a folder / group: its shows count too
                continue
            label = to_text(o.get("title") or o.get("text") or "", 300)
            show = {"title": label, "url": None, "site_url": None, "reason": None, "eos": o.get(_q("kind")) is not None,
                    "retention_days": _int(o.get(_q("retention")), 0, 36500), "refresh_minutes": _int(o.get(_q("refresh")), 5, 10080),
                    "enabled": 0 if o.get(_q("enabled")) == "0" else 1, "custom_title": o.get(_q("customTitle")) == "1" or bool(label),
                    "youtube": _youtube(o.get(_q("youtube"))), "marks": []}
            try:
                show["url"] = netguard.normalize_url(raw)
            except netguard.UnsafeURLError:
                show["url"], show["reason"] = to_text(raw, 300), "invalid"
            site = o.get("htmlUrl") or o.get("htmlurl")
            if site:
                try:
                    show["site_url"] = netguard.normalize_url(site)
                except netguard.UnsafeURLError:
                    pass
            kind = o.get(_q("kind"))
            if show["reason"] is None and kind is not None and kind != "podcast":
                show["reason"] = "not_podcast"      # an Eye of Sauron article feed, channel or account
            elif show["reason"] is None and kind is None:
                g = feedkinds.guess(show["url"])
                if g.get("kind") not in ("rss", "podcast") or g.get("social_platform"):
                    show["reason"] = "not_podcast"  # a YouTube channel, social account… by its address
            for ep in o.findall(_q("episode")):
                if marks >= MAX_MARKS:
                    break
                guid = ep.get("guid") or ""
                played, starred = ep.get("played") == "1", ep.get("starred") == "1"
                if 0 < len(guid) <= 2000 and (played or starred):
                    show["marks"].append((guid, int(played), int(starred)))
                    marks += 1
            if show["url"] in seen:
                continue
            seen.add(show["url"])
            shows.append(show)

    walk(body, 0)
    return shows


def _status(db: sqlite3.Connection, show: dict) -> str:
    """new | followed (already in Podcasts) | move (followed as an Articles feed) | elsewhere | not_podcast | invalid"""
    if show["reason"]:
        return show["reason"]
    row = db.execute("SELECT kind FROM feeds WHERE url = ?", (show["url"],)).fetchone()
    if row is None:
        return "new"
    if row["kind"] == "podcast":
        return "followed"
    return "move" if row["kind"] in (None, "rss") else "elsewhere"


def preview(db: sqlite3.Connection, data: bytes) -> dict:
    """What an import would do, per show - nothing is written."""
    shows = parse(data)
    out, counts = [], {}
    for s in shows:
        st = _status(db, s)
        counts[st] = counts.get(st, 0) + 1
        out.append({"title": s["title"] or s["url"], "url": s["url"], "site_url": s["site_url"], "status": st,
                    "episodes": len(s["marks"]), "settings": s["eos"]})
    return {"shows": out, "counts": counts, "has_history": any(s["marks"] for s in shows),
            "from_eos": any(s["eos"] for s in shows)}


def _folder(db: sqlite3.Connection) -> int:
    db.execute("INSERT OR IGNORE INTO folders (name, position) VALUES (?, 11)", (PODCAST_FOLDER,))
    return db.execute("SELECT id FROM folders WHERE name = ?", (PODCAST_FOLDER,)).fetchone()["id"]


def apply_marks(db: sqlite3.Connection, feed_id: int, marks: list[tuple[str, int, int]]) -> int:
    """Played / starred by episode GUID (never un-plays or un-stars anything). Returns episodes matched."""
    ts, done = now(), 0
    for guid, played, starred in marks:
        cur = db.execute("UPDATE articles SET is_read = MAX(is_read, ?), is_starred = MAX(is_starred, ?), "
                         "starred_at = CASE WHEN ? = 1 AND starred_at IS NULL THEN ? ELSE starred_at END "
                         "WHERE feed_id = ? AND guid = ?", (played, starred, starred, ts, feed_id, guid))
        done += cur.rowcount
    return done


def _write_youtube(db: sqlite3.Connection, feed_id: int, yt: dict | None) -> None:
    if yt is None:
        return
    db.execute("INSERT OR IGNORE INTO podcast_youtube (feed_id, sources, how, detected_at, listed_at) VALUES (?, ?, ?, ?, 0)",
               (feed_id, json.dumps(yt["sources"]), yt["how"], now()))


def apply(db: sqlite3.Connection, data: bytes, urls: list[str], retention_days: int | None, history: bool) -> dict:
    """Add the ticked shows. Returns counts and the new shows whose marks wait for their first download."""
    wanted = set(urls)
    shows = [s for s in parse(data) if s["url"] in wanted]
    folder, ts = _folder(db), now()
    added = moved = skipped = marked = 0
    pending: list[tuple[int, list]] = []
    room = MAX_FEEDS - db.execute("SELECT COUNT(*) FROM feeds").fetchone()[0]
    for s in shows:
        st = _status(db, s)
        marks = s["marks"] if history else []
        if st == "followed":
            fid = db.execute("SELECT id FROM feeds WHERE url = ?", (s["url"],)).fetchone()["id"]
            marked += apply_marks(db, fid, marks) if marks else 0
            skipped += 1
        elif st == "move":
            fid = db.execute("SELECT id FROM feeds WHERE url = ?", (s["url"],)).fetchone()["id"]
            keep = s["retention_days"] if s["retention_days"] is not None else retention_days
            db.execute("UPDATE feeds SET kind = 'podcast', folder_id = ?, retention_days = COALESCE(?, retention_days), "
                       "etag = NULL, last_modified = NULL, next_fetch = 0 WHERE id = ?", (folder, keep, fid))
            db.execute("DELETE FROM article_tombstones WHERE feed_id = ? AND manual = 0", (fid,))
            _write_youtube(db, fid, s["youtube"])
            marked += apply_marks(db, fid, marks) if marks else 0
            moved += 1
        elif st == "new":
            if room <= 0:
                skipped += 1
                continue
            keep = s["retention_days"] if s["retention_days"] is not None else (retention_days if retention_days is not None else 0)
            title = s["title"] or s["url"]
            cur = db.execute(
                "INSERT OR IGNORE INTO feeds (folder_id, title, custom_title, url, site_url, created_at, kind, refresh_minutes, "
                "retention_days, enabled, next_fetch) VALUES (?, ?, ?, ?, ?, ?, 'podcast', ?, ?, ?, ?)",
                (folder, title, 1 if s["custom_title"] and s["title"] else 0, s["url"], s["site_url"], ts, s["refresh_minutes"],
                 keep, s["enabled"], ts + 3600 if marks else 0))   # with marks: the import thread downloads it first
            if cur.rowcount != 1:
                skipped += 1
                continue
            room -= 1
            added += 1
            _write_youtube(db, cur.lastrowid, s["youtube"])
            if marks:
                pending.append((cur.lastrowid, marks))
        else:
            skipped += 1
    return {"added": added, "moved": moved, "skipped": skipped, "marked": marked,
            "waiting": sum(len(m) for _, m in pending), "pending": pending}


def mark_after_download(pending: list[tuple[int, list]]) -> None:
    """New shows with played / starred marks: download each once, then apply its marks (background thread)."""
    def run() -> None:
        from app import fetcher
        from app.db import get_db

        for feed_id, marks in pending:
            try:
                fetcher.fetch_feed(feed_id)
                with get_db() as db:
                    n = apply_marks(db, feed_id, marks)
                log.info("Imported podcast %d: %d of %d played / starred marks matched", feed_id, n, len(marks))
            except Exception:  # network / feed errors: the show is still followed; the scheduler retries it
                log.warning("Imported podcast %d: first download failed, marks not applied", feed_id, exc_info=True)

    if pending:
        threading.Thread(target=run, name="podcast-import-marks", daemon=True).start()
