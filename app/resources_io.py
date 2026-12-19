"""🔗 Resources export and import: move a library (folders, links, 📦 repos, folder connections) from one Eye of Sauron to
another - e.g. from a PC to a Proxmox server - without copying the whole database.

Export formats:
- **JSON** (``eos-resources`` v1): lossless. Folders are written as name paths (never database ids), so the file can be
  merged into a library that already has its own folders.
- **Bookmarks HTML** (Netscape format): every browser can import it; folders become bookmark folders, repos are GitHub
  links in their folders.

Import (JSON only) merges and never deletes or overwrites: missing folders are created, a link that's already there is
only added to the file's folders (empty notes / "what it's for" are filled, ★ is kept if either side has it), new repos
are queued for the Repos sync exactly like ＋ Add (no GitHub request here), folder connections are added when missing.
The file is untrusted input: size and count caps, http(s) addresses only (``clean_url``), repo names checked by
``github.parse_input``, all text cut to the database limits; nothing from it is ever rendered as HTML.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

from app import github
from app import resources as res
from app.db import now
from app.sanitize import to_text

FORMAT = "eos-resources"
VERSION = 1
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_LINKS = 20_000
MAX_REPOS = 1_000          # github.MAX_SOURCES
MAX_FOLDERS = 5_000
MAX_RELATIONS = 5_000
MAX_DEPTH = 12
MAX_PLACES = 20            # folders one link / repo may sit in
KINDS = set(res.KINDS)
STATUSES = {"todo", "doing", "done"}
_REPO_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")


class ResourceFileError(ValueError):
    """The file isn't an Eye of Sauron Resources export (message is safe to show)."""


def source_name(kind: str, value: str) -> str:
    """The 📦 Repos name of a GitHub docs page / gist source (the same rule app/github.py uses when it stores them)."""
    return f"doc:{hashlib.sha256(value.encode()).hexdigest()[:20]}" if kind == "doc" else f"gist:{value}"


# ============================================================================ export
def _paths(db) -> dict[int, list[str]]:
    rows = {r[0]: (r[1], r[2]) for r in db.execute("SELECT id, parent_id, name FROM resource_folders")}
    out: dict[int, list[str]] = {}

    def path(fid: int) -> list[str]:
        if fid not in out:
            parent, name = rows[fid]
            out[fid] = [*(path(parent) if parent in rows else []), name]
        return out[fid]
    for fid in rows:
        path(fid)
    return out


def _ordered_folders(db) -> list[int]:
    """Every folder id, parents before children, in the tree's own order."""
    kids: dict[int | None, list[int]] = {}
    for fid, parent in db.execute("SELECT id, parent_id FROM resource_folders ORDER BY position, name COLLATE NOCASE, id"):
        kids.setdefault(parent, []).append(fid)
    out: list[int] = []
    stack = list(reversed(kids.get(None, [])))
    while stack:
        fid = stack.pop()
        out.append(fid)
        stack.extend(reversed(kids.get(fid, [])))
    return out


def build_export(db, include_repos: bool = True) -> dict[str, Any]:
    paths = _paths(db)
    order = _ordered_folders(db)
    cat_key = {r[0]: (r[1] or r[2]) for r in db.execute("SELECT id, key, name FROM resource_categories")}
    custom = [{"name": r[0], "emoji": r[1], "color": r[2]} for r in
              db.execute("SELECT name, emoji, color FROM resource_categories WHERE key IS NULL ORDER BY position, name")]
    in_folders: dict[int, list[int]] = {}
    for fid, rid in db.execute("SELECT folder_id, resource_id FROM resource_folder_items ORDER BY folder_id, position"):
        in_folders.setdefault(rid, []).append(fid)
    cats: dict[int, list[str]] = {}
    for rid, cid in db.execute("SELECT resource_id, category_id FROM resource_category_items"):
        if cid in cat_key:
            cats.setdefault(rid, []).append(cat_key[cid])
    links = []
    for r in db.execute("SELECT id, url, title, kind, notes, summary, status, favourite, manual, folders_manual, bookmarked_at, added_at "
                        "FROM resources ORDER BY id"):
        links.append({"url": r[1], "title": r[2], "kind": r[3], "notes": r[4], "summary": r[5], "status": r[6],
                      "favourite": bool(r[7]), "categories_manual": bool(r[8]), "keep": bool(r[9]), "bookmarked_at": r[10],
                      "added_at": r[11], "categories": cats.get(r[0], []), "folders": [paths[f] for f in in_folders.get(r[0], []) if f in paths]})
    repos = []
    if include_repos:
        rfold: dict[str, list[list[str]]] = {}
        for fid, name in db.execute("SELECT folder_id, full_name FROM resource_folder_repos ORDER BY added_at"):
            if fid in paths:
                rfold.setdefault(name.lower(), []).append(paths[fid])
        meta = {r[0].lower(): (r[1], r[2], bool(r[3])) for r in db.execute("SELECT full_name, summary, notes, keep FROM resource_repo_meta")}
        # repos by name; GitHub docs pages and gists (also in 📦 Repos) by their address / id, which their name comes from
        items: dict[str, dict[str, str]] = {}
        for name, kind, url in db.execute("SELECT full_name, kind, url FROM repos"):
            if kind in ("doc", "gist"):
                src = url if kind == "doc" else name.split(":", 1)[-1]
                if src:
                    items.setdefault(name.lower(), {"full_name": name, "kind": kind, "source": src})
            else:
                items.setdefault(name.lower(), {"full_name": name, "kind": "repo"})
        for kind, value in db.execute("SELECT kind, value FROM repo_sources WHERE kind IN ('repo', 'doc', 'gist')"):
            name = value if kind == "repo" else source_name(kind, value)
            items.setdefault(name.lower(), {"full_name": name, "kind": kind, **({} if kind == "repo" else {"source": value})})
        for (name,) in db.execute("SELECT full_name FROM resource_folder_repos"):
            if ":" not in name:                               # a doc / gist we can't rebuild is left out
                items.setdefault(name.lower(), {"full_name": name, "kind": "repo"})
        for low, it in sorted(items.items()):
            summary, notes, keep = meta.get(low, ("", "", False))
            repos.append({**it, "summary": summary, "notes": notes, "keep": keep, "folders": rfold.get(low, [])})
    relations = [{"a": paths[a], "b": paths[b], "note": note or ""} for a, b, note in
                 db.execute("SELECT a, b, note FROM resource_folder_links ORDER BY id") if a in paths and b in paths]
    return {"format": FORMAT, "version": VERSION, "exported_at": now(), "folders": [paths[f] for f in order],
            "categories": custom, "links": links, "repos": repos, "relations": relations,
            "counts": {"folders": len(order), "links": len(links), "repos": len(repos), "relations": len(relations)}}


def build_bookmarks(db, include_repos: bool = True) -> str:
    """A Netscape bookmarks file of the same library (links can sit in several folders, so they repeat; unfiled ones go
    in "Not in a folder")."""
    data = build_export(db, include_repos)
    esc = lambda s: html.escape(str(s or ""), quote=True)  # noqa: E731
    tree: dict[tuple, dict] = {(): {"kids": [], "items": []}}
    for p in data["folders"]:
        key = tuple(p)
        tree.setdefault(key, {"kids": [], "items": []})
        tree.setdefault(key[:-1], {"kids": [], "items": []})["kids"].append(key)
    loose: list[tuple[str, str, int | None]] = []
    for ln in data["links"]:
        entry = (ln["url"], ln["title"], ln.get("added_at"))
        if not ln["folders"]:
            loose.append(entry)
        for p in ln["folders"]:
            tree.setdefault(tuple(p), {"kids": [], "items": []})["items"].append(entry)
    for rp in data["repos"]:
        entry = (f"https://github.com/{rp['full_name']}", f"📦 {rp['full_name']}", None)
        if not rp["folders"]:
            loose.append(entry)
        for p in rp["folders"]:
            tree.setdefault(tuple(p), {"kids": [], "items": []})["items"].append(entry)
    stamp = int(time.time())
    out = ["<!DOCTYPE NETSCAPE-Bookmark-file-1>", "<!-- This is an automatically generated file. -->",
           '<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">', "<TITLE>Bookmarks</TITLE>", "<H1>Eye of Sauron Resources</H1>", "<DL><p>"]

    def items(lst, pad):
        for url, title, added in lst:
            out.append(f'{pad}<DT><A HREF="{esc(url)}" ADD_DATE="{int(added or stamp)}">{esc(title)}</A>')

    def folder(key, pad):
        out.append(f'{pad}<DT><H3 ADD_DATE="{stamp}">{esc(key[-1])}</H3>')
        out.append(f"{pad}<DL><p>")
        for k in tree[key]["kids"]:
            folder(k, pad + "    ")
        items(tree[key]["items"], pad + "    ")
        out.append(f"{pad}</DL><p>")
    for k in tree[()]["kids"]:
        folder(k, "    ")
    if loose:
        out += ['    <DT><H3 ADD_DATE="%d">Not in a folder</H3>' % stamp, "    <DL><p>"]
        items(loose, "        ")
        out.append("    </DL><p>")
    out.append("</DL><p>")
    return "\n".join(out) + "\n"


# ============================================================================ import: read + check the file
def _name(v: Any) -> str:
    return to_text(str(v), 120).strip() if isinstance(v, str) else ""


def _path(v: Any) -> tuple[str, ...] | None:
    if not isinstance(v, list) or not 1 <= len(v) <= MAX_DEPTH:
        return None
    parts = tuple(_name(x) for x in v)
    return parts if all(parts) else None


def _paths_of(v: Any) -> list[tuple[str, ...]]:
    if not isinstance(v, list):
        return []
    out = []
    for p in v[:MAX_PLACES]:
        q = _path(p)
        if q and q not in out:
            out.append(q)
    return out


def _doc(url: str) -> bool:
    """A 📦 Repos "doc" address exactly as the app stores one: clean https on github.com, docs.github.com or *.github.io."""
    if res.clean_url(url) != url or len(url) > 500:
        return False
    host = urlsplit(url).hostname or ""
    return url.startswith("https://") and (host in ("github.com", "docs.github.com") or host.endswith(".github.io"))


def _int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v < 2**40 else None


def parse_export(raw: str) -> dict[str, Any]:
    """Read and clean an export file. Raises ResourceFileError for anything that isn't one."""
    if len(raw.encode("utf-8", "ignore")) > MAX_FILE_BYTES:
        raise ResourceFileError("The file is too big (20 MB at most).")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise ResourceFileError("This isn't a JSON file.") from None
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ResourceFileError("This isn't an Eye of Sauron Resources export (⤓ Export in 🔗 Resources makes one).")
    if not isinstance(data.get("version"), int) or data["version"] > VERSION:
        raise ResourceFileError("This export comes from a newer version of the app - update this app first.")
    for key, cap in (("folders", MAX_FOLDERS), ("links", MAX_LINKS), ("repos", MAX_REPOS), ("relations", MAX_RELATIONS), ("categories", 200)):
        if not isinstance(data.get(key, []), list):
            raise ResourceFileError(f'"{key}" must be a list.')
        if len(data.get(key, [])) > cap:
            raise ResourceFileError(f"Too many {key} in the file ({cap:,} at most).")
    folders: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for p in data.get("folders", []):
        q = _path(p)
        if q:
            for i in range(1, len(q) + 1):            # parents first, even if the file left them out
                if q[:i] not in seen:
                    seen.add(q[:i])
                    folders.append(q[:i])
    links, keys = [], set()
    bad = 0
    for ln in data.get("links", []):
        if not isinstance(ln, dict):
            bad += 1
            continue
        url = res.clean_url(ln.get("url") if isinstance(ln.get("url"), str) else "")
        if not url:                                   # not http(s), credentials in it, too long…
            bad += 1
            continue
        key = res.url_key(url)
        if key in keys:
            continue
        keys.add(key)
        kind = ln.get("kind") if ln.get("kind") in KINDS else "site"
        links.append({"url": url, "key": key, "title": res.tidy_title(ln.get("title") if isinstance(ln.get("title"), str) else "", url),
                      "kind": kind, "notes": to_text(ln.get("notes") or "", 4000) if isinstance(ln.get("notes"), str) else "",
                      "summary": to_text(ln.get("summary") or "", 600) if isinstance(ln.get("summary"), str) else "",
                      "status": ln.get("status") if ln.get("status") in STATUSES else None, "favourite": ln.get("favourite") is True,
                      "categories_manual": ln.get("categories_manual") is True, "keep": ln.get("keep") is True,
                      "bookmarked_at": _int(ln.get("bookmarked_at")), "added_at": _int(ln.get("added_at")),
                      "categories": [_name(c) for c in (ln.get("categories") or [])[:12] if _name(c)] if isinstance(ln.get("categories"), list) else [],
                      "folders": _paths_of(ln.get("folders"))})
    repos, rnames = [], set()
    for rp in data.get("repos", []):
        if not isinstance(rp, dict):
            bad += 1
            continue
        want = rp.get("kind", "repo")
        try:
            if want == "repo" and isinstance(rp.get("full_name"), str) and _REPO_NAME.match(rp["full_name"].strip()):
                parsed = github.parse_input(f"https://github.com/{rp['full_name'].strip()}")       # exactly owner/repo
            elif want == "doc" and isinstance(rp.get("source"), str) and _doc(rp["source"]):
                parsed = ("doc", rp["source"])           # a GitHub docs page, *.github.io page or profile kept as a link, as stored
            elif want == "gist" and isinstance(rp.get("source"), str) and github.GIST_ID.match(rp["source"]):
                parsed = github.parse_input(f"https://gist.github.com/{rp['source']}")
            else:
                bad += 1
                continue
        except github.GitHubError:
            bad += 1
            continue
        kind, value = parsed[0], parsed[1]
        if kind != want:
            bad += 1
            continue
        full = value if kind == "repo" else source_name(kind, value)
        if full.lower() in rnames:
            continue
        rnames.add(full.lower())
        repos.append({"full_name": full, "kind": kind, "source": value, "summary": to_text(rp.get("summary") or "", 600) if isinstance(rp.get("summary"), str) else "",
                      "notes": to_text(rp.get("notes") or "", 4000) if isinstance(rp.get("notes"), str) else "",
                      "keep": rp.get("keep") is True, "folders": _paths_of(rp.get("folders"))})
    relations = []
    for rel in data.get("relations", []):
        if isinstance(rel, dict):
            a, b = _path(rel.get("a")), _path(rel.get("b"))
            if a and b and a != b:
                relations.append({"a": a, "b": b, "note": to_text(rel.get("note") or "", 300) if isinstance(rel.get("note"), str) else ""})
    categories = []
    for cat in data.get("categories", []):
        if isinstance(cat, dict) and _name(cat.get("name")):
            categories.append({"name": to_text(cat["name"], 60), "emoji": to_text(str(cat.get("emoji") or "🔗"), 8) or "🔗",
                               "color": cat["color"] if isinstance(cat.get("color"), str) and len(cat["color"]) == 7 and cat["color"].startswith("#")
                               and all(ch in "0123456789abcdefABCDEF" for ch in cat["color"][1:]) else "#64748b"})
    # every folder a link / repo / connection names is created too
    for item in [*links, *repos]:
        for p in item["folders"]:
            for i in range(1, len(p) + 1):
                if p[:i] not in seen:
                    seen.add(p[:i])
                    folders.append(p[:i])
    for rel in relations:
        for p in (rel["a"], rel["b"]):
            for i in range(1, len(p) + 1):
                if p[:i] not in seen:
                    seen.add(p[:i])
                    folders.append(p[:i])
    if len(folders) > MAX_FOLDERS:
        raise ResourceFileError(f"Too many folders in the file ({MAX_FOLDERS:,} at most).")
    return {"folders": folders, "links": links, "repos": repos, "relations": relations, "categories": categories, "unreadable": bad}


def _skipped(paths: list[tuple[str, ...]], skip: set[tuple[str, ...]]) -> bool:
    """Left out when every folder it's in is under a folder the person unticked (an item in no folder is never skipped)."""
    return bool(paths) and all(any(p[:len(s)] == s for s in skip) for p in paths)


def _keep_paths(paths: list[tuple[str, ...]], skip: set[tuple[str, ...]]) -> list[tuple[str, ...]]:
    return [p for p in paths if not any(p[:len(s)] == s for s in skip)]


# ============================================================================ import: preview + merge
class _Folders(dict):
    """Existing folders by path; also found by the same path in other letter case (one dictionary look-up each)."""

    def __init__(self, items: dict[tuple[str, ...], int]) -> None:
        super().__init__(items)
        self.low = {tuple(x.lower() for x in p): fid for p, fid in reversed(list(items.items()))}

    def __setitem__(self, path: tuple[str, ...], fid: int) -> None:
        super().__setitem__(path, fid)
        self.low.setdefault(tuple(x.lower() for x in path), fid)


def _existing_folders(db) -> _Folders:
    return _Folders({tuple(p): fid for fid, p in _paths(db).items()})


def _match(existing: _Folders, path: tuple[str, ...]) -> int | None:
    """An existing folder with this path (names compared without case)."""
    return existing.get(path) or existing.low.get(tuple(x.lower() for x in path))


def preview(db, data: dict[str, Any], include_repos: bool = True, skip: list[list[str]] | None = None) -> dict[str, Any]:
    skips = {tuple(s) for s in (skip or []) if s}
    existing = _existing_folders(db)
    have_links = {res.url_key(r[0]) for r in db.execute("SELECT url FROM resources")}
    have_repos = {r[0].lower() for r in db.execute("SELECT full_name FROM repos UNION SELECT value FROM repo_sources WHERE kind = 'repo'")}
    have_repos |= {source_name(k, v).lower() for k, v in db.execute("SELECT kind, value FROM repo_sources WHERE kind IN ('doc', 'gist')")}
    links = [ln for ln in data["links"] if not _skipped(ln["folders"], skips)]
    repos = [rp for rp in data["repos"] if not _skipped(rp["folders"], skips)] if include_repos else []
    used: set[tuple[str, ...]] = set()
    for item in [*links, *repos]:
        for p in _keep_paths(item["folders"], skips):
            used.update(p[:i] for i in range(1, len(p) + 1))
    for p in data["folders"]:
        if not any(p[:len(s)] == s for s in skips):
            used.add(p)
    counts: dict[tuple[str, ...], int] = {}
    for item in [*data["links"], *(data["repos"] if include_repos else [])]:
        for p in {q[:i] for q in item["folders"] for i in range(1, len(q) + 1)}:
            counts[p] = counts.get(p, 0) + 1
    tree = [{"path": list(p), "name": p[-1], "depth": len(p) - 1, "count": counts.get(p, 0), "exists": _match(existing, p) is not None}
            for p in data["folders"]][:MAX_FOLDERS]
    return {
        "links": len(links), "links_new": sum(1 for ln in links if ln["key"] not in have_links),
        "repos": len(repos), "repos_new": sum(1 for rp in repos if rp["full_name"].lower() not in have_repos),
        "folders": len(used), "folders_new": sum(1 for p in used if _match(existing, p) is None),
        "relations": len(data["relations"]), "unreadable": data["unreadable"],
        "left_out": (len(data["links"]) - len(links)) + ((len(data["repos"]) - len(repos)) if include_repos else 0),
        "tree": tree, "repo_sources_left": github.MAX_SOURCES - db.execute("SELECT COUNT(*) FROM repo_sources").fetchone()[0],
    }


def _queue(db, rp: dict[str, Any]) -> str:
    """Follow it in 📦 Repos like ＋ Add does (a queued source the Repos sync fills in; nothing is fetched here)."""
    if rp["kind"] == "repo":
        return res.queue_repo(db, rp["full_name"], "Imported from a Resources export")
    if db.execute("SELECT COUNT(*) FROM repo_sources").fetchone()[0] >= github.MAX_SOURCES:
        return "full"
    db.execute("INSERT INTO repo_sources (kind, value, title, created_at, next_fetch, origin) VALUES (?, ?, ?, ?, NULL, ?)",
               (rp["kind"], rp["source"], rp["source"][:300], now(), "Imported from a Resources export"))
    return "queued"


def apply(db, data: dict[str, Any], include_repos: bool = True, skip: list[list[str]] | None = None) -> dict[str, Any]:
    skips = {tuple(s) for s in (skip or []) if s}
    existing = _existing_folders(db)
    t = now()
    made = 0

    def folder(path: tuple[str, ...]) -> int:
        nonlocal made
        fid = _match(existing, path)
        if fid is not None:
            return fid
        parent = folder(path[:-1]) if len(path) > 1 else None
        if db.execute("SELECT COUNT(*) FROM resource_folders").fetchone()[0] >= MAX_FOLDERS:
            raise ResourceFileError(f"This library would pass {MAX_FOLDERS:,} folders - leave some folders out.")
        pos = db.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM resource_folders WHERE parent_id IS ?", (parent,)).fetchone()[0]
        fid = db.execute("INSERT INTO resource_folders (parent_id, name, position, created_at) VALUES (?, ?, ?, ?)",
                         (parent, path[-1], pos, t)).lastrowid
        existing[path] = fid
        made += 1
        return fid

    for p in data["folders"]:                                   # the file's tree order first, so folders keep their order
        if not any(p[:len(s)] == s for s in skips):
            folder(p)
    # categories: built-in ones by key, your own ones by name (created when missing)
    cats = res.seed_categories(db)
    by_name = {r[0].lower(): r[1] for r in db.execute("SELECT name, id FROM resource_categories")}
    for cat in data["categories"]:
        if cat["name"].lower() not in by_name and len(by_name) < 200:
            pos = db.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM resource_categories").fetchone()[0]
            by_name[cat["name"].lower()] = db.execute("INSERT INTO resource_categories (key, name, emoji, color, position, created_at) VALUES (NULL, ?, ?, ?, ?, ?)",
                                                      (cat["name"], cat["emoji"], cat["color"], pos, t)).lastrowid
    have = {res.url_key(r[0]): r[1] for r in db.execute("SELECT url, id FROM resources")}
    added = merged = placed = 0
    for ln in data["links"]:
        if _skipped(ln["folders"], skips):
            continue
        rid = have.get(ln["key"])
        if rid is None:
            rid = db.execute("INSERT INTO resources (url, title, host, kind, trail, notes, summary, status, favourite, manual, bookmarked_at, "
                             "added_at, updated_at, folders_manual) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (ln["url"], ln["title"], res.host_of(ln["url"]), ln["kind"], ln["notes"], ln["summary"], ln["status"],
                              int(ln["favourite"]), int(ln["categories_manual"]), ln["bookmarked_at"], ln["added_at"] or t, t, int(ln["keep"]))).lastrowid
            have[ln["key"]] = rid
            added += 1
            cids = [cats.get(c) or by_name.get(c.lower()) for c in ln["categories"]]
            db.executemany("INSERT OR IGNORE INTO resource_category_items (category_id, resource_id) VALUES (?, ?)", [(c, rid) for c in cids if c])
        else:                                                   # already here: never overwrite, only fill the gaps
            db.execute("UPDATE resources SET notes = CASE WHEN notes = '' THEN ? ELSE notes END, summary = CASE WHEN summary = '' THEN ? ELSE summary END, "
                       "favourite = MAX(favourite, ?), folders_manual = MAX(folders_manual, ?), updated_at = ? WHERE id = ?",
                       (ln["notes"], ln["summary"], int(ln["favourite"]), int(ln["keep"] and bool(ln["folders"])), t, rid))
            merged += 1
        for p in _keep_paths(ln["folders"], skips):
            placed += res.place(db, folder(p), rid)
    repos_added = repos_merged = 0
    full_list = False
    if include_repos:
        for rp in data["repos"]:
            if _skipped(rp["folders"], skips):
                continue
            known = db.execute("SELECT 1 FROM repos WHERE full_name = ? COLLATE NOCASE UNION ALL "
                               "SELECT 1 FROM repo_sources WHERE kind = 'repo' AND value = ? COLLATE NOCASE", (rp["full_name"], rp["full_name"])).fetchone()
            if not known and rp["kind"] != "repo":
                known = db.execute("SELECT 1 FROM repo_sources WHERE kind = ? AND value = ?", (rp["kind"], rp["source"])).fetchone()
            if not known:
                state = _queue(db, rp)
                if state == "full":
                    full_list = True
                    continue
                repos_added += 1
            else:
                repos_merged += 1
            for p in _keep_paths(rp["folders"], skips):
                placed += db.execute("INSERT OR IGNORE INTO resource_folder_repos (folder_id, full_name, added_at) VALUES (?, ?, ?)",
                                     (folder(p), rp["full_name"], t)).rowcount
            db.execute("INSERT INTO resource_repo_meta (full_name, summary, notes, keep, updated_at) VALUES (?, ?, ?, ?, ?) "
                       "ON CONFLICT(full_name) DO UPDATE SET summary = CASE WHEN summary = '' THEN excluded.summary ELSE summary END, "
                       "notes = CASE WHEN notes = '' THEN excluded.notes ELSE notes END, keep = MAX(keep, excluded.keep), updated_at = excluded.updated_at",
                       (rp["full_name"], rp["summary"], rp["notes"], int(rp["keep"]), t))
    rel = 0
    for r in data["relations"]:
        if any(p[:len(s)] == s for s in skips for p in (r["a"], r["b"])):
            continue
        if db.execute("SELECT COUNT(*) FROM resource_folder_links").fetchone()[0] >= MAX_RELATIONS:
            break
        a, b = folder(r["a"]), folder(r["b"])
        if a != b and not db.execute("SELECT 1 FROM resource_folder_links WHERE (a = ? AND b = ?) OR (a = ? AND b = ?)", (a, b, b, a)).fetchone():
            db.execute("INSERT INTO resource_folder_links (a, b, note, created_at) VALUES (?, ?, ?, ?)", (min(a, b), max(a, b), r["note"], t))
            rel += 1
    return {"links_added": added, "links_merged": merged, "repos_added": repos_added, "repos_merged": repos_merged,
            "folders_made": made, "placed": placed, "relations_added": rel, "repo_list_full": full_list}
