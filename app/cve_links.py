"""Links between articles, CVEs and threat actors.

* ``article_cves`` - every CVE ID an article names (title + text). Built once for all articles, then for new ones.
* ``cve_actors`` (source ``article``) - a threat actor linked to a CVE because articles name both:
    - ``stated``: in at least one article, one sentence names the actor, the CVE and an exploitation word
      (exploited, leveraged, abused, weaponised, used, targeted ...);
    - ``co-mention``: they only appear in the same article, and that article names at most 5 CVEs and 3 actors
      (round-up articles naming dozens of each would link everything to everything).
  ``articles`` counts the articles behind a link. Rebuilt in full (cheap) after new articles are linked.
  Sources ``ctid`` / ``kev`` are reserved for curated links; neither CTID's KEV mappings nor the KEV catalog name actors today.
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict

from app.cve_sync import get_state, set_state
from app.db import get_db, placeholders

log = logging.getLogger("eos.cve_links")

CVE_IN_TEXT = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
EXPLOIT = re.compile(r"\b(?:exploit\w*|leverag\w*|abus\w*|weaponi[sz]\w*|used|target\w*|chain\w*|"
                     r"compromis\w*|zero-day|0-day|in the wild)\b", re.IGNORECASE)
MAX_TEXT = 300_000
MAX_CO_CVES, MAX_CO_ACTORS, MAX_CVES = 5, 3, 10


def cves_in(text: str) -> list[str]:
    return list(dict.fromkeys(f"CVE-{m.group(1)}-{m.group(2)}" for m in CVE_IN_TEXT.finditer(text or "")))[:200]


def link_articles(full: bool = False, batch: int = 2000) -> int:
    """Fill article_cves for articles not seen yet (all of them when ``full``). Returns the number of links added."""
    with get_db() as db:
        upto = 0 if full else int(get_state(db, "article_cves_upto", "0") or 0)
        top = db.execute("SELECT COALESCE(MAX(id), 0) FROM articles").fetchone()[0]
    added = 0
    cur = upto
    while cur < top:
        with get_db() as db:
            rows = db.execute("SELECT id, title, substr(COALESCE(text_content, ''), 1, ?) AS body FROM articles "
                              "WHERE id > ? ORDER BY id LIMIT ?", (MAX_TEXT, cur, batch)).fetchall()
            if not rows:
                break
            pairs = [(r["id"], c) for r in rows for c in cves_in(f"{r['title'] or ''}\n{r['body'] or ''}")]
            added += db.executemany("INSERT OR IGNORE INTO article_cves (article_id, cve_id) VALUES (?, ?)", pairs).rowcount
            cur = rows[-1]["id"]
            set_state(db, "article_cves_upto", str(cur))
    return added


LIST_CVES = 6      # CVE chips sent per article in lists (the reader gets them all, up to READER_CVES)
READER_CVES = 60
FALLBACK_ARTICLES, FALLBACK_CHARS = 60, 20_000


def attach(db, articles: list[dict], text_by_id: dict[int, str] | None = None) -> None:
    """``a["cves"]`` - the CVEs each article names, most important first (CISA KEV, then highest score), each
    ``{id, severity, score, kev, kev_ransomware, exploitation, epss, known}`` (``known`` = in the CVE data), and
    ``a["cve_total"]``. From ``article_cves``; articles newer than its last run are read from their text instead.
    With ``text_by_id`` (the reader: one article's full text) each CVE also gets ``attack``: one sentence of the
    article names the CVE with an exploitation word (exploited, leveraged, used, zero-day, in the wild ...)."""
    if not articles:
        return
    ids = [a["id"] for a in articles]
    named: dict[int, list[str]] = {i: [] for i in ids}
    for start in range(0, len(ids), 500):
        chunk = ids[start : start + 500]
        for r in db.execute(f"SELECT article_id, cve_id FROM article_cves WHERE article_id IN ({placeholders(len(chunk))})", chunk):  # nosec B608
            named[r[0]].append(r[1])
    upto = int(get_state(db, "article_cves_upto", "0") or 0)
    fresh = [i for i in ids if i > upto and not named[i]]
    # Not linked yet (the link job runs every 30 minutes, and not at all while CVE tracking is off): read the IDs from
    # the text - in lists only the first FALLBACK_CHARS of at most FALLBACK_ARTICLES articles, to bound the work.
    for i in fresh if text_by_id else fresh[:FALLBACK_ARTICLES]:
        if text_by_id and i in text_by_id:
            named[i] = cves_in(text_by_id[i])
        else:
            row = db.execute("SELECT title, substr(COALESCE(text_content, ''), 1, ?) FROM articles WHERE id = ?", (FALLBACK_CHARS, i)).fetchone()
            named[i] = cves_in(f"{row[0] or ''}\n{row[1] or ''}") if row else []
    wanted = sorted({c for cs in named.values() for c in cs})
    info: dict[str, dict] = {}
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        for r in db.execute("SELECT id, severity, score, kev, kev_ransomware, exploitation, epss FROM cves "
                            f"WHERE id IN ({placeholders(len(chunk))})", chunk):  # nosec B608
            info[r["id"]] = dict(r)
    for a in articles:
        cves = []
        for c in named[a["id"]]:
            row = info.get(c)
            cves.append({**row, "known": True} if row else
                        {"id": c, "severity": None, "score": None, "kev": 0, "kev_ransomware": 0, "exploitation": None, "epss": None, "known": False})
        cves.sort(key=lambda x: (-int(x["kev"] or 0), -(x["score"] or -1), x["id"]))
        if text_by_id and a["id"] in text_by_id:
            sentences = [s.lower() for s in SENTENCE.split(text_by_id[a["id"]][:MAX_TEXT]) if "cve-" in s.lower()]
            for x in cves:
                low = x["id"].lower()
                x["attack"] = any(low in s and EXPLOIT.search(s) for s in sentences)
        a["cve_total"] = len(cves)
        a["cves"] = cves[: READER_CVES if text_by_id else LIST_CVES]


def _actor_patterns(db, actor_ids: list[int]) -> dict[int, re.Pattern]:
    out = {}
    for start in range(0, len(actor_ids), 500):
        chunk = actor_ids[start : start + 500]
        for r in db.execute(f"SELECT id, name, aliases, muted FROM entities WHERE id IN ({placeholders(len(chunk))})", chunk):  # nosec B608
            muted = {m.lower() for m in json.loads(r["muted"] or "[]")}
            names = [n for n in [r["name"], *json.loads(r["aliases"] or "[]")] if isinstance(n, str) and len(n) >= 3 and n.lower() not in muted]
            if not names:
                continue
            parts = []
            for n in sorted(set(names), key=len, reverse=True):
                body = re.escape(n)
                parts.append(body if len(n) > 4 and not n.isupper() else f"(?-i:{body})")  # short / ALL-CAPS names: exact case
            out[r["id"]] = re.compile(r"(?<![\w-])(?:" + "|".join(parts) + r")(?![\w-])", re.IGNORECASE)
    return out


def rebuild_actor_links() -> dict:
    with get_db() as db:
        per_article: dict[int, list[str]] = defaultdict(list)
        for a, c in db.execute("SELECT article_id, cve_id FROM article_cves"):
            per_article[a].append(c)
        per_article = {a: cs for a, cs in per_article.items() if len(cs) <= MAX_CVES}
        actors: dict[int, set[int]] = defaultdict(set)
        ids = list(per_article)
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            for a, e in db.execute(f"SELECT ae.article_id, ae.entity_id FROM article_entities ae JOIN threat_actor_meta m "  # nosec B608
                                   f"ON m.entity_id = ae.entity_id WHERE ae.article_id IN ({placeholders(len(chunk))})", chunk):
                actors[a].add(e)
        patterns = _actor_patterns(db, sorted({e for s in actors.values() for e in s}))
        links: dict[tuple[str, int], dict] = {}
        for a, actor_set in actors.items():
            row = db.execute("SELECT title, substr(COALESCE(text_content, ''), 1, ?) AS body FROM articles WHERE id = ?", (MAX_TEXT, a)).fetchone()
            if row is None:
                continue
            sentences = [s for s in SENTENCE.split(f"{row['title'] or ''}.\n{row['body'] or ''}") if "CVE-" in s.upper()]
            cves = per_article[a]
            co_ok = len(cves) <= MAX_CO_CVES and len(actor_set) <= MAX_CO_ACTORS
            for e in actor_set:
                pat = patterns.get(e)
                for c in cves:
                    stated = bool(pat) and any(c.lower() in s.lower() and pat.search(s) and EXPLOIT.search(s) for s in sentences)
                    if not stated and not co_ok:
                        continue
                    link = links.setdefault((c, e), {"stated": False, "articles": 0})
                    link["stated"] |= stated
                    link["articles"] += 1
        db.execute("DELETE FROM cve_actors WHERE source = 'article'")
        db.executemany("INSERT OR REPLACE INTO cve_actors (cve_id, actor_id, source, confidence, articles) VALUES (?, ?, 'article', ?, ?)",
                       [(c, e, "stated" if v["stated"] else "co-mention", v["articles"]) for (c, e), v in links.items()])
    stated = sum(1 for v in links.values() if v["stated"])
    return {"links": len(links), "stated": stated, "co_mention": len(links) - stated}
