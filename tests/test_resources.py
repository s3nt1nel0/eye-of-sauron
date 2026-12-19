"""🔗 Resources tab: sorting rules, bookmark import (Netscape HTML and pasted lines), duplicates, categories, manual
changes surviving a re-sort, and permissions. Nothing here makes an outbound request."""

from unittest import mock

from app import resources

BOOKMARKS = """<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE><H1>Bookmarks</H1>
<DL><p>
  <DT><H3>Cyber</H3>
  <DL><p>
    <DT><H3>Defensive Security</H3>
    <DL><p>
      <DT><H3>Digital Forensics</H3>
      <DL><p>
        <DT><A HREF="https://www.kroll.com/kape" ADD_DATE="1700000000">Kroll Artifact Parser and Extractor - KAPE</A>
        <DT><A HREF="https://ericzimmerman.github.io/">Eric Zimmerman's tools</A>
      </DL><p>
    </DL><p>
    <DT><H3>Training</H3>
    <DL><p>
      <DT><H3>CTF</H3>
      <DL><p>
        <DT><A HREF="https://ctf.hackthebox.com/">Capture The Flag Competitions For Hackers | Hack The Box CTFs</A>
        <DT><A HREF="https://picoctf.org/">picoCTF - CMU Cybersecurity Competition</A>
      </DL><p>
      <DT><A HREF="https://tryhackme.com/">TryHackMe | Red Team Fundamentals</A>
    </DL><p>
    <DT><A HREF="https://www.youtube.com/@JohnHammond010">John Hammond - YouTube</A>
    <DT><A HREF="javascript:alert(1)">evil</A>
    <DT><A HREF="https://user:pass@example.com/x">creds</A>
    <DT><A HREF="https://tryhackme.com">TryHackMe again (duplicate)</A>
    <DT><A HREF="https://example.com/<script>">Plain &lt;b&gt;site&lt;/b&gt;</A>
  </DL><p>
</DL><p>
"""


def test_sorting_rules():
    cases = {
        ("Kroll Artifact Parser and Extractor - KAPE", "https://www.kroll.com/kape", "Cyber / Defensive Security / Digital Forensics"): ("dfir", None),
        ("Capture The Flag Competitions For Hackers | Hack The Box CTFs", "https://ctf.hackthebox.com/", "Cyber / Training / CTF"): (None, "ctf"),
        ("TryHackMe | Red Team Fundamentals", "https://tryhackme.com/", ""): ("redteam", "platform"),
        ("OWASP Top 10:2021", "https://owasp.org/Top10/", ""): ("appsec", "docs"),
        ("REMnux: A Linux Toolkit for Malware Analysis", "https://remnux.org/", ""): ("malware", None),
        ("John Hammond - YouTube", "https://www.youtube.com/@JohnHammond010", ""): (None, "video"),
        ("OJ/gobuster: Directory/File busting tool", "https://github.com/OJ/gobuster", ""): ("offensive", "repo"),
        ("Maldev Academy", "https://maldevacademy.com/", ""): ("maldev", None),
        ("STIX Version 2.1", "https://docs.oasis-open.org/cti/stix/v2.1/", ""): ("cti", "docs"),
        ("Modbus RTU and DNP3 in substations", "https://example.com/x", ""): ("otics", None),
        ("Krebs on Security – In-depth security news", "https://krebsonsecurity.com/", ""): ("news", "blog"),
        ("PowerShell Documentation", "https://learn.microsoft.com/powershell/", "Powershell / Maintain"): ("scripting", "docs"),
    }
    for (title, url, trail), (cat, kind) in cases.items():
        cats, k = resources.classify(title, url, trail)
        if cat:
            assert cat in cats, (title, cats)
        if kind:
            assert k == kind, (title, k)
        assert len(cats) <= 3


def test_parse_bookmark_file_keeps_folders_and_drops_unsafe_links():
    items = resources.parse_bookmarks(BOOKMARKS)
    urls = {i["url"]: i for i in items}
    assert urls["https://www.kroll.com/kape"]["trail"] == "Cyber / Defensive Security / Digital Forensics"
    assert urls["https://www.kroll.com/kape"]["bookmarked_at"] == 1700000000
    assert urls["https://ctf.hackthebox.com/"]["trail"] == "Cyber / Training / CTF"
    assert urls["https://tryhackme.com/"]["trail"] == "Cyber / Training"
    assert urls["https://www.youtube.com/@JohnHammond010"]["trail"] == "Cyber"
    assert resources.clean_url("javascript:alert(1)") is None
    assert resources.clean_url("https://user:pass@example.com/x") is None
    assert resources.clean_url("file:///etc/passwd") is None


def test_parse_pasted_lines():
    items = resources.parse_lines(["https://gtfobins.github.io", "LOLBAS | https://lolbas-project.github.io/", "[HackTricks](https://book.hacktricks.wiki)",
                                   "a line with no link at all, just words"])
    assert [i["url"] for i in items[:3]] == ["https://gtfobins.github.io", "https://lolbas-project.github.io/", "https://book.hacktricks.wiki"]
    assert items[1]["title"] == "LOLBAS" and items[2]["title"] == "HackTricks"
    assert items[3]["url"] == ""                                                    # reported as invalid, not stored
    # a plain list with headings (what a copied bookmark list looks like)
    listed = resources.parse_bookmarks("Training\nhttps://pwn.college\nDFIR\nVolatility - https://volatilityfoundation.org/")
    assert [(i["trail"], i["url"]) for i in listed] == [("Training", "https://pwn.college"), ("DFIR", "https://volatilityfoundation.org/")]


def test_import_and_browse(authed):
    with mock.patch("app.netguard.request", side_effect=AssertionError("no outbound requests")):
        r = authed.post("/api/v1/resources/import", json={"html": BOOKMARKS})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["added"] == 7 and out["found"] >= 9
    m = authed.get("/api/v1/resources/meta").json()
    assert m["total"] == 7
    cats = {c["key"]: c for c in m["categories"]}
    assert cats["dfir"]["count"] >= 2 and "Defensive security" in {c["name"] for c in m["categories"]}
    assert m["training"] >= 3                                                   # CTFs + the platform
    items = authed.get("/api/v1/resources?limit=100").json()["items"]
    plain = [i for i in items if i["host"] == "example.com"][0]
    assert plain["title"] == "Plain site" and "<" not in plain["title"]          # markup stripped
    assert authed.get(f"/api/v1/resources?category_id={cats['dfir']['id']}").json()["total"] >= 2
    assert authed.get("/api/v1/resources?training=true").json()["total"] >= 3
    assert authed.get("/api/v1/resources?kind=ctf").json()["total"] == 2
    assert authed.get("/api/v1/resources?q=hack%20box").json()["total"] == 1     # every word must match
    # importing again adds nothing
    again = authed.post("/api/v1/resources/import", json={"html": BOOKMARKS}).json()
    assert again["added"] == 0 and again["duplicates"] == 8                 # (the file lists one of them twice)


def test_manual_changes_survive_resorting_and_categories(authed):
    authed.post("/api/v1/resources/batch", json={"lines": ["https://www.kroll.com/kape", "Krebs | https://krebsonsecurity.com/"]})
    m = authed.get("/api/v1/resources/meta").json()
    cats = {c["key"]: c["id"] for c in m["categories"]}
    items = {i["host"]: i for i in authed.get("/api/v1/resources").json()["items"]}
    kape = items["kroll.com"]
    mine = authed.post("/api/v1/resources/categories", json={"name": "Exam prep", "emoji": "📝"}).json()
    r = authed.patch(f"/api/v1/resources/{kape['id']}", json={"category_ids": [mine["id"]], "favourite": True, "status": "todo", "notes": "Do the KAPE lab"})
    assert r.status_code == 200 and r.json()["manual"] and r.json()["categories"] == [mine["id"]]
    assert authed.post("/api/v1/resources/reclassify").json()["sorted"] == 1        # only the one you didn't touch
    kape = [i for i in authed.get("/api/v1/resources").json()["items"] if i["id"] == kape["id"]][0]
    assert kape["categories"] == [mine["id"]] and kape["favourite"] and kape["status"] == "todo"
    # deleting a category keeps its links; favourites show in the quick bar
    assert authed.delete(f"/api/v1/resources/categories/{mine['id']}").json()["resources_kept"] == 1
    m = authed.get("/api/v1/resources/meta").json()
    assert m["uncategorised"] == 1 and [f["id"] for f in m["favourites"]] == [kape["id"]]
    # opening counts
    authed.post(f"/api/v1/resources/{kape['id']}/opened")
    assert authed.get("/api/v1/resources/meta").json()["recent"][0]["id"] == kape["id"]
    # bulk: add to a category, then delete
    ids = [i["id"] for i in authed.get("/api/v1/resources").json()["items"]]
    assert authed.post("/api/v1/resources/bulk", json={"ids": ids, "action": "add", "category_id": cats["news"]}).json()["changed"] >= 1
    assert authed.post("/api/v1/resources/bulk", json={"ids": ids, "action": "delete"}).json()["changed"] == 2
    assert authed.get("/api/v1/resources/meta").json()["total"] == 0


def test_starter_categories_are_seeded_once(authed):
    m = authed.get("/api/v1/resources/meta").json()
    first = {c["key"]: c["id"] for c in m["categories"]}
    assert {"offensive", "defensive", "purple", "redteam", "blueteam", "cti", "malware", "dfir", "maldev", "scripting", "coding"} <= set(first)
    authed.delete(f"/api/v1/resources/categories/{first['maldev']}")
    keys = {c["key"] for c in authed.get("/api/v1/resources/meta").json()["categories"]}
    assert "maldev" not in keys                                                  # a deleted starter stays deleted


def test_validation_limits_and_permissions(authed):
    assert authed.post("/api/v1/resources/batch", json={"lines": []}).status_code == 422
    assert authed.post("/api/v1/resources/batch", json={"lines": ["x"] * 501}).status_code == 422
    assert authed.post("/api/v1/resources/import", json={"html": "no links in here"}).status_code == 422
    assert authed.get("/api/v1/resources?kind=evil").status_code == 422
    assert authed.post("/api/v1/resources/categories", json={"name": "x", "color": "red;}"}).status_code == 422
    big = "<DT><A HREF=\"https://e.com/{}\">x</A>\n"
    body = {"html": "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n" + "".join(big.format(i) for i in range(40000))}   # ~1.6 MB: allowed here
    assert authed.post("/api/v1/resources/import", json=body).status_code == 200
    read = {"Authorization": "Bearer " + authed.post("/api/v1/tokens", json={"name": "r", "scope": "read"}).json()["token"]}
    csrf = authed.headers.pop("X-CSRF-Token")
    cookies = dict(authed.cookies)
    authed.cookies.clear()
    try:
        assert authed.get("/api/v1/resources", headers=read).status_code == 200
        for method, path, payload in (("post", "/api/v1/resources/batch", {"lines": ["https://e.com"]}), ("post", "/api/v1/resources/import", {"html": BOOKMARKS}),
                                      ("post", "/api/v1/resources/categories", {"name": "x"}), ("post", "/api/v1/resources/reclassify", None),
                                      ("post", "/api/v1/resources/bulk", {"ids": [1], "action": "delete"})):
            kw = {"headers": read} | ({"json": payload} if payload is not None else {})
            assert getattr(authed, method)(path, **kw).status_code == 403, path
        assert authed.get("/api/v1/resources").status_code == 401
    finally:
        authed.headers["X-CSRF-Token"] = csrf
        authed.cookies.update(cookies)


def test_import_preview_and_left_out_folders(authed):
    pv = authed.post("/api/v1/resources/import", json={"html": BOOKMARKS, "preview": True}).json()
    folders = {f["path"]: f for f in pv["folders"]}
    assert folders["Cyber"]["count"] >= 7 and folders["Cyber / Training"]["depth"] == 1
    assert folders["Cyber / Training / CTF"]["count"] == 2
    assert authed.get("/api/v1/resources/meta").json()["total"] == 0                # preview saves nothing
    r = authed.post("/api/v1/resources/import", json={"html": BOOKMARKS, "skip_folders": ["Cyber / Training"]}).json()
    assert r["left_out"] == 3 and r["added"] == 5                                    # 2 CTFs + TryHackMe left out with their folder
    hosts = {i["host"] for i in authed.get("/api/v1/resources?limit=100").json()["items"]}
    assert "picoctf.org" not in hosts and "ctf.hackthebox.com" not in hosts and "kroll.com" in hosts
    # a sibling folder whose name only starts the same isn't skipped by accident
    assert authed.post("/api/v1/resources/import", json={"html": BOOKMARKS, "skip_folders": ["Cyber / Train"]}).json()["left_out"] == 0


NESTED = """<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
  <DT><H3 PERSONAL_TOOLBAR_FOLDER="true">Bookmarks bar</H3>
  <DL><p>
    <DT><H3>Cyber</H3>
    <DL><p>
      <DT><H3>Training</H3>
      <DL><p>
        <DT><A HREF="https://tryhackme.com/">TryHackMe</A>
        <DT><H3>CTF</H3>
        <DL><p><DT><A HREF="https://picoctf.org/">picoCTF</A></DL><p>
      </DL><p>
      <DT><H3>AI Course/Others</H3>
      <DL><p><DT><A HREF="https://tryhackme.com">TryHackMe (also here)</A></DL><p>
    </DL><p>
    <DT><H3>Personal</H3>
    <DL><p><DT><A HREF="https://mail.example.com/">Inbox</A></DL><p>
  </DL><p>
  <DT><A HREF="https://loose.example.com/">Loose link</A>
</DL><p>
"""


def _folders(authed):
    return {f["name"]: f for f in authed.get("/api/v1/resources/folders").json()["folders"]}


def test_import_recreates_folders_and_files_links(authed):
    pv = authed.post("/api/v1/resources/import", json={"html": NESTED, "preview": True}).json()
    assert [f["path"] for f in pv["folders"]][:2] == ["Cyber", "Cyber / Training"]          # the browser's "Bookmarks bar" is dropped
    r = authed.post("/api/v1/resources/import", json={"html": NESTED, "skip_folders": ["Personal"]}).json()
    assert r["added"] == 3 and r["left_out"] == 1 and r["folders_made"] == 4
    f = _folders(authed)
    assert set(f) == {"Cyber", "Training", "CTF", "AI Course/Others"}
    assert f["Training"]["parent_id"] == f["Cyber"]["id"] and f["CTF"]["parent_id"] == f["Training"]["id"]
    assert f["Cyber"]["total"] == 3 and f["Training"]["count"] == 1 and f["CTF"]["count"] == 1
    tree = authed.get("/api/v1/resources/tree").json()
    thm = [i for i in tree["items"] if i["host"] == "tryhackme.com"][0]
    assert sorted(thm["folders"]) == sorted([f["Training"]["id"], f["AI Course/Others"]["id"]])   # bookmarked twice: in both folders
    assert tree["unfiled"] == 1                                                            # the loose link at the top
    assert authed.get(f"/api/v1/resources?folder_id={f['Cyber']['id']}&include_sub=true").json()["total"] == 2
    assert authed.get(f"/api/v1/resources?folder_id={f['Cyber']['id']}").json()["total"] == 0
    # without folders: links only
    authed.post("/api/v1/resources/import", json={"html": NESTED, "make_folders": False})
    assert len(_folders(authed)) == 4


def test_folder_editing(authed):
    authed.post("/api/v1/resources/import", json={"html": NESTED})
    f = _folders(authed)
    top = authed.post("/api/v1/resources/folders", json={"name": "Exam prep"}).json()
    sub = authed.post("/api/v1/resources/folders", json={"name": "OSCP", "parent_id": top["id"]}).json()
    assert authed.post("/api/v1/resources/folders", json={"name": "OSCP", "parent_id": top["id"]}).status_code == 409
    assert authed.patch(f"/api/v1/resources/folders/{top['id']}", json={"parent_id": sub["id"]}).status_code == 422   # not into itself
    assert authed.patch(f"/api/v1/resources/folders/{f['CTF']['id']}", json={"parent_id": top["id"], "name": "CTFs"}).json()["parent_id"] == top["id"]
    ids = [i["id"] for i in authed.get("/api/v1/resources/tree").json()["items"]]
    assert authed.post(f"/api/v1/resources/folders/{sub['id']}/items", json={"resource_ids": ids}).json()["changed"] == len(ids)
    assert authed.post(f"/api/v1/resources/folders/{top['id']}/items", json={"resource_ids": ids[:1], "action": "move", "from_folder_id": sub["id"]}).json()["changed"] == 1
    assert _folders(authed)["OSCP"]["count"] == len(ids) - 1
    # delete keeping links, then delete with links (only links not filed elsewhere go)
    assert authed.delete(f"/api/v1/resources/folders/{f['AI Course/Others']['id']}").json()["links_deleted"] == 0
    r = authed.delete(f"/api/v1/resources/folders/{top['id']}?with_links=true").json()
    assert r["folders"] == 3                                                                # Exam prep, OSCP, CTFs
    left = {i["host"] for i in authed.get("/api/v1/resources/tree").json()["items"]}
    assert "tryhackme.com" in left                                                          # also in Cyber / Training: kept


def test_folder_validation_and_permissions(authed):
    assert authed.post("/api/v1/resources/folders", json={"name": ""}).status_code == 422
    assert authed.post("/api/v1/resources/folders", json={"name": "x" * 121}).status_code == 422
    assert authed.post("/api/v1/resources/folders", json={"name": "x", "parent_id": 999999}).status_code == 404
    assert authed.post("/api/v1/resources/folders/999999/items", json={"resource_ids": [1]}).status_code == 404
    fid = authed.post("/api/v1/resources/folders", json={"name": "<b>bold</b>"}).json()["id"]     # stored as text, shown as text
    read = {"Authorization": "Bearer " + authed.post("/api/v1/tokens", json={"name": "r", "scope": "read"}).json()["token"]}
    csrf = authed.headers.pop("X-CSRF-Token")
    cookies = dict(authed.cookies)
    authed.cookies.clear()
    try:
        assert authed.get("/api/v1/resources/tree", headers=read).status_code == 200
        for method, path, payload in (("post", "/api/v1/resources/folders", {"name": "y"}), ("patch", f"/api/v1/resources/folders/{fid}", {"name": "z"}),
                                      ("delete", f"/api/v1/resources/folders/{fid}", None), ("post", f"/api/v1/resources/folders/{fid}/items", {"resource_ids": [1]})):
            kw = {"headers": read} | ({"json": payload} if payload is not None else {})
            assert getattr(authed, method)(path, **kw).status_code == 403, path
    finally:
        authed.headers["X-CSRF-Token"] = csrf
        authed.cookies.update(cookies)


def test_mind_map_relations(authed):
    """🧠 "Goes well with" between two folders: stored once per pair (a < b), note kept as text, gone with the folder."""
    mk = lambda name: authed.post("/api/v1/resources/folders", json={"name": name}).json()["id"]  # noqa: E731
    py, mal, ps = mk("Python"), mk("Malware Analysis"), mk("PowerShell")
    r = authed.post("/api/v1/resources/relations", json={"a": mal, "b": py, "note": "automate triage <i>fast</i>"})
    assert r.status_code == 201 and (r.json()["a"], r.json()["b"]) == tuple(sorted((py, mal)))
    rid = r.json()["id"]
    assert authed.post("/api/v1/resources/relations", json={"a": py, "b": mal}).status_code == 409        # same pair, either order
    assert authed.post("/api/v1/resources/relations", json={"a": py, "b": py}).status_code == 422
    assert authed.post("/api/v1/resources/relations", json={"a": py, "b": 999999}).status_code == 404
    assert authed.post("/api/v1/resources/relations", json={"a": py, "b": ps, "note": "x" * 301}).status_code == 422
    assert authed.post("/api/v1/resources/relations", json={"a": py, "b": ps, "extra": 1}).status_code == 422
    assert authed.patch(f"/api/v1/resources/relations/{rid}", json={"note": "parse samples"}).json()["note"] == "parse samples"
    assert authed.patch("/api/v1/resources/relations/999999", json={"note": "x"}).status_code == 404
    rel = authed.get("/api/v1/resources/relations").json()["relations"]
    assert [x["note"] for x in rel if x["id"] == rid] == ["parse samples"]
    ps_rel = authed.post("/api/v1/resources/relations", json={"a": ps, "b": py}).json()["id"]
    assert authed.delete(f"/api/v1/resources/folders/{ps}").status_code == 200                            # folder gone → its connections too
    assert ps_rel not in [x["id"] for x in authed.get("/api/v1/resources/relations").json()["relations"]]
    read = {"Authorization": "Bearer " + authed.post("/api/v1/tokens", json={"name": "r2", "scope": "read"}).json()["token"]}
    csrf = authed.headers.pop("X-CSRF-Token")
    cookies = dict(authed.cookies)
    authed.cookies.clear()
    try:
        assert authed.get("/api/v1/resources/relations", headers=read).status_code == 200
        assert authed.post("/api/v1/resources/relations", headers=read, json={"a": py, "b": mal}).status_code == 403
        assert authed.patch(f"/api/v1/resources/relations/{rid}", headers=read, json={"note": "y"}).status_code == 403
        assert authed.delete(f"/api/v1/resources/relations/{rid}", headers=read).status_code == 403
    finally:
        authed.headers["X-CSRF-Token"] = csrf
        authed.cookies.update(cookies)
    assert authed.delete(f"/api/v1/resources/relations/{rid}").status_code == 200
    assert authed.delete(f"/api/v1/resources/relations/{rid}").status_code == 404


def test_resource_summary(authed):
    """A short "what it's for / what you get" summary: saved as text, searchable, in the tree, length-capped."""
    authed.post("/api/v1/resources/batch", json={"lines": ["OverTheWire | https://overthewire.org/wargames/"]})
    rid = authed.get("/api/v1/resources?q=overthewire").json()["items"][0]["id"]
    s = "Wargames that teach the Linux shell <b>level by level</b>. Expect: Bandit first."
    assert authed.patch(f"/api/v1/resources/{rid}", json={"summary": s}).json()["summary"] == s
    assert [r["id"] for r in authed.get("/api/v1/resources?q=Bandit").json()["items"]] == [rid]          # search covers it
    assert next(i for i in authed.get("/api/v1/resources/tree").json()["items"] if i["id"] == rid)["summary"] == s
    assert authed.patch(f"/api/v1/resources/{rid}", json={"summary": "x" * 601}).status_code == 422
    assert authed.patch(f"/api/v1/resources/{rid}", json={"summary": ""}).json()["summary"] == ""


def test_folder_repo_links(authed):
    """📦 Repos from the Repos tab linked to a Resources topic: listed per folder, searchable, removable, skipped when gone."""
    from app.db import get_db, now
    with get_db() as db:
        rid = db.execute("INSERT INTO repos (full_name, owner, name, description, added_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                         ("EricZimmerman/evtx", "EricZimmerman", "evtx", "C# based evtx parser <b>x</b>", now(), now())).lastrowid
        doc = db.execute("INSERT INTO repos (full_name, owner, name, description, kind, url, added_at, updated_at) VALUES (?, ?, ?, ?, 'doc', ?, ?, ?)",
                         ("doc:abc", "doc", "abc", "GitHub Docs › Getting started with Git", "https://docs.github.com/x", now(), now())).lastrowid
    fid = authed.post("/api/v1/resources/folders", json={"name": "Digital Forensics"}).json()["id"]
    assert authed.post(f"/api/v1/resources/folders/{fid}/repos", json={"repo_ids": [rid, doc, rid]}).json()["changed"] == 2
    assert authed.post(f"/api/v1/resources/folders/{fid}/repos", json={"repo_ids": [rid]}).json()["changed"] == 0     # once per folder
    out = authed.get("/api/v1/resources/repos").json()
    assert sorted(x[1] for x in out["links"] if x[0] == fid) == sorted([rid, doc])
    view = {r["id"]: r for r in out["repos"]}
    assert view[rid]["url"] == "https://github.com/EricZimmerman/evtx" and view[rid]["description"].startswith("C# based")
    assert view[doc]["title"].startswith("GitHub Docs") and view[doc]["url"] == "https://docs.github.com/x"
    assert [r["id"] for r in authed.get("/api/v1/resources/repo-search?q=evtx").json()["items"]] == [rid]
    assert authed.get("/api/v1/resources/repo-search?q=" + "x" * 101).status_code == 422
    assert authed.post(f"/api/v1/resources/folders/{fid}/repos", json={"repo_ids": [999999]}).status_code == 404
    assert authed.post("/api/v1/resources/folders/999999/repos", json={"repo_ids": [rid]}).status_code == 404
    assert authed.post(f"/api/v1/resources/folders/{fid}/repos", json={"repo_ids": []}).status_code == 422
    assert authed.post(f"/api/v1/resources/folders/{fid}/repos", json={"repo_ids": [rid], "action": "remove"}).json()["changed"] == 1
    with get_db() as db:                                        # removed in the Repos tab → drops out of the topic…
        db.execute("DELETE FROM repos WHERE id = ?", (doc,))
    assert authed.get("/api/v1/resources/repos").json()["links"] == []
    with get_db() as db:                                        # …and comes back when it's added again (with a new id)
        db.execute("INSERT INTO repos (full_name, owner, name, added_at, updated_at) VALUES ('other/x', 'other', 'x', ?, ?)", (now(), now()))
        new_doc = db.execute("INSERT INTO repos (full_name, owner, name, description, kind, url, added_at, updated_at) VALUES (?, ?, ?, ?, 'doc', ?, ?, ?)",
                             ("DOC:ABC", "doc", "abc", "GitHub Docs › Getting started with Git", "https://docs.github.com/x", now(), now())).lastrowid
    assert new_doc != doc and authed.get("/api/v1/resources/repos").json()["links"] == [[fid, new_doc]]
    read = {"Authorization": "Bearer " + authed.post("/api/v1/tokens", json={"name": "r3", "scope": "read"}).json()["token"]}
    csrf = authed.headers.pop("X-CSRF-Token")
    cookies = dict(authed.cookies)
    authed.cookies.clear()
    try:
        assert authed.get("/api/v1/resources/repos", headers=read).status_code == 200
        assert authed.post(f"/api/v1/resources/folders/{fid}/repos", headers=read, json={"repo_ids": [rid]}).status_code == 403
    finally:
        authed.headers["X-CSRF-Token"] = csrf
        authed.cookies.update(cookies)
    assert authed.delete(f"/api/v1/resources/folders/{fid}").status_code == 200   # folder gone → its repo links too


def test_auto_file_into_topics(authed, monkeypatch):
    """New links land in the topic folders that fit them (same website, folder words, categories, training type), the page's
    own title / description are used when read (simulated here - no network), and "add here" puts links in that folder."""
    from app import resources as res
    mk = lambda name, parent=None: authed.post("/api/v1/resources/folders", json={"name": name, **({"parent_id": parent} if parent else {})}).json()["id"]  # noqa: E731
    dfir = mk("DFIR & Malware Analysis")
    df = mk("Digital Forensics", dfir)
    off = mk("Offensive Security")
    learn = mk("Learn & Practice")
    wg = mk("Wargames & CTFs", learn)
    # a link already filed in Digital Forensics → another page from the same site follows it there
    authed.post("/api/v1/resources/batch", json={"lines": ["https://forensicsite.example/kape"], "folder_id": df})
    r = authed.post("/api/v1/resources/batch", json={"lines": ["Registry tips | https://forensicsite.example/registry"]}).json()
    assert r["results"][0]["folders"] == ["DFIR & Malware Analysis › Digital Forensics"]
    # its category (offensive) → Offensive Security
    r = authed.post("/api/v1/resources/batch", json={"lines": ["Reverse shell cheat sheet | https://shells.example/rev"]}).json()
    assert any("Offensive Security" in f for f in r["results"][0]["folders"])
    # a wargame (training type) → Learn & Practice › Wargames & CTFs
    r = authed.post("/api/v1/resources/batch", json={"lines": ["OverTheWire wargames | https://overthewire.org/wargames/"]}).json()
    assert "Learn & Practice › Wargames & CTFs" in r["results"][0]["folders"]
    # "add here": an explicit folder wins, and a link that's already here is filed there too
    r = authed.post("/api/v1/resources/batch", json={"lines": ["https://forensicsite.example/registry"], "folder_id": wg}).json()
    assert r["duplicates"] == 1 and r["placed"] == 1
    # read the page: its title and description are used (simulated page_info, nothing fetched)
    calls = []
    monkeypatch.setattr(res, "page_info", lambda url, ua, timeout=10: calls.append(url) or {"title": "Memory Forensics Handbook",
                                                                                             "description": "Learn volatility <b>memory</b> forensics."})
    r = authed.post("/api/v1/resources/batch", json={"lines": ["https://newsite.example/mem"], "read_pages": True}).json()
    row = r["results"][0]
    assert r["pages_read"] == 1 and calls == ["https://newsite.example/mem"] and row["title"] == "Memory Forensics Handbook"
    assert "DFIR & Malware Analysis › Digital Forensics" in row["folders"]
    item = authed.get("/api/v1/resources?q=Handbook").json()["items"][0]
    assert item["summary"].startswith("Learn volatility memory forensics.") and "<b>" not in item["summary"]
    # pages are read only for new links, at most READ_PAGES_MAX per batch
    calls.clear()
    authed.post("/api/v1/resources/batch", json={"lines": [f"https://bulk.example/{i}" for i in range(30)] + ["https://newsite.example/mem"], "read_pages": True})
    assert len(calls) == 20 and "https://newsite.example/mem" not in calls
    assert authed.post("/api/v1/resources/batch", json={"lines": ["https://x.example/"], "folder_id": 999999}).status_code == 404
    assert off and dfir


def test_all_links_lists_repos(authed, monkeypatch):
    """☰ All links (with_repos): every repo in 📦 Repos and every repo still waiting for its check is listed with the links,
    sorted together, searchable, filtered by folder and ★; filters repos can't match leave them out."""
    from app import github
    from app.db import get_db, now
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    authed.post("/api/v1/resources/batch", json={"lines": ["Bandit | https://overthewire.org/wargames/bandit/"]})
    with get_db() as db:
        rid = db.execute("INSERT INTO repos (full_name, owner, name, description, starred, added_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
                         ("EricZimmerman/evtx", "EricZimmerman", "evtx", "C# evtx parser", now() + 5, now())).lastrowid
    fid = authed.post("/api/v1/resources/folders", json={"name": "Forensics"}).json()["id"]
    authed.post("/api/v1/resources/batch", json={"folder_id": fid, "lines": ["https://github.com/OJ/gobuster"]})   # queued, not checked yet
    out = authed.get("/api/v1/resources?with_repos=true&sort=title").json()
    assert out["total"] == 3 and out["repos"] == 2 and out["waiting"] == 1
    assert [x["title"] for x in out["items"]] == ["Bandit", "EricZimmerman/evtx", "OJ/gobuster"]
    evtx, gob = out["items"][1], out["items"][2]
    assert evtx["type"] == "repo" and evtx["id"] == rid and evtx["starred"] and evtx["url"] == "https://github.com/EricZimmerman/evtx"
    assert gob["type"] == "repo" and gob["pending"] and gob["id"] is None and gob["folders"] == [fid]
    newest = authed.get("/api/v1/resources?with_repos=true&sort=added&limit=1").json()
    assert newest["items"][0]["title"] == "EricZimmerman/evtx" and newest["total"] == 3                      # sorted together, paged
    assert [x["title"] for x in authed.get("/api/v1/resources?with_repos=true&q=evtx parser").json()["items"]] == ["EricZimmerman/evtx"]
    assert [x["title"] for x in authed.get(f"/api/v1/resources?with_repos=true&folder_id={fid}&include_sub=true").json()["items"]] == ["OJ/gobuster"]
    assert [x["title"] for x in authed.get("/api/v1/resources?with_repos=true&favourite=true").json()["items"]] == ["EricZimmerman/evtx"]
    assert [x["title"] for x in authed.get("/api/v1/resources?with_repos=true&kind=repo").json()["items"]] == ["EricZimmerman/evtx", "OJ/gobuster"]
    assert authed.get("/api/v1/resources?with_repos=true&status=todo").json()["total"] == 0                   # repos have no status
    assert authed.get("/api/v1/resources?with_repos=true&q=%25' OR 1=1 --").json()["total"] == 0               # injection-safe
    assert authed.get("/api/v1/resources").json()["total"] == 1                                                # links only without it


def test_sort_again_files_folders_but_keeps_yours(authed, monkeypatch):
    """↻ Sort again puts links and repos you didn't place into the folders that fit (preview first, undo after); a link
    or repo you added to a folder, moved or ticked yourself stays put. Repo notes in Resources are editable."""
    from app import github
    from app.db import get_db, now
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    wifi = authed.post("/api/v1/resources/folders", json={"name": "Wireless"}).json()["id"]
    other = authed.post("/api/v1/resources/folders", json={"name": "Misc stuff"}).json()["id"]
    authed.post("/api/v1/resources/batch", json={"auto_file": False, "lines": ["Wireless cracking guide | https://example.org/wifi"]})
    authed.post("/api/v1/resources/batch", json={"folder_id": other, "lines": ["Wireless pentest notes | https://example.net/air"]})
    items = {i["title"]: i for i in authed.get("/api/v1/resources/tree").json()["items"]}
    loose, mine = items["Wireless cracking guide"], items["Wireless pentest notes"]
    assert not loose["keep"] and loose["folders"] == [] and mine["keep"] and mine["folders"] == [other]
    with get_db() as db:
        rid = db.execute("INSERT INTO repos (full_name, owner, name, description, added_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                         ("acme/wireless-tools", "acme", "wireless-tools", "Wireless auditing", now(), now())).lastrowid
    pv = authed.post("/api/v1/resources/reclassify?preview=true").json()
    assert pv["links"] == 1 and pv["repos"] == 1 and pv["kept_links"] == 1 and pv["last_sort"] is None
    assert {e["title"] for e in pv["examples"]} == {"Wireless cracking guide", "acme/wireless-tools"}
    assert all(e["to"] == ["Wireless"] for e in pv["examples"])
    assert authed.get("/api/v1/resources/tree").json()["items"][0]["folders"] in ([], [other])    # preview changed nothing
    out = authed.post("/api/v1/resources/reclassify").json()
    assert out["links_moved"] == 1 and out["repos_moved"] == 1
    items = {i["title"]: i for i in authed.get("/api/v1/resources/tree").json()["items"]}
    assert items["Wireless cracking guide"]["folders"] == [wifi] and items["Wireless pentest notes"]["folders"] == [other]
    assert [wifi, rid] in authed.get("/api/v1/resources/repos").json()["links"]
    assert authed.post("/api/v1/resources/reclassify?preview=true").json()["links"] == 0          # nothing left to move
    undo = authed.post("/api/v1/resources/reclassify/undo").json()
    assert undo["links"] == 1 and undo["repos"] == 1
    assert {i["title"]: i for i in authed.get("/api/v1/resources/tree").json()["items"]}["Wireless cracking guide"]["folders"] == []
    assert authed.get("/api/v1/resources/repos").json()["links"] == []
    # moving it yourself keeps it there; un-ticking "keep" lets Sort again file it again
    authed.post(f"/api/v1/resources/folders/{other}/items", json={"resource_ids": [loose["id"]], "action": "add"})
    assert authed.post("/api/v1/resources/reclassify?preview=true").json()["links"] == 0
    assert authed.patch(f"/api/v1/resources/{loose['id']}", json={"keep": False}).json()["keep"] is False
    assert authed.post("/api/v1/resources/reclassify?preview=true").json()["links"] == 1
    # a repo: notes + keep from Resources; your notes are searchable in All links
    m = authed.patch(f"/api/v1/resources/repo-meta/{rid}", json={"summary": "Kit for <b>Wi-Fi</b> audits", "notes": "try on lab AP", "keep": True}).json()
    assert m == {"id": rid, "full_name": "acme/wireless-tools", "summary": "Kit for <b>Wi-Fi</b> audits", "notes": "try on lab AP", "keep": True}
    assert authed.post("/api/v1/resources/reclassify?preview=true").json()["repos"] == 0
    hit = authed.get("/api/v1/resources?with_repos=true&q=lab AP").json()["items"]
    assert [h["title"] for h in hit] == ["acme/wireless-tools"] and hit[0]["notes"] == "try on lab AP" and hit[0]["keep"]
    assert authed.patch("/api/v1/resources/repo-meta/999999", json={"notes": "x"}).status_code == 404
    assert authed.patch(f"/api/v1/resources/repo-meta/{rid}", json={"summary": "x" * 601}).status_code == 422
    assert authed.patch(f"/api/v1/resources/repo-meta/{rid}", json={"bogus": 1}).status_code == 422
    csrf = authed.headers.pop("X-CSRF-Token", None)
    try:
        assert authed.post("/api/v1/resources/reclassify").status_code == 403
        assert authed.post("/api/v1/resources/reclassify/undo").status_code == 403
        assert authed.patch(f"/api/v1/resources/repo-meta/{rid}", json={"notes": "x"}).status_code == 403
    finally:
        if csrf:
            authed.headers["X-CSRF-Token"] = csrf


def test_github_repo_links_go_to_repos(authed, monkeypatch):
    """📦 A GitHub repo's own address isn't stored as a website: it's queued in Repos (no GitHub request here) and linked to
    the topic it was added to / fits. Pages inside a repo, profiles and GitHub Pages sites stay ordinary links."""
    from app import github
    from app.db import get_db
    started = []
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: started.append(1))
    assert resources.repo_of("https://github.com/OJ/gobuster") == "OJ/gobuster"
    assert resources.repo_of("https://www.github.com/OJ/gobuster/tree/master?tab=readme-ov-file#readme") == "OJ/gobuster"
    for url in ("https://github.com/OJ/gobuster/blob/master/README.md", "https://github.com/OJ", "https://github.com/topics/dfir",
                "https://oj.github.io/gobuster", "https://gitlab.com/a/b", "https://github.com/OJ/gobuster/wiki/Home",
                "https://github.com/orgs/OWASP", "https://notgithub.com/a/b"):
        assert resources.repo_of(url) is None, url
    fid = authed.post("/api/v1/resources/folders", json={"name": "Offensive Security"}).json()["id"]
    r = authed.post("/api/v1/resources/batch", json={"folder_id": fid, "lines": [
        "https://github.com/OJ/gobuster", "Gobuster docs | https://github.com/OJ/gobuster/blob/master/README.md",
        "https://github.com/OJ/gobuster?tab=readme-ov-file"]}).json()
    assert r["repos"] == 2 and r["repos_queued"] == 1 and r["added"] == 1 and started == [1]
    assert [x["status"] for x in r["results"]] == ["repo", "added", "repo"]
    assert r["results"][0]["repo_state"] == "queued" and r["results"][2]["repo_state"] == "exists"
    assert r["results"][0]["folders"] == ["Offensive Security"]
    with get_db() as db:
        assert [tuple(x) for x in db.execute("SELECT kind, value, next_fetch FROM repo_sources")] == [("repo", "OJ/gobuster", None)]
        assert [tuple(x) for x in db.execute("SELECT folder_id, full_name FROM resource_folder_repos")] == [(fid, "OJ/gobuster")]
        assert db.execute("SELECT COUNT(*) FROM resources WHERE url LIKE 'https://github.com/OJ/gobuster%'").fetchone()[0] == 1  # only the README
    # bookmark import: a repo in a bookmark folder goes to Repos and shows under that folder
    html = ('<DL><p><DT><H3>Tools</H3><DL><p><DT><A HREF="https://github.com/EricZimmerman/evtx">evtx</A>'
            '<DT><A HREF="https://example.org/x">x</A></DL><p></DL><p>')
    out = authed.post("/api/v1/resources/import", json={"html": html}).json()
    assert out["repos"] == 1 and out["added"] == 1
    with get_db() as db:
        assert db.execute("SELECT f.name FROM resource_folder_repos r JOIN resource_folders f ON f.id = r.folder_id "
                          "WHERE r.full_name = 'EricZimmerman/evtx'").fetchone()[0] == "Tools"


def test_renamed_repo_keeps_its_topics(authed, monkeypatch):
    """A repo queued from Resources that GitHub knows under a new name: once Repos stores it, its topic links follow."""
    from app import github
    from app.db import get_db, now
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    fid = authed.post("/api/v1/resources/folders", json={"name": "Sysmon"}).json()["id"]
    authed.post("/api/v1/resources/batch", json={"folder_id": fid, "lines": ["https://github.com/microsoft/SysmonForLinux"]})
    assert authed.get("/api/v1/resources/repos").json()["links"] == []          # not filled in yet
    with get_db() as db:                                                        # what the Repos sync does after GitHub answers
        rid = db.execute("INSERT INTO repos (full_name, owner, name, added_at, updated_at) VALUES ('microsoft/Sysmon-Linux', "
                         "'microsoft', 'Sysmon-Linux', ?, ?)", (now(), now())).lastrowid
        db.execute("UPDATE repo_sources SET value = 'microsoft/Sysmon-Linux' WHERE value = 'microsoft/SysmonForLinux'")
    assert authed.get("/api/v1/resources/repos").json()["links"] == [[fid, rid]]
    with get_db() as db:
        assert [r[0] for r in db.execute("SELECT full_name FROM resource_folder_repos")] == ["microsoft/Sysmon-Linux"]


# ---------------------------------------------------------------- ⤓ export / ⤒ import (move a library to another app)
def _library(authed):
    """Two folders with a link each, a sub-folder, a repo, a connection and a note."""
    mk = lambda name, parent=None: authed.post("/api/v1/resources/folders", json={"name": name, **({"parent_id": parent} if parent else {})}).json()["id"]  # noqa: E731
    off = mk("Offensive")
    recon = mk("Recon", off)
    dfir = mk("DFIR")
    authed.post("/api/v1/resources/batch", json={"lines": ["Nmap book | https://nmap.org/book/", "https://github.com/nmap/nmap"], "folder_id": recon})
    authed.post("/api/v1/resources/batch", json={"lines": ["KAPE | https://www.kroll.com/kape"], "folder_id": dfir})
    rid = next(i["id"] for i in authed.get("/api/v1/resources?q=Nmap%20book").json()["items"])
    authed.patch(f"/api/v1/resources/{rid}", json={"notes": "read ch. 15", "favourite": True})
    authed.post("/api/v1/resources/relations", json={"a": recon, "b": dfir, "note": "both"})
    return off, recon, dfir


def test_export_json_and_bookmarks(authed, monkeypatch):
    from app import github
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    _library(authed)
    r = authed.get("/api/v1/resources/export?format=json")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    data = r.json()
    assert data["format"] == "eos-resources" and data["version"] == 1
    assert ["Offensive", "Recon"] in data["folders"] and data["folders"].index(["Offensive"]) < data["folders"].index(["Offensive", "Recon"])
    book = next(ln for ln in data["links"] if ln["url"] == "https://nmap.org/book/")
    assert book["folders"] == [["Offensive", "Recon"]] and book["notes"] == "read ch. 15" and book["favourite"] and book["keep"]
    assert any(rp["full_name"] == "nmap/nmap" and rp["folders"] == [["Offensive", "Recon"]] for rp in data["repos"])
    assert data["relations"] == [{"a": ["Offensive", "Recon"], "b": ["DFIR"], "note": "both"}]
    assert "id" not in book and all("id" not in f for f in data["links"])       # paths, never database ids
    assert authed.get("/api/v1/resources/export?format=json&repos=false").json()["repos"] == []
    h = authed.get("/api/v1/resources/export?format=html")
    assert h.status_code == 200 and h.text.startswith("<!DOCTYPE NETSCAPE-Bookmark-file-1>")
    assert '<H3 ADD_DATE="' in h.text and "https://github.com/nmap/nmap" in h.text
    # what it writes, a browser (and our own bookmark import) can read back with the folders
    items = resources.parse_bookmarks(h.text)
    assert any(it["url"] == "https://nmap.org/book/" and it["trail"].endswith("Offensive / Recon") for it in items)


def test_export_escapes_html(authed):
    authed.post("/api/v1/resources/folders", json={"name": "<b>x</b>"})
    authed.post("/api/v1/resources/batch", json={"lines": ['<img src=x onerror=alert(1)> | https://evil.example/"><script>']})
    h = authed.get("/api/v1/resources/export?format=html").text
    assert "<script>" not in h and "<img" not in h and "<b>x</b>" not in h and "&lt;b&gt;x&lt;/b&gt;" in h


def test_import_file_round_trip_merges(authed, client, monkeypatch):
    from app import github
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    _library(authed)
    content = authed.get("/api/v1/resources/export?format=json").text
    # into an empty library: everything back, folders by name, the repo queued, the connection kept
    for f in authed.get("/api/v1/resources/folders").json()["folders"]:
        if f["parent_id"] is None:
            authed.delete(f"/api/v1/resources/folders/{f['id']}?with_links=true")
    for it in authed.get("/api/v1/resources?limit=500").json()["items"]:
        authed.delete(f"/api/v1/resources/{it['id']}")
    pv = authed.post("/api/v1/resources/import-file", json={"content": content}).json()
    assert pv["links"] == 2 and pv["links_new"] == 2 and pv["folders_new"] == 3 and pv["repos"] == 1
    assert authed.get("/api/v1/resources?limit=500").json()["items"] == []          # a preview saves nothing
    out = authed.post("/api/v1/resources/import-file", json={"content": content, "preview": False}).json()
    assert out["links_added"] == 2 and out["folders_made"] == 3 and out["relations_added"] == 1
    book = next(i for i in authed.get("/api/v1/resources?q=Nmap%20book").json()["items"])
    assert book["notes"] == "read ch. 15" and book["favourite"] and book["keep"] and book["folders"]
    # the same file again: nothing twice
    again = authed.post("/api/v1/resources/import-file", json={"content": content, "preview": False}).json()
    assert again["links_added"] == 0 and again["links_merged"] == 2 and again["folders_made"] == 0 and again["relations_added"] == 0
    names = [f["name"] for f in authed.get("/api/v1/resources/folders").json()["folders"]]
    assert sorted(names) == ["DFIR", "Offensive", "Recon"]
    # an existing link keeps its own notes (the file only fills empty ones)
    authed.patch(f"/api/v1/resources/{book['id']}", json={"notes": "mine"})
    authed.post("/api/v1/resources/import-file", json={"content": content, "preview": False})
    assert authed.get("/api/v1/resources?q=Nmap%20book").json()["items"][0]["notes"] == "mine"


def test_import_file_leaves_out_unticked_folders_and_repos(authed, monkeypatch):
    from app import github
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    data = {"format": "eos-resources", "version": 1, "folders": [["Personal"], ["Cyber", "Labs"]],
            "links": [{"url": "https://bank.example/", "title": "Bank", "folders": [["Personal"]]},
                      {"url": "https://lab.example/", "title": "Lab", "folders": [["Cyber", "Labs"]]}],
            "repos": [{"full_name": "owner/tool", "folders": [["Cyber", "Labs"]]}]}
    import json as _json
    out = authed.post("/api/v1/resources/import-file", json={"content": _json.dumps(data), "preview": False,
                                                             "skip_folders": [["Personal"]], "include_repos": False}).json()
    assert out["links_added"] == 1 and out["repos_added"] == 0
    assert [i["title"] for i in authed.get("/api/v1/resources?limit=50").json()["items"]] == ["Lab"]
    assert "Personal" not in [f["name"] for f in authed.get("/api/v1/resources/folders").json()["folders"]]


def test_import_file_refuses_bad_and_hostile_files(authed, client):
    import json as _json
    post = lambda content, **kw: authed.post("/api/v1/resources/import-file", json={"content": content, **kw})  # noqa: E731
    assert post("not json").status_code == 422
    assert post(_json.dumps({"format": "something-else"})).status_code == 422
    assert post(_json.dumps({"format": "eos-resources", "version": 99})).status_code == 422
    assert post(_json.dumps({"format": "eos-resources", "version": 1, "links": "x"})).status_code == 422
    assert post("[" * 5000 + "]" * 5000).status_code == 422                          # deep nesting: refused, no crash
    data = {"format": "eos-resources", "version": 1, "folders": [["ok"], ["a" * 500], [""], "x", ["l"] * 40],
            "links": [{"url": "javascript:alert(1)", "title": "x"}, {"url": "https://user:pw@site.example/", "title": "x"},
                      {"url": "file:///etc/passwd"}, {"url": "https://fine.example/", "title": "<script>alert(1)</script>",
                                                      "kind": "evil", "status": "pwned", "folders": [["ok"]]}],
            "repos": [{"full_name": "../../etc"}, {"full_name": "a/b/c/d"}, {"full_name": "good/repo"}]}
    from app.security import reset_rate_limits
    reset_rate_limits()                                                              # (6 imports a minute)
    pv = post(_json.dumps(data)).json()
    assert pv["links"] == 1 and pv["unreadable"] >= 3 and pv["repos"] == 1
    out = post(_json.dumps(data), preview=False).json()
    assert out["links_added"] == 1
    row = authed.get("/api/v1/resources?q=fine").json()["items"][0]
    assert row["kind"] == "site" and row["status"] is None                          # unknown values fall back
    assert all(len(f["name"]) <= 120 for f in authed.get("/api/v1/resources/folders").json()["folders"])
    # write needs sign-in + CSRF; reading the export needs sign-in
    token = authed.headers.pop("X-CSRF-Token")
    assert authed.post("/api/v1/resources/import-file", json={"content": "{}"}).status_code == 403
    authed.headers["X-CSRF-Token"] = token
    authed.post("/api/v1/auth/logout")
    assert client.get("/api/v1/resources/export").status_code == 401


def test_import_file_brings_github_docs_and_gists(authed, monkeypatch):
    """📦 Repos also holds GitHub docs pages and gists; they travel by address / id and are queued like ＋ Add would."""
    from app import github, resources_io
    monkeypatch.setattr(github.repo_sync, "maybe_start", lambda: None)
    import json as _json
    doc = "https://docs.github.com/en/get-started/getting-started-with-git/ignoring-files"
    data = {"format": "eos-resources", "version": 1, "folders": [["Git"]],
            "repos": [{"kind": "doc", "source": doc, "full_name": "doc:whatever", "folders": [["Git"]]},
                      {"kind": "gist", "source": "0123456789abcdef0123", "folders": [["Git"]]},
                      {"kind": "doc", "source": "javascript:alert(1)"}, {"kind": "gist", "source": "../x"}]}
    out = authed.post("/api/v1/resources/import-file", json={"content": _json.dumps(data), "preview": False}).json()
    assert out["repos_added"] == 2
    from app.db import get_db
    with get_db() as db:
        kinds = sorted(r[0] for r in db.execute("SELECT kind FROM repo_sources"))
        filed = {r[0] for r in db.execute("SELECT full_name FROM resource_folder_repos")}
    assert kinds == ["doc", "gist"]
    assert resources_io.source_name("doc", github.parse_input(doc)[1]) in filed and "gist:0123456789abcdef0123" in filed
    # and they come back out of an export with their address
    rp = authed.get("/api/v1/resources/export").json()["repos"]
    assert {(r["kind"], r.get("source")) for r in rp} >= {("gist", "0123456789abcdef0123")}


def test_import_file_previews_have_their_own_limit(authed):
    """Unticking folders re-runs the preview: many previews are fine, the real import stays at 6 a minute."""
    import json as _json
    content = _json.dumps({"format": "eos-resources", "version": 1, "links": [{"url": "https://a.example/"}]})
    assert all(authed.post("/api/v1/resources/import-file", json={"content": content}).status_code == 200 for _ in range(20))
    codes = [authed.post("/api/v1/resources/import-file", json={"content": content, "preview": False}).status_code for _ in range(8)]
    assert codes[:6] == [200] * 6 and 429 in codes[6:]
