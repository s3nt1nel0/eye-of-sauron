# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.7.0] — 2026-12-19

### Added
- **📦 Advisories in 🔬 Research: a GitHub Advisory Database tracker.** Three tabs:
  - **🛡 GitHub-reviewed** and **☣ Malware**, newest first. Filters: ecosystem (with counts), severity, CVSS ≥, EPSS ≥,
    *Actively exploited (KEV)*, *With a CVE*, published in the last 7 / 30 / 90 / 365 days, *Show withdrawn* (hidden by
    default), search (package, words, GHSA ID or CVE ID) and sort. **"New since your last visit"** marks and filters the
    newer rows; it's remembered in the browser only.
  - **📦 Packages**: advisories, CVEs, KEV, critical and still-unpatched counts per package.
  - An **advisory page**: affected packages with vulnerable → first patched versions, GitHub's description (as text,
    never HTML), severity, CVSS vectors, CWEs, references and credits. A **package page** lists every advisory with its
    ranges and fixes.
  - **Linked with CVEs both ways:** each advisory shows its CVE with KEV, EPSS and CVSS, and every CVE's details gain a
    **GitHub advisories (N)** section.
  - GitHub's own terms are kept, with plain-word hints. Credit: GitHub Advisory Database, CC-BY 4.0. Advisories never
    become articles, feeds or alerts.
- **🔎 CVEs: public exploits.**
  - A **Public exploits** column (`MSF n · best rank`, `EDB n (n ✔ verified)`).
  - A **Public exploit** filter: any, Metasploit, Exploit-DB or both.
  - A **Public exploits (N)** section on each CVE's page, with a Metasploit modules table and an Exploit-DB table.
  - The data comes from two new daily jobs (`msf`, `edb`) that read the **lists only**: names, dates and links. No
    exploit code is downloaded or stored. Each list is capped at 50 MB, and a failed or suspiciously short read keeps
    yesterday's rows.
- **🔎 CVEs: type-ahead filters** for **Weakness (CWE)** (by number, name or MITRE's alternate terms such as `xss` or
  `sqli`), **Vendor** and **Product** (any part of the name; products within the chosen vendor).
- **Move your data between two Eye of Sauron apps** (for example from a PC to a home server):
  - **🔗 Resources: ⚙ → ⤓ Export…** saves either an Eye of Sauron file (.json) or browser bookmarks (.html).
    - The .json is complete: folders, links, notes, ★, categories, mind-map connections and, optionally, 📦 repos.
    - **＋ → ⤒ Import a Resources file…** shows the file's folder tree first. Untick anything to leave it out, then it
      merges: nothing is deleted or overwritten, and importing twice adds nothing.
  - **📺 Videos: Channels ▾ → ⤓ Export / ⤒ Import…**: one OPML file with your channels and playlists, plus groups, ★ / ✓
    marks, saved videos, favourite channels and your topics. The import shows a preview, then merges. It can also load
    the new channels' older videos (needs a YouTube key).
  - **🎙 Podcasts: ＋ → ⤓ Export my podcasts… / ⇪ Import a podcast list…**: a standard podcast OPML that any podcast app
    reads.
    - An optional tick box adds played and starred marks.
    - The import accepts lists from other podcast apps too, and shows each show as new, already here or moving from
      Articles before anything is added.
- **⏸ In progress for Videos and Podcasts.** The app keeps where you stopped on the server, so you can resume on
  another device.
  - A thin bar on the picture shows how far you got.
  - **Status → ⏸ In progress** lists what you started but haven't finished: at least 10 s in, and more than 30 s from
    the end.
  - Reaching the last 30 s marks it watched or played.
- **📊 Dashboards: rename a widget by clicking its title.** **Enter** or clicking away saves; **Esc** cancels.

### Changed
- **Tabs are always on screen** as an icon bar down the left edge (56 px; 46 px on phones). **☰**, `t` or the open tab's
  name widens the bar to show the names; picking a tab, `Esc` or a click outside narrows it again.
- **CVE details:** each weakness → attack pattern → technique in a CVE's path is now one clear link to its page.
- **🔗 Resources auto-filing** uses the generic starter folders (`Learn & Practice/…`, `Offensive Security`, …), so new
  links land in the right topic in a fresh app.

### Security
- **New imports are untrusted input.**
  - Parsed with defusedxml (DTDs and entities refused) or strict JSON.
  - Capped at 5 MB, streamed, and refused with 413 before parsing.
  - Addresses are http(s) only. YouTube feed addresses are rebuilt from the channel ID, so no internal URL survives.
  - Nothing is fetched while a file is read.
  - Imports need write access and the CSRF token, and are rate-limited and audit-logged. Exports need read access.
- **Message listener (WSTG CLNT-11).** The video player listens for the YouTube player's progress messages. Exactly one
  listener is allowed, and it checks the sender's origin and window, accepts JSON only and caps the size. A test fails
  if a second listener appears or the checks change.
- **New pentest-harness checks:** Videos import against XXE, entity bombs, external DTDs and oversized files; URL
  rebuilding; sign-in on export, import and progress; and CSRF on import.

### API and database
- **Tables:** `cve_exploits` (public-exploit lists) and `media_progress` (where you stopped, shared by Videos and
  Podcasts).
- **🔬 Research:** read-only routes `GET /api/v1/research/ghsa`, `/ghsa/facets`, `/ghsa/packages`, `/ghsa/package` and
  `/ghsa/{GHSA-ID}`. `/research/status` sends `ghsa`.
- **CVE lookups:** `GET /api/v1/dash/cves/lookup/{cwes,vendors,products}`. `/dash/cves` gains `exploit=any|msf|edb|both`,
  and the CVE details gain `exploits` and `ghsa`.
- **Exports and imports:**
  - Resources: `GET /api/v1/resources/export?format=json|html&repos=` and `POST /api/v1/resources/import-file`.
  - Videos: `GET /api/v1/library/export` and `POST /api/v1/library/import`.
  - Podcasts: `GET /api/v1/podcasts/export?history=` and `POST /api/v1/podcasts/import`.
- **Watch and listen progress:** `PUT /api/v1/library/videos/{id}/progress` and `PUT /api/v1/podcasts/episodes/{id}/progress`
  save where you stopped, and `POST /api/v1/podcasts/progress/import` takes in positions saved earlier. Both lists
  gain an in-progress filter.

## [1.6.1] — 2026-12-10

### Added
- **A CVE's CPEs on its page.** Opening a CVE (🔎 CVEs, 🔬 Research, the dashboards) now shows a **CPEs (N)** table
  under its description, one row per affected product:
  - its name (the publisher's where the record has one) with a tag: *Application*, *Operating system* or *Hardware*.
    Click it to list every CVE for that product;
  - its affected versions in version order (6.0.2 before 6.0.10; ranges as "7.0.0 ≤ version < 7.0.14"; the first 40,
    then "+ N more");
  - **Its N CPEs** opens the full `cpe:2.3:…` names;
  - who lists it: **NVD**, the **Publisher** (CNA) or **CISA** (Vulnrichment).
  Vulnerable products come first. Products NVD lists only as the platform a flaw runs *on / with* are folded under
  their own line.
- **CPE names stored for every CVE** (new table `cve_cpes`): part, vendor, product, version, NVD's version ranges, whether
  it's vulnerable and which source listed it. Before, only the vendor and product name were kept.
  - Every CPE is checked: 13 fields, `cpe:2.3:` with part a / o / h, no placeholder vendors, at most 300 characters.
  - At most 300 rows per CVE and source; vulnerable rows first.
- **One-time CPE refill** for existing installs: CVEs already stored get their CPEs from the CVE List archive (about 15
  minutes) and NVD (about 30–60 minutes). It resumes after a restart and shows as *CPE refill (one time)* under Sources.
  New installs skip it. On a full CVE database it adds about 3.2 million rows and about 0.7 GB.
- **When a source lists more than 300 CPEs** for one CVE (about 1,000 CVEs, such as Log4Shell), the CPEs section says so
  and points to the source; the page shows every stored row (up to 900: 300 per source). Vendor names use the record's
  capitalised spelling ("Citrix", not "citrix").
- **More / Less on video cards.** **More ▾** opens the full title and the video's description (line breaks kept, links
  clickable, long text scrolls inside the card); **Less ▴** folds it back. New read-only API:
  `GET /api/v1/library/videos/{id}/description`.

### Fixed
- **Videos → Channels:** a channel's playlists no longer show as separate 0-video "channels" when their videos are stored
  under the channel (for example after sorting a channel into its playlists); they sit inside their channel. Long names
  in the Channels and Topics menus wrap instead of ending in "…".

### Changed
- 🔬 Research text on wide screens is 20% smaller than in 1.6.0 (98% from 1,600 px, 90% from 1,280 px). The matrices keep
  their own ＋ Zoom in.

### Security
- No new outbound hosts: CPEs come from the NVD and CVE List downloads the app already makes.
- Review standards for every change are now written down in [docs/admins/04_Security_design.md](docs/admins/04_Security_design.md):
  OWASP Top 10 / API Top 10, CWE Top 25, NIST SSDF 1.1, OWASP secure coding with AI, WSTG 4.2, CIS Benchmarks, STRIDE,
  OWASP cheat sheets and a secrets scan.

### API and database
- `GET /api/v1/dash/cves/{id}` (CVE detail) gains `cpes`: `null` while the table is missing, otherwise
  `{groups, total, shown, capped}` (at most 900 rows read; `capped` lists the sources that hit the 300 cap).
- New `GET /api/v1/library/videos/{id}/description` (read scope): `{id, title, description}`, the description as plain
  text (at most 10,000 characters); 404 for anything that isn't a video.
- New table `cve_cpes`, created on start; no change to existing tables.

## [1.6.0] — 2026-12-10

### Added
- **☰ Tab menu.** The tabs moved from the top bar into a side menu that **☰** (far left) opens on every screen size,
  upright or sideways. Each tab shows its icon and name; the open tab is highlighted and its name sits next to the logo
  (click it to open the menu too). `t` opens and closes it, `↑` / `↓` move between tabs, `Esc` or a click outside closes
  it. Arrange tabs by dragging them up or down in the menu, **Alt+Shift+↑/↓** or Settings → Arrange tabs…. Phones get a
  one-row top bar.
- **🔬 Research, a new tab for following the links** between CVEs, weaknesses, attack patterns, techniques, defences,
  vendors and threat actors. 📊 Dashboards stays the summary.
  - **🧭 Pivot** with real tabs: *Weaknesses (CWE)*, *Attack Patterns (CAPEC)*, *ATT&CK* and *Vendors*. Every row
    shows its CVEs, **Actively Exploited (KEV)** (click the number to open the entry with only those CVEs), **CVSS v3 /
    v4 (avg)**, EPSS ≥ 10%, Critical and **Actors** (actors exploiting at least one of its CVEs). Filters: EPSS,
    environment (IT / OT / IoT / cloud), published date; sorts by KEV, EPSS, CVEs or name.
  - **CWE and CAPEC like their own sites:** search by ID, name, description or alternate term (*XSS*); filter by
    Abstraction, Status, any CWE list or view and its categories (CWE-1003, Software Development, Hardware Design,
    Comprehensive Categorization), CAPEC Mechanisms / Domains of Attack, Likelihood Of Attack and Typical Severity.
    **CWE Top lists**: the CWE Top 25 of every year since 2019, the older CWE/SANS lists, OWASP Top Ten 2004–2025, the
    hardware lists, SEI CERT, CISQ, ISA/IEC 62443, the PLC Top 20 and more (49 views, as on cwe.mitre.org's External
    Mappings), with a red *Top 25 · year* tag on weakness rows. Deprecated / Obsolete entries are listed greyed with a
    dashed tag, so counts match MITRE's views.
  - **☰ List | 🌳 Tree** for CWE (CWE-1000's Pillars → Class → Base → Variant) and CAPEC (Meta → Standard → Detailed),
    each node with its CVEs including everything below it, KEV and actors.
  - **Pages** for a weakness, attack pattern, technique and vendor: CVEs (KEV first, then EPSS) each with its own CVSS v3
    / v4 and KEV, where it leads and what's behind it, ATT&CK groups, actors (*Exploiting them* vs *Only named alongside
    them*), vendors. Relationships use the sources' own terms (**ChildOf**, **ParentOf**, **CanPrecede**, **PeerOf**…)
    with a plain-language hint beside each. A second tab, **📖 Weakness details / Attack pattern details**, has the
    sites' own sections (Common Consequences, Potential Mitigations, Detection Methods, Observed Examples linked to CVEs,
    CWE Demonstrative Examples with code boxes, CAPEC Execution Flow by phase, Example Instances, Memberships…), packed
    into columns.
  - **ATT&CK** rows show their tactics with IDs and *▸ n sub-techniques*; a technique page shows its *Parent tactic*
    (*TA0002 Execution*) and a **Sub-techniques** table that filters the page's CVE list.
  - **🛡 D3FEND**: MITRE D3FEND's matrix of defences in its 7 tactics (272 techniques, matching d3fend.mitre.org),
    counting the ATT&CK Enterprise, ICS or SPARTA techniques each one counters; colour by techniques, groups or one
    actor. Defence pages list artifacts, countered techniques, groups, CVEs and actors. ATT&CK technique pages and actor
    pages list their D3FEND countermeasures.
  - **🔎 CVEs** and **🎭 Actors** (below) live here too; **▦ ATT&CK** is in both tabs. **← Back** and the browser's Back
    work everywhere, and every page has its own address (`#research/cwe/79`, `#research/technique/T1190`…).
  - Matrices have **＋ Zoom in / － Fit to screen** (remembered).
- **🔎 CVE explorer:** search every stored CVE by ID (or its start), vendor / product (suggestions) or words. Filters:
  severity, **🔥 Actively Exploited (KEV)**, ransomware, EPSS, environment, CWE, CAPEC, technique, category, date.
  Columns **CVSS v3**, **CVSS v4** and **Actively Exploited (KEV)**. A CVE's page shows every source's score side by side,
  KEV dates and required action, SSVC, EPSS with history, the CWE → CAPEC → ATT&CK chain, products, actors, advisories
  and the articles that mention it. **Enter** on a CVE ID in the top search box opens it.
- **🎭 Threat-actor directory:** one row per actor whatever the vendor name, with type, country, environment, MITRE ID,
  mentions and trend, an activity chart, CVEs exploited and top weaknesses / attack patterns. Actor pages show aliases,
  ATT&CK techniques by tactic (**▦ Show on matrix**), malware / sectors / countries named alongside, CVEs, D3FEND
  countermeasures, most-alike groups and latest articles, videos and episodes.
- **▦ MITRE matrices** (Enterprise, ICS, Mobile, ATLAS) laid out like MITRE's pages, coloured by articles, groups or CVEs,
  with technique panels. **🩺 Sources** shows every data source's last run and status. **Since your last visit**: a
  KPI strip at the top of Dashboards (new / critical CVEs, KEV additions, new articles, failing feeds).
- **CVE chips on articles:** up to 3 chips under each title (KEV first, then highest CVSS) and a **CVEs named** row in the
  reader; 🔥 = in CISA KEV; *exploited* when the article says so. Click a chip for the CVE's details, ↗ for cve.org.
- **🧩 Same story from n other sources** row in the reader: each source by name and age; **✓ Mark n read**.
- **Vulnerability data sources:**
  - **The official CVE List** (cvelistV5) is now the source of truth: changes every 10 minutes, an hourly catch-up and a
    one-time full read (~440,000 records), with the publisher's (CNA) text, CVSS, CWE and products plus CISA's
    Vulnrichment (SSVC, CISA CVSS, KEV flag). **NVD** adds its analysis and score; every score keeps who gave it.
  - **FIRST EPSS** daily, **MITRE CAPEC** weekly, **CVE → ATT&CK** links (*curated* from CTID's Mappings Explorer,
    *derived* through CWE → CAPEC), **ATT&CK for ICS** mitigations / assets and a ready-made *ATT&CK for ICS tactics*
    pack, **CISA CSAF advisories**, IT / OT / IoT / cloud **environment relevance**, article ↔ CVE and actor ↔ CVE links.
  - **MITRE D3FEND** weekly, and CWE / CAPEC detail sections, relations, views and categories.
  - **GitHub Advisory Database:** GitHub-reviewed advisories and malware advisories, as a tracker in Research (never
    articles). It shares the 📦 Repos GitHub budget: about 40 hours for the first read without a token, minutes with the
    optional token (Repos → ⚙ Sources), then a daily update.
  - **Settings → CVE tracking → Sources:** each source's last run, result, progress and **Run now**.

### Changed
- **Resources: one folder system.** Repos are filed only in your Resources folders (tree, map, mind map); the 📁 Repo
  folders view is gone. **📁** on a repo card picks its folders. On upgrade, a repo that was only in a Repos folder goes
  into the Resources folder with the same name (created if missing) and counts as placed by you. A repo in any Resources
  folder is kept when you remove the owner, topic or stars list it came from.
- **Socials: Reddit switched off its public feeds** (November 2026; it now requires signing in, which the app never does
  for you). ＋ says so before adding a subreddit or Reddit user; existing ones are paused once (their posts stay) and a
  notice at the top of Socials explains why. Single Reddit posts are saved from the text you paste.

### Fixed
- Feeds no longer skip a round with "database is locked" right after a restart: a feed that meets a busy database tries
  again after 5 and 15 seconds.
- The hourly CVE List update no longer stops with "UNIQUE constraint failed: cves.id" when the NVD sync stores the same
  new CVE at the same moment.
- On a CVE page the Score column's header lines up with its numbers.

### Docs
- Deployment: how to open a shell on the VM / LXC that runs Docker over the same Tailscale name as the app (Tailscale SSH
  or OpenSSH), and how to reach the Proxmox web page.
- Security design: the new outbound sources, and why an antivirus may flag the database (advisories quote phishing / XSS
  proof-of-concept text): a false positive; don't quarantine the database.

### API and database
- New routes (read scope unless noted): `/research/status`, `/research/pivot`, `/research/tree`, `/research/cwe/{id}`,
  `/research/capec/{id}`, `/research/technique/{id}`, `/research/vendor/{key}/cves`, `/research/d3fend[/{key}[/cves]]`;
  `/dash/cves`, `/dash/cves/suggest`, `/dash/cves/facets`, `/dash/cves/{id}`, `/dash/matrix`, `/dash/techniques/{id}`,
  `/dash/sources`, `/dash/pulse`, `/dash/actors[/{id}[/techniques]]`, `POST /dash/visit[/seen]` (write); `/cves/sources`,
  `POST /cves/sources/{job}/run`. `GET /articles` items carry `cves` / `cve_total`; `GET /articles/{id}` carries every
  CVE and `story`.
- New tables include `cve_scores`, `epss_history`, `article_cves`, `cve_actors`, `cwe_relations`, `capec_relations`,
  `cwe_examples`, `capec_categories`, `capec_memberships`, `d3fend_*`, `ghsa_*`, `sync_runs`. Migrations are additive and
  run once on start; the first full reads run in the background. The database grows by about 1 GB with the full CVE List,
  NVD history and the GitHub advisories.

## [1.5.0] — 2026-11-30

### Added
- **MCP vulnerabilities.** A new CVE-tracking category, **MCP (Model Context Protocol)** (Settings → CVE tracking), tags
  CVEs whose description names an MCP server, client, SDK, gateway, proxy, tool or "Model Context Protocol". Chip names
  like Microchip's MCP2200 don't match. Stored CVEs are re-classified once on start.
- **New collection *CVEs: MCP*** (CVE pack): articles naming a CVE in the MCP category, articles with "MCP" in the
  headline that are about a flaw or an attack (plain MCP product news stays out), and everything from
  [The Vulnerable MCP Project](https://vulnerablemcp.info/) if you follow it. Installs that already have the CVE pack
  get the new collection once on start (`pack_rules_rev` 3).
  - Pack rules can now be limited to one source by address (`feed_url`). Such a rule is only created when you follow
    that source, and the pack list doesn't count it as missing when you don't.
  - The Vulnerable MCP Project has no RSS feed: add it as a website feed (page reader) if you want it.
- **Resources: a GitHub repo you add becomes a repo, not a website.** A repo's own address
  (`github.com/<owner>/<repo>`, also with `/tree/<branch>`, `?tab=…` or `#readme`) pasted into ＋ or found in a
  bookmarks import is followed in 📦 Repos (queued; the Repos background sync fills it in, no GitHub request while
  adding) and shown under the topic folders it fits. Files, wiki pages and releases inside a repo, profiles, topic
  pages and GitHub Pages sites stay ordinary links. A repo GitHub renamed keeps its folders.
- **Resources: edit, move, file or delete any link or repo wherever it shows.**
  - ☰ All links lists **every repo in 📦 Repos with your links**, sorted together; repos still waiting for the GitHub
    check show at once as ⏳ (or ⚠ with the reason). Search, the folder list and *Type → Repo* include repos.
  - Links gained 📁 (folders); repos gained ✎ (*what it's for* + notes; GitHub's description stays) next to 📍 ★ 📁 🗑.
  - 🗺 Map leaves and the tree's repo rows have the ⋯ menu, with **⇢ Move to…**, ★ and ✎ Edit.
  - ☑ Select gained **📁 Folders…**; a folder's ＋ Add… → 📦 Repos… ticks repos in or out and adds new ones from
    GitHub; Repos cards gained 🧠 (pick Resources folders) and ☑ Select → 🧠 Resources folders….
- **↻ Sort again also files folders** (so the tree, map and mind map follow): every link and repo you didn't put in a
  folder yourself goes to the topic folders that fit it best. It shows what will move first, and **↶ Undo last sort**
  puts the folders back. Anything you place yourself is **📌 kept**; untick *Keep it where I put it* to let Sort again
  file it. On upgrade, everything already in a folder counts as placed by you.

### Changed
- **Resources has one tidy toolbar.**
  - **One ＋** menu: *🔗 Links or GitHub repo links…*, *📦 From GitHub: owners, topics, stars, gists…* and
    *⇪ Import a bookmarks file…*.
  - **One ⚙** menu: ↻ Sort again…, 🗂 Categories… and 📦 GitHub sources & token… (⚠ when a GitHub source has a problem).
  - **One search box:** in 📦 Repos it searches repos; anywhere else it finds any link or repo.
  - 📦 Repos has no second toolbar: its views are a quieter row under the 📦 Repos tab, then Topics, Language, Sort,
    **⏷ More filters** (Type, Stars, ★ Starred, Hide archived, Hide forks, with a count) and ☑ Select.
  - Filters show only where they do something (the link list); the tree, map, mind map and Launchpad have none.
  - Phones: the view buttons are one row you swipe sideways; ＋ and ⚙ stay visible while filters fold behind ☰ Filters.
- **The top 📦 Repos tab is gone for good.** 📦 Repos lives inside 🔗 Resources; it's no longer in Ctrl+K or
  ⚙ Arrange tabs, and *Show Repos as its own tab too* was removed.
- **Resources: the Quick bar is gone** (favourites and recently opened). ★ favourites are still in ★ Launchpad, the
  ★ Favourites filter and Ctrl+K.
- **Videos: the Sort menu works like a normal drop-down.** The box shows what you picked, including
  *🕘 Last 24 hours* and a custom range (*📅 23 Nov 2026 – 29 Nov 2026*); *📅 Change dates…* edits a set range, and
  picking a sort again goes back to every date. A date choice lists the newest added first.

### Fixed
- 📦 Repos didn't refresh by itself while new GitHub sources were being checked (its "is the screen showing?" check
  could never be true).
- ⚙ Arrange tabs no longer lists hidden tabs.

### API and database
- `resources.folders_manual` and table `resource_repo_meta (full_name, summary, notes, keep)`; the migration seeds both
  from the current folders, once.
- `GET /api/v1/resources?with_repos=true` (one sorted, paged list of links, repos and queued repo sources);
  `keep` on links (GET / PATCH) and repos; `PATCH /api/v1/resources/repo-meta/{repo_id}`;
  `POST /api/v1/resources/reclassify?preview=true`, `POST /api/v1/resources/reclassify` (also `links_moved`,
  `repos_moved`; audit-logged), `POST /api/v1/resources/reclassify/undo`. Folder add / move / remove calls mark items kept.

## [1.4.0] — 2026-11-26

### Added
- **Where an article comes from.** Every article in the list shows its feed and 📁 folder; the reader shows
  *From (feed) in (folder)*. Click either to open that feed or folder. Works on phones, tablets and desktop.
- **Rules: *Search in → Title and opening lines*** (`match_in: "title_opening"`): the headline plus the first 500
  characters of the article, so a word mentioned in passing further down no longer files it.
- **☑ Select videos** in the Videos grid and By topic: tick several videos (or click their pictures, or *Select all
  shown*) and use the bar at the bottom: add to a group or playlist, mark watched / unwatched, star / unstar, or remove
  for good. One swipeable row on phones. New API: `POST /api/v1/library/videos/bulk` (`delete`, `add_to_playlist`).
- **🕘 Last 24 hours** in the Videos Sort menu (a rolling window; *✕ Show any date* removes it).
- **📦 Repos inside 🔗 Resources.** A 📦 Repos view button in Resources shows the whole Repos screen (folders, all repos,
  by topic / owner / language, releases, adding and following) with a count of new releases. The top Repos tab is hidden
  by default; *Show Repos as its own tab too* brings it back. Resources search lists matching repos first and Ctrl+K
  finds repos too (Enter opens the repo, Ctrl+Enter shows it in 📦 Repos).
- **Resources mind map: edit links and repos from the side panel** (⋯ → 📁 Folders…, − Take out of this folder, ✎ Edit,
  📍 Show in the tree, 🗑 Delete).

### Changed
- **Same-story grouping finds about 50% more of the same story (🧩 +n sources).** Headlines are compared by word stems
  ("Bulgarian" = "Bulgaria", "hackers" = "hacker", "five" = "5"), rare words count more than common ones, and a
  re-worded headline joins when it shares a rare word and the article's opening lines say much the same. Articles that
  name different CVE IDs are never merged. Stored articles regroup once on start (`stories.REV` 2). *Strict* still keeps
  to near-identical titles; *Loose* groups more.
- **Ready-made threat collections are more accurate.** APT & Nation-State, Ransomware, Zero-days & Exploits, Phishing,
  Breaches & Leaks, Malware, Supply Chain, Offensive / Defensive security and Threat intelligence now look at the title
  and opening lines, not every word. APT & Nation-State is two rules: named groups (Lazarus, Volt Typhoon, APT28,
  Sandworm… 80 names), or nation-state words together with a hacking word; "threat actor" alone or `sudo apt install`
  no longer count. Rules you edited are left alone; unedited ones are upgraded once on start (`pack_rules_rev` 2).
- **More ads removed from articles** (`declutter.REV` 2): paid sponsor boxes, affiliate / commission notices, paywall
  text, "Add as preferred source" buttons, "Listen to this article" players, Reddit's "[link] [comments]" and a
  publisher's closing product plug. Sponsored articles keep their paragraphs; product tables and lists are never cut.
  Stored articles are cleaned once on start.
- **Repos cards: 40 px tap targets on touch screens** for the owner, topics, #tags, folder chips and filter ticks.
- **👥 Socials: a site's sign-in page is no longer saved as the post.** LinkedIn / Instagram / Facebook sign-in or
  sign-up pages count as "no preview", so adding such a post asks you to paste its text. Posts saved that way before are
  repaired on start: read once more, otherwise marked *✎ Paste the post's text*. LinkedIn posts show the day they were
  made (read from the post's own id).
- **👥 Socials: the same post can't be added twice**, whatever form its link takes; a post you deleted can be added again.

### Fixed
- **Feeds that answer with a redirect to their home page but still send the feed** (e.g. GBHackers, "Could not parse
  feed" since 24 Nov). The app asks once more without following the redirect and reads the feed from that answer, only
  when it really is a feed and only through the same SSRF-guarded request.
- 🏷️ Tags in Socials no longer reloads the tab; long links in the ＋ dialog wrap on phones.

### Upgrade notes
- Nothing to do by hand. On first start 1.4.0 adds one column (`rules.opening_only`), regroups stories, re-cleans stored
  articles and upgrades unedited ready-made collection rules; on a large database this takes a minute or two.
- Docker installs: `./deploy/update.sh` (backs up, switches, rolls back automatically if unhealthy).

## [1.3.0] — 2026-11-23

### Added
- **🔗 Resources tab — your bookmarks, sorted.** Import your browser's bookmark export (Chrome / Edge / Firefox / Brave
  HTML; you choose which folders come in), or add links one by one. Links file themselves into 18 topic folders
  (Offensive, Defensive & SOC, DFIR, Threat intel & OSINT, Learn & Practice…), can sit in several topics, and each gets a
  short "what it's for". Views: **★ Launchpad** (big tiles of favourites and most-opened), 🌳 Folders, 🗺 Map,
  🧠 Mind map, 🗂 Categories and ☰ All links; ☑ Select for changing many at once; "Find any resource…" jumps to a link.
  Repos from the Repos tab appear under the matching topics.
- **⌘ / Ctrl+K launcher from every tab:** type a few letters and press Enter to open that one site.
- **▶ Videos play inside the app** in YouTube's privacy-enhanced player (sandboxed), with ⏮ / ⏭ through the videos on
  the page, ↗ YouTube and Esc to close. Ctrl / ⌘-click a title still opens YouTube.
- **Videos:** ☰ *Sort a channel into its playlists*, ✎ rename playlists and groups, put a single video straight into a
  group when adding it, instant switching between views.
- **👥 Socials (was Accounts):** 🗑 delete posts; saved single posts are shown readably (text, links, picture opens big
  in the app) so you rarely need the original.
- **📦 Repos:** GitLab projects; inner tabs (📁 Folders … 🚀 Releases) and short filter names like the other tabs; the
  date range lives in the Sort menu; 🗑 remove a repo from Repos and every folder.
- **🎙 Podcasts:** a new player bar (↺ 10 · ▶/⏸ · 10 ↻ · time · seek · volume · ⋮ speed / download); filters named like
  Videos, with the date range in the Sort menu.
- **One-command updates for Docker installs:** `./deploy/update.sh` fetches the newest version, shows what's new, builds
  it while the old one keeps running, backs up your data volume to `./backups/` (newest 5 kept), switches over and
  **rolls back automatically** if the new version doesn't report healthy. `--check` only reports, `-y` skips the question.

### Changed
- **Works on phones, tablets and desktops, upright or sideways.** Up to 900 px wide the top bar takes two rows (search,
  ⟳, ⚙ on top; a swipeable tab bar below); below 1600 px the tabs show icons (names in tooltips) so search keeps its
  width; on phones each tab's filters fold behind **☰ Filters**; on touch screens every control is at least 40 px.
- **The Accounts tab is now called 👥 Socials.**
- **No duplicate videos:** a video listed by a channel and its playlists is stored once (existing copies are merged on
  upgrade; nothing you starred or watched is lost).
- CSP: one new directive, `frame-src https://www.youtube-nocookie.com`, for the in-app player only. The app-wide
  `Referrer-Policy: no-referrer` is unchanged; only the player frame sends the app's origin, which YouTube needs.

### Fixed
- **Phones:** the top bar was wider than the screen, so search, ⟳, ⚙ and the last tabs couldn't be reached.
- **Laptops / tablets in landscape:** the tab names squeezed the search box to nothing (or pushed it off-screen).

## [1.2.0] — 2026-11-21

### Added
- **📦 Repos tab (GitHub).** Follow single repos (with their releases), owners, GitHub topics and someone's stars; gists;
  GitHub Docs pages (titled from the link, never downloaded) and `<name>.github.io` websites. Paste up to 200 links at
  once — any page inside a repo works (`/blob/…`, `/tree/…`, `/wiki`, `?tab=…`, `#…`); every valid line is saved straight
  away and checked in the background with live per-line results. Profile links ask first (follow every repo / save the
  profile as a link / skip). Repo cards with language, stars, licence, archived / fork badges, GitHub tags and your
  topics; views by topic / owner / language and 🚀 Releases; filters for type, language, stars, last-updated dates,
  archived, forks and ★. **📁 Folders** of your own (a repo can be in several; folders view, bulk add / remove, file
  new repos straight into a folder). One GitHub request per repo; lines past GitHub's free hourly limit are saved and
  finish by themselves after its reset; an optional read-only token (stored encrypted, never returned) raises the limit
  to 5,000 an hour. API: `/api/v1/repos*`.
- **📅 Custom date range (from / to) on every tab** — Articles, Videos, Podcasts, Accounts, Dashboards and the Threat Map.
- **Whole collection folders at once:** click a folder heading in Collections (ATT&CK, ATLAS, AI, CVEs…) to read every
  article in it with the usual filters.
- **Podcasts:** ↺ 10 / 10 ↻ skip buttons (and headphone / lock-screen skip), and **older episodes** — the show's whole feed
  again, its older pages, then Internet Archive copies.
- **Custom keep time frame** in every add dialog (a number + days / weeks / months / years).
- **Tabs in your own order:** drag the tabs at the top, or Settings → Appearance → ⇄ Arrange tabs….
- **Sidebar hide / show button** and smoother tab switching.

### Changed
- **One history setting per feed:** *Keep & fetch … from* is both how long items are kept and how far back loading older
  items goes; feed settings adapt to articles, podcast episodes, YouTube videos and account posts. Podcasts and videos
  are no longer trimmed by the article count cap.
- **Reports, advisories and guidance are filed into your collections** (Threat advisories, Threat intelligence, Defensive
  security) instead of a separate sidebar view; alerts work as before.
- **Threat actors:** catalogue rebuilt from MITRE ATT&CK and ATLAS with every alias (e.g. APT40's full set of names).

### Fixed
- **Videos → By topic: "Internal server error" in Docker** on big libraries — the image now sets `SQLITE_TMPDIR=/data/tmp`
  so large sorts use the data volume instead of the 16 MB `/tmp`, and the query only ranks ids.
- Older GitHub user names ending in a hyphen, podcast history duplicates through archived copies, and smaller fixes.

## [1.1.0] — 2026-11-18

### Added (ideas borrowed from FreshRSS extensions)
- **✉ Email newsletters as feeds** (`app/mailfeeds.py`, source kind `email`): connect a mailbox (Settings → Integrations →
  Email newsletters; IMAPS only, TLS 1.2+, address checked by the SSRF guard and pinned, read-only EXAMINE + BODY.PEEK),
  then Add feed → Type → Email newsletter with the senders (addresses or domains) and optional subject words. Each matching
  message becomes an article (sanitised, tracking pixels removed, "view in browser" link kept). Useful for publishers that
  only send updates by email, such as CISA.
- **🌐 Translate titles** per feed (feed settings → Translate titles; `app/translate.py`): new titles go to your AI provider
  in batches of 25 (into its language setting); the original title is kept (`articles.title_original`) and shown under the
  translation. Turning it off restores the originals.
- **Highlight words** (Settings → Appearance & reading; setting `highlight_terms`, up to 50): marked in the article list
  and the reader (built as text nodes, never HTML).
- **Adaptive refresh** (setting `adaptive_refresh`, on): feeds on the default interval are checked less often when they
  post rarely (median gap ÷ 4, between the default and 12 hours; never more often than the default). Shown in the feed's
  settings (`feeds.adaptive_minutes`).
- **Image proxy** (setting `image_proxy`, on): reader images load through `GET /api/v1/img?u=&s=` — only addresses the
  server signed (HMAC), fetched through the SSRF guard, raster images only (recognised by their bytes; never SVG), served
  with `nosniff` and a sandbox CSP. Publishers see the server, not your device.
- **🔖 Read later** in the reader: Wallabag (OAuth password grant), Linkwarden (access token), Obsidian (`obsidian://new`
  on this device) and Markdown download. Settings → Integrations → Read later; `GET /readlater`,
  `POST /articles/{id}/save`, `PUT /integrations/readlater`.
- **Reading time and site icons** in the article list (settings `show_reading_time`, `show_site_icons`). Icons are fetched
  once per site in the background (`app/media.py`, table `feed_icons`; page `<link rel="icon">` or `/favicon.ico`, raster
  only, ≤ 200 KB, retried after a month) and served from our own origin (`GET /feeds/{id}/icon`).

### Changed
- **🗓️ Keep feeds…** (Settings → Feeds, and Settings → Appearance & reading) replaces both "Keep articles from…" and the
  separate "Fetch older articles for all feeds" section. One dialog sets how far back feeds keep items: choose article
  feeds, podcasts, YouTube channels, accounts or all together (preset to the tab you are on), optionally a folder or the
  ticked feeds, and a time frame; it shows how many items would go before removing anything, and can also fetch older
  items back to that date in the background (with progress and Stop). `POST /feeds/keep` takes `kinds`
  (`articles`, `podcasts`, `videos`, `accounts`; omitted = all) and "Everything" also lifts the item cap.
- **Retired the old working name "feedwarden".** Environment variables now use the `EOS_` prefix (`EOS_DATA_DIR`,
  `EOS_SECRET_KEY`, `EOS_ALLOWED_HOSTS`, …); the `FEEDWARDEN_*` names are still read as a fallback. The database file
  is `eos.db` (an existing `feedwarden.db` and its `-wal` / `-shm` files are renamed automatically). Webhook headers
  are `X-EOS-Signature` / `X-EOS-Timestamp` / `X-EOS-Event`. New API tokens start with `eos_` (existing `fw_` tokens
  keep working). The session cookie is `eos_session`, loggers are `eos.*`, the container user is `eos` and the
  systemd unit is `deploy/eye-of-sauron.service`.

### Fixed
- **Retention only reached article feeds**: keeping a longer (or shorter) period left podcasts, YouTube channels and
  account feeds untouched. It now applies to every feed you choose.
- **OPML export / import lost what each feed is**: podcasts and social accounts came back as article feeds (only YouTube
  was recognised). Exports now carry `eos:*` attributes (kind, source / scraping settings, social platform, retention,
  refresh, full-text and translation settings), imports restore them (every value validated), and re-importing such a
  file moves feeds an older import put in the wrong tab. OPML files from other readers are recognised by address
  (Reddit, Mastodon, Bluesky, RSSHub routes for Instagram / Threads / TikTok / Facebook / LinkedIn, Telegram, X,
  YouTube), and an article feed whose items are mostly audio episodes moves to Podcasts after its first fetch
  (`app/feedkinds.py`). The import message lists how many feeds of each kind were added.
- **Tablets** (for example a Galaxy Tab in Brave): Settings and other dialogs fit the visible screen (browser bars
  included) and scroll inside; on narrow screens Settings fills the screen; on touch screens the sidebar ⚙ / ↗ buttons
  sit after the item count instead of covering it.
- The bundled threat-actor catalogue (`app/data/threat_actors.json`) was missing from git checkouts because the
  `data/` ignore rule also matched `app/data/`; the rule is now anchored to the repository root (`/data/`). Fresh
  clones and CI get all 1,100+ actors again.

## [1.0.0] — first public release

### Reading
- RSS / Atom feeds, websites without feeds (CSS / JSON selectors with discovery and live preview), YouTube channels and
  playlists, podcasts with a built-in player, Mastodon / Bluesky / Reddit accounts, Telegram channels, X through a
  self-hosted bridge, Hugging Face daily papers.
- Three-pane reader, full text for summary-only feeds (with menu and "featured posts" stripping), automatic removal of
  ads and site promotion, story grouping across sources, folders, collections, keyword rules, search, keyboard
  shortcuts, themes, mobile layout.
- Google Reader-compatible API for native RSS apps, with per-device app passwords.
- OPML import / export; a security-focused starter list in `examples/`.

### Threat intelligence
- Reports & guidance: advisories, guidance and threat reports from government agencies, CERTs and vendor research
  teams, with a dedicated view and instant alerts.
- Threat actors: a catalogue of 1,100+ actors (MITRE ATT&CK groups, the MISP galaxy, CrowdStrike and Dragos naming,
  MITRE ATLAS activity clusters); one actor across all its names; filter articles, videos and podcasts by actor.
- MITRE ATT&CK and ATLAS: tactics, techniques and sub-techniques recognised in articles (including sub-techniques
  named only in context); tactic collections that follow MITRE's current matrices; technique matrix with ATT&CK
  Navigator export; technique, group and actor pages.
- CVE tracking from NVD, CISA KEV and MITRE CWE, with categories, OWASP mappings and alerts.
- Dashboards (threat landscape, ransomware, APT, AI-powered threats, OT/ICS, CVEs) and a threat map.
- Related videos and podcast episodes for articles, techniques and threat actors.

### Automation
- Delivery channels: email, Telegram, ntfy, Discord, Slack, webhook.
- Instant alerts (CVEs, keyword rules, new reports) and scheduled digests with reports, threat actors and CVEs.
- Optional AI summaries and briefings with Claude, OpenAI, Gemini or any OpenAI-compatible / local model.
- REST API with scoped tokens; outgoing signed webhooks.

### Security
- Strict CSP, CSRF protection, rate limits, session hardening, password policy, audit log.
- SSRF-guarded fetcher, sanitised HTML, encrypted credentials at rest, no secrets in API responses.
- Non-root, read-only container with all capabilities dropped; hash-locked dependencies; release gate
  (secret scan, route audit, SAST, dependency audit, tests) and an HTTP pentest harness.
