<p align="center">
  <img src="docs/assets/logo.svg" width="140" alt="Eye of Sauron logo">
</p>

<h1 align="center"> Eye of Sauron</h1>

<p align="center">
  A self-hosted threat-intelligence reader for security people.<br>
  News, advisories, CVEs, threat actors, MITRE ATT&amp;CK / ATLAS, videos and podcasts — in one place, with no ads.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/users/01_First_steps.md">First steps</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/admins/04_Security_design.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

![Dashboards](docs/screenshots/dashboards.png)

## Why

Staying on top of the threat landscape usually means a feed reader, a CVE tracker, a few vendor portals, a YouTube
subscription list, a podcast app and fifty browser tabs. Eye of Sauron puts all of it into one fast, private web app that
you run yourself. It reads public sources only, keeps everything in a single SQLite file, and never phones home.

## Features

**Reading**
- RSS / Atom, websites without feeds (CSS selectors, with a live preview), YouTube channels and playlists, podcasts,
  Mastodon / Bluesky / Reddit accounts, Telegram channels, X through a bridge you run, Hugging Face daily papers.
- Clean three-pane reader with full-text fetching for summary-only feeds and **automatic ad and promotion removal**.
- **Story grouping**: the same story from five sources shows once, with the other sources one click away.
- Folders, collections, keyword rules, starring, search, keyboard shortcuts, dark / light themes, mobile layout.
- **Email newsletters as feeds** (IMAPS, read-only) for publishers that only send updates by email.
- Reader comforts: 🌐 AI title translation per feed, highlight words, reading time and site icons, an **image proxy**
  (publishers don't see your IP), 🔖 read later (Wallabag, Linkwarden, Obsidian, Markdown) and adaptive refresh.
- **🗓️ Keep feeds**: one place to decide how far back article feeds, podcasts, YouTube channels and accounts keep items.
- **📦 Repos**: GitHub and GitLab repos, owners, gists, GitHub Docs pages and websites in folders of your own, sorted
  into topics, with new releases — paste up to 200 links at once.
- **🔗 Resources**: your bookmarks (training platforms, labs, cheat sheets, tools…) imported from your browser and sorted
  into topics, with a ★ Launchpad, a mind map and a **⌘/Ctrl+K launcher** that opens any saved site from every tab.
  📦 Repos lives inside Resources: paste a GitHub repo link and it becomes a followed repo; ↻ Sort again files links
  and repos into topic folders, and keeps whatever you placed yourself.
- **Smarter news:** same-story grouping (🧩 +n sources) that catches re-worded headlines, accurate ready-made threat
  collections (including **CVEs: MCP** for flaws in the tools AI agents use), ad-free article text, and every article shows the feed and folder it came from.
- **▶ Videos play inside the app** (YouTube's privacy-enhanced player), one stored copy per video.
- **📅 Custom date ranges** on every tab, whole collection folders at once, podcast skip buttons and older episodes,
  and tabs in the order you like.
- Works with native RSS apps (Reeder, NetNewsWire, Read You, FocusReader, …) through a Google Reader-compatible API.
- OPML import / export that keeps article feeds, podcasts, YouTube channels and accounts in their own tabs.
- Works on phones, tablets and desktops, upright or sideways: the tabs sit in an **icon bar** down the left edge (☰ or `t` shows their names), with
  ☰ Filters and finger-sized controls.
- **CVE chips on every article:** the CVEs it names, coloured by severity, 🔥 when actively exploited (CISA KEV).
- **One-command updates** for Docker installs: `./deploy/update.sh` backs up, updates and rolls back if anything fails.

**Threat intelligence**
- **📑 Reports & guidance** filed into your collections: advisories, guidance and threat reports from government agencies and CERTs (CISA, ASD's
  ACSC, NCSC UK, CERT-EU, Canadian Cyber Centre, CERT-FR, JPCERT, FBI IC3, …) and vendor research teams (Mandiant,
  Microsoft, CrowdStrike, Unit 42, Talos, Check Point, Recorded Future, SentinelLABS, …) — with instant alerts.
- **🎭 Threat actors**: 1,100+ tracked actors from MITRE ATT&CK, the open MISP galaxy and vendor naming, with every alias
  joined into one actor (APT28 = Fancy Bear = Forest Blizzard). Filter articles, videos and podcasts by actor.
- **MITRE ATT&CK and ATLAS**: tactics, techniques and sub-techniques recognised in every article; collections per tactic
  that follow MITRE's current matrices; a heat-map matrix; ATT&CK Navigator export.
- **CVE tracking** from the official CVE List (new CVEs within minutes), NVD, CISA KEV and Vulnrichment, FIRST EPSS,
  MITRE CWE / CAPEC and CISA advisories: every score with who gave it, exploited-in-the-wild, edge devices, OWASP
  classes, vendors, each CVE's affected products and versions (CPEs), IT / OT / IoT / cloud relevance.
- **🔬 Research:** follow the links CVE ↔ weakness (CWE) ↔ attack pattern (CAPEC) ↔ ATT&CK technique ↔ threat actor ↔
  vendor, with KEV, EPSS and CVSS v3 / v4 on every row; CWE Top 25 / OWASP lists, CWE and CAPEC trees and full write-ups,
  the **🛡 MITRE D3FEND** matrix of defences, the **GitHub Advisory Database** (package flaws and malware), a 🔎 CVE
  explorer and a 🎭 threat-actor directory.
- **Dashboards** (threat landscape, ransomware, APT activity, AI-powered threats, OT/ICS, CVEs) and a **threat map**.
- **Related videos and podcasts** for any article, technique or threat actor.

**Automation**
- Instant alerts and scheduled digests by email, Telegram, ntfy, Discord, Slack or webhook.
- Optional AI briefings and summaries with Claude, OpenAI, Gemini or a **local model** (Ollama, LM Studio, vLLM).
- REST API with scoped tokens, outgoing webhooks, OPML import / export.

**Security**
- Built to be exposed carefully: strict CSP, CSRF protection, rate limits, an SSRF-guarded fetcher, sanitised HTML,
  encrypted credentials, hash-locked dependencies, a non-root read-only container. See
  [Security design](docs/admins/04_Security_design.md).

## Screenshots

| | |
|---|---|
| ![Articles](docs/screenshots/articles.png) | ![Threat actors](docs/screenshots/threat-actors.png) |
| ![ATT&CK matrix](docs/screenshots/attack-matrix.png) | ![Threat map](docs/screenshots/threat-map.png) |
| ![Videos](docs/screenshots/videos.png) | ![Podcasts](docs/screenshots/podcasts.png) |

## Quick start

You need Docker with Compose v2.

```bash
git clone https://github.com/s3nt1nel0/eye-of-sauron.git
cd eye-of-sauron
cp .env.example .env          # optional: review the settings
docker compose up -d
```

Open <http://localhost:8080>. On first start the app creates an `admin` account with a random password and writes it
to the data volume:

```bash
docker compose exec eye-of-sauron cat /data/initial_admin_password.txt
```

Sign in, change the password (Settings → Account), then add feeds, or import the starter list
[`examples/cyber-starter.opml`](examples/cyber-starter.opml) (Settings → Feeds → Import OPML).

Exposing it beyond your machine? Put it behind a reverse proxy with TLS first — see
[Installation & deployment](docs/admins/01_Deployment.md).

## Documentation

| | |
|---|---|
| **Users** | [First steps](docs/users/01_First_steps.md) · [User guide](docs/users/02_User_guide.md) |
| **Administrators** | [Installation & deployment](docs/admins/01_Deployment.md) · [Operations](docs/admins/02_Operations.md) · [Configuration](docs/admins/03_Configuration.md) · [Security design](docs/admins/04_Security_design.md) |
| **Developers** | [Architecture & extension guide](docs/developers/01_Architecture.md) · [Development](docs/developers/02_Development.md) |
| **Project** | [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) |

## Requirements

- Any Linux host, NAS, Raspberry Pi 4/5, VM or VPS that runs Docker. About 150 MB RAM idle; disk grows with what you keep.
- Or Python 3.12 without Docker ([systemd install](docs/admins/01_Deployment.md#4-linux-without-docker-systemd)).

## License

[GNU Affero General Public License v3.0 or later](LICENSE). Third-party components and data sources are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Threat-actor names come from MITRE ATT&CK®, the MISP galaxy (CC0 /
BSD-2) and vendors' public naming; MITRE ATT&CK® and ATLAS™ are trademarks of The MITRE Corporation.
