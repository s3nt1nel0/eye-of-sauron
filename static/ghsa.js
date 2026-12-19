/* 📦 GitHub Advisory Database inside 🔬 Research: a tracker of GitHub-reviewed advisories and malware (newest first,
 * "new since your last visit"), a package list and package pages, and an advisory page linked both ways with the CVE
 * it is about (KEV, EPSS, scores, weaknesses). Asked 2026-12-09 ("cve/malware tracker in the research tab") and
 * 2026-12-13 ("correlate the CVEs to it"). Served by /api/v1/research/ghsa*. Drawn by research.js, which passes its kit.
 * GitHub's own terms are kept, each with a plain-words hint. Text goes in only through h(); outside links only through
 * safeUrl. Data: GitHub Advisory Database, CC-BY 4.0. */
(function () {
  "use strict";
  const FW = window.FW;
  if (!FW) return;
  const { h, fill, safeUrl, store } = FW;

  const TERM = {
    ghsa: "GHSA ID: the GitHub Security Advisory's own identifier (GHSA-xxxx-xxxx-xxxx)",
    reviewed: "GitHub-reviewed: GitHub's security team checked the advisory and added the affected packages and versions",
    malware: "Malware: a package published to do harm (stealing secrets, installing backdoors), not a bug; remove it",
    ecosystem: "Ecosystem: the package registry the package comes from (npm, PyPI, Maven…)",
    range: "Vulnerable version range (GitHub's vulnerable_version_range): the versions that have the flaw",
    patched: "First patched version (GitHub's first_patched_version): the first release with the fix; upgrade to it or later",
    severity: "GitHub's severity for the advisory (Critical, High, Moderate, Low)",
    cvss: "GitHub's CVSS base score for this advisory",
    withdrawn: "Withdrawn: GitHub took the advisory back (a duplicate, or not a real vulnerability)",
    kev: "Actively exploited: the CVE is in CISA's Known Exploited Vulnerabilities (KEV) catalog",
    epss: "EPSS (FIRST): the chance the CVE is exploited in the next 30 days",
  };
  const SEV = { critical: "Critical", high: "High", medium: "Moderate", moderate: "Moderate", low: "Low", unknown: "Unknown" };
  const SEV_CLS = { critical: "crit", high: "high", medium: "med", moderate: "med", low: "low" };
  const TABS = [["reviewed", "🛡 GitHub-reviewed", TERM.reviewed], ["malware", "☣ Malware", TERM.malware], ["packages", "📦 Packages", "Packages with GitHub-reviewed advisories: how many, their CVEs, KEV, and how many are still unpatched"]];
  const CREDIT = "GitHub Advisory Database (github.com/advisories), CC-BY 4.0";
  const SEEN_KEY = "fw-ghsa-seen";
  const seenPrev = {};  // the "last visit" mark per tab, read once per page load (so the New tags stay while you look)

  const fmtDate = (ts) => (ts ? FW.fmtDate(ts) : "—");
  const pct = (v) => (v === null || v === undefined ? "—" : `${(Number(v) * 100).toFixed(Number(v) >= 0.1 ? 0 : 1)}%`);
  const link = (url, text, cls) => { const u = safeUrl(url); return u ? h("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: cls, text }) : h("span", { text }); };
  const band = (v) => (v >= 9 ? "crit" : v >= 7 ? "high" : v >= 4 ? "med" : v > 0 ? "low" : "none");
  const sevPill = (s) => h("span", { class: `cvd-pill gh-sev ${SEV_CLS[s] || ""}`, title: TERM.severity, text: SEV[s] || s });
  const cvssPill = (v, score, who) => (score === null || score === undefined ? null
    : h("span", { class: `cvd-pill rs-cvsspill ${band(score)}`, title: `${who || "GitHub's"} CVSS ${v} base score`, text: `CVSS ${v} ${Number(score).toFixed(1)}` }));
  const kevPill = (ransom) => h("span", { class: "cvd-pill danger", title: TERM.kev, text: ransom ? "Actively exploited (KEV) · ransomware" : "Actively exploited (KEV)" });
  const ecoLabel = (labels, e) => (labels && labels[e]) || e;
  const term = (text, hint) => h("abbr", { class: "gh-term", title: hint, text });
  const credit = () => h("p", { class: "muted small gh-credit" }, "Data: ", link("https://github.com/advisories", "GitHub Advisory Database ↗"),
    ", licensed ", link("https://creativecommons.org/licenses/by/4.0/", "CC-BY 4.0 ↗"), ". Read hourly; nothing here creates articles or alerts.");

  function seenMark(tab, newest) {
    const all = store.get(SEEN_KEY, {});
    if (!(tab in seenPrev)) {
      seenPrev[tab] = Number(all[tab] || 0);
      if (newest && newest > (all[tab] || 0)) { all[tab] = newest; store.set(SEEN_KEY, all); }
    }
    return seenPrev[tab];
  }

  /** The CVE an advisory is about, as we hold it: a button to its details, then KEV and EPSS. */
  function cveBits(a, compact) {
    if (!a.cve_id) return a.type === "malware" ? null : h("span", { class: "muted small", title: "GitHub gives no CVE ID for this advisory", text: "No CVE" });
    const c = a.cve;
    return h("span", { class: "gh-cve" },
      h("button", { type: "button", class: "link-btn mono gh-cvebtn", title: c ? "Open the CVE's details" : "This CVE is not in the app's CVE data yet: open it on cve.org",
        text: a.cve_id, onclick: (e) => { e.stopPropagation(); if (c && FW.explorer) FW.explorer.openCveDrawer(a.cve_id); else window.open(`https://www.cve.org/CVERecord?id=${encodeURIComponent(a.cve_id)}`, "_blank", "noopener"); } }),
      c && c.kev ? kevPill(c.ransomware) : null,
      c && c.epss !== null && c.epss !== undefined ? h("span", { class: `cvd-pill gh-epss${c.epss >= 0.1 ? " hot" : ""}`, title: `${TERM.epss}${c.epss_pct !== null && c.epss_pct !== undefined ? ` · higher than ${pct(c.epss_pct)} of CVEs` : ""}`, text: `EPSS ${pct(c.epss)}` }) : null,
      !c && !compact ? h("span", { class: "muted small", text: "not in the app's CVE data yet" }) : null);
  }

  function pkgLine(p, labels, onPkg, malware) {
    return h("span", { class: "gh-pkg" },
      h("span", { class: "cvd-pill gh-eco", title: TERM.ecosystem, text: ecoLabel(labels, p.ecosystem) }),
      onPkg ? h("button", { type: "button", class: "link-btn gh-pkgname", title: "Open the package: all its advisories", text: p.name, onclick: (e) => { e.stopPropagation(); onPkg(p.ecosystem, p.name); } })
        : h("strong", { class: "gh-pkgname", text: p.name }),
      p.vulnerable_range ? h("code", { class: "gh-range", title: TERM.range, text: p.vulnerable_range }) : null,
      malware ? h("span", { class: "gh-nofix", title: TERM.malware, text: "→ malicious: remove it" })
        : p.vulnerable_range || p.first_patched ? h("span", { class: p.first_patched ? "gh-fix" : "gh-nofix", title: TERM.patched,
          text: p.first_patched ? `→ fixed in ${p.first_patched}` : "→ no patched version yet" }) : null);
  }

  // ===================================================================== the tracker (lists)
  async function render(host, st, kit) {
    if (st.page && /^GHSA-/.test(st.page)) return advisoryPage(host, st, kit);
    if (st.page && st.page.startsWith("pkg:")) return packagePage(host, st, kit);
    const facets = await kit.cget("/research/ghsa/facets").catch(() => null);
    if (!host.isConnected) return;
    const tab = TABS.some(([k]) => k === st.tab) ? st.tab : "reviewed";
    const labels = facets ? facets.labels : {};
    const tabs = h("div", { class: "rs-kindtabs gh-tabs", role: "tablist", "aria-label": "Advisory lists" }, TABS.map(([k, l, title]) => h("button", { type: "button", role: "tab",
      class: k === tab ? "active" : "", "aria-selected": String(k === tab), title, text: k === "packages" || !facets ? l : `${l} (${kit.num((facets.totals || {})[k] || 0)})`,
      onclick: () => { st.tab = k; st.since = 0; kit.save(); render(host, st, kit); kit.sync(); } })));
    const sumLine = facets ? h("p", { class: "muted small gh-sum" },
      term("GitHub-reviewed", TERM.reviewed), ` advisories: ${kit.num(facets.totals.reviewed || 0)}, ${kit.num(facets.with_cve)} with a CVE, `,
      h("strong", { class: "kev-n", title: TERM.kev, text: `${kit.num(facets.kev)} actively exploited (KEV)` }), " · ",
      term("Malware", TERM.malware), `: ${kit.num(facets.totals.malware || 0)} packages`) : null;
    const body = h("div", { class: "gh-body" }, kit.skeleton(8));
    fill(host, h("div", { class: "gh-view" }, h("div", { class: "gh-head" }, h("h3", { text: "📦 GitHub Advisory Database" }), sumLine), tabs, body, credit()));
    if (tab === "packages") return packageList(body, st, kit, facets);
    return advisoryList(body, st, kit, facets, tab, labels);
  }

  async function advisoryList(body, st, kit, facets, tab, labels) {
    const f = st.f[tab];
    const mark = facets ? seenMark(tab, (facets.newest || {})[tab]) : 0;
    const input = h("input", { type: "search", class: "cvx-input", value: f.q || "", maxlength: 120, autocomplete: "off", spellcheck: "false",
      placeholder: tab === "malware" ? "Find a package name, or a GHSA ID…" : "Find a package, words in the summary, a GHSA ID or a CVE ID…", "aria-label": "Find an advisory" });
    let t = null;
    input.addEventListener("input", () => { f.q = input.value.trim(); clearTimeout(t); t = setTimeout(() => load(false), 300); });
    const sel = (label, key, options, hint) => {
      const s = h("select", { "aria-label": label, title: hint || label }, options.map(([v, l]) => h("option", { value: v, text: l, selected: String(f[key] ?? "") === String(v) })));
      s.addEventListener("change", () => { f[key] = s.value; kit.save(); load(false); });
      return s;
    };
    const toggle = (key, text, hint) => {
      const b = h("button", { type: "button", class: `chip-toggle${f[key] ? " on" : ""}${key === "kev" && f[key] ? " kev-on" : ""}`, "aria-pressed": String(Boolean(f[key])), title: hint, text,
        onclick: () => { f[key] = !f[key]; b.classList.toggle("on", f[key]); if (key === "kev") b.classList.toggle("kev-on", f[key]); b.setAttribute("aria-pressed", String(f[key])); kit.save(); load(false); } });
      return b;
    };
    const ecoCounts = facets ? (facets.ecosystems || {})[tab] || [] : [];
    const ecoRow = h("div", { class: "gh-ecos", role: "group", "aria-label": "Ecosystem" },
      [["", "All ecosystems", null], ...ecoCounts.map(([e, n]) => [e, ecoLabel(labels, e), n])].map(([e, l, n]) => h("button", { type: "button", class: `kw cvx-chip${(f.ecosystem || "") === e ? " active" : ""}`,
        title: e ? TERM.ecosystem : "Every ecosystem", "aria-pressed": String((f.ecosystem || "") === e), text: n === null ? l : `${l} · ${kit.num(n)}`,
        onclick: (ev) => { f.ecosystem = e; kit.save(); ecoRow.querySelectorAll("button").forEach((b) => { const on = b === ev.currentTarget; b.classList.toggle("active", on); b.setAttribute("aria-pressed", String(on)); }); load(false); } })));
    const newBtn = h("button", { type: "button", class: `chip-toggle gh-newbtn${st.since ? " on" : ""}`, hidden: true, "aria-pressed": String(Boolean(st.since)),
      title: "Only the advisories published since your last visit", onclick: () => { st.since = st.since ? 0 : mark; newBtn.classList.toggle("on", Boolean(st.since)); newBtn.setAttribute("aria-pressed", String(Boolean(st.since))); load(false); } });
    const filters = tab === "reviewed" ? [
      sel("Severity", "severity", [["", "Any severity"], ["critical", "Critical"], ["high", "High"], ["medium", "Moderate"], ["low", "Low"]], TERM.severity),
      sel("CVSS", "cvss_min", [["0", "Any CVSS"], ["4", "CVSS ≥ 4"], ["7", "CVSS ≥ 7"], ["9", "CVSS ≥ 9"]], "GitHub's CVSS v3 or v4 base score at least"),
      sel("EPSS", "epss_min", [["0", "Any EPSS"], ["0.01", "EPSS ≥ 1%"], ["0.1", "EPSS ≥ 10%"], ["0.5", "EPSS ≥ 50%"]], TERM.epss),
      toggle("kev", "Actively exploited (KEV)", "Only advisories whose CVE is in CISA's KEV catalog"),
      toggle("has_cve", "With a CVE", "Only advisories GitHub links to a CVE ID")] : [];
    const bar = h("div", { class: "gh-filters" }, h("div", { class: "cvx-search" }, input),
      sel("Published", "days", [["0", "Published any time"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"], ["365", "Last year"]]),
      filters, toggle("withdrawn", "Show withdrawn", TERM.withdrawn), newBtn,
      sel("Sort", "sort", tab === "reviewed" ? [["newest", "Newest first"], ["updated", "Recently updated"], ["severity", "Severity"], ["cvss", "CVSS"], ["epss", "EPSS"]] : [["newest", "Newest first"], ["updated", "Recently updated"]]));
    const meta = h("div", { class: "cvx-meta muted small" });
    const list = h("div", { class: "gh-list" }, kit.skeleton(8));
    const more = h("div", { class: "cvx-more" });
    fill(body, ecoRow, bar, meta, list, more);
    let items = [], seq = 0;
    const params = (offset) => {
      const p = new URLSearchParams({ type: tab, offset: String(offset), limit: "50", sort: f.sort || "newest" });
      ["q", "ecosystem", "severity"].forEach((k) => { if (f[k]) p.set(k, f[k]); });
      if (tab === "reviewed") { if (Number(f.cvss_min)) p.set("cvss_min", f.cvss_min); if (f.epss_min && f.epss_min !== "0") p.set("epss_min", f.epss_min); if (f.kev) p.set("kev", "true"); if (f.has_cve) p.set("has_cve", "true"); }
      if (Number(f.days)) p.set("days", String(f.days));
      if (f.withdrawn) p.set("withdrawn", "true");
      if (st.since) p.set("since", String(st.since));
      return p;
    };
    if (mark) kit.cget(`/research/ghsa?${new URLSearchParams({ type: tab, since: String(mark), limit: "1" })}`).then((d) => {
      if (d.total) { newBtn.hidden = false; newBtn.textContent = `🆕 ${kit.num(d.total)} new since your last visit`; }
    }).catch(() => {});
    async function load(append) {
      const my = ++seq;
      if (!append) fill(list, kit.skeleton(8));
      let d;
      try { d = await kit.cget(`/research/ghsa?${params(append ? items.length : 0)}`); } catch (err) { fill(list, h("p", { class: "error", text: err.message })); return; }
      if (my !== seq || !list.isConnected) return;
      items = append ? items.concat(d.items) : d.items;
      fill(meta, `${kit.plural(d.total, tab === "malware" ? "malicious package advisory" : "advisory", tab === "malware" ? "malicious package advisories" : "advisories")}`,
        f.withdrawn ? " (withdrawn included)" : "", " · newest first unless sorted · click one for its page");
      fill(list, items.length ? items.map((a) => row(a, tab, mark, labels, st, kit)) : h("p", { class: "muted gh-empty", text: f.q ? `Nothing matches “${f.q}”.` : "Nothing matches these filters." }));
      fill(more, items.length < d.total ? h("button", { type: "button", class: "btn", text: `Show more (${kit.num(d.total - items.length)} left)`, onclick: () => load(true) }) : null);
    }
    await load(false);
  }

  function row(a, tab, mark, labels, st, kit) {
    const isNew = mark && a.published > mark;
    const open = () => kit.openGhsa(a.id);
    const onPkg = (e, n) => kit.openGhsa(`pkg:${e}:${n}`);
    return h("div", { class: `gh-row${a.withdrawn ? " gh-withdrawn" : ""}${a.cve && a.cve.kev ? " is-kev" : ""}`, role: "button", tabindex: "0", title: `Open ${a.id}`,
      onclick: open, onkeydown: (e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); open(); } } },
      h("div", { class: "gh-row1" },
        tab === "malware" ? h("span", { class: "cvd-pill danger", title: TERM.malware, text: "☣ Malware" }) : sevPill(a.severity),
        h("strong", { class: "gh-summary", text: a.summary || a.id }),
        isNew ? h("span", { class: "cvd-pill gh-new", title: "Published since your last visit", text: "New" }) : null,
        a.withdrawn ? h("span", { class: "cvd-pill", title: TERM.withdrawn, text: `Withdrawn ${fmtDate(a.withdrawn)}` }) : null),
      h("div", { class: "gh-row2 small" },
        h("code", { class: "gh-id", title: TERM.ghsa, text: a.id }),
        cveBits(a, true),
        cvssPill("v3", a.cvss3), cvssPill("v4", a.cvss4),
        h("span", { class: "muted", title: "Published", text: fmtDate(a.published) })),
      a.packages.length ? h("div", { class: "gh-row3" }, a.packages.slice(0, 3).map((p) => pkgLine(p, labels, a.type === "malware" ? null : onPkg, a.type === "malware")),
        a.packages_total > 3 ? h("span", { class: "muted small", text: `+ ${kit.num(a.packages_total - 3)} more` }) : null) : null);
  }

  // ===================================================================== packages
  async function packageList(body, st, kit, facets) {
    const f = st.pkg;
    const labels = facets ? facets.labels : {};
    const input = h("input", { type: "search", class: "cvx-input", value: f.q || "", maxlength: 120, autocomplete: "off", spellcheck: "false",
      placeholder: "Find a package: log4j, lodash, django, spring…", "aria-label": "Find a package" });
    let t = null;
    input.addEventListener("input", () => { f.q = input.value.trim(); clearTimeout(t); t = setTimeout(() => load(false), 300); });
    const sort = h("select", { "aria-label": "Sort" }, [["advisories", "Most advisories"], ["kev", "Most actively exploited (KEV)"], ["unpatched", "Most still unpatched"], ["newest", "Newest advisory"], ["name", "Name"]]
      .map(([v, l]) => h("option", { value: v, text: l, selected: v === (f.sort || "advisories") })));
    sort.addEventListener("change", () => { f.sort = sort.value; kit.save(); load(false); });
    const ecoCounts = facets ? (facets.ecosystems || {}).reviewed || [] : [];
    const ecoRow = h("div", { class: "gh-ecos", role: "group", "aria-label": "Ecosystem" },
      [["", "All ecosystems"], ...ecoCounts.map(([e]) => [e, ecoLabel(labels, e)])].map(([e, l]) => h("button", { type: "button", class: `kw cvx-chip${(f.ecosystem || "") === e ? " active" : ""}`,
        "aria-pressed": String((f.ecosystem || "") === e), title: e ? TERM.ecosystem : "Every ecosystem", text: l,
        onclick: (ev) => { f.ecosystem = e; kit.save(); ecoRow.querySelectorAll("button").forEach((b) => { const on = b === ev.currentTarget; b.classList.toggle("active", on); b.setAttribute("aria-pressed", String(on)); }); load(false); } })));
    const meta = h("div", { class: "cvx-meta muted small" });
    const list = h("div", { class: "gh-pkglist" }, kit.skeleton(8));
    const more = h("div", { class: "cvx-more" });
    fill(body, ecoRow, h("div", { class: "gh-filters" }, h("div", { class: "cvx-search" }, input), sort), meta, list, more);
    let items = [], seq = 0;
    async function load(append) {
      const my = ++seq;
      if (!append) fill(list, kit.skeleton(8));
      const p = new URLSearchParams({ sort: f.sort || "advisories", offset: String(append ? items.length : 0), limit: "50" });
      if (f.ecosystem) p.set("ecosystem", f.ecosystem);
      if (f.q) p.set("q", f.q);
      let d;
      try { d = await kit.cget(`/research/ghsa/packages?${p}`); } catch (err) { fill(list, h("p", { class: "error", text: err.message })); return; }
      if (my !== seq || !list.isConnected) return;
      items = append ? items.concat(d.items) : d.items;
      fill(meta, `${kit.plural(d.total, "package")} with GitHub-reviewed advisories (withdrawn left out) · click one for every advisory and its versions`);
      const head = h("div", { class: "gh-pkgrow gh-pkghead", "aria-hidden": "true" }, h("span", { text: "Package" }), h("span", { class: "n", text: "Advisories" }), h("span", { class: "n", text: "CVEs" }),
        h("span", { class: "n", title: TERM.kev, text: "Actively exploited (KEV)" }), h("span", { class: "n", text: "Critical" }),
        h("span", { class: "n", title: "Advisories with no patched version yet for this package", text: "Unpatched" }), h("span", { class: "n", text: "Newest" }));
      fill(list, items.length ? [head, items.map((r) => h("button", { type: "button", class: "gh-pkgrow", title: `Open ${r.name}`, onclick: () => kit.openGhsa(`pkg:${r.ecosystem}:${r.name}`) },
        h("span", { class: "gh-pkgcell" }, h("span", { class: "cvd-pill gh-eco", title: TERM.ecosystem, text: ecoLabel(labels, r.ecosystem) }), h("strong", { text: r.name })),
        h("span", { class: "n", "data-l": "Advisories", text: kit.num(r.advisories) }), h("span", { class: "n", "data-l": "CVEs", text: kit.num(r.cves) }),
        h("span", { class: `n${r.kev ? " kev-n" : " muted"}`, "data-l": "KEV", text: kit.num(r.kev) }), h("span", { class: `n${r.critical ? "" : " muted"}`, "data-l": "Critical", text: kit.num(r.critical) }),
        h("span", { class: `n${r.unpatched ? " gh-nofix" : " muted"}`, "data-l": "Unpatched", text: kit.num(r.unpatched) }), h("span", { class: "n muted small", "data-l": "Newest", text: fmtDate(r.newest) })))]
        : h("p", { class: "muted gh-empty", text: f.q ? `No package matches “${f.q}”.` : "No packages." }));
      fill(more, items.length < d.total ? h("button", { type: "button", class: "btn", text: `Show more (${kit.num(d.total - items.length)} left)`, onclick: () => load(true) }) : null);
    }
    await load(false);
  }

  async function packagePage(host, st, kit) {
    const rest = st.page.slice(4), i = rest.indexOf(":");
    const eco = rest.slice(0, i), name = rest.slice(i + 1);
    const body = h("div", { class: "gh-page" }, kit.skeleton(3, "rs-skel-head"), kit.skeleton(6));
    fill(host, h("div", { class: "gh-view" }, crumbs(st, kit, name), body, credit()));
    let p;
    try { p = await kit.cget(`/research/ghsa/package?${new URLSearchParams({ ecosystem: eco, name })}`); } catch (err) { fill(body, h("p", { class: "error", text: err.message })); return; }
    if (!body.isConnected) return;
    const s = p.stats;
    const tile = (v, l, cls, hint) => h("div", { class: `srcv-tile${cls ? ` ${cls}` : ""}`, title: hint || "" }, h("strong", { text: kit.num(v) }), h("span", { text: l }));
    fill(body,
      h("div", { class: "cvd-head" }, h("h2", null, h("span", { class: "cvd-pill gh-eco", title: TERM.ecosystem, text: p.ecosystem_label }), " ", h("span", { class: "mono", text: p.name })),
        h("div", { class: "cvd-links" }, link(p.url, "This package on github.com/advisories ↗"))),
      h("div", { class: "srcv-sum rs-tiles" }, tile(s.reviewed, "GitHub-reviewed advisories", "", TERM.reviewed), tile(s.cves, "CVEs"), tile(s.kev, "Actively exploited (KEV)", s.kev ? "bad" : "", TERM.kev),
        tile(s.unpatched, "Not patched yet", s.unpatched ? "warn" : "", "Advisories with no patched version yet for this package"), s.malware ? tile(s.malware, "Malware", "bad", TERM.malware) : null),
      p.cwes.length ? h("section", { class: "cvd-sec" }, h("h4", { title: "GitHub's CWE assignment on these advisories", text: `Weaknesses (CWE) in its advisories (${p.cwes.length})` }),
        h("div", { class: "chips" }, p.cwes.map((c) => h("button", { type: "button", class: "kw cvx-chip", title: "Open the weakness", text: `CWE-${c.id}${c.name ? ` ${c.name}` : ""} · ${kit.num(c.n)}`, onclick: () => kit.openPage("cwe", c.id, `CWE-${c.id}`) })))) : null,
      h("section", { class: "cvd-sec" }, h("h4", { text: `Advisories (${p.advisories.length})` }),
        h("div", { class: "gh-list" }, p.advisories.map((a) => h("div", { class: `gh-row${a.withdrawn ? " gh-withdrawn" : ""}${a.cve && a.cve.kev ? " is-kev" : ""}`, role: "button", tabindex: "0", title: `Open ${a.id}`,
          onclick: () => kit.openGhsa(a.id), onkeydown: (e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); kit.openGhsa(a.id); } } },
          h("div", { class: "gh-row1" }, a.type === "malware" ? h("span", { class: "cvd-pill danger", title: TERM.malware, text: "☣ Malware" }) : sevPill(a.severity), h("strong", { class: "gh-summary", text: a.summary || a.id }),
            a.withdrawn ? h("span", { class: "cvd-pill", title: TERM.withdrawn, text: "Withdrawn" }) : null),
          h("div", { class: "gh-row2 small" }, h("code", { class: "gh-id", title: TERM.ghsa, text: a.id }), cveBits(a, true), cvssPill("v3", a.cvss3), cvssPill("v4", a.cvss4), h("span", { class: "muted", text: fmtDate(a.published) })),
          h("div", { class: "gh-ranges" }, a.ranges.map((g) => h("span", { class: "gh-pkg" },
            h("code", { class: "gh-range", title: TERM.range, text: g.vulnerable_range || "every version" }),
            a.type === "malware" ? h("span", { class: "gh-nofix", title: TERM.malware, text: "→ malicious: remove it" })
              : h("span", { class: g.first_patched ? "gh-fix" : "gh-nofix", title: TERM.patched, text: g.first_patched ? `→ fixed in ${g.first_patched}` : "→ no patched version yet" })))))))));
  }

  function crumbs(st, kit, label) {
    return h("nav", { class: "rs-crumbs", "aria-label": "Where you are" },
      h("button", { type: "button", class: "link-btn", text: "📦 Advisories", title: "Back to the advisory lists", onclick: () => kit.openGhsa(null) }),
      h("span", { class: "muted", "aria-hidden": "true", text: " › " }), h("strong", { "aria-current": "page", text: label }));
  }

  // ===================================================================== an advisory
  async function advisoryPage(host, st, kit) {
    const body = h("div", { class: "gh-page" }, kit.skeleton(3, "rs-skel-head"), kit.skeleton(6));
    fill(host, h("div", { class: "gh-view" }, crumbs(st, kit, st.page), body, credit()));
    let a;
    try { a = await kit.cget(`/research/ghsa/${encodeURIComponent(st.page)}`); } catch (err) { fill(body, h("p", { class: "error", text: err.message })); return; }
    if (!body.isConnected) return;
    const labels = a.ecosystem_labels || {};
    const head = h("div", { class: "cvd-head" },
      h("div", { class: "cvd-badges" }, a.type === "malware" ? h("span", { class: "cvd-pill danger", title: TERM.malware, text: "☣ Malware" }) : [sevPill(a.severity), h("span", { class: "cvd-pill", title: TERM.reviewed, text: "GitHub-reviewed" })],
        h("code", { class: "gh-id", title: TERM.ghsa, text: a.id }), ...(a.aliases || []).map((x) => h("code", { class: "gh-id muted", title: "Another ID for the same advisory", text: x }))),
      h("h2", { text: a.summary || a.id }),
      a.withdrawn ? h("p", { class: "gh-withdrawn-note", title: TERM.withdrawn, text: `Withdrawn by GitHub on ${fmtDate(a.withdrawn)}: GitHub no longer considers this a valid advisory.` }) : null,
      h("p", { class: "muted small" }, `Published ${fmtDate(a.published)}`, a.reviewed ? ` · GitHub-reviewed ${fmtDate(a.reviewed)}` : "", ` · Updated ${fmtDate(a.updated)}`),
      h("div", { class: "cvd-links" }, link(a.url, "View on GitHub ↗"), a.source_repo ? link(a.source_repo, "Source code ↗") : null));
    fill(body, head, h("div", { class: "cvd-grid gh-grid" },
      h("div", { class: "cvd-col" }, cveSection(a, kit), packagesSection(a, labels, kit), descriptionSection(a)),
      h("div", { class: "cvd-col" }, scoresSection(a), weaknessSection(a, kit), refsSection(a))));
  }

  /** The CVE this advisory is about, as the app holds it: KEV, EPSS, scores, NVD's weaknesses, and other advisories. */
  function cveSection(a, kit) {
    if (a.type === "malware") return null;
    const c = a.cve;
    const sec = (...b) => h("section", { class: "cvd-sec gh-cvesec" }, h("h4", { text: "The CVE it is about" }), b);
    if (!c) return sec(h("p", { class: "muted small", text: "GitHub gives no CVE ID for this advisory." }));
    const open = h("button", { type: "button", class: "btn small", text: c.stored ? `Open ${c.id}'s details` : `${c.id} on cve.org ↗`,
      onclick: () => { if (c.stored && FW.explorer) FW.explorer.openCveDrawer(c.id); else window.open(`https://www.cve.org/CVERecord?id=${encodeURIComponent(c.id)}`, "_blank", "noopener"); } });
    if (!c.stored) return sec(h("p", null, h("strong", { class: "mono", text: c.id }), h("span", { class: "muted small", text: " · not in the app's CVE data yet (it arrives with the next CVE List read)." })), open);
    return sec(
      h("div", { class: "gh-cvehead" }, h("strong", { class: "mono gh-cveid", text: c.id }),
        c.kev ? kevPill(c.ransomware) : h("span", { class: "cvd-pill", title: TERM.kev, text: "Not in KEV" }),
        cvssPill("v3", c.cvss3, "The CVE's (NVD, else the CNA's)"), cvssPill("v4", c.cvss4, "The CVE's (NVD, else the CNA's)")),
      h("dl", { class: "cvd-facts" },
        h("dt", { title: TERM.epss, text: "EPSS" }), h("dd", null, c.epss !== null && c.epss !== undefined ? [h("strong", { text: pct(c.epss) }), ` chance of exploitation in the next 30 days${c.epss_pct !== null && c.epss_pct !== undefined ? ` · higher than ${pct(c.epss_pct)} of CVEs` : ""}`] : h("span", { class: "muted", text: "No score" })),
        c.kev ? [h("dt", { text: "Added to KEV" }), h("dd", { text: fmtDate(c.kev_added) })] : null,
        c.exploitation ? [h("dt", { title: "CISA's SSVC exploitation status", text: "SSVC exploitation" }), h("dd", { text: c.exploitation })] : null,
        h("dt", { text: "Published" }), h("dd", { text: fmtDate(c.published) })),
      c.title || c.description ? h("p", { class: "cvd-desc small", text: c.title || c.description }) : null,
      (c.cwes || []).length ? h("div", { class: "chips" }, h("span", { class: "muted small", title: "The weaknesses on the CVE record (NVD / the publisher)", text: "Its weaknesses: " }),
        c.cwes.map((w) => h("button", { type: "button", class: "kw cvx-chip", title: "Open the weakness: attack patterns, techniques, other CVEs", text: `CWE-${w.id}${w.name ? ` ${w.name}` : ""}`, onclick: () => kit.openPage("cwe", w.id, `CWE-${w.id}`) }))) : null,
      open,
      (c.others || []).length ? h("div", { class: "gh-others" }, h("span", { class: "muted small", text: `Other GitHub advisories for ${c.id}:` }),
        c.others.map((o) => h("button", { type: "button", class: "link-btn small", title: o.summary, text: `${o.id} ${o.summary || ""}`.trim(), onclick: () => kit.openGhsa(o.id) }))) : null);
  }

  function packagesSection(a, labels, kit) {
    return h("section", { class: "cvd-sec" }, h("h4", { title: a.type === "malware" ? TERM.malware : "The packages and versions the advisory covers", text: a.type === "malware" ? "The malicious package" : `Affected packages (${a.packages.length})` }),
      a.packages.length ? h("div", { class: "rs-dtable-wrap" }, h("table", { class: "data gh-pkgtable" },
        h("thead", null, h("tr", null, h("th", null, term("Ecosystem", TERM.ecosystem)), h("th", { text: "Package" }), h("th", null, term("Affected versions", TERM.range)), h("th", null, term("Patched versions", TERM.patched)))),
        h("tbody", null, a.packages.map((p) => h("tr", null,
          h("td", null, h("span", { class: "cvd-pill gh-eco", text: ecoLabel(labels, p.ecosystem) })),
          h("td", null, h("button", { type: "button", class: "link-btn mono", title: "Open the package: all its advisories", text: p.name, onclick: () => kit.openGhsa(`pkg:${p.ecosystem}:${p.name}`) })),
          h("td", null, h("code", { class: "gh-range", text: p.vulnerable_range || (a.type === "malware" ? "every version" : "—") })),
          h("td", { class: p.first_patched ? "gh-fix" : "gh-nofix", text: p.first_patched || (a.type === "malware" ? "none: remove the package" : "No patched version yet") }))))))
        : h("p", { class: "muted small", text: "GitHub lists no package." }));
  }

  function scoresSection(a) {
    if (a.type === "malware") return null;
    const line = (v, score, vector) => (score === null || score === undefined ? null
      : h("div", { class: "gh-score" }, cvssPill(v, score), vector ? h("code", { class: "gh-vector", title: "CVSS vector: the metrics behind the score", text: vector }) : null));
    return h("section", { class: "cvd-sec" }, h("h4", { title: TERM.severity, text: "Severity (GitHub's)" }),
      h("p", null, sevPill(a.severity)), line("v3", a.cvss3, a.cvss3_vector), line("v4", a.cvss4, a.cvss4_vector),
      a.cvss3 === null && a.cvss4 === null ? h("p", { class: "muted small", text: "GitHub gives no CVSS score." }) : null);
  }

  function weaknessSection(a, kit) {
    if (a.type === "malware") return null;
    const nvd = new Set(((a.cve && a.cve.cwes) || []).map((w) => w.id));
    const differs = a.cwes.length && nvd.size && a.cwes.some((w) => !nvd.has(w.id));
    return h("section", { class: "cvd-sec" }, h("h4", { title: "GitHub's own CWE assignment for this advisory (it can differ from the CVE record's)", text: `Weaknesses (${a.cwes.length})` }),
      a.cwes.length ? h("div", { class: "chips" }, a.cwes.map((w) => h("button", { type: "button", class: "kw cvx-chip", title: "Open the weakness", text: `CWE-${w.id}${w.name ? ` ${w.name}` : ""}`, onclick: () => kit.openPage("cwe", w.id, `CWE-${w.id}`) })))
        : h("p", { class: "muted small", text: "None given." }),
      differs ? h("p", { class: "muted small", text: "GitHub's weaknesses differ from the CVE record's (shown under the CVE)." }) : null);
  }

  function refsSection(a) {
    const refs = (a.refs || []).map((u) => link(u, u.replace(/^https:\/\//, ""), "gh-ref")).filter((x) => x.tagName === "A");
    return h("section", { class: "cvd-sec" }, h("h4", { text: `References (${refs.length})` }), refs.length ? h("div", { class: "gh-refs" }, refs) : h("p", { class: "muted small", text: "None." }),
      (a.credits || []).length ? [h("h4", { class: "gh-subh", text: "Credits" }), h("div", { class: "chips" }, a.credits.map((c) => h("span", { class: "kw", title: c.type ? `GitHub's credit type: ${c.type}` : "", text: `${c.login}${c.type ? ` · ${c.type.replace(/_/g, " ")}` : ""}` })))] : null);
  }

  /** GitHub's markdown description as plain text blocks: paragraphs, ``` code boxes, headings and lists. Never HTML. */
  function descriptionSection(a) {
    const text = (a.description || "").trim();
    if (!text) return null;
    const out = [];
    const lines = text.replace(/\r\n?/g, "\n").split("\n");
    let para = [], list = null, code = null;
    const flushPara = () => { if (para.length) { out.push(h("p", { class: "rs-dtext", text: para.join(" ").replace(/\*\*|__|`/g, "") })); para = []; } };
    const flushList = () => { if (list) { out.push(h("ul", { class: "rs-dlist" }, list.map((x) => h("li", { text: x.replace(/\*\*|__|`/g, "") })))); list = null; } };
    for (const line of lines) {
      if (code !== null) {
        if (/^\s*```/.test(line)) { out.push(h("div", { class: "rs-codebox" }, h("pre", null, h("code", { text: code.join("\n") })))); code = null; } else code.push(line);
        continue;
      }
      if (/^\s*```/.test(line)) { flushPara(); flushList(); code = []; continue; }
      const hd = /^\s{0,3}#{1,6}\s+(.*)$/.exec(line);
      if (hd) { flushPara(); flushList(); out.push(h("h5", { class: "gh-desch", text: hd[1].replace(/\*\*|__|`/g, "") })); continue; }
      const li = /^\s*(?:[-*+]|\d+[.)])\s+(.*)$/.exec(line);
      if (li) { flushPara(); (list = list || []).push(li[1]); continue; }
      if (!line.trim()) { flushPara(); flushList(); continue; }
      if (list) flushList();
      para.push(line.trim());
    }
    if (code !== null) out.push(h("div", { class: "rs-codebox" }, h("pre", null, h("code", { text: code.join("\n") }))));
    flushPara(); flushList();
    return h("section", { class: "cvd-sec gh-desc" }, h("h4", { text: "Description" }), out);
  }

  /** The GitHub advisories section of a CVE's details (explorer.js): each advisory with its packages and fixed versions. */
  function forCve(list, open) {
    if (list === undefined) return null;  // an older server
    const items = list || [];
    if (!items.length) return null;
    return h("section", { class: "cvd-sec gh-forcve" }, h("h4", { title: `${TERM.reviewed}. Data: ${CREDIT}`, text: `GitHub advisories (${items.length})` }),
      items.map((a) => h("div", { class: `gh-cverow${a.withdrawn ? " gh-withdrawn" : ""}` },
        h("div", { class: "gh-row1" }, sevPill(a.severity),
          h("button", { type: "button", class: "link-btn mono", title: "Open the advisory: packages, versions, references", text: a.id, onclick: () => open(a.id) }),
          h("span", { class: "gh-summary small", text: a.summary }), a.withdrawn ? h("span", { class: "cvd-pill", title: TERM.withdrawn, text: "Withdrawn" }) : null),
        a.packages.length ? h("div", { class: "gh-row3" }, a.packages.slice(0, 6).map((p) => pkgLine(p, null, null)),
          a.packages.length > 6 ? h("span", { class: "muted small", text: `+ ${a.packages.length - 6} more` }) : null) : null)),
      h("p", { class: "muted small", text: `From the ${CREDIT}.` }));
  }

  FW.ghsa = { render, forCve, TERM };
})();
