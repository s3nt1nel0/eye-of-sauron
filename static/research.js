/* 🔬 Research tab: search and pivot between CVEs, weaknesses (CWE), attack patterns (CAPEC), ATT&CK techniques,
 * threat actors and vendors, with KEV and EPSS on every row (asked 2026-12-08). Served by /api/v1/research/*.
 * Sub-views: 🧭 Pivot (static/research.js), 🔎 CVEs (static/explorer.js), 🎭 Actors (static/actors.js),
 * ▦ ATT&CK (static/explorer.js). Text goes in only through h(); outside links only through safeUrl. */
(function () {
  "use strict";
  const FW = window.FW;
  if (!FW) return;
  const { h, fill, api, guarded, safeUrl, store } = FW;
  const num = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString());
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : (many || one + "s")}`;
  const fmtDate = (ts) => (ts ? FW.fmtDate(ts) : "—");
  const pct = (v) => (v === null || v === undefined ? "—" : `${(Number(v) * 100).toFixed(Number(v) >= 0.1 ? 0 : 1)}%`);
  const link = (url, text, cls) => { const u = safeUrl(url); return u ? h("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: cls, text }) : h("span", { text }); };
  const sevBadge = (sev, score) => (FW.cve ? FW.cve.sevBadge(sev, score) : h("span", { text: `${sev || ""} ${score ?? ""}` }));
  const KEV_HINT = "Actively exploited: in CISA's Known Exploited Vulnerabilities (KEV) catalog";
  const CVSS_HINT = (v) => `Average CVSS v${v} base score of its CVEs that have one (NVD's score, else the CNA's, else an ADP's)`;
  const cvssBand = (v) => (v >= 9 ? "crit" : v >= 7 ? "high" : v >= 4 ? "med" : v > 0 ? "low" : "none");
  /** One CVE's CVSS v3 and v4 scores as two small badges (an older server sends one preferred score). */
  const cvssBadges = (c) => (c.cvss3 === undefined ? (c.severity || c.score ? sevBadge(c.severity, c.score) : null)
    : [["v3", c.cvss3, c.cvss3_sev], ["v4", c.cvss4, c.cvss4_sev]].map(([v, sc, sev]) => (sc === null || sc === undefined
      ? h("span", { class: "cvd-pill rs-cvsspill none", title: `No CVSS ${v} score`, text: `CVSS ${v} —` })
      : h("span", { class: `cvd-pill rs-cvsspill ${cvssBand(sc)}`, title: `CVSS ${v} base score${sev ? ` · ${sev[0]}${sev.slice(1).toLowerCase()}` : ""}`, text: `CVSS ${v} ${Number(sc).toFixed(1)}` }))));
  const kevPill = (ransom) => h("span", { class: "cvd-pill danger", title: KEV_HINT, text: ransom ? "Actively exploited (KEV) · ransomware" : "Actively exploited (KEV)" });
  const pending = (what) => h("p", { class: "muted small xv-pending", text: `No data yet: ${what}` });

  const VIEWS = [["pivot", "🧭 Pivot", "Weaknesses (CWE), Attack Patterns (CAPEC), ATT&CK Techniques and vendors side by side: their CVEs, KEV and EPSS; click one to follow the links"],
    ["cves", "🔎 CVEs", "CVE explorer: search every stored CVE Record by ID, vendor or product, filter, and open its details"],
    ["actors", "🎭 Actors", "Threat actors: every tracked group with its activity, ATT&CK Techniques, malware, targets and CVEs"],
    ["matrix", "▦ ATT&CK", "MITRE ATT&CK Enterprise / ICS / Mobile and ATLAS matrices"],
    ["d3fend", "🛡 D3FEND", "MITRE D3FEND: Defensive Tactics and Techniques, the ATT&CK (Enterprise, ICS), SPARTA… techniques each one counters, and what that reaches here (CVEs, actors)"],
    ["ghsa", "📦 Advisories", "GitHub Advisory Database: GitHub-reviewed advisories and malicious packages, newest first, with their packages, versions and CVEs (KEV, EPSS)"]];
  const GH_F0 = { q: "", ecosystem: "", severity: "", cvss_min: "0", epss_min: "0", kev: false, has_cve: false, withdrawn: false, days: "0", sort: "newest" };
  const GH_PAGE = /^(?:GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|pkg:[a-z]{2,10}:[^\x00-\x1f]{1,300})$/;
  // Each source's own terms (CWE "Weaknesses", CAPEC "Attack Patterns", ATT&CK "Techniques"); plain words go in hints.
  const KINDS = [["cwe", "Weaknesses (CWE)"], ["capec", "Attack Patterns (CAPEC)"], ["technique", "ATT&CK"], ["vendor", "Vendors"]];
  const KIND_NOUN = { cwe: "weakness", capec: "attack pattern", technique: "technique", vendor: "vendor" };
  const EPSS = [["0", "Any EPSS"], ["0.01", "EPSS ≥ 1%"], ["0.1", "EPSS ≥ 10%"], ["0.5", "EPSS ≥ 50%"]];
  const ENVS = [["", "Any environment"], ["it", "IT"], ["ot", "OT / ICS"], ["iot", "IoT"], ["cloud", "Cloud"]];
  const DAYS = [[0, "Published any time"], [30, "Published, last 30 days"], [90, "Published, last 90 days"], [365, "Published, last year"]];
  const SORTS = [["kev", "Most in KEV"], ["epss", "Most with EPSS ≥ 10%"], ["cves", "Most CVEs"], ["name", "Name A–Z"]];
  const CVE_SORTS = [["risk", "KEV first, then EPSS"], ["epss", "Highest EPSS"], ["score", "Highest CVSS"], ["newest", "Newest"]];

  // Catalogue filters, each source's own field names and values (CWE / CAPEC sites).
  const CAT0 = { all: false, abstraction: "", status: "", nvd: false, likelihood: "", severity: "", view: "", category: 0, mechanism: 0, domain: 0 };
  const CATEGORISED = ["699", "1194", "1400"];  // CWE views made of categories
  const ABSTRACTIONS = { cwe: ["Pillar", "Class", "Base", "Variant", "Compound"], capec: ["Meta", "Standard", "Detailed"] };
  const ABS_HINT = { cwe: "CWE Abstraction: Pillar (most general) → Class → Base → Variant (most specific); Compound = a Chain or Composite",
    capec: "CAPEC Abstraction: Meta (most general) → Standard → Detailed (most specific)" };
  const STATUSES = ["Stable", "Usable", "Draft", "Incomplete", "Deprecated", "Obsolete"];
  const GONE = ["Deprecated", "Obsolete"];  // still listed (MITRE's views count them), with a grey tag
  const GONE_HINT = (st) => `MITRE marked this entry ${st}: it is kept so old references still work, but should not be used for new mappings. Its page says what to use instead.`;
  const LEVELS = ["Very High", "High", "Medium", "Low", "Very Low"];
  const TREE_SORTS = [["kev", "Most in KEV"], ["cves", "Most CVEs"], ["id", "ID"], ["name", "Name A–Z"]];
  const saved = store.get("fw-research", {});
  const rs = {
    view: VIEWS.some(([k]) => k === saved.view) ? saved.view : "pivot",
    kind: KINDS.some(([k]) => k === saved.kind) ? saved.kind : "cwe",
    f: Object.assign({ kev: false, epss_min: "0", env: "", days: 0 }, saved.f || {}),
    sort: SORTS.some(([k]) => k === saved.sort) ? saved.sort : "kev",
    cveSort: "risk", q: "", items: [], total: 0, data: {}, page: null, trail: [], seq: 0, visible: false, host: null,
    mode: Object.assign({ cwe: "list", capec: "list" }, saved.mode || {}),  // List | Tree per catalogue
    cat: { cwe: Object.assign({}, CAT0, (saved.cat || {}).cwe || {}), capec: Object.assign({}, CAT0, (saved.cat || {}).capec || {}) },
    treeSort: TREE_SORTS.some(([k]) => k === saved.treeSort) ? saved.treeSort : "kev", open: { cwe: new Set(), capec: new Set() },
    catalog: null,  // does this server have the catalogue filters and the tree? (known after the first pivot answer)
    meta: { cwe: null, capec: null }, metaSig: "",  // CWE views / categories and CAPEC categories, from the pivot answer
    pageTab: saved.pageTab === "details" ? "details" : "links",  // a weakness / attack pattern page: CVEs and links | details
    d3: Object.assign({ framework: "enterprise", colour: "counters", subs: true }, saved.d3 || {}, { page: null, group: "", groupName: "" }),
    d3ok: false,  // the server has D3FEND data
    gh: { tab: ["reviewed", "malware", "packages"].includes((saved.gh || {}).tab) ? saved.gh.tab : "reviewed", page: null, since: 0,
      f: { reviewed: Object.assign({}, GH_F0, ((saved.gh || {}).f || {}).reviewed || {}, { q: "" }), malware: Object.assign({}, GH_F0, ((saved.gh || {}).f || {}).malware || {}, { q: "" }) },
      pkg: Object.assign({ ecosystem: "", sort: "advisories" }, (saved.gh || {}).pkg || {}, { q: "" }) },
    ghok: false,  // the server has GitHub Advisory Database data
    treeView: "",
  };
  rs.f.kev = false;  // the "In CISA KEV" button is gone: click a KEV count instead (a page then lists only its KEV CVEs)
  rs.pageKev = false;
  if (rs.cat.cwe.nvd && !rs.cat.cwe.view) { rs.cat.cwe.view = "1003"; rs.cat.cwe.nvd = false; }  // the old "In CWE-1003" toggle
  const save = () => store.set("fw-research", { view: rs.view, kind: rs.kind, f: rs.f, sort: rs.sort, mode: rs.mode, cat: rs.cat, treeSort: rs.treeSort,
    pageTab: rs.pageTab, d3: { framework: rs.d3.framework, colour: rs.d3.colour === "group" ? "counters" : rs.d3.colour, subs: rs.d3.subs },
    gh: { tab: rs.gh.tab, f: rs.gh.f, pkg: { ecosystem: rs.gh.pkg.ecosystem, sort: rs.gh.pkg.sort } } });
  const isCat = (k) => k === "cwe" || k === "capec";
  const treeOn = () => isCat(rs.kind) && rs.mode[rs.kind] === "tree" && rs.catalog !== false;
  const root = () => document.querySelector("#researchView");

  // ===================================================================== speed: response cache, prefetch, skeletons
  // GET answers are kept 3 minutes per URL, so Back, the breadcrumbs and a second visit show at once (the server keeps
  // its own index fresh; filters are part of the URL). Hovering a row for a moment fetches its page ahead of the click.
  const CACHE_MS = 180000, CACHE_MAX = 120;
  const cache = new Map();
  function cget(path) {
    const hit = cache.get(path);
    if (hit && Date.now() - hit.t < CACHE_MS) return hit.p;
    const p = api("GET", path);
    cache.set(path, { t: Date.now(), p });
    p.catch(() => cache.delete(path));
    while (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value);
    return p;
  }
  const pageUrl = (kind, id) => `/research/${kind}/${encodeURIComponent(id)}?${fq()}`;
  const cvesUrl = (kind, id, sort, offset) => { const p = fq(); if (rs.pageKev) p.set("kev", "true"); p.set("sort", sort); p.set("offset", String(offset)); p.set("limit", "50"); return `/research/${kind}/${encodeURIComponent(id)}/cves?${p}`; };
  /** Fetch a page (and its first CVEs) ahead of a click, after a short hover with a mouse. */
  function prefetchOn(el, kind, id) {
    let t = null;
    el.addEventListener("pointerenter", (e) => {
      if (e.pointerType !== "mouse") return;
      t = setTimeout(() => { if (kind !== "vendor") cget(pageUrl(kind, id)).catch(() => {}); cget(cvesUrl(kind, id, rs.cveSort, 0)).catch(() => {}); }, 150);
    });
    el.addEventListener("pointerleave", () => clearTimeout(t));
    return el;
  }
  /** Grey placeholder rows while a list loads (the frame is drawn at once). */
  const skeleton = (n, cls) => h("div", { class: `rs-skel ${cls || ""}`, role: "status", "aria-label": "Loading" },
    Array.from({ length: n }, (_, i) => h("div", { class: "rs-skel-row" }, h("span", { style: { "--w": `${55 + ((i * 37) % 35)}%` } }), h("span"), h("span"))));

  // ===================================================================== back navigation: hash routes + browser history
  // #research/cwe (a Pivot list), #research/cwe/79 (a page), #research/actors/123, #research/cves/CVE-2024-3400, #research/matrix.
  // Every move inside Research adds a browser history entry, so the browser's Back (and the ← Back button) retrace it.
  const KIND_IDS = { cwe: /^\d{1,5}$/, capec: /^\d{1,5}$/, technique: /^(?:AML\.)?T\d{4}(?:\.\d{3})?$/, vendor: /^[a-z0-9]{1,80}$/ };
  const D3KEY = /^(?:D3-[A-Z0-9]{1,16}|[A-Za-z][A-Za-z0-9_-]{0,79})$/;  // a Defensive Technique: D3FEND ID (D3-FH) or its d3f: name
  const sub = { actor: null, cve: null };  // detail pages drawn by actors.js / explorer.js
  let applying = false, linkTo = null, booted = false, firstShow = true, otherMode = "reader";
  const defaultLabel = (kind, id) => (kind === "cwe" ? `CWE-${id}` : kind === "capec" ? `CAPEC-${id}` : String(id));

  function parseHash(hash) {
    const m = /^#research(?:\/([^/]*))?(?:\/([^/]*))?$/.exec(hash || "");
    if (!m) return null;
    const a = decodeURIComponent(m[1] || "");
    let b = decodeURIComponent(m[2] || "");
    if (a === "cwe" || a === "capec") b = b.replace(/^(CWE|CAPEC)-/i, "");  // #research/cwe/CWE-79 works like #research/cwe/79
    if (!a) return { view: "pivot" };
    if (KINDS.some(([k]) => k === a)) {
      if (b === "tree" && isCat(a)) return { view: "pivot", kind: a, mode: "tree" };
      if (b === "list" && isCat(a)) return { view: "pivot", kind: a, mode: "list" };
      return b && KIND_IDS[a].test(b) ? { view: "pivot", kind: a, id: a === "technique" ? b.toUpperCase() : b } : { view: "pivot", kind: a };
    }
    if (a === "actors") return { view: "actors", actor: /^\d{1,9}$/.test(b) ? Number(b) : null };
    if (a === "cves") return { view: "cves", cve: /^CVE-\d{4}-\d{4,7}$/i.test(b) ? b.toUpperCase() : null };
    if (a === "matrix" || a === "pivot") return { view: a };
    if (a === "d3fend") return { view: "d3fend", d3: D3KEY.test(b) ? b : null };
    if (a === "advisories") {
      if (/^ghsa-/i.test(b)) b = `GHSA${b.slice(4).toLowerCase()}`;
      return { view: "ghsa", gh: ["reviewed", "malware", "packages"].includes(b) || GH_PAGE.test(b) ? b : "" };
    }
    return { view: "pivot" };
  }

  function currentHash() {
    if (rs.view === "pivot") return rs.page ? `#research/${rs.page.kind}/${encodeURIComponent(rs.page.id)}` : `#research/${rs.kind}${treeOn() ? "/tree" : ""}`;
    if (rs.view === "actors") { const id = FW.actors && FW.actors.current ? FW.actors.current() : sub.actor; return id ? `#research/actors/${id}` : "#research/actors"; }
    if (rs.view === "cves") return sub.cve ? `#research/cves/${sub.cve}` : "#research/cves";
    if (rs.view === "d3fend") return rs.d3.page ? `#research/d3fend/${encodeURIComponent(rs.d3.page)}` : "#research/d3fend";
    if (rs.view === "ghsa") return rs.gh.page ? `#research/advisories/${encodeURIComponent(rs.gh.page)}` : `#research/advisories${rs.gh.tab !== "reviewed" ? `/${rs.gh.tab}` : ""}`;
    return `#research/${rs.view}`;
  }
  let lastDepth = -1;  // depth of the last Research entry seen (for entries made outside sync(), e.g. a typed hash)
  const depth = () => { const d = history.state && history.state.rs ? history.state.rs.depth || 0 : -1; if (d >= 0) lastDepth = d; return d; };

  /** Record where Research is now: a new history entry (push) or the same one updated (replace). */
  function sync(mode) {
    if (applying || !rs.visible) return;
    const hash = currentHash();
    const state = { rs: { depth: 0, trail: rs.trail.slice() } };
    if (mode !== "replace" && location.hash !== hash) {
      state.rs.depth = depth() >= 0 ? depth() + 1 : 0;
      history.pushState(state, "", hash);
    } else {
      state.rs.depth = Math.max(0, depth());
      history.replaceState(state, "", hash);
    }
    drawBack();
  }

  /** Show the place a history entry (or a pasted link) points to, without adding an entry. */
  function apply(route, trail) {
    applying = true;
    try {
      rs.view = route.view;
      if (route.view === "pivot") {
        if (route.kind) rs.kind = route.kind;
        if (route.mode && isCat(route.kind)) rs.mode[route.kind] = route.mode;
        else if (route.kind && isCat(route.kind) && route.id === undefined) rs.mode[route.kind] = "list";
        if (route.id !== undefined && route.kind) {
          rs.page = { kind: route.kind, id: route.kind === "cwe" || route.kind === "capec" ? Number(route.id) : route.id };
          rs.trail = trail && trail.length ? trail.slice(-8) : [{ kind: route.kind, id: rs.page.id, label: defaultLabel(route.kind, route.id) }];
        } else { rs.page = null; rs.trail = []; }
        save();
        render();
      } else if (route.view === "actors") {
        sub.actor = route.actor || null;
        if (FW.actors && FW.actors.setDetail) FW.actors.setDetail(sub.actor);
        save();
        render();
      } else if (route.view === "cves") {
        sub.cve = route.cve || null;
        save();
        if (FW.explorer && sub.cve) FW.explorer.openCve(sub.cve); else if (FW.explorer) FW.explorer.goCves({}); else render();
      } else if (route.view === "d3fend") {
        rs.d3.page = route.d3 || null;
        save();
        render();
      } else if (route.view === "ghsa") {
        if (["reviewed", "malware", "packages"].includes(route.gh)) { rs.gh.tab = route.gh; rs.gh.page = null; } else rs.gh.page = route.gh || null;
        save();
        render();
      } else { save(); render(); }
    } finally { applying = false; }
    drawBack();
  }

  window.addEventListener("popstate", (e) => {
    const route = parseHash(location.hash);
    if (!route) {  // back past Research's first entry: return to the tab it was opened from
      if (rs.visible && ok) FW.setMode(otherMode || "reader");
      return;
    }
    if (!ok) return;
    const trail = e.state && e.state.rs ? e.state.rs.trail : null;
    if (!(e.state && e.state.rs)) history.replaceState({ rs: { depth: lastDepth + 1, trail: [] } }, "", location.hash);  // a hash typed in the address bar
    if (FW.currentMode() !== "research") { linkTo = { route, trail }; FW.setMode("research"); return; }
    apply(route, trail);
  });

  /** ← Back: the previous Research entry when there is one, else one level up (page → list, actor → directory). */
  function back() {
    if (!rs.visible || FW.currentMode() !== "research") return false;  // 📊 Dashboards keeps its own Back behaviour
    if (rs.view === "cves" && !/^#research\/cves\/CVE-/.test(location.hash)) return false;  // a CVE opened without its own entry: the list's Back
    if (depth() > 0) { history.back(); return true; }
    return false;
  }
  function goUp() {
    if (back()) return;
    if (rs.view === "pivot" && rs.page) { rs.page = null; rs.trail = []; render(); sync("replace"); return; }
    if (rs.view === "actors" && FW.actors && FW.actors.current && FW.actors.current()) { FW.actors.setDetail(null); sub.actor = null; render(); sync("replace"); return; }
    if (rs.view === "cves" && sub.cve && FW.explorer) { sub.cve = null; FW.explorer.goCves({}); sync("replace"); return; }
    if (rs.view === "d3fend" && rs.d3.page) { rs.d3.page = null; render(); sync("replace"); }
    if (rs.view === "ghsa" && rs.gh.page) { rs.gh.page = null; render(); sync("replace"); }
  }
  function canGoBack() {
    return depth() > 0 || (rs.view === "pivot" && Boolean(rs.page)) || (rs.view === "actors" && Boolean(FW.actors && FW.actors.current && FW.actors.current()))
      || (rs.view === "cves" && Boolean(sub.cve)) || (rs.view === "d3fend" && Boolean(rs.d3.page)) || (rs.view === "ghsa" && Boolean(rs.gh.page));
  }
  function drawBack() {
    const b = root() && root().querySelector(".rs-back");
    if (b) b.hidden = !canGoBack();
  }
  /** Called by actors.js / explorer.js when they open or close a detail page inside Research. */
  function track(kind, id) {
    if (!rs.visible || FW.currentMode() !== "research") return;  // only inside 🔬 Research
    if (kind === "actor") sub.actor = id || null;
    if (kind === "cve") sub.cve = id || null;
    sync(id ? "push" : "replace");
  }
  const fq = () => {
    const p = new URLSearchParams();
    if (rs.f.kev) p.set("kev", "true");
    if (rs.f.epss_min !== "0") p.set("epss_min", rs.f.epss_min);
    if (rs.f.env) p.set("env", rs.f.env);
    if (rs.f.days) p.set("days", String(rs.f.days));
    return p;
  };

  // ===================================================================== shell
  function render() {
    const view = root();
    if (!view) return;
    const tabs = h("div", { class: "dash-views rs-views", role: "tablist", "aria-label": "Research views" },
      VIEWS.filter(([k]) => (k !== "d3fend" || rs.d3ok) && (k !== "ghsa" || rs.ghok)).map(([k, label, title]) => h("button", { type: "button", role: "tab", class: rs.view === k ? "active" : "", "aria-selected": String(rs.view === k), title, text: label,
        onclick: () => { if (k === "pivot" && rs.view === "pivot") { rs.page = null; rs.trail = []; } if (k === "d3fend" && rs.view === "d3fend") rs.d3.page = null; if (k === "ghsa") rs.gh.page = null; rs.view = k; save(); render(); sync(); } })));
    const backBtn = h("button", { type: "button", class: "btn small rs-back", hidden: true, title: "Back to the previous page (the browser's Back button works too)",
      "aria-label": "Back", text: "← Back", onclick: goUp });
    const host = h("div", { class: "dash-viewhost rs-host" });
    fill(view, h("div", { class: "dash-header rs-header" }, backBtn, tabs), host);
    rs.host = host;
    const active = tabs.querySelector(".active");  // narrow screens scroll the tabs: keep the current one in sight
    if (active) requestAnimationFrame(() => {  // after layout: the view may only just have been shown
      if (tabs.scrollWidth <= tabs.clientWidth) return;
      const left = active.getBoundingClientRect().left - tabs.getBoundingClientRect().left + tabs.scrollLeft;
      tabs.scrollLeft = Math.max(0, left - tabs.clientWidth / 2 + active.offsetWidth / 2);
    });
    if (rs.view === "pivot") { if (rs.page) renderPage(host); else renderPivot(host); drawBack(); return; }
    if (rs.view === "d3fend") {
      if (FW.d3fend && rs.d3ok) FW.d3fend.render(host, rs.d3, kit()); else fill(host, pending("MITRE D3FEND comes with the next update."));
      drawBack();
      return;
    }
    if (rs.view === "ghsa") {
      if (FW.ghsa && rs.ghok) FW.ghsa.render(host, rs.gh, kit()); else fill(host, pending("the GitHub Advisory Database comes with the next update."));
      drawBack();
      return;
    }
    if (FW.explorer) FW.explorer.render(rs.view, host);
    drawBack();
  }

  function filterBar(onChange) {
    const sel = (label, options, value, set) => {
      const s = h("select", { "aria-label": label }, options.map(([v, l]) => h("option", { value: v, text: l, selected: String(v) === String(value) })));
      s.addEventListener("change", () => { set(s.value); save(); onChange(); });
      return s;
    };
    const envOk = rs.data.env !== false;
    return h("div", { class: "rs-filters" },
      sel("EPSS", EPSS, rs.f.epss_min, (v) => { rs.f.epss_min = v; }),
      Object.assign(sel("Environment", ENVS, rs.f.env, (v) => { rs.f.env = v; }), envOk ? {} : { disabled: true, title: "No data yet: environment scores" }),
      sel("Published", DAYS, rs.f.days, (v) => { rs.f.days = Number(v); }));
  }

  // ===================================================================== pivot
  /** Pivot's four lists as real tabs: Weaknesses (CWE) · Attack Patterns (CAPEC) · ATT&CK · Vendors. */
  function kindTabs(host) {
    return h("div", { class: "rs-kindtabs", role: "tablist", "aria-label": "What to list" }, KINDS.map(([k, l]) => h("button", { type: "button", role: "tab",
      class: k === rs.kind ? "active" : "", "aria-selected": String(k === rs.kind), text: l,
      onclick: () => { if (k === rs.kind) return; rs.kind = k; rs.q = ""; save(); renderPivot(host); sync(); } })));
  }
  /** List | Tree for the CWE and CAPEC catalogues (the tree follows their ChildOf hierarchy). */
  function modeSwitch(host) {
    if (!isCat(rs.kind) || rs.catalog === false) return null;
    const btn = (m, label, title) => h("button", { type: "button", class: `btn small${rs.mode[rs.kind] === m ? " primary" : ""}`, "aria-pressed": String(rs.mode[rs.kind] === m), title, text: label,
      onclick: () => { if (rs.mode[rs.kind] === m) return; rs.mode[rs.kind] = m; save(); renderPivot(host); sync(); } });
    return h("div", { class: "seg rs-mode", role: "group", "aria-label": "Show as" },
      btn("list", "☰ List", "Every entry in one list: search, filter and sort"),
      btn("tree", "🌳 Tree", rs.kind === "cwe" ? `${rs.treeView || "CWE-1000"}: Pillar → Class → Base → Variant, following ChildOf` : "CAPEC's ChildOf hierarchy: Meta → Standard → Detailed"));
  }
  /** The catalogue's own fields as filters (CWE / CAPEC sites' names and values). */
  function catalogBar(onChange) {
    if (!isCat(rs.kind) || !rs.catalog) return null;
    const c = rs.cat[rs.kind], kind = rs.kind;
    const sel = (label, title, options, key) => {
      const s = h("select", { "aria-label": label, title }, options.map(([v, l]) => h("option", { value: v, text: l, selected: String(v) === String(c[key]) })));
      s.addEventListener("change", () => { c[key] = s.value; save(); onChange(); });
      return s;
    };
    const toggle = (label, title, key) => h("button", { type: "button", class: `chip-toggle${c[key] ? " on" : ""}`, "aria-pressed": String(Boolean(c[key])), title, text: label,
      onclick: () => { c[key] = !c[key]; save(); onChange(); } });
    const meta = rs.meta[kind];
    const views = meta && meta.views;
    let viewSel = null, catSel = null, capecSels = null;
    if (kind === "cwe" && views) {  // CWE's own views: NVD's mapping view, the Top 25, and the categorised views with their categories
      const groups = {};
      views.forEach((v) => { (groups[v.group || "Views"] = groups[v.group || "Views"] || []).push(v); });
      viewSel = h("select", { "aria-label": "CWE list or view", title: "Browse by a CWE Top 25 or another list, or one of CWE's views, as cwe.mitre.org does" },
        h("option", { value: "", text: "Any list or view", selected: !c.view }),
        Object.entries(groups).map(([g, vs]) => h("optgroup", { label: g }, vs.map((v) => h("option", { value: v.id, text: viewLabel(v), selected: v.id === c.view })))));
      viewSel.title = (views.find((v) => v.id === c.view) || {}).name || viewSel.title;
      viewSel.addEventListener("change", () => { c.view = viewSel.value; c.category = 0; save(); onChange(); });
      if (isCategorised(c.view) && meta.categories && meta.categories.length) {
        catSel = h("select", { "aria-label": "Category", title: "A category of this view (MemberOf)" },
          [[0, `Any category (${meta.categories.length})`], ...meta.categories.map((x) => [x.id, `${x.name} (${x.n})`])].map(([v, l]) => h("option", { value: v, text: l, selected: Number(v) === Number(c.category) })));
        catSel.addEventListener("change", () => { c.category = Number(catSel.value); save(); onChange(); });
      }
    }
    if (kind === "capec" && meta && meta.capec_views) {  // CAPEC's views 1000 (Mechanisms of Attack) and 3000 (Domains of Attack)
      capecSels = [["1000", "mechanism"], ["3000", "domain"]].map(([vid, key]) => {
        const v = meta.capec_views[vid];
        if (!v || !v.categories.length) return null;
        const sl = h("select", { "aria-label": v.name, title: `CAPEC view ${vid}, ${v.name}` },
          [[0, vid === "1000" ? "Any Mechanism of Attack" : "Any Domain of Attack"], ...v.categories.map((x) => [x.id, `${v.name}: ${x.name}`])].map(([val, l]) => h("option", { value: val, text: l, selected: Number(val) === Number(c[key]) })));
        sl.addEventListener("change", () => { c[key] = Number(sl.value); save(); onChange(); });
        return sl;
      });
    }
    return h("div", { class: "rs-filters rs-catbar" },
      sel("Abstraction", ABS_HINT[kind], [["", "Any Abstraction"], ...ABSTRACTIONS[kind].map((a) => [a, `Abstraction: ${a}`])], "abstraction"),
      sel("Status", `${kind === "cwe" ? "CWE" : "CAPEC"} Status; Deprecated and Obsolete entries are listed with a grey tag`, [["", "Any Status"], ...STATUSES.map((x) => [x, `Status: ${x}`])], "status"),
      kind === "cwe" ? (viewSel ? [viewSel, catSel] : toggle("In CWE-1003", "Only weaknesses in CWE-1003, Weaknesses for Simplified Mapping of Published Vulnerabilities: the view NVD and CNAs map CVEs to", "nvd")) : null,
      capecSels,
      kind === "capec" ? sel("Likelihood Of Attack", "CAPEC Likelihood Of Attack", [["", "Any Likelihood Of Attack"], ...LEVELS.slice(1, 4).map((x) => [x, `Likelihood Of Attack: ${x}`])], "likelihood") : null,
      kind === "capec" ? sel("Typical Severity", "CAPEC Typical Severity", [["", "Any Typical Severity"], ...LEVELS.map((x) => [x, `Typical Severity: ${x}`])], "severity") : null,
      toggle(kind === "cwe" ? "Include weaknesses without CVEs" : "Include patterns without CVEs", "Browse the whole catalogue, not only entries that CVEs map to", "all"));
  }
  const catParams = (p) => {
    if (!isCat(rs.kind) || rs.catalog === false) return p;  // unknown yet: send them (an older server ignores them)
    const c = rs.cat[rs.kind];
    ["abstraction", "status", "likelihood", "severity"].forEach((k) => { if (c[k]) p.set(k, c[k]); });
    if (c.all) p.set("all", "true");
    if (rs.kind === "cwe") {
      if (c.view) p.set("view", c.view);
      if (c.view === "1003" || c.nvd) p.set("nvd", "true");  // what an older server understands
      if (isCategorised(c.view) && c.category) p.set("category", String(c.category));
    }
    if (rs.kind === "capec") { if (c.mechanism) p.set("mechanism", String(c.mechanism)); if (c.domain) p.set("domain", String(c.domain)); }
    return p;
  };
  /** A CWE view's name as a filter option: MITRE's name, shortened where it is long. */
  function viewLabel(v) {
    if (v.id === "1003") return "In CWE-1003 (NVD's mapping view)";
    const year = /(\d{4}) CWE Top 25/.exec(v.name || "");
    if (v.id === "top25") return `${year ? `${year[1]} ` : ""}CWE Top 25 (newest)`;
    const short = (v.name || "").replace(/^Weaknesses (in the |in |Addressed by the |Addressed by |Introduced |Originally Used by )/, (m, w) => (w.startsWith("Introduced") || w.startsWith("Originally") ? m : ""))
      .replace(/ Most Dangerous (Software|Programming) (Weaknesses|Errors)$/, "").replace(/ for Software Assurance Trends$/, "");
    return v.group === "Top lists" ? short : `CWE-${v.view_id} ${short}`.trim();
  }
  /** Is this CWE view made of categories (so a Category can be picked)? */
  function isCategorised(view) {
    const v = ((rs.meta.cwe || {}).views || []).find((x) => x.id === view);
    return v && v.categorised !== undefined ? v.categorised : CATEGORISED.includes(view);
  }

  async function renderPivot(host) {
    if (treeOn() && rs.catalog) { renderTree(host); return; }
    const input = h("input", { type: "search", class: "cvx-input", value: rs.q, maxlength: 80, autocomplete: "off", spellcheck: "false",
      placeholder: { cwe: "Find a weakness: CWE-79, 79, injection, words in its description…", capec: "Find an attack pattern: CAPEC-66, SQL injection, words in its description…",
        technique: "Find a technique: T1190, phishing…", vendor: "Find a vendor: Fortinet, Siemens…" }[rs.kind],
      "aria-label": `Find ${/^[aeiou]/i.test(KIND_NOUN[rs.kind]) ? "an" : "a"} ${KIND_NOUN[rs.kind]}` });
    let t = null;
    input.addEventListener("input", () => { rs.q = input.value.trim(); clearTimeout(t); t = setTimeout(() => load(false), 300); });
    const sort = h("select", { "aria-label": "Sort" }, SORTS.map(([v, l]) => h("option", { value: v, text: l, selected: v === rs.sort })));
    sort.addEventListener("change", () => { rs.sort = sort.value; save(); load(false); });
    fill(host, h("div", { class: "rs-pivot" },
      h("div", { class: "rs-kindrow" }, kindTabs(host), modeSwitch(host)),
      h("div", { class: "cvx-bar" }, h("div", { class: "cvx-search" }, input), sort),
      filterBar(() => renderPivot(host)),
      catalogBar(() => renderPivot(host)),
      h("div", { class: "cvx-meta muted small rs-meta" }),
      h("div", { class: "rs-list" }, skeleton(8)),
      h("div", { class: "cvx-more" })));
    if (rs.q) { input.focus(); input.setSelectionRange(rs.q.length, rs.q.length); }
    await load(false);
  }

  async function load(append) {
    const host = rs.host;
    const seq = ++rs.seq;
    const p = catParams(fq());
    p.set("kind", rs.kind);
    p.set("sort", rs.sort);
    if (rs.q) p.set("q", rs.q);
    p.set("offset", String(append ? rs.items.length : 0));
    p.set("limit", "50");
    let d;
    try { d = await cget(`/research/pivot?${p}`); } catch (err) {
      const list = host && host.querySelector(".rs-list");
      if (list) fill(list, h("p", { class: "error", text: err.message }));
      return;
    }
    if (seq !== rs.seq || !host || !host.isConnected) return;
    rs.data = d.data || {};
    let metaChanged = false;
    if (isCat(rs.kind) && (d.views !== undefined || d.capec_views !== undefined)) {  // CWE views / categories, CAPEC categories
      rs.meta[rs.kind] = { views: d.views || null, categories: d.categories || null, capec_views: d.capec_views || null };
      const sig = JSON.stringify([rs.kind, (d.views || []).map((x) => x.id), (d.categories || []).map((x) => x.id), Object.keys(d.capec_views || {})]);
      metaChanged = sig !== rs.metaSig;
      rs.metaSig = sig;
    }
    const had = rs.catalog;
    rs.catalog = Boolean(d.filters && "all" in d.filters);  // this server has the catalogue filters and the tree
    if (had === null && rs.catalog && isCat(rs.kind)) {  // first answer: draw the List | Tree switch and the filters now
      const row = host.querySelector(".rs-kindrow"), bar = host.querySelector(".rs-filters");
      const m = modeSwitch(host), cb = catalogBar(() => renderPivot(host));
      if (row && m && !row.querySelector(".rs-mode")) row.append(m);
      if (bar && cb && !host.querySelector(".rs-catbar")) bar.after(cb);
      if (treeOn()) { renderTree(host); return; }
    } else if (metaChanged && rs.catalog) {  // the view / category lists arrived or changed: redraw that bar
      const old = host.querySelector(".rs-catbar"), cb = catalogBar(() => renderPivot(host));
      if (old && cb) old.replaceWith(cb);
    }
    rs.items = append ? rs.items.concat(d.items) : d.items;
    rs.total = d.total;
    drawPivot(host);
  }

  function drawPivot(host) {
    const meta = host.querySelector(".rs-meta"), list = host.querySelector(".rs-list"), more = host.querySelector(".cvx-more");
    const noun = { cwe: ["weakness", "weaknesses"], capec: ["attack pattern", "attack patterns"], technique: ["technique", "techniques"], vendor: ["vendor", "vendors"] }[rs.kind];
    fill(meta, `${plural(rs.total, ...noun)}${isCat(rs.kind) && rs.cat[rs.kind].all && rs.catalog ? " in the catalogue" : " with CVEs"}`, " · counts are distinct CVEs (rejected ones left out) · ",
      rs.kind === "capec" ? "an attack pattern's CVEs are those of the weaknesses it exploits (derived)" : rs.kind === "technique" ? "curated = mapped by CTID / KEV, derived = through the weakness" : "click a row to follow its links");
    if (rs.kind === "capec" && rs.data.capec === false) list.before(pending("CAPEC attack patterns come with the new CVE data."));
    if (!rs.items.length) { fill(list, h("p", { class: "muted rs-empty", text: rs.q ? `Nothing matches “${rs.q}”.` : "Nothing matches these filters." })); fill(more); return; }
    const maxKev = Math.max(1, ...rs.items.map((r) => r.kev));
    const actorsCol = rs.items.length && rs.items[0].actors !== undefined;
    list.classList.toggle("has-actors", Boolean(actorsCol));
    const cvssCols = rs.items[0].cvss3 !== undefined;  // a server that has the CVSS v3 / v4 averages
    list.classList.toggle("has-cvss", cvssCols);
    ["cwe", "capec", "technique", "vendor"].forEach((k) => list.classList.toggle(`kind-${k}`, rs.kind === k));  // CAPEC's "Leads to" needs more room
    const ACT_HINT = "Threat actors that exploit at least one of these CVEs (curated / stated links, as in 🎭 Actors)";
    fill(list, h("div", { class: "rs-head", "aria-hidden": "true" }, h("span", { text: { cwe: "Weakness (CWE)", capec: "Attack Pattern (CAPEC)", technique: "Technique · Tactic · Sub-techniques", vendor: "Vendor" }[rs.kind] }),
      h("span", { class: "n", text: "CVEs" }), h("span", { class: "n", title: `${KEV_HINT}. Click a number to list those CVEs`, text: "Actively Exploited (KEV)" }),
      cvssCols ? [h("span", { class: "n", title: CVSS_HINT("3"), text: "CVSS v3 (avg)" }), h("span", { class: "n", title: CVSS_HINT("4.0"), text: "CVSS v4 (avg)" })] : null,
      h("span", { class: "n", title: "EPSS score (FIRST): chance of exploitation in the next 30 days", text: "EPSS ≥ 10%" }), h("span", { class: "n", title: "CVSS base severity Critical", text: "Critical" }),
      actorsCol ? h("span", { class: "n", title: ACT_HINT, text: "Actors" }) : null,
      h("span", { text: "Leads to" })),
    rs.items.flatMap((r) => [prefetchOn(h("button", { type: "button", class: `rs-row${GONE.includes(r.status) ? " rs-gone" : ""}`, title: `Open ${r.label}: its CVEs by KEV and EPSS, and where it leads`, onclick: () => openPage(rs.kind, r.id, r.label) },
      h("span", { class: "rs-name" }, h("span", { class: "rs-idline" }, h("strong", { class: rs.kind === "vendor" ? "" : "mono", text: r.label }),
        r.abstraction ? h("span", { class: "cvd-pill rs-abs", title: ABS_HINT[rs.kind] || "", text: r.abstraction }) : null,
        GONE.includes(r.status) ? h("span", { class: "cvd-pill rs-gonetag", title: GONE_HINT(r.status), text: r.status }) : null,
        r.status && !["Stable", "Draft", "Incomplete", "Usable", ...GONE].includes(r.status) ? h("span", { class: "cvd-pill", title: "Status", text: r.status }) : null,
        top25Tag(r)),
        r.name && r.name !== r.label ? h("span", { text: GONE.includes(r.status) ? r.name.replace(/^(DEPRECATED|OBSOLETE):\s*/i, "") : r.name }) : null,
        rs.kind === "technique" ? techLine(r) : null,
        h("span", { class: "rs-kevbar", "aria-hidden": "true" }, h("i", { style: { "--v": String(r.kev / maxKev) } }))),
      h("span", { class: "n", "data-l": "CVEs", text: num(r.cves) }),
      kevCell(r.kev, () => openPage(rs.kind, r.id, r.label, { kev: true }), r.label),
      cvssCols ? [cvssCell(r.cvss3, r.cvss3_n, "3"), cvssCell(r.cvss4, r.cvss4_n, "4.0")] : null,
      h("span", { class: "n", "data-l": "EPSS ≥ 10%", text: num(r.epss_hi) }),
      h("span", { class: "n", "data-l": "Critical", text: num(r.critical) }),
      actorsCol ? h("span", { class: `n${r.actors ? "" : " muted"}`, "data-l": "Actors", title: ACT_HINT, text: num(r.actors) }) : null,
      h("span", { class: "rs-leads muted small", text: leads(r) })), rs.kind, r.id), rs.kind === "technique" && (r.subs || []).length ? subList(r) : null]));
    fill(more, rs.items.length < rs.total ? h("button", { type: "button", class: "btn", text: `Show more (${num(rs.total - rs.items.length)} left)`, onclick: () => load(true) }) : null);
  }

  /** CWE Top 25: a red tag when it is in the newest list, a quiet one when only in earlier years. */
  function top25Tag(r) {
    const ys = r.top25_years || [];
    if (!r.top25 && !ys.length) return null;
    const title = `CWE Top 25 Most Dangerous Software Weaknesses: ${ys.length ? `in ${ys.join(", ")}` : `in ${r.top25}`}`;
    return r.top25 ? h("span", { class: "cvd-pill danger rs-top25", title, text: `Top 25 · ${r.top25}` })
      : h("span", { class: "cvd-pill rs-top25 old", title, text: `Top 25 · ${ys[0]}` });
  }
  /** An ATT&CK row's tactic(s), and its parent technique or how many sub-techniques it has. */
  /** An ATT&CK tactic as a highlighted tag with its ID: "TA0002 Execution". */
  function tacticTag(tid, name) {
    return h("span", { class: "cvd-pill rs-tactic", title: `ATT&CK Tactic${tid ? ` ${tid}` : ""}: ${name}` }, tid ? h("code", { text: tid }) : null, name);
  }

  function techLine(r) {
    if (!r.tactics && r.sub_count === undefined) return null;  // an older server
    return h("span", { class: "rs-techline small" },
      (r.tactics || []).map((t, i) => tacticTag((r.tactic_ids || [])[i], t)),
      r.parent ? h("span", { class: "muted", text: `Sub-technique of ${r.parent}${r.parent_name ? ` ${r.parent_name}` : ""}` }) : null,
      !r.parent && r.sub_count ? h("span", { class: "rs-subtoggle", role: "button", tabindex: "0", "aria-expanded": "false", title: "Show its sub-techniques",
        text: `▸ ${plural(r.sub_count, "sub-technique")}`, onclick: (e) => toggleSubs(e, r.id), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") toggleSubs(e, r.id); } }) : null);
  }
  function toggleSubs(e, id) {
    e.stopPropagation(); e.preventDefault();
    const box = rs.host && rs.host.querySelector(`.rs-subs[data-id="${CSS.escape(id)}"]`);
    if (!box) return;
    box.hidden = !box.hidden;
    e.currentTarget.textContent = e.currentTarget.textContent.replace(/^[▸▾]/, box.hidden ? "▸" : "▾");
    e.currentTarget.setAttribute("aria-expanded", String(!box.hidden));
  }
  /** A technique's sub-techniques under its row, as attack.mitre.org lists them, each with its CVE counts. */
  function subList(r) {
    return h("div", { class: "rs-subs", "data-id": r.id, hidden: true }, r.subs.map((x) => prefetchOn(h("button", { type: "button", class: "rs-subrow", title: `Open ${x.id} ${x.name}`,
      onclick: () => openPage("technique", x.id, x.id) },
      h("span", null, h("strong", { class: "mono", text: x.id }), ` ${x.name}`),
      h("span", { class: `n small${x.cves ? "" : " muted"}`, text: `${num(x.cves)} CVEs` }),
      h("span", { class: `n small${x.kev ? " kev-n" : " muted"}`, text: `${num(x.kev)} KEV` })), "technique", x.id)));
  }

  /** An average CVSS base score cell, coloured by the severity band it falls in. */
  function cvssCell(v, n, ver) {
    const label = ver === "3" ? "CVSS v3" : "CVSS v4";
    if (v === null || v === undefined) return h("span", { class: "n muted", "data-l": label, title: `None of its CVEs has a ${label} score`, text: "—" });
    return h("span", { class: `n rs-cvss ${cvssBand(v)}`, "data-l": label, title: `Average ${label} base score of ${plural(n, "CVE")} scored in ${label}`, text: v.toFixed(1) });
  }

  /** A KEV count that opens the entry with only its KEV CVEs listed (inside a row button: a span that stops the row's click). */
  function kevCell(n, onOpen, label) {
    if (!n) return h("span", { class: "n", "data-l": "Exploited (KEV)", text: "0" });
    const open = (e) => { e.stopPropagation(); e.preventDefault(); onOpen(); };
    const el = h("span", { class: "n kev-n rs-kevlink", "data-l": "Exploited (KEV)", role: "link", tabindex: "0", title: `Open ${label} with only its ${num(n)} CVEs in CISA KEV`, text: num(n), onclick: open });
    el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") open(e); });
    return el;
  }

  function leads(r) {
    if (rs.kind === "cwe") return [r.capecs ? plural(r.capecs, "attack pattern") : "", r.techniques ? plural(r.techniques, "technique") : ""].filter(Boolean).join(" · ") || "—";
    if (rs.kind === "capec") return [r.likelihood ? `Likelihood Of Attack: ${r.likelihood}` : "", r.severity ? `Typical Severity: ${r.severity}` : "", plural(r.cwes, "weakness", "weaknesses"), r.techniques ? plural(r.techniques, "technique") : ""].filter(Boolean).join(" · ");
    if (rs.kind === "technique") return [r.curated ? `${num(r.curated)} curated` : "", r.derived ? `${num(r.derived)} derived` : "", r.groups ? plural(r.groups, "group") : ""].filter(Boolean).join(" · ") || "—";
    return r.products ? plural(r.products, "product") : "—";
  }

  // ===================================================================== tree (CWE-1000 / CAPEC ChildOf)
  async function renderTree(host) {
    const kind = rs.kind;
    const sort = h("select", { "aria-label": "Sort each level" }, TREE_SORTS.map(([v, l]) => h("option", { value: v, text: l, selected: v === rs.treeSort })));
    sort.addEventListener("change", () => { rs.treeSort = sort.value; save(); renderTree(host); });
    const box = h("ul", { class: "rs-tree", role: "tree", "aria-label": kind === "cwe" ? rs.treeView || "CWE-1000" : "CAPEC hierarchy" });
    fill(host, h("div", { class: "rs-pivot" },
      h("div", { class: "rs-kindrow" }, kindTabs(host), modeSwitch(host)),
      h("div", { class: "cvx-bar rs-treebar" }, h("span", { class: "muted small rs-treeview", text: kind === "cwe"
        ? `${rs.treeView || "CWE-1000"}, following ChildOf: Pillar → Class → Base → Variant.`
        : "CAPEC, following ChildOf: Meta → Standard → Detailed." }), h("span", { class: "spacer" }),
        h("button", { type: "button", class: "link-btn small", text: "Collapse all", onclick: () => { rs.open[kind].clear(); renderTree(host); } }), sort),
      filterBar(() => renderTree(host)),
      h("p", { class: "muted small rs-meta", text: "Each entry: CVEs including everything below it (its own in the tooltip), how many are in CISA KEV, and the actors exploiting them. ▸ opens the ParentOf entries; the name opens its page." }),
      h("div", { class: "rs-list rs-treewrap" }, box)));
    await branch(kind, 0, box, 0);
  }

  /** One level of the tree, loaded when it opens (kept 3 minutes in the page cache). */
  async function branch(kind, parent, ul, level) {
    fill(ul, h("li", { class: "rs-tnode", role: "none" }, skeleton(parent ? 2 : 6)));
    const p = fq();
    p.set("kind", kind); p.set("parent", String(parent)); p.set("sort", rs.treeSort);
    let d;
    try { d = await cget(`/research/tree?${p}`); } catch (err) { fill(ul, h("li", { class: "error", text: err.message })); return; }
    if (!ul.isConnected) return;
    if (kind === "cwe" && !parent && d.view && d.view !== rs.treeView) {  // MITRE's own name for CWE-1000 (it was renamed)
      rs.treeView = d.view;
      const lab = root() && root().querySelector(".rs-treeview");
      if (lab) lab.textContent = `${d.view}, following ChildOf: Pillar → Class → Base → Variant.`;
    }
    const pre = kind === "cwe" ? "CWE" : "CAPEC";
    fill(ul, d.items.length ? d.items.map((n) => node(kind, n, level, pre)) : h("li", { class: "muted small rs-tempty", text: "None under the current filters." }));
  }

  function node(kind, n, level, pre) {
    const open = rs.open[kind].has(n.id);
    const kids = h("ul", { class: "rs-tree", role: "group", hidden: !open });
    const toggle = n.children ? h("button", { type: "button", class: "rs-ttoggle", "aria-expanded": String(open), "aria-label": `${open ? "Close" : "Open"} the ${num(n.children)} ParentOf entries of ${n.label}`,
      text: open ? "▾" : "▸", onclick: () => {
        const now = kids.hidden;
        kids.hidden = !now;
        toggle.textContent = now ? "▾" : "▸";
        toggle.setAttribute("aria-expanded", String(now));
        if (now) { rs.open[kind].add(n.id); if (!kids.dataset.loaded) { kids.dataset.loaded = "1"; branch(kind, n.id, kids, level + 1); } } else rs.open[kind].delete(n.id);
      } }) : h("span", { class: "rs-ttoggle rs-tleaf", "aria-hidden": "true", text: "·" });
    if (open) { kids.dataset.loaded = "1"; branch(kind, n.id, kids, level + 1); }
    const counts = h("span", { class: "rs-tcounts small", title: `${n.label}: ${plural(n.own.cves, "CVE")} of its own (${num(n.own.kev)} in KEV); ${plural(n.cves, "CVE")} with everything below it` },
      h("strong", { text: num(n.cves) }), " CVEs", n.kev ? h("button", { type: "button", class: "link-btn kev-n rs-kevlink", title: `Open ${n.label} with only its CVEs in CISA KEV`,
        text: ` · ${num(n.kev)} KEV`, onclick: () => openPage(kind, n.id, n.label, { kev: true }) }) : null,
      n.actors ? h("span", { text: ` · ${plural(n.actors, "actor")}` }) : null);
    return h("li", { class: "rs-tnode", role: "treeitem", "aria-expanded": n.children ? String(open) : null, style: { "--lvl": String(level) } },
      h("div", { class: "rs-trow" }, toggle,
        prefetchOn(h("button", { type: "button", class: "rs-tname", title: `Open ${n.label}: its CVEs, Relationships, attack patterns, techniques and actors`, onclick: () => openPage(kind, n.id, n.label) },
          h("strong", { class: "mono", text: n.label }), " ", h("span", { text: n.name })), kind, n.id),
        n.abstraction ? h("span", { class: "cvd-pill rs-abs", title: ABS_HINT[kind], text: n.abstraction }) : null,
        n.children ? h("span", { class: "muted small rs-tkids", title: "ParentOf: entries directly below it", text: `ParentOf ${num(n.children)}` }) : null,
        counts),
      kids);
  }

  // ===================================================================== entity pages
  function openPage(kind, id, label, opts) {
    rs.pageKev = Boolean(opts && opts.kev);
    rs.cveSub = null;
    const v = root();
    if (!rs.page && v) rs.scroll = v.scrollTop;
    const i = rs.trail.findIndex((x) => x.kind === kind && String(x.id) === String(id));
    if (i >= 0) rs.trail = rs.trail.slice(0, i + 1); else rs.trail.push({ kind, id, label: label || String(id) });
    if (rs.trail.length > 8) rs.trail = rs.trail.slice(-8);
    rs.page = { kind, id };
    rs.view = "pivot";
    if (rs.visible && rs.host && rs.host.isConnected && rs.host.closest("#researchView")) { renderPage(rs.host); drawBack(); } else render();
    sync();
  }

  async function renderPage(host) {
    const { kind, id } = rs.page;
    const kindLabel = (KINDS.find(([k]) => k === kind) || KINDS[0])[1];
    const crumbs = h("nav", { class: "rs-crumbs", "aria-label": "The path you followed" },
      h("button", { type: "button", class: "link-btn", text: `🧭 ${kindLabel}`, title: `Back to the list of ${kindLabel}`,
        onclick: () => { rs.kind = kind; rs.page = null; rs.trail = []; save(); renderPivot(host).then(() => { const v = root(); if (v) v.scrollTop = rs.scroll || 0; }); sync(); } }),
      rs.trail.map((c, i) => [h("span", { class: "muted", "aria-hidden": "true", text: " › " }),
        i === rs.trail.length - 1 ? h("strong", { "aria-current": "page", text: c.label }) : h("button", { type: "button", class: "link-btn", text: c.label, onclick: () => openPage(c.kind, c.id, c.label) })]));
    const body = h("div", { class: "rs-page" }, skeleton(3, "rs-skel-head"), skeleton(6));
    fill(host, h("div", { class: "rs-pagewrap" }, crumbs, filterBar(() => renderPage(host)), body));
    const v = root();
    if (v) v.scrollTop = 0;
    let p = null;
    if (kind !== "vendor") {
      try { p = await cget(pageUrl(kind, id)); } catch (err) { fill(body, h("p", { class: "error", text: err.message })); return; }
      if (!rs.page || rs.page.id !== id || !host.isConnected) return;
      rs.data = p.data || rs.data;
    }
    const list = h("div", { class: "rs-cves" });
    const hasDetails = isCat(kind) && p && p.details !== undefined && p.details !== null;
    const tab = hasDetails ? rs.pageTab : "links";
    const pane = h("div", { class: "rs-pane" });
    const showTab = (t) => {
      if (tabs) { rs.pageTab = t; save(); }
      if (tabs) tabs.querySelectorAll("button").forEach((b) => { const on = b.dataset.t === t; b.classList.toggle("active", on); b.setAttribute("aria-selected", String(on)); });
      host.querySelector(".rs-pagewrap").classList.toggle("rs-wide", t === "details");
      if (t === "details") fill(pane, detailsFor(p)); else { fill(pane, h("div", { class: "cvd-grid rs-grid" }, h("div", { class: "cvd-col" }, cveSection(kind, id, list)), kind === "vendor" ? null : h("div", { class: "cvd-col" }, linksFor(p)))); loadCves(kind, id, list, false); }
    };
    const nSections = hasDetails ? Object.keys(p.details).length + (p.memberships && p.memberships.length ? 1 : 0) + (p.categories && p.categories.length ? 1 : 0) : 0;
    const tabs = hasDetails ? h("div", { class: "rs-kindtabs rs-pagetabs", role: "tablist", "aria-label": "Page sections" },
      [["links", "🔗 CVEs and links", "Its CVEs (KEV first), Relationships, attack patterns, techniques, actors and vendors"],
        ["details", `📖 ${kind === "cwe" ? "Weakness" : "Attack pattern"} details${nSections ? ` (${nSections})` : ""}`, `${kind === "cwe" ? "cwe.mitre.org" : "capec.mitre.org"}'s sections: ${kind === "cwe" ? "Common Consequences, Potential Mitigations, Observed Examples, Memberships…" : "Execution Flow, Prerequisites, Mitigations, Consequences, Categories…"}`]]
        .map(([t, l, title]) => h("button", { type: "button", role: "tab", "data-t": t, class: t === tab ? "active" : "", "aria-selected": String(t === tab), title, text: l, onclick: () => showTab(t) }))) : null;
    const kevToggle = () => { rs.pageKev = !rs.pageKev; const t = body.querySelector(".rs-tiles"); if (t) t.replaceWith(tiles(p, kevToggle)); showTab("links"); };
    rs.kevToggle = kevToggle;
    fill(body, kind === "vendor" ? vendorHead(id) : pageHead(p), kind === "vendor" ? null : tiles(p, kevToggle), tabs, pane);
    showTab(tab);
  }

  function pageHead(p) {
    const pills = [];
    if (p.kind === "cwe") {
      if (p.abstraction) pills.push(h("span", { class: "cvd-pill", title: "CWE Abstraction: Pillar (most general) → Class → Base → Variant (most specific); Compound = a Chain or Composite of weaknesses", text: `Abstraction: ${p.abstraction}` }));
      if (p.status) pills.push(h("span", { class: "cvd-pill", title: "CWE Status (Stable, Draft, Incomplete, Deprecated…)", text: `Status: ${p.status}` }));
      const dt = p.details || {};
      if (dt.mapping_usage) pills.push(h("span", { class: `cvd-pill rs-map-${dt.mapping_usage.toLowerCase().replace(/[^a-z]+/g, "-")}`, title: MAPPING_HINT, text: `Vulnerability Mapping: ${dt.mapping_usage}` }));
      if (dt.likelihood_of_exploit) pills.push(h("span", { class: "cvd-pill", title: "CWE Likelihood Of Exploit", text: `Likelihood Of Exploit: ${dt.likelihood_of_exploit}` }));
      (p.memberships || []).filter((m) => m.top25).forEach((m) => { const y = /(\d{4}) CWE Top 25/.exec(m.view || ""); pills.push(h("button", { type: "button", class: "cvd-pill danger rs-pillbtn", title: `${m.view}\nOpen the list`, text: `${y ? `${y[1]} ` : ""}CWE Top 25`, onclick: () => listBy("cwe", { view: "top25", category: 0 }) })); });
      (p.owasp || []).forEach((o) => pills.push(h("span", { class: "cvd-pill", text: `OWASP ${o.code}:${o.edition}`, title: o.name })));
    } else if (p.kind === "capec") {
      [[p.abstraction && `Abstraction: ${p.abstraction}`, "CAPEC Abstraction: Meta (most general) → Standard → Detailed (most specific)"],
        [p.severity && `Typical Severity: ${p.severity}`, "CAPEC Typical Severity"], [p.likelihood && `Likelihood Of Attack: ${p.likelihood}`, "CAPEC Likelihood Of Attack"]]
        .filter(([x]) => x).forEach(([x, title]) => pills.push(h("span", { class: "cvd-pill", title, text: x })));
    } else {
      pills.push(h("span", { class: "cvd-pill", text: { "enterprise-attack": "Enterprise", "ics-attack": "ICS", "mobile-attack": "Mobile", atlas: "ATLAS" }[p.domain] || p.domain }));
      const tacs = p.path && p.path.tactics ? p.path.tactics : (p.tactics || []).map((name) => ({ id: "", name }));
      tacs.forEach((t) => pills.push(h("span", { class: "rs-tactag" }, h("span", { class: "muted small", text: tacs.length > 1 ? "Tactic" : "Parent tactic" }), tacticTag(t.id, t.name))));
      if (p.parent) pills.push(h("button", { type: "button", class: "cvd-pill rs-pillbtn rs-parentpill", title: `Open the technique it belongs to: ${p.parent}`,
        text: `Sub-technique of ${p.parent}${p.parent_name ? ` ${p.parent_name}` : ""}`, onclick: () => openPage("technique", p.parent, p.parent) }));
    }
    const desc = p.description || "";
    const descEl = desc ? h("p", { class: "cvd-desc", text: desc.length > 600 ? `${desc.slice(0, 600)}…` : desc }) : null;
    return h("div", { class: "cvd-head" },
      h("h2", null, h("span", { class: "mono", text: p.label }), p.name ? ` ${p.name}` : ""),
      pills.length ? h("div", { class: "cvd-badges" }, pills) : null,
      descEl, desc.length > 600 ? h("button", { type: "button", class: "link-btn small", text: "Show all", onclick: (e) => { descEl.textContent = desc; e.currentTarget.remove(); } }) : null,
      h("div", { class: "cvd-links" },
        link(p.url, p.kind === "cwe" ? "cwe.mitre.org ↗" : p.kind === "capec" ? "capec.mitre.org ↗" : "attack.mitre.org ↗"),
        p.kind === "cwe" && FW.explorer ? h("button", { type: "button", class: "btn small", text: "🔎 In the CVE explorer", title: "Open the CVE explorer filtered by this weakness",
          onclick: () => FW.explorer.goCves({ cwe: p.id }) }) : null,
        p.kind === "technique" && FW.explorer ? h("button", { type: "button", class: "btn small", text: "Technique details", title: "Description, groups, articles, software, mitigations", onclick: () => FW.explorer.openTechnique(p.id) }) : null));
  }

  function vendorHead(id) {
    const label = (rs.trail[rs.trail.length - 1] || {}).label || id;
    return h("div", { class: "cvd-head" }, h("h2", { text: `Vendor: ${label}` }),
      h("div", { class: "cvd-links" }, FW.explorer ? h("button", { type: "button", class: "btn small", text: "🔎 Open in the CVE explorer", title: "All the explorer's filters, with this vendor",
        onclick: () => FW.explorer.goCves({ vendor: id, vendorLabel: label, product: "", productLabel: "" }) }) : null));
  }

  function tiles(p, onKev) {
    const s = p.stats, all = p.all, filtered = s.cves !== all.cves;
    const tile = (v, l, cls, of) => h("div", { class: `srcv-tile${cls ? ` ${cls}` : ""}` }, h("strong", { text: num(v) }), h("span", { text: of !== undefined && filtered ? `${l} (of ${num(of)})` : l }));
    const kevTile = onKev && s.kev ? h("button", { type: "button", class: `srcv-tile rs-kevtile bad${rs.pageKev ? " on" : ""}`, "aria-pressed": String(rs.pageKev),
      title: rs.pageKev ? "Showing only its CVEs in CISA KEV: click to list them all" : "List only its CVEs in CISA's Known Exploited Vulnerabilities catalog", onclick: onKev },
      h("strong", { text: num(s.kev) }), h("span", { text: rs.pageKev ? "actively exploited (KEV) · listed ✓" : `actively exploited (KEV)${filtered ? ` (of ${num(all.kev)})` : ""} · list them` })) : null;
    return h("div", { class: "srcv-sum rs-tiles" },
      tile(s.cves, "CVEs", "", all.cves), kevTile || tile(s.kev, "actively exploited (KEV)", s.kev ? "bad" : "", all.kev), tile(s.epss_hi, "EPSS score ≥ 10%", s.epss_hi ? "warn" : "", all.epss_hi),
      tile(s.critical, "CVSS Critical", "", all.critical),
      p.kind === "technique" ? tile(s.curated, "curated (CTID / KEV)", "") : null, p.kind === "technique" ? tile(s.derived, "derived (via weakness)", "") : null);
  }

  const sec = (title, ...body) => h("section", { class: "cvd-sec" }, h("h4", { text: title }), body);
  const go = (kind, id, label) => h("button", { type: "button", class: "kw cvx-chip", text: label, onclick: () => openPage(kind, id, label.split(" ")[0]) });
  const tag = (text, title) => h("span", { class: `cvd-pill rs-${text}`, title, text });
  const DERIVED = "Worked out through the weakness: CVE → CWE → CAPEC → ATT&CK";

  const MAPPING_HINT = "CWE's Vulnerability Mapping Notes: whether this entry should be used to map a CVE's root cause (Allowed, Allowed-with-Review, Discouraged, Prohibited)";
  /** Open a Pivot list filtered by a CWE view / category or a CAPEC category (from a page's Memberships). */
  function listBy(kind, catPatch) {
    rs.kind = kind; rs.page = null; rs.trail = []; rs.q = ""; rs.view = "pivot"; rs.mode[kind] = "list";
    Object.assign(rs.cat[kind], { mechanism: 0, domain: 0 }, catPatch, { all: true });
    save(); render(); sync();
  }
  const list2 = (items) => h("ul", { class: "rs-dlist" }, items.map((x) => h("li", { text: x })));
  const dsec = (title, hint, ...body) => h("section", { class: "cvd-sec rs-dsec" }, h("h4", { title: hint || "", text: title }), body);
  const wide = (el) => { el.classList.add("wide"); return el; };
  /** MITRE's structured text: [{p}, {code, lang, nature}, {ul}] → paragraphs, code boxes and lists (text only, never HTML).
   * A plain string (older data) is one paragraph. */
  const CODE_TAG = { Bad: "Bad code", Good: "Good code", Attack: "Attack", Result: "Result" };  // "Informative" boxes get no label
  const blocks = (b) => (Array.isArray(b) ? b : b ? [{ p: String(b) }] : []).map((x) => (x.code !== undefined
    ? h("div", { class: `rs-codebox${x.nature ? ` ${String(x.nature).toLowerCase()}` : ""}` },
      x.lang || CODE_TAG[x.nature] ? h("div", { class: "rs-codehead" }, CODE_TAG[x.nature] ? h("span", { class: `rs-codetag ${String(x.nature).toLowerCase()}`, text: CODE_TAG[x.nature] }) : null,
        x.lang ? h("span", { class: "muted", text: x.lang }) : null) : null,
      h("pre", null, h("code", { text: x.code })))
    : x.ul ? h("ul", { class: "rs-dlist" }, x.ul.map((li) => h("li", { text: li })))
      : h("p", { class: "rs-dtext", text: x.p || "" })));
  /** A long list section (4+ items) spans the full width with its items as cards side by side, so one tall box
   * doesn't leave the other columns half empty. */
  const longSec = (n, el) => (n >= 4 ? wide(el) : el);
  /** "[Title] rest" (how CAPEC writes an attack step) → {title, text}. */
  const stepParts = (x) => { const m = /^\s*\[([^\]]{1,200})\]\s*(.*)$/s.exec(x.description || ""); return x.title ? { title: x.title, text: x.body !== undefined ? x.body : (x.description || "") } : m ? { title: m[1], text: m[2] } : { title: "", text: x.description || "" }; };
  /** Lay the detail boxes out in as many columns as fit, each box in the shortest column, and stretch the last box of
   * each column so the columns end level: no gaps. Wide boxes (Execution Flow, examples) span the full width. */
  function packDetails(root) {
    const cols = root.querySelector(".rs-dcols");
    if (!cols || !root.isConnected) return;
    const boxes = [...cols.querySelectorAll(":scope > .rs-dcol > .rs-dsec")];
    if (!boxes.length) return;
    boxes.sort((a, b) => Number(a.dataset.i) - Number(b.dataset.i));
    const w = cols.clientWidth;
    const n = Math.max(1, Math.min(boxes.length, Math.floor((w + 14) / 430)));
    if (Number(cols.dataset.n) === n && cols.children.length === n) return;
    cols.dataset.n = String(n);
    const made = Array.from({ length: n }, () => h("div", { class: "rs-dcol" }));
    cols.classList.add("packing");  // natural heights while measuring (no stretch)
    fill(cols, made);
    boxes.forEach((b) => { const c = made.reduce((m, x) => (x.offsetHeight < m.offsetHeight ? x : m), made[0]); c.append(b); });
    cols.classList.remove("packing");
  }
  const table = (heads, rows) => h("div", { class: "rs-dtable-wrap" }, h("table", { class: "rs-dtable" }, h("thead", null, h("tr", null, heads.map((x) => h("th", { text: x })))),
    h("tbody", null, rows.map((r) => h("tr", null, r.map((c) => h("td", null, c)))))));
  const PLATFORM = { language: "Languages", technology: "Technologies", operating_system: "Operating Systems", architecture: "Architectures" };

  /** A weakness's / attack pattern's sections as cwe.mitre.org / capec.mitre.org name and order them. */
  function detailsFor(p) {
    const d = p.details || {};
    const out = [];
    const site = p.kind === "cwe" ? "cwe.mitre.org" : "capec.mitre.org";
    if (d.extended_description || (d.extended_description_blocks || []).length) out.push(dsec("Extended Description", "", blocks(d.extended_description_blocks || d.extended_description)));
    if ((d.alternate_terms || []).length) out.push(dsec("Alternate Terms", "Other names for it", h("dl", { class: "rs-dl" }, d.alternate_terms.map((a) => [h("dt", { text: a.term }), a.description ? h("dd", { text: a.description }) : null]))));
    if (p.kind === "cwe") {
      if ((d.common_consequences || []).length) out.push(dsec("Common Consequences", "Scope = the security property affected; Impact = what an attacker gains",
        table(["Scope", "Impact", "Likelihood"], d.common_consequences.map((c) => [c.scopes.join(", "), [c.impacts.join(", "), c.note ? h("div", { class: "muted small", text: c.note }) : null], c.likelihood || ""]))));
      const pm = (d.potential_mitigations || []).length;
      if (pm) out.push(longSec(pm, dsec(`Potential Mitigations (${pm})`, "", h("div", { class: "rs-cards" }, d.potential_mitigations.map((m) => h("div", { class: "rs-ditem rs-card" },
        h("div", { class: "rs-dmeta small" }, m.phases.length ? h("span", { class: "cvd-pill", text: `Phase: ${m.phases.join(", ")}` }) : null,
          m.strategy ? h("span", { class: "cvd-pill", text: `Strategy: ${m.strategy}` }) : null, m.effectiveness ? h("span", { class: "cvd-pill", text: `Effectiveness: ${m.effectiveness}` }) : null),
        (m.description_blocks || []).length ? blocks(m.description_blocks) : m.description ? h("p", { class: "rs-dtext", text: m.description }) : null))))));
      if ((d.modes_of_introduction || []).length) out.push(dsec("Modes Of Introduction", "When in the life cycle it gets in",
        table(["Phase", "Note"], d.modes_of_introduction.map((m) => [m.phase, m.note || ""]))));
      if ((d.applicable_platforms || []).length) {
        const by = {};
        d.applicable_platforms.forEach((x) => { (by[x.type] = by[x.type] || []).push(x); });
        out.push(dsec("Applicable Platforms", "Prevalence: how often it shows up there", Object.entries(by).map(([t, xs]) => h("div", { class: "rs-sub" },
          h("span", { class: "muted small", text: PLATFORM[t] || t }), h("div", { class: "chips" }, xs.map((x) => h("span", { class: "kw",
            text: `${x.name || (x.class ? `Class: ${x.class}` : "")}${x.prevalence ? ` (${x.prevalence})` : ""}` })))))));
      }
      const dm = (d.detection_methods || []).length;
      if (dm) out.push(longSec(dm, dsec(`Detection Methods (${dm})`, "", h("div", { class: "rs-cards" }, d.detection_methods.map((m) => h("div", { class: "rs-ditem rs-card" },
        h("div", { class: "rs-dmeta" }, h("strong", { text: m.method }), m.effectiveness ? h("span", { class: "cvd-pill", text: `Effectiveness: ${m.effectiveness}` }) : null),
        m.description ? h("p", { class: "rs-dtext", text: m.description }) : null))))));
      let observed = null;
      if ((d.observed_examples || []).length) {
        const known = new Map((p.examples || []).map((x) => [x.id, x]));
        observed = wide(dsec(`Observed Examples (${d.observed_examples.length})`, "Real vulnerabilities MITRE gives as examples of this weakness",
          table(["Reference", "Description"], d.observed_examples.map((o) => {
            const k = known.get((o.reference || "").toUpperCase());
            const ref = k && k.known ? h("span", { class: "rs-dref" }, h("button", { type: "button", class: "link-btn mono", text: o.reference, title: "Open the CVE's details", onclick: () => FW.explorer && FW.explorer.openCveDrawer(k.id) }),
              k.severity || k.score ? sevBadge(k.severity, k.score) : null, k.kev ? kevPill(false) : null)
              : /^CVE-\d{4}-\d+$/i.test(o.reference || "") ? link(`https://www.cve.org/CVERecord?id=${encodeURIComponent(o.reference)}`, `${o.reference} ↗`, "mono") : h("span", { class: "mono", text: o.reference });
            return [ref, o.description || ""];
          }))));
      }
      if ((d.functional_areas || []).length) out.push(dsec("Functional Areas", "", list2(d.functional_areas)));
      if ((d.affected_resources || []).length) out.push(dsec("Affected Resources", "", list2(d.affected_resources)));
      if ((p.memberships || []).length) out.push(longSec(p.memberships.length >= 6 ? 4 : 0, dsec(`Memberships (${p.memberships.length})`, "Where CWE's views and lists put it (MemberOf); click to list the others",
        h("div", { class: "rs-cards rs-members" }, p.memberships.map((m) => h("div", { class: "rs-sub" }, h("span", { class: "muted small", text: `CWE-${m.view_id} ${m.view}` }),
          h("div", { class: "chips" }, h("button", { type: "button", class: "kw cvx-chip", title: "List the weaknesses here",
            text: m.top25 ? "In this list" : `CWE-${m.id} ${m.name}`,
            onclick: () => listBy("cwe", m.top25 ? { view: "top25", category: 0 } : { view: String(m.view_id), category: m.id }) }))))))));
      if (d.mapping_usage) out.push(dsec("Vulnerability Mapping Notes", MAPPING_HINT, h("p", null, h("strong", { text: `Usage: ${d.mapping_usage}` }),
        h("span", { class: "muted small", text: { Allowed: " · this CWE can be used to map a CVE's root cause.", "Allowed-with-Review": " · can be used, after a closer look.", Discouraged: " · better to use a more specific CWE.", Prohibited: " · must not be used to map CVEs (a category or view)." }[d.mapping_usage] || "" }))));
      if ((d.demonstrative_examples || []).length) out.push(wide(dsec(`Demonstrative Examples (${d.demonstrative_examples.length})`, "MITRE's worked examples: the weak code, and how to fix it",
        h("div", { class: "rs-demos" }, d.demonstrative_examples.map((x, i) => h("article", { class: "rs-demo" },
          h("h5", { text: `Example ${i + 1}${x.title ? `: ${x.title}` : ""}` }), blocks(x.blocks)))))));
      if (observed) out.push(observed);
    } else {
      if ((d.execution_flow || []).length) {
        const phases = {};
        d.execution_flow.forEach((x) => { (phases[x.phase || "Steps"] = phases[x.phase || "Steps"] || []).push(x); });
        out.unshift(wide(dsec("Execution Flow", "How the attack runs: Explore → Experiment → Exploit", h("div", { class: "rs-flows" }, Object.entries(phases).map(([ph, steps]) => h("div", { class: "rs-flow" },
          h("h5", { class: `rs-phase ${ph.toLowerCase()}`, text: ph }), steps.map((x) => { const sp = stepParts(x); return h("div", { class: "rs-step" },
            h("span", { class: "rs-stepn", text: x.step || "•" }),
            h("div", { class: "rs-stepbody" }, sp.title ? h("strong", { class: "rs-steptitle", text: sp.title }) : null, sp.text ? h("p", { class: "rs-dtext", text: sp.text }) : null,
              x.techniques.length ? h("details", { class: "rs-techs" }, h("summary", { text: `Techniques (${x.techniques.length})` }), list2(x.techniques)) : null)); })))))));
      }
      if ((d.prerequisites || []).length) out.push(dsec("Prerequisites", "", list2(d.prerequisites)));
      if ((d.skills_required || []).length) out.push(dsec("Skills Required", "", d.skills_required.map((x) => h("div", { class: "rs-ditem" },
        x.level ? h("span", { class: `cvd-pill rs-level ${x.level.toLowerCase()}`, text: `${x.level} level` }) : null, h("p", { class: "rs-dtext", text: x.text })))));
      if ((d.resources_required || []).length) out.push(dsec("Resources Required", "", list2(d.resources_required)));
      if ((d.indicators || []).length) out.push(dsec("Indicators", "Signs the attack is happening", list2(d.indicators)));
      if ((d.consequences || []).length) out.push(dsec("Consequences", "Scope = the security property affected; Impact = what an attacker gains",
        table(["Scope", "Impact"], d.consequences.map((c) => [c.scopes.join(", "), [c.impacts.join(", "), c.note ? h("div", { class: "muted small", text: c.note }) : null]]))));
      if ((d.mitigations || []).length) out.push(dsec("Mitigations", "", (d.mitigations_blocks || []).length
        ? d.mitigations_blocks.map((b) => h("div", { class: "rs-ditem" }, blocks(b))) : list2(d.mitigations)));
      if ((d.example_instances || []).length) out.push(wide(dsec(`Example Instances (${d.example_instances.length})`, "", h("div", { class: "rs-demos" },
        d.example_instances.map((x, i) => h("article", { class: "rs-demo" }, d.example_instances.length > 1 ? h("h5", { text: `Example ${i + 1}` }) : null,
          blocks((d.example_instances_blocks || [])[i] || x)))))));
      if ((p.categories || []).length) out.push(dsec("Memberships", "CAPEC's views 1000 (Mechanisms of Attack) and 3000 (Domains of Attack); click to list the others",
        p.categories.map((c) => h("div", { class: "rs-sub" }, h("span", { class: "muted small", text: `CAPEC-${c.view_id} ${c.view}` }),
          h("div", { class: "chips" }, h("button", { type: "button", class: "kw cvx-chip", title: "List the attack patterns in this category", text: `CAPEC-${c.id} ${c.name}`,
            onclick: () => listBy("capec", c.view_id === 1000 ? { mechanism: c.id, domain: 0 } : { domain: c.id, mechanism: 0 }) }))))));
    }
    const tops = out.filter((x) => x.classList.contains("wide") && x === out[0] && p.kind !== "cwe");
    const bottoms = out.filter((x) => x.classList.contains("wide") && !tops.includes(x));
    const normal = out.filter((x) => !x.classList.contains("wide"));
    normal.forEach((x, i) => { x.dataset.i = String(i); });
    const root = h("div", { class: "rs-details" }, tops, normal.length ? h("div", { class: "rs-dcols" }, h("div", { class: "rs-dcol" }, normal)) : null, bottoms);
    if (normal.length) {
      requestAnimationFrame(() => packDetails(root));
      if (window.ResizeObserver) { let t = 0; const ro = new ResizeObserver(() => { clearTimeout(t); t = setTimeout(() => { if (!root.isConnected) { ro.disconnect(); return; } packDetails(root); }, 120); }); ro.observe(root); }
    }
    return out.length ? [root, h("p", { class: "muted small", text: `From ${site}, read with the weekly ${p.kind === "cwe" ? "CWE" : "CAPEC"} download (lists up to 50 items, text up to 2,000 characters).` })]
      : h("p", { class: "muted", text: `${site} gives no detail sections for it yet.` });
  }

  /** A technique page's sub-techniques: a click filters the page's CVE list to that sub-technique (again = back to all). */
  function subRows(p, subs) {
    const box = h("div", { class: "rs-mini rs-subpick" }, subs.map((r) => h("div", { class: `rs-mini-row rs-subrow-pick${rs.cveSub && rs.cveSub.id === r.id ? " on" : ""}`, "data-id": r.id, role: "button", tabindex: "0",
      title: `List only ${r.id} ${r.name}'s CVEs on the left`, onclick: () => pickSub(r, false), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pickSub(r, false); } } },
      h("span", null, h("strong", { class: "mono", text: r.id }), ` ${r.name}`),
      h("span", { class: "n muted small", text: `${num(r.cves)} CVEs` }),
      r.kev ? h("button", { type: "button", class: "n small kev-n link-btn", title: `List only ${r.id}'s actively exploited (KEV) CVEs`, text: `${num(r.kev)} KEV`, onclick: (e) => { e.stopPropagation(); pickSub(r, true); } })
        : h("span", { class: "n small muted", text: "0 KEV" }),
      h("button", { type: "button", class: "link-btn small rs-subopen", title: `Open ${r.id}'s own page`, "aria-label": `Open ${r.id}'s page`, text: "↗", onclick: (e) => { e.stopPropagation(); openPage("technique", r.id, r.id); } }))));
    return box;
  }
  /** Filter the open technique page's CVE list to one sub-technique (kev: only its KEV CVEs); the same one again clears it. */
  function pickSub(r, kev) {
    const ctx = rs.cveCtx;
    if (!ctx || !ctx.list.isConnected) return;
    const same = rs.cveSub && rs.cveSub.id === r.id && (!kev || rs.pageKev);
    if (same) { clearSub(); return; }
    const setKev = kev && !rs.pageKev;  // its KEV number turned "only KEV" on: going back turns it off again
    rs.cveSub = { id: r.id, name: r.name, setKev: setKev || Boolean(rs.cveSub && rs.cveSub.setKev && rs.pageKev) };
    if (kev) rs.pageKev = true;
    syncSub();
    loadCves(ctx.kind, ctx.id, ctx.list, false);
  }
  /** Back to the technique's own CVE list, as it was before a sub-technique was picked. */
  function clearSub() {
    const ctx = rs.cveCtx;
    if (rs.cveSub && rs.cveSub.setKev) rs.pageKev = false;
    rs.cveSub = null;
    syncSub();
    if (ctx && ctx.list.isConnected) loadCves(ctx.kind, ctx.id, ctx.list, false);
  }
  function syncSub() {
    const ctx = rs.cveCtx;
    if (!ctx) return;
    (rs.host || document).querySelectorAll(".rs-subrow-pick").forEach((x) => x.classList.toggle("on", Boolean(rs.cveSub) && x.dataset.id === rs.cveSub.id));
    if (ctx.kevBtn) { ctx.kevBtn.classList.toggle("on", rs.pageKev); ctx.kevBtn.classList.toggle("kev-on", rs.pageKev); ctx.kevBtn.setAttribute("aria-pressed", String(rs.pageKev)); }
    fill(ctx.subBar, rs.cveSub ? [h("span", null, "Showing only ", h("strong", { class: "mono", text: rs.cveSub.id }), ` ${rs.cveSub.name}'s CVEs`),
      h("button", { type: "button", class: "btn small", title: `Back to all of ${ctx.id}'s CVEs`, text: `✕ Back to all of ${ctx.id}`, onclick: clearSub })] : null);
    ctx.subBar.hidden = !rs.cveSub;
  }

  function linksFor(p) {
    const out = [];
    const statRows = (rows, kind) => h("div", { class: "rs-mini" }, rows.map((r) => prefetchOn(h("button", { type: "button", class: "rs-mini-row", onclick: () => openPage(kind, r.id, r.label) },
      h("span", null, h("strong", { class: "mono", text: r.label }), r.name ? ` ${r.name}` : ""), h("span", { class: "n muted small", text: `${num(r.cves)} CVEs` }),
      h("span", { class: `n small${r.kev ? " kev-n" : " muted"}`, text: `${num(r.kev)} KEV` })), kind, r.id)));
    if (p.kind === "cwe") {
      if (p.views && p.views["1000"]) rs.treeView = `CWE-1000 ${p.views["1000"]}`;
      out.push(sec("Relationships", p.relations === null ? pending("ChildOf / ParentOf relationships come with the CWE hierarchy data (on the next CVE sync after the update).")
        : family(p.relations, "cwe")));
      out.push(sec(`Related Attack Patterns (CAPEC) (${p.capecs.length})`, p.capecs.length ? h("div", { class: "chips" }, p.capecs.map((c) => go("capec", c.id, `CAPEC-${c.id} ${c.name}`)))
        : (p.data.capec ? h("p", { class: "muted small", text: "None listed by MITRE." }) : pending("CAPEC comes with the new CVE data."))));
      out.push(sec(`ATT&CK Techniques (${p.techniques.length})`, p.techniques.length ? [h("div", { class: "chips" }, p.techniques.map((t) => h("span", { class: "rs-chipwrap" },
        go("technique", t.id, `${t.id} ${t.name || ""}`.trim()), tag("derived", `${DERIVED}${t.capecs.length ? ` (via CAPEC-${t.capecs.join(", CAPEC-")})` : ""}`)))),
      h("p", { class: "muted small", text: "Through its Related Attack Patterns' Taxonomy Mappings to ATT&CK." })]
        : h("p", { class: "muted small", text: "No CAPEC Taxonomy Mapping to ATT&CK for it." })));
    } else if (p.kind === "capec") {
      out.push(sec("Relationships", p.relations === null ? pending("ChildOf / ParentOf relationships come with the CAPEC update.") : family(p.relations, "capec")));
      out.push(sec(`Related Weaknesses (CWE) (${p.cwes.length})`, p.cwes.length ? statRows(p.cwes, "cwe") : h("p", { class: "muted small", text: "None listed." })));
      out.push(sec(`ATT&CK Techniques (${p.techniques.length})`, p.techniques.length ? [h("div", { class: "chips" }, p.techniques.map((t) => go("technique", t.id, `${t.id} ${t.name || ""}`.trim()))),
        h("p", { class: "muted small", text: "From CAPEC's Taxonomy Mappings to ATT&CK." })]
        : h("p", { class: "muted small", text: "No Taxonomy Mapping to ATT&CK." })));
    } else {
      if (p.parent && !p.path) out.push(sec("Sub-technique of", h("div", { class: "chips" }, go("technique", p.parent, `${p.parent} ${p.parent_name || ""}`.trim()))));
      if ((p.subtechniques || []).length) out.push(sec(`Sub-techniques (${p.subtechniques.length})`, subRows(p, p.subtechniques),
        h("p", { class: "muted small", text: "As attack.mitre.org lists them, each with its own CVEs (curated + derived). Click one to list only its CVEs on the left (its KEV number: only its KEV CVEs); click it again, or ✕ above the list, for all of them. ↗ opens its page." })));
      out.push(sec(`Weaknesses (CWE) that lead to it (${p.cwes.length})`, p.cwes.length ? [statRows(p.cwes, "cwe"), h("p", { class: "muted small", text: `All derived. ${DERIVED}.` })]
        : h("p", { class: "muted small", text: "None: its CVEs are curated mappings only." })));
      out.push(sec(`Attack Patterns (CAPEC) (${p.capecs.length})`, p.capecs.length ? h("div", { class: "chips" }, p.capecs.map((c) => go("capec", c.id, `CAPEC-${c.id} ${c.name}`)))
        : h("p", { class: "muted small", text: "None." })));
      out.push(sec(`Groups (ATT&CK) (${p.groups.length})`, p.groups.length ? h("div", { class: "chips" }, p.groups.map((g) => h("button", { type: "button", class: "kw cvx-chip",
        title: "A group MITRE ATT&CK lists as using this technique (or one of its sub-techniques)",
        text: `${g.name} (${g.id})`, onclick: () => (g.entity_id && FW.actors ? FW.actors.openDrawer(g.entity_id) : null) }))) : h("p", { class: "muted small", text: "MITRE lists no group." })));
      if (p.d3fend !== undefined && FW.d3fend) out.push(FW.d3fend.countermeasures(p.d3fend, kit(), { none: "D3FEND maps no countermeasure to this technique ID (it maps sub-techniques on their own).",
        note: "MITRE D3FEND's Defensive Techniques that act on the same Digital Artifacts as this technique." }));
    }
    out.push(actorsSection(p));
    out.push(sec("Vendors with the most of these CVEs", p.vendors.length ? h("div", { class: "chips" }, p.vendors.map((v) => h("button", { type: "button", class: "kw cvx-chip",
      text: `${v.name} · ${num(v.cves)}`, onclick: () => openPage("vendor", v.id, v.name) }))) : h("p", { class: "muted small", text: "None listed." })));
    return out;
  }

  /** "Threat actors and these CVEs": exploiting (curated / stated) first, then those only named alongside them. */
  function actorsSection(p) {
    const actorChip = (a, n) => h("button", { type: "button", class: "kw cvx-chip", title: `${plural(n, "CVE")} · ${a.confidence} · open its actor page`,
      text: `${a.name.replace(/\s*\([^)]*\)\s*$/, "")} · ${num(n)}`, onclick: () => FW.actors && FW.actors.openDrawer(a.id) });
    const exploiting = (p.actors || []).filter((a) => a.exploits !== false), alongside = (p.actors || []).filter((a) => a.exploits === false);
    return sec("Threat actors and these CVEs", p.actors === null ? pending("actor ↔ CVE links come with the new CVE data.")
      : !p.actors.length ? h("p", { class: "muted small", text: "None recorded." })
        : [exploiting.length ? h("div", { class: "rs-sub" }, h("span", { class: "muted small", title: "Curated links (CTID / CISA KEV) or articles that say the actor exploited the CVE; the same rule as the 🎭 Actors columns", text: `Exploiting them (${exploiting.length})` }),
          moreChips(exploiting, (a) => actorChip(a, a.exploited !== undefined ? a.exploited : a.cves))) : null,
        alongside.length ? h("div", { class: "rs-sub" }, h("span", { class: "muted small", title: "Named in the same articles as the CVE: a lead to check, not proof", text: `Only named alongside them (${alongside.length})` }),
          moreChips(alongside, (a) => actorChip(a, a.cves))) : null]);
  }
  /** Chips: the first `first`, then "Show all" for the rest. */
  function moreChips(items, fn, first = 24) {
    if (items.length <= first + 4) return h("div", { class: "chips" }, items.map(fn));
    const box = h("div", { class: "chips" }, items.slice(0, first).map(fn));
    const btn = h("button", { type: "button", class: "link-btn small", text: `Show all ${num(items.length)}`,
      onclick: () => { items.slice(first).forEach((x) => box.insertBefore(fn(x), btn)); btn.remove(); } });
    box.append(btn);
    return box;
  }
  /** What d3fend.js needs from this file: the page cache, filters, the CVE list, actor chips and navigation. */
  function kit() {
    return {
      cget, fq, num, plural, skeleton, pending, sec, filterBar, cveSection, loadCves, actorsSection, save,
      sync: (mode) => sync(mode),
      openPage,
      openD3: (key) => { rs.view = "d3fend"; rs.d3.page = key; save(); render(); sync(); },
      toMatrix: (opts) => { rs.view = "d3fend"; Object.assign(rs.d3, opts || {}, { page: null }); save(); render(); sync(); },
      openGhsa: (page) => { rs.view = "ghsa"; rs.gh.page = page || null; save(); render(); sync(); },
    };
  }

  // CWE / CAPEC relationship natures, shown as the sources write them; the plain-language hint goes in the tooltip.
  const NATURE = { ChildOf: "a more specific form of the entry it points to", ParentOf: "a more general form of the entries it points to",
    MemberOf: "listed in this category or view", CanPrecede: "can lead to (come before) it", CanFollow: "can come after it", PeerOf: "a similar entry at another level",
    CanAlsoBe: "can also be seen as it", Requires: "needs it to happen", RequiredBy: "is needed by it", Overlaps: "partly the same as it", StartsWith: "a chain that starts with it" };
  /** A weakness's or attack pattern's Relationships, labelled with CWE / CAPEC's own natures (ChildOf, ParentOf…). */
  function family(rel, kind) {
    const pre = kind === "cwe" ? "CWE" : "CAPEC";
    const chip = (r, extra) => go(kind, r.id, `${pre}-${r.id} ${r.name || ""}`.trim() + (extra || ""));
    const label = (term, hint, count) => h("span", { class: "rs-nature small", title: hint }, h("strong", { class: "mono", text: term }), count === undefined ? null : h("span", { class: "muted", text: ` (${num(count)})` }),
      h("span", { class: "muted", text: ` · ${hint}` }));
    const group = (head, rows, fn) => (rows && rows.length ? h("div", { class: "rs-sub" }, head, h("div", { class: "chips" }, rows.map(fn))) : null);
    const view = kind === "cwe" ? ` in ${rs.treeView || "CWE-1000"}` : "";
    const byNature = {};
    (rel.related || []).forEach((r) => { (byNature[r.nature] = byNature[r.nature] || []).push(r); });
    const parts = [
      group(label("ChildOf", `its parent${rel.parents.length > 1 ? "s" : ""}: more general ${kind === "cwe" ? "weakness" : "pattern"}${rel.parents.length > 1 ? "es" : ""}${view}`, rel.parents.length), rel.parents,
        (r) => chip(r, r.ordinal === "Primary" && rel.parents.length > 1 ? " · Primary" : "")),
      group(label("ParentOf", `its children: more specific entries${view}`, (rel.children || []).length), rel.children, (r) => chip(r)),
      kind === "cwe" ? group(label("MemberOf / ChildOf", "where CWE-1003 (Weaknesses for Simplified Mapping of Published Vulnerabilities, the view NVD and CNAs map to) puts it"), rel.nvd, (r) => chip(r)) : null,
      ...Object.entries(byNature).map(([nature, rows]) => group(label(nature, NATURE[nature] || "related entry", rows.length), rows, (r) => chip(r))),
    ].filter(Boolean);
    return parts.length ? parts : h("p", { class: "muted small", text: kind === "cwe" ? "No ChildOf relationship in CWE-1000: a Pillar (top level), or an entry outside that view." : "None listed." });
  }

  function cveSection(kind, id, list) {
    const sort = h("select", { "aria-label": "Sort CVEs" }, CVE_SORTS.map(([v, l]) => h("option", { value: v, text: l, selected: v === rs.cveSort })));
    sort.addEventListener("change", () => { rs.cveSort = sort.value; loadCves(kind, id, list, false); });
    const kev = h("button", { type: "button", class: `chip-toggle${rs.pageKev ? " on kev-on" : ""}`, "aria-pressed": String(rs.pageKev), title: "List only the CVEs in CISA's Known Exploited Vulnerabilities catalog",
      text: "Only actively exploited (KEV)", onclick: () => {
        if (rs.page && rs.kevToggle && kind === rs.page.kind) { rs.kevToggle(); return; }  // a Pivot page: also updates its KEV tile
        rs.pageKev = !rs.pageKev; kev.classList.toggle("on", rs.pageKev); kev.classList.toggle("kev-on", rs.pageKev); kev.setAttribute("aria-pressed", String(rs.pageKev)); loadCves(kind, id, list, false);
      } });
    const subBar = h("div", { class: "rs-subfilter", hidden: true });
    rs.cveCtx = { kind, id, list, subBar, kevBtn: kev };
    if (kind === "technique") queueMicrotask(syncSub);
    return h("section", { class: "cvd-sec rs-cvesec" }, h("div", { class: "rs-cvebar" }, h("h4", { text: "CVEs" }), kev, sort), subBar, list);
  }

  async function loadCves(kind, id, list, append) {
    if (!append) fill(list, skeleton(6));
    const sub = kind === "technique" && rs.cveSub && rs.cveCtx && rs.cveCtx.list === list ? rs.cveSub : null;  // a sub-technique picked on its parent's page
    const d = await guarded(() => cget(cvesUrl(kind, sub ? sub.id : id, rs.cveSort, append ? list.querySelectorAll(".rs-cve").length : 0)));
    if (!d || !list.isConnected) return;
    const rows = d.items.map((c) => h("button", { type: "button", class: `rs-cve${c.kev ? " is-kev" : ""}`, title: "Open the CVE's details", onclick: () => FW.explorer && FW.explorer.openCveDrawer(c.id) },
      h("span", { class: "rs-cve-id" }, h("strong", { class: "mono", text: c.id }), cvssBadges(c),
        c.kev ? kevPill(c.kev_ransomware) : null,
        kind === "technique" ? tag(c.via, c.via === "curated" ? "Mapped by a person (CTID / KEV)" : DERIVED) : null),
      h("span", { class: "rs-epss", title: c.epss === null || c.epss === undefined ? "No EPSS score" : `EPSS ${pct(c.epss)} · percentile ${pct(c.epss_pct)}` },
        h("span", { class: "small", text: `EPSS ${pct(c.epss)}` }), h("span", { class: "cvd-bar" }, h("span", { style: { "--v": String(c.epss || 0) } }))),
      h("span", { class: "rs-cve-sum muted small", text: `${kind === "capec" ? `via ${c.via} · ` : (kind === "vendor" || kind === "d3fend") && c.via ? `${c.via} · ` : ""}${fmtDate(c.published)} · ${c.summary || ""}` })));
    const more = d.offset + d.items.length < d.total ? h("button", { type: "button", class: "btn rs-more", text: `Show more (${num(d.total - d.offset - d.items.length)} left)`,
      onclick: (e) => { e.currentTarget.remove(); loadCves(kind, id, list, true); } }) : null;
    if (append) { list.append(...rows); if (more) list.append(more); return; }
    fill(list, h("p", { class: "muted small", text: `${plural(d.total, "CVE")}${sub ? ` of ${sub.id} ${sub.name}` : ""}${rs.pageKev ? " actively exploited (in CISA KEV)" : ""}${kind === "capec" ? " through the weaknesses it exploits (derived)" : kind === "d3fend" ? " behind the ATT&CK techniques it counters (curated, or derived through their weakness)" : ""} · ${(CVE_SORTS.find(([k]) => k === d.sort) || CVE_SORTS[0])[1].toLowerCase()}` }),
      d.items.length ? rows : h("p", { class: "muted", text: "None match these filters." }), more);
  }

  // ===================================================================== tab lifecycle
  function show() {
    booted = true;
    const wasVisible = rs.visible;
    rs.visible = true;
    if (linkTo && ok) { const { route, trail } = linkTo; linkTo = null; apply(route, trail); sync("replace"); return; }
    render();
    if (!wasVisible) sync(firstShow ? "replace" : "push");  // entering Research adds one entry, so the browser's Back returns to the tab before
    firstShow = false;
  }
  function hide() {
    booted = true;
    firstShow = false;
    const mode = FW.currentMode();
    if (mode && mode !== "research") otherMode = mode;
    if (rs.visible && parseHash(location.hash)) history.pushState(null, "", location.pathname + location.search);  // leaving: drop #research
    rs.visible = false;
    if (linkTo && ok) setTimeout(() => FW.setMode("research"), 0);  // a #research link was opened: show it, whatever tab the app restored
  }
  /** Open a sub-view (pivot, cves, actors, matrix) from anywhere. */
  function view(name) {
    if (VIEWS.some(([k]) => k === name)) { rs.view = name; save(); }
    if (name === "cves" && !applying) sub.cve = null;  // opened from elsewhere (a list, or a CVE without its own entry)
    if (FW.currentMode() !== "research") FW.setMode("research"); else { render(); sync(); }
  }
  /** Open a weakness / attack pattern / technique / vendor page from anywhere. */
  function open(kind, id, label) {
    if (kind === "d3fend") { rs.view = "d3fend"; rs.d3.page = id || null; if (FW.currentMode() !== "research") FW.setMode("research"); else { render(); sync(); } return; }
    if (!KINDS.some(([k]) => k === kind)) return;
    rs.trail = [];
    rs.page = { kind, id };
    rs.trail.push({ kind, id, label: label || defaultLabel(kind, id) });
    rs.view = "pivot";
    if (FW.currentMode() !== "research") FW.setMode("research"); else { render(); sync(); }
  }

  // A pasted / bookmarked #research/... link opens there once the tab is known to exist.
  const linked = parseHash(location.hash);
  if (linked) linkTo = { route: linked, trail: null };

  // Show the tab only on a server that has the /research API.
  let ok = null;
  const ready = api("GET", "/research/status").then((s) => { ok = true; rs.data = s.data || {}; rs.d3ok = s.d3fend === true; rs.ghok = s.ghsa === true; const b = document.querySelector("#modeResearch"); if (b) b.hidden = false; })
    .catch(() => { ok = false; linkTo = null; });
  /** Open the D3FEND matrix coloured by an ATT&CK Group's techniques (from an actor page). */
  function d3fendFor(group, name) {
    rs.view = "d3fend";
    Object.assign(rs.d3, { page: null, group: group || "", groupName: name || "", colour: group ? "group" : "counters" });
    if (FW.currentMode() !== "research") FW.setMode("research"); else { render(); sync(); }
  }
  /** Open a GitHub advisory (GHSA ID) or a package page ("pkg:npm:lodash") from anywhere, e.g. a CVE's details. */
  function openGhsa(page) {
    const dr = document.querySelector("#drawer");
    if (dr) dr.hidden = true;
    rs.view = "ghsa";
    rs.gh.page = page && GH_PAGE.test(page) ? page : null;
    if (FW.currentMode() !== "research") FW.setMode("research"); else { render(); sync(); }
  }
  FW.research = { show, hide, view, open, ready, track, back, d3fendFor, openGhsa, available: () => ok === true, d3fend: () => rs.d3ok, ghsa: () => rs.ghok };
  ready.then(() => {
    if (!ok) return;
    if (linkTo && booted) { if (FW.currentMode() === "research") show(); else FW.setMode("research"); return; }
    if (FW.currentMode() === "research") render();
  });
})();
