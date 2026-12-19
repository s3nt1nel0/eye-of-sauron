/* Dashboards views: 🔎 CVE explorer + CVE detail, ▦ MITRE matrices (Enterprise / ICS / Mobile / ATLAS), 🩺 data-source
 * health, and the "since your last visit" KPI strip. Loaded after app.js and cve.js, before dashboard.js (which hosts the views).
 * Same rules as app.js: text via textContent only (h()), links via safeUrl, no inline script / style attributes. */
(function () {
  "use strict";
  const FW = window.FW;
  if (!FW) return;
  const { h, fill, api, guarded, toast, safeUrl, relTime, store } = FW;
  const fmtDate = (ts) => (ts ? FW.fmtDate(ts) : "—");
  const num = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString());
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : (many || one + "s")}`;
  const pct = (v, d = 1) => (v === null || v === undefined ? "—" : `${(Number(v) * 100).toFixed(d)}%`);
  const DAY = 86400;
  const nowS = () => Math.floor(Date.now() / 1000);
  const link = (url, text, cls) => { const u = safeUrl(url); return u ? h("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: cls, text }) : h("span", { text }); };
  const NO_DATA = "No data yet";
  /** The scrolling view that hosts these screens: 🔬 Research or 📊 Dashboards. */
  const scroller = () => document.querySelector(FW.currentMode && FW.currentMode() === "research" ? "#researchView" : "#dashboardView");
  FW.viewScroller = scroller;
  /** One line: "Parent tactic: [TA0002 Execution]" (every tactic, with its ID) and, for a sub-technique,
   * "Sub-technique of [T1059 …]". path = {tactics, technique, current, is_sub} from app/attack_path.py.
   * opts.onNode(node, kind) opens the parent technique (kind "technique") or a tactic (kind "tactic"; default: its page
   * of articles when it has one, else MITRE's page). */
  FW.attackPath = function (path, opts = {}) {
    if (!path || !path.technique) return null;
    const openTactic = (t) => (t.entity_id && FW.intel ? FW.intel.entityPage(t.entity_id) : window.open(safeUrl(t.url) || "about:blank", "_blank", "noopener,noreferrer"));
    const open = (node, kind) => (opts.onNode ? opts.onNode(node, kind) : kind === "tactic" ? openTactic(node) : null);
    const tag = (t) => h("button", { type: "button", class: "atk-tactic", title: `ATT&CK Tactic ${t.id}: ${t.name}\nOpen it`, onclick: () => open(t, "tactic") },
      t.id ? h("code", { text: t.id }) : null, t.name);
    return h("div", { class: "atk-line" },
      h("span", { class: "muted small", text: path.tactics.length > 1 ? "Tactics" : "Parent tactic" }), path.tactics.map(tag),
      path.is_sub ? [h("span", { class: "muted small", text: "· Sub-technique of" }),
        h("button", { type: "button", class: "link-btn atk-parent", title: "Open the technique it belongs to", text: `${path.technique.id} ${path.technique.name}`,
          onclick: () => open(path.technique, "technique") })] : null);
  };

  /** Matrix zoom, shared by ▦ ATT&CK and 🛡 D3FEND: "fit" squeezes every column on screen, "in" makes the text 44% bigger
   * and lets the matrix scroll sideways. Returns the toggle button; target is the element that gets the .mx-zoomed class. */
  FW.matrixZoom = function (target) {
    const KEY = "fw-mx-zoom";
    const btn = h("button", { type: "button", class: "btn small mx-zoombtn" });
    const set = (zoomed) => {
      target.classList.toggle("mx-zoomed", zoomed);
      btn.textContent = zoomed ? "－ Fit to screen" : "＋ Zoom in";
      btn.title = zoomed ? "Back to the whole matrix on one screen (smaller text)" : "Make the text 44% bigger; scroll sideways for the rest of the matrix";
      btn.setAttribute("aria-pressed", String(zoomed));
    };
    btn.addEventListener("click", () => { const z = !target.classList.contains("mx-zoomed"); store.set(KEY, z); set(z); });
    set(Boolean(store.get(KEY, false)));
    return btn;
  };
  /** Show one of the built-in views: CVEs and actors live in 🔬 Research (when this server has it), the rest in 📊 Dashboards. */
  function showView(view) {
    const rs = FW.research && FW.research.available() && (view === "cves" || view === "actors" || (view === "matrix" && FW.currentMode() === "research"));
    if (rs) { FW.research.view(view); return; }
    if (FW.currentMode() !== "dashboard") FW.setMode("dashboard");
    if (FW.dashboard) FW.dashboard.view(view);
  }
  /** A CWE / CAPEC / technique link: its 🔬 Research page when there is one, else MITRE's page. */
  const rsLink = (kind, id, text, url, cls) => (FW.research && FW.research.available()
    ? h("button", { type: "button", class: `link-btn${cls ? ` ${cls}` : ""}`, title: "Open its 🔬 Research page: its CVEs by KEV and EPSS, and where it leads", text, onclick: () => { const dr = document.querySelector("#drawer"); if (dr) dr.hidden = true; FW.research.open(kind, id); } })
    : link(url, text, cls));
  const sevBadge = (sev, score) => (FW.cve ? FW.cve.sevBadge(sev, score) : h("span", { text: `${sev} ${score ?? ""}` }));
  const ENV_LABEL = { it: "IT", ot: "OT / ICS", iot: "IoT", cloud: "Cloud" };
  const SEVS = [["CRITICAL", "Critical"], ["HIGH", "High"], ["MEDIUM", "Medium"], ["LOW", "Low"], ["UNSCORED", "Unscored"]];

  /** A "no data yet" note for a section whose data another sync adds later. */
  const pending = (what) => h("p", { class: "muted small xv-pending", text: `${NO_DATA}: ${what}` });

  // ===================================================================== CVE explorer state
  const DEFAULT_Q = { q: "", vendor: "", vendorLabel: "", product: "", productLabel: "", severity: [], kev: false, ransomware: false,
    exploited: false, epss_min: "", env: "", cwe: "", cweLabel: "", capec: "", technique: "", category: "", days: 0, range: null, rejected: false,
    exploit: "", sort: "newest" };
  const ex = {
    q: Object.assign({}, DEFAULT_Q, store.get("fw-cvx-q", {})),
    items: [], total: 0, data: null, ignored: [], facets: null, detail: null, host: null, loading: 0, scrollTop: 0,
    filtersOpen: false,
  };
  ex.q.q = "";  // the search text is not remembered between visits
  ex.q.exploited = false;  // a filter that no longer exists may still be in a saved state
  const saveQ = () => { const { q, ...rest } = ex.q; store.set("fw-cvx-q", rest); };

  function params(offset) {
    const q = ex.q, p = new URLSearchParams();
    if (q.q) p.set("q", q.q.slice(0, 120));
    if (q.vendor) p.set("vendor", q.vendor);
    if (q.product) p.set("product", q.product);
    q.severity.forEach((s) => p.append("severity", s));
    ["kev", "ransomware", "rejected"].forEach((k) => { if (q[k]) p.set(k, "true"); });  // the old "Exploited" filter is gone: actively exploited = in KEV
    if (q.epss_min !== "") p.set("epss_min", String(q.epss_min));
    ["env", "cwe", "capec", "technique", "category", "exploit"].forEach((k) => { if (q[k] !== "" && q[k] !== null) p.set(k, String(q[k])); });
    if (q.range) {
      const t = FW.dateRange.times(q.range);
      if (t.since) p.set("date_from", String(t.since));
      if (t.until) p.set("date_to", String(t.until));
    } else if (q.days) {
      p.set("date_from", String(nowS() - q.days * DAY));
    }
    p.set("sort", q.sort);
    p.set("offset", String(offset || 0));
    p.set("limit", "50");
    return p.toString();
  }

  async function runSearch(append) {
    const ticket = ++ex.loading;
    const offset = append ? ex.items.length : 0;
    let r;
    try { r = await api("GET", `/dash/cves?${params(offset)}`); } catch (err) { if (ticket === ex.loading) showListError(err.message); return; }
    if (ticket !== ex.loading) return;  // a newer search won
    ex.items = append ? ex.items.concat(r.items) : r.items;
    ex.total = r.total; ex.data = r.data; ex.ignored = r.ignored || [];
    if (r.sort !== ex.q.sort) ex.q.sort = r.sort;
    drawResults();
  }

  function showListError(msg) {
    const list = ex.host && ex.host.querySelector(".cvx-list");
    if (list) fill(list, h("p", { class: "error", text: msg }));
  }

  function setQ(patch, keepDetail) {
    Object.assign(ex.q, patch);
    saveQ();
    if (!keepDetail) ex.detail = null;
    if (ex.host) renderCves(ex.host);
  }

  // ===================================================================== CVE explorer UI
  async function renderCves(host) {
    ex.host = host;
    if (ex.detail) { renderDetailPage(host, ex.detail); return; }
    if (!ex.facets) ex.facets = await api("GET", "/dash/cves/facets").catch(() => ({ cwes: [], categories: [], capec: [], data: {} }));
    const q = ex.q, data = ex.facets.data || {};
    const input = h("input", { type: "search", class: "cvx-input", value: q.q, maxlength: 120, autocomplete: "off", spellcheck: "false",
      placeholder: "CVE ID, vendor, product or words…", "aria-label": "Search CVEs by ID, vendor, product or words" });
    const sugg = h("div", { class: "cvx-suggest", role: "listbox", hidden: true });
    let tSearch = null, tSuggest = null;
    input.addEventListener("input", () => {
      ex.q.q = input.value.trim();
      clearTimeout(tSearch); tSearch = setTimeout(() => { drawActive(); runSearch(false); }, 350);
      clearTimeout(tSuggest); tSuggest = setTimeout(() => suggest(input.value, sugg), 200);
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault(); sugg.hidden = true;
        const v = input.value.trim().toUpperCase();
        if (/^CVE-\d{4}-\d{4,7}$/.test(v)) { openDetail(v); return; }
        clearTimeout(tSearch); runSearch(false);
      } else if (e.key === "Escape") { sugg.hidden = true; } else if (e.key === "ArrowDown") {
        const first = sugg.querySelector("button"); if (first && !sugg.hidden) { e.preventDefault(); first.focus(); }
      }
    });
    input.addEventListener("blur", () => setTimeout(() => { if (!sugg.contains(document.activeElement)) sugg.hidden = true; }, 150));

    const sortSel = h("select", { "aria-label": "Sort CVEs" },
      [["newest", "Newest first"], ["oldest", "Oldest first"], ["score", "Highest CVSS"], ["kev_added", "Recently added to KEV"],
        ["modified", "Recently changed"], ["epss", data.epss ? "Highest EPSS" : `Highest EPSS (${NO_DATA.toLowerCase()})`]]
        .map(([v, l]) => h("option", { value: v, text: l, selected: v === q.sort, disabled: v === "epss" && !data.epss })));
    sortSel.addEventListener("change", () => setQ({ sort: sortSel.value }));

    const nActive = activeChips().length - (q.q ? 1 : 0);
    const filtersBtn = h("button", { type: "button", class: `btn cvx-filters-btn${ex.filtersOpen ? " primary" : ""}`, "aria-expanded": String(ex.filtersOpen),
      text: `☰ Filters${nActive ? ` (${nActive})` : ""}`, onclick: () => { ex.filtersOpen = !ex.filtersOpen; renderCves(host); } });

    fill(host, h("div", { class: "cvx" },
      h("div", { class: "cvx-bar" },
        h("div", { class: "cvx-search" }, input, sugg),
        filtersBtn, sortSel),
      h("div", { class: `cvx-filters${ex.filtersOpen ? " open" : ""}` }, filterControls()),
      h("div", { class: "cvx-active" }),
      h("div", { class: "cvx-meta muted small" }),
      h("div", { class: "cvx-list" }, h("div", { class: "chart-loading", text: "Loading…" })),
      h("div", { class: "cvx-more" })));
    drawActive();
    if (host.dataset.scroll) { const v = scroller(); if (v) v.scrollTop = Number(host.dataset.scroll); delete host.dataset.scroll; }
    await runSearch(false);
  }

  async function suggest(text, box) {
    const t = text.trim();
    if (t.length < 2 || /^cve-/i.test(t)) { box.hidden = true; return; }
    const r = await api("GET", `/dash/cves/suggest?q=${encodeURIComponent(t.slice(0, 80))}`).catch(() => null);
    if (!r || (!r.vendors.length && !r.products.length)) { box.hidden = true; return; }
    const pick = (patch) => { box.hidden = true; setQ(Object.assign({ q: "" }, patch)); };
    fill(box,
      r.vendors.length ? h("div", { class: "cvx-sg-head", text: "Vendors" }) : null,
      r.vendors.map((v) => h("button", { type: "button", role: "option", onclick: () => pick({ vendor: v.key, vendorLabel: v.label, product: "", productLabel: "" }) },
        h("span", { text: v.label }), h("span", { class: "muted", text: plural(v.n, "CVE") }))),
      r.products.length ? h("div", { class: "cvx-sg-head", text: "Products" }) : null,
      r.products.map((p) => h("button", { type: "button", role: "option",
        onclick: () => pick({ vendor: p.vendor_key, vendorLabel: p.vendor_label, product: p.key, productLabel: p.label }) },
        h("span", { text: `${p.vendor_label} ${p.label}` }), h("span", { class: "muted", text: plural(p.n, "CVE") }))));
    box.querySelectorAll("button").forEach((b, i, all) => b.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" && all[i + 1]) { e.preventDefault(); all[i + 1].focus(); }
      if (e.key === "ArrowUp") { e.preventDefault(); (all[i - 1] || ex.host.querySelector(".cvx-input")).focus(); }
      if (e.key === "Escape") { box.hidden = true; ex.host.querySelector(".cvx-input").focus(); }
    }));
    box.hidden = false;
  }

  function toggle(label, key, title) {
    return h("button", { type: "button", class: `chip-toggle${ex.q[key] ? " on" : ""}`, "aria-pressed": String(Boolean(ex.q[key])), title, text: label,
      onclick: () => setQ({ [key]: !ex.q[key] }) });
  }

  /** A filter field you type into: suggestions from the server (every CWE, vendor or product, not a short list),
   * arrow keys to move, Enter or a click to pick. The chosen value shows in the box; ✕ or the chip clears it. */
  function typeahead(label, opts) {
    const input = h("input", { type: "search", value: opts.value || "", placeholder: opts.placeholder, maxlength: 80, autocomplete: "off", spellcheck: "false",
      "aria-label": label, "aria-autocomplete": "list", title: opts.title || "" });
    const box = h("div", { class: "cvx-suggest cvx-ta-list", role: "listbox", hidden: true });
    let t = null, seq = 0;
    const load = async () => {
      const my = ++seq;
      const items = await opts.fetch(input.value.trim()).catch(() => []);
      if (my !== seq || !input.isConnected) return;
      if (!items.length) { fill(box, h("div", { class: "cvx-sg-head", text: input.value.trim() ? "No match" : "Type to search" })); box.hidden = false; return; }
      fill(box, items.map((it) => {
        const [main, sub, n] = opts.show(it);
        return h("button", { type: "button", role: "option", onclick: () => { box.hidden = true; opts.pick(it); } },
          h("span", { class: "cvx-ta-main" }, h("span", { text: main }), sub ? h("span", { class: "muted small", text: ` ${sub}` }) : null),
          h("span", { class: "muted", text: n }));
      }));
      box.hidden = false;
      box.querySelectorAll("button").forEach((b, i, all) => b.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown" && all[i + 1]) { e.preventDefault(); all[i + 1].focus(); }
        if (e.key === "ArrowUp") { e.preventDefault(); (all[i - 1] || input).focus(); }
        if (e.key === "Escape") { box.hidden = true; input.focus(); }
      }));
    };
    input.addEventListener("input", () => { clearTimeout(t); t = setTimeout(load, 180); if (!input.value && opts.value) opts.clear(); });
    input.addEventListener("focus", () => { if (!opts.value) load(); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { const b = box.querySelector("button"); if (b && !box.hidden) { e.preventDefault(); b.focus(); } }
      else if (e.key === "Enter") { e.preventDefault(); const b = box.querySelector("button"); if (b && !box.hidden) b.click(); }
      else if (e.key === "Escape") box.hidden = true;
    });
    input.addEventListener("blur", () => setTimeout(() => { if (!box.contains(document.activeElement)) box.hidden = true; }, 150));
    return h("label", { class: "cvx-field cvx-ta" }, h("span", { class: "muted small", text: label }), h("div", { class: "cvx-ta-wrap" }, input, box));
  }

  function filterControls() {
    const q = ex.q, f = ex.facets, data = f.data || {};
    const sel = (label, key, options, opts = {}) => {
      const s = h("select", { "aria-label": label, disabled: opts.disabled, title: opts.title },
        options.map(([v, l]) => h("option", { value: v, text: l, selected: String(v) === String(q[key]) })));
      s.addEventListener("change", () => setQ({ [key]: opts.number && s.value !== "" ? Number(s.value) : s.value }));
      return h("label", { class: "cvx-field" }, h("span", { class: "muted small", text: label }), s);
    };
    const sevs = h("div", { class: "cvx-sevs", role: "group", "aria-label": "Severity" },
      SEVS.map(([v, l]) => {
        const on = q.severity.includes(v);
        return h("button", { type: "button", class: `chip-toggle sev-chip sev-${v.toLowerCase()}${on ? " on" : ""}`, "aria-pressed": String(on), text: l,
          onclick: () => setQ({ severity: on ? q.severity.filter((x) => x !== v) : [...q.severity, v] }) });
      }));
    const tech = h("input", { type: "text", value: q.technique, maxlength: 20, placeholder: "T1190", disabled: !data.attack, "aria-label": "ATT&CK technique ID",
      title: data.attack ? "CVEs mapped to this ATT&CK technique (or its sub-techniques)" : `${NO_DATA}: CVE → ATT&CK mappings come with the new CVE data` });
    tech.addEventListener("change", () => {
      const v = tech.value.trim().toUpperCase();
      if (v && !/^(AML\.)?T\d{4}(\.\d{3})?$/.test(v)) { toast("A technique ID looks like T1190 or T1059.001", true); return; }
      setQ({ technique: v });
    });
    const dateSel = h("select", { "aria-label": "Published" },
      [[0, "Any time"], [1, "Last 24 hours"], [7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"], [365, "Last year"]]
        .map(([v, l]) => h("option", { value: v, text: l, selected: !q.range && v === q.days })),
      h("option", { value: "custom", text: q.range ? `📅 ${FW.dateRange.label(q.range)}` : "📅 Custom range…", selected: Boolean(q.range) }));
    dateSel.addEventListener("change", async () => {
      if (dateSel.value === "custom") {
        const r = await FW.dateRange.pick(q.range, "CVEs published between");
        if (r === undefined) { renderCves(ex.host); return; }
        setQ({ range: r, days: 0 });
      } else setQ({ days: Number(dateSel.value), range: null });
    });
    return [
      h("div", { class: "cvx-frow" }, sevs,
        h("div", { class: "cvx-toggles" },
          toggle("🔥 Actively Exploited (KEV)", "kev", "Only actively exploited CVEs: those in CISA's Known Exploited Vulnerabilities (KEV) catalog"),
          toggle("☠ Ransomware", "ransomware", "KEV entries CISA marks as known ransomware use"))),
      h("div", { class: "cvx-frow cvx-grid" },
        sel("EPSS (chance of exploitation)", "epss_min", [["", "Any"], [0.01, "≥ 1%"], [0.1, "≥ 10%"], [0.5, "≥ 50%"], [0.9, "≥ 90%"]],
          { number: true, disabled: !data.epss, title: data.epss ? "" : `${NO_DATA}: EPSS scores come with the new CVE data` }),
        sel("Environment", "env", [["", "Any"], ...Object.entries(ENV_LABEL)],
          { disabled: !data.env, title: data.env ? `Relevance score ≥ ${f.env_threshold}` : `${NO_DATA}: environment scores come with the new CVE data` }),
        !data.lookup ? sel("Weakness (CWE)", "cwe", [["", "Any"], ...f.cwes.map((c) => [c.id, `CWE-${c.id}${c.name ? ` ${c.name}` : ""}`])], { number: true }) : null,  // an older server
        !data.lookup ? null : typeahead("Weakness (CWE)", { value: q.cwe !== "" ? `CWE-${q.cwe}${q.cweLabel ? ` ${q.cweLabel}` : ""}` : "", placeholder: "Number or name: 79, xss, sqli…",
          title: "Any weakness: type its number (79, CWE-79), part of its name or a common term (XSS, SQLi, path traversal)",
          fetch: async (t) => (await api("GET", `/dash/cves/lookup/cwes?q=${encodeURIComponent(t.slice(0, 80))}`)).items,
          show: (c) => [`CWE-${c.id} ${c.name || ""}`.trim(), c.aka && !(c.name || "").toLowerCase().includes(c.aka.toLowerCase()) ? `(${c.aka})` : "", plural(c.n, "CVE")],
          pick: (c) => setQ({ cwe: c.id, cweLabel: c.aka || c.name || "" }), clear: () => setQ({ cwe: "", cweLabel: "" }) }),
        !data.lookup ? null : typeahead("Vendor", { value: q.vendorLabel || q.vendor, placeholder: "Any part of the name: Microsoft, Fortinet…",
          title: "CVEs that affect this vendor's products",
          fetch: async (t) => (await api("GET", `/dash/cves/lookup/vendors?q=${encodeURIComponent(t.slice(0, 80))}`)).items,
          show: (v) => [v.label, "", plural(v.n, "CVE")],
          pick: (v) => setQ({ vendor: v.key, vendorLabel: v.label, product: "", productLabel: "" }), clear: () => setQ({ vendor: "", vendorLabel: "", product: "", productLabel: "" }) }),
        !data.lookup ? null : typeahead("Product", { value: q.productLabel || q.product, placeholder: q.vendor ? `A ${q.vendorLabel || q.vendor} product…` : "Any product: Exchange, FortiOS…",
          title: q.vendor ? "Only this vendor's products are suggested" : "Pick a product; its vendor is set with it",
          fetch: async (t) => (await api("GET", `/dash/cves/lookup/products?${new URLSearchParams({ q: t.slice(0, 80), vendor: q.vendor || "" })}`)).items,
          show: (p) => [q.vendor ? p.label : `${p.vendor_label} ${p.label}`, "", plural(p.n, "CVE")],
          pick: (p) => setQ({ vendor: p.vendor_key, vendorLabel: p.vendor_label, product: p.key, productLabel: p.label }), clear: () => setQ({ product: "", productLabel: "" }) }),
        !data.lookup ? null : sel("Public exploit", "exploit", [["", "Any"], ["any", "Has a public exploit"], ["msf", "Has a Metasploit module"], ["edb", "Has an Exploit-DB entry"], ["both", "Has both"]],
          { disabled: !data.exploits, title: data.exploits ? "Metasploit (Rapid7) modules and Exploit-DB (OffSec) entries" : `${NO_DATA}: Metasploit and Exploit-DB come with the next update` }),
        sel("Attack pattern (CAPEC)", "capec", [["", "Any"], ...f.capec.map((c) => [c.id, `CAPEC-${c.id} ${c.name}`])],
          { number: true, disabled: !data.capec, title: data.capec ? "" : `${NO_DATA}: CAPEC comes with the new CVE data` }),
        h("label", { class: "cvx-field" }, h("span", { class: "muted small", text: "ATT&CK technique" }), tech),
        sel("Category", "category", [["", "Any"], ...f.categories.map((c) => [c.slug, c.name])]),
        h("label", { class: "cvx-field" }, h("span", { class: "muted small", text: "Published" }), dateSel),
        h("label", { class: "cvx-field cvx-check" }, h("input", { type: "checkbox", checked: q.rejected, onchange: (e) => setQ({ rejected: e.currentTarget.checked }) }),
          h("span", { text: "Include rejected CVEs" }))),
    ];
  }

  function activeChips() {
    const q = ex.q, out = [];
    const chip = (text, patch) => out.push({ text, patch });
    if (q.q) chip(`“${q.q}”`, { q: "" });
    if (q.vendor) chip(`Vendor: ${q.vendorLabel || q.vendor}`, { vendor: "", vendorLabel: "", product: "", productLabel: "" });
    if (q.product) chip(`Product: ${q.productLabel || q.product}`, { product: "", productLabel: "" });
    q.severity.forEach((s) => chip((SEVS.find(([v]) => v === s) || [s, s])[1], { severity: q.severity.filter((x) => x !== s) }));
    if (q.kev) chip("Actively Exploited (KEV)", { kev: false });
    if (q.ransomware) chip("Ransomware", { ransomware: false });
    if (q.epss_min !== "") chip(`EPSS ≥ ${pct(q.epss_min, 0)}`, { epss_min: "" });
    if (q.env) chip(`Environment: ${ENV_LABEL[q.env]}`, { env: "" });
    if (q.cwe !== "") chip(`CWE-${q.cwe}${q.cweLabel ? ` ${q.cweLabel}` : ""}`, { cwe: "", cweLabel: "" });
    if (q.exploit) chip({ any: "Has a public exploit", msf: "Has a Metasploit module", edb: "Has an Exploit-DB entry", both: "Metasploit + Exploit-DB" }[q.exploit] || q.exploit, { exploit: "" });
    if (q.capec !== "") chip(`CAPEC-${q.capec}`, { capec: "" });
    if (q.technique) chip(`ATT&CK ${q.technique}`, { technique: "" });
    if (q.category) chip(`Category: ${((ex.facets && ex.facets.categories) || []).find((c) => c.slug === q.category)?.name || q.category}`, { category: "" });
    if (q.range) chip(`Published ${FW.dateRange.label(q.range)}`, { range: null });
    else if (q.days) chip(`Published: last ${q.days === 1 ? "24 hours" : `${q.days} days`}`, { days: 0 });
    if (q.rejected) chip("Incl. rejected", { rejected: false });
    return out;
  }

  function drawActive() {
    const box = ex.host && ex.host.querySelector(".cvx-active");
    if (!box) return;
    const chips = activeChips();
    fill(box, chips.map((c) => h("button", { type: "button", class: "kw cvx-chip", title: "Remove this filter", text: `${c.text} ✕`, onclick: () => setQ(c.patch) })),
      chips.length > 1 ? h("button", { type: "button", class: "link-btn small", text: "Clear all", onclick: () => setQ(Object.assign({}, DEFAULT_Q, { sort: ex.q.sort })) }) : null);
  }

  function drawResults() {
    const host = ex.host;
    if (!host) return;
    const list = host.querySelector(".cvx-list"), meta = host.querySelector(".cvx-meta"), more = host.querySelector(".cvx-more");
    if (!list) return;
    const missing = [];
    const d = ex.data || {};
    if (!d.epss) missing.push("EPSS");
    if (!d.env) missing.push("environment scores");
    if (!d.capec) missing.push("CAPEC");
    if (!d.attack) missing.push("ATT&CK mappings");
    fill(meta, h("strong", { text: plural(ex.total, "CVE") }),
      ex.ignored.length ? h("span", { class: "warn-text", text: ` · ignored for now (no data yet): ${ex.ignored.join(", ")}` }) : null,
      missing.length ? h("span", { text: ` · ${missing.join(", ")}: no data yet` }) : null);
    if (!ex.items.length) {
      fill(list, h("div", { class: "chart-empty", text: ex.q.q && /^CVE-/i.test(ex.q.q) ? "No CVE with that ID is stored. NVD may not have published it yet." : "No CVEs match these filters." }));
      fill(more);
      return;
    }
    const cvss = ex.items[0].cvss3 !== undefined;  // a server that sends CVSS v3 and v4 apart
    const xp = cvss && ex.items[0].exploits !== undefined && Boolean(FW.exploits);  // a server with Metasploit / Exploit-DB data
    list.classList.toggle("has-cvss", cvss);
    list.classList.toggle("has-xp", xp);
    fill(list,
      h("div", { class: "cvx-head", "aria-hidden": "true" }, (cvss ? ["CVE", "CVSS v3", "CVSS v4", "Actively Exploited (KEV)", ...(xp ? ["Public exploits"] : []), "EPSS", "Published", "Affected · summary"]
        : ["CVE", "Severity", "EPSS", "Published", "Affected · summary"]).map((t) => h("span", { text: t }))),
      ex.items.map((c) => row(c, cvss, xp)));
    fill(more, ex.items.length < ex.total
      ? h("button", { type: "button", class: "btn", text: `Show more (${num(ex.total - ex.items.length)} left)`, onclick: () => runSearch(true) })
      : null);
  }

  /** One CVSS version's base score as a severity badge, or a dash when the CVE has none in that version. */
  const cvssCell = (cls, label, score, sev) => h("span", { class: `cvx-sev ${cls}`, "data-l": label },
    score === null || score === undefined ? h("span", { class: "muted", title: `No ${label} score`, text: "—" }) : sevBadge(sev || "NONE", score));

  function row(c, cvss, xp) {
    const products = (c.products || []).join(", ");
    if (cvss) {
      return h("button", { type: "button", class: `cvx-row${c.kev ? " is-kev" : ""}`, onclick: () => openDetail(c.id),
        "aria-label": `${c.id}${c.cvss3 != null ? `, CVSS v3 ${c.cvss3}` : ""}${c.cvss4 != null ? `, CVSS v4 ${c.cvss4}` : ""}${c.kev ? ", actively exploited (in CISA KEV)" : ""}` },
        h("span", { class: "cvx-id" }, h("span", { class: "mono", text: c.id })),
        cvssCell("cvx-v3", "CVSS v3", c.cvss3, c.cvss3_sev),
        cvssCell("cvx-v4", "CVSS v4", c.cvss4, c.cvss4_sev),
        h("span", { class: "cvx-kev" }, c.kev ? h("span", { class: "cvd-pill danger", title: c.kev_ransomware ? "In CISA's Known Exploited Vulnerabilities catalog · known ransomware use" : "In CISA's Known Exploited Vulnerabilities catalog",
          text: c.kev_ransomware ? "Actively exploited · ransomware" : "Actively exploited" }) : null),
        xp ? h("span", { class: "cvx-xp", "data-l": "Exploits" }, FW.exploits.cell(c.exploits)) : null,
        h("span", { class: "cvx-epss", "data-l": "EPSS", title: c.epss !== undefined ? "EPSS: chance of exploitation in the next 30 days (FIRST)" : `EPSS: ${NO_DATA.toLowerCase()}` },
          c.epss !== undefined && c.epss !== null ? pct(c.epss) : "—"),
        h("span", { class: "cvx-date muted", text: fmtDate(c.published) }),
        h("span", { class: "cvx-desc" },
          products ? h("strong", { text: products }) : null,
          c.kev_name ? h("em", { text: c.kev_name }) : null,
          h("span", { class: "cvx-text", text: c.description || "" })));
    }
    return h("button", { type: "button", class: `cvx-row${c.kev ? " is-kev" : ""}`, onclick: () => openDetail(c.id), "aria-label": `${c.id}, ${c.severity}${c.kev ? ", in CISA KEV" : ""}` },
      h("span", { class: "cvx-id" }, h("span", { class: "mono", text: c.id }),
        c.kev ? h("span", { class: "kev-flag", title: c.kev_ransomware ? "CISA KEV · known ransomware use" : "CISA Known Exploited Vulnerability", text: c.kev_ransomware ? "KEV☠" : "KEV" }) : null,
        !c.kev && c.exploitation === "active" ? h("span", { class: "kev-flag", title: "SSVC: exploitation is active", text: "exploited" }) : null),
      h("span", { class: "cvx-sev" }, sevBadge(c.severity, c.score)),
      h("span", { class: "cvx-epss", title: c.epss !== undefined ? "EPSS: chance of exploitation in the next 30 days (FIRST)" : `EPSS: ${NO_DATA.toLowerCase()}` },
        c.epss !== undefined && c.epss !== null ? pct(c.epss) : "—"),
      h("span", { class: "cvx-date muted", text: fmtDate(c.published) }),
      h("span", { class: "cvx-desc" },
        products ? h("strong", { text: products }) : null,
        c.kev_name ? h("em", { text: c.kev_name }) : null,
        h("span", { class: "cvx-text", text: c.description || "" })));
  }

  // ===================================================================== CVE detail
  function openDetail(id) {
    const v = scroller();
    if (ex.host && v) ex.scrollTop = v.scrollTop;
    ex.detail = id;
    if (ex.host && ex.host.isConnected) renderDetailPage(ex.host, id);
    if (FW.research && FW.research.track) FW.research.track("cve", id);  // a browser history entry, inside 🔬 Research only
  }

  async function renderDetailPage(host, id) {
    ex.host = host;
    const back = h("button", { type: "button", class: "btn small", text: "← Back to results", onclick: () => {
      if (FW.research && FW.research.back && FW.research.back()) return;  // inside 🔬 Research: retrace the browser history
      ex.detail = null; host.dataset.scroll = String(ex.scrollTop || 0); renderCves(host);
      if (FW.research && FW.research.track) FW.research.track("cve", null);
    } });
    fill(host, h("div", { class: "cvx-detail-page" }, h("div", { class: "cvx-detail-bar" }, back), h("div", { class: "chart-loading", text: "Loading…" })));
    const v = scroller();
    if (v) v.scrollTop = 0;
    let c;
    try { c = await api("GET", `/dash/cves/${encodeURIComponent(id)}`); } catch (err) {
      fill(host, h("div", { class: "cvx-detail-page" }, h("div", { class: "cvx-detail-bar" }, back), h("p", { class: "error", text: err.message })));
      return;
    }
    if (ex.detail !== id) return;
    fill(host, h("div", { class: "cvx-detail-page" }, h("div", { class: "cvx-detail-bar" }, back), detailContent(c, false)));
  }

  /** Detail for the dashboard widgets' tables: same content in the side drawer. */
  async function openCveDrawer(id) {
    const drawer = document.querySelector("#drawer");
    if (!drawer) return;
    const show = (content) => {
      fill(drawer,
        h("div", { class: "drawer-head" }, h("h3", { text: id }),
          h("button", { type: "button", class: "btn small", text: "Open in CVE explorer", onclick: () => { drawer.hidden = true; openCve(id); } }),
          h("button", { type: "button", class: "icon-btn", "aria-label": "Close", text: "✕", onclick: () => { drawer.hidden = true; } })),
        h("div", { class: "drawer-body" }, content));
      if (FW.enhanceDrawer) FW.enhanceDrawer(drawer);
      drawer.hidden = false;
    };
    show(h("div", { class: "chart-loading", text: "Loading…" }));
    try { show(detailContent(await api("GET", `/dash/cves/${encodeURIComponent(id)}`), true)); } catch (err) { show(h("p", { class: "error", text: err.message })); }
  }

  /** The CVE's CPEs (NVD's configurations, the publisher's and CISA's), one row per product: its affected versions in
   * version order, who lists it, and its full CPE strings on request. Full width under the CVE's header, above the two
   * columns. Vulnerable products first; NVD's "running on / with" platforms folded apart. */
  function cpeSection(cp, pickProduct) {
    const HINT = "CPE (Common Platform Enumeration): the standard name of an affected product, cpe:2.3:part:vendor:product:version:update:…";
    if (cp === undefined) return null;  // an older server
    const head = (n) => h("h4", { title: HINT, text: n === undefined ? "CPEs" : `CPEs (${num(n)})` });
    if (cp === null || !cp.total || !cp.groups) return h("section", { class: "cvd-sec cvd-cpes" }, head(),
      cp === null ? pending("Each CVE's CPEs come with the new CVE data (from NVD and the CVE List).") : h("p", { class: "muted small", text: "No CPEs listed for this CVE yet." }));
    const SRC = { nvd: ["NVD", "NVD's analysis (configurations)"], cna: ["Publisher", "The CVE publisher's own record (CNA)"], adp: ["CISA", "CISA's Vulnrichment (ADP) record"] };
    const VFIRST = 40;
    const versions = (g) => {
      const box = h("div", { class: "cpe-vers" }, g.versions.slice(0, VFIRST).map((v) => h("span", { class: "cpe-ver", text: v })));
      if (g.versions.length > VFIRST) box.append(h("button", { type: "button", class: "link-btn small", text: `+ ${num(g.versions.length - VFIRST)} more`,
        onclick: (e) => { e.currentTarget.replaceWith(...g.versions.slice(VFIRST).map((v) => h("span", { class: "cpe-ver", text: v }))); } }));
      return box;
    };
    const row = (g) => h("tr", { class: g.vulnerable ? "" : "muted" },
      h("td", null, h("button", { type: "button", class: "link-btn cpe-prod", title: "Show every CVE for this product", text: `${g.vendor_label} ${g.product_label}`,
        onclick: () => pickProduct({ vendor_key: g.vendor_key, product_key: g.product_key, vendor_label: g.vendor_label, product_label: g.product_label }) }),
        h("span", { class: `cvd-pill cpe-part part-${g.part}`, text: g.part_label })),
      h("td", null, versions(g),
        h("details", { class: "cpe-strs" }, h("summary", { text: `${g.cpes.length === 1 ? "Its CPE" : `Its ${num(g.cpes.length)} CPEs`}` }),
          h("div", { class: "cpe-strlist" }, g.cpes.map((x) => h("code", { class: "cpe-str", text: x }))))),
      h("td", null, h("div", { class: "cpe-src" }, g.sources.map((s) => h("span", { class: "cvd-pill", title: (SRC[s] || [])[1] || "", text: (SRC[s] || [s])[0] })))));
    const table = (groups) => h("div", { class: "cpe-wrap" }, h("table", { class: "data cpe-table" },
      h("thead", null, h("tr", null, ["Product", "Affected versions", "Listed by"].map((t) => h("th", { text: t })))), h("tbody", null, groups.map(row))));
    const vul = cp.groups.filter((g) => g.vulnerable), env = cp.groups.filter((g) => !g.vulnerable);
    return h("section", { class: "cvd-sec cvd-cpes" }, head(cp.total),
      vul.length ? table(vul) : h("p", { class: "muted small", text: "None marked vulnerable." }),
      env.length ? h("details", { class: "cpe-env" }, h("summary", { class: "small", text: `Only when running on / with (${plural(env.length, "product")})` }),
        h("p", { class: "muted small", text: "NVD lists these as the platform the vulnerable product runs on or with; they are not vulnerable themselves." }), table(env)) : null,
      cp.total > cp.shown ? h("p", { class: "muted small", text: `The first ${num(cp.shown)} of ${num(cp.total)} CPEs are shown.` }) : null,
      (cp.capped || []).length ? h("p", { class: "muted small", text: `${cp.capped.map((s) => (SRC[s] || [s])[0]).join(" and ")} ${cp.capped.length > 1 ? "list" : "lists"} more CPEs for this CVE than the 300 per source the app keeps; see the source for all of them.` }) : null);
  }

  function section(title, ...body) {
    return h("section", { class: "cvd-sec" }, h("h4", { text: title }), body);
  }

  function detailContent(c, compact) {
    const d = c.data || {};
    const pickProduct = (p) => { const dr = document.querySelector("#drawer"); if (dr) dr.hidden = true; ex.detail = null; Object.assign(ex.q, DEFAULT_Q, { sort: ex.q.sort }); goCves({ vendor: p.vendor_key, vendorLabel: p.vendor_label, product: p.product_key, productLabel: p.product_label }); };
    const head = h("div", { class: "cvd-head" },
      compact ? null : h("h2", { class: "mono", text: c.id }),
      h("div", { class: "cvd-badges" }, sevBadge(c.severity, c.score),
        c.kev ? h("span", { class: "cvd-pill danger", text: c.kev_ransomware ? "🔥 CISA KEV · ransomware" : "🔥 CISA KEV" }) : null,
        c.exploitation ? h("span", { class: `cvd-pill${c.exploitation === "active" ? " danger" : ""}`, text: `SSVC exploitation: ${c.exploitation}` }) : null,
        h("span", { class: "cvd-pill", text: c.status || "—", title: "NVD status" })),
      h("div", { class: "muted small", text: `Published ${fmtDate(c.published)} · changed ${fmtDate(c.last_modified)}${c.assigner ? ` · assigned by ${c.assigner}` : ""}` }),
      c.kev_name ? h("h3", { class: "cvd-kevname", text: c.kev_name }) : null,
      h("p", { class: "cvd-desc", text: c.description || "No description." }),
      h("div", { class: "cvd-links" }, link(c.links.nvd, "NVD ↗"), link(c.links.cve_org, "CVE.org ↗"), c.links.kev ? link(c.links.kev, "CISA KEV ↗") : null));

    const scores = section("Scores from each source",
      h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
        h("thead", null, h("tr", null, ["Scored by", "CVSS", "Score", "Severity", "Vector"].map((t) => h("th", { text: t, class: t === "Score" ? "num" : null })))),
        h("tbody", null, c.scores.map((s) => h("tr", null,
          h("td", { text: providerLabel(s) }), h("td", { text: s.version ? `v${s.version}` : "—" }),
          h("td", { class: "num", text: s.score === null || s.score === undefined ? "—" : Number(s.score).toFixed(1) }),
          h("td", null, sevBadge(s.severity, null)), h("td", null, s.vector ? h("code", { class: "small", text: s.vector }) : "—")))))),
      d.scores ? null : pending("the CNA's and CISA-ADP's own scores come with the CVE List data; only NVD's score is stored so far."));

    const kevRows = c.kev ? [["Added to KEV", fmtDate(c.kev_added)], ["CISA due date", fmtDate(c.kev_due)], ["Ransomware use", c.kev_ransomware ? "Known" : "Not known"],
      c.kev_action ? ["Required action", c.kev_action] : null, c.kev_notes ? ["Notes", c.kev_notes] : null].filter(Boolean) : [];
    const exploitation = section("Exploitation",
      h("dl", { class: "cvd-facts" },
        h("dt", { text: "CISA KEV" }), h("dd", { text: c.kev ? "Yes: known to be exploited" : "Not in the catalog" }),
        kevRows.map(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })]),
        h("dt", { text: "SSVC exploitation" }), h("dd", { text: c.exploitation || "—" }),
        d.ssvc ? [h("dt", { text: "SSVC automatable" }), h("dd", { text: c.ssvc_automatable || "—" }), h("dt", { text: "SSVC technical impact" }), h("dd", { text: c.ssvc_impact || "—" })] : null,
        h("dt", { text: "EPSS" }), h("dd", null, d.epss && c.epss !== null && c.epss !== undefined
          ? [h("strong", { text: pct(c.epss, 2) }), ` chance of exploitation in the next 30 days · higher than ${pct(c.epss_pct, 0)} of CVEs${c.epss_date ? ` (${c.epss_date})` : ""}`]
          : h("span", { class: "muted", text: NO_DATA }))),
      c.epss_history && c.epss_history.length > 1 ? sparkline(c.epss_history) : null);

    const env = section("Environment relevance",
      d.env && c.env ? h("div", { class: "cvd-env" }, Object.entries(ENV_LABEL).map(([k, l]) => {
        const v = Number(c.env[k] || 0);
        return h("div", { class: `cvd-envrow${v >= c.env_threshold ? " hit" : ""}` }, h("span", { text: l }),
          h("span", { class: "cvd-bar" }, h("span", { style: { "--v": String(v / 100) } })), h("span", { class: "num", text: String(v) }));
      })) : pending("IT / OT / IoT / cloud relevance scores come with the new CVE data."));

    const affected = section(`Affected products${c.products.length ? ` (${c.products.length})` : ""}`,
      c.products.length ? h("div", { class: "chips" }, c.products.slice(0, 60).map((p) => h("button", { type: "button", class: "kw cvx-chip", title: "Show every CVE for this product",
        text: `${p.vendor_label} ${p.product_label}`, onclick: () => pickProduct(p) }))) : h("p", { class: "muted small", text: "No affected products listed yet." }));

    const cpes = cpeSection(c.cpes, pickProduct);
    const ghsa = FW.ghsa ? FW.ghsa.forCve(c.ghsa, (id) => FW.research && FW.research.openGhsa(id)) : null;  // its GitHub advisories (ghsa.js)

    const chain = section("Weakness → attack pattern → technique",
      h("div", { class: "cvd-chain" },
        h("div", null, h("div", { class: "muted small", text: "Weakness (CWE)" }),
          c.cwes.length ? c.cwes.map((w) => h("div", null, rsLink("cwe", Number(w.id), `CWE-${w.id}${w.name ? ` ${w.name}` : ""}`, `https://cwe.mitre.org/data/definitions/${Number(w.id)}.html`, "cvd-chainlink"))) : h("div", { class: "muted", text: "—" })),
        h("div", { class: "cvd-arrow", "aria-hidden": "true", text: "→" }),
        h("div", null, h("div", { class: "muted small", text: "Attack pattern (CAPEC)" }),
          d.capec ? (c.chain.length ? dedupe(c.chain, "capec_id").map((x) => h("div", null, rsLink("capec", Number(x.capec_id), `CAPEC-${x.capec_id}${x.capec_name ? ` ${x.capec_name}` : ""}`, `https://capec.mitre.org/data/definitions/${Number(x.capec_id)}.html`, "cvd-chainlink"), " ", h("span", { class: "cvd-pill", title: "Derived: worked out through the weakness (CWE → CAPEC), not mapped by a person", text: "derived" })))
            : h("div", { class: "muted", text: "None linked" })) : h("div", { class: "muted", text: NO_DATA })),
        h("div", { class: "cvd-arrow", "aria-hidden": "true", text: "→" }),
        h("div", null, h("div", { class: "muted small", text: "ATT&CK technique" }),
          (() => {
            const techs = dedupe([...c.attack, ...c.chain.flatMap((x) => x.techniques)], "id");
            if (!d.attack && !d.capec) return h("div", { class: "muted", text: NO_DATA });
            if (!techs.length) return h("div", { class: "muted", text: "None mapped" });
            return techs.map((t) => h("div", null, h("button", { type: "button", class: "link-btn cvd-chainlink", title: "Open the technique", text: `${t.id} ${t.name}`, onclick: () => openTechnique(t.id) }),
              t.confidence ? h("span", { class: "muted small", text: ` · ${t.confidence}` }) : null));
          })())),
      c.owasp.length ? h("div", { class: "chips" }, c.owasp.map((o) => h("span", { class: "kw", text: `OWASP ${o.code}:${o.edition} ${o.name}` }))) : null,
      c.categories.length ? h("div", { class: "chips" }, c.categories.map((k) => h("button", { type: "button", class: "kw cvx-chip", text: k.name, title: "Show this category",
        onclick: () => { const dr = document.querySelector("#drawer"); if (dr) dr.hidden = true; Object.assign(ex.q, DEFAULT_Q, { sort: ex.q.sort }); goCves({ category: k.slug }); } }))) : null);

    const actors = section("Threat actors exploiting it",
      d.actors ? (c.actors.length ? h("div", { class: "chips" }, c.actors.map((a) => h("button", { type: "button", class: "kw cvx-chip", title: `${a.source} · ${a.confidence}`,
        text: `${a.name}${a.confidence === "co-mention" ? " (co-mentioned)" : ""}`, onclick: () => (FW.actors ? FW.actors.openDrawer(a.entity_id) : FW.intel && FW.intel.entityPage(a.entity_id)) })))
        : h("p", { class: "muted small", text: "None recorded." })) : pending("actor ↔ CVE links come with the new CVE data."));

    const advisories = section("Advisories",
      d.advisories ? (c.advisories.length ? h("ul", { class: "cvd-list" }, c.advisories.map((a) => h("li", null, link(a.url, a.title || a.id),
        h("span", { class: "muted small", text: ` · ${a.issuer}${a.region ? ` (${a.region})` : ""} · ${fmtDate(a.published)}` }))))
        : h("p", { class: "muted small", text: "None recorded." })) : pending("CISA ICS / ACSC / vendor advisories come with the new CVE data."));

    const articles = section(`Articles that mention it (${num(c.article_total)})`,
      c.articles.length ? h("ul", { class: "cvd-list" }, c.articles.map((a) => h("li", null,
        h("button", { type: "button", class: "link-btn", text: a.title || "(untitled)", onclick: () => { const dr = document.querySelector("#drawer"); if (dr) dr.hidden = true; FW.openArticleInReader(a.id); } }),
        h("span", { class: "muted small", text: ` · ${a.feed} · ${fmtDate(a.sort_ts)}` }))))
        : h("p", { class: "muted small", text: "No stored article names this CVE yet." }),
      c.article_total > c.articles.length ? h("p", { class: "muted small", text: `Showing the newest ${c.articles.length}. Search Articles for ${c.id} to see all.` }) : null);

    const refs = c.refs.length ? h("details", { class: "cvd-sec cvd-refs" }, h("summary", { text: `References (${c.refs.length})` }),
      h("ul", { class: "small" }, c.refs.map((r) => h("li", null, link(r, r))))) : null;

    const xps = FW.exploits ? FW.exploits.section(c.exploits) : null;  // its Metasploit modules and Exploit-DB entries (exploits.js)
    return h("div", { class: `cvd${compact ? " compact" : ""}` }, head, xps, ghsa, cpes,
      h("div", { class: "cvd-grid" }, h("div", { class: "cvd-col" }, scores, exploitation, env, chain), h("div", { class: "cvd-col" }, affected, actors, advisories, articles)), refs);
  }

  function providerLabel(s) {
    const p = String(s.provider || "");
    if (s.source === "nvd" || p === "nvd@nist.gov") return "NVD (NIST)";
    if (s.source === "adp") return p ? `ADP: ${p}` : "ADP";
    return p ? `CNA: ${p}` : "CNA";
  }

  function dedupe(arr, key) {
    const seen = new Set();
    return arr.filter((x) => (seen.has(x[key]) ? false : (seen.add(x[key]), true)));
  }

  function sparkline(hist) {
    const w = 240, hgt = 40, n = hist.length;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${hgt}`);
    svg.setAttribute("class", "cvd-spark");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `EPSS history: from ${pct(hist[0].epss)} on ${hist[0].day} to ${pct(hist[n - 1].epss)} on ${hist[n - 1].day}`);
    const pts = hist.map((p, i) => `${(i / Math.max(1, n - 1)) * (w - 4) + 2},${hgt - 2 - Number(p.epss) * (hgt - 4)}`).join(" ");
    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", pts);
    svg.append(line);
    return h("div", { class: "cvd-sparkwrap" }, svg, h("span", { class: "muted small", text: `EPSS over time: ${hist[0].day} → ${hist[n - 1].day}` }));
  }

  // ===================================================================== MITRE matrices
  const MX_DOMAINS = [["enterprise", "Enterprise"], ["ics", "ICS"], ["mobile", "Mobile"], ["atlas", "ATLAS"]];
  const MX_HEATS = [["articles", "Articles that name it"], ["groups", "Groups that use it"], ["cves", "CVEs mapped to it"]];
  const MX_DAYS = [[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"], [365, "Last year"], [0, "All time"]];
  const mx = Object.assign({ domain: "enterprise", heat: "articles", days: 90, subs: false, hideEmpty: false }, store.get("fw-mx", {}));
  const saveMx = () => store.set("fw-mx", { domain: mx.domain, heat: mx.heat, days: mx.days, subs: mx.subs, hideEmpty: mx.hideEmpty });
  mx.actor = null;  // {id, name, techniques: Set}: one actor's techniques outlined on the matrix (from its 🎭 page; not saved)

  async function renderMatrix(host) {
    const seg = h("div", { class: "seg", role: "group", "aria-label": "Matrix" }, MX_DOMAINS.map(([k, l]) => h("button", { type: "button", class: `btn small${k === mx.domain ? " primary" : ""}`,
      "aria-pressed": String(k === mx.domain), text: l, onclick: () => { mx.domain = k; saveMx(); renderMatrix(host); } })));
    const heat = h("select", { "aria-label": "Colour cells by" }, MX_HEATS.map(([k, l]) => h("option", { value: k, text: l, selected: k === mx.heat })));
    heat.addEventListener("change", () => { mx.heat = heat.value; saveMx(); renderMatrix(host); });
    const days = h("select", { "aria-label": "Period", disabled: mx.heat !== "articles", title: mx.heat === "articles" ? "Count articles from this period" : "Groups and CVE mappings have no period" },
      MX_DAYS.map(([k, l]) => h("option", { value: k, text: l, selected: k === mx.days })));
    days.addEventListener("change", () => { mx.days = Number(days.value); saveMx(); renderMatrix(host); });
    const check = (label, key, title) => h("label", { class: "mx-check", title }, h("input", { type: "checkbox", checked: mx[key],
      onchange: (e) => { mx[key] = e.currentTarget.checked; saveMx(); renderMatrix(host); } }), label);
    const summary = h("div", { class: "muted small mxv-summary", text: "Loading…" });
    const grid = h("div", { class: "mxv-wrap" }, h("div", { class: "chart-loading", text: "Loading…" }));
    const overlay = mx.actor ? h("div", { class: "cvx-active mxv-overlay" },
      h("span", { class: "small", text: `🎭 Outlined: ${mx.actor.name}'s techniques (MITRE's profile)` }),
      FW.actors ? h("button", { type: "button", class: "link-btn small", text: "Back to its page", onclick: () => FW.actors.open(mx.actor.id) }) : null,
      h("button", { type: "button", class: "kw cvx-chip", title: "Stop outlining", text: "Clear ✕", onclick: () => { mx.actor = null; renderMatrix(host); } })) : null;
    fill(host, h("div", { class: "mxv" },
      h("div", { class: "mxv-bar" }, seg, h("label", { class: "cvx-field inline" }, h("span", { class: "muted small", text: "Colour by" }), heat), days,
        check("Sub-techniques", "subs", "Show each technique's sub-techniques under it"),
        check(mx.actor ? "Only its techniques" : "Hide empty", "hideEmpty", mx.actor ? "Hide every technique the actor isn't known to use" : "Hide techniques with nothing to count"),
        FW.matrixZoom(grid)),
      overlay, summary, grid));
    const data = await guarded(() => api("GET", `/dash/matrix?domain=${mx.domain}&heat=${mx.heat}&days=${mx.days}`));
    if (!data || !host.isConnected) return;
    const name = (MX_DOMAINS.find(([k]) => k === data.domain) || ["", ""])[1];
    const used = mx.actor ? mx.actor.techniques : null;
    const isUsed = (t) => used.has(t.id) || t.subs.some((x) => used.has(x.id));
    const nUsed = used ? data.tactics.reduce((n, t) => n + t.techniques.filter(isUsed).length, 0) : 0;
    const hot = data.tactics.reduce((n, t) => n + t.techniques.filter((x) => x.n).length, 0);
    fill(summary,
      h("strong", { text: data.domain === "atlas" ? `MITRE ATLAS${data.version ? ` ${data.version}` : ""}` : `MITRE ATT&CK for ${name}${data.version ? ` v${data.version}` : ""}` }),
      ` · ${plural(data.tactics.length, "tactic")}, ${plural(data.techniques, "technique")}, ${plural(data.subtechniques, "sub-technique")} (as on MITRE's matrix)`,
      data.available ? ` · ${plural(hot, "technique")} with ${heatNoun(data.heat)}${data.heat === "articles" ? `, ${periodText(data.days)}` : ""}` : null,
      used ? ` · ${mx.actor.name}: ${plural(nUsed, "cell")} outlined` : null);
    if (!data.tactics.length) { fill(grid, h("p", { class: "muted", text: "This matrix isn't stored yet. Sync MITRE data in Settings → Watchlists & entities." })); return; }
    if (!data.available) grid.before(pending("CVE → ATT&CK mappings come with the new CVE data. Pick another colour for now."));
    const heatOf = (n) => (n ? String(0.12 + 0.5 * Math.sqrt(n / Math.max(1, data.max))) : "0");
    const cell = (t) => {
      const mark = (x, on) => (used ? (on ? " mxv-used" : " mxv-dim") : "") + (x.n ? "" : " zero");
      const subs = mx.subs && t.subs.length ? h("div", { class: "mxv-subs" }, t.subs.map((s) => h("button", { type: "button", class: `mxv-sub${mark(s, used && used.has(s.id))}`,
        style: { "--heat": heatOf(s.n) }, title: `${s.id} ${s.name}${data.available ? `\n${heatLabel(data.heat, s.n)}` : ""}`, onclick: () => openTechnique(s.id) },
        h("span", { text: s.name }), s.n ? h("span", { class: "mx-n", text: num(s.n) }) : null))) : null;
      return h("div", { class: "mxv-item" },
        h("button", { type: "button", class: `mx-cell${mark(t, used && isUsed(t))}`, style: { "--heat": heatOf(t.n) },
          title: `${t.id} ${t.name}${data.available ? `\n${heatLabel(data.heat, t.n)}` : ""}${t.subs.length ? `\n${plural(t.subs.length, "sub-technique")}` : ""}`,
          onclick: () => openTechnique(t.id) },
          h("span", { class: "mx-name", text: t.name }),
          h("span", { class: "mxv-meta" }, t.subs.length ? h("span", { class: "muted", text: `(${t.subs.length})` }) : null, t.n ? h("span", { class: "mx-n", text: num(t.n) }) : null)),
        subs);
    };
    fill(grid, h("div", { class: "mx-grid mxv-grid", style: { "--cols": String(data.tactics.length) } }, data.tactics.map((t) => {
      const techs = mx.hideEmpty ? t.techniques.filter((x) => (used ? isUsed(x) : x.n)) : t.techniques;
      return h("div", { class: "mx-col" },
        h("div", { class: "mx-tactic" }, t.url ? link(t.url, t.name, "mxv-tname") : h("span", { text: t.name }), h("span", { class: "muted", text: `${t.count} techniques` })),
        techs.map(cell));
    })),
    h("div", { class: "mx-legend muted" }, `fewer ${heatNoun(data.heat)}`, [0.12, 0.28, 0.44, 0.62].map((v) => h("span", { class: "mx-swatch", style: { "--heat": String(v) } })), "more",
      h("span", { class: "spacer" }), "Click a technique for its details. Columns list techniques A–Z, like MITRE's site."));
  }

  const heatNoun = (heat) => ({ articles: "articles", groups: "groups", cves: "CVEs" })[heat] || heat;
  const heatLabel = (heat, n) => ({ articles: plural(n, "article"), groups: plural(n, "group"), cves: plural(n, "CVE") })[heat];
  const periodText = (d) => (MX_DAYS.find(([k]) => k === d) || MX_DAYS[4])[1].toLowerCase();

  async function openTechnique(tid) {
    const drawer = document.querySelector("#drawer");
    if (!drawer) return;
    const show = (title, content) => {
      fill(drawer,
        h("div", { class: "drawer-head" }, h("h3", { text: title }),
          h("button", { type: "button", class: "icon-btn", "aria-label": "Close", text: "✕", onclick: () => { drawer.hidden = true; } })),
        h("div", { class: "drawer-body" }, content));
      if (FW.enhanceDrawer) FW.enhanceDrawer(drawer);
      drawer.hidden = false;
    };
    show(tid, h("div", { class: "chart-loading", text: "Loading…" }));
    let t;
    try { t = await api("GET", `/dash/techniques/${encodeURIComponent(tid)}?days=${mx.days}`); } catch (err) { show(tid, h("p", { class: "error", text: err.message })); return; }
    const d = t.data || {};
    const desc = t.description || "";
    const descEl = h("p", { class: "cvd-desc", text: desc.length > 600 ? `${desc.slice(0, 600)}…` : desc });
    show(`${t.id} ${t.name}`, h("div", { class: "tq" },
      h("div", { class: "cvd-badges" },
        h("span", { class: "cvd-pill", text: { "enterprise-attack": "Enterprise", "ics-attack": "ICS", "mobile-attack": "Mobile", atlas: "ATLAS" }[t.domain] || t.domain }),
        t.path ? null : t.tactics.map((x) => h("span", { class: "cvd-pill", text: x }))),
      t.path ? FW.attackPath(t.path, { onNode: (n, kind) => (kind === "technique" ? openTechnique(n.id) : n.entity_id && FW.intel ? (drawer.hidden = true, FW.intel.entityPage(n.entity_id))
        : window.open(safeUrl(n.url) || "about:blank", "_blank", "noopener,noreferrer")) })
        : t.parent && t.parent.id ? h("p", { class: "small" }, "Sub-technique of ", h("button", { type: "button", class: "link-btn", text: `${t.parent.id} ${t.parent.name}`, onclick: () => openTechnique(t.parent.id) })) : null,
      descEl,
      desc.length > 600 ? h("button", { type: "button", class: "link-btn small", text: "Show all", onclick: (e) => { descEl.textContent = desc; e.currentTarget.remove(); } }) : null,
      h("div", { class: "cvd-links" }, link(t.url, t.domain === "atlas" ? "MITRE ATLAS ↗" : "attack.mitre.org ↗"),
        t.entity_id && FW.intel ? h("button", { type: "button", class: "btn small", text: "Open its page (articles, videos…)", onclick: () => FW.intel.entityPage(t.entity_id) }) : null),
      t.subtechniques.length ? section(`Sub-techniques (${t.subtechniques.length})`, h("div", { class: "chips" },
        t.subtechniques.map((s) => h("button", { type: "button", class: "kw cvx-chip", text: `${s.id} ${s.name}`, onclick: () => openTechnique(s.id) })))) : null,
      section(`Groups that use it (${t.groups.length})`, t.groups.length ? h("div", { class: "chips" }, t.groups.map((g) => h("button", { type: "button", class: "kw cvx-chip",
        title: g.entity_id ? "Open the actor's page" : "Open on attack.mitre.org", text: `${g.name} (${g.id})`,
        onclick: () => (g.entity_id && FW.actors ? FW.actors.openDrawer(g.entity_id) : g.entity_id && FW.intel ? FW.intel.entityPage(g.entity_id)
          : window.open(safeUrl(g.url) || "about:blank", "_blank", "noopener,noreferrer")) })))
        : h("p", { class: "muted small", text: "MITRE lists no group for it." })),
      section(`Articles that name it (${num(t.article_total)}, ${periodText(mx.days)})`, t.articles.length ? h("ul", { class: "cvd-list" }, t.articles.map((a) => h("li", null,
        h("button", { type: "button", class: "link-btn", text: a.title || "(untitled)", onclick: () => { drawer.hidden = true; FW.openArticleInReader(a.id); } }),
        h("span", { class: "muted small", text: ` · ${a.feed} · ${fmtDate(a.sort_ts)}` })))) : h("p", { class: "muted small", text: "None in this period." })),
      section(`CVEs mapped to it${d.attack ? ` (${num(t.cve_total)})` : ""}`, d.attack ? (t.cves.length ? h("div", { class: "chips" }, t.cves.map((c) => h("button", { type: "button", class: "kw cvx-chip",
        text: `${c.id}${c.kev ? " · KEV" : ""}`, onclick: () => { drawer.hidden = true; openCve(c.id); } }))) : h("p", { class: "muted small", text: "None mapped." }))
        : pending("CVE → ATT&CK mappings come with the new CVE data.")),
      section("Software", d.software ? (t.software.length ? h("div", { class: "chips" }, t.software.map((s) => link(s.url, s.name, "kw"))) : h("p", { class: "muted small", text: "None listed." }))
        : pending("MITRE's software list is not stored yet.")),
      section("Mitigations", d.mitigations ? (t.mitigations.length ? h("ul", { class: "cvd-list" }, t.mitigations.map((m) => h("li", null, link(m.url, `${m.id} ${m.name}`)))) : h("p", { class: "muted small", text: "None listed." }))
        : pending("MITRE's mitigations are not stored yet.")),
      section("Detections", h("p", { class: "muted small" }, "MITRE's detection strategies are not stored yet. See them on ", link(t.url, "the technique's MITRE page"), "."))));
  }

  // ===================================================================== data-source health
  const STATUS = { ok: ["ok", "OK"], stale: ["stale", "Late"], failing: ["failing", "Failing"], never: ["never", "Never run"] };

  async function renderSources(host) {
    fill(host, h("div", { class: "chart-loading", text: "Loading…" }));
    const s = await guarded(() => api("GET", "/dash/sources"));
    if (!s || !host.isConnected) return;
    const dot = (st) => h("span", { class: `src-dot src-${(STATUS[st] || STATUS.never)[0]}`, text: (STATUS[st] || STATUS.never)[1] });
    const groups = {};
    s.sources.forEach((x) => { (groups[x.group] = groups[x.group] || []).push(x); });
    const sum = s.summary;
    fill(host, h("div", { class: "srcv" },
      h("div", { class: "srcv-sum" },
        h("div", { class: "srcv-tile" }, h("strong", { text: num(sum.ok) }), h("span", { text: "sources OK" })),
        h("div", { class: `srcv-tile${sum.stale ? " warn" : ""}` }, h("strong", { text: num(sum.stale) }), h("span", { text: "late" })),
        h("div", { class: `srcv-tile${sum.failing ? " bad" : ""}` }, h("strong", { text: num(sum.failing) }), h("span", { text: "failing" })),
        h("div", { class: `srcv-tile${sum.feeds_failing ? " warn" : ""}` }, h("strong", { text: num(sum.feeds_failing) }), h("span", { text: "feeds with errors" })),
        h("div", { class: "srcv-tile" }, h("strong", { text: num(s.feeds.articles_24h) }), h("span", { text: "new items · 24 h" })),
        h("button", { type: "button", class: "icon-btn", title: "Reload", "aria-label": "Reload", text: "⟳", onclick: () => renderSources(host) })),
      Object.entries(groups).map(([g, rows]) => h("section", { class: "srcv-sec" }, h("h3", { text: g }),
        h("div", { class: "srcv-list" }, rows.map((r) => h("div", { class: `srcv-row src-row-${r.status}` },
          h("span", { class: "srcv-name" }, h("strong", { text: r.label }), r.every ? h("span", { class: "muted small", text: ` · ${r.every}` }) : null),
          dot(r.status),
          h("span", { class: "srcv-when", title: r.last_run ? FW.fullDate(r.last_run) : "", text: r.last_run ? `ran ${relTime(r.last_run)}` : "never ran" }),
          h("span", { class: "srcv-n muted", text: r.items !== null && r.items !== undefined ? `${num(r.items)} items` : "" }),
          r.newest ? h("span", { class: "srcv-n muted", text: `newest ${fmtDate(r.newest)}` }) : h("span"),
          r.error ? h("span", { class: "srcv-err error small", text: r.error }) : null))))),
      s.data && s.data.sync_runs ? null : pending("the new CVE List, EPSS, CAPEC and advisory syncs will appear here once they run."),
      h("section", { class: "srcv-sec" }, h("h3", { text: "Feeds" }),
        h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
          h("thead", null, h("tr", null, ["Kind", "Feeds", "On", "With errors", "Late", "Last fetch"].map((t) => h("th", { text: t, class: ["Feeds", "On", "With errors", "Late"].includes(t) ? "num" : null })))),
          h("tbody", null, s.feeds.kinds.map((k) => h("tr", null, h("td", { text: k.kind }), h("td", { class: "num", text: num(k.total) }),
            h("td", { class: "num", text: num(k.enabled) }), h("td", { class: `num${k.failing ? " error" : ""}`, text: num(k.failing) }),
            h("td", { class: "num", text: num(k.stale) }), h("td", { text: k.last_run ? relTime(k.last_run) : "—" })))))),
        s.feeds.failing.length ? h("details", { class: "srcv-failing" }, h("summary", { text: `Feeds with errors (${s.feeds.failing.length})` }),
          h("div", { class: "srcv-list" }, s.feeds.failing.map((f) => h("div", { class: "srcv-row src-row-failing" },
            h("span", { class: "srcv-name" }, h("strong", { text: f.title }), f.folder ? h("span", { class: "muted small", text: ` · 📁 ${f.folder}` }) : null),
            h("span", { class: "src-dot src-failing", text: `${f.error_count}× failed` }),
            h("span", { class: "srcv-when", text: f.last_fetched ? `last OK fetch ${relTime(f.last_fetched)}` : "never fetched" }),
            h("span", { class: "srcv-err muted small", text: f.last_error || "" })))),
          h("button", { type: "button", class: "btn small", text: "🩺 Open the feed troubleshooter", onclick: () => FW.openSettings("feeds") })) : null)));
  }

  // ===================================================================== pulse: KPI header + since your last visit
  const pz = { data: null, at: 0, visited: 0 };

  async function visit() {
    await ready;
    if (!ok) return null;
    if (Date.now() - pz.visited < 60000 && pz.data) return pz.data;
    pz.visited = Date.now();
    let r = await api("POST", "/dash/visit").catch(() => null);
    if (!r) r = await api("GET", `/dash/pulse?since=${nowS() - 7 * DAY}`).catch(() => null);  // read-only token
    if (r) { pz.data = r; pz.at = Date.now(); }
    return pz.data;
  }

  function sinceText(since) {
    const d = nowS() - since;
    if (d < 3600) return "in the last hour";
    if (d < 2 * DAY) return `in the last ${Math.max(1, Math.round(d / 3600))} hours`;
    return `in the last ${Math.round(d / DAY)} days`;
  }

  function pulseInto(host) {
    if (!host) return;
    const p = pz.data;
    if (!p) { fill(host); host.hidden = true; return; }
    host.hidden = false;
    const go = (k) => {
      const g = k.go || {};
      if (g.mode) { FW.setMode(g.mode); return; }
      if (g.view === "cves") {
        const patch = Object.assign({}, DEFAULT_Q, { sort: g.sort || "newest" });
        if (g.severity) patch.severity = [g.severity];
        if (g.kev) patch.kev = true;
        if (g.ransomware) patch.ransomware = true;
        if (!g.kev && !g.ransomware) {  // published since the last visit (when something is new), else the KPI's 7 days
          if (k.since) { const d = new Date(p.since * 1000); patch.range = { from: `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`, to: "" }; } else patch.days = 7;
        }
        Object.assign(ex.q, patch); ex.detail = null; saveQ();
      }
      showView(g.view);
    };
    const anyNew = p.kpis.some((k) => k.since);
    fill(host,
      h("div", { class: "pulse-head" },
        h("span", { class: "pulse-title", title: `Since your last visit: ${FW.fullDate(p.since)}`, text: anyNew ? `Since your last visit · new ${sinceText(p.since)}` : "Nothing new since your last visit" }),
        h("button", { type: "button", class: "link-btn small", text: "✓ Mark as seen", title: "Count from now next time", onclick: async () => {
          const r = await guarded(() => api("POST", "/dash/visit/seen"));
          if (r) { pz.data = r; pulseInto(host); }
        } })),
      h("div", { class: "pulse-row", role: "list" }, p.kpis.map((k) => h("button", { type: "button", role: "listitem", class: `pulse-kpi kpi-${k.key}${k.since ? " has-new" : ""}`,
        title: `${k.label} · ${k.period}${k.since !== null && k.since !== undefined ? ` · ${num(k.since)} new since your last visit` : ""}`, onclick: () => go(k) },
        h("span", { class: "pulse-v", text: num(k.value) }),
        h("span", { class: "pulse-l" }, h("span", { text: k.label }), h("span", { class: "muted", text: k.period })),
        k.since ? h("span", { class: "pulse-new", text: `+${num(k.since)} new` }) : null))),
      p.kev.length || p.critical.length ? h("details", { class: "pulse-more" }, h("summary", { text: "What's new" }),
        h("div", { class: "pulse-lists" },
          p.kev.length ? h("div", null, h("strong", { text: "Added to CISA KEV" }), h("ul", null, p.kev.map((c) => h("li", null,
            h("button", { type: "button", class: "link-btn mono", text: c.id, onclick: () => openCve(c.id) }), ` ${c.kev_name || ""}`,
            c.kev_ransomware ? h("span", { class: "kev-flag", text: " ☠" }) : null)))) : null,
          p.critical.length ? h("div", null, h("strong", { text: "New critical CVEs" }), h("ul", null, p.critical.map((c) => h("li", null,
            h("button", { type: "button", class: "link-btn mono", text: c.id, onclick: () => openCve(c.id) }), " ", sevBadge(c.severity, c.score),
            h("span", { class: "muted small", text: ` ${c.description || ""}` }))))) : null)) : null);
  }

  // ===================================================================== navigation
  function goCves(patch) {
    Object.assign(ex.q, patch || {});
    ex.detail = null;
    saveQ();
    showView("cves");
  }

  /** Open one CVE's detail page in the CVE explorer (from anywhere). */
  function openCve(id) {
    const v = String(id || "").trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(v)) return;
    ex.detail = v;
    showView("cves");
  }

  /** Outline one actor's ATT&CK techniques on the matrix (from its 🎭 page). */
  async function matrixFor(actor, domain) {
    const t = await guarded(() => api("GET", `/dash/actors/${encodeURIComponent(actor.id)}/techniques`));
    if (!t) return;
    mx.actor = { id: t.id, name: t.name, techniques: new Set(t.techniques) };
    if (domain && MX_DOMAINS.some(([k]) => k === domain)) { mx.domain = domain; saveMx(); }
    showView("matrix");
  }

  function render(view, host) {
    if (view === "cves") return renderCves(host);
    if (view === "matrix") return renderMatrix(host);
    if (view === "actors") return FW.actors ? FW.actors.render(host) : null;
    if (view === "sources") return renderSources(host);
    return null;
  }

  // The top search box: Enter on a CVE ID opens it in the CVE explorer (typing still searches articles).
  const search = document.querySelector("#search");
  if (search) search.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const v = search.value.trim().toUpperCase();
    if (/^CVE-\d{4}-\d{4,7}$/.test(v)) { e.preventDefault(); openCve(v); }
  });

  // The views need this server's /dash API: hide them (and the strip) on a server that doesn't have it yet.
  let ok = null;
  const ready = api("GET", "/dash/cves/facets").then((f) => { ex.facets = f; ok = true; }).catch(() => { ok = false; });
  FW.explorer = { render, visit, pulseInto, openCve, openCveDrawer, openTechnique, goCves, matrixFor, showView, ready, available: () => ok === true };
})();
