/* 📊 Dashboards → 🎭 Actors: the threat-actor directory and one page per actor (plan item 7, 2026-12-08).
 * Served by /api/v1/dash/actors*. Hosted by static/dashboard.js through FW.explorer.render("actors", host).
 * Text goes in only through h() (textContent); outside links only through safeUrl with noopener. */
(function () {
  "use strict";
  const FW = window.FW;
  if (!FW) return;
  const { h, fill, api, guarded, safeUrl, relTime, store } = FW;
  const num = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString());
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : (many || one + "s")}`;
  const fmtDate = (ts) => (ts ? FW.fmtDate(ts) : "—");
  const link = (url, text, cls) => { const u = safeUrl(url); return u ? h("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: cls, text }) : h("span", { text }); };
  const FLAG = (cc) => (/^[A-Z]{2}$/.test(cc || "") ? String.fromCodePoint(...[...cc].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65)) : "");
  const REGION = (() => { try { return new Intl.DisplayNames(undefined, { type: "region" }); } catch { return null; } })();
  const country = (cc) => { if (!cc) return ""; try { return REGION ? REGION.of(cc) : cc; } catch { return cc; } };
  const KIND = { state: "State-linked", crime: "eCrime", hacktivist: "Hacktivist", "": "Unknown" };
  const ENV = { it: "IT", ot: "OT / ICS", mobile: "Mobile", ai: "AI (ATLAS)" };
  const DOMAIN = { "enterprise-attack": ["Enterprise", "enterprise"], "ics-attack": ["ICS", "ics"], "mobile-attack": ["Mobile", "mobile"] };
  const DAYS = [[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"], [365, "Last year"], [0, "All time"]];
  const SORTS = [["mentions", "Most mentioned"], ["trend", "Rising fastest"], ["recent", "Seen most recently"], ["techniques", "Most ATT&CK Techniques"],
    ["cves", "Most CVEs exploited (KEV first)"], ["name", "Name A–Z"]];
  const KIND_ICON = { article: "📰", video: "▶", podcast: "🎙", post: "💬" };
  const periodText = (d) => (DAYS.find(([k]) => k === d) || DAYS[4])[1].toLowerCase();
  const pending = (what) => h("p", { class: "muted small xv-pending", text: `No data yet: ${what}` });
  const sevBadge = (sev, score) => (FW.cve ? FW.cve.sevBadge(sev, score) : h("span", { text: `${sev || ""} ${score ?? ""}` }));

  const DEFAULT_Q = { q: "", country: "", kind: "any", env: "", source: "", mitre: false, active: true, days: 90, sort: "mentions" };
  const ac = { q: Object.assign({}, DEFAULT_Q, store.get("fw-actors-q", {}), { q: "" }), items: [], total: 0, offset: 0, data: null,
    detail: null, host: null, scrollTop: 0, filtersOpen: false, seq: 0 };
  if (!DAYS.some(([d]) => d === ac.q.days)) ac.q.days = 90;
  const saveQ = () => { const { q, ...rest } = ac.q; store.set("fw-actors-q", rest); };

  // ===================================================================== directory
  function params(offset) {
    const q = ac.q, p = new URLSearchParams();
    if (q.q) p.set("q", q.q);
    if (q.country) p.set("country", q.country);
    if (q.kind !== "any") p.set("kind", q.kind);
    if (q.env) p.set("env", q.env);
    if (q.source) p.set("source", q.source);
    if (q.mitre) p.set("mitre", "true");
    if (!q.active) p.set("active", "false");
    p.set("days", String(q.days));
    p.set("sort", q.sort);
    p.set("offset", String(offset));
    p.set("limit", "60");
    return p.toString();
  }

  async function runSearch(append) {
    const seq = ++ac.seq;
    const offset = append ? ac.items.length : 0;
    let data;
    try { data = await api("GET", `/dash/actors?${params(offset)}`); } catch (err) {
      if (ac.q.sort === "cves" && !ac.cveOk) { ac.q.sort = "mentions"; saveQ(); return runSearch(append); }  // a server without the CVE columns yet
      const list = ac.host && ac.host.querySelector(".acx-list");
      if (list) fill(list, h("p", { class: "error", text: err.message }));
      return;
    }
    if (seq !== ac.seq || !ac.host || !ac.host.isConnected) return;
    ac.data = data;
    if (data.cve_profile !== undefined) ac.cveOk = true;
    ac.items = append ? ac.items.concat(data.items) : data.items;
    ac.total = data.total;
    drawFilters();
    drawResults();
  }

  function setQ(patch) {
    Object.assign(ac.q, patch);
    saveQ();
    if (ac.host && ac.host.isConnected) { drawActive(); runSearch(false); }
  }

  async function renderDirectory(host) {
    ac.host = host;
    if (ac.detail) { renderPage(host, ac.detail); return; }
    const q = ac.q;
    const input = h("input", { type: "search", class: "cvx-input", value: q.q, maxlength: 80, autocomplete: "off", spellcheck: "false",
      placeholder: "Find an actor or any of its names (Fancy Bear, VOLTZITE, Scattered Spider…)", "aria-label": "Find a threat actor" });
    let t = null;
    input.addEventListener("input", () => { ac.q.q = input.value.trim(); clearTimeout(t); t = setTimeout(() => { drawActive(); runSearch(false); }, 300); });
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); clearTimeout(t); runSearch(false); } });
    const days = h("select", { "aria-label": "Period" }, DAYS.map(([v, l]) => h("option", { value: v, text: l, selected: v === q.days })));
    days.addEventListener("change", () => setQ({ days: Number(days.value) }));
    const sort = h("select", { "aria-label": "Sort actors" }, SORTS.map(([v, l]) => h("option", { value: v, text: l, selected: v === q.sort })));
    sort.addEventListener("change", () => setQ({ sort: sort.value }));
    const filtersBtn = h("button", { type: "button", class: `btn cvx-filters-btn${ac.filtersOpen ? " primary" : ""}`, "aria-expanded": String(ac.filtersOpen),
      text: "☰ Filters", onclick: () => { ac.filtersOpen = !ac.filtersOpen; renderDirectory(host); } });
    fill(host, h("div", { class: "cvx acx" },
      h("div", { class: "cvx-bar" }, h("div", { class: "cvx-search" }, input), filtersBtn, days, sort),
      h("div", { class: `cvx-filters acx-filters${ac.filtersOpen ? " open" : ""}` }, h("div", { class: "chart-loading", text: "Loading…" })),
      h("div", { class: "cvx-active" }),
      h("div", { class: "cvx-meta muted small" }),
      h("div", { class: "acx-list" }, h("div", { class: "chart-loading", text: "Loading…" })),
      h("div", { class: "cvx-more" })));
    drawActive();
    const restore = host.dataset.scroll || ac.restoreScroll;
    delete host.dataset.scroll; ac.restoreScroll = 0;
    await runSearch(false);
    if (restore) { const v = (FW.viewScroller ? FW.viewScroller() : document.querySelector("#dashboardView")); if (v) v.scrollTop = Number(restore); }
  }

  function drawFilters() {
    const box = ac.host && ac.host.querySelector(".acx-filters");
    if (!box || !ac.data) return;
    const f = ac.data.facets, q = ac.q;
    const select = (label, key, options) => {
      const s = h("select", { "aria-label": label },
        options.map(([value, text, n]) => h("option", { value, text: n === undefined ? text : `${text} (${num(n)})`, selected: String(value) === String(q[key]) })));
      s.addEventListener("change", () => setQ({ [key]: s.value }));
      return h("label", { class: "cvx-field" }, h("span", { class: "muted small", text: label }), s);
    };
    const countries = [["", "Any country"], ...f.country.map((c) => [c.value, `${FLAG(c.value)} ${country(c.value)}`, c.n])];
    if (q.country && !f.country.some((c) => c.value === q.country)) countries.push([q.country, `${FLAG(q.country)} ${country(q.country)}`, 0]);
    const countrySel = select("Country", "country", countries);
    const kindN = Object.fromEntries(f.kind.map((k) => [k.value || "unknown", k.n]));
    const kindSel = select("Type", "kind", [["any", "Any type"], ...["state", "crime", "hacktivist", "unknown"].map((k) => [k, KIND[k === "unknown" ? "" : k], kindN[k] || 0])]);
    const srcN = Object.fromEntries(f.source.map((x) => [x.value, x.n]));
    const srcSel = select("Listed by", "source", [["", "Any source"], ...["MITRE ATT&CK", "MITRE ATLAS", "Microsoft", "CrowdStrike", "Dragos", "MISP galaxy", "Your list"].map((x) => [x, x, srcN[x] || 0])]);
    const envN = Object.fromEntries(f.env.map((e) => [e.value, e.n]));
    const envs = h("div", { class: "cvx-toggles", role: "group", "aria-label": "Environment" },
      Object.entries(ENV).map(([k, l]) => h("button", { type: "button", class: `chip-toggle${q.env === k ? " on" : ""}`, "aria-pressed": String(q.env === k),
        title: { it: "Enterprise IT (ATT&CK Enterprise, and every actor without a more specific tag)", ot: "OT / ICS: ATT&CK for ICS groups, Dragos' list and your OT actor list", mobile: "ATT&CK Mobile groups", ai: "MITRE ATLAS activity clusters" }[k],
        text: `${l} ${num(envN[k] || 0)}`, onclick: () => setQ({ env: q.env === k ? "" : k }) })));
    const check = (label, key, title) => h("label", { class: "cvx-field cvx-check", title },
      h("input", { type: "checkbox", checked: Boolean(q[key]), onchange: (e) => setQ({ [key]: e.currentTarget.checked }) }), h("span", { text: label }));
    fill(box,
      h("div", { class: "cvx-frow" }, h("span", { class: "muted small", text: "Environment" }), envs),
      h("div", { class: "cvx-grid" }, countrySel, kindSel, srcSel),
      h("div", { class: "cvx-frow" },
        check("Only actors mentioned in the period", "active", "Untick to list every tracked actor, mentioned or not"),
        check("Only ATT&CK Groups (with a MITRE profile)", "mitre", "Groups MITRE ATT&CK documents (Techniques, Software)")));
  }

  function activeChips() {
    const q = ac.q, out = [];
    const chip = (text, patch) => out.push(h("button", { type: "button", class: "kw cvx-chip", title: "Remove this filter", text: `${text} ✕`, onclick: () => setQ(patch) }));
    if (q.q) chip(`“${q.q}”`, { q: "" });
    if (q.env) chip(ENV[q.env], { env: "" });
    if (q.country) chip(`${FLAG(q.country)} ${country(q.country)}`, { country: "" });
    if (q.kind !== "any") chip(KIND[q.kind === "unknown" ? "" : q.kind], { kind: "any" });
    if (q.source) chip(q.source, { source: "" });
    if (q.mitre) chip("ATT&CK Group", { mitre: false });
    if (!q.active) chip("Mentioned or not", { active: true });
    return out;
  }

  function drawActive() {
    const box = ac.host && ac.host.querySelector(".cvx-active");
    if (!box) return;
    const chips = activeChips();
    if (ac.q.q && ac.host) { const input = ac.host.querySelector(".cvx-input"); if (input && input.value.trim() !== ac.q.q) input.value = ac.q.q; }
    fill(box, chips, chips.length > 1 ? h("button", { type: "button", class: "link-btn small", text: "Clear all", onclick: () => setQ(Object.assign({}, DEFAULT_Q, { days: ac.q.days, sort: ac.q.sort })) }) : null);
  }

  function drawResults() {
    const host = ac.host, d = ac.data;
    if (!host || !d) return;
    const meta = host.querySelector(".cvx-meta"), list = host.querySelector(".acx-list"), more = host.querySelector(".cvx-more");
    fill(meta, `${plural(d.total, "actor")} of ${num(d.tracked)} tracked · ${(SORTS.find(([k]) => k === ac.q.sort) || SORTS[0])[1].toLowerCase()} · `,
      d.days ? `trend = ${periodText(d.days)} against the ${d.days} days before` : "trend = last 90 days against the 90 before",
      " · the same actor under several vendors' names is one entry");
    if (!ac.items.length) {
      fill(list, h("p", { class: "muted acx-empty", text: ac.q.q ? `No tracked actor matches “${ac.q.q}”.` : `No actor matches these filters ${ac.q.active ? `and is mentioned ${periodText(ac.q.days)}` : ""}.` }));
    } else {
      const cols = Boolean(d.cve_profile);  // CVEs / CWEs / CAPEC columns once actor ↔ CVE links exist
      list.classList.toggle("has-cves", cols);
      fill(list, h("div", { class: "acx-head", "aria-hidden": "true" }, h("span", { class: "ah-name", text: "Actor" }), h("span", { class: "ah-n", text: "Mentions" }),
        h("span", { class: "ah-spark", text: "Activity" }), h("span", { class: "ah-seen", text: "Last seen" }),
        h("span", { class: "ah-tech", title: "Techniques in the group's MITRE ATT&CK profile", text: "ATT&CK Techniques" }),
        cols ? [h("span", { class: "ah-cves", title: CVE_HINT, text: "CVEs" }), h("span", { class: "ah-cwe", title: "Its most frequent weaknesses (CWE) among those CVEs", text: "Weaknesses (CWE)" }),
          h("span", { class: "ah-capec", title: "Attack patterns (CAPEC) those weaknesses lead to (derived)", text: "Attack Patterns (CAPEC)" })] : null), ac.items.map((a) => row(a, cols)));
    }
    fill(more, ac.items.length < ac.total ? h("button", { type: "button", class: "btn", text: `Show more (${num(ac.total - ac.items.length)} left)`, onclick: () => runSearch(true) }) : null);
  }

  function trendText(a) {
    if (!a.trend) return a.cur || a.prev ? "steady" : "";
    return a.trend > 0 ? `▲ +${num(a.trend)}` : `▼ ${num(a.trend)}`;
  }

  const CVE_HINT = "CVEs it exploits: links from CTID / CISA KEV (curated) or articles that say so (stated); CVEs only named alongside it are left out";
  /** "CWE-693 · CWE-79" with each one's name and count in the tooltip. */
  const topList = (items, pre, noun) => (items && items.length
    ? h("span", { class: "acx-top mono small", title: items.map((x) => `${pre}-${x.id}${x.name ? ` ${x.name}` : ""}: ${plural(x.n, "CVE")}`).join("\n") },
      items.map((x, i) => [i ? h("span", { class: "muted", text: " · " }) : null, h("span", { text: `${pre}-${x.id}` })]))
    : h("span", { class: "muted small", text: "—", title: `No ${noun} behind its CVEs` }));

  function row(a, cols) {
    const also = (a.also || []).slice(0, 5).join(" · ");
    const cv = a.cve || { cves: 0, kev: 0, cwes: [], capecs: [] };
    return h("button", { type: "button", class: `acx-row${cols && !cv.cves ? " no-cve" : ""}`, title: "Open the actor's page", onclick: () => openPage(a.id) },
      h("span", { class: "acx-name" },
        h("strong", { text: `${FLAG(a.country)} ${a.name}`.trim() }),
        h("span", { class: "acx-tags" },
          a.kind ? h("span", { class: `cvd-pill acx-kind k-${a.kind}`, text: KIND[a.kind] }) : null,
          a.env.map((e) => h("span", { class: `cvd-pill env-${e}`, text: ENV[e] })),
          a.attack_id ? h("span", { class: "cvd-pill mono", title: "MITRE ATT&CK Group ID", text: a.attack_id }) : null),
        also ? h("span", { class: "muted small acx-also", text: `also: ${also}` }) : null),
      h("span", { class: "acx-n" }, h("strong", { text: num(a.n) }),
        h("span", { class: `acx-trend ${a.trend > 0 ? "up" : a.trend < 0 ? "down" : ""}`, title: `${num(a.cur)} in the period, ${num(a.prev)} in the one before`, text: trendText(a) })),
      h("span", { class: "acx-spark" }, bars(a.spark, ac.data.step, ac.data.spark_from)),
      h("span", { class: "acx-seen muted small", text: a.last_seen ? relTime(a.last_seen) : "never" }),
      h("span", { class: "acx-tech small", text: a.techniques ? plural(a.techniques, "technique") : "—" }),
      cols ? [
        h("span", { class: "acx-cves small", "data-l": "CVEs", title: CVE_HINT }, cv.cves ? [h("strong", { text: num(cv.cves) }), cv.kev ? h("span", { class: "kev-n", text: ` · ${num(cv.kev)} KEV` }) : null] : h("span", { class: "muted", text: "—" })),
        h("span", { class: "acx-cwe", "data-l": "CWE" }, topList(cv.cwes, "CWE", "weakness")),
        h("span", { class: "acx-capec", "data-l": "CAPEC" }, topList(cv.capecs, "CAPEC", "attack pattern")),
      ] : null);
  }

  /** Small bar chart (one bar per day / week / month) built from DOM boxes, no markup strings. */
  function bars(values, step, from, big) {
    const max = Math.max(1, ...values);
    const unit = step >= 28 * 86400 ? "month" : step >= 7 * 86400 ? "week" : "day";
    return h("span", { class: `acx-bars${big ? " big" : ""}`, role: "img", "aria-label": `Mentions per ${unit}: ${values.join(", ")}` },
      values.map((v, i) => h("span", { class: `acx-bar${v ? "" : " zero"}`, style: { "--v": String(v / max) },
        title: `${unit === "day" ? fmtDate(from + i * step) : `${unit} of ${fmtDate(from + i * step)}`}: ${plural(v, "mention")}` })));
  }

  // ===================================================================== one actor
  function openPage(id) {
    const v = (FW.viewScroller ? FW.viewScroller() : document.querySelector("#dashboardView"));
    if (ac.host && v) ac.scrollTop = v.scrollTop;
    ac.detail = id;
    if (ac.host && ac.host.isConnected) renderPage(ac.host, id);
    if (FW.research && FW.research.track) FW.research.track("actor", id);  // a browser history entry inside 🔬 Research
  }

  async function renderPage(host, id) {
    ac.host = host;
    const back = h("button", { type: "button", class: "btn small", text: "← Back to actors", onclick: () => {
      if (FW.research && FW.research.back && FW.research.back()) return;  // retrace the browser history inside 🔬 Research
      ac.detail = null; host.dataset.scroll = String(ac.scrollTop || 0); renderDirectory(host);
      if (FW.research && FW.research.track) FW.research.track("actor", null);
    } });
    const days = h("select", { "aria-label": "Period for this page" }, DAYS.map(([v, l]) => h("option", { value: v, text: l, selected: v === ac.q.days })));
    days.addEventListener("change", () => { ac.q.days = Number(days.value); saveQ(); renderPage(host, id); });
    const bar = h("div", { class: "cvx-detail-bar" }, back, h("span", { class: "spacer" }), days);
    fill(host, h("div", { class: "cvx-detail-page" }, bar, h("div", { class: "chart-loading", text: "Loading…" })));
    const v = (FW.viewScroller ? FW.viewScroller() : document.querySelector("#dashboardView"));
    if (v) v.scrollTop = 0;
    let p;
    try { p = await api("GET", `/dash/actors/${encodeURIComponent(id)}?days=${ac.q.days}`); } catch (err) {
      fill(host, h("div", { class: "cvx-detail-page" }, bar, h("p", { class: "error", text: err.message })));
      return;
    }
    if (ac.detail !== id || !host.isConnected) return;
    fill(host, h("div", { class: "cvx-detail-page" }, bar, content(p, false)));
  }

  /** The actor page in the side drawer (from a CVE page, a technique, a widget). */
  async function openDrawer(id) {
    const drawer = document.querySelector("#drawer");
    if (!drawer) return;
    const show = (title, body) => {
      fill(drawer,
        h("div", { class: "drawer-head" }, h("h3", { text: title }),
          h("button", { type: "button", class: "btn small", text: "Open in 🎭 Actors", onclick: () => { drawer.hidden = true; open(id); } }),
          h("button", { type: "button", class: "icon-btn", "aria-label": "Close", text: "✕", onclick: () => { drawer.hidden = true; } })),
        h("div", { class: "drawer-body" }, body));
      if (FW.enhanceDrawer) FW.enhanceDrawer(drawer);
      drawer.hidden = false;
    };
    show("Threat actor", h("div", { class: "chart-loading", text: "Loading…" }));
    try {
      const p = await api("GET", `/dash/actors/${encodeURIComponent(id)}?days=${ac.q.days}`);
      show(`${FLAG(p.country)} ${p.name}`.trim(), content(p, true));
    } catch (err) { show("Threat actor", h("p", { class: "error", text: err.message })); }
  }

  const closeDrawer = () => { const d = document.querySelector("#drawer"); if (d) d.hidden = true; };
  const sec = (title, ...body) => h("section", { class: "cvd-sec" }, h("h4", { text: title }), body);
  const chips = (items, fn) => h("div", { class: "chips" }, items.map(fn));
  /** Chips that show the first `first` and a "Show all" for the rest (long weakness / attack pattern lists). */
  const moreChips = (items, fn, first = 12) => {
    if (items.length <= first + 2) return chips(items, fn);
    const box = chips(items.slice(0, first), fn);
    const btn = h("button", { type: "button", class: "link-btn small", text: `Show all ${num(items.length)}`,
      onclick: () => { items.slice(first).forEach((x) => box.insertBefore(fn(x), btn)); btn.remove(); } });
    box.append(btn);
    return box;
  };
  const entityChip = (e, title) => h("button", { type: "button", class: "kw cvx-chip", title: title || "Open its page (articles, videos, podcasts)",
    text: `${e.name} · ${num(e.n)}`, onclick: () => { if (FW.intel) { closeDrawer(); FW.intel.entityPage(e.entity_id); } } });

  function content(p, compact) {
    const g = p.group;
    const hint = "Named in the same articles: a lead to check, not proof.";
    const also = p.also || [];
    const alsoText = h("span", { text: also.slice(0, 14).join(" · ") });
    const alsoEl = h("p", { class: "small acx-akas" }, h("span", { class: "muted", text: `Also known as (${also.length}): ` }), alsoText,
      also.length > 14 ? " " : null, also.length > 14 ? h("button", { type: "button", class: "link-btn small", text: `show all ${also.length}`, onclick: (e) => { alsoText.textContent = also.join(" · "); e.currentTarget.remove(); } }) : null);
    const desc = (g && g.description) || "";
    const descEl = h("p", { class: "cvd-desc", text: desc.length > 700 ? `${desc.slice(0, 700)}…` : desc });

    const head = h("div", { class: "cvd-head" },
      compact ? null : h("h2", { text: `${FLAG(p.country)} ${p.name}`.trim() }),
      h("div", { class: "cvd-badges" },
        p.kind ? h("span", { class: `cvd-pill acx-kind k-${p.kind}`, text: KIND[p.kind] }) : h("span", { class: "cvd-pill", text: "Type unknown" }),
        p.country ? h("span", { class: "cvd-pill", title: "The country the sources link it to", text: `${FLAG(p.country)} ${country(p.country)}` }) : null,
        p.env.map((e) => h("span", { class: `cvd-pill env-${e}`, text: ENV[e] })),
        p.attack_id ? h("span", { class: "cvd-pill mono", title: "MITRE ATT&CK Group ID", text: p.attack_id }) : null),
      also.length ? alsoEl : null,
      h("p", { class: "muted small" }, `Listed by ${p.sources.join(", ") || "—"}`, p.members > 1 ? ` · ${p.members} list entries counted as one actor` : ""),
      desc ? descEl : null,
      desc.length > 700 ? h("button", { type: "button", class: "link-btn small", text: "Show all", onclick: (e) => { descEl.textContent = desc; e.currentTarget.remove(); } }) : null,
      h("div", { class: "cvd-links" },
        g && g.url ? link(g.url, "attack.mitre.org ↗") : null,
        h("button", { type: "button", class: "btn small", title: "Open the Reader on every article that mentions it (under any of its names)", text: "📰 Its articles",
          onclick: () => { closeDrawer(); FW.setMode("reader"); const range = document.getElementById("rangeSelect"); if (range) range.value = p.days ? String(p.days * 86400) : ""; FW.selectView({ type: "entity", id: p.id, name: p.name }); } }),
        FW.intel ? h("button", { type: "button", class: "btn small", title: "Its videos, podcast episodes and posts too", text: "Videos, podcasts…", onclick: () => { closeDrawer(); FW.intel.entityPage(p.id); } }) : null,
        p.profile_count && FW.explorer ? h("button", { type: "button", class: "btn small primary", title: "Show its techniques on the ATT&CK matrix", text: "▦ Show on matrix",
          onclick: () => { closeDrawer(); FW.explorer.matrixFor({ id: p.id, name: p.name }, (DOMAIN[(p.profile[0] || {}).domain] || [])[1]); } }) : null));

    const tiles = h("div", { class: "srcv-sum acx-kpis" },
      tile(num(p.n), `mentions, ${periodText(p.days)}`, null),
      tile(p.trend > 0 ? `+${num(p.trend)}` : num(p.trend), `vs the ${p.window} days before (${num(p.prev)})`, p.trend > 0 ? "up" : p.trend < 0 ? "down" : ""),
      tile(num(p.all_time), "mentions, all time", null),
      tile(p.last_seen ? relTime(p.last_seen) : "never", "last mentioned", null),
      tile(p.first_seen ? fmtDate(p.first_seen) : "—", "first mentioned", null),
      tile(p.profile_count ? num(p.profile_count) : "—", "ATT&CK Techniques (MITRE)", null));

    const kinds = Object.entries(p.totals || {}).filter(([, n]) => n).map(([k, n]) => `${KIND_ICON[k] || ""} ${plural(n, k)}`).join(" · ");
    const activity = sec(`Activity (${periodText(p.days)})`,
      bars(p.timeline.map((x) => x.n), p.step, (p.timeline[0] || {}).ts || 0, true),
      h("div", { class: "acx-axis muted small" }, h("span", { text: fmtDate((p.timeline[0] || {}).ts) }), h("span", { text: "now" })),
      kinds ? h("p", { class: "muted small", text: kinds }) : null);

    const profile = sec(`ATT&CK Techniques by Tactic${p.profile_count ? ` (${num(p.profile_count)}, from MITRE's Group profile)` : ""}`,
      p.profile.length ? p.profile.map((d) => h("div", { class: "acx-dom" },
        p.profile.length > 1 ? h("h5", { text: (DOMAIN[d.domain] || [d.domain])[0] }) : null,
        h("div", { class: "acx-tactics" }, d.tactics.map((t) => h("div", { class: "acx-tactic" },
          h("div", { class: "acx-tname" }, h("strong", { text: t.name }), h("span", { class: "muted small", text: ` ${t.techniques.length}` })),
          t.techniques.map((x) => h("div", { class: "acx-tech-item" },
            h("button", { type: "button", class: `acx-t${x.used ? " used" : ""}`, title: `${x.id} ${x.name}${x.used ? "" : " (only through a Sub-technique)"}${x.articles ? `\nnamed with it in ${plural(x.articles, "article")}` : ""}`,
              onclick: () => FW.explorer && FW.explorer.openTechnique(x.id) }, h("span", { text: x.name }), x.articles ? h("span", { class: "mx-n", text: num(x.articles) }) : null),
            x.subs.map((s) => h("button", { type: "button", class: "acx-t sub used", title: `${s.id} ${s.name}`, onclick: () => FW.explorer && FW.explorer.openTechnique(s.id) },
              h("span", { text: `↳ ${s.name}` }), s.articles ? h("span", { class: "mx-n", text: num(s.articles) }) : null)))))))))
        : h("p", { class: "muted small", text: "MITRE has no ATT&CK profile for this actor. The techniques its articles name are listed below." }));

    const al = p.alongside;
    const coTech = sec("Techniques named alongside it", al.techniques.length ? chips(al.techniques, (x) => h("button", { type: "button", class: `kw cvx-chip${x.in_profile ? " acx-in" : ""}`,
      title: `${x.id}${x.in_profile ? " · also in MITRE's profile" : ""}\n${hint}`, text: `${x.in_profile ? "✓ " : ""}${x.name.replace(/\s*\([^)]*\)\s*$/, "")} · ${num(x.n)}`,
      onclick: () => FW.explorer && FW.explorer.openTechnique(x.id) })) : h("p", { class: "muted small", text: `None ${periodText(p.days)}.` }),
      al.techniques.some((x) => x.in_profile) ? h("p", { class: "muted small", text: "✓ = also in MITRE's profile." }) : null);

    const software = p.attack_id ? sec(`Software (ATT&CK)${p.software ? ` (${p.software.length})` : ""}`,
      p.software === null ? pending("MITRE ATT&CK's Software list is not stored yet.")
        : p.software.length ? chips(p.software, (s) => link(s.url, `${s.name}${s.kind ? ` · ${s.kind}` : ""}`, "kw")) : h("p", { class: "muted small", text: "None listed." })) : null;
    const malware = sec("Malware named alongside it", al.malware.length ? chips(al.malware, (e) => entityChip(e)) : h("p", { class: "muted small", text: `None ${periodText(p.days)}.` }));
    const targets = sec("Sectors and countries named alongside it",
      al.sectors.length ? h("div", { class: "acx-sub" }, h("span", { class: "muted small", text: "Sectors" }), chips(al.sectors, (e) => entityChip(e))) : null,
      al.countries.length ? h("div", { class: "acx-sub" }, h("span", { class: "muted small", text: "Countries and regions" }), chips(al.countries, (e) => entityChip(e))) : null,
      !al.sectors.length && !al.countries.length ? h("p", { class: "muted small", text: `None ${periodText(p.days)}.` }) : h("p", { class: "muted small", text: hint }));

    const cveRow = (c, extra) => h("li", null,
      c.known === false ? h("span", { class: "mono", title: "Not in the stored CVE list", text: c.id })
        : h("button", { type: "button", class: "link-btn mono", text: c.id, onclick: () => { closeDrawer(); FW.explorer && FW.explorer.openCve(c.id); } }),
      " ", c.severity || c.score ? sevBadge(c.severity, c.score) : null, c.kev ? h("span", { class: "cvd-pill danger", text: "KEV" }) : null,
      h("span", { class: "muted small", text: ` ${extra}` }));
    const linkedCves = sec("CVEs it exploits", p.cve_links === null ? pending("actor ↔ CVE links come with the new CVE data.")
      : p.cve_links.length ? h("ul", { class: "cvd-list" }, p.cve_links.map((c) => cveRow(c, `· ${c.source} · ${c.confidence}`))) : h("p", { class: "muted small", text: "None recorded." }));
    const namedCves = sec(`CVEs named in its articles (${periodText(p.days)})`,
      p.cves.length ? h("ul", { class: "cvd-list" }, p.cves.map((c) => cveRow(c, `· ${plural(c.articles, "article")}`))) : h("p", { class: "muted small", text: "None." }),
      h("p", { class: "muted small", text: p.cves_from === "linked" ? "From the article ↔ CVE index." : "Read from the text of its newest 400 articles. Naming a CVE is not the same as exploiting it." }));
    const toResearch = (kind, id) => { closeDrawer(); if (FW.research && FW.research.available()) FW.research.open(kind, id); };
    const wk = p.weaknesses;
    const weak = wk === undefined ? null : sec("Weaknesses (CWE) and Attack Patterns (CAPEC) behind the CVEs it exploits",
      wk === null ? pending("actor ↔ CVE links come with the new CVE data.")
        : !wk.cwes.length ? h("p", { class: "muted small", text: "None: no CVE it exploits has a weakness (CWE) recorded yet." })
          : [h("div", { class: "acx-sub" }, h("span", { class: "muted small", text: "Weaknesses (CWE), by how many of its CVEs have them" }),
            moreChips(wk.cwes, (w) => h("button", { type: "button", class: "kw cvx-chip", title: `${w.cve_ids.join(", ")}\nOpen CWE-${w.id} in 🔬 Research`,
              text: `CWE-${w.id}${w.name ? ` ${w.name}` : ""} · ${plural(w.cves, "CVE")}${w.kev ? ` · ${num(w.kev)} KEV` : ""}`, onclick: () => toResearch("cwe", w.id) }))),
          wk.capecs.length ? h("div", { class: "acx-sub" }, h("span", { class: "muted small", text: "Related Attack Patterns (CAPEC) of those weaknesses (derived)" }),
            moreChips(wk.capecs, (c) => h("button", { type: "button", class: "kw cvx-chip",
              title: `Through CWE-${c.via.join(", CWE-")}${c.techniques.length ? `\nCAPEC Taxonomy Mappings to ATT&CK: ${c.techniques.join(", ")}` : ""}\nOpen CAPEC-${c.id} in 🔬 Research`,
              text: `CAPEC-${c.id} ${c.name} · ${plural(c.cves, "CVE")}`, onclick: () => toResearch("capec", c.id) }))) : null,
          h("p", { class: "muted small", text: "From the CVEs it exploits (curated or stated links); each CVE's weakness from its CVE Record / NVD, attack patterns through CAPEC's Related Weaknesses." })]);
    const advisories = p.advisories === null ? null : sec("Advisories about those CVEs", p.advisories.length ? h("ul", { class: "cvd-list" }, p.advisories.map((a) => h("li", null,
      link(a.url, a.title || a.id), h("span", { class: "muted small", text: ` · ${a.issuer} · ${fmtDate(a.published)}` })))) : h("p", { class: "muted small", text: "None." }));

    const actorChip = (o, text, title) => h("button", { type: "button", class: "kw cvx-chip", title, text,
      onclick: () => (compact ? openDrawer(o.id) : openPage(o.id)) });
    const related = sec("Related actors",
      p.actors.length ? h("div", { class: "acx-sub" }, h("span", { class: "muted small", text: "Named in the same articles" }),
        chips(p.actors, (o) => actorChip(o, `${FLAG(o.country)} ${o.name} · ${num(o.n)}`.trim(), hint))) : null,
      p.similar.length ? h("div", { class: "acx-sub" }, h("span", { class: "muted small", text: "ATT&CK Groups most alike by shared Techniques" }),
        chips(p.similar, (o) => (o.id ? actorChip(o, `${o.name} · ${o.shared} shared`, `${o.attack_id}: ${o.shared} techniques in common (${Math.round(o.score * 100)}% overlap)`)
          : h("span", { class: "kw", text: `${o.name} · ${o.shared} shared` })))) : null,
      !p.actors.length && !p.similar.length ? h("p", { class: "muted small", text: "None found." }) : null);

    const latest = sec(`Latest (${periodText(p.days)})`, p.latest.length ? h("ul", { class: "cvd-list acx-latest" }, p.latest.map((a) => h("li", null,
      h("span", { "aria-hidden": "true", text: `${KIND_ICON[a.kind] || "📰"} ` }),
      h("button", { type: "button", class: "link-btn", text: a.title || "(untitled)", onclick: () => { closeDrawer(); FW.openArticleInReader(a.id); } }),
      h("span", { class: "muted small", text: ` · ${a.feed} · ${fmtDate(a.sort_ts)}` })))) : h("p", { class: "muted small", text: "Nothing in this period." }));

    // 🛡 D3FEND countermeasures for its MITRE profile techniques (top 8 per Defensive Tactic), opened in 🔬 Research
    const d3 = p.d3fend === undefined || !FW.d3fend ? null : FW.d3fend.countermeasures(p.d3fend, {
      sec, pending, num,
      openD3: (key) => { closeDrawer(); if (FW.research && FW.research.available()) FW.research.open("d3fend", key); },
    }, {
      title: "D3FEND countermeasures for its techniques", count: "of its ATT&CK techniques",
      none: p.profile_count ? "D3FEND maps no countermeasure to its techniques." : "No MITRE ATT&CK profile, so no techniques to counter.",
      note: p.d3fend && p.d3fend.total ? `MITRE D3FEND Defensive Techniques that counter ${num(p.d3fend.countered)} of its ${num(p.d3fend.given)} ATT&CK techniques (MITRE's Group profile); the number = how many of them each counters.` : "",
      matrix: p.attack_group && FW.research && FW.research.d3fendFor ? () => { closeDrawer(); FW.research.d3fendFor(p.attack_group, g ? g.name : ""); } : null,
    });

    return h("div", { class: `cvd acx-page${compact ? " compact" : ""}` }, head, tiles,
      h("div", { class: "cvd-grid" },
        h("div", { class: "cvd-col" }, activity, profile, d3, coTech),
        h("div", { class: "cvd-col" }, latest, malware, software, targets, linkedCves, weak, namedCves, advisories, related)));
  }

  function tile(value, label, cls) {
    return h("div", { class: `srcv-tile${cls ? ` acx-${cls}` : ""}` }, h("strong", { text: value }), h("span", { text: label }));
  }

  // ===================================================================== navigation
  /** Open an actor's page in 📊 Dashboards → 🎭 Actors (from anywhere). */
  function open(id) {
    ac.detail = Number(id) || null;
    if (FW.explorer && FW.explorer.showView) { FW.explorer.showView("actors"); return; }
    if (FW.currentMode() !== "dashboard") FW.setMode("dashboard");
    if (FW.dashboard) FW.dashboard.view("actors");
  }

  /** For 🔬 Research's history: the actor page shown (null = the directory), and showing one without adding an entry. */
  const current = () => ac.detail;
  function setDetail(id) {
    if (!id && ac.detail) ac.restoreScroll = ac.scrollTop || 0;
    ac.detail = Number(id) || null;
  }

  FW.actors = { render: renderDirectory, open, openDrawer, current, setDetail };
})();
