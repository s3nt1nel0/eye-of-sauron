/* 🛡 MITRE D3FEND inside 🔬 Research: the D3FEND Matrix (Defensive Tactics → Defensive Techniques), a page per
 * Defensive Technique, and the "D3FEND countermeasures" sections on ATT&CK technique and actor pages.
 * Served by /api/v1/research/d3fend*. Drawn by research.js, which passes its kit (cache, filters, CVE list, actor chips,
 * navigation). Labels are D3FEND's own terms. Text goes in only through h(); outside links only through safeUrl. */
(function () {
  "use strict";
  const FW = window.FW;
  if (!FW) return;
  const { h, fill, safeUrl } = FW;
  const FRAMEWORKS = [["enterprise", "ATT&CK Enterprise"], ["ics", "ATT&CK for ICS"], ["sparta", "SPARTA (space systems)"], ["mobile", "ATT&CK Mobile"], ["atlas", "MITRE ATLAS"]];
  const SHORT = { enterprise: "Enterprise", ics: "ICS", sparta: "SPARTA", mobile: "Mobile", atlas: "ATLAS" };
  const HINT = {
    tactic: "D3FEND Defensive Tactic: Model, Harden, Detect, Isolate, Deceive, Evict, Restore",
    counters: "Offensive techniques it counters: D3FEND links a Defensive Technique to the offensive techniques that act on the same Digital Artifact (d3fend.mitre.org's inferred mappings)",
    groups: "ATT&CK Groups that MITRE lists as using at least one of the techniques it counters",
  };
  const poss = (name) => `${name}${/s$/i.test(name) ? "'" : "'s"}`;  // ShinyHunters' / APT28's
  const link = (url, text, cls) => { const u = safeUrl(url); return u ? h("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: cls, text }) : h("span", { text }); };
  const attackUrl = (fw, id) => {
    if (fw === "sparta") return `https://sparta.aerospace.org/technique/${encodeURIComponent(id)}/`;
    if (fw === "atlas") return `https://atlas.mitre.org/techniques/${encodeURIComponent(id)}`;
    const [base, subId] = id.split(".");
    return `https://attack.mitre.org/techniques/${encodeURIComponent(base)}/${subId ? `${encodeURIComponent(subId)}/` : ""}`;
  };

  // ===================================================================== the matrix
  async function matrix(host, st, kit) {
    const { num, plural, skeleton } = kit;
    const fwSel = h("select", { "aria-label": "Offensive framework", title: "Which offensive techniques the counts are about" },
      FRAMEWORKS.map(([v, l]) => h("option", { value: v, text: `Counters: ${l}`, selected: v === st.framework })));
    fwSel.addEventListener("change", () => { st.framework = fwSel.value; kit.save(); draw(); });
    const colours = () => [["counters", "Colour: techniques it counters"], ["groups", "Colour: ATT&CK Groups using them"]]
      .concat(st.group ? [["group", `Colour: ${poss(st.groupName || st.group)} techniques it counters`]] : []);
    const colSel = h("select", { "aria-label": "Colour by" });
    const fillColours = () => fill(colSel, colours().map(([v, l]) => h("option", { value: v, text: l, selected: v === st.colour })));
    fillColours();
    colSel.addEventListener("change", () => { st.colour = colSel.value; kit.save(); paint(); });
    const subs = h("label", { class: "chk small", title: "Show the techniques under each top-level technique, as the site's matrix does" },
      h("input", { type: "checkbox", checked: st.subs !== false, onchange: (e) => { st.subs = e.target.checked; kit.save(); paint(); } }), " Sub-techniques");
    const sum = h("p", { class: "muted small d3-sum" });
    const grid = h("div", { class: "d3-grid" }, skeleton(10));
    const jump = h("nav", { class: "d3-jump", "aria-label": "Jump to a Defensive Tactic" });  // phones: the tactics stack, so offer jumps
    const groupBox = h("div", { class: "d3-groupbox" });
    fill(host, h("div", { class: "d3-view" },
      h("div", { class: "cvx-bar d3-bar" }, h("strong", { class: "d3-title", text: "🛡 MITRE D3FEND Matrix" }), fwSel, colSel, subs,
        FW.matrixZoom ? FW.matrixZoom(grid) : null),
      groupBox, sum, jump, h("div", { class: "d3-wrap" }, grid)));
    let d = null;
    async function draw() {
      fill(grid, skeleton(10));
      const p = new URLSearchParams({ framework: st.framework });
      if (st.group) p.set("group", st.group);
      try { d = await kit.cget(`/research/d3fend?${p}`); } catch (err) { fill(grid, h("p", { class: "error", text: err.message })); return; }
      if (!grid.isConnected) return;
      if (d.group) { st.groupName = d.group.name; fillColours(); }
      if (st.colour === "group" && !st.group) st.colour = "counters";
      const fw = d.frameworks.find((x) => x.id === d.framework) || {};
      fill(sum, `D3FEND ${d.version || ""} · ${d.tactics.length} Defensive Tactics · ${plural(d.total, "Defensive Technique")} · `,
        fw.countered ? `${fw.label}: ${num(fw.countered)} of ${num(fw.listed)} offensive techniques countered, by ${plural(fw.defensive, "Defensive Technique")}. `
          : `D3FEND ${d.version || ""} maps no countermeasures to ${fw.label} yet (it lists ${plural(fw.listed, "technique")}). `,
        "Click a technique for what it counters and what that reaches here: CVEs, weaknesses and actors.");
      fill(groupBox, d.group ? h("div", { class: "d3-group" },
        h("span", { text: `🎭 ${d.group.name} (${d.group.id}): ${num(d.group.countered)} of its ${plural(d.group.techniques, "ATT&CK technique")} have a countermeasure in ${fw.label || "this framework"}.` }),
        h("button", { type: "button", class: "link-btn small", text: "✕ Clear", onclick: () => { st.group = ""; st.groupName = ""; st.colour = "counters"; kit.save(); fillColours(); draw(); kit.sync("replace"); } })) : null);
      paint();
    }
    function paint() {
      if (!d) return;
      const metric = (n) => (st.colour === "groups" ? n.groups : st.colour === "group" ? (n.group || 0) : n.counters);
      let max = 1;
      const walk = (n) => { max = Math.max(max, metric(n)); n.children.forEach(walk); };
      d.tactics.forEach((t) => t.items.forEach(walk));
      const heat = (v) => (v ? (0.08 + 0.5 * Math.log1p(v) / Math.log1p(max)).toFixed(3) : "0");
      const what = st.colour === "groups" ? "ATT&CK Groups using what it counters" : st.colour === "group" ? `of ${poss(st.groupName || st.group)} techniques it counters` : `${SHORT[d.framework]} techniques it counters`;
      const cell = (n, level) => {
        const v = metric(n);
        const by = Object.entries(n.by || {}).map(([k, c]) => `${SHORT[k] || k} ${c}`).join(" · ");
        return [h("button", { type: "button", class: `d3-cell lvl-${Math.min(level, 4)}${v ? "" : " zero"}${level === 0 ? " top" : ""}`, style: { "--heat": heat(v) },
          title: `${n.id ? `${n.id} ` : ""}${n.name}\n${n.definition}${n.definition.length >= 280 ? "…" : ""}\n\nCounters: ${by || "none mapped"}${n.groups ? ` · used by ${n.groups} ATT&CK Groups` : ""}`,
          onclick: () => kit.openD3(n.key) },
        h("span", { class: "d3-name" }, n.name, n.id ? h("span", { class: "d3-id mono", text: ` ${n.id}` }) : null),
        h("span", { class: "d3-n", "aria-label": `${num(v)} ${what}`, text: v ? num(v) : "" })),
        st.subs !== false ? n.children.map((c) => cell(c, level + 1)) : null];
      };
      fill(jump, d.tactics.map((t, i) => h("button", { type: "button", class: "kw cvx-chip", text: t.name,
        onclick: () => { const col = grid.children[i]; if (col) col.scrollIntoView({ block: "start", behavior: "smooth" }); } })));
      fill(grid, d.tactics.map((t) => h("section", { class: "d3-col", "aria-label": `${t.name}: ${t.count} techniques` },
        h("div", { class: "d3-tactic", title: `${HINT.tactic}\n\n${t.description}` }, h("strong", { text: t.name }), h("span", { class: "muted small", text: plural(t.count, "technique") })),
        t.items.map((n) => cell(n, 0)))));
    }
    await draw();
  }

  // ===================================================================== a Defensive Technique's page
  async function page(host, key, st, kit) {
    const { num, plural, skeleton, sec } = kit;
    const crumbs = h("nav", { class: "rs-crumbs", "aria-label": "Where it sits in the matrix" },
      h("button", { type: "button", class: "link-btn", text: "🛡 D3FEND Matrix", onclick: () => kit.toMatrix() }));
    const body = h("div", { class: "rs-page" }, skeleton(3, "rs-skel-head"), skeleton(6));
    fill(host, h("div", { class: "rs-pagewrap" }, crumbs, kit.filterBar(() => page(host, key, st, kit)), body));
    let p;
    try { p = await kit.cget(`/research/d3fend/${encodeURIComponent(key)}?${kit.fq()}`); } catch (err) { fill(body, h("p", { class: "error", text: err.message })); return; }
    if (!body.isConnected) return;
    crumbs.append(h("span", { class: "muted", "aria-hidden": "true", text: " › " }), h("span", { title: HINT.tactic, text: p.tactic.name }),
      ...p.trail.flatMap((x) => [h("span", { class: "muted", "aria-hidden": "true", text: " › " }), h("button", { type: "button", class: "link-btn", text: x.name, onclick: () => kit.openD3(x.key) })]),
      h("span", { class: "muted", "aria-hidden": "true", text: " › " }), h("strong", { "aria-current": "page", text: p.name }));
    const counted = p.frameworks.filter((f) => f.items.length);
    const head = h("div", { class: "cvd-head" },
      h("h2", null, p.id ? h("span", { class: "mono", text: p.id }) : null, ` ${p.name}`),
      h("div", { class: "cvd-badges" }, h("span", { class: "cvd-pill", title: HINT.tactic, text: `Defensive Tactic: ${p.tactic.name}` }),
        h("span", { class: "cvd-pill", title: "D3FEND ontology version", text: `D3FEND ${p.version || ""}`.trim() })),
      p.definition ? h("p", { class: "cvd-desc", text: p.definition }) : null,
      h("div", { class: "cvd-links" }, link(p.url, "d3fend.mitre.org ↗")));
    const s = p.stats, all = p.all, filtered = s.cves !== all.cves;
    const tile = (v, l, cls, of, title) => h("div", { class: `srcv-tile${cls ? ` ${cls}` : ""}`, title }, h("strong", { text: num(v) }), h("span", { text: of !== undefined && filtered ? `${l} (of ${num(of)})` : l }));
    const tiles = h("div", { class: "srcv-sum rs-tiles" },
      counted.length ? counted.map((f) => tile(f.items.length, `${SHORT[f.id]} techniques countered`, "", undefined, `${HINT.counters}\n\n${f.label} lists ${f.listed} techniques.`))
        : tile(0, "offensive techniques countered", "", undefined, HINT.counters),
      tile(p.group_total, "ATT&CK Groups using them", "", undefined, HINT.groups),
      tile(s.cves, "CVEs behind them", "", all.cves, "CVEs linked to the ATT&CK techniques it counters: curated (CTID / KEV) or derived through their weakness (CVE → CWE → CAPEC → ATT&CK), so a broad lead"),
      tile(s.kev, "of those actively exploited (KEV)", s.kev ? "bad" : "", all.kev));
    const list = h("div", { class: "rs-cves" });
    const offensive = sec(`Offensive Techniques it counters (${num(counted.reduce((a, f) => a + f.items.length, 0))})`,
      counted.length ? counted.map((f) => h("details", { class: "d3-fw", open: f.id === "enterprise" || counted.length === 1 },
        h("summary", null, h("strong", { text: f.label }), h("span", { class: "muted small", text: ` · ${num(f.items.length)} of ${num(f.listed)}` })),
        h("div", { class: "d3-offlist" }, f.items.map((x) => h("div", { class: "d3-off" },
          (f.id === "enterprise" || f.id === "ics" || f.id === "mobile") && x.known
            ? h("button", { type: "button", class: "link-btn mono", text: x.id, title: `Open ${x.id} in Research: its CVEs, weaknesses, attack patterns, groups`, onclick: () => kit.openPage("technique", x.id, x.id) })
            : link(attackUrl(f.id, x.id), x.id, "mono"),
          h("span", { text: ` ${x.name}` }),
          !x.known && f.id !== "sparta" && f.id !== "atlas" ? h("span", { class: "cvd-pill", title: "D3FEND 1.6 uses ATT&CK v19; this ID is not in the ATT&CK version stored here", text: "not in current ATT&CK" }) : null,
          x.via.length ? h("span", { class: "muted small d3-via", title: "The offensive technique's link to the Digital Artifact the mapping goes through", text: ` · ${x.via.join(" · ")}` }) : null)))))
        : h("p", { class: "muted small", text: "D3FEND maps no offensive technique to it (as on d3fend.mitre.org). Its sub-techniques may have their own." }),
      h("p", { class: "muted small", text: "D3FEND's inferred mappings: the defensive technique and the offensive technique act on the same Digital Artifact." }));
    const artifacts = sec(`Digital Artifacts (${p.artifacts.length})`, p.artifacts.length ? h("div", { class: "chips" }, p.artifacts.map((a) =>
      h("span", { class: "kw", title: a.id, text: `${a.relation} ${a.name}` }))) : h("p", { class: "muted small", text: "None listed." }));
    const family = sec("In the matrix", p.trail.length ? h("div", { class: "rs-sub" }, h("span", { class: "muted small", text: "Under" }),
      h("div", { class: "chips" }, p.trail.map((x) => chip(x, kit)))) : h("p", { class: "muted small", text: `A top-level technique of ${p.tactic.name}.` }),
      p.children.length ? h("div", { class: "rs-sub" }, h("span", { class: "muted small", text: `Its sub-techniques (${p.children.length})` }),
        h("div", { class: "chips" }, p.children.map((x) => chip(x, kit)))) : null);
    const groups = sec(`ATT&CK Groups using what it counters (${num(p.group_total)})`, p.groups.length ? [h("div", { class: "chips" }, p.groups.map((g) => h("button", { type: "button", class: "kw cvx-chip",
      title: `${g.name} uses ${g.n} of the techniques it counters (MITRE's Group profile) · open its actor page`, text: `${g.name} (${g.id}) · ${num(g.n)}`,
      onclick: () => (g.entity_id && FW.actors ? FW.actors.openDrawer(g.entity_id) : null) }))),
      p.group_total > p.groups.length ? h("p", { class: "muted small", text: `The ${p.groups.length} using the most of them.` }) : null]
      : h("p", { class: "muted small", text: "None: no ATT&CK Group profile uses these techniques." }));
    fill(body, head, tiles, h("div", { class: "cvd-grid rs-grid" },
      h("div", { class: "cvd-col" }, offensive, kit.cveSection("d3fend", p.key, list)),
      h("div", { class: "cvd-col" }, family, artifacts, groups, kit.actorsSection(p), h("p", { class: "muted small", text: "Actors: those exploiting the CVEs behind the techniques it counters (same rule as 🎭 Actors)." }))));
    kit.loadCves("d3fend", p.key, list, false);
  }

  const chip = (x, kit) => h("button", { type: "button", class: "kw cvx-chip", title: "Open this Defensive Technique", text: `${x.id ? `${x.id} ` : ""}${x.name}`, onclick: () => kit.openD3(x.key) });

  /** "D3FEND countermeasures" on an ATT&CK technique or actor page: Defensive Techniques by Defensive Tactic. */
  function countermeasures(d, kit, opts) {
    const o = opts || {};
    const title = o.title || "D3FEND countermeasures";
    if (d === undefined) return null;
    if (d === null) return kit.sec(title, kit.pending("D3FEND data comes with the next update."));
    if (!d.total) return kit.sec(`${title} (0)`, h("p", { class: "muted small", text: o.none || "D3FEND maps no countermeasure to it." }));
    return kit.sec(`${title} (${kit.num(d.total)})`,
      d.tactics.map((t) => h("div", { class: "rs-sub" }, h("span", { class: "muted small", title: HINT.tactic, text: `${t.name} (${kit.num(t.total)})` }),
        h("div", { class: "chips" }, t.items.map((x) => h("button", { type: "button", class: "kw cvx-chip",
          title: o.count ? `Counters ${x.n} ${o.count} · open this Defensive Technique` : "Open this Defensive Technique",
          text: `${x.name}${o.count ? ` · ${kit.num(x.n)}` : ""}`, onclick: () => kit.openD3(x.key) }))),
        t.total > t.items.length ? h("span", { class: "muted small", text: ` +${kit.num(t.total - t.items.length)} more` }) : null)),
      o.note ? h("p", { class: "muted small", text: o.note }) : null,
      o.matrix ? h("button", { type: "button", class: "btn small", text: "🛡 Show on the D3FEND matrix", onclick: o.matrix }) : null);
  }

  function render(host, st, kit) {
    if (st.page) page(host, st.page, st, kit); else matrix(host, st, kit);
  }

  FW.d3fend = { render, countermeasures };
})();
