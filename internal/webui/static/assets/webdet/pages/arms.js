// Challenge arms page (/cfm-admin/webdetector/arms/): every challenge arm
// the node made in a window, automatic (vhost, form) and manual, with how
// often each vhost / endpoint armed, by what, who the readings named and, on
// a row's click, who met it (countries, ASNs, addresses that were rejected or
// solved). Read from the detection history (arms-model.js names the rows);
// display only, nothing is decided here. Every value shown came from a log or
// a client: the DOM is built with textContent only. Admin-only
// (ADMIN_ONLY_NAV_PATHS): the readings name other tenants' visitors and the
// node's policy; a scoped viewer gets a note and no read.
import {
  WINDOWS, MAX_PAGES, KIND_LABELS, ARM_READS, VHOSTS_PATH, RULES_PATH, liveVhosts, liveForms,
  historyPath, pageDone, summarize, totals, topList, topText,
  solveShare, whoMet, formClients, fmtInt, fmtDur, relTime, fmtWhen, errorText, str,
} from "../arms-model.js";

(() => {
  const controller = window.CFMControllerBootstrap.initSharedController({});
  const st = {
    modeKnown: false, isScopedMode: false, win: WINDOWS[0],
    list: { state: "loading" }, openKey: "", detail: null, seq: 0, detailSeq: 0,
  };
  const api = controller.createApiClient({ basePath: "/cfm-admin/api", isScoped: () => st.isScopedMode });

  const $ = (id) => document.getElementById(id);
  const el = {
    head: $("armsHead"), note: $("armsNote"), table: $("armsTable"), refreshBtn: $("refreshBtn"),
    updated: $("armsUpdated"), win: $("armsWindow"),
  };

  function h(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : String(v));
    }
    for (const c of kids.flat(Infinity)) {
      if (c == null || c === false) continue;
      n.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return n;
  }

  function setNote(text, bad) {
    el.note.hidden = !text;
    el.note.textContent = text || "";
    el.note.className = "ml-note" + (bad ? " bad" : " muted");
  }

  const nowUnix = () => Math.floor(Date.now() / 1000);

  // ── reads ─────────────────────────────────────────────────────────────

  // readAll pages one type back to the window's start (at most MAX_PAGES).
  async function readAll(read, sinceUnix) {
    let rows = [], beforeTS = 0, beforeID = 0, cut = false;
    for (let i = 0; i < MAX_PAGES; i++) {
      const res = await api(historyPath({ ...read, beforeTS, beforeID }));
      const page = (res && Array.isArray(res.rows)) ? res.rows : [];
      rows = rows.concat(page);
      if (pageDone(res, sinceUnix)) return { rows, cut: false };
      beforeTS = res.next.before_ts;
      beforeID = res.next.before_id;
      cut = true;
    }
    return { rows, cut };
  }

  async function refresh() {
    if (!st.modeKnown || st.isScopedMode) return;
    const seq = ++st.seq;
    el.refreshBtn.disabled = true;
    const since = nowUnix() - st.win.sec;
    let next;
    try {
      // armed now: the live sources, each read on its own (a failed one
      // reads "unknown", never "not armed")
      const liveRead = (path, fn) => api(path).then((d) => fn(Array.isArray(d) ? d : (d && Array.isArray(d.rows) ? d.rows : []), nowUnix()), () => null);
      const [parts, vhosts, forms] = await Promise.all([
        Promise.all(ARM_READS.map((r) => readAll(r, since))),
        liveRead(VHOSTS_PATH, liveVhosts),
        liveRead(RULES_PATH, liveForms),
      ]);
      next = { state: "ok", rows: parts.flatMap((p) => p.rows), cut: parts.some((p) => p.cut), live: { vhosts, forms }, at: Date.now() };
    } catch (err) {
      next = { state: "error", error: errorText(err), rows: st.list.rows, live: st.list.live, at: st.list.at };
    } finally {
      if (seq === st.seq) el.refreshBtn.disabled = false;
    }
    if (seq !== st.seq) return;
    st.list = next;
    render();
    if (st.openKey) loadDetail(st.openKey);
  }

  // ── list ──────────────────────────────────────────────────────────────

  const COLS = 10;

  function kindCell(g) {
    return h("td", { class: "au-nowrap" }, KIND_LABELS[g.kind] || g.kind,
      g.live === true ? h("span", { class: "pill warn gr-capped", title: "armed now" }, "on")
        : g.live === null ? h("span", { class: "muted gr-capped", title: "the live state could not be read" }, "?") : null);
  }

  function whereCell(g, open) {
    return h("td", { class: "gr-sig" },
      h("div", { class: "gr-sig-key" }, (open ? "▾ " : "▸ ") + g.host),
      g.path ? h("div", { class: "muted gr-mono" }, g.path) : null);
  }

  function whyCell(g) {
    const trig = topText(g.triggers, 3);
    const extra = g.kind === "form" && (g.rule || g.why) ? (g.rule || "-") + (g.why ? " · " + g.why : "") : "";
    return h("td", { class: "au-text" }, trig, extra ? h("div", { class: "muted gr-mono" }, extra) : null);
  }

  function liftCell(g) {
    if (g.kind === "form") return h("td", { class: "muted" }, g.lifts ? topText(g.offReasons, 2) : "24 h, refreshed while abused");
    if (!g.outcomes && !g.lifts) return h("td", { class: "muted" }, "-");
    return h("td", { class: "au-text" }, topText(g.offReasons, 2),
      g.outcomes ? h("div", { class: "muted" }, "held " + fmtDur(g.durSec / Math.max(1, g.outcomes)) + " on average") : null);
  }

  function metCell(g) {
    if (g.kind === "form") return h("td", { class: "pt-r" }, g.posts ? fmtInt(g.posts) + " POSTs/24h" : "-");
    if (!g.challenged) return h("td", { class: "pt-r muted" }, "-");
    return h("td", { class: "pt-r", title: "challenged clients / solved browser clients / rejected clients, summed over the lifts in the window; solved % is of the challenged browser clients (the ledger's solve_share)" },
      fmtInt(g.challenged) + " / " + fmtInt(g.solved) + " / " + fmtInt(g.rejectedClients),
      h("div", { class: "muted" }, "solved " + solveShare(g) + (g.farmArms ? " · farm-shaped " + g.farmArms : "")));
  }

  function row(g, now) {
    const open = st.openKey === g.key;
    return h("tr", { class: "gr-row" + (open ? " on" : ""), tabindex: "0", role: "button", "aria-expanded": open ? "true" : "false", "data-key": g.key },
      kindCell(g),
      whereCell(g, open),
      h("td", { class: "pt-r" }, fmtInt(g.arms), g.kind === "form" && g.armCount > 1 ? h("div", { class: "muted", title: "arms of this endpoint since the daemon started" }, "×" + fmtInt(g.armCount) + " total") : null),
      h("td", { class: "au-nowrap", title: fmtWhen(g.lastOn) }, relTime(g.lastOn, now)),
      whyCell(g),
      h("td", { class: "au-text gr-mono" }, topText(g.nets, 2)),
      h("td", { class: "au-nowrap" }, topText(g.asns, 2)),
      metCell(g),
      liftCell(g),
      h("td", { class: "au-nowrap", title: fmtWhen(g.lastOff) }, g.live === true ? (g.liveUntil ? "until " + relTime(g.liveUntil, now).replace(/^in /, "+") : "on") : relTime(g.lastOff, now)),
    );
  }

  function render() {
    if (!st.modeKnown) { setNote("Loading…", false); return; }
    if (st.isScopedMode) {
      el.head.replaceChildren();
      el.table.replaceChildren();
      setNote("Challenge arms cover every tenant's vhosts and the node's policy: they are for the server's administrators only.", true);
      return;
    }
    const src = st.list;
    if (src.state === "loading") setNote("Loading…", false);
    else if (src.state === "error") setNote("Could not read the history (" + src.error + ")" + (src.rows ? "; showing the last read." : "."), true);
    else if (src.cut) setNote("The window holds more rows than one read takes: the oldest part of it is not shown.", true);
    else if (src.live && (!src.live.vhosts || !src.live.forms)) setNote("The live state could not be read" + (!src.live.vhosts ? " (challenged vhosts)" : "") + (!src.live.forms ? " (traffic rules)" : "") + ": \"armed now\" reads ? there.", true);
    else setNote("", false);
    if (!src.rows) { el.table.replaceChildren(); return; }

    const now = nowUnix();
    const groups = summarize(src.rows, now, st.win.sec, src.live || {});
    const t = totals(groups);
    el.head.replaceChildren(
      h("span", {}, "In the last " + st.win.label + ": ", h("strong", {}, fmtInt(t.arms)), " arms on ", h("strong", {}, fmtInt(t.vhosts)), " vhosts"),
      h("span", { class: "muted" }, " (" + Object.entries(t.byKind).map(([k, n]) => (KIND_LABELS[k] || k) + " " + n).join(", ") + ")"),
      h("span", {}, " · armed now: ", h("strong", {}, fmtInt(t.live))),
    );

    const head = h("tr", {}, ["Kind", "Vhost / endpoint", "Arms", "Last arm", "Why (trigger · terms)", "Top network", "Top ASN",
      "Met it (challenged / solved / rejected)", "Lift", "Lifted / until"].map((x, i) => h("th", { class: [2, 7].includes(i) ? "pt-r" : "" }, x)));
    const body = h("tbody", {});
    if (!groups.length) body.appendChild(h("tr", {}, h("td", { colspan: COLS, class: "muted" }, "No arm in the window.")));
    for (const g of groups) {
      body.appendChild(row(g, now));
      if (st.openKey === g.key) body.appendChild(h("tr", { class: "gr-detail" }, h("td", { colspan: COLS }, detailView(g, now))));
    }
    const ae = document.activeElement;
    const focusKey = ae && ae.classList && ae.classList.contains("gr-row") ? ae.getAttribute("data-key") : null;
    el.table.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "mini-table au-table gr-table" }, h("thead", {}, head), body)));
    if (focusKey != null) {
      for (const r of el.table.querySelectorAll("tr.gr-row")) if (r.getAttribute("data-key") === focusKey) { r.focus(); break; }
    }
    el.updated.textContent = src.at ? "Read " + new Date(src.at).toLocaleTimeString() : "";
  }

  // ── drilldown: who met it ─────────────────────────────────────────────

  function countCard(title, m, sub) {
    const rows = topList(m, 10);
    return h("div", { class: "mini-card" }, h("h3", {}, title),
      rows.length ? h("table", { class: "mini-table" }, h("tbody", {}, rows.map((r) => h("tr", {}, h("td", { class: "gr-mono" }, r.k), h("td", { class: "pt-r" }, fmtInt(r.n))))))
        : h("p", { class: "muted" }, "-"),
      sub ? h("p", { class: "muted pt-sub" }, sub) : null);
  }

  function timeline(g, now) {
    const evs = g.events.slice(-20).reverse();
    if (!evs.length) return h("p", { class: "muted" }, "No event in the window: the arm is on now, opened before it.");
    return h("table", { class: "mini-table" }, h("tbody", {}, evs.map((e) => h("tr", {},
      h("td", { class: "au-nowrap", title: fmtWhen(e.ts) }, relTime(e.ts, now)),
      h("td", {}, e.phase),
      h("td", { class: "au-text" }, e.phase === "on" ? (e.trigger || "-") : (e.reason || "-")),
      h("td", { class: "gr-mono" }, [e.net, e.asn].filter(Boolean).join(" · ") || ""),
      h("td", { class: "pt-r" }, e.phase === "outcome" ? fmtInt(e.challenged) + " / " + fmtInt(e.solved) + " / " + fmtInt(e.rejectedClients) + " in " + fmtDur(e.durSec)
        : e.kind === "form" && e.phase === "on" ? fmtInt(e.posts) + " POSTs, " + fmtInt(e.clients) + " clients" : ""),
    ))));
  }

  function detailView(g, now) {
    const d = st.detail;
    const parts = [h("h3", {}, "Events (newest first)"), timeline(g, now)];
    if (!d || d.key !== g.key || d.state === "loading") parts.push(h("p", { class: "muted" }, "Reading who met it…"));
    else if (d.state === "error") parts.push(h("p", { class: "ml-note bad" }, "Could not read who met it: " + d.error));
    else {
      const w = d.who;
      const scope = g.kind === "form" ? "challenges by this endpoint's rule (src=rule:" + (g.ruleID || "?") + ")" : "the vhost-wide challenges on this host and its www. host (src=vhost…)";
      parts.push(h("p", { class: "muted pt-sub" }, "Who met it in the window, " + scope + ": " + fmtInt(w.rejects.n) + " rejects, " + fmtInt(w.solved.n) + " solves" + (d.capped ? " (the most recent rows only)" : "") + "."));
      parts.push(h("div", { class: "gr-sides" },
        countCard("Rejected: countries", w.rejects.cc),
        countCard("Rejected: ASNs", w.rejects.asn),
        countCard("Rejected: addresses", w.rejects.ip),
        countCard("Solved: countries", w.solved.cc),
        countCard("Solved: ASNs", w.solved.asn),
        g.kind === "form" ? countCard("Posted to the form (form_abuse_client)", d.posters, "POSTs per address, from the daily per-client rows") : countCard("Solved: addresses", w.solved.ip),
      ));
    }
    return h("div", { class: "gr-drill" }, parts);
  }

  const DETAIL_LIMIT = 2000;

  async function loadDetail(key) {
    const g = summarize(st.list.rows || [], nowUnix(), st.win.sec, st.list.live || {}).find((x) => x.key === key);
    if (!g) return;
    const seq = ++st.detailSeq;
    st.detail = { key, state: "loading" };
    render();
    const since = nowUnix() - st.win.sec;
    let next;
    try {
      // A vhost arm on an apex covers its www. host too (the bridge expands
      // it), whose solves and rejects are stored under www.: read both.
      const hosts = g.kind !== "form" && !g.host.startsWith("www.") ? [g.host, "www." + g.host] : [g.host];
      const reads = hosts.flatMap((hh) => [
        api(historyPath({ type: "challenge_v2_reject", host: hh, limit: DETAIL_LIMIT, enrich: true })),
        api(historyPath({ type: "challenge_solved", host: hh, limit: DETAIL_LIMIT, enrich: true })),
      ]);
      const nWho = reads.length;
      if (g.kind === "form") reads.push(api(historyPath({ type: "form_abuse_client", host: g.host, limit: DETAIL_LIMIT })));
      const res = await Promise.all(reads);
      const rows = (r) => (r && Array.isArray(r.rows)) ? r.rows : [];
      next = {
        key, state: "ok",
        who: whoMet(res.slice(0, nWho).flatMap(rows), since, g.kind === "form" ? g.ruleID : ""),
        posters: g.kind === "form" ? formClients(rows(res[nWho]), since, g.path) : null,
        capped: res.some((r) => r && r.next && Array.isArray(r.rows) && r.rows.length && r.rows[r.rows.length - 1].ts_unix >= since),
      };
    } catch (err) {
      next = { key, state: "error", error: errorText(err) };
    }
    if (seq !== st.detailSeq || st.openKey !== key) return;
    st.detail = next;
    render();
  }

  function toggle(key) {
    if (st.openKey === key) { st.openKey = ""; st.detail = null; st.detailSeq++; render(); return; }
    st.openKey = key;
    loadDetail(key);
  }

  // ── boot ──────────────────────────────────────────────────────────────

  async function boot() {
    let me = null;
    try { me = await controller.loadMe({ preferScopedToken: true }); controller.refreshToken(); } catch (_) {}
    const token = controller.refreshToken();
    const mode = window.CFMAuthMode?.computeInitialScopeMode?.({ identity: me, token }) || "global";
    st.isScopedMode = mode === "scoped" || Boolean(me && (me.isScopedMode ?? me.is_scoped_mode ?? me.scoped));
    st.modeKnown = true;
    controller.applyScopedChrome({ scoped: st.isScopedMode, scopedLabel: "Scoped view" });
    render();
    await refresh();
  }

  for (const w of WINDOWS) el.win.appendChild(h("option", { value: w.key }, w.label));
  el.win.addEventListener("change", () => {
    st.win = WINDOWS.find((w) => w.key === el.win.value) || WINDOWS[0];
    st.openKey = "";
    st.detail = null;
    refresh();
  });
  el.refreshBtn.addEventListener("click", refresh);
  const rowFrom = (ev) => (ev.target.closest(".gr-detail") ? null : ev.target.closest("tr.gr-row[data-key]"));
  el.table.addEventListener("click", (ev) => { const r = rowFrom(ev); if (r) toggle(r.getAttribute("data-key")); });
  el.table.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const r = rowFrom(ev);
    if (r && ev.target === r) { ev.preventDefault(); toggle(r.getAttribute("data-key")); }
  });

  render();
  boot().catch((err) => setNote(err && err.message ? err.message : "init failed", true));
})();
