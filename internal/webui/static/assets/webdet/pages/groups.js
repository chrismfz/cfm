// Reject groups page (/cfm-admin/webdetector/groups/): the challenge's
// reject groups, display only. Two admin-only reads:
//
//   GET /api/v1/challenge/groups   every live group, most rejects first
//   GET /api/v1/challenge/group?id= one group with its member clients
//
// A group is a population (ChallengeV2 rejects under one key), never one
// client; nothing is decided from this page. Every value shown came from a
// client (hosts, paths, UA-ish strings): the DOM is built with textContent
// only, never innerHTML with data in it. A scoped (cPanel) viewer is never
// sent here (ADMIN_ONLY_NAV_PATHS); if one arrives the reads are not made.
import {
  DEFAULT_LIMIT, groupsPath, groupPath, sortGroups, farmStandsOut, refusingGrains, relTime, fmtWhen,
  fmtPct, fmtInt, signatureParts, topText, setSections, hourBars, solverSide, rulesLine, membersText,
  errorText, str, num, stackParts,
} from "../groups-model.js";

(() => {
  const controller = window.CFMControllerBootstrap.initSharedController({});
  const st = {
    modeKnown: false, isScopedMode: false,
    list: { state: "loading" },
    openId: "", detail: null, seq: 0, detailSeq: 0,
  };
  const api = controller.createApiClient({ basePath: "/cfm-admin/api", isScoped: () => st.isScopedMode });

  const $ = (id) => document.getElementById(id);
  const el = {
    rules: $("grRules"), note: $("grNote"), table: $("grTable"), refreshBtn: $("refreshBtn"), updated: $("grUpdated"),
  };

  // h builds an element: attrs are set as properties/attributes, children
  // are nodes or text (always text nodes, never parsed).
  function h(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "style") n.style.cssText = v;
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

  // ── list ──────────────────────────────────────────────────────────────

  const COLS = 11;

  function sigCell(g) {
    const parts = signatureParts(g.signature);
    const tls = str(g.signature && g.signature.tls_fp) || "-";
    return h("td", { class: "gr-sig" },
      h("div", { class: "gr-sig-key" }, parts.map((p, i) => [
        i ? h("span", { class: "muted" }, " · ") : null,
        h("span", { title: p.k }, p.v),
      ])),
      h("div", { class: "muted gr-mono", title: "tls_fp" }, tls));
  }

  function farmCell(g) {
    const side = g.solvers_farm_through || {};
    const n = num(side.clients);
    const plus = g.solvers_capped ? "+" : "";
    const und = num((g.solvers_undetermined || {}).clients);
    const undNote = und > 0
      ? h("span", { class: "muted gr-capped", title: "undetermined: no real input, and the path cannot place them (no path, a full path set, or a group that rotates paths)" }, "+" + fmtInt(und) + " ?")
      : null;
    if (farmStandsOut(g)) {
      const grains = refusingGrains(side).map((r) => r.v + " " + r.n).join(", ");
      return h("td", { class: "pt-r" }, h("span", { class: "pill warn", title: "an estimate: solved like the group under a refusing grain (" + grains + ")" }, fmtInt(n) + plus), undNote);
    }
    return h("td", { class: "pt-r" + (n || und ? "" : " muted") }, fmtInt(n) + plus, undNote);
  }

  function groupRow(g, now) {
    const open = st.openId === g.id;
    const tr = h("tr", {
      class: "gr-row" + (open ? " on" : ""), tabindex: "0", role: "button",
      "aria-expanded": open ? "true" : "false", "data-id": g.id,
    },
      h("td", { class: "gr-mono au-nowrap" }, (open ? "▾ " : "▸ ") + str(g.id)),
      sigCell(g),
      h("td", { class: "pt-r" }, fmtInt(g.rejects)),
      h("td", { class: "pt-r" }, fmtInt(g.clients), g.clients_capped ? h("span", { class: "pill warn gr-capped", title: "more clients than were kept: the count is a floor" }, "capped") : null),
      h("td", { class: "pt-r" }, fmtInt(g.nets) + (g.nets_capped ? "+" : "")),
      h("td", { class: "au-text" }, topText(g.top_host, g.top_host_pct)),
      h("td", { class: "au-text gr-mono" }, topText(g.top_path, g.top_path_pct)),
      h("td", { class: "pt-r" }, fmtPct(g.tz_mismatch_pct)),
      h("td", { class: "au-nowrap", title: "first " + fmtWhen(g.first_seen) + ", last " + fmtWhen(g.last_seen) }, relTime(g.last_seen, now)),
      h("td", { class: "pt-r" }, fmtInt(g.solvers_people_like && g.solvers_people_like.clients)),
      farmCell(g),
    );
    return tr;
  }

  function renderList() {
    const src = st.list;
    if (!st.modeKnown) { setNote("Loading…", false); return; }
    if (st.isScopedMode) {
      el.rules.replaceChildren();
      el.table.replaceChildren();
      setNote("Reject groups cover every tenant's clients: they are for the server's administrators only.", true);
      return;
    }
    if (src.state === "loading") setNote("Loading…", false);
    else if (src.state === "error") setNote("Could not read the groups (" + src.error + ")" + (src.data ? "; showing the last read." : "."), true);
    else setNote("", false);
    const data = src.data;
    if (!data) { el.table.replaceChildren(); return; }

    const rl = rulesLine(data.rules);
    el.rules.replaceChildren(
      h("span", {}, "Candidates (keys below the bar): ", h("strong", {}, fmtInt(data.candidates))),
      rl ? h("span", {}, " · Rules: ", h("code", { class: "au-text" }, rl)) : null,
      data.rules && data.rules.people_like ? h("div", { class: "muted pt-sub" }, "People-like: " + str(data.rules.people_like)) : null,
    );

    const groups = sortGroups(data.groups);
    const now = Date.now();
    const head = h("tr", {},
      ["Group", "Signature", "Rejects", "Clients", "Nets", "Top host", "Top path family",
        "TZ mismatch", "Last seen", "People-like", "Farm through"].map((t, i) =>
        h("th", { class: [2, 3, 4, 7, 9, 10].includes(i) ? "pt-r" : "" }, t)));
    const body = h("tbody", {});
    if (!groups.length) {
      body.appendChild(h("tr", {}, h("td", { colspan: COLS, class: "muted" }, "No live group: no key has reached the bar in the last TTL.")));
    }
    for (const g of groups) {
      body.appendChild(groupRow(g, now));
      if (st.openId === g.id) body.appendChild(h("tr", { class: "gr-detail" }, h("td", { colspan: COLS }, detailView())));
    }
    // A rebuild keeps the keyboard where it was (the row that had focus).
    const ae = document.activeElement;
    const focusId = ae && ae.classList && ae.classList.contains("gr-row") ? ae.getAttribute("data-id") : null;
    el.table.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "mini-table au-table gr-table" }, h("thead", {}, head), body)));
    if (focusId != null) {
      for (const r of el.table.querySelectorAll("tr.gr-row")) if (r.getAttribute("data-id") === focusId) { r.focus(); break; }
    }
    el.updated.textContent = src.at ? "Read " + new Date(src.at).toLocaleTimeString() : "";
  }

  // ── drilldown ─────────────────────────────────────────────────────────

  function countList(rows, markRefusing) {
    if (!rows.length) return h("span", { class: "muted" }, "-");
    return h("div", { class: "chip-pills" }, rows.map((r) => {
      const mark = markRefusing && r.refusing;
      return h("span", { class: "pill" + (mark ? " warn" : ""), title: mark ? "a refusing grain" : null }, r.v + " " + fmtInt(r.n));
    }));
  }

  // markRefusing: on the farm side a refusing grain is what stands out.
  function sideView(title, side, hint, markRefusing) {
    const s = solverSide(side);
    return h("section", { class: "mini-card" },
      h("h3", {}, title + " — " + fmtInt(s.clients) + " client" + (s.clients === 1 ? "" : "s")),
      h("div", { class: "muted pt-sub" }, hint),
      h("div", { class: "gr-kv" },
        h("span", { class: "muted" }, "By grain"), countList(s.grains, markRefusing),
        h("span", { class: "muted" }, "Rescued"), countList(s.rescued),
        h("span", { class: "muted" }, "Country"), countList(s.cc)));
  }

  function hoursView(hours) {
    const bars = hourBars(hours);
    return h("div", {},
      h("div", { class: "gr-hours", role: "img", "aria-label": "Rejects per UTC hour" },
        bars.map((b) => h("div", { class: "gr-hour", title: String(b.h).padStart(2, "0") + ":00 UTC — " + b.n },
          h("div", { class: "gr-hour-bar", style: "height:" + Math.max(b.n ? 4 : 0, b.pct) + "%" })))),
      h("div", { class: "gr-hours-axis muted" }, ["00", "06", "12", "18", "23"].map((t) => h("span", {}, t))));
  }

  function setsView(sets) {
    const secs = setSections(sets);
    if (!secs.length) return h("p", { class: "muted" }, "No sets recorded.");
    return h("div", { class: "gr-sets" }, secs.map((s) => h("section", { class: "mini-card" },
      h("h3", {}, s.label),
      s.values.length ? h("table", { class: "mini-table" }, h("tbody", {}, s.values.map((v) => h("tr", {},
        h("td", { class: "au-text gr-mono" }, v.v || "-"),
        h("td", { class: "pt-r" }, fmtInt(v.n)),
        h("td", { class: "gr-bar-cell" }, h("div", { class: "gr-bartrack" }, h("div", { class: "gr-bar", style: "width:" + v.pct + "%" }))))))) :
        h("p", { class: "muted" }, "-"))));
  }

  // The rejects' stack (display only): relay, SYN mismatch, both.
  function stackView(stack) {
    const parts = stackParts(stack);
    if (!parts.length) return null;
    return h("div", {},
      h("h3", {}, "Stack (rejects)"),
      h("p", { class: "pt-sub" }, parts.map((p, i) => [
        i ? h("span", { class: "muted" }, " · ") : null,
        h("span", { title: p.title }, p.k + " ", h("strong", {}, p.v)),
      ])),
      h("p", { class: "muted pt-sub" }, "The group's rejects only, never its solvers, and never proof about one client: a group is a population. It decides nothing."));
  }

  function membersView(members) {
    const list = Array.isArray(members) ? members : [];
    const status = h("span", { class: "muted pt-sub", role: "status", "aria-live": "polite" });
    const copy = h("button", {
      type: "button", class: "btn-quiet btn-sm", disabled: list.length ? null : true,
      onclick: async () => {
        try { await navigator.clipboard.writeText(membersText(list)); status.textContent = "Copied " + list.length + "."; }
        catch (_) { status.textContent = "Could not copy (the browser refused the clipboard)."; }
      },
    }, "Copy all");
    return h("div", {},
      h("div", { class: "gr-members-head" }, h("h3", {}, "Members (" + fmtInt(list.length) + ")"), copy, status),
      list.length ? h("pre", { class: "gr-members" }, membersText(list)) : h("p", { class: "muted" }, "No member listed."));
  }

  function detailView() {
    const d = st.detail;
    if (!d || d.state === "loading") return h("p", { class: "muted" }, "Loading the group…");
    if (d.state === "error") return h("p", { class: "ml-note bad" }, "Could not read the group: " + d.error);
    const g = d.data;
    return h("div", { class: "gr-drill" },
      h("p", { class: "muted pt-sub" }, "First seen " + fmtWhen(g.first_seen) + " · last seen " + fmtWhen(g.last_seen) +
        " · " + fmtInt(g.rejects) + " rejects from " + fmtInt(g.clients) + (g.clients_capped ? "+" : "") + " clients in " + fmtInt(g.nets) + (g.nets_capped ? "+" : "") + " nets"),
      h("h3", {}, "Rejects per hour (UTC)"),
      hoursView(g.hours_utc),
      stackView(g.stack),
      h("div", { class: "gr-sides" },
        sideView("People-like solvers", g.solvers_people_like, "an estimate: real input, or a path none of the group's rejects used"),
        sideView("Farm through (estimate)", g.solvers_farm_through, "an estimate from client-reported readings: no real input, on one of the group's paths; a grain other than unsolicited is a refusal it got past", true),
        g.solvers_undetermined && g.solvers_undetermined.clients > 0
          ? sideView("Undetermined", g.solvers_undetermined, "no real input, and the path cannot place it (no path, a full path set" + (g.path_set_capped ? " — this group's is full" : "") + ", or a group that rotates paths)")
          : null),
      h("h3", {}, "Sets (top 5)"),
      setsView(g.sets),
      membersView(g.members));
  }

  async function loadDetail(id) {
    const seq = ++st.detailSeq;
    if (!st.detail || st.detail.id !== id) st.detail = { id, state: "loading" };
    renderList();
    let next;
    try {
      const data = await api(groupPath(id));
      next = data && typeof data === "object" && data.id ? { id, state: "ok", data } : { id, state: "error", error: "empty reply" };
    } catch (err) {
      next = { id, state: "error", error: errorText(err) };
    }
    if (seq !== st.detailSeq || st.openId !== id) return;
    st.detail = next;
    renderList();
  }

  function toggle(id) {
    if (st.openId === id) { st.openId = ""; st.detail = null; st.detailSeq++; renderList(); return; }
    st.openId = id;
    st.detail = null;
    loadDetail(id);
  }

  // ── reads ─────────────────────────────────────────────────────────────

  async function refresh() {
    if (!st.modeKnown || st.isScopedMode) return;
    const seq = ++st.seq;
    el.refreshBtn.disabled = true;
    let next;
    try {
      const data = await api(groupsPath(DEFAULT_LIMIT));
      next = data && typeof data === "object" ? { state: "ok", data, at: Date.now() } : { state: "error", error: "empty reply", data: st.list.data };
    } catch (err) {
      next = { state: "error", error: errorText(err), data: st.list.data, at: st.list.at };
    } finally {
      if (seq === st.seq) el.refreshBtn.disabled = false;
    }
    if (seq !== st.seq) return;
    st.list = next;
    renderList();
    if (st.openId) loadDetail(st.openId);
  }

  async function boot() {
    let me = null;
    try { me = await controller.loadMe({ preferScopedToken: true }); controller.refreshToken(); } catch (_) {}
    const token = controller.refreshToken();
    const mode = window.CFMAuthMode?.computeInitialScopeMode?.({ identity: me, token }) || "global";
    st.isScopedMode = mode === "scoped" || Boolean(me && (me.isScopedMode ?? me.is_scoped_mode ?? me.scoped));
    st.modeKnown = true;
    controller.applyScopedChrome({ scoped: st.isScopedMode, scopedLabel: "Scoped view" });
    renderList();
    await refresh();
  }

  el.refreshBtn.addEventListener("click", refresh);
  const rowFrom = (ev) => {
    if (ev.target.closest(".gr-detail")) return null;
    return ev.target.closest("tr.gr-row[data-id]");
  };
  el.table.addEventListener("click", (ev) => {
    const r = rowFrom(ev);
    if (r) toggle(r.getAttribute("data-id"));
  });
  el.table.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const r = rowFrom(ev);
    if (r && ev.target === r) { ev.preventDefault(); toggle(r.getAttribute("data-id")); }
  });

  renderList();
  boot().catch((err) => setNote(err && err.message ? err.message : "init failed", true));
})();
