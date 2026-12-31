// /cfm-admin/assets/audit.js
//
// The Audit page: the persistence audit of this node
// (docs/persistence-audit.md) in three tabs: the change log, every SSH key
// in every account's authorized_keys, every crontab line. One admin-only
// report behind it:
//
//   GET /api/v1/audit/persistence?changes=&account=
//
// The account box asks the daemon for one account (a shared home's files
// and changes included); the find box and "Flagged only" filter what is
// already on screen. A scoped (cPanel) viewer is never shown the page (the
// daemon redirects one and refuses the report); if one gets here anyway the
// report is not asked for. Read only: nothing here changes a key or a line.

import { autoRefresh } from "./shared/auto-refresh.js";
import {
  TABS, pickTab, pickLimit, nextLimit, cleanAccount, reportPath, tiles, notes,
  changeRows, keyRows, cronRows, changesHeadline, flagInfo, hasData, fmtNum,
} from "./audit-model.js";

(() => {
  const controller = window.CFMControllerBootstrap.initSharedController({});

  // The audit scans every 3 minutes: a refresh a minute is plenty.
  const REFRESH_MS = 60000;
  const query = new URLSearchParams(window.location.search);

  const st = {
    auto: true, booted: false, modeKnown: false, isScopedMode: false,
    tab: pickTab(query.get("tab")),
    account: cleanAccount(query.get("account")),
    limit: pickLimit(query.get("changes")),
    flagged: query.get("flagged") === "1",
    q: query.get("q") || "",
    report: { state: "loading" },
    seq: 0,
    tablesHTML: "",
  };

  const api = controller.createApiClient({ basePath: "/cfm-admin/api", isScoped: () => st.isScopedMode });

  const $ = (id) => document.getElementById(id);
  const el = {
    tiles: $("tiles"), notes: $("notes"), tabs: $("tabs"),
    filters: $("filters"), accountIn: $("accountIn"), accountClear: $("accountClear"),
    findIn: $("findIn"), flaggedIn: $("flaggedIn"),
    panelHead: $("panelHead"), panelNote: $("panelNote"), tables: $("tables"),
    autoState: $("autoState"), refreshBtn: $("refreshBtn"), toggleAutoBtn: $("toggleAutoBtn"),
  };

  function escapeHTML(s) {
    if (s == null) return "";
    return String(s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  // Everything in the view lives in the address: a reload or a shared link
  // opens the same view.
  function syncURL() {
    const q = new URLSearchParams();
    q.set("tab", st.tab);
    if (st.account) q.set("account", st.account);
    if (st.limit !== pickLimit("")) q.set("changes", String(st.limit));
    if (st.flagged) q.set("flagged", "1");
    if (st.q) q.set("q", st.q);
    try { window.history.replaceState(null, "", window.location.pathname + "?" + q.toString()); } catch (_) {}
  }

  function flagsHTML(flags, shared) {
    return flags.map((f) => {
      const info = flagInfo(f);
      const label = f === "shared" && shared > 0 ? `shared ×${shared}` : f;
      return `<span class="pill ${escapeHTML(info.level)}" title="${escapeHTML(info.hint)}">${escapeHTML(label)}</span>`;
    }).join(" ");
  }

  function accountHTML(name) {
    if (!name) return "";
    if (name === "system" || name === st.account) return escapeHTML(name);
    return `<button type="button" class="pt-link" data-account="${escapeHTML(name)}" title="Show only ${escapeHTML(name)}">${escapeHTML(name)}</button>`;
  }

  // A path breaks only after a slash, never inside a name.
  function pathHTML(p) {
    return `<span class="au-path">${escapeHTML(p).replace(/\//g, "/<wbr>")}</span>`;
  }

  function table(head, rows, cols, empty) {
    const body = rows.length ? rows.join("") : `<tr><td colspan="${cols}" class="muted">${escapeHTML(empty)}</td></tr>`;
    return `<div class="table-wrap"><table class="mini-table au-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function changesHTML(r) {
    const rows = changeRows(r.changes, { flagged: st.flagged, q: st.q });
    el.panelHead.textContent = changesHeadline(r, rows.length);
    const html = rows.map((c) => '<tr>' +
      `<td class="pt-r" title="${escapeHTML(c.window)}">${escapeHTML(c.at)}</td>` +
      `<td class="au-nowrap"><span class="pill ${escapeHTML(c.actionPill)}">${escapeHTML(c.action)}</span></td>` +
      `<td><span class="muted">${escapeHTML(c.subject)}</span>` +
        (c.what ? ` <code class="au-text" title="${escapeHTML(c.fingerprint)}">${escapeHTML(c.what)}</code>` : "") +
        (c.options ? `<div class="muted au-text">options: ${escapeHTML(c.options)}</div>` : "") +
        (c.detail ? `<div class="muted">${escapeHTML(c.detail)}</div>` : "") + "</td>" +
      `<td>${accountHTML(c.account)}</td>` +
      `<td>${pathHTML(c.path)}${c.mtime ? `<div class="muted">mtime ${escapeHTML(c.mtime)}</div>` : ""}</td>` +
      `<td>${flagsHTML(c.flags, 0)}</td></tr>`);
    let more = "";
    const nx = nextLimit(st.limit);
    if (nx && r.summary && r.summary.changes > r.summary.changes_returned) {
      more = `<button type="button" class="pt-link" data-more="${nx}">Read the newest ${fmtNum(nx)}</button>`;
    }
    return table("<th class=\"pt-r\">Seen</th><th>Action</th><th>What</th><th>Account</th><th>Path</th><th>Flags</th>",
      html, 6, st.flagged || st.q ? "(none match)" : "(no change since the baseline)") + more;
  }

  function keysHTML(r) {
    const rows = keyRows(r.ssh_files, { flagged: st.flagged, q: st.q });
    el.panelHead.textContent = `${fmtNum(rows.length)} shown. Every authorized_keys file sshd reads (${(r.authorized_keys_files || []).join(" ")}), the worst-flagged keys first. One file several accounts share lists them all.`;
    const html = rows.map((k) => '<tr>' +
      `<td>${k.accounts.map(accountHTML).join(" + ")}</td>` +
      (k.note
        ? `<td colspan="4" class="muted">${escapeHTML(k.note)}</td>`
        : `<td class="au-nowrap">${escapeHTML(k.type) || '<span class="muted">—</span>'}</td>` +
          `<td><code class="au-text">${escapeHTML(k.fingerprint)}</code></td>` +
          `<td class="au-text">${escapeHTML(k.comment)}</td>` +
          `<td class="au-text">${escapeHTML(k.options)}</td>`) +
      `<td>${flagsHTML(k.flags, k.shared)}</td>` +
      `<td>${pathHTML(k.path)}${k.line ? `<span class="muted">:${k.line}</span>` : ""}` +
        `${k.symlink && !k.note ? `<div class="muted">→ ${pathHTML(k.symlink)}</div>` : ""}</td>` +
      `<td class="pt-r">${escapeHTML(k.mtime)}${k.mode ? `<div class="muted">${escapeHTML(k.mode)}</div>` : ""}</td></tr>`);
    return table("<th>Account</th><th>Type</th><th>Fingerprint</th><th>Comment</th><th>Options</th><th>Flags</th><th>File</th><th class=\"pt-r\">Modified</th>",
      html, 8, st.flagged || st.q ? "(none match)" : "(no authorized_keys file)");
  }

  function cronHTML(r) {
    const rows = cronRows(r.cron_files, { flagged: st.flagged, q: st.q });
    el.panelHead.textContent = `${fmtNum(rows.length)} shown. Every user crontab, /etc/crontab and /etc/cron.d, the worst-flagged lines first; environment lines (PATH=, SHELL=) count too.`;
    const html = rows.map((c) => '<tr>' +
      `<td>${accountHTML(c.account)}</td>` +
      (c.note ? `<td class="muted">${escapeHTML(c.note)}</td>` : `<td><code class="au-text">${escapeHTML(c.text)}</code></td>`) +
      `<td>${flagsHTML(c.flags, 0)}</td>` +
      `<td>${pathHTML(c.path)}${c.line ? `<span class="muted">:${c.line}</span>` : ""}</td>` +
      `<td class="pt-r">${escapeHTML(c.mtime)}</td></tr>`);
    return table("<th>Account</th><th>Line</th><th>Flags</th><th>File</th><th class=\"pt-r\">Modified</th>",
      html, 5, st.flagged || st.q ? "(none match)" : "(no crontab)");
  }

  function renderTiles(r) {
    el.tiles.innerHTML = tiles(r).map((t) =>
      `<button type="button" class="ml-tile${t.warn ? " au-warn" : ""}" data-tab="${escapeHTML(t.tab)}" title="Open ${escapeHTML(t.tab)}">` +
      `<span class="vp-k">${escapeHTML(t.label)}</span>` +
      `<span class="vp-big">${escapeHTML(t.value)}</span>` +
      `<span class="muted pt-sub">${escapeHTML(t.sub) || "&nbsp;"}</span></button>`).join("");
  }

  function renderNotes(r) {
    el.notes.innerHTML = notes(r).map((n) =>
      `<p class="ml-note au-note ${escapeHTML(n.level)}">${escapeHTML(n.text)}</p>`).join("");
  }

  function renderTabs() {
    el.tabs.innerHTML = TABS.map((t) =>
      `<button type="button" role="tab" class="vp-tab${t.key === st.tab ? " on" : ""}" ` +
      `aria-selected="${t.key === st.tab ? "true" : "false"}" data-tab="${escapeHTML(t.key)}">${escapeHTML(t.label)}</button>`).join("");
  }

  function setNote(text, bad) {
    el.panelNote.hidden = !text;
    el.panelNote.textContent = text || "";
    el.panelNote.className = "ml-note" + (bad ? " bad" : " muted");
  }

  function render() {
    renderTabs();
    // The account box is written only when the account changes (setAccount,
    // boot): a render from a refresh must not wipe what is being typed.
    el.accountClear.hidden = !st.account;
    el.flaggedIn.checked = st.flagged;
    if (document.activeElement !== el.findIn) el.findIn.value = st.q;
    if (!st.modeKnown) { setNote("Loading…", false); return; }
    if (st.isScopedMode) {
      el.tiles.innerHTML = ""; el.notes.innerHTML = ""; el.tables.innerHTML = ""; st.tablesHTML = "";
      el.panelHead.textContent = "";
      setNote("The audit covers every account on the server: it is for the server's administrators only.", true);
      return;
    }
    const src = st.report;
    if (src.state === "loading") setNote("Loading…", false);
    else if (src.state === "error") setNote("Could not read the audit (" + src.error + ")" + (hasData(src) ? "; showing the last read." : "."), true);
    else setNote("", false);
    if (!hasData(src)) { el.tiles.innerHTML = ""; el.notes.innerHTML = ""; el.panelHead.textContent = ""; return; }
    const r = src.data;
    renderTiles(r);
    renderNotes(r);
    // No inventory, no tables: an empty table would read as "no keys".
    let html = "";
    if (r.enabled && r.scanned_at) {
      html = st.tab === "keys" ? keysHTML(r) : st.tab === "cron" ? cronHTML(r) : changesHTML(r);
    } else {
      el.panelHead.textContent = "";
    }
    if (html !== st.tablesHTML) { el.tables.innerHTML = html; st.tablesHTML = html; }
  }

  async function refresh() {
    if (!st.modeKnown || st.isScopedMode) return;
    const seq = st.seq;
    let next;
    try {
      // basePath '/cfm-admin/api' → the call path omits the leading /api.
      const data = await api(reportPath(st.limit, st.account));
      next = data && typeof data === "object" ? { state: "ok", data } : { state: "error", error: "empty reply" };
    } catch (err) {
      next = { state: "error", error: err && err.message ? err.message : "request failed", data: hasData(st.report) ? st.report.data : null };
    }
    if (seq !== st.seq) return;
    st.report = next;
    render();
  }

  // A new question (another account, more changes): what was read for the
  // old one is dropped, never shown under the new one.
  function reask() {
    st.seq++;
    st.report = { state: "loading" };
    syncURL();
    render();
    refresh();
  }

  function setAccount(a) {
    const next = cleanAccount(a);
    if (String(a || "").trim() && !next) { setNote("Not an account name: " + String(a).slice(0, 64), true); return; }
    el.accountIn.value = next;
    if (next === st.account) return;
    st.account = next;
    reask();
  }

  const auto = autoRefresh(refresh, REFRESH_MS);
  function setAuto(on) {
    st.auto = on;
    el.autoState.textContent = on ? "ON" : "OFF";
    el.toggleAutoBtn.textContent = on ? "Stop" : "Start";
    if (on) auto.start(); else auto.stop();
  }

  async function boot() {
    let me = null;
    try { me = await controller.loadMe({ preferScopedToken: true }); controller.refreshToken(); } catch (_) {}
    const token = controller.refreshToken();
    const mode = window.CFMAuthMode?.computeInitialScopeMode?.({ identity: me, token }) || "global";
    st.isScopedMode = mode === "scoped" || Boolean(me && (me.isScopedMode ?? me.is_scoped_mode ?? me.scoped));
    st.modeKnown = true;
    controller.applyScopedChrome({ scoped: st.isScopedMode, scopedLabel: "Scoped view" });
    syncURL();
    render();
    await refresh();
    if (!st.booted && !st.isScopedMode) { setAuto(true); st.booted = true; }
  }

  el.refreshBtn.addEventListener("click", refresh);
  el.toggleAutoBtn.addEventListener("click", () => setAuto(!st.auto));
  el.filters.addEventListener("submit", (ev) => { ev.preventDefault(); setAccount(el.accountIn.value); });
  el.accountClear.addEventListener("click", () => setAccount(""));
  el.flaggedIn.addEventListener("change", () => { st.flagged = el.flaggedIn.checked; syncURL(); render(); });
  el.findIn.addEventListener("input", () => {
    window.clearTimeout(st.findT);
    st.findT = window.setTimeout(() => { st.q = el.findIn.value.trim(); syncURL(); render(); }, 200);
  });
  const onTab = (ev) => {
    const b = ev.target.closest("[data-tab]");
    if (b) { st.tab = pickTab(b.dataset.tab); syncURL(); render(); }
  };
  el.tabs.addEventListener("click", onTab);
  el.tiles.addEventListener("click", onTab);
  el.tables.addEventListener("click", (ev) => {
    const a = ev.target.closest("[data-account]");
    if (a) { setAccount(a.dataset.account); return; }
    const m = ev.target.closest("[data-more]");
    if (m) { st.limit = pickLimit(m.dataset.more); reask(); }
  });

  el.accountIn.value = st.account;
  render();
  boot().catch((err) => setNote(err && err.message ? err.message : "init failed", true));
})();
