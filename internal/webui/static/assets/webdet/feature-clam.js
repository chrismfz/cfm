// ClamAV page: what was uploaded and what ClamAV found. Summary tiles, the
// per-day chart (uploads scanned from /api/v1/clam/daily, infections from
// history), By vhost / By source IP / By signature, the infections table
// (filters, inline details, CSV export, paging back to the window start),
// then the scanner health + coverage and the signature excludes.
//
// Sources: the scoped /api/v1/webdet/history/events (type=clam_infected,
// enrich=1), the scoped /api/v1/clam/daily, the scoped /api/v1/webdet/vhosts
// rows (clam_* coverage fields), the admin-only /api/v1/clam/health, and the
// scoped /api/v1/clam/sigignore/* store. A scoped (cPanel) token sees only its
// own vhost(s): the history API requires a host for it and the daily counter
// keeps only its own cells. The pure logic lives in clam-model.js (tested).

import { initChart, chartColors, onThemeChange } from "../shared/chart-theme.js";
import {
  WINDOWS, DEFAULT_WINDOW, PAGE_LIMIT, AUTO_FETCH_ROWS, TABLE_PAGE, OUTCOMES,
  windowOf, windowStart, windowDays, needMore, inWindow, outcomeOf, modeText, wafText, geoLabel,
  requestLine, filterRows, aggregate, sameIP, summarize, perDay, fmtWhen, relTime, fmtInt,
  buildCSV, isIgnored, signatureOf,
} from "./clam-model.js";

// The chart lives outside Vue's reactivity (an ECharts instance must not be
// proxied).
let clamChart = null;

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

export const clamMixin = {
  data() {
    return {
      clamHealth: null, // admin: /api/v1/clam/health snapshot (null when scoped or unavailable)
      clamRows: [], // vhost rows carrying clam_* fields (scoped: own vhosts)
      clamInfections: [], // clam_infected history rows inside the window, newest first
      clamInfectionsError: false, // the last history read failed (never shown as 0)
      clamNext: null, // history cursor of the next older page, when it may hold window rows
      clamLoadingOlder: false,
      clamDaily: [], // /api/v1/clam/daily days (oldest first)
      clamDailyAvailable: false,
      clamSigIgnores: [], // signature excludes (scoped: own hosts only; admin: all incl. global)
      sigIgnoreNewPattern: "", // add-form state (Signature excludes card)
      sigIgnoreNewHost: "",

      clamWindows: WINDOWS,
      clamOutcomes: OUTCOMES,
      clamWindow: DEFAULT_WINDOW,
      clamHost: "", // server-side vhost filter (topbar); "" = all (admin only)
      clamServerIP: "", // server-side IP filter, set from an exact IP in the IP box / "show"
      clamFilter: { host: "", ip: "", sig: "", outcome: "", showIgnored: false },
      clamVisible: TABLE_PAGE,
      clamOpen: {}, // row id -> details expanded
      clamBlocked: {}, // ip -> blocked from this page (this session)
      clamNow: nowSec(),
      clamHostPicked: false, // the operator picked in the topbar (an admin's "All vhosts" then sticks)
      clamHostAutoSet: false, // clamHost was filled from ?vhost= / the token's scope, not by a pick
      clamPendingReload: false, // a filter changed while a refresh was running
      clamGen: 0, // bumped on every filter change: a fetch started before it is dropped
    };
  },

  computed: {
    clamCoverage() {
      let scanned = 0;
      let notScanned = 0;
      for (const r of this.clamRows) {
        if (r?.clam_enabled) scanned++;
        else notScanned++;
      }
      return { total: this.clamRows.length, scanned, notScanned };
    },
    // Vhosts NOT currently scanned — the deviations an operator scans for.
    clamNotScanned() {
      return this.clamRows.filter((r) => !r?.clam_enabled);
    },
    // Resolved reachability badge for the status card.
    clamStatusBadge() {
      const h = this.clamHealth;
      if (!h || !h.available) return { label: "not running", cls: "" };
      if (h.breaker_open) return { label: "DOWN", cls: "danger" };
      return { label: "OK", cls: "ok" };
    },
    clamWindowInfo() {
      return windowOf(this.clamWindow);
    },
    clamStartTs() {
      return windowStart(this.clamWindow, this.clamNow);
    },
    // The vhosts the topbar offers: a scoped token its own, an admin every
    // vhost the node knows.
    clamHostChoices() {
      const src = this.isScopedMode && this.allowedVhosts.length
        ? this.allowedVhosts
        : this.clamRows.map((r) => r?.host);
      return [...new Set(src.map((h) => String(h || "").trim()).filter((h) => h && !h.includes("*")))].sort();
    },
    clamSummary() {
      return summarize(this.clamInfections, this.clamDaily, this.clamStartTs, this.clamNow);
    },
    clamTiles() {
      const s = this.clamSummary;
      const w = this.clamWindowInfo.short;
      const scanned = s.scanned
        ? { value: fmtInt(s.scanned.total), sub: `${s.scanned.days} UTC day${s.scanned.days === 1 ? "" : "s"} (the counter's unit) · ${fmtInt(s.scanned.total / s.scanned.days)} / day` }
        : { value: "–", sub: this.clamDailyAvailable ? "nothing counted in this window yet" : "daily counter not available" };
      const partial = this.clamNext ? "≥ " : "";
      if (this.clamInfectionsError) {
        const err = { value: "?", sub: "could not load the infection history", cls: "warn" };
        return [
          { h: "Uploads scanned", ...scanned, title: "Uploads that reached clamd (clean + infected), from the daemon's per-day counter (UTC days)" },
          { h: "Infections", ...err },
          { h: "Blocked at the edge", ...err },
          { h: "Source IPs", ...err },
        ];
      }
      return [
        { h: "Uploads scanned", ...scanned, title: "Uploads that reached clamd (clean + infected), from the daemon's per-day counter (UTC days)" },
        { h: "Infections", value: partial + fmtInt(s.infections), sub: `on ${s.vhosts} vhost${s.vhosts === 1 ? "" : "s"} · ${s.ignored} ignored`, cls: s.infections ? "danger" : "" },
        { h: "Blocked at the edge", value: partial + fmtInt(s.blocked), sub: `inline 403${s.dryrun ? ` · ${s.dryrun} dry-run would-block` : ""}` },
        { h: "Source IPs", value: partial + fmtInt(s.ips), sub: s.topIP ? `top: ${s.topIP.ip} (${s.topIP.hits} hit${s.topIP.hits === 1 ? "" : "s"})` : "none" },
      ];
    },
    clamScannerPills() {
      const h = this.clamHealth;
      if (!h || !h.available) return [{ label: this.isAdmin ? "not running" : `${this.clamCoverage.scanned}/${this.clamCoverage.total} vhosts scanned`, cls: this.isAdmin ? "warn" : "" }];
      return [
        { label: h.breaker_open ? "clamd DOWN" : "clamd up", cls: h.breaker_open ? "danger" : "ok" },
        { label: `scope ${h.scan_scope || "all"}`, cls: h.scan_scope === "archives" ? "warn" : "ok" },
        { label: h.scan_mode || "async", cls: h.scan_mode === "inline" ? "warn" : "" },
        ...(h.inline_dry_run ? [{ label: "dry run", cls: "warn" }] : []),
      ];
    },
    clamScannerSub() {
      const h = this.clamHealth;
      if (!h || !h.available) {
        return this.isAdmin ? "CLAMD_ENABLED=0 or the scanner is not running" : "scan coverage of your vhosts";
      }
      return `queue ${h.queue_len}/${h.queue_cap} · ${h.scan_errors} errors · ${h.skipped_breaker} skipped (breaker)`;
    },
    // Rows the aggregates read: ignored ones only when the table shows them.
    clamLiveRows() {
      return this.clamFilter.showIgnored ? this.clamInfections : this.clamInfections.filter((r) => !isIgnored(r));
    },
    clamByVhost() {
      const rows = aggregate(this.clamLiveRows, "host").slice(0, 10);
      const max = rows.reduce((m, r) => Math.max(m, r.hits), 0) || 1;
      return rows.map((r) => ({ ...r, pct: Math.max(4, Math.round((r.hits / max) * 100)) }));
    },
    clamByIP() {
      return aggregate(this.clamLiveRows, "ip").slice(0, 10);
    },
    // Per-signature view of the window (ignored hits included: the status
    // column is what tells an operator a signature is already log-only).
    clamSignatures() {
      return aggregate(this.clamInfections, "sig").slice(0, 15);
    },
    clamFiltered() {
      return filterRows(this.clamInfections, this.clamFilter);
    },
    clamShown() {
      return this.clamFiltered.slice(0, this.clamVisible);
    },
    clamCanLoadOlder() {
      return this.clamFiltered.length > this.clamVisible || Boolean(this.clamNext);
    },
    clamIntro() {
      const h = this.clamHealth;
      if (h && h.available) {
        return { scope: h.scan_scope || "all", mode: h.scan_mode || "async" };
      }
      return null;
    },
  },

  watch: {
    clamWindow() { this.clamReload(); },
    clamHost() {
      // Filled in by clamFocusHost during a refresh that already used it.
      if (this.clamHostAutoSet) {
        this.clamHostAutoSet = false;
        return;
      }
      this.clamHostPicked = true;
      this.clamReload();
    },
  },

  methods: {
    // core.js always invokes refreshLists() — the reliable auto-refresh hook.
    async refreshLists() {
      this.clamNow = nowSec();
      await Promise.all([
        this.refreshClamHealth(),
        this.refreshClamRows(),
        this.refreshClamInfections(),
        this.refreshClamDaily(),
        this.refreshClamSigIgnores(),
      ]);
    },
    async afterListsRefreshed() {
      this.renderClamChart();
      if (this.clamPendingReload) {
        this.clamPendingReload = false;
        setTimeout(() => this.refreshAll(), 0);
      }
    },
    // A window / vhost / IP change reloads at once, or right after the
    // refresh in flight (core's refreshAll runs one at a time).
    clamReload() {
      this.clamGen += 1;
      this.clamVisible = TABLE_PAGE;
      this.clamOpen = {};
      this.clamInfections = [];
      this.clamNext = null;
      if (this.refreshInProgress) {
        this.clamPendingReload = true;
        return;
      }
      this.refreshAll();
    },
    // The host every scoped query carries: the topbar choice, ?vhost=, else
    // the scoped token's first vhost. An admin may leave it empty (all vhosts).
    clamFocusHost() {
      if (this.clamHost || (this.clamHostPicked && !this.isScopedMode)) return this.clamHost;
      const url = new URL(window.location.href);
      let host = (url.searchParams.get("vhost") || url.searchParams.get("vhosts") || "").trim();
      if (host.includes(",")) host = host.split(",")[0].trim();
      if (!host && this.isScopedMode && Array.isArray(this.allowedVhosts) && this.allowedVhosts.length) {
        host = String(this.allowedVhosts[0] || "").trim();
      }
      if (host) {
        // Keep the topbar honest without a second reload.
        this.clamHostAutoSet = true;
        this.clamHost = host;
      }
      return host;
    },
    clamHistoryURL(host, cursor) {
      let u = `v1/webdet/history/events?type=clam_infected&limit=${PAGE_LIMIT}&enrich=1`;
      if (host) u += `&host=${encodeURIComponent(host)}`;
      if (this.clamServerIP) u += `&ip=${encodeURIComponent(this.clamServerIP)}`;
      if (cursor) u += `&before_ts=${encodeURIComponent(cursor.before_ts)}&before_id=${encodeURIComponent(cursor.before_id)}`;
      return u;
    },
    // Loads the window newest first, page by page, until the window start or
    // AUTO_FETCH_ROWS (at least as many as are loaded now, so a refresh never
    // drops what "Load older" fetched); the rest is one "Load older" away.
    async refreshClamInfections() {
      const host = this.clamFocusHost();
      // The history endpoint requires a host for scoped tokens (else 400).
      if (this.isScopedMode && !host) {
        this.clamInfections = [];
        this.clamNext = null;
        return;
      }
      const start = this.clamStartTs;
      const gen = this.clamGen;
      // A refresh re-reads only the newest AUTO_FETCH_ROWS: rows "Load older"
      // already brought in are kept (merged below), never paged again, so an
      // auto-refresh costs the same whatever was loaded.
      const prev = this.clamInfections;
      const prevNext = this.clamNext;
      let rows = [];
      let next = null;
      let failed = false;
      do {
        const payload = await this.fetchJSONSafe(this.clamHistoryURL(host, next), null);
        if (!payload) { failed = true; break; }
        rows = rows.concat(this.extractRows(payload, "rows"));
        next = payload.next || null;
      } while (needMore(rows, next, start) && rows.length < AUTO_FETCH_ROWS && gen === this.clamGen);
      // The filter changed while this ran: its rows (and prev) belong to the
      // old view, and the pending reload fetches the new one.
      if (gen !== this.clamGen) return;
      // An unknown is never shown as "0 infections": a failed first page
      // keeps what was loaded and flags the tiles and the table.
      if (failed && !rows.length) {
        this.clamInfectionsError = true;
        return;
      }
      this.clamInfectionsError = false;
      let merged = rows;
      let mergedNext = needMore(rows, next, start) ? next : null;
      // Merge only when the new rows reach into prev: after a burst larger
      // than one refresh there is a gap between them, and keeping `next`
      // leaves it one "Load older" away instead of skipping it for good.
      const seen = new Set(rows.map((r) => r.id));
      if (mergedNext && rows.length && prev.length > rows.length && prev.some((r) => seen.has(r.id))) {
        const oldest = rows[rows.length - 1];
        const older = prev.filter((r) => !seen.has(r.id) && Number(r.ts_unix || 0) <= Number(oldest.ts_unix || 0));
        if (older.length) {
          merged = rows.concat(older);
          mergedNext = prevNext;
        }
      }
      this.clamInfections = inWindow(merged, start);
      this.clamNext = mergedNext;
    },
    async loadOlderClam() {
      this.clamVisible += TABLE_PAGE;
      if (this.clamFiltered.length >= this.clamVisible || !this.clamNext || this.clamLoadingOlder) return;
      this.clamLoadingOlder = true;
      try {
        const host = this.clamFocusHost();
        const start = this.clamStartTs;
        const gen = this.clamGen;
        const payload = await this.fetchJSONSafe(this.clamHistoryURL(host, this.clamNext), null);
        if (!payload || gen !== this.clamGen) return;
        const page = this.extractRows(payload, "rows");
        const seen = new Set(this.clamInfections.map((r) => r.id));
        const all = this.clamInfections.concat(page.filter((r) => !seen.has(r.id)));
        const next = payload.next || null;
        this.clamInfections = inWindow(all, start);
        this.clamNext = needMore(all, next, start) ? next : null;
      } finally {
        this.clamLoadingOlder = false;
      }
    },
    async refreshClamDaily() {
      const host = this.clamFocusHost();
      const days = windowDays(this.clamWindow, this.clamNow);
      const hq = host ? `&host=${encodeURIComponent(host)}` : "";
      const payload = await this.fetchJSONSafe(`v1/clam/daily?days=${days}${hq}`, null);
      this.clamDailyAvailable = Boolean(payload?.available);
      this.clamDaily = Array.isArray(payload?.days) ? payload.days : [];
    },
    async refreshClamHealth() {
      // Daemon status is admin-only; scoped users skip it (and would 403).
      if (!this.isAdmin) {
        this.clamHealth = null;
        return;
      }
      this.clamHealth = await this.fetchJSONSafe("v1/clam/health", null);
    },
    async refreshClamRows() {
      const url = new URL(window.location.href);
      const scoped = (url.searchParams.get("vhost") || url.searchParams.get("vhosts") || "").trim();
      const qs = scoped ? `?vhost=${encodeURIComponent(scoped)}` : "";
      const payload = await this.fetchJSONSafe(`v1/webdet/vhosts${qs}`, { rows: [] });
      this.clamRows = this.extractRows(payload, "rows");
    },
    async refreshClamSigIgnores() {
      const payload = await this.fetchJSONSafe("v1/clam/sigignore/list", { entries: [] });
      this.clamSigIgnores = this.extractRows(payload, "entries");
    },

    // ── chart ────────────────────────────────────────────────────────────
    renderClamChart() {
      const el = document.getElementById("clam-chart");
      if (!el || !window.echarts) return;
      if (!clamChart) {
        clamChart = initChart(el);
        if (!clamChart) return;
        window.addEventListener("resize", () => clamChart && clamChart.resize());
        onThemeChange(() => {
          if (clamChart) clamChart.dispose();
          clamChart = null;
          this.renderClamChart();
        });
      }
      const days = perDay(this.clamInfections, this.clamDaily, this.clamStartTs, this.clamNow);
      const c = chartColors();
      clamChart.setOption({
        tooltip: { trigger: "axis" },
        legend: { data: ["Uploads scanned", "Infections"], top: 0 },
        grid: { left: 50, right: 45, top: 34, bottom: 28 },
        xAxis: { type: "category", data: days.map((d) => d.label) },
        yAxis: [
          { type: "value", name: "scans", minInterval: 1 },
          { type: "value", name: "infections", minInterval: 1, splitLine: { show: false } },
        ],
        series: [
          { name: "Uploads scanned", type: "bar", data: days.map((d) => d.scanned), itemStyle: { color: c.cyan, borderRadius: [4, 4, 0, 0] }, barMaxWidth: 48 },
          { name: "Infections", type: "line", yAxisIndex: 1, data: days.map((d) => d.infections), smooth: true, symbolSize: 7, itemStyle: { color: c.red }, lineStyle: { width: 2.5 } },
        ],
      }, true);
    },

    // ── table helpers ────────────────────────────────────────────────────
    clamOutcome(row) { return outcomeOf(row); },
    clamModeText(row) { return modeText(row); },
    clamWAFText(row) { return wafText(row); },
    clamGeo(row) { return geoLabel(row); },
    clamRequest(row) { return requestLine(row); },
    clamWhen(ts) { return fmtWhen(ts); },
    clamAgo(ts) { return relTime(ts, this.clamNow); },
    clamSig(row) { return signatureOf(row); },
    clamIgnored(row) { return isIgnored(row); },
    clamSameIP(ip) { return sameIP(this.clamInfections, ip); },
    clamFmtInt(n) { return fmtInt(n); },
    toggleClamRow(row) {
      this.clamOpen = { ...this.clamOpen, [row.id]: !this.clamOpen[row.id] };
    },
    // An exact IP in the IP box goes to the server too (the history API's
    // ip= filter), so a busy window is not paged through for one address.
    applyClamIPFilter() {
      const v = String(this.clamFilter.ip || "").trim();
      const exact = /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (v.includes(":") && /^[0-9a-f:.]+$/i.test(v)) ? v : "";
      if (exact !== this.clamServerIP) {
        this.clamServerIP = exact;
        this.clamReload();
      }
    },
    showClamIP(ip) {
      this.clamFilter.ip = ip;
      this.applyClamIPFilter();
    },
    async copyClamText(text) {
      try {
        await navigator.clipboard.writeText(String(text || ""));
        this.actionMsg = "Copied to the clipboard.";
      } catch (err) {
        this.actionMsg = `Copy failed: ${err}`;
      }
    },
    clamVhostURL(host) {
      return `/cfm-admin/webdetector/vhost/?host=${encodeURIComponent(host || "")}`;
    },
    exportClamCSV() {
      const csv = buildCSV(this.clamFiltered, { includeEvidence: this.isAdmin });
      const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
      const a = document.createElement("a");
      const stamp = new Date().toISOString().slice(0, 10);
      a.href = URL.createObjectURL(blob);
      a.download = `clam-infections-${this.clamHost || "all"}-${this.clamWindow}-${stamp}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    },
    // Block an infection's source IP: the same firewall block API (and TTL
    // picker) as the dashboard and the vhost pages. Admin only (the API
    // enforces it).
    async clamBlockIP(ip) {
      if (!ip || !this.isAdmin) return;
      const ttl = this.blockTTL;
      if (!window.confirm(ttl
        ? `Block ${ip} for ${this.blockTTLLabel}?`
        : `PERMANENTLY block ${ip}?\n\nRemove it later from the Firewall page or with: cfm unblock ${ip}`)) {
        return;
      }
      try {
        await this.postJSON("v1/firewall/block", { ip, ttl, reason: "cfm-admin clam: infected upload source" });
        this.clamBlocked = { ...this.clamBlocked, [ip]: true };
        this.actionMsg = ttl ? `Blocked IP ${ip} for ${this.blockTTLLabel}` : `Blocked IP ${ip} permanently`;
      } catch (err) {
        this.actionMsg = `IP block failed for ${ip}: ${this.formatApiError(err)}`;
        console.error("[cfm-admin] clam block failed", ip, err);
      }
    },

    // Flip a vhost's scan state by toggling its override membership (same
    // semantics as the vhost-controls Clam column). Flipping membership always
    // flips the resolved state regardless of the global default.
    async toggleClamScan(row) {
      const host = String(row?.host || "").trim();
      if (!host) return;
      if (!row?.clam_toggleable) {
        this.actionMsg = `ClamAV scanning for ${host} can't be toggled — it is globally off.`;
        return;
      }
      const currentlyEnabled = Boolean(row?.clam_enabled);
      try {
        const endpoint = row?.clam_override_present ? "remove" : "add";
        await this.postJSON(`v1/clam/override/${endpoint}?type=host&value=${encodeURIComponent(host)}`, {});
        this.actionMsg = `ClamAV scanning ${currentlyEnabled ? "disabled" : "enabled"} for ${host}`;
        await this.refreshClamRows();
      } catch (err) {
        this.actionMsg = `ClamAV toggle failed for ${host}: ${err}`;
        console.error("[cfm-admin] clam toggle failed", host, err);
      }
    },
    // "Ignore this signature" from an infections row: adds an EXACT-signature
    // exclude scoped to that row's vhost (works for admin and scoped users —
    // never global from a row click, that stays a deliberate admin act).
    async ignoreSignatureForRow(row) {
      const sig = signatureOf(row);
      const host = String(row?.host || "").trim();
      if (!sig || !host) return;
      await this.addSigIgnore(sig, host);
    },
    // Global ignore from the By signature card — admin-only (the API enforces it).
    async ignoreSignatureGlobally(sig) {
      await this.addSigIgnore(String(sig || "").trim(), "");
    },
    async addSigIgnore(pattern, host) {
      if (!pattern) return;
      const scope = host || "(global)";
      try {
        const hq = host ? `&host=${encodeURIComponent(host)}` : "";
        await this.postJSON(`v1/clam/sigignore/add?pattern=${encodeURIComponent(pattern)}${hq}`, {});
        this.actionMsg = `Signature exclude added: ${pattern} @ ${scope} (log-only from now on)`;
        await this.refreshClamSigIgnores();
      } catch (err) {
        this.actionMsg = `Signature exclude failed for ${pattern} @ ${scope}: ${err}`;
        console.error("[cfm-admin] clam sigignore add failed", pattern, host, err);
      }
    },
    async addSigIgnoreFromForm() {
      const pattern = String(this.sigIgnoreNewPattern || "").trim();
      if (!pattern) return;
      await this.addSigIgnore(pattern, String(this.sigIgnoreNewHost || "").trim());
      this.sigIgnoreNewPattern = "";
      this.sigIgnoreNewHost = "";
    },
    async removeSigIgnore(entry) {
      const pattern = String(entry?.pattern || "").trim();
      if (!pattern) return;
      const host = String(entry?.host || "").trim();
      const scope = host || "(global)";
      try {
        const hq = host ? `&host=${encodeURIComponent(host)}` : "";
        await this.postJSON(`v1/clam/sigignore/remove?pattern=${encodeURIComponent(pattern)}${hq}`, {});
        this.actionMsg = `Signature exclude removed: ${pattern} @ ${scope}`;
        await this.refreshClamSigIgnores();
      } catch (err) {
        this.actionMsg = `Signature exclude removal failed for ${pattern} @ ${scope}: ${err}`;
        console.error("[cfm-admin] clam sigignore remove failed", pattern, host, err);
      }
    },
    // True when this exact signature is already excluded for the row's vhost
    // (exact-pattern check only — glob overlaps still show the button; adding
    // a duplicate is rejected server-side with a clear message).
    sigAlreadyIgnored(row) {
      if (row?.payload?.sig_ignored) return true;
      const sig = signatureOf(row).toLowerCase();
      const host = String(row?.host || "").trim().toLowerCase();
      return this.clamSigIgnores.some((e) => {
        const ep = String(e?.pattern || "").toLowerCase();
        const eh = String(e?.host || "").toLowerCase();
        return ep === sig && (eh === "" || eh === host);
      });
    },
    // A global (host-less) exact exclude exists for this signature.
    sigIgnoredGlobally(sig) {
      const s = String(sig || "").toLowerCase();
      return this.clamSigIgnores.some((e) => !e?.host && String(e?.pattern || "").toLowerCase() === s);
    },
  },
};
