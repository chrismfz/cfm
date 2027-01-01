// Live page (/cfm-admin/live/): what the edge and the daemon do now and did in the last 24 h, from /v1/system/edge-stats
// (docs/edge-stats.md). Charts as on the Health page: one axis each, a legend from two series on, an axis tooltip.

import { autoRefresh } from "./shared/auto-refresh.js";
import { tiles, luaWhy, statePill, waitsFor, num, untold } from "./live-model.js";

(() => {
  const controller = window.CFMControllerBootstrap.initSharedController({});
  const api = controller.createApiClient({ basePath: "/cfm-admin/api", isScoped: () => false });
  const $ = (id) => document.getElementById(id);
  const st = { auto: true, data: null, charts: {}, asked: 0 };

  function esc(s) {
    return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function draw(id, lines) {
    const dom = $(id);
    if (!dom || !window.CFMChartTheme || !window.echarts) return;
    st.charts[id] = st.charts[id] || window.CFMChartTheme.initChart(dom);
    const cc = window.CFMChartTheme.chartColors();
    const pts = st.data?.series || [];
    const day = Number(st.data?.window_sec) > 6 * 3600;
    st.charts[id]?.setOption({
      animation: false,
      tooltip: { trigger: "axis" },
      legend: { top: 0, right: 10 },
      grid: { left: 48, right: 16, top: 32, bottom: 26 },
      xAxis: {
        type: "category", boundaryGap: false,
        data: pts.map((p) => new Date(p.at * 1000).toLocaleTimeString([], day ? { hour: "2-digit", minute: "2-digit" } : undefined)),
      },
      yAxis: { type: "value", min: 0 },
      series: lines.map(([name, key, color]) => ({
        name, type: "line", showSymbol: false, lineStyle: { color: cc[color], width: 2 }, itemStyle: { color: cc[color] },
        data: pts.map((p) => (p[key] === undefined ? null : p[key])),
      })),
    }, true);
  }

  function charts() {
    draw("reqChart", [["the sites", "origin", "cyan"], ["cache", "cached", "yellow"], ["blocked", "blocked", "red"], ["challenge", "challenge", "purple"]]);
    draw("connChart", [["being answered", "writing", "cyan"], ["kept open", "waiting", "yellow"], ["request coming", "reading", "red"]]);
    draw("chalChart", [["pages", "challenge_page", "cyan"], ["solved", "challenge_pass", "yellow"], ["refused", "challenge_fail", "red"]]);
    draw("cpuChart", [["edge", "edge_cpu_pct", "cyan"], ["CFM daemon", "daemon_cpu_pct", "yellow"]]);
    draw("nativeChart", [["cfm-edge", "native", "cyan"], ["Lua", "lua", "yellow"]]);
    draw("tlsChart", [["no request", "tls_idle", "cyan"], ["broke off", "tls_failed", "yellow"]]);
  }

  const rows = (id, list, cols, empty, row) => {
    $(id).innerHTML = list.length ? list.map(row).join("") : `<tr><td colspan="${cols}" class="muted">${esc(empty)}</td></tr>`;
  };
  const ipLink = (ip) => (ip ? `<a href="/cfm-admin/webdetector/?ip=${encodeURIComponent(ip)}"><code>${esc(ip)}</code></a>` : "–");

  function render() {
    const d = st.data || {};
    const pill = statePill(d);
    $("statePill").innerHTML = `<span class="pill ${pill.cls}">${esc(pill.text)}</span>`;
    $("signs").innerHTML = (d.signs || []).map((s) => `<p class="statusline"><span class="pill ${s.level === "critical" ? "danger" : "warn"}">${esc(s.level)}</span> ${esc(s.what)}</p>`).join("");
    $("tiles").innerHTML = tiles(d).map((t) => `<div class="mini-card"><h3 class="muted">${esc(t.name)}</h3><div style="font-size:1.5rem;font-weight:650">${esc(t.value)}</div><div class="muted" style="font-size:.8rem">${esc(t.hint)}</div></div>`).join("");
    $("seriesInfo").textContent = d.series?.length ? `a point every ${d.step_sec} s` : "nothing kept yet: the daemon takes its first sample 10 s after it starts, and keeps them in memory";
    $("luaWhy").textContent = luaWhy(d);

    const doing = d.edge?.doing;
    $("doingInfo").textContent = Array.isArray(doing) ? `${doing.length} shown, the oldest first${untold(d)}` : "";
    rows("doingBody", doing || [], 5, d.edge ? (doing ? "none" : "asking the workers…") : d.edge_error || "cfm-edge does not say", (r) => `<tr>
      <td>${esc(r.secs)} s</td><td>${esc(waitsFor(r.state))}</td><td>${ipLink(r.ip)}</td><td>${esc(r.host || "–")}</td>
      <td style="word-break:break-all">${esc(r.method)} ${esc(r.path)}</td></tr>`);
    rows("tlsBody", d.tls_clients || [], 4, "none", (c) => `<tr>
      <td>${c.ip.includes("/") ? `<code>${esc(c.ip)}</code>` : ipLink(c.ip)}${c.proxy ? ' <span class="pill">proxy</span>' : ""}</td>
      <td>${num(c.idle)}</td><td>${num(c.failed)}</td><td>${num(c.used)}</td></tr>`);
    rows("workersBody", d.edge?.workers || [], 4, "cfm-edge does not say", (w) => `<tr>
      <td>${esc(w.pid)}${w.leaving ? ' <span class="pill">before the reload</span>' : ""}</td><td>${num(w.conn)} of ${num(w.conn_max)}</td><td>${num(w.doing)}</td><td>${num(w.late_ms)} ms</td></tr>`);
    charts();
  }

  async function load() {
    const mine = ++st.asked;
    try {
      const data = await api(`/v1/system/edge-stats?window=${encodeURIComponent($("windowSelect").value)}`);
      if (mine !== st.asked) return; // another window was asked for meanwhile
      st.data = data;
      $("lastUpdated").textContent = new Date().toLocaleTimeString();
      render();
    } catch (err) {
      console.error("[live] load failed", err);
      $("lastUpdated").textContent = `not updated: ${err.message || err}`;
    }
  }

  const auto = autoRefresh(load, 5000);
  $("windowSelect").addEventListener("change", load);
  $("refreshBtn").addEventListener("click", load);
  $("toggleAutoBtn").addEventListener("click", () => {
    st.auto = !st.auto;
    $("autoState").textContent = st.auto ? "ON" : "OFF";
    $("toggleAutoBtn").textContent = st.auto ? "Stop" : "Start";
    if (st.auto) auto.start(); else auto.stop();
  });
  window.CFMChartTheme?.onThemeChange?.(() => {
    for (const id of Object.keys(st.charts)) { st.charts[id]?.dispose?.(); delete st.charts[id]; }
    charts();
  });
  window.addEventListener("resize", () => Object.values(st.charts).forEach((c) => c?.resize?.()));

  (async () => {
    try { await window.CFMAuthContext?.waitForToken?.(450); } catch (_) {}
    await load();
    if (st.auto) auto.start();
  })();
})();
