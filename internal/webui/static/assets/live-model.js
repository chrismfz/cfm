// What the Live page shows, out of GET /api/v1/system/edge-stats (docs/edge-stats.md). No DOM here: live-model.test.js runs it.

const known = (v) => v !== null && v !== undefined && Number.isFinite(Number(v));

export function num(v) {
  if (!known(v)) return "–";
  const n = Number(v);
  if (n >= 100000) return `${Math.round(n / 1000)}k`;
  if (n >= 100 || Number.isInteger(n)) return String(Math.round(n));
  return n.toFixed(n >= 10 ? 1 : 2);
}

// The share of the requests that cfm-edge took to their end itself, in percent; null when nobody knows.
export function nativeShare(p) {
  const n = Number(p?.native), l = Number(p?.lua);
  return known(p?.native) && known(p?.lua) && n + l > 0 ? Math.round((100 * n) / (n + l)) : null;
}

// Each: its name, the number, and a line below it.
export function tiles(d) {
  const p = d?.now || {}, u = d?.usual;
  const share = nativeShare(p);
  return [
    { name: "Requests / s", value: num(p.requests), hint: u ? `usual ${num(u.requests)}` : "" },
    { name: "Open connections", value: num(p.active), hint: known(p.active) ? `${num(p.waiting)} kept open${u ? ` · usual ${num(u.active)}` : ""}` : "cfm-edge does not say" },
    { name: "The sites answer in", value: `${num(p.origin_ms)} ms`, hint: `${num(p.origin)} / s reach them · ${num(p.s5xx)} / s are 5xx` },
    { name: "Challenge / s", value: num(p.challenge), hint: `${num(p.challenge_pass)} solved · ${num(p.challenge_fail)} refused` },
    { name: "Blocked / s", value: num(p.blocked), hint: `held now: ${num(p.held_ips)} IPs, ${num(p.held_vhosts)} sites` },
    { name: "CFM daemon", value: `${num(p.daemon_cpu_pct)} %`, hint: `${num(p.asked)} questions / s, ${num(p.asked_ms)} ms each · ${num(p.daemon_rss_mb)} MB${p.shed ? ` · ${num(p.shed)} unchecked` : ""}` },
    { name: "Edge", value: known(p.edge_cpu_pct) ? `${num(p.edge_cpu_pct)} %` : "–", hint: known(p.worker_conn_pct) ? `fullest worker ${num(p.worker_conn_pct)} % · held up ${num(p.late_ms)} ms` : "" },
    { name: "Answered without Lua", value: share === null ? "–" : `${share} %`, hint: share === null ? "" : `${num(p.native)} / s, and ${num(p.lua)} / s with it` },
  ];
}

// The words for why cfm-edge left a request to its Lua; one it has no words for is shown as it came.
const WHY = {
  body: "has a body", form: "a form", pages: "the page cache", panel: "a panel", test: "a test address", revoked: "a clearance taken back",
  deny: "a client policy", hit: "a WAF hit", switches: "the switches", lists: "a list not there", token: "no token", waf_settings: "WAF settings",
  excludes: "WAF excludes", verdict: "the verdict", no_memory: "no memory", headers: "many headers", policies: "policies off", busy: "busy",
};

export function luaWhy(d) {
  const all = Array.isArray(d?.lua_why) ? d.lua_why : [];
  const sum = all.reduce((n, w) => n + Number(w.n || 0), 0);
  if (!sum) return "";
  return "Where cfm-edge may take pages to their end, it left some to the Lua, because: " +
    all.slice(0, 5).map((w) => `${WHY[w.name] || w.name} ${Math.round((100 * w.n) / sum)} %`).join(" · ");
}

export function statePill(d) {
  const s = d?.state;
  return s === "critical" ? { cls: "danger", text: "critical" } : s === "warn" ? { cls: "warn", text: "look" } : s === "ok" ? { cls: "ok", text: "normal" } : { cls: "", text: "not known yet" };
}

const WAITS = { reading: "the visitor's upload", edge: "CFM (the edge's Lua, or the daemon)", origin: "the site", sending: "nothing: the answer is on its way" };
export const waitsFor = (state) => WAITS[state] || state || "–";

// The requests of workers that were held up before anybody asked: they could not write them down.
export function untold(d) {
  const n = (d?.edge?.workers || []).filter((w) => w.told === false && Number(w.late_ms) >= 2000).reduce((sum, w) => sum + Number(w.doing || 0), 0);
  return n ? `; ${n} more in a worker that is held up` : "";
}
