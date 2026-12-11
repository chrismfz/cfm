// The pure half of the Challenge arms page (/cfm-admin/webdetector/arms/):
// one view of every challenge ARM the node made, automatic and manual, read
// from the detection history the daemon already writes:
//
//   challenge_vhost_auto_on / _auto_off / _arm_outcome   the automatic vhost
//       challenge (suspicious_vhost) and its arm ledger (vhost_arm_ledger.go)
//   challenge_vhost_manual_on / _manual_off              an operator's arm
//   challenge_vhost_attack_override                      `attack on|off`
//   challenge_form_arm                                   the automatic form
//       arm (form_autoarm.go): auto_on, auto_off:<why>, removed_by_operator,
//       changed_by_operator
//
// and, per vhost on request, who met it: the challenge_v2_reject /
// challenge_solved rows (enrich=1 gives each address its country and ASN)
// and the form_abuse_client rows. Display only: nothing is decided from this
// page. Every string came from a log or a client (hosts, paths, networks):
// the page writes them with textContent, never as HTML.

export const WINDOWS = [
  { key: "24h", label: "24 hours", sec: 86400 },
  { key: "7d", label: "7 days", sec: 7 * 86400 },
  { key: "30d", label: "30 days", sec: 30 * 86400 },
];

export const PAGE_LIMIT = 5000;
// pages read per type before the page stops (and says the window was cut)
export const MAX_PAGES = 6;

export const KIND_LABELS = { vhost: "Vhost (auto)", form: "Form (auto)", manual: "Manual", attack: "Under attack" };

export function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

export function str(v) {
  return v == null ? "" : String(v);
}

export function fmtInt(n) {
  return String(Math.round(num(n))).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
}

// historyPath is the events read: every parameter is encoded, never spliced.
export function historyPath({ type = "", typePrefix = "", host = "", limit = PAGE_LIMIT, beforeTS = 0, beforeID = 0, enrich = false } = {}) {
  const q = new URLSearchParams();
  if (type) q.set("type", type);
  if (typePrefix) q.set("type_prefix", typePrefix);
  if (host) q.set("host", host);
  if (limit > 0) q.set("limit", String(limit));
  if (beforeID > 0) {
    q.set("before_ts", String(beforeTS));
    q.set("before_id", String(beforeID));
  }
  if (enrich) q.set("enrich", "1");
  return "/v1/webdet/history/events?" + q.toString();
}

// The reads the page makes for a window: the vhost family by prefix and the
// form arm by type.
export const ARM_READS = [
  { typePrefix: "challenge_vhost_" },
  { type: "challenge_form_arm" },
];

// pageDone reports whether a read of a type is complete for the window: no
// older page, or the oldest row read is already outside it.
export function pageDone(res, sinceUnix) {
  const rows = (res && Array.isArray(res.rows)) ? res.rows : [];
  if (!res || !res.next || rows.length === 0) return true;
  return num(rows[rows.length - 1].ts_unix) < sinceUnix;
}

// parseKV reads an auto_on_ctx tail ("trigger=uniqip_on ua_top=… net_top=…")
// into a map. A value with no "=" token is skipped.
export function parseKV(s) {
  const out = {};
  for (const tok of str(s).split(/\s+/)) {
    const i = tok.indexOf("=");
    if (i <= 0) continue;
    out[tok.slice(0, i)] = tok.slice(i + 1);
  }
  return out;
}

// armEvent normalises one history row: kind (vhost | form | manual |
// attack), phase (on | off | outcome), the trigger or reason, and the
// readings each kind carries. A row of another type reads null.
export function armEvent(row) {
  if (!row || typeof row !== "object") return null;
  const p = (row.payload && typeof row.payload === "object") ? row.payload : {};
  const base = { ts: num(row.ts_unix), host: str(row.host), path: "", id: num(row.id) };
  switch (row.event_type) {
    case "challenge_vhost_auto_on":
      return { ...base, kind: "vhost", phase: "on", trigger: str(p.trigger) || "-", score: num(row.score), uniq: num(row.uniq_ip) };
    case "challenge_vhost_auto_off":
      return { ...base, kind: "vhost", phase: "off", reason: str(p.off_reason) || str(row.reason) || "-" };
    case "challenge_vhost_arm_outcome": {
      const ctx = parseKV(p.on_ctx);
      const shadow = (p.shadow && typeof p.shadow === "object") ? p.shadow : {};
      return {
        ...base, kind: "vhost", phase: "outcome", trigger: str(p.trigger) || "-",
        reason: str(p.off_reason) || str(row.reason) || "-", durSec: num(p.dur_sec), onUnix: num(p.on_unix),
        challenged: num(p.challenged), solved: num(p.solved), rejects: num(p.rejects),
        rejectedClients: num(p.rejected_clients), asks: num(p.asks), clicks: num(p.clicks),
        farm: shadow.arm_farm === true,
        net: str(ctx.net_top), asn: str(ctx.asn_top), ua: str(ctx.ua_top),
      };
    }
    case "challenge_vhost_manual_on":
      return { ...base, kind: "manual", phase: "on", trigger: str(row.reason) || "manual", ttlSec: num(row.ttl_sec) };
    case "challenge_vhost_manual_off":
      return { ...base, kind: "manual", phase: "off", reason: str(row.reason) || "manual_off" };
    case "challenge_vhost_attack_override":
      return { ...base, kind: "attack", phase: p.on === true ? "on" : "off", trigger: "attack " + (p.on === true ? "on" : "off"), reason: str(p.actor) || "-" };
    case "challenge_form_arm": {
      const act = str(p.action) || str(row.reason);
      const on = act === "auto_on";
      return {
        ...base, kind: "form", path: str(p.path), phase: on ? "on" : "off",
        trigger: on ? (str(p.kind) || "form") : "-", reason: on ? "" : act,
        ruleID: str(p.rule_id), untilUnix: p.until ? Math.floor(Date.parse(str(p.until)) / 1000) || 0 : 0,
        posts: num(p.posts24h), clients: num(p.clients), net: str(p.top_net), asn: str(p.top_asn),
        liftNet: str(p.lift_net), liftASN: str(p.lift_asn), rule: str(p.rule), why: str(p.why), armCount: num(p.arm_count),
      };
    }
    default:
      return null;
  }
}

function bump(m, k, n = 1) {
  if (!k || k === "-") return;
  m[k] = (m[k] || 0) + n;
}

// topList is a count map as [{k, n}], most first, then by key.
export function topList(m, limit = 5) {
  return Object.entries(m || {}).map(([k, n]) => ({ k, n })).sort((a, b) => b.n - a.n || (a.k < b.k ? -1 : 1)).slice(0, limit);
}

export function topText(m, limit = 3) {
  const t = topList(m, limit);
  return t.length ? t.map((r) => r.k + " ×" + r.n).join(", ") : "-";
}

// summarize groups the window's arm events per (kind, host, path): how many
// times it armed, by what, the last arm and lift, whether it is live now,
// what the lifts said (the vhost outcome: challenged, solved, rejected), and
// who the readings named (the top network / ASN at each arm).
export function summarize(rows, nowUnix, windowSec) {
  const since = nowUnix - windowSec;
  const evs = [];
  for (const r of rows || []) {
    const e = armEvent(r);
    if (e && e.host) evs.push(e);
  }
  evs.sort((a, b) => a.ts - b.ts || a.id - b.id);
  const groups = new Map();
  const group = (e) => {
    const kind = e.kind === "attack" ? "manual" : e.kind;
    const key = kind + "\u0000" + e.host + "\u0000" + e.path;
    let g = groups.get(key);
    if (!g) {
      g = {
        key, kind, host: e.host, path: e.path, arms: 0, lifts: 0, lastOn: 0, lastOff: 0, liveUntil: 0, on: false,
        triggers: {}, offReasons: {}, nets: {}, asns: {}, durSec: 0, outcomes: 0,
        challenged: 0, solved: 0, rejects: 0, rejectedClients: 0, farmArms: 0, posts: 0, why: "", rule: "", armCount: 0,
        ruleID: "", events: [],
      };
      groups.set(key, g);
    }
    return g;
  };
  for (const e of evs) {
    const g = group(e);
    // the state machine reads every event (an arm opened before the window
    // is live in it); the counts read the window only
    const inWin = e.ts >= since;
    if (e.phase === "on") {
      g.on = true;
      g.liveUntil = e.kind === "form" ? e.untilUnix : (e.kind === "manual" && e.ttlSec > 0 ? e.ts + e.ttlSec : 0);
      if (e.ruleID) g.ruleID = e.ruleID;
      if (inWin) {
        g.arms++;
        g.lastOn = e.ts;
        bump(g.triggers, e.trigger);
        bump(g.nets, e.net);
        bump(g.asns, e.asn);
        if (e.kind === "form") {
          g.posts = Math.max(g.posts, e.posts);
          g.why = e.why;
          g.rule = e.rule;
          g.armCount = Math.max(g.armCount, e.armCount);
        }
      }
    } else {
      // an outcome is the vhost arm's lift (it follows the auto_off)
      if (e.phase === "off" || (e.phase === "outcome" && g.on)) {
        g.on = false;
        g.liveUntil = 0;
      }
      if (inWin) {
        if (e.phase === "off") {
          g.lifts++;
          g.lastOff = e.ts;
          bump(g.offReasons, e.reason);
        } else {
          g.outcomes++;
          g.durSec += e.durSec;
          g.challenged += e.challenged;
          g.solved += e.solved;
          g.rejects += e.rejects;
          g.rejectedClients += e.rejectedClients;
          if (e.farm) g.farmArms++;
          bump(g.nets, e.net);
          bump(g.asns, e.asn);
          if (!g.lastOff) g.lastOff = e.ts;
        }
      }
    }
    if (inWin) g.events.push(e);
  }
  const out = [];
  for (const g of groups.values()) {
    g.live = g.on && (g.liveUntil === 0 || g.liveUntil > nowUnix);
    if (g.arms === 0 && !g.live && g.events.length === 0) continue;
    out.push(g);
  }
  out.sort((a, b) => (b.live - a.live) || (b.arms - a.arms) || (b.lastOn - a.lastOn) || (a.key < b.key ? -1 : 1));
  return out;
}

// totals is the head line: arms per kind in the window, and how many are on.
export function totals(groups) {
  const t = { arms: 0, live: 0, vhosts: new Set(), byKind: {} };
  for (const g of groups || []) {
    t.arms += g.arms;
    if (g.live) t.live++;
    if (g.arms > 0) t.vhosts.add(g.host);
    bump(t.byKind, g.kind, g.arms);
  }
  return { arms: t.arms, live: t.live, vhosts: t.vhosts.size, byKind: t.byKind };
}

// solveShare is solved / challenged as a whole percentage ("-" with no
// challenged client: unknown, never 0).
export function solveShare(g) {
  return g.challenged > 0 ? Math.round((100 * g.solved) / g.challenged) + "%" : "-";
}

// srcHasRule reports whether a solve or reject's src= names this traffic
// rule (rule:<id> among its comma-separated sources).
export function srcHasRule(src, ruleID) {
  if (!ruleID) return false;
  return str(src).split(",").some((s) => s.trim() === "rule:" + ruleID);
}

// whoMet sums the clients that met an arm from the host's reject / solve
// rows (enrich=1): per country, ASN and address, rejects and solves apart.
// For a form arm (ruleID set) only the rows whose src names its rule count.
export function whoMet(rows, sinceUnix, ruleID = "") {
  const side = () => ({ n: 0, cc: {}, asn: {}, ip: {} });
  const res = { rejects: side(), solved: side() };
  for (const r of rows || []) {
    if (!r || num(r.ts_unix) < sinceUnix) continue;
    const s = r.event_type === "challenge_v2_reject" ? res.rejects : r.event_type === "challenge_solved" ? res.solved : null;
    if (!s) continue;
    const p = (r.payload && typeof r.payload === "object") ? r.payload : {};
    if (ruleID && !srcHasRule(p.src, ruleID)) continue;
    s.n++;
    bump(s.cc, str(r.country) || str(p.country) || "?");
    const asn = num(r.asn) || num(p.asn);
    bump(s.asn, asn ? "AS" + asn + (r.asn_name ? " " + r.asn_name : "") : "?");
    bump(s.ip, str(r.ip));
  }
  return res;
}

// formClients sums the form_abuse_client rows of an endpoint in the window:
// the addresses that posted to it most.
export function formClients(rows, sinceUnix, path) {
  const ip = {};
  for (const r of rows || []) {
    if (!r || r.event_type !== "form_abuse_client" || num(r.ts_unix) < sinceUnix) continue;
    const p = (r.payload && typeof r.payload === "object") ? r.payload : {};
    if (path && str(p.path) !== path) continue;
    bump(ip, str(r.ip), num(p.posts) || 1);
  }
  return ip;
}

export function fmtDur(sec) {
  sec = Math.max(0, Math.round(num(sec)));
  if (sec < 90) return sec + "s";
  const m = Math.round(sec / 60);
  if (m < 90) return m + "m";
  const h = Math.floor(m / 60);
  return h + "h" + String(m % 60).padStart(2, "0");
}

export function relTime(tsUnix, nowUnix) {
  if (!tsUnix) return "-";
  const d = nowUnix - tsUnix;
  if (d < 0) return "in " + fmtDur(-d);
  return fmtDur(d) + " ago";
}

export function fmtWhen(tsUnix) {
  if (!tsUnix) return "-";
  return new Date(tsUnix * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function errorText(err) {
  if (!err) return "unknown error";
  return str(err.message || err.error || err) || "unknown error";
}
