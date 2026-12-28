// /cfm-admin/assets/webdet/clam-model.js
//
// Pure model for the ClamAV page (feature-clam.js): the outcome of an
// infection row, the window / paging math, the per-vhost / per-IP /
// per-signature aggregates, the summary tiles, the per-day chart series and
// the CSV export. Tested by clam-model.test.js (make test-js).
//
// Data sources (both read-only):
//   - GET /api/v1/webdet/history/events?type=clam_infected (newest first,
//     paged with next.before_ts / next.before_id). Row: id, ts_unix, host, ip,
//     reason (= signature), payload {uri, filename, signature, evidence,
//     sig_ignored, ignored_by, mode}, plus country / asn / asn_name with
//     enrich=1. payload.evidence is stripped for scoped callers.
//   - GET /api/v1/clam/daily (internal/clam/daily.go): per UTC day, the
//     uploads that reached clamd; days before the counter existed are absent.
//
// The outcome comes from payload.mode as internal/clam writes it:
//   inline.go ScanUploadSync: mode "inline" only when NOT dry-run, and that
//     verdict returns Block=true (the 403); "inline_dryrun" when
//     CLAM_INLINE_DRY_RUN would have blocked;
//   clam.go process: mode "async" (notify-only), evidence = quarantine copy;
//   either path: sig_ignored=true for a signature exclude (log-only, never
//     blocks, no quarantine) — checked first, whatever the mode.
// A row written before mode existed has none: it came from the async path.

export const WINDOWS = Object.freeze([
  { key: "24h", label: "24 hours", sec: 86400, short: "24 h" },
  { key: "7d", label: "7 days", sec: 7 * 86400, short: "7 days" },
  { key: "30d", label: "30 days", sec: 30 * 86400, short: "30 days" },
  { key: "90d", label: "90 days", sec: 90 * 86400, short: "90 days" },
]);
export const DEFAULT_WINDOW = "7d";

// Rows per history request, how many rows a refresh loads by itself before
// it stops and offers "Load older", and how many table rows show at a time.
export const PAGE_LIMIT = 500;
export const AUTO_FETCH_ROWS = 2000;
export const TABLE_PAGE = 50;

export function windowOf(key) {
  return WINDOWS.find((w) => w.key === key) || WINDOWS.find((w) => w.key === DEFAULT_WINDOW);
}

// windowStart is the oldest ts_unix (seconds) inside the window.
export function windowStart(key, nowSec) {
  return Math.floor(nowSec) - windowOf(key).sec;
}

// windowDays is how many UTC days (today included) the window touches: the
// /api/v1/clam/daily `days` parameter.
export function windowDays(key, nowSec) {
  const start = utcDayIndex(windowStart(key, nowSec));
  // The counter keeps 90 days: a 90-day window touches 91, the first never there.
  return Math.min(90, utcDayIndex(nowSec) - start + 1);
}

// needMore: does an older page still hold rows inside the window? The
// history answer has `next` only when an older page exists.
export function needMore(rows, next, startTs) {
  if (!next || !Number(next.before_id)) return false;
  if (!rows.length) return true;
  return Number(rows[rows.length - 1].ts_unix || 0) >= startTs;
}

export function inWindow(rows, startTs) {
  return (Array.isArray(rows) ? rows : []).filter((r) => Number(r?.ts_unix || 0) >= startTs);
}

export function isIgnored(row) {
  return Boolean(row?.payload?.sig_ignored);
}

export function signatureOf(row) {
  return String(row?.reason || row?.payload?.signature || "").trim();
}

export const OUTCOMES = Object.freeze([
  { key: "", label: "Any outcome" },
  { key: "blocked", label: "Blocked (403)" },
  { key: "notified", label: "Notified" },
  { key: "dryrun", label: "Dry-run" },
  { key: "ignored", label: "Ignored" },
]);

// outcomeOf: what the edge / daemon did with this infected upload.
export function outcomeOf(row) {
  const p = row?.payload || {};
  if (p.sig_ignored) {
    return { key: "ignored", label: "ignored", sub: String(p.ignored_by || ""), cls: "warn" };
  }
  const mode = String(p.mode || "async");
  if (mode === "inline") return { key: "blocked", label: "blocked 403", sub: "inline", cls: "danger" };
  if (mode === "inline_dryrun") return { key: "dryrun", label: "dry-run", sub: "would block", cls: "warn" };
  return { key: "notified", label: "notified", sub: p.evidence ? "quarantined" : "", cls: "danger" };
}

export function modeText(row) {
  const p = row?.payload || {};
  const mode = String(p.mode || "async");
  const base = mode === "inline"
    ? "inline (blocked with a 403)"
    : mode === "inline_dryrun"
      ? "inline dry-run (would have blocked; not blocked)"
      : "async (reported, not blocked)";
  return p.sig_ignored ? `${base.split(" (")[0]} · signature ignored, log-only` : base;
}

// wafText: what the edge WAF did with the same request (payload.waf; the
// twin of clam.WAFOutcome.Text). A row without it was not reported.
export function wafText(row) {
  const p = row?.payload || {};
  const rule = p.waf_rule_id ? ` (rule ${p.waf_rule_id}${p.waf_reason ? `, ${p.waf_reason}` : ""})` : "";
  switch (p.waf) {
    case "none": return "not stopped: no rule matched";
    case "partial": return "not stopped: no active rule matched (this site has WAF excludes)";
    case "logonly": return `not stopped: only logged${rule}`;
    case "challenge":
    case "challenge_click":
    case "challenge_v2": return `challenged: the site gets the upload only if the visitor passes${rule}`;
    case "off": return "not checked: the WAF did not inspect this request";
    default: return "not reported";
  }
}

export function geoLabel(row) {
  const parts = [];
  if (row?.country) parts.push(String(row.country));
  if (row?.asn) parts.push(`AS${String(row.asn).replace(/^AS/i, "")}${row.asn_name ? " " + row.asn_name : ""}`);
  return parts.join(" · ");
}

// requestLine: what the history row knows of the request (the edge hands
// the scanner the URI of a multipart POST).
export function requestLine(row) {
  const uri = String(row?.payload?.uri || "").trim();
  return uri ? `POST ${uri}` : "";
}

// filterRows applies the table's client-side filters. host / ip / sig are
// case-insensitive "contains"; outcome is an OUTCOMES key; ignored rows show
// only with showIgnored (or when the outcome filter asks for them).
export function filterRows(rows, f = {}) {
  const host = String(f.host || "").trim().toLowerCase();
  const ip = String(f.ip || "").trim().toLowerCase();
  const sig = String(f.sig || "").trim().toLowerCase();
  const outcome = String(f.outcome || "");
  return (Array.isArray(rows) ? rows : []).filter((r) => {
    const o = outcomeOf(r).key;
    if (o === "ignored" && !f.showIgnored && outcome !== "ignored") return false;
    if (outcome && o !== outcome) return false;
    if (host && !String(r?.host || "").toLowerCase().includes(host)) return false;
    if (ip && !String(r?.ip || "").toLowerCase().includes(ip)) return false;
    if (sig && !signatureOf(r).toLowerCase().includes(sig)) return false;
    return true;
  });
}

// aggregate groups rows by "host" | "ip" | "sig": hits, ignored hits,
// distinct vhosts, last seen, and (for ip) the geo of its newest row.
// Sorted by hits, then last seen.
export function aggregate(rows, by) {
  const keyOf = by === "sig" ? signatureOf : (r) => String(r?.[by] || "").trim();
  const m = new Map();
  for (const r of Array.isArray(rows) ? rows : []) {
    const k = keyOf(r);
    if (!k) continue;
    let a = m.get(k);
    if (!a) {
      a = { key: k, hits: 0, ignoredHits: 0, hosts: new Set(), ips: new Set(), lastTs: 0, geo: "" };
      m.set(k, a);
    }
    a.hits++;
    if (isIgnored(r)) a.ignoredHits++;
    if (r?.host) a.hosts.add(String(r.host));
    if (r?.ip) a.ips.add(String(r.ip));
    const ts = Number(r?.ts_unix || 0);
    if (ts >= a.lastTs) {
      a.lastTs = ts;
      a.geo = geoLabel(r) || a.geo;
    }
  }
  return [...m.values()]
    .map((a) => ({
      key: a.key, hits: a.hits, ignoredHits: a.ignoredHits,
      vhosts: a.hosts.size, ips: a.ips.size, lastTs: a.lastTs, geo: a.geo,
    }))
    .sort((x, y) => y.hits - x.hits || y.lastTs - x.lastTs || (x.key < y.key ? -1 : 1));
}

// sameIP: the "same IP: N hits on M vhosts in this window" line.
export function sameIP(rows, ip) {
  const hosts = new Set();
  let hits = 0;
  for (const r of Array.isArray(rows) ? rows : []) {
    if (!ip || r?.ip !== ip) continue;
    hits++;
    if (r.host) hosts.add(r.host);
  }
  return { hits, vhosts: hosts.size };
}

// sumScanned: the daily counter over the window's days. null when the
// counter has no day in the window (not available, or not counted yet).
// days is the span from the first counted day to toDay (else the last
// counted one): the daemon leaves out a day with nothing counted, which is
// a 0 inside the span, not a day the average may skip.
export function sumScanned(days, fromDay, toDay) {
  let total = 0;
  let first = "";
  let last = "";
  for (const d of Array.isArray(days) ? days : []) {
    const day = String(d?.day || "");
    if (!day || (fromDay && day < fromDay)) continue;
    total += Number(d?.totals?.scanned || 0);
    if (!first || day < first) first = day;
    if (day > last) last = day;
  }
  if (!first) return null;
  const end = toDay && toDay > last ? toDay : last;
  const span = Math.round((Date.parse(`${end}T00:00:00Z`) - Date.parse(`${first}T00:00:00Z`)) / 86400000) + 1;
  return { total, days: Math.max(1, span) };
}

// summarize: the tiles. Ignored rows count only as ignored.
export function summarize(rows, daily, startTs, nowSec) {
  const live = (Array.isArray(rows) ? rows : []).filter((r) => !isIgnored(r));
  const hosts = new Set();
  let blocked = 0;
  let dryrun = 0;
  for (const r of live) {
    if (r.host) hosts.add(r.host);
    const o = outcomeOf(r).key;
    if (o === "blocked") blocked++;
    else if (o === "dryrun") dryrun++;
  }
  const byIP = aggregate(live, "ip");
  return {
    infections: live.length,
    ignored: (Array.isArray(rows) ? rows.length : 0) - live.length,
    vhosts: hosts.size,
    blocked,
    dryrun,
    ips: byIP.length,
    topIP: byIP[0] ? { ip: byIP[0].key, hits: byIP[0].hits } : null,
    scanned: sumScanned(daily, utcDay(startTs), nowSec ? utcDay(nowSec) : ""),
  };
}

// ── days (UTC, the daily counter's unit) ───────────────────────────────────

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function utcDayIndex(sec) {
  return Math.floor(Number(sec) / 86400);
}

export function utcDay(sec) {
  return new Date(utcDayIndex(sec) * 86400000).toISOString().slice(0, 10);
}

function dayLabel(iso) {
  const [, m, d] = iso.split("-");
  return `${MONTHS[Number(m) - 1]} ${d}`;
}

// perDay: one entry per UTC day from the window start to today. scanned is
// the daily counter (null = no bar: not counted that day), infections the
// non-ignored history rows of that day.
export function perDay(rows, daily, startTs, nowSec) {
  const first = utcDayIndex(startTs);
  const last = utcDayIndex(nowSec);
  const scans = new Map();
  for (const d of Array.isArray(daily) ? daily : []) {
    if (d?.day) scans.set(String(d.day), Number(d?.totals?.scanned || 0));
  }
  const inf = new Map();
  for (const r of Array.isArray(rows) ? rows : []) {
    if (isIgnored(r)) continue;
    const k = utcDay(r.ts_unix);
    inf.set(k, (inf.get(k) || 0) + 1);
  }
  const out = [];
  for (let i = first; i <= last; i++) {
    const iso = utcDay(i * 86400);
    out.push({ day: iso, label: dayLabel(iso), scanned: scans.has(iso) ? scans.get(iso) : null, infections: inf.get(iso) || 0 });
  }
  return out;
}

// ── time formatting ────────────────────────────────────────────────────────

export function fmtWhen(sec) {
  const d = new Date(Number(sec) * 1000);
  if (!Number(sec) || Number.isNaN(d.getTime())) return "-";
  const iso = d.toISOString();
  return `${dayLabel(iso.slice(0, 10))} ${iso.slice(11, 16)}`;
}

export function relTime(sec, nowSec) {
  const diff = Math.max(0, Number(nowSec) - Number(sec));
  if (!Number(sec)) return "";
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  if (diff < 2 * 86400) return "yesterday";
  return `${Math.floor(diff / 86400)} d ago`;
}

export function fmtInt(n) {
  const v = Math.round(Number(n) || 0);
  return v.toString().replace(/\B(?=(\d{3})+(?!\d))/g, " ");
}

// ── CSV export ─────────────────────────────────────────────────────────────

// csvCell quotes per RFC 4180 and defuses spreadsheet formulas: a cell that
// starts with = + - @ (or a tab / CR, which some spreadsheets strip first)
// gets a leading quote, so an attacker-chosen filename or URI is never
// evaluated when the export is opened.
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  if (/[",\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

const CSV_COLUMNS = [
  ["time_utc", (r) => (Number(r?.ts_unix) ? new Date(Number(r.ts_unix) * 1000).toISOString() : "")],
  ["vhost", (r) => r?.host],
  ["endpoint", (r) => r?.payload?.uri],
  ["source_ip", (r) => r?.ip],
  ["country", (r) => r?.country],
  ["asn", (r) => (r?.asn ? `AS${String(r.asn).replace(/^AS/i, "")}` : "")],
  ["asn_name", (r) => r?.asn_name],
  ["file", (r) => r?.payload?.filename],
  ["signature", signatureOf],
  ["outcome", (r) => outcomeOf(r).label],
  ["mode", (r) => r?.payload?.mode || "async"],
  ["ignored_by", (r) => r?.payload?.ignored_by],
  ["waf", (r) => (r?.payload?.waf ? wafText(r) : "")],
];

// buildCSV: one header line + one line per row, CRLF-separated. The evidence
// column is added only for an admin (scoped rows do not carry it anyway).
export function buildCSV(rows, { includeEvidence = false } = {}) {
  const cols = includeEvidence ? [...CSV_COLUMNS, ["evidence", (r) => r?.payload?.evidence]] : CSV_COLUMNS;
  const lines = [cols.map(([h]) => csvCell(h)).join(",")];
  for (const r of Array.isArray(rows) ? rows : []) {
    lines.push(cols.map(([, get]) => csvCell(get(r))).join(","));
  }
  return lines.join("\r\n") + "\r\n";
}
