// The pure half of the Reject groups page (/cfm-admin/webdetector/groups/):
// what the page reads from the two admin-only endpoints
//
//   GET /api/v1/challenge/groups[?limit=N]   every live group + the rules
//   GET /api/v1/challenge/group?id=<id>      one group with its members
//
// and how it is shown. Display only: a group is a population (ChallengeV2
// rejects under one key, internal/webdetector/challenge_groups.go), never one
// client, and nothing is decided from it. Every string here came from a
// client (hosts, paths, UA-ish values): the page writes them with
// textContent, never as HTML.

export const DEFAULT_LIMIT = 200;

// The order the drilldown lists a group's sets in; a set the daemon adds
// later is shown after these, by name.
export const SET_ORDER = ["host", "path", "cc", "asn", "tz", "dm", "ua", "lang", "voices", "h2fp", "ja4", "ja4n", "tcpfp"];

export const SET_LABELS = {
  host: "Host", path: "Path family", cc: "Country", asn: "ASN", tz: "Time zone",
  dm: "Device memory", ua: "User agent", lang: "Language", voices: "Voices",
  h2fp: "HTTP/2 fingerprint", ja4: "JA4", ja4n: "JA4 (no resumption)",
  tcpfp: "SYN (tcpfp)",
};

// stackParts turns a group's stack (its rejects' relay / SYN mismatch
// shares, display only) into labelled parts; [] when the daemon sent none
// (no reject carried tls_rtt or tcpfp). A share over 0 rejects is "-", never
// a 0 %.
export function stackParts(stack) {
  if (!stack || typeof stack !== "object") return [];
  const share = (s) => {
    const n = num(s && s.n);
    return n > 0 ? fmtPct(s.pct) + " of " + fmtInt(n) : "-";
  };
  const out = [
    { k: "Relay", v: share(stack.relay), title: "tls_rtt: the TLS round trip at least twice the TCP one and far above it (a relay holds the TCP leg)" },
    { k: "SYN mismatch", v: share(stack.syn_mis), title: "the UA's OS against the SYN's family (tcpfp): a Windows UA from a Linux stack" },
    { k: "Both", v: share(stack.relay_and_syn_mis), title: "relay and SYN mismatch on the same reject (through a relay the SYN is the relay's own, so this follows Relay closely)" },
  ];
  if (num(stack.relay_unk) > 0) out.push({ k: "No TCP figure", v: fmtInt(stack.relay_unk), title: "rejects whose tls_rtt carried no TCP round trip" });
  return out;
}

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

// The daemon sends whole percentages already; this only clamps and labels.
export function fmtPct(p) {
  const v = Math.max(0, Math.min(100, Math.round(num(p))));
  return v + "%";
}

export function groupsPath(limit) {
  const n = Math.floor(num(limit));
  return "/v1/challenge/groups" + (n > 0 ? "?limit=" + n : "");
}

export function groupPath(id) {
  return "/v1/challenge/group?id=" + encodeURIComponent(str(id));
}

// A grain under which a reject is a refusal: every grain but "unsolicited"
// (a solve no challenge covered: withheld, never refused) and "-" (none
// recorded). A farm that got through under a refusing grain is the case to
// look at.
export function isRefusingGrain(g) {
  const s = str(g).trim();
  return s !== "" && s !== "-" && s !== "unsolicited";
}

// countRows turns a {name: n} map into rows, most first, then by name.
export function countRows(m) {
  if (!m || typeof m !== "object") return [];
  return Object.keys(m)
    .map((k) => ({ v: k, n: num(m[k]) }))
    .filter((r) => r.n > 0)
    .sort((a, b) => b.n - a.n || (a.v < b.v ? -1 : a.v > b.v ? 1 : 0));
}

export function refusingGrains(side) {
  return countRows(side && side.by_grain).filter((r) => isRefusingGrain(r.v));
}

// The farm-through count stands out when any of it came through a refusing
// grain.
export function farmStandsOut(group) {
  const side = group && group.solvers_farm_through;
  return num(side && side.clients) > 0 && refusingGrains(side).length > 0;
}

function lastMs(g) {
  const t = Date.parse(str(g && g.last_seen));
  return Number.isFinite(t) ? t : 0;
}

// sortGroups: most rejects first, then most clients, newest, then by id (a
// stable order across refreshes).
export function sortGroups(groups) {
  if (!Array.isArray(groups)) return [];
  return groups.filter((g) => g && typeof g === "object").slice().sort((a, b) =>
    num(b.rejects) - num(a.rejects) ||
    num(b.clients) - num(a.clients) ||
    lastMs(b) - lastMs(a) ||
    (str(a.id) < str(b.id) ? -1 : str(a.id) > str(b.id) ? 1 : 0));
}

export function relTime(iso, nowMs) {
  const t = Date.parse(str(iso));
  if (!Number.isFinite(t) || t <= 0) return "-";
  const diff = Math.max(0, Math.floor((num(nowMs) - t) / 1000));
  if (diff < 60) return "just now";
  if (diff < 3600) return Math.floor(diff / 60) + " min ago";
  if (diff < 86400) return Math.floor(diff / 3600) + " h ago";
  if (diff < 2 * 86400) return "yesterday";
  return Math.floor(diff / 86400) + " d ago";
}

// UTC, "YYYY-MM-DD HH:MM", for a title.
export function fmtWhen(iso) {
  const t = Date.parse(str(iso));
  if (!Number.isFinite(t) || t <= 0) return "-";
  const s = new Date(t).toISOString();
  return s.slice(0, 10) + " " + s.slice(11, 16) + " UTC";
}

export function deviceLabel(d) {
  const s = str(d);
  return s === "m" ? "mobile" : s === "d" ? "desktop" : (s || "-");
}

// signatureParts: the compact key, field by field (the tls_fp is shown on
// its own line).
export function signatureParts(sig) {
  const s = sig && typeof sig === "object" ? sig : {};
  const or = (v) => str(v) || "-";
  return [
    { k: "tells", v: or(s.tells) },
    { k: "device", v: deviceLabel(s.device) },
    { k: "scr", v: or(s.scr) },
    { k: "fnt", v: or(s.fnt) },
    { k: "cvh", v: or(s.cvh) },
    { k: "tz", v: or(s.tz_region) },
  ];
}

export function signatureText(sig) {
  return signatureParts(sig).map((p) => p.v).join(" · ");
}

// topText: "value (37%)", or "-" when the group has none.
export function topText(top, pct) {
  const v = str(top && top.v);
  if (!v) return "-";
  return v + " (" + fmtPct(pct) + ")";
}

// setSections: a group's sets in SET_ORDER (then any other, by name), each
// value with its share of the set's listed counts.
export function setSections(sets) {
  if (!sets || typeof sets !== "object") return [];
  const names = Object.keys(sets);
  const known = SET_ORDER.filter((n) => names.includes(n));
  const rest = names.filter((n) => !SET_ORDER.includes(n)).sort();
  return known.concat(rest).map((name) => {
    const vals = (Array.isArray(sets[name]) ? sets[name] : [])
      .filter((r) => r && typeof r === "object")
      .map((r) => ({ v: str(r.v), n: num(r.n) }));
    const max = vals.reduce((m, r) => Math.max(m, r.n), 0);
    return {
      name,
      label: SET_LABELS[name] || name,
      values: vals.map((r) => ({ ...r, pct: max > 0 ? Math.round((r.n * 100) / max) : 0 })),
    };
  });
}

// hourBars: the 24 UTC buckets, each with its height as a share of the
// busiest hour.
export function hourBars(hours) {
  const src = Array.isArray(hours) ? hours : [];
  const vals = Array.from({ length: 24 }, (_, i) => Math.max(0, num(src[i])));
  const max = Math.max(0, ...vals);
  return vals.map((n, h) => ({ h, n, pct: max > 0 ? Math.round((n * 100) / max) : 0 }));
}

// solverSide: one side of the solver column, ready to show.
export function solverSide(side) {
  const s = side && typeof side === "object" ? side : {};
  return {
    clients: num(s.clients),
    grains: countRows(s.by_grain).map((r) => ({ ...r, refusing: isRefusingGrain(r.v) })),
    rescued: countRows(s.rescued),
    cc: (Array.isArray(s.cc) ? s.cc : []).filter((r) => r && typeof r === "object").map((r) => ({ v: str(r.v), n: num(r.n) })),
  };
}

export function rulesLine(rules) {
  const r = rules && typeof rules === "object" ? rules : {};
  const parts = [];
  if (r.key) parts.push("key " + str(r.key));
  if (r.min_rejects != null || r.min_nets != null) {
    parts.push("bar " + fmtInt(r.min_rejects) + " rejects from " + fmtInt(r.min_nets) + " nets");
  }
  if (r.ttl) parts.push("TTL " + str(r.ttl));
  return parts.join(" · ");
}

export function membersText(members) {
  return (Array.isArray(members) ? members : []).map(str).filter(Boolean).join("\n");
}

export function errorText(err) {
  if (!err) return "request failed";
  const d = err.data;
  if (d && typeof d === "object" && d.error) return str(d.error);
  return str(err.message) || "request failed";
}
