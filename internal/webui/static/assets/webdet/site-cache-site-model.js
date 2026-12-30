// Site Cache, one site: what the cache does for it, what it could do, and what stands in the way. Pure and DOM-free:
// feature-site-cache-site.js loads, this words. The numbers are the daemon's: GET v1/site-cache/history?host= (what was
// given, by the hour, and `causes`) and v1/site-cache/candidates?host= (what could be, for a site without the page cache).

import {
  SITE_STATES, bytesText, candidateView, canonHost, durationText, historyView, hoursText, isOptOut, isWildcard, microSeconds, trialView, whyText,
} from "./site-cache-model.js";

const num = (v) => Number(v || 0);
const share = (n, all) => (all > 0 ? (100 * n) / all : null);

// pctText: "72 %", "0.3 %" below one, "0 %" only for none; "-" of nothing.
export function pctText(n, all) {
  const p = share(num(n), num(all));
  if (p == null) return "-";
  if (p > 0 && p < 1) return p < 0.1 ? "under 0.1 %" : `${p.toFixed(1)} %`;
  return `${p > 99 && p < 100 ? 99 : Math.round(p)} %`;
}

export const countText = (n) => num(n).toLocaleString("en-US");

// ── Finding a site ───────────────────────────────────────────────────────────

// What is typed need not be spelled as the name is: "enautilia" finds e-nautilia.gr.
const loose = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");

const TAGS = Object.freeze({
  on: ["page cache on", "ok", 0], trial: ["on trial", "info", 1], static: ["static files only", "", 2],
  gain: ["could gain", "warn", 3], none: ["", "", 4], off: ["opted out", "", 4],
});

// knownSites: every site this page has heard of, once. www.x is x, unless www.x has the policy or is all the caller may ask for.
export function knownSites({ entries = [], history = [], gain = [], vhosts = [], inScope = () => true } = {}) {
  const out = new Map();
  const has = new Set((entries || []).map((e) => canonHost(e && e.host)));
  const add = (raw, kind) => {
    let h = canonHost(raw);
    if (!h) return;
    if (h.startsWith("www.") && !has.has(h) && inScope(h.slice(4))) h = h.slice(4);
    if (!out.has(h)) out.set(h, { host: h, kind });
  };
  for (const e of entries || []) add(e && e.host, entryKind(e));
  for (const r of gain || []) add(r && r.host, r && r.trial ? "trial" : "gain");
  for (const r of history || []) add(r && r.host, "none");
  for (const h of vhosts || []) add(h, "none");
  return [...out.values()].map((s) => ({ ...s, tag: TAGS[s.kind][0], tone: TAGS[s.kind][1] }));
}

function entryKind(e) {
  if (e && e.micro && e.micro.enabled) return "on";
  if (e && e.trial_since) return "trial";
  return isOptOut(e) ? "off" : "static";
}

// pickSites: the ones that match, the best first: the very name, then those that begin so, then those with the cache on.
export function pickSites(query, sites, limit = 12) {
  const q = loose(query);
  const typed = canonHost(query).replace(/^www\./, "");
  const rank = (s) => {
    const l = loose(s.host);
    if (s.host === typed) return 0;
    return l.startsWith(q) ? 1 : 2;
  };
  return (sites || []).filter((s) => !q || loose(s.host).includes(q))
    .map((s) => ({ s, r: rank(s) }))
    .sort((a, b) => a.r - b.r || TAGS[a.s.kind][2] - TAGS[b.s.kind][2] || a.s.host.localeCompare(b.s.host))
    .slice(0, limit).map((x) => x.s);
}

// ── The report ───────────────────────────────────────────────────────────────

const STATE = Object.freeze({
  on: ["page cache on", "ok"], trial: ["on trial", "info"], static: ["static files only", "info"], off: ["opted out", ""],
  none: ["no policy", ""], unreadable: ["policy not readable", "warn"], unloaded: ["policy not loaded", ""],
});

// siteReport: everything the card shows. `history` and `gain` are the two answers for this host, `entries` and
// `unloadable` the list's, `switches` nodeSwitches', `scoped`: the caller sees only policies of its own. A number that was not reported is "-", never 0.
export function siteReport(host, { history = null, gain = null, entries = [], unloadable = [], switches = null, scoped = false } = {}, nowMs = Date.now()) {
  const policy = canonHost((history && history.policy) || "");
  const entry = (entries || []).find((e) => canonHost(e && e.host) === policy) || null;
  const frozen = Boolean(policy) && !entry && (unloadable || []).some((h) => canonHost(h) === policy);
  const kind = frozen ? "unreadable" : entry ? entryKind(entry) : policy ? "unloaded" : "none"; // (named by the daemon, and not on the page's list yet)
  const row = ((history && history.rows) || [])[0] || null;
  const advice = ((history && history.sites) || [])[0] || null;
  const noSite = Boolean(gain && gain.no_site);
  const cand = ["on", "off", "unloaded"].includes(kind) ? null : ((gain && gain.rows) || []).find((r) => !r.trial || r.host === policy) || null;
  const trial = kind === "trial" && cand && cand.trial ? trialView(cand, nowMs) : null;
  const last = gain && num(gain.hours) ? `the last ${num(gain.hours)} h` : "the last day";
  const wild = isWildcard(policy) && policy !== canonHost(host);
  const [pill, tone] = kind === "on" && advice ? SITE_STATES[advice.state] || STATE.on : STATE[kind];
  return {
    host, policy, kind, entry, pill, tone, noSite,
    coveredText: !wild ? "The numbers are of both names." : cand ? "What was given is of all it covers; what could be is of this site alone." : "The numbers are of all it covers.",
    covered: policy && policy !== canonHost(host) ? policy : "",
    policyText: policyText(kind, entry, scoped),
    say: sayText(kind, advice, cand, trial, { sure: Boolean(gain) && !scoped, last, wild, noSite }),
    stepped: kind === "on" && Boolean(advice && advice.step),
    step: kind === "on" && advice ? { ...advice, updated: String(advice.policy_updated_at || ""), step: String(advice.step || "") } : null,
    warn: warnText(kind, switches),
    tiles: tiles(kind, row, entry, cand, trial, last),
    who: row ? whoRows(row) : [],
    windowed: Boolean(row) || kind === "on" || kind === "static" || kind === "off", // the choice of hours changes something
    could: cand && !cand.trial ? candidateView(cand) : null,
    trial,
    causes: trial ? trialCauses(cand.trial, trial.judged) : causeRows(advice),
    causesOf: trial ? { pages: trial.judged, copies: num(cand.trial.copies) + num(cand.trial.bots_copies), text: "people and bots, since the trial began" }
      : advice ? { pages: num(advice.pages), copies: num(advice.copies), text: `opened by people, over the last ${num(advice.hours)} h and only since the policy last changed` } : null,
  };
}

function policyText(kind, entry, scoped) {
  if (kind === "none" && scoped) return "You have no policy for it. One of the server operator, not shown here, may cover it.";
  if (kind === "none") return "No policy covers it: nothing of it is cached.";
  if (kind === "unreadable") return "This version cannot read its policy: nothing of it is cached.";
  if (kind === "unloaded") return "Its policy is not on this page's list yet.";
  if (kind === "off") return "Opted out: nothing of it is cached, and nothing is counted for it.";
  const mi = entry.micro || {};
  const parts = [];
  if (kind === "on") {
    parts.push(`pages: a copy lives ${durationText(microSeconds(mi.ttl))}` + (mi.stale ? `, the old one ${durationText(microSeconds(mi.stale))} more` : ""));
    parts.push(entry.auto_purge ? `emptied when the owner saves${entry.auto_purge === "orders" ? " or an order comes in" : ""}` : "no auto-purge");
  } else {
    parts.push(kind === "trial" ? "pages: judged, none stored" : "pages: not cached");
  }
  parts.push(`static files: ${entry.static && entry.static.enabled ? "cached" : "not cached"}`);
  const text = parts.join(" · ");
  return `${text[0].toUpperCase()}${text.slice(1)}.`;
}

// sure: the daemon was asked for the site's pages; last: how far back it knows them.
function sayText(kind, advice, cand, trial, { sure, last, wild, noSite }) {
  if (kind === "on") return advice ? String(advice.say || "") || "Nothing to do." : "";
  if (kind === "off") return "To see what the page cache would do for it, start a trial: it stores nothing.";
  if (trial) {
    if (!trial.people) return "No page of people judged yet: look again when the site had visitors.";
    return `${trial.copyPct} % of the pages people asked for would have been a copy${trial.enough ? "" : ", of too few pages to tell much yet"}.` +
      (trial.freedPct != null ? ` Up to ${trial.freedPct} % if the site stopped giving everyone a session, or a cookie it can do without.` : "");
  }
  if (noSite && kind === "none") return "This is no site's name: the edge never caches a panel's, a mail service's or an address.";
  if (kind === "unreadable" || kind === "unloaded") return "";
  if (cand && num(cand.people) + num(cand.bots) > 0) {
    return "The most it could give, with copies up to 1 h old. The log does not say which cookies a visitor has: a trial gives the real number, and stores nothing." +
      (wild ? " For one, give the site a policy of its own first." : "");
  }
  return sure ? `No numbers of its pages here over ${last}.` : "";
}

function warnText(kind, sw) {
  if (!sw || kind === "none" || kind === "off" || kind === "unreadable") return "";
  if (!sw.siteCache) return "The Site Cache is switched off on this node (SITE_CACHE = 0): nothing is cached or judged now.";
  if (!sw.microEnforce && kind !== "static") return "The page cache is switched off on this node (MICRO_CACHE_ENFORCE = 0): no page is stored or judged now.";
  return "";
}

function tiles(kind, row, entry, cand, trial, last) {
  const out = [];
  const pages = (row && row.pages) || {};
  const st = (row && row.static) || {};
  const v = row ? historyView(row) : null;
  const counted = Boolean(v && v.peopleAll + v.botAll);
  const pageTier = kind === "on" || (counted && !cand); // (what it gave before it was turned off is in the table and the chart)
  if (pageTier) {
    const asked = v ? v.peopleAll - num(pages.people && pages.people.parts) : 0;
    out.push({ key: "pct", label: "People served a copy", value: v ? pctText(v.peopleCopies, asked) : "-", sub: v ? `${countText(v.peopleCopies)} of ${countText(asked)} pages` : "no page counted",
      title: "Whole pages: what a script fetches, API and admin paths are left out" });
  } else if (trial) {
    out.push({ key: "pct", label: "Would have been a copy", value: trial.people ? `${trial.copyPct} %` : "-", sub: `of ${countText(trial.people)} pages of people` });
  } else if (cand) {
    const c = candidateView(cand);
    out.push({ key: "pct", label: "Could be copies", value: c.couldPct == null ? "-" : `up to ${c.couldPct} %`, sub: `of ${countText(c.people)} pages of people, ${countText(c.bots)} of bots` });
  }
  if (!pageTier && cand) {
    const t = trial ? cand.trial : cand;
    const to = trial ? "" : "up to ";
    const some = trial ? trial.judged > 0 : num(cand.people) + num(cand.bots) > 0;
    const none = trial ? "no page judged yet" : "no page counted";
    const lead = trial ? "Would have saved" : "Could save";
    out.push({ key: "time", label: `${lead}: site time`, value: some ? `${to}${hoursText(t.saved_seconds)}` : "-", sub: !some ? none : trial ? "since the trial began" : `in ${last}` });
    out.push({ key: "bytes", label: `${lead}: data`, value: !some || t.saved_bytes == null ? "-" : `${to}${bytesText(t.saved_bytes)}`, sub: !some ? none : t.saved_bytes == null ? "not all measured yet" : "of pages, people and bots" });
    out.push({ key: "takes", label: "A page takes the site", value: num(cand.people) + num(cand.bots) ? seconds(num(cand.avg_ms) / 1000) : "-", sub: "on average" });
  }
  if (v) {
    const withPages = pageTier || counted;
    const both = withPages && v.staticCopies > 0;
    const parts = (p, s) => (both ? `pages ${p}, static files ${s}` : withPages ? "pages" : "static files");
    const saved = (x) => (x.saved_seconds == null ? "-" : hoursText(x.saved_seconds));
    out.push({ key: "savedTime", label: "Site time saved", value: v.seconds == null ? "-" : hoursText(v.seconds), sub: parts(saved(pages), saved(st)), title: "The copies times what a fetch of the same site took" });
    out.push({ key: "savedBytes", label: "Given from copies", value: bytesText(v.bytes), sub: parts(bytesText(pages.bytes), bytesText(st.bytes)) });
    if (pageTier) {
      const n = num(pages.fetch_n);
      out.push({ key: "takes", label: "A page takes the site", value: n ? seconds(num(pages.fetch_ms) / n / 1000) : "-", sub: "each copy saves this" });
      if (entry && entry.auto_purge) out.push({ key: "purges", label: "Emptied by saves", value: countText(v.purges), sub: v.purges === 1 ? "time" : "times" });
    }
  }
  return out;
}

const seconds = (s) => (s >= 0.1 ? `${s.toFixed(1)} s` : `${Math.round(s * 1000)} ms`);

// whoRows: the hits and misses of people's pages, bots' pages and static files. Old copies are apart, and hits too. Whole
// pages only (`parts` are what scripts fetch), as in the tile and the chart: one share, not three.
function whoRows(row) {
  const sum = (a, b) => ({ copy: num(a.copy) + num(b.copy), old: num(a.old) + num(b.old), fetched: num(a.fetched) + num(b.fetched), passed: num(a.passed) + num(b.passed) - num(a.parts) - num(b.parts) });
  const pages = row.pages || {};
  const st = row.static || {};
  return [["Pages, people", sum(pages.people || {}, {})], ["Pages, bots", sum(pages.bots || {}, {})], ["Static files", sum(st.people || {}, st.bots || {})]]
    .map(([name, c]) => ({ name, ...c, all: c.copy + c.old + c.fetched + c.passed, pct: pctText(c.copy + c.old, c.copy + c.old + c.fetched + c.passed) }))
    .filter((r) => r.all > 0);
}

// ── What stands in the way ───────────────────────────────────────────────────

const CAUSE = Object.freeze({ anew: "No copy yet, or it had ended", cookies: "Several cookies", "vary-user-agent": "The site says: another page for each browser (Vary)", "vary-cookie": "The site says: another page for each cookie (Vary)" });

// causeName: "cookie x", or the reason in words.
function causeName(why, cookie) {
  if (cookie) return `Cookie ${cookie}`;
  const w = CAUSE[why] || whyText(why);
  return w[0].toUpperCase() + w.slice(1);
}

const HOW = Object.freeze({ set: " (the page set it)", auth: " (the visitor sent it)", strict: " (the visitor sent it)" });

// causeRows: the daemon's causes with their share of all the pages. The words are its own.
function causeRows(advice) {
  const all = num(advice && advice.pages);
  const list = (advice && advice.causes) || [];
  const twice = (c) => c.cookie && list.filter((x) => x.cookie === c.cookie).length > 1; // sent by some, set by some pages
  return list.map((c) => ({
    key: `${c.why} ${c.cookie || ""} ${c.how || ""} ${c.step || ""}`, name: causeName(String(c.why), String(c.cookie || "")) + ((twice(c) && HOW[c.how]) || ""), cookie: String(c.cookie || ""), pages: num(c.pages),
    width: share(num(c.pages), all) || 0, pct: pctText(c.pages, all), say: String(c.say || ""), step: String(c.step || ""), ignore: String(c.ignore || ""), list: String(c.list || ""),
    blame: c.why !== "anew",
  }));
}

const TRIAL_SAY = Object.freeze({
  "self-ip": "The server asked for its own pages: a cron job, a warm-up, a check. No visitor's.",
  waf: "The WAF had something to say about the request, so its answer is not kept. As it should be.",
  path: "Not a page a visitor opens.", fragment: "Not a page a visitor opens.", range: "Not a whole page.",
  "vary-user-agent": "So a copy is good for few. Often a line of its .htaccess does it (Header append Vary User-Agent), or a plugin for mobile pages.",
});

// trialCauses: the same of a trial: the cookies by name, then the reasons that are no cookie's.
function trialCauses(t, all) {
  const out = [];
  const why = Object.entries(t.why || {}).map(([w, n]) => [w, num(n)]);
  const ofCookie = (w) => ["auth", "strict", "uncacheable/setcookie"].includes(w);
  const sum = (list) => list.reduce((a, [, n]) => a + n, 0);
  const add = (key, name, pages, say, cookie = "") => {
    if (pages > 0) out.push({ key, name, cookie, pages, width: share(pages, all) || 0, pct: pctText(pages, all), say, step: "", ignore: "", blame: key !== "first" });
  };
  const view = trialView({ trial: t }, 0, Infinity);
  for (const c of view.cookies) add(`${c.what} ${c.cookie}`, causeName("", c.cookie), c.pages, `${c.what[0].toUpperCase()}${c.what.slice(1)}. ${c.advice}`.trim(), c.cookie);
  // what is left, so that all of them and the copies are all the pages
  add("cookies", causeName("cookies", ""), sum(why.filter(([w]) => ofCookie(w))) - view.cookies.reduce((a, c) => a + c.pages, 0), "More cookies than are named here.");
  add("first", "The first request of a page", all - num(t.copies) - num(t.bots_copies) - sum(why), "It would have been stored: every copy begins with one of these.");
  for (const [w, n] of why) {
    if (!ofCookie(w)) add(w, causeName(w, ""), n, TRIAL_SAY[w] || (w.startsWith("vary-") || w.startsWith("uncacheable/") ? "Look at the headers the site sends." : ""));
  }
  return out.sort((a, b) => b.pages - a.pages || a.key.localeCompare(b.key));
}

// ── By the hour ──────────────────────────────────────────────────────────────

export const CHART_OF = Object.freeze([["people", "pages, people"], ["bots", "pages, bots"], ["bytes", "data from copies"]]);

const SERIES = Object.freeze({
  pages: [["copy", "from a copy"], ["fetched", "fetched from the site"], ["passed", "cache not asked"]],
  bytes: [["copy", "pages"], ["static", "static files"]],
});

// chartView: the bars of a site's points, each in parts from the bottom up, and the round number the axis ends at.
export function chartView(points, of, hours) {
  const daily = num(hours) > 48;
  const series = (of === "bytes" ? SERIES.bytes : SERIES.pages).map(([key, text]) => ({ key, text }));
  const values = (p) => {
    if (of === "bytes") return [num(p.bytes) - num(p.static_bytes), num(p.static_bytes)];
    const bots = [num(p.bots_copies), num(p.bots_fetched), num(p.bots_passed) - num(p.bots_parts)];
    return of === "bots" ? bots : [num(p.copies) - bots[0], num(p.fetched) - bots[1], num(p.passed) - num(p.parts) - bots[2]];
  };
  const show = of === "bytes" ? bytesText : countText;
  const rows = (points || []).map((p) => ({ at: num(p.at), v: values(p), purges: num(p.purges) }));
  const top = niceTop(Math.max(0, ...rows.map((r) => r.v.reduce((a, b) => a + b, 0))));
  const every = Math.max(1, Math.ceil(rows.length / 6));
  return {
    series, empty: !rows.some((r) => r.v.some((n) => n > 0)), topText: show(top), midText: show(top / 2),
    bars: rows.map((r, i) => {
      const all = r.v.reduce((a, b) => a + b, 0);
      return {
        at: r.at, when: whenText(r.at, daily), tick: (rows.length - 1 - i) % every === 0 ? tickText(r.at, daily) : "", all: show(all), purges: r.purges,
        pct: of === "bytes" ? "" : pctText(r.v[0], all), values: r.v.map(show),
        parts: series.map((s, j) => ({ key: s.key, height: top ? (100 * r.v[j]) / top : 0 })).filter((x) => x.height > 0),
      };
    }),
  };
}

// niceTop: 1, 2, 2.5 or 5 times a power of ten, at least v. 0 for 0.
export function niceTop(v) {
  if (!(v > 0)) return 0;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 2.5, 5, 10].map((m) => m * p).find((x) => x >= v) || v;
}

// Hours are the reader's clock; a day is a UTC day, as the daemon counts it.
const two = (n) => String(n).padStart(2, "0");
function tickText(at, daily) {
  const d = new Date(at * 1000);
  return daily ? `${d.getUTCDate()}/${d.getUTCMonth() + 1}` : `${two(d.getHours())}:00`;
}
function whenText(at, daily) {
  const d = new Date(at * 1000);
  if (daily) return `${d.getUTCDate()}/${d.getUTCMonth() + 1} (UTC day)`;
  const to = new Date((at + 3600) * 1000);
  return `${d.getDate()}/${d.getMonth() + 1} ${two(d.getHours())}:${two(d.getMinutes())}–${two(to.getHours())}:${two(to.getMinutes())}`;
}

// siteActions: what the card's buttons may do.
export function siteActions(report, { inScope = true } = {}) {
  const wild = isWildcard(report.host);
  return {
    edit: Boolean(report.entry),
    create: (report.kind === "none" || isWildcard(report.covered)) && !report.noSite && !wild && inScope,
    trial: !report.noSite && ["none", "static", "off"].includes(report.kind) && !isWildcard(report.covered) && !wild && inScope,
    turnOn: report.kind === "trial", endTrial: report.kind === "trial",
    purge: report.kind === "on" || report.kind === "static",
  };
}
