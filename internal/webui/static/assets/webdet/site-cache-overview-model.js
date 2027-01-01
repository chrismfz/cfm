// Site Cache, the front of the page: one list with a row and a step for each site, and the settings of one site in plain
// words. Pure and DOM-free. "Files" is the static tier, "Pages" the micro one. What a site gains and what could be done is
// the daemon's to say (GET v1/site-cache/history `sites`); this shortens it, and never proposes another step.

import { PRESETS, SITE_STATES, candidateView, canonHost, coveringWildcard, durationText, hostError, hoursText, isWildcard, microSeconds, presetName, trialView, twinHost } from "./site-cache-model.js";
import { countText, knownSites, pctText } from "./site-cache-site-model.js";

const num = (v) => Number(v || 0);
const DAY = 86400000;

// ── May the pages be turned on ───────────────────────────────────────────────

// pagesAllowed: site_cache.go siteCacheScopedPages, for the button; the daemon decides. An admin may at any time, the
// others after a trial of a day, or where it was on before.
export function pagesAllowed(entry, { scoped = false } = {}, nowMs = Date.now()) {
  if (!scoped) return true;
  if (!entry) return false;
  if ((entry.micro && entry.micro.enabled) || entry.pages_tried) return true;
  return trialDone(entry, nowMs);
}

// trialDone: a trial that has run for a day.
export function trialDone(entry, nowMs = Date.now()) {
  const since = Date.parse((entry && entry.trial_since) || "");
  return !Number.isNaN(since) && nowMs - since >= DAY;
}

// pagesOnPatch: the pages on. A site that had them on gets the times it had, another the preset "normal".
export function pagesOnPatch(host, entry) {
  const mi = (entry && entry.micro) || {};
  return mi.recipe && mi.ttl ? { host, micro: { enabled: true } } : { host, preset: "normal" };
}

export function filesPatch(host, on, entry) {
  const recipe = (entry && entry.static && entry.static.recipe) || "static_lean";
  return { host, static: on ? { enabled: true, recipe } : { enabled: false } };
}

// ── How fresh ────────────────────────────────────────────────────────────────

export const FRESH = Object.freeze([
  { key: "safe", name: "Fresh", text: "1 minute" },
  { key: "normal", name: "Normal", text: "5 minutes" },
  { key: "long", name: "Long", text: "1 hour" },
]);

// freshOf: which of them an entry's times are; "" for times of its own.
export function freshOf(entry) {
  const mi = (entry && entry.micro) || {};
  return FRESH.map((f) => f.key).find((k) => presetName({ ttl: mi.ttl, stale: mi.stale, autoPurge: PRESETS[k].autoPurge }) === k) || "";
}

// freshPatch: only the times; and "empty it when I save" with the first lifetime a person would notice, where nothing emptied it.
export function freshPatch(entry, key) {
  const p = PRESETS[key];
  const out = { host: entry.host, micro: { ttl: p.ttl, stale: p.stale } };
  const mi = entry.micro || {};
  if (p.autoPurge && !entry.auto_purge && microSeconds(mi.ttl) <= 60 && !isWildcard(entry.host)) out.auto_purge = p.autoPurge;
  return out;
}

export function timesText(entry) {
  const mi = (entry && entry.micro) || {};
  return `${durationText(microSeconds(mi.ttl))}${mi.stale ? `, then the old copy for up to ${durationText(microSeconds(mi.stale))} while a new one is fetched` : ""}`;
}

// ── The list ─────────────────────────────────────────────────────────────────

const SLOW_MS = 3000; // a page that takes the site this long is its own problem
const SLOW_PAGES = 50;
// Over a day. An hour (operator, 2027-01-01): with 10 minutes 143 sites of the fleet were listed, with an hour 13.
const WORTH = Object.freeze({ people: 200, could: 20, seconds: 3600 });

const GOOD = "Works well";

// overviewRows: every site known here, those with something to do first. history, gain: null while not loaded, which a
// row must not tell as "no numbers".
export function overviewRows({ entries = [], history = null, advice = null, gain = null, gainHours = 24, vhosts = [], unloadable = [], inScope = () => true, scoped = false } = {}, nowMs = Date.now()) {
  const byHost = (list) => new Map((list || []).filter((r) => r && r.host).map((r) => [canonHost(r.host), r]));
  const [e, h, a, g] = [byHost(entries), byHost(history), byHost(advice), byHost(gain)];
  const bare = (m, host) => m.get(host) || m.get(`www.${host}`);
  const frozen = new Set((unloadable || []).map(canonHost));
  return knownSites({ entries, history, gain, vhosts: vhosts || [], inScope })
    .filter((s) => e.has(s.host) || (!hostError(s.host) && !e.has(`www.${s.host}`))) // (x goes by the policy of www.x)
    .map((s) => overviewRow(s, {
      entry: e.get(s.host) || null, hist: h.get(s.host), advice: a.get(s.host), gain: g.get(s.host) || bare(g, s.host), scoped,
      frozen: !e.has(s.host) && (frozen.has(s.host) || frozen.has(twinHost(s.host))), cover: e.has(s.host) ? null : e.get(coveringWildcard(s.host, entries)) || null, gainHours, historyLoaded: Boolean(history), gainLoaded: Boolean(gain),
    }, nowMs))
    .sort((x, y) => Number(y.look) - Number(x.look) || y.weight - x.weight || x.host.localeCompare(y.host));
}

function overviewRow(site, { entry, hist, advice, gain, scoped, cover, frozen, gainHours, historyLoaded, gainLoaded }, nowMs) {
  const micro = Boolean(entry && entry.micro && entry.micro.enabled);
  const files = Boolean(entry && entry.static && entry.static.enabled);
  const out = {
    host: site.host, entry, kind: site.kind, files, pages: micro, trial: site.kind === "trial", wildcard: isWildcard(site.host),
    allowed: pagesAllowed(entry, { scoped }, nowMs), pct: "-", width: 0, tone: "off", say: "", act: "open", button: "Open", main: false,
    look: false, worth: false, on: micro || files, weight: 0, advice: advice || null,
  };
  if (micro) onRow(out, entry, advice, glance(hist), historyLoaded);
  else if (frozen) Object.assign(out, { frozen, say: "This version cannot read its settings: nothing of it is stored" });
  else if (cover) Object.assign(out, { cover: cover.host, files: tierOn(cover, "static"), pages: tierOn(cover, "micro"), say: `By the settings of ${cover.host}` });
  else if (out.trial) trialRow(out, entry, gain, nowMs, gainLoaded);
  else if (gain && !gain.trial) couldRow(out, gain, scoped, gainHours);
  else if (site.kind === "off") out.say = "Turned off: nothing of it is stored";
  else out.say = files ? "Files only" : gainLoaded ? "Not tried yet" : "";
  const p = hist && hist.pages;
  const [ms, n] = p && num(p.fetch_n) ? [num(p.fetch_ms) / num(p.fetch_n), num(p.fetch_n)] : gain ? [num(gain.avg_ms), num(gain.people) + num(gain.bots)] : [0, 0];
  if (ms >= SLOW_MS && n >= SLOW_PAGES) {
    // Next to a step of its own it is a remark: the step stays, with its reason.
    const own = out.look || out.worth || out.trial || out.frozen || out.cover;
    out.slow = `The site itself is slow: ${(ms / 1000).toFixed(1)} s a page. A cache does not fix that`;
    Object.assign(out, own ? { say: `${out.say}${out.say.endsWith("?") ? "" : "."} The site is slow too: ${(ms / 1000).toFixed(1)} s a page` } : { look: true, tone: "bad", say: micro || !gain ? out.slow : `${out.slow}. ${out.say}` });
  }
  if (!out.on && !out.cover && !out.frozen && !out.trial && !out.look && !out.worth && scoped && site.kind !== "off" && !out.wildcard) Object.assign(out, { act: "trial", button: "Try it for a day", main: true });
  return out;
}

const tierOn = (e, k) => Boolean(e && e[k] && e[k].enabled);

function onRow(out, entry, a, seen, loaded) {
  if (seen) Object.assign(out, { pct: seen.pct, width: seen.width, weight: seen.pages });
  if (!a) {
    Object.assign(out, { tone: "ok", say: loaded ? "On. No numbers here yet" : "On" });
    return;
  }
  const step = String(a.step || "");
  out.tone = { good: "ok", some: "ok", little: "warn", off: "warn" }[a.state] || "off";
  out.say = stateText(a, entry);
  if (step && step !== "wait") Object.assign(out, { look: true, tone: "warn", act: "how", button: "See how" });
  if (step === "longer" && a.set) Object.assign(out, { act: "longer", button: longerButton(a.set), main: true });
}

// longerButton: "Keep them 5 min".
export const longerButton = (set) => `Keep them ${durationText(microSeconds(((set && set.micro) || {}).ttl))}`;

function stateText(a, entry) {
  switch (String(a.step || "")) {
    case "longer": return `Copies end after ${durationText(microSeconds(entry && entry.micro && entry.micro.ttl))}, before the next visitor comes`;
    case "purges": return "Every save empties it, before the copies are of use";
    case "session": return "The site opens a session for its visitors";
    case "cookie": case "ignore": return `The cookie ${a.cookie} keeps pages out`;
    case "viewed": return "The \"Recently viewed\" widget keeps pages out";
    case "header": return "The site's own headers forbid a copy";
    case "delete": return "Nobody asked for it here in a week. Did it move?";
    case "wait": return "Changed less than a day ago: look again tomorrow";
    default:
  }
  if (a.state === "good") return GOOD;
  if (a.state === "few") return "Too few visitors to tell";
  if (a.state === "off") return "Switched off on this server";
  if (a.state === "some") return "Gains some, and nothing to do";
  if (a.state === "little") return "Gains little, and nothing to do";
  return (SITE_STATES[a.state] || [String(a.state || "On")])[0];
}

function trialRow(out, entry, gain, nowMs, loaded) {
  const t = gain && gain.trial ? trialView(gain, nowMs) : null;
  const done = trialDone(entry, nowMs);
  Object.assign(out, { tone: "info", act: done ? "result" : "how", button: done ? "See the result" : "Open", main: done, look: done });
  out.weight = t ? t.people : 0;
  if (!loaded) out.say = done ? "Tried for a day" : "On trial";
  else if (!t || !t.people) out.say = done ? "Tried for a day: no page of a visitor was judged" : "On trial: look again when it has run for a day";
  else out.say = `${done ? "Tried" : "On trial, so far"}: ${t.copyPct} of 100 pages would have been a copy`;
}

// hours: how many there are numbers of. Fewer than a day's are not told as a day's.
function couldRow(out, gain, scoped, hours) {
  const c = candidateView(gain);
  out.weight = c.people;
  out.worth = c.people >= WORTH.people && num(c.couldPct) >= WORTH.could && num(gain.saved_seconds) >= WORTH.seconds;
  out.tone = out.worth ? "info" : "off";
  const time = hoursText(gain.saved_seconds);
  const over = num(hours) >= 24 ? "a day" : `in the ${num(hours)} h counted so far`;
  const most = `at most ${c.couldPct} of 100 pages, ${time} ${over}`;
  if (!(c.people + c.bots)) out.say = "Not tried yet";
  else if (out.worth) out.say = `Could gain: ${most}. A trial tells`;
  else if (num(hours) < 24 || num(gain.saved_seconds) >= WORTH.seconds) out.say = c.people ? `Could gain: ${most}` : `Could gain: at most ${time} ${over}, of bots`;
  else out.say = `Pages would gain little${num(gain.saved_seconds) >= 1 ? `: at most ${time} ${over}` : ""}`;
  if (out.files) out.say = `Files only. ${out.say}`;
  if (out.worth || (scoped && !out.files)) Object.assign(out, { act: "trial", button: "Try it for a day", main: out.worth });
}

export const TABS = Object.freeze([["look", "Need a look"], ["on", "On"], ["worth", "Worth a trial"], ["all", "All"]]);

export function overviewCounts(rows) {
  const n = (f) => rows.filter(f).length;
  return { look: n((r) => r.look), on: n((r) => r.on), worth: n((r) => r.worth), all: rows.length, trial: n((r) => r.trial) };
}

export function overviewShown(rows, tab, search = "") {
  const q = String(search).toLowerCase().replace(/[^a-z0-9]/g, "");
  if (q) return rows.filter((r) => r.host.replace(/[^a-z0-9]/g, "").includes(q)); // (a name is looked for among all)
  return tab === "all" ? rows : rows.filter((r) => r[tab]);
}

// workText: what the copies saved, in the site's time.
export function workText(history) {
  const t = { pages: null, files: null };
  for (const r of history || []) {
    for (const [k, tier] of [["pages", r && r.pages], ["files", r && r.static]]) if (tier && tier.saved_seconds != null) t[k] = num(t[k]) + num(tier.saved_seconds);
  }
  const text = (s) => (s == null ? "-" : hoursText(s));
  return { all: text(t.pages == null && t.files == null ? null : num(t.pages) + num(t.files)), sub: `${text(t.files)} files · ${text(t.pages)} pages` };
}

// ── One site, at a glance ────────────────────────────────────────────────────

// glance: where the whole pages that people opened went. null without any. ("passed" has no reasons here: the counts by
// reason are of people and bots together, or of another time.)
export function glance(row) {
  const p = (row && row.pages) || {};
  const people = p.people || {};
  const copies = num(people.copy) + num(people.old);
  const fetched = num(people.fetched);
  const passed = Math.max(0, num(people.passed) - num(people.parts));
  const all = copies + fetched + passed;
  if (!all) return null;
  const parts = [["copy", "from a copy", copies], ["fetched", "fetched from the site", fetched], ["passed", "never stored: a login, a cart, a cookie", passed]]
    .filter(([, , n]) => n > 0).map(([key, text, n]) => ({ key, text, grow: n, pct: pctText(n, all) }));
  const n = num(p.fetch_n);
  return {
    pct: pctText(copies, all), width: (100 * copies) / all, pages: all, all: countText(all), parts, takes: n ? secondsText(num(p.fetch_ms) / n / 1000) : "", work: p.saved_seconds == null ? "" : hoursText(p.saved_seconds),
  };
}

export const secondsText = (s) => (s >= 10 ? `${Math.round(s)} s` : s >= 1 ? `${s.toFixed(1)} s` : `${s.toFixed(2)} s`);

// filesGlance: static files from a copy.
export function filesGlance(row) {
  const st = (row && row.static) || {};
  const sum = (k) => num(st.people && st.people[k]) + num(st.bots && st.bots[k]);
  const copies = sum("copy") + sum("old");
  const all = copies + sum("fetched") + sum("passed");
  return all ? { pct: pctText(copies, all), all: countText(all), work: st.saved_seconds == null ? "" : hoursText(st.saved_seconds) } : null;
}
