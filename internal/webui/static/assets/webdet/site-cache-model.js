// Site Cache — pure, DOM-free client model for the cfm-admin Site Cache page.
//
// Mirrors the daemon's store rules (internal/webdetector/site_cache.go: host
// validation, TTL parsing, recipe vocabularies, cookie-name rules, the set
// merge) and the edge's reading of a micro TTL (cfm-edge's cfm_cache,
// lifetime), so the page validates and previews what the node will
// really do. The daemon stays authoritative: every write is re-validated
// server-side. site-cache-model.test.js pins the recipe lists, the limits and
// the names to their Go source and cfm-edge's cases, so a second copy cannot drift
// (CLAUDE.md §5).
//
// What the settings do at the edge (docs/site-cache-runbook.md §1):
//   * static tier — static assets; follows the origin's Cache-Control /
//     Expires with a 1 h fallback. Its recipe and TTL are LABELS only.
//   * micro tier — anonymous GET/HEAD through the HTTPS `location /`, for the
//     TTL, 5 s to 24 h; a dry run where MICRO_CACHE_ENFORCE = 0.
//   * both tiers off = an explicit opt-out (never cached, even under an armed
//     wildcard).

import { csvSplit, hostPatternMatch } from "./rules-model.js";

export const STATIC_RECIPES = Object.freeze(["static_lean", "static_aggressive"]);
export const MICRO_RECIPES = Object.freeze(["micro_safe", "micro_aggressive", "micro_custom", "fullpage_advanced"]);
// Recipes the editor offers for a new selection. fullpage_advanced ships
// disabled (design §8): it stays selectable only on an entry that already uses it.
export const MICRO_RECIPES_OFFERED = Object.freeze(["micro_safe", "micro_aggressive", "micro_custom"]);
// How long a page may be good for, in seconds (cfm-edge's cfm_cache, lifetime), and the
// times the editor offers.
export const MICRO_MIN = 5;
export const MICRO_MAX = 86400;
export const MICRO_TTLS = Object.freeze(["5s", "10s", "30s", "1m", "2m", "5m", "10m", "30m", "1h", "3h", "6h", "12h", "24h"]);
export const MAX_AUTH_COOKIES = 32;
export const MAX_TRACKING_COOKIES = 32;
// The response-side tracking cookies the edge always lets a micro page be
// stored with (and strips): cfm-edge's cfm_cache TRACKING plus
// its _ga_<ID> / ttcsid_<code> patterns. Shown on the page, never sent;
// site-cache-model.test.js pins the exact names to the Lua table.
export const BUILTIN_TRACKING = Object.freeze([
  { vendor: "Meta", names: ["_fbp", "_fbc"] },
  { vendor: "Google", names: ["_ga", "_ga_<ID>", "_gid", "_gat", "_gcl_au", "_gcl_aw", "_gcl_dc", "_gcl_gb", "_gcl_gf", "_gcl_ha", "_gcl_gs"] },
  { vendor: "TikTok", names: ["_ttp", "ttclid", "ttcsid", "ttcsid_<code>"] },
  { vendor: "Pinterest", names: ["_pin_unauth", "_epik", "_derived_epik"] },
  { vendor: "Microsoft Advertising (UET)", names: ["_uetsid", "_uetvid", "_uetmsclkid"] },
]);
// Extra tracking cookies the page offers as one-click choices for a vhost's
// own list (tracking_cookies), each from its vendor's cookie documentation.
export const TRACKING_PRESETS = Object.freeze([
  { key: "clarity", label: "Microsoft Clarity", names: ["_clck", "_clsk"] },
  { key: "hotjar", label: "Hotjar", names: ["_hjSessionUser_*", "_hjSession_*"] },
]);
export const MAX_HOST_LEN = 253;

const RECIPE_LABELS = Object.freeze({
  static_lean: "static lean",
  static_aggressive: "static aggressive",
  micro_safe: "micro safe",
  micro_aggressive: "micro aggressive",
  micro_custom: "micro custom",
  fullpage_advanced: "full-page advanced",
});

export function recipeLabel(recipe) {
  return RECIPE_LABELS[recipe] || String(recipe || "");
}

// asciiLower folds A-Z only, as the daemon and the edge do: a Unicode fold
// would turn a look-alike into a valid name the daemon then rejects.
function asciiLower(s) {
  return String(s).replace(/[A-Z]/g, (c) => c.toLowerCase());
}

// canonHost mirrors siteCacheCanonHost: trim, ASCII-lowercase, cut a :port,
// and strip trailing dots until stable. (The set API rejects a ":" before it
// canonicalises; hostError reports that separately.)
export function canonHost(host) {
  let h = asciiLower(String(host == null ? "" : host).trim());
  const i = h.indexOf(":");
  if (i >= 0) h = h.slice(0, i);
  for (;;) {
    const t = h.replace(/\.+$/, "").trim();
    if (t === h) return h;
    h = t;
  }
}

// hostError mirrors the set API's host checks (Apply + siteCacheHostError) and
// returns "" for a valid host, else the reason.
export function hostError(raw) {
  const s = String(raw == null ? "" : raw);
  if (s.includes(":")) return "no port: the edge keys policies on the bare host";
  const h = canonHost(s);
  if (!h) return "enter a host";
  if (h.length > MAX_HOST_LEN) return `longer than ${MAX_HOST_LEN} characters`;
  let name = h;
  if (h.startsWith("*.")) {
    name = h.slice(2);
    if (!name.includes(".")) return "a wildcard needs at least two labels after \"*.\" (e.g. *.example.com, not *.com)";
  }
  for (const label of name.split(".")) {
    if (!label) return "empty label (\"..\" or a leading dot)";
    if (label.length > 63) return "a label is longer than 63 characters";
    for (const ch of label) {
      if (ch.codePointAt(0) >= 0x80) return "not ASCII: give an internationalized name in its punycode (xn--) form";
      if (!/[a-z0-9_-]/.test(ch)) return `invalid character "${ch}"`;
    }
    if (label.startsWith("-") || label.endsWith("-")) return "a label cannot start or end with \"-\"";
  }
  return "";
}

export function isWildcard(host) {
  return String(host || "").startsWith("*.");
}

// parseTTLSeconds mirrors parseCacheTTL: "<n><unit>", unit s/m/h/d, n a
// positive integer (Go's strconv.Atoi, so an optional sign). NaN when invalid.
export function parseTTLSeconds(v) {
  const s = String(v == null ? "" : v).trim().toLowerCase();
  if (s.length < 2) return NaN;
  const unit = s[s.length - 1];
  const q = s.slice(0, -1);
  if (!/^[+-]?\d+$/.test(q)) return NaN;
  const n = Number(q);
  if (!Number.isSafeInteger(n) || n <= 0) return NaN;
  const mult = { s: 1, m: 60, h: 3600, d: 86400 }[unit];
  return mult ? n * mult : NaN;
}

export function ttlError(v) {
  const s = String(v == null ? "" : v).trim();
  if (!s) return "";
  return Number.isNaN(parseTTLSeconds(s)) ? `invalid TTL "${s}": use a number and a unit s/m/h/d, e.g. 5s` : "";
}

// The presets of the page tier (site_cache_autopurge.go siteCachePresets; pinned by a Go test).
export const PRESETS = Object.freeze({
  safe: { ttl: "60s", stale: "", autoPurge: "" },
  normal: { ttl: "5m", stale: "1h", autoPurge: "saves" },
  shop: { ttl: "5m", stale: "1h", autoPurge: "orders" },
  long: { ttl: "1h", stale: "6h", autoPurge: "saves" },
});

// microSeconds: the daemon and the edge read
// "[+]<n><unit>" (a bare number or inner spaces too) as 5 s to 24 h, and
// anything empty / unparseable / <= 0 as 5 s.
export function microSeconds(ttl) {
  let n = NaN;
  if (typeof ttl === "number") {
    n = ttl;
  } else if (typeof ttl === "string") {
    const m = /^\s*\+?(\d+)\s*([a-z]?)\s*$/.exec(ttl.toLowerCase());
    const unit = m ? { "": 1, s: 1, m: 60, h: 3600, d: 86400 }[m[2]] : undefined;
    if (m && unit) n = Number(m[1]) * unit;
  }
  return n > MICRO_MIN ? Math.min(n, MICRO_MAX) : MICRO_MIN;
}

// runsAsStored: whether a stored TTL is one the edge takes as it is.
export function runsAsStored(ttl) {
  const n = parseTTLSeconds(ttl);
  return n >= MICRO_MIN && n <= MICRO_MAX;
}

// durationText: 90 -> "90 s", 600 -> "10 min", 3600 -> "1 h".
export function durationText(secs) {
  if (secs >= 3600 && secs % 3600 === 0) return `${secs / 3600} h`;
  if (secs >= 60 && secs % 60 === 0) return `${secs / 60} min`;
  return `${secs} s`;
}

// presetName: the preset a form's or a row's times are, "" for none.
export function presetName({ ttl, stale, autoPurge }) {
  const same = (a, b) => (a ? parseTTLSeconds(a) : 0) === (b ? parseTTLSeconds(b) : 0);
  const off = (v) => (v === "off" || v === "default" ? "" : v || "");
  return Object.keys(PRESETS).find((k) => same(PRESETS[k].ttl, ttl) && same(PRESETS[k].stale, stale) && PRESETS[k].autoPurge === off(autoPurge)) || "";
}

// historyView: a site's row of GET v1/site-cache/history for the table.
export function historyView(row) {
  const pages = (row && row.pages) || {};
  const st = (row && row.static) || {};
  const people = pages.people || {};
  const n = (c) => Number((c && c.copy) || 0) + Number((c && c.old) || 0);
  const why = Object.entries(pages.why || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return {
    host: String((row && row.host) || ""),
    peopleCopies: n(people),
    peopleOld: Number(people.old || 0),
    peopleAll: n(people) + Number(people.fetched || 0) + Number(people.passed || 0),
    peoplePct: pages.people_copy_pct == null ? null : Number(pages.people_copy_pct),
    botCopies: n(pages.bots),
    botAll: n(pages.bots) + Number((pages.bots && pages.bots.fetched) || 0) + Number((pages.bots && pages.bots.passed) || 0),
    staticCopies: n(st.people) + n(st.bots),
    bytes: Number(pages.bytes || 0) + Number(st.bytes || 0),
    seconds: pages.saved_seconds == null && st.saved_seconds == null ? null : Number(pages.saved_seconds || 0) + Number(st.saved_seconds || 0),
    purges: Number((row && row.auto_purges) || 0),
    why: why.slice(0, 4).map(([w, c]) => `${whyText(w)}: ${c}`),
  };
}

// cookieRows: the cookies that kept pages out of the cache, of every site in GET v1/site-cache/history, the most first.
// The daemon says which may be ignored (site_cache_cookies.go ignorable): nothing is decided here.
export function cookieRows(history) {
  const out = [];
  for (const row of history || []) {
    const host = String((row && row.host) || "");
    if (!host) continue;
    for (const c of row.cookies || []) {
      out.push({
        host, cookie: String(c.cookie), how: String(c.how), pages: Number(c.pages || 0),
        what: COOKIE_HOW[c.how] || String(c.how), ignore: String(c.ignore || ""),
        listed: Boolean(c.listed), whyNot: String(c.why_not || ""), setting: String(c.setting || ""),
      });
    }
    if (row.cookies_other) out.push({ host, cookie: "", how: "", pages: Number(row.cookies_other), what: "all the others", ignore: "", listed: false, whyNot: "", setting: "" });
  }
  return out.sort((a, b) => b.pages - a.pages || a.host.localeCompare(b.host) || a.cookie.localeCompare(b.cookie));
}
const COOKIE_HOW = Object.freeze({
  auth: "the visitor sent it", strict: "the visitor sent it (strict cookies)", set: "the page set it",
});

// ignoreText: the button next to a cookie, and what it asks before the save.
export function ignoreText(c) {
  if (c.unknown) {
    return {
      button: "It is of statistics: ignore it",
      ask: `CFM does not know the cookie ${c.ignore}. Ignore it on ${c.host} ONLY if you are sure that it is of ads or statistics.\n\n` +
        "The pages that set it are then stored and given to everyone, without the cookie. If the site shows a page by it (a login, a cart, a wishlist, a language, a currency), one visitor's page would be shown to another. " +
        "Not sure: press Cancel, and find first what sets it." + (c.ignore.endsWith("*") ? `\n\nThe * takes every cookie that begins with ${c.ignore.slice(0, -1)}.` : ""),
    };
  }
  if (c.ignore.startsWith(CONSENT_PREFIX)) {
    return {
      button: "Ignore it, if the pages are the same whatever the visitor answered",
      ask: `${c.ignore} on ${c.host} is a visitor's answer to Complianz' banner. Ignore it ONLY if the site's pages are the same whatever that answer was: ` +
        "compare a few of them, the cookie policy page too, with no cookies, with everything allowed and with everything denied (runbook §3). " +
        "If they differ, a visitor who refused gets the page of one who did not.",
    };
  }
  return {
    button: "Ignore it",
    ask: `Ignore ${c.ignore} on ${c.host}? Only if it is a cookie of ads or statistics. A visitor who has it then gets the same stored page as everyone, a page that sets it is ` +
      "stored, and the edge takes the cookie out of the site's cached pages. If the site reads it (a login, a cart, a language, a choice), one visitor's page would be shown to another.",
  };
}

// VIEWED_ASK: before a site ignores WooCommerce's "recently viewed" cookie.
export const VIEWED_COOKIE = "woocommerce_recently_viewed";
export const VIEWED_ASK = "WooCommerce's \"Recently viewed products\" widget sets this cookie on every product page. Ignored, product pages can be stored, and " +
  "the widget is empty in stored pages, and what a visitor sees on them does not go on their list. Nobody gets another visitor's list: the site is not sent the cookie for a stored page. Carts and logins stay out as ever.";

// withTracking: an entry's tracking cookies and one more. The API replaces the list, so all of them are sent.
export function withTracking(entry, name) {
  const list = [...((entry && entry.tracking_cookies) || [])];
  return list.includes(name) ? list : [...list, name];
}

// ── Who would gain, and the trials (GET v1/site-cache/candidates; site_cache_gain.go) ───────────────────────

const pctOf = (n, all) => (all > 0 ? Math.round((100 * n) / all) : null);

// hoursText: server time, "2.1 h", "14 min", "8 s".
export function hoursText(seconds) {
  const s = Number(seconds || 0);
  if (s >= 3600) return `${(s / 3600).toFixed(1)} h`;
  return s >= 60 ? `${Math.round(s / 60)} min` : `${Math.round(s)} s`;
}

// candidateView: a site without a page cache. What could be copies is an upper bound: the log has no cookies in it.
export function candidateView(row) {
  const people = Number(row.people || 0);
  const inPct = pctOf(Number(row.logged_in || 0), people) || 0;
  return {
    host: String(row.host || ""), people, bots: Number(row.bots || 0),
    couldPct: pctOf(Number(row.people_could || 0), people),
    saved: hoursText(row.saved_seconds), takes: `${(Number(row.avg_ms || 0) / 1000).toFixed(1)} s`,
    loggedInPct: inPct, note: inPct >= 30 ? `${inPct} % by people logged in` : "",
  };
}

// trialView: where 100 pages of people went, and what to do about what kept them out.
export function trialView(row, nowMs = Date.now(), names = 5) {
  const t = (row && row.trial) || {};
  const n = (k) => Number(t[k] || 0);
  const all = n("copies") + n("first") + n("cookie") + n("other");
  const since = Date.parse(t.since || "");
  return {
    host: String((row && row.host) || ""),
    day: Number.isNaN(since) ? 1 : Math.max(1, Math.floor((nowMs - since) / 86400000) + 1),
    people: all, judged: all + n("bots"), enough: all >= TRIAL_ENOUGH,
    parts: [
      { key: "copy", text: "a copy", pages: n("copies") }, { key: "first", text: "first request", pages: n("first") },
      { key: "cookie", text: "a cookie", pages: n("cookie") }, { key: "other", text: "other", pages: n("other") },
    ].map((p) => ({ ...p, pct: pctOf(p.pages, all) || 0 })),
    copyPct: pctOf(n("copies"), all), freedPct: n("freed") ? pctOf(n("copies") + n("freed"), all) : null,
    saved: hoursText(t.saved_seconds), freed: hoursText(Number(t.saved_seconds || 0) + Number(t.freed_seconds || 0)),
    botPct: pctOf(n("bots_copies"), n("bots")),
    why: Object.entries(t.why || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 4).map(([w, c]) => `${whyText(w)}: ${c}`),
    cookies: (t.cookies || []).slice(0, names).map((c) => ({
      cookie: String(c.cookie), pages: Number(c.pages || 0), what: COOKIE_HOW[c.how] || String(c.how), advice: cookieAdvice(c),
    })),
  };
}
const TRIAL_ENOUGH = 200; // pages of people, before the shares mean much

// cookieAdvice: what an owner can do about a cookie that keeps pages out. Never "ignore it" for a session's, a login's or
// a cart's: what may be ignored is the daemon's to say (`ignore`).
export function cookieAdvice(c) {
  const name = String((c && c.cookie) || "");
  if (/^wordpress_(logged_in|sec)_/.test(name)) return "Somebody logged in: as it should be.";
  if (/^PHPSESSID$/i.test(name)) {
    return c.how === "set"
      ? "The site opens a session for the visitor. When it does so on every page, a plugin mostly does it: PixelYourSite, for one, has a setting that turns its session off. CFM never ignores this cookie, for a login may use it."
      : "A session the site opened earlier. Once it opens none for every visitor, these go too. CFM never ignores this cookie, for a login may use it.";
  }
  if (name === "woocommerce_recently_viewed") return (c && c.setting)
    ? "WooCommerce's \"Recently viewed\" widget, on product pages. The site can ignore it (Edit, \"Recently viewed\"), and the widget is then empty in stored pages; or remove the widget."
    : String((c && c.why_not) || "WooCommerce's \"Recently viewed\" widget, on product pages. Without the widget these pages can be stored.");
  if (/^(woocommerce_|wp_woocommerce_session_)/.test(name)) return "A cart: as it should be.";
  if (c && c.ignore) return `If it is a cookie of ads or statistics, ${c.ignore} can go on the site's tracking cookies once its page cache is on.`;
  return String((c && c.why_not) || "");
}

// ── Sites with the page cache (GET v1/site-cache/history `sites`; site_cache_advice.go decides, nothing here) ──

// The daemon's states: its words (site_cache_advice.go siteCacheStateText) and the pill.
export const SITE_STATES = Object.freeze({
  off: ["off here", "warn"], quiet: ["no traffic here", ""], few: ["too few pages yet", ""],
  good: ["works well", "ok"], some: ["gains some", "info"], little: ["gains little", "warn"],
});

// siteView: a site's advice, with its numbers and its policy.
export function siteView(advice, historyRow, entry) {
  const a = advice || {};
  const mi = tierOf(entry, "micro");
  const [state, pill] = SITE_STATES[a.state] || [String(a.state || "-"), ""];
  const pages = (historyRow && historyRow.pages) || {};
  return {
    host: String(a.host || ""), state, pill, step: String(a.step || ""), say: String(a.say || ""), ignore: String(a.ignore || ""), set: a.set || null,
    copyPct: pctOf(Number(a.copies || 0), Number(a.pages || 0)), people: Number(a.pages || 0), hours: Number(a.hours || 0), updated: String(a.policy_updated_at || ""),
    saved: pages.saved_seconds == null ? null : hoursText(pages.saved_seconds),
    live: mi.enabled ? durationText(microSeconds(mi.ttl)) + (mi.stale ? `, old copy ${durationText(microSeconds(mi.stale))}` : "") : "-",
  };
}

// longerText: what the button of a longer lifetime asks before it sends the daemon's patch.
export function longerText(set) {
  const mi = (set && set.micro) || {};
  return `Copies of ${set.host}'s pages: ${durationText(microSeconds(mi.ttl))}` +
    (mi.stale ? `, and the old copy for up to ${durationText(microSeconds(mi.stale))} more while a new one is fetched` : "") + ". " +
    (set.auto_purge ? "They go when the owner saves in WordPress or WooCommerce. " : "") +
    "A change that comes otherwise (another app, cron, the command line, admin-ajax.php; an order, unless orders empty it too) shows that much later. Its stored pages begin anew.";
}

// cacheTotals: the tiles, over the same window as the rows.
export function cacheTotals(history, entries) {
  const t = { on: 0, trial: 0, copies: 0, people: 0, saved: 0, fetched: 0, bytes: 0 };
  for (const e of entries || []) {
    if (tierOf(e, "micro").enabled) t.on++;
    else if (e && e.trial_since) t.trial++;
  }
  for (const row of history || []) {
    const v = historyView(row);
    // (what a script fetches, API and admin paths are no pages anybody opened)
    t.copies += v.peopleCopies;
    t.people += v.peopleAll - Number((row && row.pages && row.pages.people && row.pages.people.parts) || 0);
    t.saved += v.seconds || 0;
    t.bytes += v.bytes;
    for (const tier of [row && row.pages, row && row.static]) t.fetched += Number((tier && tier.fetch_ms) || 0) / 1000;
  }
  return { ...t, pct: pctOf(t.copies, t.people), savedText: hoursText(t.saved), fetchedText: hoursText(t.fetched), bytesText: bytesText(t.bytes) };
}

// windowText: "24 h", "7 days".
export function windowText(hours) {
  const h = Number(hours || 0);
  return h > 48 ? `${Math.round(h / 24)} days` : `${h} h`;
}

const WHY = Object.freeze({
  auth: "logged in, or a cart", strict: "a cookie (strict)", authorization: "a password", method: "not a GET",
  path: "an admin or API path", "uncacheable/setcookie": "the page sets a cookie", "uncacheable/status": "not a 200",
  "uncacheable/cache-control": "the site says private", fragment: "a part of a page, for a script", range: "a part of a file",
  "self-ip": "from the server itself, or an ignored address", "credential-header": "a script's key", waf: "the WAF had a hit",
});
export function whyText(w) {
  return WHY[w] || String(w);
}

export function bytesText(b) {
  const n = Number(b) || 0;
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)} GB`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MB`;
  return `${Math.round(n / 1e3)} kB`;
}

// purgePathError: why a path to purge is not one (site_cache_purge.go has the
// last word). Empty: the whole site.
export function purgePathError(v) {
  const s = String(v == null ? "" : v).trim();
  if (!s || s.startsWith("/") || /^https?:\/\//i.test(s)) return "";
  return "a path starts with /, e.g. /news/ or /shop/*";
}

// goIsSpaceOrControl: the runes siteCacheCookieNameError refuses as
// whitespace — r <= ' ', DEL, and Go's unicode.IsSpace (U+0085, U+00A0 and the
// Unicode Z categories). JavaScript's \s differs (it has U+FEFF, lacks U+0085),
// so the set is spelled out.
function goIsSpaceOrControl(cp) {
  return cp <= 0x20 || cp === 0x7f || cp === 0x85 || cp === 0xa0 || cp === 0x1680 ||
    (cp >= 0x2000 && cp <= 0x200a) || cp === 0x2028 || cp === 0x2029 || cp === 0x202f ||
    cp === 0x205f || cp === 0x3000;
}

// cookieNameError mirrors siteCacheCookieNameError.
export function cookieNameError(c) {
  if (new TextEncoder().encode(c).length > 256) return "longer than 256 bytes";
  for (const ch of c) {
    if (goIsSpaceOrControl(ch.codePointAt(0)) || ch === "=" || ch === ";") {
      return "a cookie name never holds whitespace, \"=\", \";\" or a control character";
    }
  }
  const l = c.toLowerCase();
  if (l === "__host-" || l === "__secure-") return "only a __Host- / __Secure- prefix (the edge strips it, leaving no name)";
  if (c.startsWith("[")) return "starts with \"[\" (read as an array with no name)";
  return "";
}

// TRACKING_SESSION_WORDS mirrors site_cache.go siteCacheTrackingSessionWords
// (pinned by site-cache-model.test.js).
export const TRACKING_SESSION_WORDS = Object.freeze([
  "sessid", "auth", "login", "logged", "token", "csrf", "xsrf", "cart",
  "wordpress", "woocommerce", "cfm_", "nonce", "remember",
]);

// TRACKING_SESSION_PREFIXES / TRACKING_SESSION_EXACT mirror
// siteCacheTrackingSessionPrefixes / siteCacheTrackingSessionExact (pinned by
// site-cache-model.test.js; the Go side is pinned to cfm-edge's
// cases).
export const TRACKING_SESSION_PREFIXES = Object.freeze([
  "sess", "ssess", "wp_", "wp-", "age_gate", "cmplz_", "horde", "mage-", "prestashop-", "whmcs",
]);
export const TRACKING_SESSION_EXACT = Object.freeze([
  "sid", "frontend", "private_content_version", "cpsession", "whmsession",
  "moodlesession", "jsessionid", "cookie_notice_accepted", "hu-consent",
  "viewed_cookie_policy", "moove_gdpr_popup", "_icl_current_language",
  "wmc_current_currency", "woocs_current_currency", "aelia_cs_selected_currency",
  "pys_advanced_form_data",
]);

// CONSENT_PREFIX mirrors siteCacheConsentPrefix: Complianz' cookies, which a
// vhost may list when its pages do not change with the visitor's answer.
export const CONSENT_PREFIX = "cmplz_";

// trackingCookieError mirrors siteCacheTrackingNameError.
export function trackingCookieError(c) {
  let name = String(c);
  const prefix = name.endsWith("*");
  if (prefix) {
    name = name.slice(0, -1);
    if (name.length < 3) return "a prefix entry needs at least 3 characters before the *";
  }
  if (name.length > 128) return "longer than 128 bytes";
  if (!/^[A-Za-z0-9_-]*$/.test(name)) return "letters, digits, _ and - only; a trailing * for a prefix";
  const l = asciiLower(name);
  if (l.startsWith("__host-") || l.startsWith("__secure-")) return "leave out the __Host- / __Secure- prefix (the edge strips it before matching)";
  for (const w of TRACKING_SESSION_WORDS) {
    if (l.includes(w)) return `looks like a session / login / cart cookie (contains "${w}"); only analytics identifiers belong here`;
  }
  if (l.startsWith("cmplz") && !name.startsWith(CONSENT_PREFIX)) return "Complianz' cookies are listed as cmplz_* (or a whole name), in lower case";
  for (const p of TRACKING_SESSION_PREFIXES) {
    if (l.startsWith(p) && !name.startsWith(CONSENT_PREFIX)) return `looks like a session, login or consent cookie (starts with "${p}"); only analytics identifiers belong here`;
  }
  if (prefix && "whmcs".startsWith(l)) return "covers WHMCS' session cookie (WHMCS…)";
  if (!prefix && TRACKING_SESSION_EXACT.includes(l)) {
    return "a session, consent or currency cookie the edge reads per visitor; only analytics identifiers belong here";
  }
  if (!prefix) {
    for (const sfx of ["_session", "_sid"]) {
      if (l.endsWith(sfx)) return `looks like a session cookie (ends with "${sfx}"); only analytics identifiers belong here`;
    }
  }
  return "";
}

// parseTrackingCookies: the comma list, de-duplicated (case-sensitive, as the
// daemon), with every entry the daemon would refuse. `auth` is the form's
// auth-cookie names: an entry on both lists is refused, as the daemon does.
export function parseTrackingCookies(csv, auth = []) {
  const names = [];
  const errors = [];
  const seen = new Set();
  const authSet = new Set((auth || []).map((a) => asciiLower(a)));
  for (const c of csvSplit(csv)) {
    const why = trackingCookieError(c);
    if (why) {
      errors.push(`tracking cookie "${c}": ${why}`);
      continue;
    }
    if (authSet.has(asciiLower(c.replace(/\*$/, "")))) {
      errors.push(`tracking cookie "${c}" is also on this vhost's auth cookies`);
      continue;
    }
    if (seen.has(c)) continue;
    seen.add(c);
    names.push(c);
  }
  if (names.length > MAX_TRACKING_COOKIES) errors.push(`too many tracking cookies (${names.length}, max ${MAX_TRACKING_COOKIES})`);
  names.sort();
  return { names, errors };
}

// presetState: for each TRACKING_PRESETS entry, whether the form's tracking
// list holds all its names ("all"), some ("some") or none ("none").
export function presetState(csv) {
  const have = new Set(csvSplit(csv));
  const out = {};
  for (const p of TRACKING_PRESETS) {
    const n = p.names.filter((x) => have.has(x)).length;
    out[p.key] = n === 0 ? "none" : n === p.names.length ? "all" : "some";
  }
  return out;
}

// togglePreset: the tracking list with a preset's names added (on) or
// removed (off), the rest kept in order.
export function togglePreset(csv, key, on) {
  const p = TRACKING_PRESETS.find((x) => x.key === key);
  const list = csvSplit(csv);
  if (!p) return list.join(", ");
  if (on) {
    for (const n of p.names) if (!list.includes(n)) list.push(n);
    return list.join(", ");
  }
  return list.filter((x) => !p.names.includes(x)).join(", ");
}

// parseAuthCookies splits the comma list, de-duplicates case-insensitively
// (ASCII fold, as the daemon), and reports every name the daemon would refuse.
export function parseAuthCookies(csv) {
  const names = [];
  const errors = [];
  const seen = new Set();
  for (const c of csvSplit(csv)) {
    const why = cookieNameError(c);
    if (why) {
      errors.push(`auth cookie "${c}": ${why}`);
      continue;
    }
    const key = asciiLower(c);
    if (seen.has(key)) continue;
    seen.add(key);
    names.push(c);
  }
  if (names.length > MAX_AUTH_COOKIES) errors.push(`too many auth cookies (${names.length}, max ${MAX_AUTH_COOKIES})`);
  return { names, errors };
}

function tierOf(entry, kind) {
  const t = entry && entry[kind];
  return {
    enabled: Boolean(t && t.enabled),
    recipe: String((t && t.recipe) || ""),
    ttl: String((t && t.ttl) || ""),
    stale: String((t && t.stale) || ""),
  };
}

export function isOptOut(entry) {
  return !tierOf(entry, "static").enabled && !tierOf(entry, "micro").enabled && !(entry && entry.trial_since);
}

// ── Editor form ─────────────────────────────────────────────────────────────

export function emptyForm() {
  return {
    host: "",
    staticOn: false,
    staticRecipe: "static_lean",
    microOn: false,
    microRecipe: "micro_safe",
    microTTL: "5s",
    microStale: "",
    // "default": not sent, the daemon decides (a new site with a TTL over a
    // minute: "saves").
    autoPurge: "default",
    strictCookies: false,
    authCookies: "",
    trackingCookies: "",
    ignoreViewed: false,
  };
}

export function formFromEntry(entry) {
  const st = tierOf(entry, "static");
  const mi = tierOf(entry, "micro");
  return {
    host: String((entry && entry.host) || ""),
    staticOn: st.enabled,
    staticRecipe: st.recipe || "static_lean",
    microOn: mi.enabled,
    microRecipe: mi.recipe || "micro_safe",
    // No stored TTL runs at 5 s (the least) at the edge, so the
    // form shows (and a save sends) exactly that.
    microTTL: mi.ttl || "5s",
    microStale: mi.stale,
    autoPurge: String((entry && entry.auto_purge) || "") || "off",
    strictCookies: Boolean(entry && entry.strict_cookies),
    authCookies: ((entry && entry.auth_cookies) || []).join(", "),
    trackingCookies: ((entry && entry.tracking_cookies) || []).join(", "),
    ignoreViewed: Boolean(entry && entry.ignore_recently_viewed),
  };
}

function normTTL(v) {
  return String(v == null ? "" : v).trim().toLowerCase();
}

// buildPatch turns the form into a set-API patch. The API MERGES (a field the
// patch leaves out keeps its stored value), and the patch sends only what the
// operator decided, so a save can never undo a change made meanwhile by
// someone else (the CLI, the tenant, a recipe) — the cookie rails first.
//
//   * NEW policy (no `original`): only the tiers turned on, and the cookie
//     settings only when set; both tiers off is sent explicitly, as the opt-out
//     the API requires for a new host. Over a policy the page did not know
//     about, that is still a merge, not a reset.
//   * EDIT (`original` is the stored entry the form was loaded from): only the
//     fields that differ from it. A tier's recipe and the micro TTL go with it
//     only while it is on — a disabled tier keeps its stored recipe, which is
//     how the daemon knows a re-enable must start from an empty cache. An
//     empty stored TTL shown as the 5 s default is not rewritten.
//   * never the static TTL: it is a label the edge does not apply.
export function buildPatch(form, original = null) {
  const f = form || emptyForm();
  const patch = { host: canonHost(f.host) };
  const cookies = parseAuthCookies(f.authCookies).names;
  const tracking = parseTrackingCookies(f.trackingCookies, cookies).names;
  if (!original) {
    if (!f.staticOn && !f.microOn) {
      patch.static = { enabled: false };
      patch.micro = { enabled: false };
    }
    if (f.staticOn) patch.static = { enabled: true, recipe: f.staticRecipe };
    if (f.microOn) {
      patch.micro = { enabled: true, recipe: f.microRecipe, ttl: normTTL(f.microTTL) };
      if (normTTL(f.microStale)) patch.micro.stale = normTTL(f.microStale);
      if (f.autoPurge !== "default" && !isWildcard(patch.host)) patch.auto_purge = f.autoPurge;
    }
    if (f.strictCookies) patch.strict_cookies = true;
    if (cookies.length) patch.auth_cookies = cookies;
    if (tracking.length) patch.tracking_cookies = tracking;
    if (f.ignoreViewed && f.microOn && !isWildcard(patch.host)) patch.ignore_recently_viewed = true;
    return patch;
  }
  const o = formFromEntry(original);
  const st = {};
  if (Boolean(f.staticOn) !== o.staticOn) st.enabled = Boolean(f.staticOn);
  if (f.staticOn && (!o.staticOn || f.staticRecipe !== o.staticRecipe)) st.recipe = f.staticRecipe;
  if (Object.keys(st).length) patch.static = st;
  const mi = {};
  if (Boolean(f.microOn) !== o.microOn) mi.enabled = Boolean(f.microOn);
  if (f.microOn) {
    if (!o.microOn || f.microRecipe !== o.microRecipe) mi.recipe = f.microRecipe;
    if (!o.microOn || normTTL(f.microTTL) !== normTTL(o.microTTL)) mi.ttl = normTTL(f.microTTL);
    if (normTTL(f.microStale) !== normTTL(o.microStale)) mi.stale = normTTL(f.microStale);
    if (f.autoPurge !== "default" && f.autoPurge !== o.autoPurge && !isWildcard(patch.host)) patch.auto_purge = f.autoPurge;
  }
  if (Object.keys(mi).length) patch.micro = mi;
  if (Boolean(f.strictCookies) !== o.strictCookies) patch.strict_cookies = Boolean(f.strictCookies);
  if (Boolean(f.ignoreViewed) !== o.ignoreViewed) patch.ignore_recently_viewed = Boolean(f.ignoreViewed);
  // The field as loaded, untouched, is never sent: a stored name the comma
  // list cannot express (one containing ",") survives an edit of other fields.
  const stored = (original && original.auth_cookies) || [];
  if (String(f.authCookies).trim() !== o.authCookies.trim() && JSON.stringify(cookies) !== JSON.stringify(stored)) {
    patch.auth_cookies = cookies;
  }
  const storedTracking = (original && original.tracking_cookies) || [];
  if (String(f.trackingCookies || "").trim() !== o.trackingCookies.trim() &&
      JSON.stringify(tracking) !== JSON.stringify(storedTracking)) {
    patch.tracking_cookies = tracking;
  }
  return patch;
}

// patchChanges: how many settings a patch carries besides the host.
export function patchChanges(patch) {
  return Object.keys(patch || {}).filter((k) => k !== "host").length;
}

export function offPatch(host) {
  return { host: canonHost(host), static: { enabled: false }, micro: { enabled: false } };
}

// validateForm returns { errors, warnings } for the editor. `original` is the
// stored entry being edited (null for a new policy); `inScope(host)` is the
// page's scope check for a scoped token (always true for an admin).
export function validateForm(form, { original = null, inScope = () => true, existing = [], unloadable = [] } = {}) {
  const f = form || emptyForm();
  const errors = [];
  const warnings = [];
  const herr = hostError(f.host);
  if (herr) errors.push(`Host: ${herr}.`);
  const host = canonHost(f.host);
  if (!herr && !inScope(host)) errors.push(`Host: ${host} is not one of your vhosts.`);
  if (f.staticOn && !STATIC_RECIPES.includes(f.staticRecipe)) errors.push("Static tier: pick a recipe.");
  if (f.microOn && !MICRO_RECIPES.includes(f.microRecipe)) errors.push("Micro tier: pick a recipe.");
  if (f.microOn) {
    const terr = ttlError(f.microTTL);
    if (terr) errors.push(`Micro TTL: ${terr}.`);
    else if (!String(f.microTTL || "").trim()) warnings.push("Micro TTL is empty: the edge runs it at 5 s.");
    else if (!runsAsStored(f.microTTL)) warnings.push(`Micro TTL ${String(f.microTTL).trim()}: the edge takes 5 s to 24 h, so it runs as ${durationText(microSeconds(String(f.microTTL)))}.`);
    else if (microSeconds(String(f.microTTL)) > 300) warnings.push("Micro TTL over 5 minutes: visitors see a change of the site only then, or after a purge (an auto-purge does not see a change by cron, the command line or admin-ajax.php).");
    const old = String(f.microStale || "").trim();
    if (old) {
      const oerr = ttlError(old);
      const secs = parseTTLSeconds(old);
      if (oerr) errors.push(`Old copy: ${oerr}.`);
      else if (!(secs >= MICRO_MIN) || secs + (terr ? 0 : microSeconds(String(f.microTTL || ""))) > MICRO_MAX) errors.push("Old copy: from 5 s, and at most 24 h together with the TTL.");
    }
    if (!["default", "off", "saves", "orders"].includes(f.autoPurge)) errors.push("Auto-purge: off, saves or orders.");
    if (f.microRecipe === "fullpage_advanced") warnings.push("full-page advanced is a label only: the TTL says how long.");
  }
  const cookies = parseAuthCookies(f.authCookies);
  // Stored values the operator did not touch are not re-validated: buildPatch
  // does not send them, and a name the comma list cannot express (the API
  // takes "a,b") would otherwise block every save of the policy.
  const was = original ? formFromEntry(original) : null;
  const cookiesTouched = !was || String(f.authCookies).trim() !== was.authCookies.trim();
  const strictTouched = !was || Boolean(f.strictCookies) !== was.strictCookies;
  if (cookiesTouched) errors.push(...cookies.errors.map((e) => `${e[0].toUpperCase()}${e.slice(1)}.`));
  const tracking = parseTrackingCookies(f.trackingCookies, cookies.names);
  const trackingTouched = !was || String(f.trackingCookies || "").trim() !== was.trackingCookies.trim();
  if (trackingTouched || cookiesTouched) errors.push(...tracking.errors.map((e) => `${e[0].toUpperCase()}${e.slice(1)}.`));
  // site_cache.go setLocked: a new generation when the tracking list changes,
  // or the auth cookies change under one, while micro stays on
  const storedTracking = (original && original.tracking_cookies) || [];
  const storedAuth = (original && original.auth_cookies) || [];
  if (was && f.microOn && tracking.errors.length === 0 && cookies.errors.length === 0 &&
      ((trackingTouched && JSON.stringify(tracking.names) !== JSON.stringify(storedTracking)) ||
       (cookiesTouched && tracking.names.length && JSON.stringify(cookies.names) !== JSON.stringify(storedAuth)))) {
    warnings.push("Changing the tracking cookies (or the auth cookies while tracking cookies are set) starts this vhost from an empty cache (a new generation).");
  }
  if (!f.microOn && tracking.names.length && trackingTouched) {
    warnings.push("Tracking cookies apply to the micro tier only; they do nothing while it is off.");
  }
  if (!f.microOn && ((f.strictCookies && strictTouched) || (cookies.names.length && cookiesTouched))) {
    warnings.push("Strict cookies and auth cookies apply to the micro tier only; they do nothing while it is off.");
  }
  if (f.ignoreViewed && parseAuthCookies(f.authCookies).names.some((n) => n.toLowerCase() === VIEWED_COOKIE)) {
    errors.push(`${VIEWED_COOKIE} is on the auth cookies: take it off them to ignore it.`);
  }
  if (was && f.microOn && was.microOn && Boolean(f.ignoreViewed) !== was.ignoreViewed) {
    warnings.push("Ignoring the \"recently viewed\" cookie or not starts this vhost's pages from an empty cache.");
  }
  if (!f.staticOn && !f.microOn && !(original && original.trial_since)) {
    warnings.push(isWildcard(host)
      ? "Both tiers off: an opt-out. Nothing under this wildcard is cached, unless a more specific policy arms it."
      : "Both tiers off: an opt-out. This host is never cached, even under an armed wildcard.");
  }
  if (original) {
    const st = tierOf(original, "static");
    const mi = tierOf(original, "micro");
    if (!st.enabled && f.staticOn) warnings.push("Turning the static tier on starts this vhost from an empty cache (a new generation) for both tiers.");
    if (mi.enabled && f.microOn && (microSeconds(mi.ttl) !== microSeconds(String(f.microTTL || "")) || normTTL(mi.stale) !== normTTL(f.microStale))) warnings.push("Another micro TTL or old-copy time starts this vhost's pages from an empty cache: a stored page keeps the ones it was stored with.");
    if (!mi.enabled && f.microOn && mi.recipe) warnings.push("Re-enabling the micro tier starts this vhost from an empty cache (a new generation) for both tiers.");
  } else if (!herr && (unloadable || []).some((u) => canonHost(u) === host)) {
    errors.push(`${host} has a stored policy this version cannot read: use Turn off or Delete in the list.`);
  } else if (!herr && existing.some((e) => canonHost(e.host) === host)) {
    // A new-policy form starts with both tiers off: saving it over an existing
    // policy would turn that vhost's caching off. Editing is the way in.
    errors.push(`${host} already has a policy: edit it instead, so its settings are not replaced.`);
  } else if (!herr) {
    const cover = coveringWildcard(host, existing);
    if (cover) warnings.push(`${host} is covered by ${cover}: a policy of its own replaces the wildcard's for this host.`);
  }
  return { errors, warnings };
}

// twinHost: a site's other name, www.x for x and x for www.x.
export const twinHost = (h) => (h.startsWith("www.") ? h.slice(4) : `www.${h}`);

// policyHost: whose policy decides for a host, by the list: its own, that of its other name (www.x and x), or a wildcard's.
export function policyHost(host, entries, unloadable = []) {
  const h = canonHost(host);
  const has = new Set([...(entries || []).map((e) => canonHost(e && e.host)), ...(unloadable || []).map(canonHost)]);
  return has.has(h) ? h : has.has(twinHost(h)) ? twinHost(h) : coveringWildcard(h, entries);
}

// coveringWildcard: the stored "*.suffix" policy the edge would apply to host
// without a policy of its own — the most specific (longest) match, as
// the edge picks them. "" when none covers it.
export function coveringWildcard(host, entries) {
  const h = canonHost(host);
  let best = "";
  for (const e of entries || []) {
    const pat = canonHost(e && e.host);
    if (!isWildcard(pat) || pat === h) continue;
    if (hostPatternMatch(pat, h) && pat.length > best.length) best = pat;
  }
  return best;
}

// ── List rows ───────────────────────────────────────────────────────────────

// rowView flattens an entry (+ its stats row, when the edge reported one) for
// the table.
export function rowView(entry, stats) {
  const st = tierOf(entry, "static");
  const mi = tierOf(entry, "micro");
  const updated = Date.parse((entry && entry.updated_at) || "");
  const s = stats || null;
  return {
    host: String((entry && entry.host) || ""),
    wildcard: isWildcard(entry && entry.host),
    staticOn: st.enabled,
    staticRecipe: st.recipe,
    staticTTL: st.ttl,
    microOn: mi.enabled,
    microRecipe: mi.recipe,
    microTTL: mi.ttl,
    microSecs: microSeconds(mi.ttl),
    microStale: mi.stale,
    autoPurge: String((entry && entry.auto_purge) || ""),
    purged: (entry && entry.purged) || [],
    trial: Boolean(entry && entry.trial_since),
    optOut: isOptOut(entry),
    strictCookies: Boolean(entry && entry.strict_cookies),
    authCookies: (entry && entry.auth_cookies) || [],
    trackingCookies: (entry && entry.tracking_cookies) || [],
    ignoreViewed: Boolean(entry && entry.ignore_recently_viewed),
    // since when: the pages' own version counts too (an auto-purge)
    generation: Math.max(Number((entry && entry.generation) || 0), Number((entry && entry.page_generation) || 0)),
    updatedMs: Number.isNaN(updated) ? 0 : updated,
    stats: s,
    hitPct: s && s.cacheable_total > 0 ? Number(s.hit_ratio_pct) : null,
    entry,
  };
}

// generationSinceMs: a policy's generation is the wall-clock ms of its last
// purge or re-enable (nextGenerationLocked). A store written before that
// counted generations from 1 (the daemon reissues anything below 1e12 on
// load), so a small value is a counter, not a time: null.
export function generationSinceMs(gen, nowMs = Date.now()) {
  const g = Number(gen || 0);
  if (!(g >= 1e12) || g > nowMs + 86400000) return null;
  return g;
}

export function buildRows(entries, statsRows) {
  const byHost = new Map();
  for (const r of statsRows || []) if (r && r.host) byHost.set(r.host, r);
  return (entries || []).map((e) => rowView(e, byHost.get(e && e.host)));
}

export function tierCounts(rows) {
  const out = { all: 0, static: 0, micro: 0, optout: 0 };
  for (const r of rows || []) {
    out.all += 1;
    if (r.staticOn) out.static += 1;
    if (r.microOn) out.micro += 1;
    if (r.optOut) out.optout += 1;
  }
  return out;
}

// filterRows: quick filter (static / micro / optout), a vhost (an exact policy
// or a wildcard covering it), and a free-text search.
export function filterRows(rows, { quick = "", vhost = "", search = "" } = {}) {
  const vf = canonHost(vhost);
  const q = String(search || "").trim().toLowerCase();
  return (rows || []).filter((r) => {
    if (quick === "static" && !r.staticOn) return false;
    if (quick === "micro" && !r.microOn) return false;
    if (quick === "optout" && !r.optOut) return false;
    if (vf && !(r.host === vf || hostPatternMatch(r.host, vf))) return false;
    if (!q) return true;
    const hay = [r.host, r.staticRecipe, r.microRecipe, r.microTTL, r.authCookies.join(","), r.trackingCookies.join(",")].join(" ").toLowerCase();
    return hay.includes(q);
  });
}

export const SORT_KEYS = Object.freeze(["host", "tiers", "ttl", "gen", "updated", "hit"]);

function sortValue(r, key) {
  switch (key) {
    case "tiers": return (r.staticOn ? 2 : 0) + (r.microOn ? 1 : 0);
    case "ttl": return r.microOn ? r.microSecs : -1;
    case "gen": return r.generation;
    case "updated": return r.updatedMs;
    case "hit": return r.hitPct == null ? -1 : r.hitPct;
    default: return r.host;
  }
}

// sortRows sorts a copy; the host breaks ties, so the order is stable across
// refreshes.
export function sortRows(rows, key = "host", dir = "asc") {
  const k = SORT_KEYS.includes(key) ? key : "host";
  const sign = dir === "desc" ? -1 : 1;
  const byHost = (a, b) => a.host.localeCompare(b.host, undefined, { sensitivity: "base" });
  return [...(rows || [])].sort((a, b) => {
    const va = sortValue(a, k);
    const vb = sortValue(b, k);
    let cmp = 0;
    if (typeof va === "number" && typeof vb === "number") cmp = va - vb;
    else cmp = String(va).localeCompare(String(vb), undefined, { sensitivity: "base" });
    return cmp !== 0 ? cmp * sign : byHost(a, b);
  });
}

// ── Node switches ───────────────────────────────────────────────────────────

// nodeSwitches reads this node's SITE_CACHE / MICRO_CACHE_ENFORCE from a
// GET /api/v1/site-cache/list payload: `switches`, sent to admin and scoped
// callers alike, as the daemon runs them. null when the payload carries no
// well-formed pair (an older daemon, or one that was not given them): unknown,
// never a guessed default.
export function nodeSwitches(payload) {
  const sw = payload && payload.switches;
  if (!sw || typeof sw.site_cache !== "boolean" || typeof sw.micro_cache_enforce !== "boolean") return null;
  return { siteCache: sw.site_cache, microEnforce: sw.micro_cache_enforce };
}

// ── Checking one URL ────────────────────────────────────────────────────────

// debugCurl builds the runbook §4 debug-stamp request for a host: run on the
// box itself, against the edge's HTTPS listener. "" for an invalid host (the
// command is meant to be pasted into a shell, so only a validated host goes
// into it; the path stays inside single quotes, a quote in it encoded, and -g
// stops curl reading [ ] { } in it as a URL glob). A wildcard gets an example
// sub-host, one without an exact policy of its own (`taken`), since that
// policy — not the wildcard — would answer. VHOST_IP is left for the
// operator: unedited it fails as a bad address, never as shell syntax.
export function debugCurl(host, path = "/", taken = []) {
  if (hostError(host)) return "";
  let h = canonHost(host);
  if (isWildcard(h)) {
    const suffix = h.slice(2);
    const own = new Set((taken || []).map((t) => canonHost(t)).filter((t) => t.endsWith(`.${suffix}`)));
    const labels = ["www", "cfm-check"];
    for (let i = 2; labels.length < 2 + own.size; i += 1) labels.push(`cfm-check${i}`);
    h = labels.map((l) => `${l}.${suffix}`).find((c) => !own.has(c));
  }
  let p = String(path || "/").trim() || "/";
  if (!p.startsWith("/")) p = `/${p}`;
  p = p.replace(/'/g, "%27").replace(/\s/g, (c) => encodeURIComponent(c));
  return `curl -gsk -o /dev/null -D - -H 'X-CFM-Cache-Debug: 1' -H 'Accept-Encoding: gzip, br' --resolve ${h}:9043:VHOST_IP 'https://${h}:9043${p}'`;
}
