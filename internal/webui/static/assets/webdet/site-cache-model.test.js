// node --test internal/webui/static/assets/webdet/site-cache-model.test.js
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  STATIC_RECIPES,
  MICRO_RECIPES,
  MICRO_RECIPES_OFFERED,
  MICRO_MIN,
  MICRO_MAX,
  MICRO_TTLS,
  MAX_AUTH_COOKIES,
  MAX_TRACKING_COOKIES,
  MAX_HOST_LEN,
  BUILTIN_TRACKING,
  TRACKING_PRESETS,
  TRACKING_SESSION_WORDS,
  TRACKING_SESSION_PREFIXES,
  TRACKING_SESSION_EXACT,
  trackingCookieError,
  parseTrackingCookies,
  presetState,
  togglePreset,
  canonHost,
  hostError,
  parseTTLSeconds,
  ttlError,
  microSeconds,
  durationText,
  PRESETS,
  presetName,
  historyView,
  cookieRows,
  ignoreText,
  withTracking,
  bytesText,
  purgePathError,
  runsAsStored,
  cookieNameError,
  parseAuthCookies,
  isOptOut,
  candidateView,
  trialView,
  siteView,
  longerText,
  cacheTotals,
  windowText,
  cookieAdvice,
  hoursText,
  emptyForm,
  formFromEntry,
  buildPatch,
  offPatch,
  validateForm,
  buildRows,
  tierCounts,
  filterRows,
  sortRows,
  nodeSwitches,
  debugCurl,
  generationSinceMs,
  coveringWildcard,
  patchChanges,
} from "./site-cache-model.js";

// The repo root, from internal/webui/static/assets/webdet/.
const ROOT = new URL("../../../../../", import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), "utf8");

// ── Pinned to the sources it mirrors ──────────────────────────────────────

// cfm-edge's rules, as cases its cfm_cache crate is held to
const EDGE_CASES = read("scripts/tests/fixtures/site_cache_cases.txt").split("\n").map((l) => l.split("\t"));

test("the limits of a TTL are cfm-edge's", () => {
  const life = EDGE_CASES.filter((f) => f[0] === "lifetime").map((f) => Number(f[2]));
  assert.ok(life.length > 5, "no lifetime cases");
  assert.deepEqual([MICRO_MIN, MICRO_MAX], [Math.min(...life), Math.max(...life)]);
  for (const t of MICRO_TTLS) assert.ok(runsAsStored(t), t);
});

test("durations and purged paths", () => {
  assert.deepEqual([5, 90, 120, 600, 3600, 5400, 86400].map(durationText), ["5 s", "90 s", "2 min", "10 min", "1 h", "90 min", "24 h"]);
  for (const ok of ["", "  ", "/", "/a/*", "https://a.test/x"]) assert.equal(purgePathError(ok), "", ok);
  for (const bad of ["a", "shop/*", "*"]) assert.notEqual(purgePathError(bad), "", bad);
});

function goMapKeys(src, name) {
  const m = new RegExp(`var ${name} = map\\[string\\]struct\\{\\}\\{([\\s\\S]*?)\\n\\}`).exec(src);
  assert.ok(m, `no ${name} in site_cache.go`);
  // Every quoted key, whatever it holds: a key this regex skipped would drift unseen.
  const keys = [...m[1].matchAll(/"([^"]+)":/g)].map((x) => x[1]).sort();
  assert.ok(keys.length > 0, `no keys in ${name}`);
  for (const k of keys) assert.match(k, /^[a-z0-9_]+$/, `${name}: recipe key ${k}`);
  return keys;
}

test("the recipe lists are site_cache.go's recipe vocabularies", () => {
  const src = read("internal/webdetector/site_cache.go");
  assert.deepEqual([...STATIC_RECIPES].sort(), goMapKeys(src, "staticCacheRecipes"));
  assert.deepEqual([...MICRO_RECIPES].sort(), goMapKeys(src, "microCacheRecipes"));
  assert.ok(MICRO_RECIPES_OFFERED.every((r) => MICRO_RECIPES.includes(r)));
});

test("the limits are site_cache.go's", () => {
  const src = read("internal/webdetector/site_cache.go");
  const constOf = (name) => {
    const m = new RegExp(`const ${name} = (\\d+)`).exec(src);
    assert.ok(m, `no const ${name}`);
    return Number(m[1]);
  };
  assert.equal(MAX_AUTH_COOKIES, constOf("maxSiteCacheAuthCookies"));
  assert.equal(MAX_TRACKING_COOKIES, constOf("maxSiteCacheTrackingCookies"));
  assert.equal(MAX_HOST_LEN, constOf("maxSiteCacheHostLen"));
});

// scripts/tests/fixtures/site_cache_ui_parity.txt: the same cases the daemon
// (site_cache_ui_parity_test.go) and the edge (cfm_cache_ui_parity_test.lua)
// are tested against.
function fixtureCases() {
  const out = [];
  read("scripts/tests/fixtures/site_cache_ui_parity.txt").split("\n").forEach((line, i) => {
    if (!line || line.startsWith("#")) return;
    const parts = line.split("\t");
    assert.equal(parts.length, 3, `fixture line ${i + 1}: want 3 TAB-separated fields`);
    const [kind, raw, want] = parts;
    out.push({ line: i + 1, kind, input: raw === "<empty>" ? "" : raw, want });
  });
  return out;
}

test("the shared ttl / lifetime / host / cookie cases", () => {
  const counts = {};
  for (const c of fixtureCases()) {
    counts[c.kind] = (counts[c.kind] || 0) + 1;
    const where = `line ${c.line} (${c.kind} ${JSON.stringify(c.input)})`;
    if (c.kind === "ttl") {
      const got = parseTTLSeconds(c.input);
      assert.equal(Number.isNaN(got) ? "invalid" : String(got), c.want, where);
    } else if (c.kind === "lifetime") {
      assert.equal(String(microSeconds(c.input)), c.want, where);
    } else if (c.kind === "host") {
      assert.equal(hostError(c.input) === "" ? "ok" : "bad", c.want, where);
    } else if (c.kind === "tracking") {
      assert.equal(trackingCookieError(c.input) === "" ? "ok" : "bad", c.want, where);
      const parsed = parseTrackingCookies(c.input);
      assert.equal(parsed.errors.length === 0 && parsed.names.length === 1 ? "ok" : "bad", c.want, `${where} via parseTrackingCookies`);
    } else if (c.kind === "cookie" || c.kind === "cookieq") {
      const name = c.kind === "cookieq" ? JSON.parse(`"${c.input}"`) : c.input;
      assert.equal(cookieNameError(name) === "" ? "ok" : "bad", c.want, where);
      // ...and through the path that builds what is sent.
      const parsed = parseAuthCookies(name);
      assert.equal(parsed.errors.length === 0 && parsed.names.length === 1 ? "ok" : "bad", c.want, `${where} via parseAuthCookies`);
    } else {
      assert.fail(`${where}: unknown kind`);
    }
  }
  for (const k of ["ttl", "lifetime", "host", "cookie", "cookieq", "tracking"]) assert.ok(counts[k] > 0, `no ${k} cases`);
});

// ── Host / TTL / cookie helpers ───────────────────────────────────────────

test("canonHost folds ASCII only and strips a port and trailing dots", () => {
  assert.equal(canonHost("  Shop.Example.COM.. "), "shop.example.com");
  assert.equal(canonHost("example.com:8443"), "example.com");
  // A Unicode look-alike is not folded into a valid name: K (Kelvin sign) stays.
  assert.equal(canonHost("\u212a.example.com"), "\u212a.example.com");
  assert.notEqual(hostError("\u212a.example.com"), "");
});

test("ttlError allows empty, refuses what the daemon refuses", () => {
  assert.equal(ttlError(""), "");
  assert.equal(ttlError("30s"), "");
  assert.match(ttlError("30"), /invalid TTL/);
  assert.ok(runsAsStored("5s") && runsAsStored("7s") && runsAsStored("24h") && !runsAsStored("1s") && !runsAsStored("2d"));
});

test("cookieNameError refuses Go's whitespace, not JavaScript's", () => {
  assert.notEqual(cookieNameError("a\u00a0b"), ""); // NBSP: unicode.IsSpace
  assert.notEqual(cookieNameError("a\u0085b"), ""); // NEL: unicode.IsSpace, not \s
  assert.equal(cookieNameError("a\ufeffb"), ""); // BOM: \s, not unicode.IsSpace
  assert.notEqual(cookieNameError("x".repeat(257)), "");
  assert.equal(cookieNameError("x".repeat(256)), "");
});

test("parseAuthCookies de-duplicates case-insensitively and caps the list", () => {
  // ASCII fold only, as the daemon: K and the Kelvin sign are two names.
  assert.equal(parseAuthCookies("k, \u212a").names.length, 2);
  const r = parseAuthCookies("app_sess, APP_SESS, other");
  assert.deepEqual(r.names, ["app_sess", "other"]);
  assert.deepEqual(r.errors, []);
  const many = Array.from({ length: MAX_AUTH_COOKIES + 1 }, (_, i) => `c${i}`).join(",");
  assert.match(parseAuthCookies(many).errors.join(" "), /too many auth cookies/);
  assert.equal(parseAuthCookies(Array.from({ length: MAX_AUTH_COOKIES }, (_, i) => `c${i}`).join(",")).errors.length, 0);
});

// ── Form → patch ──────────────────────────────────────────────────────────

test("buildPatch: a new policy sends only what it turns on", () => {
  const f = { ...emptyForm(), host: "Shop.Example.com.", staticOn: true };
  assert.deepEqual(buildPatch(f), { host: "shop.example.com", static: { enabled: true, recipe: "static_lean" } });
  const m = { ...emptyForm(), host: "a.example.com", microOn: true, microRecipe: "micro_aggressive", microTTL: "10S", strictCookies: true, authCookies: "x_sess" };
  assert.deepEqual(buildPatch(m), {
    host: "a.example.com",
    micro: { enabled: true, recipe: "micro_aggressive", ttl: "10s" },
    strict_cookies: true,
    auth_cookies: ["x_sess"],
  });
  // Both off is the explicit opt-out a new host needs.
  assert.deepEqual(buildPatch({ ...emptyForm(), host: "api.example.com" }), {
    host: "api.example.com", static: { enabled: false }, micro: { enabled: false },
  });
});

const STORED = {
  host: "shop.example.com",
  static: { enabled: true, recipe: "static_aggressive", ttl: "7d" },
  micro: { enabled: true, recipe: "micro_safe", ttl: "" },
  strict_cookies: false,
  auth_cookies: ["shop_login"],
  updated_at: "2026-09-23T10:00:00Z",
};

test("buildPatch: an edit sends only the fields that changed", () => {
  const f = formFromEntry(STORED);
  assert.deepEqual(buildPatch(f, STORED), { host: "shop.example.com" }, "untouched: nothing but the host");
  assert.equal(patchChanges(buildPatch(f, STORED)), 0);
  // The empty stored TTL shows as 5 s and is not rewritten.
  assert.equal(f.microTTL, "5s");
  assert.deepEqual(buildPatch({ ...f, microTTL: "10s" }, STORED), { host: "shop.example.com", micro: { ttl: "10s" } });
  assert.deepEqual(buildPatch({ ...f, strictCookies: true }, STORED), { host: "shop.example.com", strict_cookies: true });
  assert.deepEqual(buildPatch({ ...f, authCookies: "shop_login, shop_cart" }, STORED), { host: "shop.example.com", auth_cookies: ["shop_login", "shop_cart"] });
  assert.deepEqual(buildPatch({ ...f, authCookies: "shop_login " }, STORED), { host: "shop.example.com" }, "whitespace only");
  assert.deepEqual(buildPatch({ ...f, authCookies: "" }, STORED), { host: "shop.example.com", auth_cookies: [] }, "clearing is a change");
  assert.deepEqual(buildPatch({ ...f, staticOn: false }, STORED), { host: "shop.example.com", static: { enabled: false } });
  assert.deepEqual(buildPatch({ ...f, microRecipe: "micro_custom" }, STORED), { host: "shop.example.com", micro: { recipe: "micro_custom" } });
});

test("buildPatch: a tier turned on sends its recipe (and TTL); turned off, only enabled", () => {
  const off = { host: "a.com", static: { enabled: false, recipe: "static_lean" }, micro: { enabled: false, recipe: "micro_safe", ttl: "5s" } };
  const f = formFromEntry(off);
  assert.deepEqual(buildPatch({ ...f, microOn: true }, off), { host: "a.com", micro: { enabled: true, recipe: "micro_safe", ttl: "5s" } });
  assert.deepEqual(buildPatch({ ...f, staticOn: true }, off), { host: "a.com", static: { enabled: true, recipe: "static_lean" } });
  // Off again: the stored recipe is kept (no recipe in the patch), so a later
  // re-enable still starts from a fresh generation.
  const on = { host: "a.com", micro: { enabled: true, recipe: "micro_aggressive", ttl: "10s" } };
  assert.deepEqual(buildPatch({ ...formFromEntry(on), microOn: false }, on), { host: "a.com", micro: { enabled: false } });
});

test("buildPatch: a stored cookie name the comma list cannot hold survives an edit", () => {
  const e = { host: "a.com", micro: { enabled: true, recipe: "micro_safe", ttl: "1s" }, auth_cookies: ["a,b"] };
  const f = formFromEntry(e);
  assert.deepEqual(buildPatch({ ...f, microTTL: "5s" }, e), { host: "a.com", micro: { ttl: "5s" } });
});

test("formFromEntry round-trips a stored policy", () => {
  const f = formFromEntry(STORED);
  assert.equal(f.staticRecipe, "static_aggressive");
  assert.equal(f.authCookies, "shop_login");
  assert.equal(formFromEntry({ host: "x.com", micro: { enabled: true, recipe: "micro_safe" } }).microTTL, "5s");
  assert.equal(formFromEntry({ host: "x.com", micro: { enabled: false, recipe: "micro_safe", ttl: "7s" } }).microTTL, "7s");
});

test("offPatch is the explicit opt-out", () => {
  assert.deepEqual(offPatch("*.Example.com"), { host: "*.example.com", static: { enabled: false }, micro: { enabled: false } });
  assert.ok(isOptOut({ static: { enabled: false }, micro: {} }));
  assert.ok(!isOptOut({ static: { enabled: true } }));
});

// ── Validation ────────────────────────────────────────────────────────────

test("validateForm: errors the daemon would return", () => {
  const bad = validateForm({ ...emptyForm(), host: "*.com", staticOn: true });
  assert.match(bad.errors.join(" "), /wildcard needs at least two labels/);
  const out = validateForm({ ...emptyForm(), host: "other.com", staticOn: true }, { inScope: (h) => h === "mine.com" });
  assert.match(out.errors.join(" "), /not one of your vhosts/);
  const ttl = validateForm({ ...emptyForm(), host: "a.com", microOn: true, microTTL: "5 s" });
  assert.match(ttl.errors.join(" "), /Micro TTL/);
  const ck = validateForm({ ...emptyForm(), host: "a.com", microOn: true, authCookies: "ok, a=b" });
  assert.match(ck.errors.join(" "), /Auth cookie "a=b"/);
  assert.deepEqual(validateForm({ ...emptyForm(), host: "a.com", staticOn: true }).errors, []);
});

test("validateForm: warnings for what an operator should know", () => {
  const optout = validateForm({ ...emptyForm(), host: "api.example.com" });
  assert.deepEqual(optout.errors, []);
  assert.match(optout.warnings.join(" "), /opt-out/);
  const snap = validateForm({ ...emptyForm(), host: "a.com", microOn: true, microTTL: "2s" });
  assert.match(snap.warnings.join(" "), /runs as 5 s/);
  const free = validateForm({ ...emptyForm(), host: "a.com", microOn: true, microTTL: "37s" });
  assert.ok(!/Micro TTL/.test(free.warnings.join(" ")), "any time in the range is as good as another");
  const long = validateForm({ ...emptyForm(), host: "a.com", microOn: true, microTTL: "6h" });
  assert.match(long.warnings.join(" "), /after a purge/);
  const strict = validateForm({ ...emptyForm(), host: "a.com", staticOn: true, strictCookies: true });
  assert.match(strict.warnings.join(" "), /micro tier only/);
  const original = { host: "a.com", static: { enabled: false }, micro: { enabled: false, recipe: "micro_safe" } };
  const bump = validateForm({ ...emptyForm(), host: "a.com", staticOn: true, microOn: true }, { original });
  assert.equal(bump.warnings.filter((w) => /empty cache/.test(w)).length, 2);
  // A first micro enable (no stored recipe) has nothing to hide: no new generation.
  const first = validateForm({ ...emptyForm(), host: "a.com", staticOn: true, microOn: true },
    { original: { host: "a.com", static: { enabled: true, recipe: "static_lean" }, micro: { enabled: false } } });
  assert.equal(first.warnings.filter((w) => /empty cache/.test(w)).length, 0);
  // An unloadable host is not a new policy.
  const frozen = validateForm({ ...emptyForm(), host: "old.example.com" }, { unloadable: ["old.example.com"] });
  assert.match(frozen.errors.join(" "), /cannot read/);
  // Stored cookie values the operator did not touch are not re-validated.
  const stored = { host: "a.com", micro: { enabled: false }, auth_cookies: ["a,[b"] };
  assert.deepEqual(validateForm(formFromEntry(stored), { original: stored }).errors, []);
  assert.deepEqual(validateForm(formFromEntry(stored), { original: stored }).warnings.filter((w) => /micro tier only/.test(w)), []);
  const dup = validateForm({ ...emptyForm(), host: "A.com", staticOn: true }, { existing: [{ host: "a.com" }] });
  assert.match(dup.errors.join(" "), /already has a policy: edit it instead/);
  const covered = validateForm({ ...emptyForm(), host: "blog.shop.example.com", staticOn: true },
    { existing: [{ host: "*.example.com" }, { host: "*.shop.example.com" }] });
  assert.match(covered.warnings.join(" "), /covered by \*\.shop\.example\.com: a policy of its own replaces/);
});

test("coveringWildcard picks the most specific armed-or-not wildcard", () => {
  const e = [{ host: "*.example.com" }, { host: "*.shop.example.com" }, { host: "shop.example.com" }];
  assert.equal(coveringWildcard("a.shop.example.com", e), "*.shop.example.com");
  assert.equal(coveringWildcard("blog.example.com", e), "*.example.com");
  assert.equal(coveringWildcard("example.com", e), "", "a wildcard never covers its apex");
  assert.equal(coveringWildcard("*.shop.example.com", e), "*.example.com");
});

// ── Rows ──────────────────────────────────────────────────────────────────

const ENTRIES = [
  { host: "shop.example.com", static: { enabled: true, recipe: "static_lean" }, micro: { enabled: true, recipe: "micro_safe", ttl: "7s" }, generation: 1758600000000, updated_at: "2026-09-23T10:00:00Z" },
  { host: "*.example.com", static: { enabled: true, recipe: "static_lean" }, micro: { enabled: false }, generation: 3, updated_at: "2026-09-22T10:00:00Z" },
  { host: "api.example.com", static: { enabled: false }, micro: { enabled: false }, generation: 5, updated_at: "bad" },
  { host: "other.net", static: { enabled: false }, micro: { enabled: true, recipe: "micro_aggressive", ttl: "30s", }, auth_cookies: ["sid_x"], generation: 7 },
];
const STATS = [
  { host: "shop.example.com", hit: 90, miss: 10, cacheable_total: 100, hit_ratio_pct: 90 },
  { host: "*.example.com", hit: 0, miss: 0, bypass: 4, cacheable_total: 0, hit_ratio_pct: 0 },
];

test("buildRows joins the stats by policy key", () => {
  const rows = buildRows(ENTRIES, STATS);
  const byHost = Object.fromEntries(rows.map((r) => [r.host, r]));
  assert.equal(byHost["shop.example.com"].hitPct, 90);
  assert.equal(byHost["shop.example.com"].microSecs, 7);
  assert.equal(byHost["*.example.com"].hitPct, null, "nothing cacheable yet → no ratio");
  assert.ok(byHost["*.example.com"].wildcard);
  assert.ok(byHost["api.example.com"].optOut);
  assert.equal(byHost["api.example.com"].updatedMs, 0);
  assert.deepEqual(tierCounts(rows), { all: 4, static: 2, micro: 2, optout: 1 });
});

test("filterRows: quick filter, covering wildcard, search", () => {
  const rows = buildRows(ENTRIES, STATS);
  const hosts = (rs) => rs.map((r) => r.host).sort();
  assert.deepEqual(hosts(filterRows(rows, { quick: "micro" })), ["other.net", "shop.example.com"]);
  assert.deepEqual(hosts(filterRows(rows, { quick: "optout" })), ["api.example.com"]);
  // A vhost filter shows its own policy and every wildcard covering it.
  assert.deepEqual(hosts(filterRows(rows, { vhost: "Shop.Example.com" })), ["*.example.com", "shop.example.com"]);
  assert.deepEqual(hosts(filterRows(rows, { vhost: "blog.example.com" })), ["*.example.com"]);
  assert.deepEqual(hosts(filterRows(rows, { search: "sid_x" })), ["other.net"]);
});

test("sortRows: by column, host breaks ties, no ratio sorts last when descending", () => {
  const rows = buildRows(ENTRIES, STATS);
  assert.deepEqual(sortRows(rows, "host").map((r) => r.host), ["*.example.com", "api.example.com", "other.net", "shop.example.com"]);
  assert.deepEqual(sortRows(rows, "hit", "desc").map((r) => r.host).slice(0, 1), ["shop.example.com"]);
  assert.deepEqual(sortRows(rows, "ttl", "desc").map((r) => r.host).slice(0, 2), ["other.net", "shop.example.com"]);
  assert.deepEqual(sortRows(rows, "bogus").map((r) => r.host), sortRows(rows, "host").map((r) => r.host));
});

// ── Node switches, the debug command, generations ─────────────────────────

test("nodeSwitches reads the list response's switches, else unknown", () => {
  const list = (switches) => ({ rows: [], switches });
  assert.deepEqual(nodeSwitches(list({ site_cache: true, micro_cache_enforce: false })), { siteCache: true, microEnforce: false });
  assert.deepEqual(nodeSwitches(list({ site_cache: false, micro_cache_enforce: true })), { siteCache: false, microEnforce: true });
  // No pair, or not a well-formed one: unknown, never a default.
  assert.equal(nodeSwitches({ rows: [] }), null);
  assert.equal(nodeSwitches(list(null)), null);
  assert.equal(nodeSwitches(list({ site_cache: true })), null);
  assert.equal(nodeSwitches(list({ site_cache: "1", micro_cache_enforce: "0" })), null);
  assert.equal(nodeSwitches(null), null);
});

test("debugCurl builds the runbook command for a valid host only", () => {
  assert.equal(
    debugCurl("*.Example.com", "/a b'c"),
    "curl -gsk -o /dev/null -D - -H 'X-CFM-Cache-Debug: 1' -H 'Accept-Encoding: gzip, br' --resolve www.example.com:9043:VHOST_IP 'https://www.example.com:9043/a%20b%27c'",
  );
  assert.match(debugCurl("shop.example.com", "p"), /:9043\/p'$/);
  assert.match(debugCurl("shop.example.com", "/a[1]{x,y}"), /^curl -g/, "-g: no URL globbing");
  // A wildcard's example sub-host is one without an exact policy of its own.
  assert.match(debugCurl("*.example.com", "/", ["www.example.com"]), /--resolve cfm-check\.example\.com:9043:/);
  assert.match(debugCurl("*.example.com", "/", ["www.example.com", "cfm-check.example.com"]), /--resolve cfm-check2\.example\.com:9043:/);
  assert.equal(debugCurl("bad host; rm -rf /"), "");
  assert.equal(debugCurl(""), "");
});

test("generationSinceMs: a wall-clock generation is a time, a counter is not", () => {
  const now = Date.parse("2026-09-23T12:00:00Z");
  assert.equal(generationSinceMs(1758600000000, now), 1758600000000);
  assert.equal(generationSinceMs(7, now), null);
  assert.equal(generationSinceMs(999999999999, now), null, "below the daemon's 1e12 floor: a legacy counter");
  assert.equal(generationSinceMs(now + 2 * 86400000, now), null);
});

// ── Tracking cookies ──────────────────────────────────────────────────────

test("TRACKING_SESSION_WORDS is site_cache.go's siteCacheTrackingSessionWords", () => {
  const src = read("internal/webdetector/site_cache.go");
  const m = /var siteCacheTrackingSessionWords = \[\]string\{([\s\S]*?)\n\}/.exec(src);
  assert.ok(m, "no siteCacheTrackingSessionWords in site_cache.go");
  const words = [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
  assert.deepEqual([...TRACKING_SESSION_WORDS], words);
  const p = /var siteCacheTrackingSessionPrefixes = \[\]string\{([\s\S]*?)\n\}/.exec(src);
  assert.ok(p, "no siteCacheTrackingSessionPrefixes in site_cache.go");
  assert.deepEqual([...TRACKING_SESSION_PREFIXES], [...p[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]));
  const e = /var siteCacheTrackingSessionExact = map\[string\]struct\{\}\{([\s\S]*?)\n\}/.exec(src);
  assert.ok(e, "no siteCacheTrackingSessionExact in site_cache.go");
  assert.deepEqual([...TRACKING_SESSION_EXACT].sort(), [...e[1].matchAll(/"([^"]+)":/g)].map((x) => x[1]).sort());
});

test("BUILTIN_TRACKING lists cfm-edge's built-in tracking names", () => {
  // the names a strict site lets by and any site has taken out of an answer; the ones it only lets by aside
  const last = (f) => f[f.length - 1];
  const strictOk = new Set(EDGE_CASES.filter((f) => f[0] === "page" && f[1] === "s" && last(f) === "ok").map((f) => f[6].split("=")[0]));
  const letBy = ["__cmp", "_dc_gtm_", "_ga_", "_gac_", "_gcl_", "_hj", "euconsent", "euconsent-v2"];
  const edge = EDGE_CASES.filter((f) => f[0] === "set" && last(f) === "tracking").map((f) => f[3].split("=")[0])
    .filter((n) => strictOk.has(n) && !letBy.includes(n) && !n.startsWith("cmplz_"));
  const page = BUILTIN_TRACKING.flatMap((b) => b.names).filter((n) => !n.includes("<"));
  assert.ok(page.length > 15);
  assert.deepEqual([...new Set(edge)].sort(), page.sort());
});

test("the presets are valid tracking names and none is built in", () => {
  const builtin = new Set(BUILTIN_TRACKING.flatMap((b) => b.names));
  for (const p of TRACKING_PRESETS) {
    for (const n of p.names) {
      assert.equal(trackingCookieError(n), "", `${p.key}: ${n}`);
      assert.ok(!builtin.has(n), `${p.key}: ${n} is built in already`);
    }
  }
});

test("parseTrackingCookies: case-sensitive dedup, sorted, refuses an auth-list overlap", () => {
  assert.deepEqual(parseTrackingCookies(" _clsk, _clck, _clck, _CLCK ").names, ["_CLCK", "_clck", "_clsk"]);
  const r = parseTrackingCookies("_clck, my_id", ["MY_ID"]);
  assert.deepEqual(r.names, ["_clck"]);
  assert.match(r.errors.join(" "), /also on this vhost's auth cookies/);
});

test("presetState / togglePreset drive the editor's tracking menu", () => {
  assert.deepEqual(presetState(""), { clarity: "none", hotjar: "none" });
  assert.deepEqual(presetState("_clck"), { clarity: "some", hotjar: "none" });
  let csv = togglePreset("_x_id", "clarity", true);
  assert.equal(csv, "_x_id, _clck, _clsk");
  assert.equal(presetState(csv).clarity, "all");
  assert.equal(togglePreset(togglePreset(csv, "clarity", true), "clarity", false), "_x_id");
});

test("tracking cookies in the form: patch, validation, generation warning", () => {
  const entry = { host: "a.com", micro: { enabled: true, recipe: "micro_safe", ttl: "5s" }, tracking_cookies: ["_clck"] };
  const f = formFromEntry(entry);
  assert.equal(f.trackingCookies, "_clck");
  assert.equal(buildPatch(f, entry).tracking_cookies, undefined, "untouched → not sent");
  f.trackingCookies = "_clck, _clsk";
  assert.deepEqual(buildPatch(f, entry).tracking_cookies, ["_clck", "_clsk"]);
  assert.match(validateForm(f, { original: entry }).warnings.join(" "), /new generation/);
  f.trackingCookies = "";
  assert.deepEqual(buildPatch(f, entry).tracking_cookies, [], "cleared → an empty list");
  f.trackingCookies = "PHPSESSID";
  assert.match(validateForm(f, { original: entry }).errors.join(" "), /Tracking cookie "PHPSESSID"/);
  const nf = { ...emptyForm(), host: "b.com", microOn: true, trackingCookies: "_clck" };
  assert.deepEqual(buildPatch(nf).tracking_cookies, ["_clck"]);
  assert.equal(buildPatch({ ...nf, trackingCookies: "" }).tracking_cookies, undefined);
});

test("old copy, auto-purge and presets in a patch", () => {
  const f = { ...emptyForm(), host: "a.com", microOn: true, microTTL: "5m" };
  assert.deepEqual(buildPatch(f), { host: "a.com", micro: { enabled: true, recipe: "micro_safe", ttl: "5m" } }, "what is not said is the daemon's");
  const g = { ...f, microStale: "1H", autoPurge: "orders" };
  assert.deepEqual(buildPatch(g), { host: "a.com", micro: { enabled: true, recipe: "micro_safe", ttl: "5m", stale: "1h" }, auto_purge: "orders" });
  assert.ok(!("auto_purge" in buildPatch({ ...g, host: "*.a.com" })), "never for a wildcard");
  const stored = { host: "a.com", static: { enabled: false }, micro: { enabled: true, recipe: "micro_safe", ttl: "5m", stale: "1h" }, auto_purge: "saves" };
  assert.deepEqual(buildPatch(formFromEntry(stored), stored), { host: "a.com" }, "nothing changed, nothing sent");
  assert.deepEqual(buildPatch({ ...formFromEntry(stored), microStale: "", autoPurge: "off" }, stored), { host: "a.com", micro: { stale: "" }, auto_purge: "off" });
  for (const [stale, bad] of [["", false], ["1h", false], ["24h", true], ["4s", true], ["x", true], ["23h", false]]) {
    assert.equal(validateForm({ ...f, microStale: stale }).errors.length > 0, bad, stale);
  }
  assert.equal(presetName({ ttl: "300s", stale: "60m", autoPurge: "saves" }), "normal");
  assert.equal(presetName({ ttl: "1m", stale: "", autoPurge: "off" }), "safe");
  assert.equal(presetName({ ttl: "7s", stale: "", autoPurge: "" }), "");
  assert.equal(Object.keys(PRESETS).length, 4);
  const [row] = buildRows([{ ...stored, generation: 1e12 + 5, page_generation: 1e12 + 9 }], []);
  assert.equal(row.generation, 1e12 + 9);
});

test("a site's numbers", () => {
  const v = historyView({ host: "a.com", auto_purges: 2, static: { people: { copy: 5 }, bots: { copy: 1 }, bytes: 500, saved_seconds: null },
    pages: { people: { copy: 3, old: 1, fetched: 4, passed: 2 }, bots: { copy: 0, fetched: 7 }, bytes: 1000, people_copy_pct: 40, saved_seconds: 3.5, why: { auth: 2, zz: 1 } } });
  assert.deepEqual(v, { host: "a.com", peopleCopies: 4, peopleOld: 1, peopleAll: 10, peoplePct: 40, botCopies: 0, botAll: 7, staticCopies: 6,
    bytes: 1500, seconds: 3.5, purges: 2, why: ["logged in, or a cart: 2", "zz: 1"] });
  assert.equal(historyView({ host: "b.com" }).seconds, null, "not measured is not 0");
  assert.deepEqual([500, 2.5e6, 3e9].map(bytesText), ["1 kB", "2.5 MB", "3.0 GB"]);
});

test("the cookies that keep pages out", () => {
  const rows = cookieRows([
    { host: "a.com", cookies: [{ cookie: "PHPSESSID", how: "auth", pages: 5, why_not: "a login" }, { cookie: "_clck", how: "set", pages: 9, ignore: "_clck" }], cookies_other: 7 },
    { host: "b.com", cookies: [{ cookie: "cmplz_*", how: "auth", pages: 8, ignore: "cmplz_*" }, { cookie: "_x", how: "strict", pages: 1, listed: true }] },
    { host: "c.com" },
  ]);
  assert.deepEqual(rows.map((r) => [r.host, r.cookie, r.pages, r.ignore, r.listed, r.whyNot]), [
    ["a.com", "_clck", 9, "_clck", false, ""], ["b.com", "cmplz_*", 8, "cmplz_*", false, ""], ["a.com", "", 7, "", false, ""],
    ["a.com", "PHPSESSID", 5, "", false, "a login"], ["b.com", "_x", 1, "", true, ""]]);
  assert.deepEqual(cookieRows(null), []);
  assert.match(ignoreText(rows[1]).button, /whatever the visitor answered/);
  assert.match(ignoreText(rows[1]).ask, /ONLY if .*everything denied/);
  assert.equal(ignoreText(rows[0]).button, "Ignore it");
  assert.match(ignoreText(rows[0]).ask, /_clck on a\.com/);
});

test("one more tracking cookie keeps the ones that are there", () => {
  const entry = { tracking_cookies: ["_clck", "_hj*"] };
  assert.deepEqual(withTracking(entry, "cmplz_*"), ["_clck", "_hj*", "cmplz_*"]);
  assert.deepEqual(withTracking(entry, "_clck"), ["_clck", "_hj*"]);
  assert.deepEqual(withTracking({}, "x_y"), ["x_y"]);
  assert.deepEqual(entry.tracking_cookies, ["_clck", "_hj*"], "the entry stays as it was");
});

// ── Who would gain, and the trials ───────────────────────────────────────

test("candidateView: shares of people's pages, and who is logged in", () => {
  const v = candidateView({ host: "a.gr", people: 200, people_could: 90, bots: 5, logged_in: 100, avg_ms: 1234, saved_seconds: 7560 });
  assert.deepEqual(v, { host: "a.gr", people: 200, bots: 5, couldPct: 45, saved: "2.1 h", takes: "1.2 s", loggedInPct: 50, note: "50 % by people logged in" });
  assert.equal(candidateView({ host: "b.gr", bots: 5 }).couldPct, null);
  assert.deepEqual([hoursText(8), hoursText(90), hoursText(3600), hoursText(undefined)], ["8 s", "2 min", "1.0 h", "0 s"]);
});

test("trialView: where the pages went", () => {
  const since = "2026-12-29T10:00:00Z";
  const row = { host: "a.gr", trial: { since, copies: 50, first: 30, cookie: 100, other: 20, freed: 40, saved_seconds: 60, freed_seconds: 120, bots: 10, bots_copies: 3,
    why: { auth: 80, "uncacheable/setcookie": 20 }, cookies: [{ cookie: "PHPSESSID", how: "set", pages: 60, why_not: "x" }] } };
  const v = trialView(row, Date.parse("2026-12-30T11:00:00Z"));
  assert.deepEqual([v.day, v.people, v.enough, v.copyPct, v.freedPct, v.saved, v.freed, v.botPct], [2, 200, true, 25, 45, "1 min", "3 min", 30]);
  assert.deepEqual(v.parts.map((p) => p.pct), [25, 15, 50, 10]);
  assert.equal(v.why[0], "logged in, or a cart: 80");
  assert.match(v.cookies[0].advice, /opens a session/);
  const empty = trialView({ host: "b.gr", trial: { since } }, Date.parse(since));
  assert.deepEqual([empty.day, empty.people, empty.judged, empty.copyPct, empty.freedPct, empty.botPct], [1, 0, 0, null, null, null]);
  const bots = trialView({ host: "c.gr", trial: { since, bots: 50, bots_copies: 30 } });
  assert.deepEqual([bots.people, bots.judged, bots.botPct], [0, 50, 60]);
});

test("cookieAdvice never offers to ignore a session, a login or a cart", () => {
  for (const cookie of ["PHPSESSID", "wordpress_logged_in_*", "wp_woocommerce_session_*", "woocommerce_cart_hash", "woocommerce_recently_viewed", "ocsessid"]) {
    for (const how of ["auth", "set"]) assert.doesNotMatch(cookieAdvice({ cookie, how, why_not: "a session" }), /can go on/);
  }
  assert.match(cookieAdvice({ cookie: "_clck", how: "set", ignore: "_clck" }), /_clck can go on/);
});

test("a site on trial is no opt-out", () => {
  const e = { host: "a.gr", static: { enabled: false }, micro: { enabled: false }, trial_since: "2026-12-29T10:00:00Z" };
  assert.ok(!isOptOut(e));
  const [r] = buildRows([e], []);
  assert.deepEqual([r.trial, r.optOut, r.microOn], [true, false, false]);
});

test("the \"recently viewed\" switch: only when it changed, with the page cache, never for a wildcard", () => {
  const f = formFromEntry(STORED);
  assert.equal(f.ignoreViewed, false);
  assert.deepEqual(buildPatch({ ...f, ignoreViewed: true }, STORED), { host: "shop.example.com", ignore_recently_viewed: true });
  const on = { ...STORED, ignore_recently_viewed: true };
  assert.deepEqual(buildPatch(formFromEntry(on), on), { host: "shop.example.com" });
  assert.deepEqual(buildPatch({ ...formFromEntry(on), ignoreViewed: false }, on), { host: "shop.example.com", ignore_recently_viewed: false });
  const fresh = { ...emptyForm(), host: "a.gr", microOn: true, ignoreViewed: true };
  assert.equal(buildPatch(fresh).ignore_recently_viewed, true);
  assert.ok(!("ignore_recently_viewed" in buildPatch({ ...fresh, host: "*.a.gr" })));
  assert.ok(!("ignore_recently_viewed" in buildPatch({ ...fresh, microOn: false })));
  assert.match(validateForm({ ...fresh, authCookies: "Woocommerce_recently_viewed" }).errors.join(), /take it off/);
  assert.equal(validateForm(fresh).errors.length, 0);
  assert.match(cookieAdvice({ cookie: "woocommerce_recently_viewed", how: "set", setting: "ignore_recently_viewed", why_not: "x" }), /can ignore it/);
  assert.ok(validateForm({ ...formFromEntry(STORED), ignoreViewed: true }, { original: STORED }).warnings.some((w) => /recently viewed/.test(w)));
  assert.equal(buildRows([on], [])[0].ignoreViewed, true);
  const [c] = cookieRows([{ host: "a.gr", cookies: [{ cookie: "woocommerce_recently_viewed", how: "set", pages: 2, setting: "ignore_recently_viewed" }] }]);
  assert.equal(c.setting, "ignore_recently_viewed");
});

test("cacheTotals adds up the window, and counts the sites that are on and on trial", () => {
  const rows = [
    { host: "a.gr", pages: { people: { copy: 30, old: 10, fetched: 40, passed: 20 }, bots: {}, bytes: 2e6, fetch_ms: 60000, saved_seconds: 90 }, static: { people: { copy: 5 }, bots: {}, bytes: 1e6, fetch_ms: 0, saved_seconds: null } },
    { host: "b.gr", pages: { people: { fetched: 100 }, bots: {}, fetch_ms: 60000, saved_seconds: 0 } },
  ];
  const on = { micro: { enabled: true, recipe: "micro_safe" } };
  const t = cacheTotals(rows, [{ host: "a.gr", ...on }, { host: "b.gr", ...on }, { host: "c.gr", trial_since: "2026-12-29T10:00:00Z" }, { host: "d.gr" }],
    [{ host: "a.gr", people: 100, copies: 40 }, { host: "b.gr", people: 100, copies: 0 }]);
  assert.deepEqual([t.on, t.trial, t.copies, t.people, t.pct, t.savedText, t.fetchedText, t.bytesText], [2, 1, 40, 200, 20, "2 min", "2 min", "3.0 MB"]);
  assert.equal(cacheTotals([], []).pct, null);
  assert.deepEqual([24, 48, 168, 720].map(windowText), ["24 h", "48 h", "7 days", "30 days"]);
});

test("siteView shows the daemon's word with the site's numbers and lifetime", () => {
  const e = { host: "a.gr", micro: { enabled: true, recipe: "micro_safe", ttl: "2m", stale: "10m" } };
  const set = { host: "a.gr", micro: { ttl: "5m", stale: "1h" }, auto_purge: "saves" };
  const v = siteView({ host: "a.gr", state: "little", people: 10, copies: 1, step: "longer", say: "x", set }, { host: "a.gr", pages: { people: { copy: 1, fetched: 9, passed: 90 }, people_copy_pct: 1, saved_seconds: 5400 } }, e);
  assert.deepEqual([v.state, v.pill, v.copyPct, v.people, v.saved, v.live], ["gains little", "warn", 10, 10, "1.5 h", "2 min, old copy 10 min"]);
  const quiet = siteView({ host: "a.gr", state: "quiet" }, undefined, e);
  assert.deepEqual([quiet.copyPct, quiet.people, quiet.saved], [null, 0, null]);
  assert.match(longerText(set), /a\.gr's pages: 5 min, and the old copy for up to 1 h more.*owner saves/);
  assert.doesNotMatch(longerText({ host: "a.gr", micro: { ttl: "1h" } }), /old copy|owner saves/);
});
