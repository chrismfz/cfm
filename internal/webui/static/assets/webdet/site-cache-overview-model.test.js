// The front of the Site cache page: the row of each site, and the switches' patches.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PRESETS } from "./site-cache-model.js";
import { filesGlance, filesPatch, freshOf, freshPatch, glance, overviewCounts, overviewRows, overviewShown, pagesAllowed, pagesOnPatch, workText } from "./site-cache-overview-model.js";
import { siteCacheMixin } from "./feature-site-cache.js";
import { siteCacheSiteMixin } from "./feature-site-cache-site.js";
import { siteCacheOverviewMixin } from "./feature-site-cache-overview.js";

const NOW = Date.parse("2026-12-31T12:00:00Z");
const ago = (h) => new Date(NOW - h * 3600000).toISOString();
const on = (host, extra = {}) => ({ host, static: { enabled: true, recipe: "static_lean" }, micro: { enabled: true, recipe: "micro_safe", ttl: "60s" }, ...extra });
const pages = (copy, fetched, passed = 0, parts = 0, extra = {}) => ({ people: { copy, fetched, passed, parts }, bots: {}, fetch_ms: fetched * 500, fetch_n: fetched, saved_seconds: copy / 2, ...extra });

const DATA = {
  entries: [on("good.gr"), on("short.gr"), on("session.gr"), on("slow.gr"), on("new.gr"), { host: "files.gr", static: { enabled: true, recipe: "static_lean" }, micro: {} },
    { host: "off.gr", static: {}, micro: {} }, { host: "young.gr", trial_since: ago(5) }, { host: "tried.gr", trial_since: ago(30) }, on("*.wild.gr"), on("www.twin.gr")],
  history: [{ host: "good.gr", pages: pages(70, 30) }, { host: "short.gr", pages: pages(27, 63, 14, 4) }, { host: "slow.gr", pages: pages(1, 99, 0, 0, { fetch_ms: 99 * 10600 }) }],
  advice: [{ host: "good.gr", state: "good", pages: 100, copies: 70 }, { host: "session.gr", state: "little", step: "session", cookie: "PHPSESSID", pages: 100, copies: 1 },
    { host: "short.gr", state: "some", step: "longer", pages: 100, copies: 27, policy_updated_at: "u", set: { host: "short.gr", micro: { ttl: "5m", stale: "1h" } } },
    { host: "slow.gr", state: "little", pages: 100, copies: 1 }, { host: "new.gr", state: "few", step: "wait" }],
  gain: [{ host: "tried.gr", trial: { since: ago(30), copies: 22, first: 78 } }, { host: "young.gr", trial: { since: ago(5) } },
    { host: "could.gr", people: 1000, people_could: 400, bots: 0, avg_ms: 400, saved_seconds: 3600 }, { host: "almost.gr", people: 1000, people_could: 400, bots: 0, avg_ms: 400, saved_seconds: 3599 }, { host: "small.gr", people: 90, people_could: 80, avg_ms: 400, saved_seconds: 9 }],
  vhosts: ["plain.gr", "a.wild.gr", "twin.gr"],
};
const rowsOf = (extra = {}) => new Map(overviewRows({ ...DATA, ...extra }, NOW).map((r) => [r.host, r]));

test("a row for each site: what is seen, and one step", () => {
  const r = rowsOf();
  const of = (h) => [r.get(h).say, r.get(h).act, r.get(h).look];
  assert.deepEqual(of("good.gr"), ["Works well", "open", false]);
  assert.deepEqual([r.get("good.gr").pct, r.get("good.gr").width], ["70 %", 70]);
  assert.deepEqual(of("short.gr"), ["Copies end after 1 min, before the next visitor comes", "longer", true]);
  assert.deepEqual([r.get("short.gr").button, r.get("short.gr").pct], ["Keep them 5 min", "27 %"]); // whole pages: 27 of 100
  assert.deepEqual(of("session.gr"), ["The site opens a session for its visitors", "how", true]);
  assert.deepEqual(of("slow.gr"), ["The site itself is slow: 10.6 s a page. A cache does not fix that", "open", true]);
  assert.deepEqual(of("new.gr"), ["Changed less than a day ago: look again tomorrow", "open", false]);
  assert.deepEqual(of("files.gr"), ["Files only", "open", false]);
  assert.deepEqual(of("off.gr"), ["Turned off: nothing of it is stored", "open", false]);
  assert.deepEqual(of("young.gr"), ["On trial: look again when it has run for a day", "how", false]);
  assert.deepEqual(of("tried.gr"), ["Tried: 22 of 100 pages would have been a copy", "result", true]);
  assert.deepEqual([...of("could.gr"), r.get("could.gr").worth], ["Could gain: at most 40 of 100 pages, 1.0 h a day. A trial tells", "trial", false, true]);
  assert.equal(r.get("almost.gr").worth, false);
  assert.deepEqual([...of("small.gr"), r.get("small.gr").worth], ["Pages would gain little: at most 9 s a day", "open", false, false]);
  assert.deepEqual(of("plain.gr"), ["Not tried yet", "open", false]);
  assert.deepEqual(of("a.wild.gr"), ["By the settings of *.wild.gr", "open", false]);
  assert.deepEqual([r.has("twin.gr"), r.has("www.twin.gr")], [false, true]); // one site, by the name that has its policy
});

test("numbers that did not load are not told as none", () => {
  const r = rowsOf({ history: null, advice: null, gain: null });
  assert.deepEqual([r.get("good.gr").say, r.get("good.gr").pct, r.get("plain.gr").say], ["On", "-", ""]);
  assert.deepEqual([r.get("tried.gr").say, r.get("young.gr").say], ["Tried for a day", "On trial"]);
  assert.deepEqual(workText([{ pages: { saved_seconds: null }, static: {} }]), { all: "-", sub: "- files · - pages" });
});

test("the tabs and the search", () => {
  const rows = overviewRows(DATA, NOW);
  const n = overviewCounts(rows);
  assert.deepEqual([n.look, n.on, n.worth, n.all, n.trial], [4, 8, 1, 16, 2]);
  assert.ok(rows.slice(0, 4).every((r) => r.look));
  assert.deepEqual(overviewShown(rows, "worth").map((r) => r.host), ["could.gr"]);
  assert.deepEqual(overviewShown(rows, "worth", "Fi-les").map((r) => r.host), ["files.gr"]); // among all, however it is spelled
});

test("a site's owner: the pages only after a day's trial, or where they were on", () => {
  const may = (e) => pagesAllowed(e, { scoped: true }, NOW);
  assert.deepEqual([null, { host: "a.gr" }, { trial_since: ago(23) }, { trial_since: ago(24) }, { pages_tried: true }, on("a.gr")].map(may), [false, false, false, true, true, true]);
  assert.equal(pagesAllowed(null, {}, NOW), true);
  const r = rowsOf({ scoped: true });
  assert.deepEqual([r.get("plain.gr").act, r.get("plain.gr").allowed, r.get("tried.gr").allowed, r.get("off.gr").act], ["trial", false, true, "open"]);
  // the same day as the daemon's
  const go = readFileSync(new URL("../../../../../internal/webdetector/site_cache.go", import.meta.url), "utf8");
  assert.match(go, /const siteCacheScopedTrial = 24 \* time\.Hour/);
  assert.match(go, /PagesTried\s+bool\s+`json:"pages_tried,omitempty"`/);
});

test("what the switches send: only what was decided", () => {
  assert.deepEqual(pagesOnPatch("a.gr", null), { host: "a.gr", preset: "normal" });
  assert.deepEqual(pagesOnPatch("a.gr", { micro: { enabled: false, recipe: "micro_safe", ttl: "10m" } }), { host: "a.gr", micro: { enabled: true } });
  assert.deepEqual(filesPatch("a.gr", true, null), { host: "a.gr", static: { enabled: true, recipe: "static_lean" } });
  assert.deepEqual(filesPatch("a.gr", false, on("a.gr")), { host: "a.gr", static: { enabled: false } });
  assert.deepEqual(freshPatch(on("a.gr"), "normal"), { host: "a.gr", micro: { ttl: "5m", stale: "1h" }, auto_purge: "saves" });
  // it was told not to empty itself at a lifetime a person notices: that stays
  assert.deepEqual(freshPatch(on("a.gr", { micro: { enabled: true, ttl: "5m", stale: "1h" } }), "long"), { host: "a.gr", micro: { ttl: "1h", stale: "6h" } });
  assert.deepEqual(freshPatch(on("*.a.gr"), "normal"), { host: "*.a.gr", micro: { ttl: "5m", stale: "1h" } });
  for (const k of ["safe", "normal", "long"]) assert.equal(freshOf({ micro: { ttl: PRESETS[k].ttl, stale: PRESETS[k].stale }, auto_purge: "orders" }), k);
  assert.equal(freshOf({ micro: { ttl: "7m" } }), "");
});

test("one site at a glance", () => {
  const g = glance(DATA.history[1]);
  assert.deepEqual([g.pct, g.all, g.takes, g.parts.map((p) => `${p.key} ${p.pct}`)], ["27 %", "100", "0.50 s", ["copy 27 %", "fetched 63 %", "passed 10 %"]]);
  assert.deepEqual([glance(null), glance({ pages: { people: { passed: 3, parts: 3 } } }), filesGlance({})], [null, null, null]);
  assert.equal(filesGlance({ static: { people: { copy: 90, fetched: 5 }, bots: { copy: 4, fetched: 1 } } }).pct, "94 %");
  assert.deepEqual(workText([{ pages: { saved_seconds: 3600 }, static: { saved_seconds: 7200 } }, { pages: { saved_seconds: null } }]), { all: "3.0 h", sub: "2.0 h files · 1.0 h pages" });
});

test("the page names nothing that its code does not have", () => {
  const html = readFileSync(new URL("../../webdetector/site-cache/index.html", import.meta.url), "utf8");
  const has = new Set([siteCacheMixin, siteCacheSiteMixin, siteCacheOverviewMixin].flatMap((m) => [...Object.keys(m.data()), ...Object.keys(m.computed), ...Object.keys(m.methods)]));
  const used = new Set([...html.matchAll(/(?<![\w.-])(sc[A-Z]\w*|\w+SC[A-Z]?\w*)\b/g)].map((m) => m[1]));
  assert.ok(used.size > 60);
  assert.deepEqual([...used].filter((n) => !has.has(n)), []);
});

test("a slow site keeps its own step", () => {
  const slow = { host: "short.gr", pages: pages(27, 63, 10, 0, { fetch_ms: 63 * 4000 }) };
  const r = rowsOf({ history: [slow], gain: [{ host: "could.gr", people: 1000, people_could: 400, bots: 0, avg_ms: 9000, saved_seconds: 9000 }] });
  assert.deepEqual([r.get("short.gr").say, r.get("short.gr").act], ["Copies end after 1 min, before the next visitor comes. The site is slow too: 4.0 s a page", "longer"]);
  assert.deepEqual([r.get("could.gr").act, r.get("could.gr").worth], ["trial", true]);
});

test("a site that a wildcard covers shows its switches; one whose settings cannot be read is not untried", () => {
  const r = rowsOf({ scoped: true, vhosts: ["a.wild.gr", "frozen.gr"], unloadable: ["frozen.gr"] });
  assert.deepEqual([r.get("a.wild.gr").files, r.get("a.wild.gr").pages, r.get("a.wild.gr").act], [true, true, "open"]);
  assert.deepEqual([r.get("frozen.gr").frozen, r.get("frozen.gr").act, /cannot read/.test(r.get("frozen.gr").say)], [true, "open", true]);
});

test("unreadable settings: by either name, and slow besides", () => {
  const gain = [{ host: "x.gr", people: 100, people_could: 0, bots: 0, avg_ms: 4000, saved_seconds: 0 }];
  const r = rowsOf({ vhosts: ["x.gr"], unloadable: ["www.x.gr"], gain, scoped: true }).get("x.gr");
  assert.deepEqual([r.frozen, r.act, /cannot read .* The site is slow too/.test(r.say)], [true, "open", true]);
});

test("a site below the bar: what it could save, without a verdict that the number denies", () => {
  const say = (g, extra) => { const r = rowsOf({ gain: [{ host: "x.gr", bots: 0, avg_ms: 400, ...g }], ...extra }).get("x.gr"); return [r.say, r.look, r.worth]; };
  assert.deepEqual(say({ people: 100000, people_could: 10000, saved_seconds: 5000 }), ["Could gain: at most 10 of 100 pages, 1.4 h a day", false, false]);
  assert.deepEqual(say({ people: 0, people_could: 0, bots: 9000, saved_seconds: 5000 }), ["Could gain: at most 1.4 h a day, of bots", false, false]);
  assert.deepEqual(say({ people: 50, people_could: 0, saved_seconds: 0 }), ["Pages would gain little", false, false]);
  assert.deepEqual(say({ people: 300, people_could: 120, saved_seconds: 1200 }, { gainHours: 3 }), ["Could gain: at most 40 of 100 pages, 20 min in the 3 h counted so far", false, false]);
  assert.deepEqual(say({ people: 500, people_could: 200, avg_ms: 4000, saved_seconds: 1800 }),
    ["The site itself is slow: 4.0 s a page. A cache does not fix that. Pages would gain little: at most 30 min a day", true, false]);
  assert.deepEqual(say({ people: 0, people_could: 0, saved_seconds: 0 }), ["Not tried yet", false, false]);
});
