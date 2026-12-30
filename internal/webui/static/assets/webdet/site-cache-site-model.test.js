// One site's card: what is found by a part of its name, and what the daemon's numbers say.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chartView, knownSites, niceTop, pctText, pickSites, siteActions, siteReport } from "./site-cache-site-model.js";

const on = (host, micro = { enabled: true, ttl: "2m", stale: "10m" }, more = {}) => ({ host, static: { enabled: true }, micro, ...more });
const off = { host: "out.gr", static: { enabled: false }, micro: { enabled: false } };
const row = {
  host: "e-nautilia.gr", auto_purges: 52,
  pages: { people: { copy: 60, old: 10, fetched: 20, passed: 20, parts: 10 }, bots: { copy: 1, fetched: 9 }, bytes: 3e9, fetch_ms: 24000, fetch_n: 30, saved_seconds: 3600 },
  static: { people: { copy: 900, fetched: 90 }, bots: { copy: 9, fetched: 1 }, bytes: 56e9, saved_seconds: 7200 },
};
const tile = (r, key) => { const t = r.tiles.find((x) => x.key === key); return t && [t.value, t.sub]; };

test("a site is found by any part of its name, however it is spelled", () => {
  const sites = knownSites({
    entries: [on("e-nautilia.gr"), on("static.gr", { enabled: false }), off, on("www.own.gr")],
    gain: [{ host: "gains.gr" }, { host: "try.gr", trial: {} }], history: [{ host: "e-nautilia.gr" }], vhosts: ["www.nautilia.gr", "www.e-nautilia.gr", "own.gr", "WWW.Own.gr", ""],
  });
  assert.deepEqual(sites.map((s) => `${s.host}:${s.kind}`), ["e-nautilia.gr:on", "static.gr:static", "out.gr:off", "www.own.gr:on", "gains.gr:gain", "try.gr:trial", "nautilia.gr:none", "own.gr:none"]);
  const hosts = (q) => pickSites(q, sites).map((s) => s.host);
  assert.deepEqual(hosts("enautilia"), ["e-nautilia.gr"]);
  assert.deepEqual(hosts("NAUTILIA"), ["nautilia.gr", "e-nautilia.gr"]);
  assert.deepEqual(hosts("e-nautilia.gr"), ["e-nautilia.gr"]);
  assert.deepEqual(hosts("www.nautilia.gr"), []); // (a whole name on no list is looked up as typed)
  assert.equal(hosts("")[0], "e-nautilia.gr");
  assert.deepEqual(hosts("nosuch"), []);
});

test("a site with the page cache on: one share everywhere, whole pages only", () => {
  const history = {
    policy: "e-nautilia.gr", rows: [row],
    sites: [{ host: "e-nautilia.gr", state: "good", pages: 80, copies: 50, hours: 21, policy_updated_at: "u", causes: [{ why: "anew", pages: 28, say: "a" }, { why: "cookie", cookie: "_clck", step: "ignore", ignore: "_clck", pages: 2, say: "b" }] }],
  };
  const r = siteReport("e-nautilia.gr", { history, entries: [on("e-nautilia.gr", undefined, { auto_purge: "saves" })], switches: { siteCache: true, microEnforce: true } });
  assert.deepEqual([r.kind, r.pill, r.tone, r.covered, r.say, r.warn], ["on", "works well", "ok", "", "Nothing to do.", ""]);
  assert.equal(r.policyText, "Pages: a copy lives 2 min, the old one 10 min more · emptied when the owner saves · static files: cached.");
  assert.deepEqual(tile(r, "pct"), ["70 %", "70 of 100 pages"]);
  assert.deepEqual(tile(r, "savedTime"), ["3.0 h", "pages 1.0 h, static files 2.0 h"]);
  assert.deepEqual(tile(r, "savedBytes"), ["59.0 GB", "pages 3.0 GB, static files 56.0 GB"]);
  assert.deepEqual(tile(r, "takes"), ["0.8 s", "each copy saves this"]);
  assert.deepEqual(tile(r, "purges"), ["52", "times"]);
  assert.deepEqual(r.who.map((w) => [w.name, w.copy, w.old, w.fetched, w.passed, w.all, w.pct]),
    [["Pages, people", 60, 10, 20, 10, 100, "70 %"], ["Pages, bots", 1, 0, 9, 0, 10, "10 %"], ["Static files", 909, 0, 91, 0, 1000, "91 %"]]);
  assert.deepEqual(r.causes.map((c) => [c.name, c.pages, c.pct, c.step, c.blame]), [["No copy yet, or it had ended", 28, "35 %", "", false], ["Cookie _clck", 2, "3 %", "ignore", true]]);
  assert.equal(r.step.updated, "u");
});

test("what is not known is not 0", () => {
  const r = siteReport("a.gr", { history: { policy: "a.gr", rows: [], sites: [{ host: "a.gr", state: "few", pages: 0 }] }, entries: [on("a.gr")] });
  assert.deepEqual([tile(r, "pct"), r.who, r.causes], [["-", "no page counted"], [], []]);
  assert.deepEqual([pctText(0, 0), pctText(0, 5), pctText(1, 9999), pctText(3, 1000), pctText(9999, 10000), pctText(5, 5)], ["-", "0 %", "under 0.1 %", "0.3 %", "99 %", "100 %"]);
  assert.equal(siteReport("a.gr", { history: { policy: "x.gr", rows: [], sites: [] }, unloadable: ["x.gr"] }).kind, "unreadable");
});

test("a site without the page cache: the most it could give, and its data only when all of it was measured", () => {
  const cand = { host: "a.gr", people: 200, people_could: 126, bots: 50, avg_ms: 800, saved_seconds: 4700, saved_bytes: 310e6 };
  const at = (c, history = { policy: "", rows: [], sites: [] }, entries = []) => siteReport("www.a.gr", { history, gain: { rows: c ? [c] : [] }, entries });
  const r = at(cand);
  assert.deepEqual([r.kind, r.pill, tile(r, "pct"), tile(r, "time")[0], tile(r, "bytes")[0], tile(r, "takes")[0]], ["none", "no policy", ["up to 63 %", "of 200 pages of people, 50 of bots"], "up to 1.3 h", "up to 310.0 MB", "0.8 s"]);
  assert.deepEqual(tile(at({ ...cand, saved_bytes: null }), "bytes"), ["-", "not all measured yet"]);
  assert.match(at(null).say, /No numbers .* the last day/);
  assert.deepEqual([siteActions(r).trial, siteActions(r).create, siteActions(r).purge, siteActions(r, { inScope: false }).trial], [true, true, false, false]);
  // only its static files: what they gave, next to what pages could
  const st = at(cand, { policy: "a.gr", rows: [{ host: "a.gr", static: row.static }], sites: [] }, [on("a.gr", { enabled: false })]);
  assert.deepEqual([st.kind, st.covered, tile(st, "savedBytes"), tile(st, "pct")[0]], ["static", "a.gr", ["56.0 GB", "static files"], "up to 63 %"]);
  // its page cache was on this morning: what it gave is in the table, the tiles say what it could
  const was = at(cand, { policy: "a.gr", rows: [row], sites: [] }, [on("a.gr", { enabled: false })]);
  assert.deepEqual([tile(was, "pct")[0], tile(was, "savedBytes")[1], was.who.length], ["up to 63 %", "pages 3.0 GB, static files 56.0 GB", 3]);
  // opted out: nothing is counted, and it says so
  const out = siteReport("out.gr", { history: { policy: "out.gr", rows: [], sites: [] }, gain: { rows: [] }, entries: [off] });
  assert.deepEqual([out.kind, out.tiles, siteActions(out).trial], ["off", [], true]);
  assert.match(out.policyText, /nothing is counted/);
});

test("not told is not \"nothing\": a policy the caller may not see, a read that failed", () => {
  const history = { policy: "", rows: [], sites: [] };
  const mine = siteReport("a.gr", { history, gain: { rows: [] }, scoped: true });
  assert.match(mine.policyText, /server operator, not shown here, may cover it/);
  assert.equal(mine.say, "");
  assert.equal(siteReport("a.gr", { history, gain: null }).say, "");
  assert.match(siteReport("a.gr", { history, gain: { rows: [], hours: 5 } }).say, /No numbers of its pages here over the last 5 h/);
});

test("one cookie, sent and set: two rows, each its own", () => {
  const causes = [{ why: "cookie", cookie: "foo", how: "strict", pages: 3 }, { why: "cookie", cookie: "foo", how: "set", step: "cookie", pages: 2 }, { why: "cookie", cookie: "bar", how: "set", pages: 1 }];
  const r = siteReport("a.gr", { history: { policy: "a.gr", rows: [], sites: [{ host: "a.gr", state: "few", pages: 6, causes }] }, entries: [on("a.gr")] });
  assert.equal(new Set(r.causes.map((c) => c.key)).size, 3);
  assert.deepEqual(r.causes.map((c) => c.name), ["Cookie foo (the visitor sent it)", "Cookie foo (the page set it)", "Cookie bar"]);
  assert.equal(r.stepped, false);
});

test("a policy that is not on the list yet, a name that is no site's, a caller with www. alone", () => {
  const r = siteReport("a.gr", { history: { policy: "a.gr", rows: [], sites: [] }, gain: { rows: [] } });
  assert.deepEqual([r.kind, siteActions(r).create, siteActions(r).trial], ["unloaded", false, false]);
  const mail = siteReport("mail.a.gr", { history: { policy: "", rows: [], sites: [] }, gain: { no_site: true, rows: [] } });
  assert.match(mail.say, /no site's name/);
  assert.deepEqual([siteActions(mail).create, siteActions(mail).trial], [false, false]);
  const names = (inScope) => knownSites({ vhosts: ["www.own.gr"], inScope }).map((s) => s.host);
  assert.deepEqual([names(() => true), names((h) => h === "www.own.gr")], [["own.gr"], ["www.own.gr"]]);
});

test("under a wildcard with static files only: whose numbers they are, and the way to a trial", () => {
  const r = siteReport("a.w.gr", { history: { policy: "*.w.gr", rows: [{ host: "*.w.gr", static: row.static }], sites: [] }, entries: [on("*.w.gr", { enabled: false })],
    gain: { hours: 3, rows: [{ host: "a.w.gr", people: 10, people_could: 5, avg_ms: 500, saved_seconds: 9, saved_bytes: 1e6 }] } });
  assert.match(r.coveredText, /this site alone/);
  assert.match(r.say, /a policy of its own first/);
  assert.deepEqual([tile(r, "time"), siteActions(r).trial, siteActions(r).create], [["up to 9 s", "in the last 3 h"], false, true]);
});

test("a trial just begun has nothing to say, not zeros", () => {
  const since = "2026-12-30T10:00:00Z";
  const r = siteReport("a.gr", { history: { policy: "a.gr", rows: [], sites: [] }, entries: [{ host: "a.gr", static: {}, micro: {}, trial_since: since }], gain: { rows: [{ host: "a.gr", avg_ms: 0, saved_bytes: null, trial: { since } }] } });
  assert.deepEqual(["pct", "time", "bytes", "takes"].map((k) => tile(r, k)[0]), ["-", "-", "-", "-"]);
  assert.equal(tile(r, "bytes")[1], "no page judged yet");
});

test("a wildcard's policy: said, edited, and no trial under it", () => {
  const r = siteReport("a.b.gr", { history: { policy: "*.b.gr", rows: [], sites: [] }, entries: [on("*.b.gr")] });
  assert.equal(r.covered, "*.b.gr");
  assert.deepEqual([siteActions({ ...r, kind: "static" }).trial, siteActions(r).edit, siteActions(r).create], [false, true, true]);
});

test("a trial: where its pages went", () => {
  const since = "2026-12-29T10:00:00Z";
  const trial = { since, copies: 60, first: 30, cookie: 10, other: 100, bots: 50, bots_copies: 10, freed: 5, saved_seconds: 60, freed_seconds: 5, saved_bytes: 12e6,
    why: { "self-ip": 100, auth: 12, waf: 3, strict: 3 }, cookies: [{ cookie: "PHPSESSID", how: "set", pages: 12 }] };
  const history = { policy: "a.gr", rows: [], sites: [] };
  const entries = [{ host: "a.gr", static: {}, micro: {}, trial_since: since }];
  const r = siteReport("a.gr", { history, entries, gain: { rows: [{ host: "a.gr", people: 200, avg_ms: 40, trial }] }, switches: { siteCache: true, microEnforce: false } });
  assert.deepEqual([r.kind, tile(r, "pct"), tile(r, "bytes")[0], tile(r, "takes")[0]], ["trial", ["30 %", "of 200 pages of people"], "12.0 MB", "40 ms"]);
  assert.match(r.say, /^30 % .* Up to 33 %/);
  assert.match(r.warn, /MICRO_CACHE_ENFORCE/);
  assert.deepEqual(r.causes.map((c) => [c.name, c.pages]), [["From the server itself", 100], ["The first request of a page", 62], ["Cookie PHPSESSID", 12], ["Several cookies", 3], ["The WAF had a hit", 3]]);
  assert.equal(r.causes.reduce((a, c) => a + c.pages, r.causesOf.copies), r.causesOf.pages);
  assert.deepEqual([r.causesOf.pages, r.causesOf.copies], [250, 70]);
  assert.deepEqual([siteActions(r).turnOn, siteActions(r).trial], [true, false]);
});

test("the bars: people's without the bots', in parts, under a round top", () => {
  const points = [{ at: 1798574400, copies: 30, fetched: 20, passed: 9, parts: 4, bots_copies: 5, bots_fetched: 10, bots_passed: 2, bots_parts: 1, bytes: 5e6, static_bytes: 4e6, purges: 2 }, { at: 1798578000, copies: 0, fetched: 0, passed: 0 }];
  const c = chartView(points, "people", 24);
  assert.deepEqual([c.bars[0].values, c.bars[0].pct, c.bars[0].purges, c.topText, c.midText], [["25", "10", "4"], "64 %", 2, "50", "25"]);
  assert.deepEqual(c.bars[0].parts, [{ key: "copy", height: 50 }, { key: "fetched", height: 20 }, { key: "passed", height: 8 }]);
  assert.deepEqual(c.bars[1].parts, []);
  assert.deepEqual(chartView(points, "bots", 24).bars[0].values, ["5", "10", "1"]);
  assert.deepEqual(chartView(points, "bytes", 24).bars[0].values, ["1.0 MB", "4.0 MB"]);
  assert.equal(chartView(points, "people", 720).bars[0].when, "29/12 (UTC day)");
  assert.equal(chartView([points[1]], "people", 24).empty, true);
  assert.deepEqual([0, 1, 3, 21, 260, 999].map(niceTop), [0, 1, 5, 25, 500, 1000]);
});
