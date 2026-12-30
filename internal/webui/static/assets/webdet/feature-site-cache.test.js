// The button that puts a cookie on a site's tracking list: what it asks, reads and sends.
import { test } from "node:test";
import assert from "node:assert/strict";
import { siteCacheMixin } from "./feature-site-cache.js";

function page(entry, yes) {
  const p = {
    ...siteCacheMixin.methods, asked: [], posts: [], actionMsg: "",
    async fetchJSON() { return { entry }; },
    async postJSON(url, body) { p.posts.push([url, body]); return {}; },
    formatApiError: (e) => e.message,
    async refreshSiteCache() {},
  };
  globalThis.window = { confirm: (q) => { p.asked.push(q); return yes; } };
  return p;
}
const cookie = { host: "a.com", ignore: "cmplz_*" };
const stored = { host: "a.com", tracking_cookies: ["_clck", "_x"], auth_cookies: ["s"], strict_cookies: true };

test("it sends the whole list as it is now, and nothing else", async () => {
  const p = page(stored, true);
  await p.ignoreSCCookie(cookie);
  assert.match(p.asked[0], /ONLY if/);
  assert.deepEqual(p.posts, [["v1/site-cache/set", { host: "a.com", tracking_cookies: ["_clck", "_x", "cmplz_*"] }]]);
});

test("it sends nothing on a no, for a cookie without an entry, or when the policy is another's or gone", async () => {
  for (const [entry, yes, c] of [[stored, false, cookie], [stored, true, { host: "a.com", ignore: "" }], [{ ...stored, host: "www.a.com" }, true, cookie], [null, true, cookie]]) {
    const p = page(entry, yes);
    await p.ignoreSCCookie(c);
    assert.deepEqual(p.posts, []);
  }
});

test("the \"recently viewed\" button asks with the price, and sends that switch alone", async () => {
  for (const yes of [true, false]) {
    const p = page(stored, yes);
    await p.ignoreSCViewed("a.com");
    assert.match(p.asked[0], /widget is empty/);
    assert.deepEqual(p.posts, yes ? [["v1/site-cache/set", { host: "a.com", ignore_recently_viewed: true }]] : []);
  }
});

test("a longer lifetime: the daemon's patch as it is, after a yes, and only for the policy it was made for", async () => {
  const set = { host: "a.com", micro: { ttl: "1h" } };
  for (const [entry, yes, sent] of [[{ ...stored, updated_at: "u" }, true, true], [{ ...stored, updated_at: "u" }, false, false], [{ ...stored, updated_at: "later" }, true, false], [null, true, false], [{ host: "www.a.com", updated_at: "u" }, true, false]]) {
    const p = page(entry, yes);
    await p.longerSC({ host: "a.com", set, updated: "u" });
    assert.match(p.asked[0], /1 h/);
    assert.deepEqual(p.posts, sent ? [["v1/site-cache/set", set]] : []);
  }
  const p = page(stored, true);
  await p.longerSC({ host: "a.com", set: null });
  assert.deepEqual([p.asked, p.posts], [[], []]);
});

test("the numbers: the last asked for wins, and an old daemon's say nothing of the sites", async () => {
  const waits = [];
  const p = { ...siteCacheMixin.data(), ...siteCacheMixin.methods, formatApiError: (e) => e.message, extractRows: (x, k) => x[k],
    fetchJSON: () => new Promise((yes, no) => waits.push([yes, no])) };
  const a = p.refreshSCHistory();
  p.scHistoryHours = 168;
  const b = p.refreshSCHistory();
  waits[1][0]({ hours: 168, rows: [], sites: [{ host: "new" }] });
  waits[0][0]({ hours: 24, rows: [], sites: [{ host: "old" }] });
  await Promise.all([a, b]);
  assert.deepEqual([p.scAdvice[0].host, p.scHistoryWindow], ["new", 168]);
  const c = p.refreshSCHistory();
  const d = p.refreshSCHistory();
  waits[3][0]({ hours: 168, rows: [] });
  waits[2][1](new Error("late"));
  await Promise.all([c, d]);
  assert.deepEqual([p.scAdvice, p.scHistoryError], [null, ""]);
  const say = (o) => siteCacheMixin.computed.scSitesEmpty.call({ scLoaded: true, scHistoryLoaded: true, scHistoryError: "", scLoadError: "", ...o });
  assert.deepEqual([say({ scAdvice: null }), say({ scAdvice: [] }), say({ scAdvice: [1] }), say({ scHistoryLoaded: false }), say({ scHistoryError: "x" }), say({ scLoadError: "x" })],
    ["This daemon does not say.", "No site has the page cache on.", "None matches the filter.", "Loading…", "Not loaded.", "Not loaded."]);
});

test("the sites: only those with a policy on the page, those with a step first, then by pages", () => {
  const p = { scVhostFilter: "", scSearch: "", scHistory: [], scEntries: ["a", "b", "c"].map((h) => ({ host: h + ".com" })),
    scAdvice: [{ host: "b.com", state: "good", pages: 5 }, { host: "a.com", state: "little", step: "longer" }, { host: "gone.com", state: "few" }, { host: "c.com", state: "good", pages: 500 }] };
  const hosts = () => siteCacheMixin.computed.scSites.call(p).map((s) => s.host);
  assert.deepEqual(hosts(), ["a.com", "c.com", "b.com"]);
  p.scSearch = "b.c";
  assert.deepEqual(hosts(), ["b.com"]);
});
