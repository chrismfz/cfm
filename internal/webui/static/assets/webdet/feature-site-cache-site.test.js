// The one-site card: what it asks for, and what it keeps of the answers.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ignoreText } from "./site-cache-model.js";
import { siteCacheSiteMixin } from "./feature-site-cache-site.js";
import { siteCacheOverviewMixin } from "./feature-site-cache-overview.js";

function page(answers = {}) {
  const p = { ...siteCacheSiteMixin.data(), ...siteCacheOverviewMixin.data(), ...siteCacheSiteMixin.methods, ...siteCacheOverviewMixin.methods, isScoped: false, isAdmin: true, allowedVhosts: [], scAdvice: [],
    scLoaded: true, scHistoryLoaded: true, scGainLoaded: true, scInScope: () => true, scEntries: [{ host: "e-nautilia.gr", micro: { enabled: true } }], scHistory: [], scGain: [], knownVhosts: [], urls: [], asked: [],
    formatApiError: (e) => e.message,
    async fetchJSON(u) { p.asked.push(u); const a = answers[u.includes("candidates") ? "gain" : "history"]; if (a instanceof Error) throw a; return a; } };
  for (const [k, get] of Object.entries({ ...siteCacheSiteMixin.computed, ...siteCacheOverviewMixin.computed })) Object.defineProperty(p, k, { get, configurable: true });
  globalThis.window = { location: { href: "https://x/cfm-admin/webdetector/site-cache/?vhost=old.gr" }, history: { pushState: (a, b, u) => p.urls.push(String(u).split("?")[1] || "") }, scrollTo() {} };
  return p;
}

test("Enter opens the one that matches a part of a name, or a whole name that no list has", async () => {
  const p = page({ history: { hours: 24, rows: [], sites: [], policy: "" }, gain: { rows: [] } });
  p.scFind = "enautilia";
  await p.scFindEnter();
  assert.deepEqual([p.scSite, p.urls], ["e-nautilia.gr", ["site=e-nautilia.gr"]]);
  assert.deepEqual(p.asked.sort(), ["v1/site-cache/candidates?host=e-nautilia.gr", "v1/site-cache/history?host=e-nautilia.gr&hours=24"]);
  p.scFind = "nautilia.gr"; // a part of another's, but a whole name
  await p.scFindEnter();
  assert.equal(p.scSite, "nautilia.gr");
  p.scFind = "nosuch";
  assert.deepEqual([p.scFindEnter(), p.scFindNew, p.scFound.length], [undefined, "", 0]);
  p.closeSCSite();
  assert.deepEqual([p.scSite, p.scReport, p.urls.at(-1)], ["", null, ""]);
  const n = p.urls.length;
  await p.openSCSite("e-nautilia.gr");
  p.openSCTool("numbers"); // one step back, not two
  assert.deepEqual([p.urls.slice(n), p.scSite], [["site=e-nautilia.gr", "tool=numbers"], ""]);
});

test("a wildcard has no candidate row to ask for; a failed read keeps what is there and says so", async () => {
  const p = page({ history: { hours: 24, rows: [], sites: [], policy: "*.a.gr" } });
  await p.openSCSite("*.a.gr");
  assert.deepEqual(p.asked, ["v1/site-cache/history?host=*.a.gr&hours=24"]);
  const q = page({ history: { hours: 24, rows: [1] }, gain: new Error("no") });
  await q.openSCSite("a.gr");
  assert.deepEqual([q.scSiteHistory.rows, q.scSiteGain, q.scSiteError], [[1], null, "Could not load what it could gain: no"]);
  q.fetchJSON = async () => { throw new Error("down"); };
  await q.refreshSCSite();
  assert.deepEqual([q.scSiteHistory.rows, q.scSiteError], [[1], "Could not load the numbers of a.gr: down"]);
});

test("a cause's button: the policy's host, and a cookie CFM does not know asks as such", async () => {
  const p = page();
  const sent = [];
  Object.defineProperty(p, "scReport", { value: { policy: "a.gr" } });
  Object.assign(p, { ignoreSCViewed: (h) => sent.push(h), ignoreSCCookie: (c) => sent.push(c) });
  p.ignoreSCCause({ step: "viewed" });
  p.ignoreSCCause({ step: "ignore", ignore: "_clck", list: "" });
  p.ignoreSCCause({ step: "cookie", ignore: "", list: "foo_*" });
  assert.deepEqual(sent, ["a.gr", { host: "a.gr", ignore: "_clck" }, { host: "a.gr", ignore: "foo_*", unknown: true }]);
  assert.match(ignoreText(sent[2]).ask, /does not know .* ONLY if you are sure[\s\S]*a wishlist[\s\S]*begins with foo_/);
  assert.doesNotMatch(ignoreText(sent[1]).ask, /does not know/);
});

test("an answer for a site that was left is dropped", async () => {
  const waits = [];
  const p = page();
  p.fetchJSON = (u) => new Promise((yes) => waits.push([u, yes]));
  const a = p.openSCSite("a.gr");
  const b = p.openSCSite("b.gr");
  for (const [u, yes] of waits.reverse()) yes({ hours: 24, rows: [], of: u.includes("a.gr") ? "a" : "b" });
  await Promise.all([a, b]);
  assert.deepEqual([p.scSiteHistory.of, p.scSiteGain.of], ["b", "b"]);
});
