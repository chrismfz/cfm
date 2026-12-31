// The Site cache page as a whole: whose settings the switches change, what they send, and the editor of the open site.
import { test } from "node:test";
import assert from "node:assert/strict";
import { siteCacheMixin } from "./feature-site-cache.js";
import { siteCacheSiteMixin } from "./feature-site-cache-site.js";
import { siteCacheOverviewMixin } from "./feature-site-cache-overview.js";

const MIXINS = [siteCacheMixin, siteCacheSiteMixin, siteCacheOverviewMixin];
const FILES = { enabled: true, recipe: "static_lean" };
const PAGES = { enabled: true, recipe: "micro_safe", ttl: "60s" };

function page(entries, extra = {}) {
  const p = { sent: [], asked: [], isScoped: false, isAdmin: true, isReseller: false, allowedVhosts: [], knownVhosts: [], actionMsg: "", formatApiError: (e) => e.message };
  for (const m of MIXINS) Object.assign(p, m.data(), m.methods);
  for (const m of MIXINS) for (const [k, get] of Object.entries(m.computed)) Object.defineProperty(p, k, { get, configurable: true });
  Object.assign(p, { scLoaded: true, scEntries: entries, scSwitches: { siteCache: true, microEnforce: true }, scSiteGain: { rows: [] }, async refreshSiteCache() {}, async postJSON(u, b) { p.sent.push(b); return {}; } }, extra);
  globalThis.window = { confirm: (q) => { p.asked.push(q); return true; }, location: { href: "https://x/", search: extra.search || "" } };
  return p;
}
const see = (p, site, policy) => Object.assign(p, { scSite: site, scSiteHistory: { hours: 24, rows: [], sites: [], policy } });

test("the switches are of the policy that decides, and a wildcard's are not changed from a site", () => {
  const p = page([{ host: "www.a.gr", static: FILES }, { host: "*.w.gr", static: FILES, micro: PAGES }]);
  see(p, "a.gr", "www.a.gr");
  assert.deepEqual([p.scSet.host, p.scSet.files, p.scSet.can], ["www.a.gr", true, true]);
  see(p, "x.w.gr", "*.w.gr");
  assert.deepEqual([p.scSet.host, p.scSet.cover, p.scSet.files, p.scSet.pages, p.scSet.can], ["x.w.gr", "*.w.gr", true, true, false]);
});

test("without the numbers the settings are still there", () => {
  const p = page([{ host: "www.a.gr", static: FILES }, { host: "*.w.gr", static: FILES }], { scSite: "a.gr" });
  assert.equal(p.scReport, null); // on their way
  p.scSiteHistoryFailed = true;
  assert.deepEqual([p.scSet.host, p.scSet.files, p.scSet.can], ["www.a.gr", true, true]);
  p.scSite = "x.w.gr";
  assert.deepEqual([p.scSet.cover, p.scSet.can], ["*.w.gr", false]);
  see(p, "b.gr", ""); // they came once, and fail since: a policy made meanwhile shows
  p.scEntries = [...p.scEntries, { host: "b.gr", static: FILES }];
  assert.deepEqual([p.scSet.host, p.scSet.files], ["b.gr", true]);
});

test("Pages: an owner is offered the trial first; an admin turns them on", async () => {
  const p = page([], { isScoped: true, isAdmin: false });
  await p.setSCPages("a.gr", null, true);
  assert.deepEqual(p.sent, [{ host: "a.gr", trial: true }]);
  const young = { host: "a.gr", trial_since: new Date().toISOString() };
  assert.equal(p.setSCPages("a.gr", young, true), undefined);
  assert.match(p.actionMsg, /when it has run for a day/);
  await p.setSCPages("a.gr", { host: "a.gr", trial_since: "2020-01-01T00:00:00Z" }, true);
  assert.deepEqual(p.sent.slice(1), [{ host: "a.gr", preset: "normal" }]);
  const a = page([]);
  await a.setSCPages("a.gr", null, true);
  await a.setSCPages("a.gr", null, false);
  await a.setSCFiles("a.gr", null, true);
  assert.deepEqual(a.sent, [{ host: "a.gr", preset: "normal" }, { host: "a.gr", micro: { enabled: false } }, { host: "a.gr", static: FILES }]);
});

test("a no sends nothing", () => {
  const p = page([]);
  globalThis.window.confirm = () => false;
  for (const f of [() => p.setSCPages("a.gr", null, true), () => p.setSCPages("a.gr", null, false), () => p.setSCFiles("a.gr", null, false), () => p.setSCFresh({ host: "a.gr", micro: PAGES }, "long"), () => p.endSCTrial("a.gr")]) f();
  assert.deepEqual(p.sent, []);
});

test("the editor is of the open site, and never loses what was typed for it", () => {
  const a = { host: "a.gr", static: FILES, updated_at: "1" };
  const p = page([a, { host: "b.gr", static: FILES }]);
  see(p, "a.gr", "a.gr").loadSCEditor();
  assert.deepEqual([p.scEditHost, p.scForm.staticOn], ["a.gr", true]);
  p.scForm.authCookies = "mine";
  p.scEntries = [p.scEntries[1]]; // deleted meanwhile
  see(p, "a.gr", "").loadSCEditor();
  assert.deepEqual([p.scForm.authCookies, p.scEditStale, p.canSaveSC], ["mine", "gone", false]);
  p.undoSCEdit();
  assert.deepEqual([p.scEditHost, p.scForm.host, p.scForm.authCookies], ["", "a.gr", ""]);
  p.scForm.authCookies = "new"; // and the other way: a policy appears under a form that is being typed
  p.scEntries = [a, ...p.scEntries];
  see(p, "a.gr", "a.gr").loadSCEditor();
  assert.deepEqual([p.scForm.authCookies, p.scExistingForNew.host, p.canSaveSC], ["new", "a.gr", false]);
  see(p, "b.gr", "b.gr").loadSCEditor(); // another site: its own
  assert.deepEqual([p.scEditHost, p.scForm.authCookies], ["b.gr", ""]);
});

test("the address: a site, a tool, and a tool that is not the caller's", () => {
  const p = page([], { search: "?tool=check" });
  p.scFromURL();
  assert.equal(p.scToolNow, "check");
  p.isAdmin = false;
  assert.equal(p.scToolNow, "");
  globalThis.window.location.search = "?vhost=A.gr";
  p.scFromURL();
  assert.deepEqual([p.scSite, p.scTool], ["a.gr", ""]);
});

test("the editor and a site's other name", () => {
  const w = { host: "www.a.gr", static: FILES, updated_at: "1" };
  const p = page([w]);
  see(p, "a.gr", "www.a.gr").loadSCEditor();
  p.scForm.authCookies = "mine";
  p.scEntries = [];
  see(p, "a.gr", "").loadSCEditor();
  assert.deepEqual([p.scForm.authCookies, p.scEditStale, p.canSaveSC], ["mine", "gone", false]);
  p.undoSCEdit();
  Object.assign(p.scForm, { staticOn: true, authCookies: "new" });
  assert.equal(p.canSaveSC, true);
  p.scEntries = [w];
  see(p, "a.gr", "www.a.gr").loadSCEditor();
  assert.deepEqual([p.scForm.authCookies, p.canSaveSC], ["new", false]); // not a second policy next to the first
});

test("a token of one site: another's name does not stay in its editor", () => {
  const p = page([{ host: "own.gr", static: FILES }], { isScoped: true, isAdmin: false, allowedVhosts: ["own.gr"] });
  see(p, "other.gr", "").loadSCEditor();
  assert.deepEqual([p.scEditHost, p.scForm.host, p.canSaveSC], ["", "other.gr", false]);
  see(p, "own.gr", "own.gr").loadSCEditor();
  assert.deepEqual([p.scEditHost, p.scForm.host], ["own.gr", "own.gr"]);
});
