import { test } from "node:test";
import assert from "node:assert/strict";
import { num, nativeShare, tiles, luaWhy, statePill, waitsFor, untold } from "./live-model.js";

test("numbers, and the ones nobody knows", () => {
  assert.deepEqual([0, 3, 0.126, 12.34, 250.4, 123456, null, undefined, "x"].map(num), ["0", "3", "0.13", "12.3", "250", "123k", "–", "–", "–"]);
});

test("the share without Lua", () => {
  assert.equal(nativeShare({ native: 3, lua: 1 }), 75);
  assert.equal(nativeShare({ native: 0, lua: 0 }), null, "no request: no share");
  assert.equal(nativeShare({}), null, "an older cfm-edge");
});

test("the tiles of an edge that does not say, and of none at all", () => {
  for (const d of [undefined, {}, { now: { requests: 1.5 } }]) {
    const t = tiles(d);
    assert.equal(t.length, 8);
    assert.ok(t.every((x) => x.name && !/undefined|NaN|null/.test(x.value + x.hint)), JSON.stringify(t));
  }
  assert.match(tiles({ now: { shed: 7 } })[5].hint, /7 unchecked/);
});

test("why the Lua had them", () => {
  assert.equal(luaWhy({}), "");
  assert.match(luaWhy({ lua_why: [{ name: "body", n: 3 }, { name: "brand_new", n: 1 }] }), /has a body 75 % · brand_new 25 %$/);
});

test("the state and what a request waits for", () => {
  assert.equal(statePill({ state: "critical" }).cls, "danger");
  assert.equal(statePill({ state: "ok" }).cls, "ok");
  for (const d of [undefined, {}, { state: "unknown" }]) assert.equal(statePill(d).text, "not known yet", "an unknown is never normal");
  assert.equal(waitsFor("origin"), "the site");
  assert.equal(waitsFor("new"), "new");
});

test("what a held-up worker could not tell", () => {
  assert.equal(untold({}), "");
  assert.equal(untold({ edge: { workers: [{ told: true, doing: 3 }] } }), "");
  assert.match(untold({ edge: { workers: [{ told: true, doing: 3 }, { told: false, doing: 4, late_ms: 6000 }, { told: false, doing: 9, late_ms: 1 }] } }), /4 more/);
});
