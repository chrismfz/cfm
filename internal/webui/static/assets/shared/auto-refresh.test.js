import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { autoRefresh } from "./auto-refresh.js";

// A page with a clock of its own.
function page() {
  let t = 0, id = 0;
  const timers = new Map();
  const listeners = new Set();
  const env = {
    document: {
      hidden: false,
      addEventListener: (name, fn) => { assert.equal(name, "visibilitychange"); listeners.add(fn); },
      removeEventListener: (_, fn) => listeners.delete(fn),
    },
    now: () => t,
    setTimeout: (fn, ms) => { timers.set(++id, { at: t + ms, fn }); return id; },
    clearTimeout: (x) => timers.delete(x),
  };
  const settle = () => new Promise((r) => setImmediate(r));
  async function pass(ms) {
    const end = t + ms;
    for (;;) {
      const next = [...timers].filter(([, x]) => x.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      timers.delete(next[0]);
      t = Math.max(t, next[1].at);
      next[1].fn();
      await settle();
    }
    t = end;
  }
  const hide = (hidden) => { env.document.hidden = hidden; for (const fn of [...listeners]) fn(); };
  return { env, pass, hide, timers, listeners };
}

test("it runs every interval while the page is shown", async () => {
  const p = page();
  let n = 0;
  const auto = autoRefresh(() => { n++; }, 1000, p.env);
  await p.pass(5000);
  assert.equal(n, 0, "not before start");
  auto.start();
  assert.equal(auto.on, true);
  await p.pass(999);
  assert.equal(n, 0);
  await p.pass(2001);
  assert.equal(n, 3);
  auto.start(500);
  await p.pass(1000);
  assert.equal(n, 5, "one timer after a second start, with the new interval");
  auto.stop();
  await p.pass(5000);
  assert.equal(n, 5);
  assert.equal(p.listeners.size, 0);
});

test("a hidden page asks nothing and refreshes at once when shown", async () => {
  const p = page();
  let n = 0;
  const auto = autoRefresh(() => { n++; }, 10000, p.env);
  auto.start();
  await p.pass(4000);
  p.hide(true);
  assert.equal(p.timers.size, 0, "no timer runs while hidden");
  await p.pass(3600000);
  assert.equal(n, 0);
  p.hide(false);
  await p.pass(0);
  assert.equal(n, 1, "at once");
  await p.pass(9999);
  assert.equal(n, 1);
  await p.pass(1);
  assert.equal(n, 2);
  // A quick look at another tab: nothing was due, nothing extra is asked.
  await p.pass(3000);
  p.hide(true);
  await p.pass(2000);
  p.hide(false);
  await p.pass(4999);
  assert.equal(n, 2);
  await p.pass(1);
  assert.equal(n, 3);
  // Stopped by the user while hidden: showing it starts nothing.
  p.hide(true);
  auto.stop();
  await p.pass(60000);
  p.hide(false);
  await p.pass(60000);
  assert.equal(n, 3);
  // Started while hidden (a tab opened in the background).
  p.hide(true);
  auto.start();
  await p.pass(60000);
  assert.equal(n, 3);
  p.hide(false);
  await p.pass(0);
  assert.equal(n, 4);
});

test("a slow refresh is not doubled, a lost one does not stop the page, a failed one neither", async () => {
  const p = page();
  let n = 0;
  let finish;
  const auto = autoRefresh(() => { n++; return new Promise((r) => { finish = r; }); }, 1000, p.env);
  auto.start();
  await p.pass(5000);
  assert.equal(n, 1);
  finish();
  await new Promise((r) => setImmediate(r));
  await p.pass(1000);
  assert.equal(n, 2);
  await p.pass(62000);
  assert.equal(n, 3, "taken for lost after a minute");
  auto.stop();

  let failed = 0;
  const err = console.error;
  console.error = () => { failed++; };
  try {
    const bad = autoRefresh(() => { throw new Error("no"); }, 1000, p.env);
    bad.start();
    await p.pass(3000);
    bad.stop();
  } finally { console.error = err; }
  assert.equal(failed, 3);
});

test("no page polls with a timer of its own", () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  // Redraws what it has ("read 15 s ago"), asks nothing.
  const allowed = { "notifier.js": 1 };
  const bad = [];
  let pages = 0;
  for (const f of fs.readdirSync(root, { recursive: true })) {
    if (!f.endsWith(".js") || f.endsWith(".test.js") || f.startsWith("vendor")) continue;
    const src = fs.readFileSync(path.join(root, f), "utf8").replace(/^\s*\/\/.*$/gm, "");
    if (/\bautoRefresh\(/.test(src)) pages++;
    if ((src.match(/\bsetInterval\s*\(/g) || []).length !== (allowed[f] || 0)) bad.push(f);
  }
  assert.deepEqual(bad, []);
  assert.ok(pages > 10, `only ${pages} files use autoRefresh`);
});
