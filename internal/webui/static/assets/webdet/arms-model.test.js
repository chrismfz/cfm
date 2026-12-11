import { test } from "node:test";
import assert from "node:assert/strict";
import {
  historyPath, pageDone, parseKV, armEvent, summarize, totals, solveShare, srcHasRule, srcHasVhost, whoMet,
  liveVhosts, liveForms, isAutoFormRule,
  formClients, topList, topText, fmtDur, relTime, fmtWhen,
} from "./arms-model.js";

const NOW = Date.UTC(2026, 11, 11, 12, 0, 0) / 1000;
const H = 3600;
let id = 0;
const row = (type, host, ago, extra = {}) => ({ id: ++id, event_type: type, host, ts_unix: NOW - ago, ...extra });

test("paths encode every parameter", () => {
  assert.equal(historyPath({ typePrefix: "challenge_vhost_" }), "/v1/webdet/history/events?type_prefix=challenge_vhost_&limit=5000");
  assert.equal(historyPath({ type: "challenge_v2_reject", host: "a.gr&x=1", limit: 100, enrich: true }),
    "/v1/webdet/history/events?type=challenge_v2_reject&host=a.gr%26x%3D1&limit=100&enrich=1");
  assert.equal(historyPath({ type: "t", beforeTS: 10, beforeID: 7, limit: 0 }), "/v1/webdet/history/events?type=t&before_ts=10&before_id=7");
});

test("paging stops at the window or the last page", () => {
  assert.ok(pageDone({ rows: [{ ts_unix: 5 }] }, 0), "no next");
  assert.ok(pageDone({ rows: [{ ts_unix: 5 }], next: {} }, 10), "oldest row outside the window");
  assert.ok(!pageDone({ rows: [{ ts_unix: 50 }], next: {} }, 10));
  assert.ok(pageDone(null, 0));
});

test("on_ctx tokens", () => {
  assert.deepEqual(parseKV("trigger=uniqip_on net_top=185.1.2.0/24:40 junk asn_top=AS1"), { trigger: "uniqip_on", net_top: "185.1.2.0/24:40", asn_top: "AS1" });
  assert.deepEqual(parseKV(undefined), {});
});

test("each row type normalises; others read null", () => {
  assert.equal(armEvent(row("challenge_solved", "a.gr", 1)), null);
  assert.equal(armEvent(null), null);
  const on = armEvent(row("challenge_vhost_auto_on", "a.gr", 10, { score: 0.8, uniq_ip: 200, payload: { trigger: "uniqip_on" } }));
  assert.equal(on.kind, "vhost"); assert.equal(on.phase, "on"); assert.equal(on.trigger, "uniqip_on"); assert.equal(on.uniq, 200);
  const f = armEvent(row("challenge_form_arm", "b.gr", 10, { reason: "auto_on", payload: { action: "auto_on", path: "/register", kind: "register",
    rule_id: "r_1", until: "2026-12-12T12:00:00Z", top_net: "185.77.77.0/24", arm_count: 3 } }));
  assert.equal(f.kind, "form"); assert.equal(f.phase, "on"); assert.equal(f.path, "/register"); assert.equal(f.untilUnix, NOW + 24 * H); assert.equal(f.armCount, 3);
  const off = armEvent(row("challenge_form_arm", "b.gr", 5, { payload: { action: "auto_off:excluded", path: "/register" } }));
  assert.equal(off.phase, "off"); assert.equal(off.reason, "auto_off:excluded");
  assert.equal(armEvent(row("challenge_vhost_attack_override", "c.gr", 5, { payload: { on: true, actor: "admin" } })), null,
    "attack on/off is not an arm: its own manual_on / manual_off rows are");
});

function vhostArm(host, agoOn, agoOff, ctx, outcome = {}) {
  const rows = [row("challenge_vhost_auto_on", host, agoOn, { payload: { trigger: "uniqip_on" } })];
  if (agoOff != null) {
    rows.push(row("challenge_vhost_auto_off", host, agoOff, { payload: { off_reason: "cooled" } }));
    rows.push(row("challenge_vhost_arm_outcome", host, agoOff, { payload: { trigger: "uniqip_on", off_reason: "cooled",
      dur_sec: agoOn - agoOff, challenged: 100, solved: 30, rejects: 50, rejected_clients: 40, on_ctx: ctx, ...outcome } }));
  }
  return rows;
}

const formRule = (host, path, extra = {}) => ({ id: "r_9", enabled: true, priority: 9000, note: "auto:form_abuse kind=register rule=relative",
  scope: { vhosts: [host] }, match: { path_any: [path], methods: ["POST"], until: new Date((NOW + 20 * H) * 1000).toISOString() },
  action: { type: "challenge_v2" }, ...extra });

test("summarize: counts, lifts and who from the history; armed now from the live sources", () => {
  const rows = [
    ...vhostArm("a.gr", 5 * H, 4 * H, "net_top=185.1.2.0/24:40 asn_top=AS9009"),
    ...vhostArm("a.gr", 2 * H, 1 * H, "net_top=185.1.2.0/24:35 asn_top=AS9009", { shadow: { arm_farm: true }, challenged_bot: 50 }),
    ...vhostArm("a.gr", 10 * 60, null),
    ...vhostArm("old.gr", 3 * 86400, 3 * 86400 - H, ""), // outside a 24 h window
    ...vhostArm("stale.gr", 20 * H, null),               // never closed in the history, not live
    row("challenge_form_arm", "f.gr", 30 * H, { payload: { action: "auto_on", path: "/register", rule_id: "r_9",
      until: new Date((NOW - 6 * H) * 1000).toISOString() } }), // its until passed in the row: refreshed since
    row("challenge_form_arm", "f.gr", H, { payload: { action: "auto_on", path: "/contact", kind: "contact", rule_id: "r_8",
      top_net: "62.1.1.0/24", top_asn: "AS1077", posts24h: 40, arm_count: 2, why: "lift_net" } }),
    row("challenge_vhost_manual_on", "m.gr", 30 * 60, { reason: "manual", ttl_sec: 3600 }),
  ];
  const live = {
    vhosts: liveVhosts([{ host: "a.gr", mode: "auto", state: "challenged" }, { host: "m.gr", mode: "manual", state: "challenged",
      expires_at: new Date((NOW + 1800) * 1000).toISOString() }, { host: "gone.gr", mode: "auto", state: "normal" },
      { host: "early.gr", mode: "auto", state: "challenged" }], NOW),
    forms: liveForms([formRule("f.gr", "/register")], NOW),
  };
  const g = summarize(rows, NOW, 86400, live);
  const by = Object.fromEntries(g.map((x) => [x.kind + ":" + x.host + x.path, x]));
  assert.ok(!by["vhost:old.gr"], "an arm wholly outside the window is not listed");
  const a = by["vhost:a.gr"];
  assert.equal(a.arms, 3); assert.equal(a.lifts, 2); assert.equal(a.live, true);
  assert.equal(a.challenged, 200); assert.equal(a.solved, 60); assert.equal(a.farmArms, 1);
  assert.equal(solveShare(a), "40%", "solved over the challenged browser clients (200 - 50)");
  assert.deepEqual(topList(a.nets), [{ k: "185.1.2.0/24:35", n: 1 }, { k: "185.1.2.0/24:40", n: 1 }]);
  assert.equal(topText(a.asns), "AS9009 ×2");
  assert.equal(by["vhost:stale.gr"].live, false, "an unclosed auto_on is not live unless the live list says so");
  assert.equal(by["form:f.gr/register"].live, true, "a refreshed form rule is live from the rule list");
  assert.equal(by["form:f.gr/contact"].live, false);
  assert.equal(by["form:f.gr/contact"].armCount, 2);
  assert.equal(by["manual:m.gr"].live, true); assert.equal(by["manual:m.gr"].liveUntil, NOW + 1800);
  assert.equal(by["vhost:early.gr"].live, true, "an arm on now with no row in the window is listed");
  assert.equal(by["vhost:early.gr"].arms, 0);
  assert.ok(!by["vhost:gone.gr"]);
  assert.equal(g[0].live, true, "live first");
  const t = totals(g);
  assert.equal(t.live, 4); assert.equal(t.byKind.vhost, 4);
});

test("an unreadable live source reads unknown, never off", () => {
  const g = summarize(vhostArm("a.gr", H, null), NOW, 86400, { vhosts: null, forms: new Map() });
  assert.equal(g[0].live, null);
  assert.equal(totals(g).live, 0);
});

test("a lift written only as an outcome (rebuild, restart) is a lift", () => {
  const rows = [
    row("challenge_vhost_auto_on", "a.gr", 3 * H, { payload: { trigger: "uniqip_on" } }),
    row("challenge_vhost_arm_outcome", "a.gr", 2 * H, { payload: { off_reason: "engine_rebuilt", dur_sec: H } }),
    row("challenge_vhost_auto_on", "a.gr", H, { payload: { trigger: "uniqip_on" } }),
    row("challenge_vhost_auto_off", "a.gr", 30 * 60, { payload: { off_reason: "cooled" } }),
    row("challenge_vhost_arm_outcome", "a.gr", 30 * 60 - 1, { payload: { off_reason: "cooled", dur_sec: 1800 } }),
  ];
  const a = summarize(rows, NOW, 86400, { vhosts: new Map(), forms: new Map() })[0];
  assert.equal(a.lifts, 2, "the cooled lift is one, its outcome a second later is the same lift");
  assert.deepEqual(a.offReasons, { engine_rebuilt: 1, cooled: 1 });
  assert.equal(a.lastOff, NOW - 30 * 60 + 1);
});

test("an outcome read before its auto_off (same second, any id order) is still one lift", () => {
  const out = row("challenge_vhost_arm_outcome", "a.gr", 600, { payload: { off_reason: "cooled" } });
  const off = row("challenge_vhost_auto_off", "a.gr", 600, { payload: { off_reason: "cooled" } });
  const a = summarize([row("challenge_vhost_auto_on", "a.gr", 3600, {}), out, off], NOW, 86400, { vhosts: new Map(), forms: new Map() })[0];
  assert.equal(a.lifts, 1); assert.deepEqual(a.offReasons, { cooled: 1 });
});

test("the live sources mirror the Go shapes", () => {
  assert.ok(isAutoFormRule(formRule("a.gr", "/x")));
  for (const bad of [{ priority: 1000 }, { action: { type: "allow" } }, { note: "mine" }, { unsupported: true },
    { scope: { vhosts: ["a.gr", "b.gr"] } }, { match: { path_any: ["/x"], methods: ["GET"] } }]) {
    assert.ok(!isAutoFormRule(formRule("a.gr", "/x", bad)), JSON.stringify(bad));
  }
  const m = liveForms([formRule("a.gr", "/x"), formRule("b.gr", "/y", { enabled: false }),
    formRule("c.gr", "/z", { match: { path_any: ["/z"], methods: ["POST"], until: new Date((NOW - 1) * 1000).toISOString() } }),
    formRule("d.gr", "/w", { match: { path_any: ["/w"], methods: ["POST"] } })], NOW);
  assert.deepEqual([...m.keys()].sort(), ["a.gr\u0000/x", "d.gr\u0000/w"]);
  assert.equal(m.get("d.gr\u0000/w").until, 0, "an operator removed its until: on with no expiry");
  const v = liveVhosts([{ host: "a.gr", mode: "auto", state: "under_attack", expires_at: "2030-01-01T00:00:00Z" }], NOW);
  assert.equal(v.get("a.gr").until, 0, "an auto challenge has no stored expiry");
});

test("unknown is never zero", () => {
  assert.equal(solveShare({ challenged: 0, solved: 0 }), "-");
  assert.equal(topText({}), "-");
});

test("who met it: rejects and solves apart, a form arm by its rule", () => {
  const rows = [
    row("challenge_v2_reject", "a.gr", 60, { ip: "1.1.1.1", country: "US", asn: 13335, asn_name: "CF", payload: { src: "rule:r_9,vhost:manual" } }),
    row("challenge_v2_reject", "a.gr", 60, { ip: "1.1.1.1", country: "US", asn: 13335, asn_name: "CF", payload: { src: "vhost:suspicious_vhost" } }),
    row("challenge_solved", "a.gr", 60, { ip: "2.2.2.2", country: "GR", asn: 6799, payload: { src: "rule:r_9" } }),
    row("challenge_solved", "a.gr", 2 * 86400, { ip: "3.3.3.3", payload: {} }), // outside
  ];
  const vh = whoMet(rows, NOW - 86400);
  assert.equal(vh.rejects.n, 2, "a vhost arm counts the rows its vhost challenge served"); assert.equal(vh.solved.n, 0);
  assert.deepEqual(vh.rejects.ip, { "1.1.1.1": 2 });
  assert.deepEqual(vh.rejects.asn, { "AS13335 CF": 2 });
  assert.ok(srcHasVhost("ip:x,vhost")); assert.ok(srcHasVhost("vhost:manual")); assert.ok(!srcHasVhost("rule:r_1")); assert.ok(!srcHasVhost("vhostx"));
  const form = whoMet(rows, NOW - 86400, "r_9");
  assert.equal(form.rejects.n, 1); assert.equal(form.solved.n, 1); assert.deepEqual(form.solved.cc, { GR: 1 });
  assert.ok(srcHasRule("x,rule:r_9", "r_9")); assert.ok(!srcHasRule("rule:r_90", "r_9")); assert.ok(!srcHasRule("rule:", ""));
});

test("form clients by endpoint", () => {
  const rows = [
    row("form_abuse_client", "f.gr", 60, { ip: "9.9.9.9", payload: { path: "/register", posts: 7 } }),
    row("form_abuse_client", "f.gr", 60, { ip: "8.8.8.8", payload: { path: "/contact", posts: 3 } }),
  ];
  assert.deepEqual(formClients(rows, NOW - 86400, "/register"), { "9.9.9.9": 7 });
});

test("formatting", () => {
  assert.equal(fmtDur(45), "45s"); assert.equal(fmtDur(600), "10m"); assert.equal(fmtDur(2 * H + 5 * 60), "2h05");
  assert.equal(relTime(NOW - 600, NOW), "10m ago"); assert.equal(relTime(0, NOW), "-"); assert.equal(relTime(NOW + 600, NOW), "in 10m");
  assert.equal(fmtWhen(NOW), "2026-12-11 12:00 UTC");
});
