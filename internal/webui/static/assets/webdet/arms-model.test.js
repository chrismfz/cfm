import { test } from "node:test";
import assert from "node:assert/strict";
import {
  historyPath, pageDone, parseKV, armEvent, summarize, totals, solveShare, srcHasRule, whoMet,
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
  const att = armEvent(row("challenge_vhost_attack_override", "c.gr", 5, { payload: { on: true, actor: "admin" } }));
  assert.equal(att.kind, "attack"); assert.equal(att.phase, "on");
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

test("summarize: counts, live state, triggers, lifts and who", () => {
  const rows = [
    ...vhostArm("a.gr", 5 * H, 4 * H, "net_top=185.1.2.0/24:40 asn_top=AS9009"),
    ...vhostArm("a.gr", 2 * H, 1 * H, "net_top=185.1.2.0/24:35 asn_top=AS9009", { shadow: { arm_farm: true } }),
    ...vhostArm("a.gr", 10 * 60, null),               // live now
    ...vhostArm("old.gr", 3 * 86400, 3 * 86400 - H, ""), // outside a 24 h window
    row("challenge_form_arm", "f.gr", H, { payload: { action: "auto_on", path: "/register", kind: "register", rule_id: "r_9",
      until: new Date((NOW + 23 * H) * 1000).toISOString(), top_net: "62.1.1.0/24", top_asn: "AS1077", posts24h: 40, arm_count: 2, why: "lift_net" } }),
    row("challenge_vhost_manual_on", "m.gr", 30 * 60, { reason: "manual", ttl_sec: 600 }), // ttl passed: not live
  ];
  const g = summarize(rows, NOW, 86400);
  const by = Object.fromEntries(g.map((x) => [x.kind + ":" + x.host + x.path, x]));
  assert.ok(!by["vhost:old.gr"], "an arm wholly outside the window is not listed");
  const a = by["vhost:a.gr"];
  assert.equal(a.arms, 3); assert.equal(a.lifts, 2); assert.ok(a.live);
  assert.equal(a.challenged, 200); assert.equal(a.solved, 60); assert.equal(a.farmArms, 1);
  assert.equal(solveShare(a), "30%");
  assert.deepEqual(topList(a.nets), [{ k: "185.1.2.0/24:35", n: 1 }, { k: "185.1.2.0/24:40", n: 1 }]);
  assert.equal(topText(a.asns), "AS9009 ×2");
  assert.equal(a.triggers.uniqip_on, 3);
  const f = by["form:f.gr/register"];
  assert.ok(f.live); assert.equal(f.ruleID, "r_9"); assert.equal(f.armCount, 2); assert.equal(f.why, "lift_net");
  assert.ok(!by["manual:m.gr"].live, "a manual arm past its ttl is not live");
  assert.equal(g[0].live, true, "live first");
  const t = totals(g);
  assert.equal(t.arms, 5); assert.equal(t.live, 2); assert.equal(t.vhosts, 3); assert.equal(t.byKind.vhost, 3);
});

test("an arm opened before the window is live in it, and counts no arm there", () => {
  const g = summarize(vhostArm("a.gr", 2 * 86400, null), NOW, 86400);
  assert.equal(g.length, 1); assert.ok(g[0].live); assert.equal(g[0].arms, 0);
});

test("a form arm past its until is not live; an operator removal ends it", () => {
  const exp = row("challenge_form_arm", "f.gr", 2 * H, { payload: { action: "auto_on", path: "/x", until: new Date((NOW - H) * 1000).toISOString() } });
  assert.ok(!summarize([exp], NOW, 86400)[0].live);
  const on = row("challenge_form_arm", "f.gr", 2 * H, { payload: { action: "auto_on", path: "/x", until: new Date((NOW + H) * 1000).toISOString() } });
  const rm = row("challenge_form_arm", "f.gr", H, { payload: { action: "removed_by_operator", path: "/x" } });
  const g = summarize([on, rm], NOW, 86400)[0];
  assert.ok(!g.live); assert.equal(g.offReasons.removed_by_operator, 1);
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
  const all = whoMet(rows, NOW - 86400);
  assert.equal(all.rejects.n, 2); assert.equal(all.solved.n, 1);
  assert.deepEqual(all.rejects.ip, { "1.1.1.1": 2 });
  assert.deepEqual(all.rejects.asn, { "AS13335 CF": 2 });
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
