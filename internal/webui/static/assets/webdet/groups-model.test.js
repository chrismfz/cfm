import { test } from "node:test";
import assert from "node:assert/strict";
import {
  groupsPath, groupPath, isRefusingGrain, countRows, refusingGrains, farmStandsOut, sortGroups,
  relTime, fmtWhen, fmtPct, fmtInt, deviceLabel, signatureText, topText, setSections, hourBars,
  solverSide, rulesLine, membersText, errorText, stackParts, SET_ORDER,
} from "./groups-model.js";

const NOW = Date.UTC(2026, 11, 9, 12, 0, 0);

function group(id, rejects, clients, last, farm = {}) {
  return { id, rejects, clients, last_seen: last, solvers_farm_through: farm };
}

test("paths", () => {
  assert.equal(groupsPath(), "/v1/challenge/groups");
  assert.equal(groupsPath(0), "/v1/challenge/groups");
  assert.equal(groupsPath(50), "/v1/challenge/groups?limit=50");
  assert.equal(groupPath("ab&c=1"), "/v1/challenge/group?id=ab%26c%3D1", "the id is encoded, never spliced");
});

test("refusing grains: every grain but unsolicited and -", () => {
  for (const g of ["geo", "vhost", "all", "fp", "rule", "waf", "paths"]) assert.ok(isRefusingGrain(g), g);
  for (const g of ["unsolicited", "-", "", null, undefined, "  "]) assert.ok(!isRefusingGrain(g), String(g));
  assert.deepEqual(refusingGrains({ by_grain: { unsolicited: 9, "-": 3, all: 2, geo: 4 } }).map((r) => r.v), ["geo", "all"]);
});

test("the farm-through count stands out only with a refusing grain", () => {
  assert.ok(farmStandsOut({ solvers_farm_through: { clients: 3, by_grain: { all: 1, unsolicited: 2 } } }));
  assert.ok(!farmStandsOut({ solvers_farm_through: { clients: 3, by_grain: { unsolicited: 3 } } }));
  assert.ok(!farmStandsOut({ solvers_farm_through: { clients: 0, by_grain: {} } }));
  assert.ok(!farmStandsOut({}));
  assert.ok(!farmStandsOut(null));
});

test("groups sort by rejects, then clients, newest, then id", () => {
  const out = sortGroups([
    group("c", 20, 5, "2026-12-09T10:00:00Z"),
    group("a", 90, 10, "2026-12-09T09:00:00Z"),
    group("b", 20, 7, "2026-12-08T10:00:00Z"),
    group("d", 20, 5, "2026-12-09T11:00:00Z"),
    group("e", 20, 5, "2026-12-09T11:00:00Z"),
    null,
  ]);
  assert.deepEqual(out.map((g) => g.id), ["a", "b", "d", "e", "c"]);
  assert.deepEqual(sortGroups(undefined), []);
});

test("time and numbers", () => {
  assert.equal(relTime("2026-12-09T11:59:30Z", NOW), "just now");
  assert.equal(relTime("2026-12-09T11:15:00Z", NOW), "45 min ago");
  assert.equal(relTime("2026-12-09T07:00:00Z", NOW), "5 h ago");
  assert.equal(relTime("2026-12-08T07:00:00Z", NOW), "yesterday");
  assert.equal(relTime("2026-12-05T12:00:00Z", NOW), "4 d ago");
  assert.equal(relTime("", NOW), "-");
  assert.equal(relTime("0001-01-01T00:00:00Z", NOW), "-", "Go's zero time is no time");
  assert.equal(fmtWhen("2026-12-09T07:05:00Z"), "2026-12-09 07:05 UTC");
  assert.equal(fmtPct(37), "37%");
  assert.equal(fmtPct(140), "100%");
  assert.equal(fmtPct("x"), "0%");
  assert.equal(fmtInt(12345), "12 345");
});

test("signature and tops", () => {
  assert.equal(deviceLabel("m"), "mobile");
  assert.equal(deviceLabel("d"), "desktop");
  assert.equal(signatureText({ tells: "wd", device: "d", scr: "1920x1080", fnt: "", cvh: "ab12", tz_region: "Europe" }),
    "wd · desktop · 1920x1080 · - · ab12 · Europe");
  assert.equal(signatureText(null), "- · - · - · - · - · -");
  assert.equal(topText({ v: "shop.example.gr", n: 40 }, 80), "shop.example.gr (80%)");
  assert.equal(topText({ v: "", n: 0 }, 0), "-");
  assert.equal(topText(undefined, 0), "-");
});

test("sets come in a fixed order, unknown sets last, each value scaled to the top one", () => {
  const out = setSections({
    zzz: [{ v: "x", n: 1 }],
    ua: [{ v: "<script>", n: 4 }, { v: "b", n: 2 }],
    host: [{ v: "a.gr", n: 10 }, { v: "b.gr", n: 5 }],
    bad: "not a list",
  });
  assert.deepEqual(out.map((s) => s.name), ["host", "ua", "bad", "zzz"]);
  assert.equal(out[0].label, "Host");
  assert.deepEqual(out[0].values, [{ v: "a.gr", n: 10, pct: 100 }, { v: "b.gr", n: 5, pct: 50 }]);
  assert.equal(out[1].values[0].v, "<script>", "values are kept as text, never touched");
  assert.deepEqual(out[2].values, []);
  assert.deepEqual(setSections(null), []);
});

test("24 hour buckets, scaled to the busiest", () => {
  const h = Array(24).fill(0);
  h[3] = 4; h[13] = 8;
  const bars = hourBars(h);
  assert.equal(bars.length, 24);
  assert.deepEqual(bars[13], { h: 13, n: 8, pct: 100 });
  assert.deepEqual(bars[3], { h: 3, n: 4, pct: 50 });
  assert.equal(bars[0].pct, 0);
  assert.equal(hourBars(null).length, 24, "a missing array still draws 24 empty hours");
  assert.ok(hourBars([1, 2]).every((b) => b.h >= 0 && b.h < 24));
});

test("solver sides", () => {
  const s = solverSide({ clients: 4, by_grain: { unsolicited: 1, geo: 3 }, rescued: { input: 2, confirm: 0 }, cc: [{ v: "GR", n: 3 }] });
  assert.equal(s.clients, 4);
  assert.deepEqual(s.grains, [{ v: "geo", n: 3, refusing: true }, { v: "unsolicited", n: 1, refusing: false }]);
  assert.deepEqual(s.rescued, [{ v: "input", n: 2 }]);
  assert.deepEqual(s.cc, [{ v: "GR", n: 3 }]);
  assert.deepEqual(solverSide(undefined), { clients: 0, grains: [], rescued: [], cc: [] });
  assert.deepEqual(countRows({ b: 1, a: 1, c: 5 }).map((r) => r.v), ["c", "a", "b"]);
});

test("rules line, members, errors", () => {
  assert.equal(rulesLine({ min_rejects: 20, min_nets: 5, ttl: "24h0m0s", key: "tls_fp|tells" }),
    "key tls_fp|tells · bar 20 rejects from 5 nets · TTL 24h0m0s");
  assert.equal(rulesLine(null), "");
  assert.equal(membersText(["1.2.3.4", "2001:db8:1:2::/64", ""]), "1.2.3.4\n2001:db8:1:2::/64");
  assert.equal(membersText(undefined), "");
  assert.equal(errorText({ message: "x", data: { error: "no live group with that id" } }), "no live group with that id");
  assert.equal(errorText({ message: "boom" }), "boom");
  assert.equal(errorText(null), "request failed");
});

test("stack: shares over the rejects that carried them, - over none, the no-TCP count only when there are some", () => {
  assert.deepEqual(stackParts(null), []);
  assert.deepEqual(stackParts(undefined), []);
  const p = stackParts({ relay: { pct: 66, n: 15 }, relay_unk: 3, syn_mis: { pct: 0, n: 0 }, relay_and_syn_mis: { pct: 40, n: 1200 } });
  assert.deepEqual(p.map((x) => [x.k, x.v]), [["Relay", "66% of 15"], ["SYN mismatch", "-"], ["Both", "40% of 1 200"], ["No TCP figure", "3"]]);
  assert.equal(stackParts({ relay: { pct: 10, n: 2 }, relay_unk: 0 }).length, 3);
  assert.ok(SET_ORDER.includes("tcpfp"));
});
