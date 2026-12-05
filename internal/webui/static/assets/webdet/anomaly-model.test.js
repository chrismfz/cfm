import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { TELLS, tells, label, pillClass, title, isBotsOnly } from "./anomaly-model.js";

test("label and class", () => {
  assert.equal(label({}), "");
  assert.equal(label({ anomaly_tells: ["oneshot", "cc_spread"] }), "anomaly: oneshot · cc_spread");
  // A bots-only crowd is no table pill (the vhost card still says it).
  assert.equal(label({ anomaly_tells: ["bots"] }), "");
  assert.equal(pillClass({ anomaly_tells: ["bots"] }), "pill info");
  assert.equal(pillClass({ anomaly_tells: ["oneshot", "ua_top"] }), "pill warn");
  assert.deepEqual(tells({ anomaly_tells: "x" }), []);
});

test("title words each tell and the by-hand action", () => {
  const t = title({ anomaly_tells: ["oneshot", "cc_spread", "future_tell"] });
  assert.match(t, /oneshot \(behaviour\): most visitors/);
  assert.match(t, /cc_spread \(audience\): .*By hand: a manual vhost challenge/);
  assert.match(t, /• future_tell$/m);
  assert.match(t, /nothing is armed by it/);
  assert.equal(title({}), "");
});

// Every tell the daemon can stamp is worded here (abuse_shadow_anomaly.go).
test("TELLS covers the Go tells", () => {
  const src = readFileSync(new URL("../../../../webdetector/abuse_shadow_anomaly.go", import.meta.url), "utf8");
  const goTells = [...src.matchAll(/^\s*tell\w+\s*=\s*"([a-z_]+)"/gm)].map((m) => m[1]);
  assert.ok(goTells.length >= 8, `found ${goTells.length} Go tells`);
  for (const g of goTells) assert.ok(TELLS[g], `tell ${g} missing from anomaly-model.js`);
});

// The bars in the wording are the Go constants (vhost_arm_ledger.go's contra*
// and abuse_shadow_anomaly.go's anomaly*): a retune in Go fails here until the
// text follows.
test("TELLS wording carries the Go bars", () => {
  const read = (f) => readFileSync(new URL(`../../../../webdetector/${f}`, import.meta.url), "utf8");
  const src = read("vhost_arm_ledger.go") + read("abuse_shadow_anomaly.go");
  const c = (name) => {
    const m = src.match(new RegExp(`\\b${name}\\s*=\\s*(\\d+)`));
    assert.ok(m, `constant ${name} not found`);
    return Number(m[1]);
  };
  const want = {
    oneshot: [`${c("contraOneshotMinPct")} %+ of ${c("contraOneshotMinN")}+`],
    noasset: [`${c("contraNoassetMinPct")} %+ of ${c("contraNoassetMinN")}+`],
    ref_none: [`${c("anomalyRefNoneMaxPct")} % or less of ${c("anomalyRefNoneMinN")}+`],
    ua_top: [`${c("contraUATopMinPct")} %+`],
    net_top: [`${c("contraNetTopMinPct")} %+`],
    dc_asn: [`${c("contraDCASNTopMinPct")} %+ of the visitors' requests`, `${c("contraDCAllMinPct")} %+ came from datacenters`],
    cc_spread: [`${c("anomalyCCSpreadMinCC")}+ countries`, `(${c("anomalyCCSpreadMinN")}+ visitors`],
  };
  for (const [tell, parts] of Object.entries(want)) {
    for (const p of parts) assert.ok(TELLS[tell].saw.includes(p), `${tell}: "${TELLS[tell].saw}" lacks "${p}"`);
  }
  // "half" in the wording is 50 in Go.
  assert.equal(c("anomalyCCSpreadMaxTop"), 50, "cc_spread says 'none of them more than half'");
  assert.equal(c("anomalyBotsMinPct"), 50, "bots says 'half or more'");
});

test("isBotsOnly", () => {
  assert.equal(isBotsOnly({ anomaly_tells: ["bots"] }), true);
  assert.equal(isBotsOnly({ anomaly_tells: ["oneshot", "ua_top"] }), false);
  assert.equal(isBotsOnly({}), false);
});
