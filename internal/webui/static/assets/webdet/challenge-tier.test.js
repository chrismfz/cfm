// node --test internal/webui/static/assets/webdet/challenge-tier.test.js
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { TIER_SOURCE_LABELS, tierSourceLabel, tierTitle } from "./challenge-tier.js";

test("the page labels exactly the Go automatic sources", () => {
  const go = readFileSync(new URL("../../../../webdetector/challenge_v2_auto.go", import.meta.url), "utf8");
  const decl = go.slice(go.indexOf("var autoSourceOrder = [...]string{"));
  const body = decl.slice(0, decl.indexOf("}"));
  const consts = [...body.matchAll(/autoV2\w+/g)].map((m) => m[0]);
  assert.ok(consts.length > 0, "autoSourceOrder not found");
  const values = consts.map((c) => {
    const m = go.match(new RegExp(c + String.raw`\s*=\s*"([^"]+)"`));
    assert.ok(m, `constant ${c} not found`);
    return m[1];
  });
  assert.deepEqual([...values].sort(), Object.keys(TIER_SOURCE_LABELS).sort());
  assert.equal(tierSourceLabel("nope"), "an automatic source");
});

test("the title names what decided the tier, and never a v1", () => {
  assert.match(tierTitle({ rung: "v2", rung_source: "manual" }), /^v2 — a manual challenge/);
  assert.match(tierTitle({ rung: "", rung_source: "manual" }), /wildcard/);
  assert.match(tierTitle({ rung: "v2", rung_source: "auto", rung_trigger: "suspicious_vhost" }), /the traffic scorer \(suspicious_vhost\) is in CHALLENGE_V2_AUTO_VHOST/);
  assert.match(tierTitle({ rung: "", rung_source: "auto", rung_trigger: "vhost_config" }), /is not in CHALLENGE_V2_AUTO_VHOST/);
  assert.equal(tierTitle({}), "");
  assert.equal(tierTitle(null), "");
  for (const s of [{ rung: "", rung_source: "manual" }, { rung: "", rung_source: "auto" }]) {
    assert.doesNotMatch(tierTitle(s), /\bv1\b|pin/);
  }
});

test("no page offers a tier picker, a tier switch or a pin any more", () => {
  for (const f of ["./feature-controls.js", "./feature-challenge.js", "./partials.js", "../../webdetector/controls/index.html"]) {
    const src = readFileSync(new URL(f, import.meta.url), "utf8");
    assert.doesNotMatch(src, /challenge\/vhost\/(rung|tier)\b|rung_pin|manual_default_rung|panicTier|challengeRung\b|toggleChallengeTier|unpinChallengeTier|panicUnpin/, f);
  }
});
