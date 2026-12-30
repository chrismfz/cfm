// A reseller's first site is some customer's: no form may start with it filled
// in. An account's own page keeps its prefills.
import { test } from "node:test";
import assert from "node:assert/strict";
import { excludesMixin } from "./feature-excludes.js";
import { challengeMixin } from "./feature-challenge.js";
import { challengeAccessMixin } from "./feature-challenge-access.js";

const vhosts = ["alices-shop.gr", "bob.gr"];

function excludes(isReseller) {
  const p = {
    ...excludesMixin.data(), ...excludesMixin.methods, isScoped: true, isReseller, allowedVhosts: vhosts,
    pathTypeAllowedFor: () => true,
  };
  const before = { ...p };
  p.enforceScopedExcludeControls();
  p.challengeExcludeType = "path";
  p.enforceScopedExcludeControls();
  return Object.keys(before).filter((k) => typeof p[k] === "string" && p[k].includes("alices"));
}

test("the exclude forms", () => {
  assert.deepEqual(excludes(true), []);
  assert.ok(excludes(false).includes("wafExcludeValue"));
});

test("a trusted-client recipe keeps the site that was chosen, and never targets all", () => {
  for (const [filter, want] of [["", ""], ["bob.gr", "bob.gr"]]) {
    const p = { isScoped: true, isReseller: true, allowedVhosts: vhosts, vhostPrefill: "", caVhostFilter: filter };
    challengeAccessMixin.methods.selectCARecipe.call(p, "allow_monitor");
    assert.equal(p.caRecipeVars.vhosts, want);
  }
});

test("the challenged list of a scoped page is one request, whatever the number of sites", async () => {
  const asked = [];
  const rows = await challengeMixin.methods.fetchScopedActiveChallengeVhosts.call({
    ...challengeMixin.methods, hasScopedVhosts: true, allowedVhosts: vhosts,
    extractRows: (a, k) => a[k],
    fetchJSONSafe: async (path) => {
      asked.push(path);
      return { rows: [{ host: "a.gr", manual_active: true }, { host: "b.gr", auto_active: true }, { host: "c.gr", state: "under_attack" }, { host: "d.gr" }] };
    },
  });
  assert.deepEqual(asked, ["v1/challenge/vhost/active"]);
  assert.deepEqual(rows.filter(Boolean).map((r) => r.host), ["a.gr", "b.gr", "c.gr"]);
});
