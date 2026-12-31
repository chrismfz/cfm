import { test } from "node:test";
import assert from "node:assert/strict";
import * as M from "./waf-rules-model.js";

const by = M.rulesByID({ rules: [
  { id: 701, name: "rule_ssrf", reason_family: "WAF_SSRF", default_mode: "challenge_v2", description: "A protocol a server is made to ask" },
  { id: 402, name: "rule_upload_content", reason_family: "WAF_UPLOAD_CONTENT", default_mode: "block", description: "PHP code in an upload" },
  { id: 431, name: "rule_php_char_pool", default_mode: "logonly" },
  { id: 10047, name: "rule_cve_ppom_file_path", default_mode: "logonly", description: "PPOM (CVE-2026-104801)" },
  { id: 0, name: "none" }, null, { name: "no number" },
] });

test("a number in words", () => {
  assert.equal(M.ruleLine(by, 701), "ssrf: A protocol a server is made to ask");
  assert.equal(M.ruleLine(by, "10047"), "CVE ppom file path: PPOM (CVE-2026-104801)");
  assert.equal(M.ruleLine(by, 431), "php char pool"); // a site owner gets the names alone
  for (const id of [999, 0, "", null, undefined, "x", "constructor"]) assert.equal(M.ruleLine(by, id), "");
  assert.equal(M.ruleLine(null, 701), "");
  assert.deepEqual(M.rulesByID(null), {});
});

test("the rules of an entry", () => {
  assert.deepEqual(M.ruleLines(by, [400, 402, 431, 499, 701], 2), {
    lines: [{ id: 402, text: "upload content: PHP code in an upload" }, { id: 431, text: "php char pool" }], more: 1,
  });
  assert.deepEqual(M.ruleLines(by, [999], 4), { lines: [], more: 0 });
  assert.deepEqual(M.ruleLines({}, [402, 431], 1), { lines: [], more: 0 });
  assert.deepEqual(M.ruleLines(by, undefined, 1), { lines: [], more: 0 });
});

test("what a rule does as shipped", () => {
  assert.deepEqual([701, 402, 431].map((id) => M.ruleDoes(by[id])), ["challenges", "refuses", "only logs"]);
  assert.equal(M.ruleDoes({ default_mode: "disabled" }), "off");
  assert.equal(M.ruleDoes({ default_mode: "new_mode" }), "new_mode");
  assert.equal(M.ruleDoes({}), "");
});

test("the form's rules field", () => {
  assert.deepEqual(M.rulesIn(by, "402, 701-799,999"), { known: [402, 701], unknown: ["999"] });
  assert.deepEqual(M.rulesIn(by, ""), { known: [], unknown: [] });
  assert.deepEqual(M.rulesIn(by, "abc, 402"), { known: [402], unknown: ["abc"] });
  assert.deepEqual(M.rulesIn(by, "4xx, 499 - 400"), { known: [402, 431], unknown: [] });
  assert.deepEqual(M.rulesIn(by, "10047, 10000-19999"), { known: [10047], unknown: ["10000-19999"] });
  assert.deepEqual(M.rulesIn(by, "402 701"), { known: [], unknown: ["402 701"] }); // the daemon refuses it too
});

test("finding a rule", () => {
  const ids = (q) => M.findRules(by, q).map((r) => r.id);
  assert.deepEqual(ids(""), [402, 431, 701, 10047]);
  assert.deepEqual(ids("70"), [701]);
  assert.deepEqual(ids("php UPLOAD"), [402]);
  assert.deepEqual(ids("104801"), [10047]);
  assert.deepEqual(ids("only logs"), [431, 10047]);
  assert.deepEqual(ids("block"), [402]);
  assert.deepEqual(ids("2026"), [10047]);
  assert.deepEqual(ids("26"), []);
  assert.deepEqual(ids("nothing such"), []);
});

test("how many exceptions name a rule", () => {
  assert.deepEqual(M.exceptionsOf([{ rule_ids: [402, 701] }, { rule_ids: [402, 402] }, {}, null]), { 402: 2, 701: 1 });
});
