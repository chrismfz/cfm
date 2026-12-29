-- The WAF_BACKDOOR family (rules 431, 434, 436-438) as shipped: its modes, what stands down, and
-- what a hit of a cleared client is. What the rules match is cfm-edge's (modules/cfm_waf/tests;
-- edge-native/0012-waf-body-rules has the tests that stood here).

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local function disable_all_rules()
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then
      waf.set_rule(k, "disabled")
    end
  end
end

local function ctx(body, ct)
  return {
    uri     = "/upload/process.php",
    args    = "",
    method  = "POST",
    ip      = "203.0.113.7",
    headers = { ["Content-Type"] = ct or "application/x-www-form-urlencoded" },
    body    = body,
  }
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Shipped-default mode regression. rule 437 (encoded `<?php` opener) was split
-- into 437 + 438 (base64) on 2026-07-02; audit F16 then NARROWED 437 to the JS
-- `\x` hex-escape form only (the URL/HTML-entity/JS-unicode forms were removed
-- as legit-content encodings). BOTH ship at `challenge_v2` since 2026-09-23
-- (whole challenge tier moved); 438 was promoted to `block` on 2026-11-17 after
-- a 7-day fleet read (14 hits, every one an exploit).
-- Assert the built-in CFG defaults before any set_rule() mutation, so a later
-- promotion is a deliberate edit here rather than silent drift.
-- ─────────────────────────────────────────────────────────────────────────────

do
  local snap = waf.get_config()
  check(snap.rule_php_encoded_opener == "challenge_v2",
        "437 shipped default mode is challenge_v2")
  check(snap.rule_php_encoded_opener_b64 == "block",
        "438 shipped default mode is block")
  -- 431, 434 and 436: challenge_v2 since 2026-12-27.
  for _, k in ipairs({ "rule_php_char_pool_obfuscation", "rule_php_superglobal_callable", "rule_php_decode_chain" }) do
    check(snap[k] == "challenge_v2", k .. " shipped default mode is challenge_v2 (got " .. tostring(snap[k]) .. ")")
  end
  -- Removed 2026-12-27: no mode, no id, and an operator's leftover line is ignored.
  for id, k in pairs({ [421] = "rule_php_split_string_canary", [422] = "rule_php_dropper_wget_curl",
                       [423] = "rule_php_dropper_markers", [424] = "rule_php_filesize_recon",
                       [425] = "rule_php_touch_antiforensic", [430] = "rule_htaccess_poisoning",
                       [432] = "rule_php_polyglot_full_body", [433] = "rule_php_eval_loader_b64",
                       [435] = "rule_php_concat_funcname_eval", [503] = "rule_wp_admin_cross_screen",
                       [610] = "rule_range_abuse", [611] = "rule_bad_utf8" }) do
    check(snap[k] == nil and waf.rule_id_for(k) == nil, id .. " is removed")
  end
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 431, 434 and 436 as shipped: a challenge; after clearance a block (their family
-- is high-risk), which waf_security would ban for: TestWAFSecurityRuleHolds holds it.
-- ─────────────────────────────────────────────────────────────────────────────

do
  local engine = dofile("scripts/tests/waf_engine_stub.lua") -- they have no Lua
  local shipped = { [431] = { "rule_php_char_pool_obfuscation", "CHAR_POOL_BUILDER" },
                    [434] = { "rule_php_superglobal_callable", "SG_GET_CALL" },
                    [436] = { "rule_php_decode_chain", "DECODE_CHAIN" } }
  for id, t in pairs(shipped) do
    disable_all_rules()
    waf.set_rule(t[1], "challenge_v2")
    engine.says({ { id, t[2] } })
    local hit, reason, _, action, _, rid = waf.check(ctx("{}", "application/json"))
    check(hit == true and rid == id and reason == "WAF_BACKDOOR:" .. t[2] and action == "challenge_v2",
          id .. " challenges PHP in a JSON body (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
    check(waf.post_clearance_action(action, reason) == "block", id .. ": a cleared client's hit is a block")
    -- a code editor's save and a plugin upload are not read
    for _, u in ipairs({ { "/wp-json/code-snippets/v1/snippets", "" }, { "/wp-admin/update.php", "action=upload-plugin" } }) do
      local c = ctx("{}", "application/json")
      c.uri, c.args = u[1], u[2]
      check(waf.check(c) ~= true, id .. " stands down on " .. u[1])
    end
  end
end

if fails > 0 then
  io.stderr:write(string.format("FAILED %d tests\n", fails))
  os.exit(1)
end
print("ok: cfm_waf backdoor tests (431, 434, 436-438)")
