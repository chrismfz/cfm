-- Tests for the "challenge_v2" WAF rule tier (arm-surfaces slice C).
--
-- challenge_v2 is a challenge-TIER mode: at the edge it serves the same
-- challenge page as "challenge" (cfm.lua's else-branch), but the ip_push
-- carries the verbatim "challenge_v2", which the daemon records as a
-- per-IP rung mark — a solve from that IP on any web host failing the passive
-- humanity score then earns no clearance (challenge_v2.go D5). This file
-- covers the cfm_waf.lua half of the contract:
--   * a hit at challenge_v2 goes to cfm.lua with that tier, and a cleared client's is never a
--     challenge again;
--   * should_push keys challenge_v2 as its own action tier, host-agnostic.
-- How the tiers weigh against each other is cfm-edge's judge's.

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

local engine = dofile("scripts/tests/waf_engine_stub.lua")
local function fresh_ctx(overrides)
  local ctx = {
    uri     = "/",
    args    = "",
    method  = "GET",
    ip      = "203.0.113.42",
    headers = {},
    body    = "",
  }
  for k, v in pairs(overrides or {}) do ctx[k] = v end
  return ctx
end

-- ── 0: shipped default — rule_xss (302) defaults to challenge_v2 ─────────────
-- Operator decision 2026-09-22 (same change that shipped the tier). Runs
-- BEFORE any set_rule mutation so it sees the module's own CFG default.
do
  local snap = waf.get_config()
  check(snap.rule_xss == "challenge_v2",
        "0: shipped default — rule_xss is challenge_v2 (got " .. tostring(snap.rule_xss) .. ")")
end

-- ── 2: a hit of rule 302 at challenge_v2 carries that tier (what is one: cfm-edge) ──
do
  engine.says({ { 302, "" } })
  local hit, reason, _, action, hits, rule_id = waf.check(fresh_ctx({ uri = "/page", args = "q=<script>" }))
  check(hit == true,                "2: xss v2 — hit=true")
  check(reason == "WAF_XSS",        "2: xss v2 — reason WAF_XSS (got " .. tostring(reason) .. ")")
  check(action == "challenge_v2",   "2: xss v2 — action challenge_v2 (got " .. tostring(action) .. ")")
  check(rule_id == 302,             "2: xss v2 — rule id 302 (got " .. tostring(rule_id) .. ")")
  check(hits and hits[1] and hits[1].action == "challenge_v2", "2: xss v2 — hits[1] carries the v2 tier")
end

-- ── 3: what a cleared client gets of a hit at either rung: never the challenge again ──
do
  for _, mode in ipairs({ "challenge", "challenge_v2", "challenge_click" }) do
    engine.says({ { 302, "", mode } })
    local _, _, _, action, hits, _, cleared = waf.check(fresh_ctx({ uri = "/page", args = "q=<script>" }))
    check(action == mode, "3: " .. mode .. " (got " .. tostring(action) .. ")")
    check(cleared and cleared[1] == hits[1] and cleared[2] == "logonly" and cleared[3] == true, "3: " .. mode .. ", cleared: logonly")
  end
end

-- ── 7: should_push — challenge_v2 is its own cooldown tier, host-agnostic ──
-- A plain-challenge push must not consume the window for a later v2 push of
-- the same family (and vice versa): the v2 push is what writes the rung mark
-- daemon-side, so suppressing it would silently downgrade the rung. The mark
-- is per IP, so one v2 push per (ip, family) window arms every host, and a
-- second host within the window is deduped like any other tier — which also
-- means a client rotating the Host header cannot multiply pushes.
do
  -- Fake dict with real ngx.shared :add semantics (refuses an existing key).
  -- The TTL is recorded: the key must EXPIRE with the cooldown, or the next
  -- window never re-pushes and the 15-minute mark lapses to v1.
  local store, ttls = {}, {}
  local sh = {
    add = function(_, k, v, ttl)
      if store[k] ~= nil then return false, "exists" end
      store[k], ttls[k] = v, ttl
      return true
    end,
  }
  local IP = "203.0.113.99"
  check(waf.should_push(sh, IP, "WAF_XSS", "challenge") == true,     "7: first challenge push goes out")
  check(waf.should_push(sh, IP, "WAF_XSS", "challenge_v2") == true,  "7: v2 push not masked by the challenge window")
  check(waf.should_push(sh, IP, "WAF_XSS", "challenge_v2") == false, "7: second v2 push in the window deduped")
  check(store["wafpush|WAF_XSS|challenge_v2|" .. IP] ~= nil,         "7: v2 cooldown key is (family, v2 tier, ip)")
  check(ttls["wafpush|WAF_XSS|challenge_v2|" .. IP] == waf.get_config().push_cooldown_sec,
    "7: v2 cooldown key expires with push_cooldown_sec (got " .. tostring(ttls["wafpush|WAF_XSS|challenge_v2|" .. IP]) .. ")")
  local n = 0
  for _ in pairs(store) do n = n + 1 end
  check(n == 2, "7: one key per (family, tier, ip), no per-host or budget keys (got " .. n .. ")")
  -- A host argument (the pre-2026-09-29 signature) changes nothing.
  check(waf.should_push(sh, IP, "WAF_XSS", "challenge_v2", "b.gr") == false, "7: a second host in the window is deduped")
  check(waf.get_config().push_v2_host_cap == nil, "7: push_v2_host_cap is gone")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("OK cfm_waf_challenge_v2_test")
