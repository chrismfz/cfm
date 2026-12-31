-- A logonly WAF hit used to route the request to the origin on the spot, so
-- everything after the WAF never ran for it: the forced challenge (Step 2.5),
-- the bridge decision (Step 3: IP block, vhost challenge / under-attack,
-- traffic rules, throttles) and the fingerprint challenge floor. Any request
-- could buy that by tripping a logonly rule on purpose (a header
-- `X-A: ${date:}` trips rule_log4shell). It now records the hit and goes on
-- through Steps 2b-4 like a clean request.
--
-- And waf.check() runs under pcall: a rule that raised took the request into
-- the request_failure handler, which under fail_open skipped the same steps.
-- Under fail_open the request now goes on without the WAF; under fail_closed
-- the error still reaches that handler (500).
--
-- Runs the real configs/lua/cfm.lua under a mocked ngx (cfm_lua_harness.lua).

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local H = dofile("scripts/tests/cfm_lua_harness.lua")


local LOG4 = { ["x-a"] = "${date:}" }  -- trips rule_log4shell's DATE tag (logonly at any mode)
-- a stand-in for cfm-edge
H.real_waf()
dofile("scripts/tests/waf_engine_stub.lua").says(function(q)
  return { q.headers["x-a"] and { 328, "DATE:HDR:x-a" } or nil }
end)
local function desc(r)
  return ("ok=%s action=%s up=%s exit=%s rpcs=%s err=%s"):format(tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.exited), r.rpcs, tostring(r.err))
end

-- ── The real WAF: a logonly hit no longer skips the steps after it ─────────
do
  local r = H.run{ headers = LOG4 }
  check(r.ok and r.action == "logonly" and r.upstream == "cfm_apache" and r.exited == nil,
        "logonly hit, nothing else: allowed, reported as logonly (" .. desc(r) .. ")")
  check(r.rpcs:find("ip_push", 1, true) and r.rpcs:find("decision", 1, true),
        "logonly hit: pushed AND the bridge decision consulted (" .. desc(r) .. ")")

  r = H.run{ headers = LOG4, verdict = { ip_action = "block", vhost_action = "allow" } }
  check(r.ok and r.action == "block" and r.exited == 403, "logonly hit + IP block → 403 (" .. desc(r) .. ")")
  check(r.rpcs:find("ip_push", 1, true), "the blocked logonly hit is still pushed (" .. desc(r) .. ")")

  r = H.run{ headers = LOG4, verdict = { ip_action = "allow", vhost_action = "challenge" } }
  check(r.ok and r.action == "challenge" and r.upstream == "cfm_challenge",
        "logonly hit + vhost challenge → challenge (" .. desc(r) .. ")")

  r = H.run{ headers = LOG4, verdict = { ip_action = "allow", vhost_action = "allow", rule_action = "block", rule_id = "r1" } }
  check(r.ok and r.exited == 403, "logonly hit + traffic-rule block → 403 (" .. desc(r) .. ")")

  r = H.run{ headers = LOG4, verdict = { ip_action = "allow", vhost_action = "allow", rule_action = "throttle", rule_id = "r2" },
             rules = function() return dofile("configs/lua/cfm_rules.lua") end, throttle = function() return 5 end }
  check(r.ok and r.exited == 429 and r.action == "throttle", "logonly hit + throttle rule → 429 (" .. desc(r) .. ")")

  -- An uncleared resumed POST with a logonly hit on a challenged vhost ends
  -- like a clean uncleared replay there: block_replayed (the loop guard).
  local function resumed(ctx) ctx.cfm_resumed_post = true end
  r = H.run{ headers = LOG4, method = "POST", ctx_init = resumed, verdict = { ip_action = "allow", vhost_action = "challenge" } }
  local clean = H.run{ method = "POST", ctx_init = resumed, verdict = { ip_action = "allow", vhost_action = "challenge" } }
  check(r.ok and r.action == "block_replayed" and clean.action == "block_replayed",
        "uncleared resumed POST + logonly hit on a challenged vhost: block_replayed, as a clean one (" .. desc(r) .. ")")
  -- A cleared one reaches the origin, as before.
  r = H.run{ headers = LOG4, method = "POST", ctx_init = resumed, clearance = true,
             vars = { cookie_cfm_clearance = "good" }, verdict = { ip_action = "allow", vhost_action = "challenge" } }
  check(r.ok and r.action == "logonly" and r.upstream == "cfm_apache",
        "cleared resumed POST + logonly hit: origin (" .. desc(r) .. ")")

  r = H.run{ headers = LOG4, fp_action = "challenge" }
  check(r.ok and r.action == "challenge", "logonly hit + fingerprint challenge floor → challenge (" .. desc(r) .. ")")

  r = H.run{ headers = LOG4, vars = { cfm_force_challenge = "1" } }
  check(r.ok and r.action == "challenge_forced", "logonly hit on a forced-challenge location → challenge (" .. desc(r) .. ")")

  -- A cleared client with a logonly hit takes the clearance fast path (2b),
  -- as before: reported logonly, origin, no bridge decision.
  r = H.run{ headers = LOG4, clearance = true, cookie = "cfm_clearance=good",
             vars = { cookie_cfm_clearance = "good" }, verdict = { ip_action = "block" } }
  check(r.ok and r.action == "logonly" and r.upstream == "cfm_apache" and not r.rpcs:find("decision", 1, true),
        "cleared logonly hit: Step 2b fast path, as before (" .. desc(r) .. ")")

  -- No hit: unchanged.
  r = H.run{}
  check(r.ok and r.action == "allow" and r.upstream == "cfm_apache", "clean request: allow (" .. desc(r) .. ")")
end

-- ── A fake WAF: logonly_pc, block, and a WAF that raises ────────────────────
local function fake_waf(check_fn)
  return {
    enabled = function() return true end,
    check = check_fn,
    should_push = function() return true end,
    also_rule_ids = function() return {} end,
  }
end
do
  local challenge = fake_waf(function()
    return true, "WAF_X:T", 600, "challenge", {}, 999, { { reason = "WAF_X:T", ttl = 600, waf_rule_id = 999 }, "logonly", true }
  end)
  local real, ctx = challenge.check, nil
  challenge.check = function(c) ctx = c; return real(c) end
  local r = H.run{ waf_fake = challenge, clearance = true, vars = { cookie_cfm_clearance = "good" } }
  check(ctx and (ctx.after_challenge or "") .. "/" .. (ctx.after_high_risk or "") == "logonly/block",
        "the WAF is told what becomes of a challenge after clearance")
  check(r.ok and r.action == "logonly_pc" and r.upstream == "cfm_apache",
        "cleared challenge-tier hit converted to logonly: reported logonly_pc (" .. desc(r) .. ")")

  -- a rule that does another thing on this site: the daemon is told what it would have done
  local pushed = {}
  local own = fake_waf(function() return true, "WAF_X:T", 10, "block", { { waf_rule_id = 999, was = "logonly" } }, 999 end)
  local real_waf = dofile("configs/lua/cfm_waf.lua")
  own.site_modes, own.site_only = real_waf.site_modes, real_waf.site_only
  r = H.run{ waf_fake = own, cjson = { encode = function(t) pushed[#pushed + 1] = t.site_modes return "{}" end, decode = function() end } }
  check(r.exited == 403 and #pushed == 1 and table.concat(pushed[1], ",") == "999:logonly", "a site's own block: refused, and said (" .. desc(r) .. ")")
  check(r.upstream == "cfm_block_rule" and not r.rpcs:find("observe", 1, true), "and its 403 counts for no ban (" .. desc(r) .. ")")
  for _, was in ipairs({ "block", false }) do
    own.check = function() return true, "WAF_X:T", 10, "block", { { waf_rule_id = 1, was = "logonly" }, { waf_rule_id = 999, was = was or nil } }, 999 end
    r = H.run{ waf_fake = own }
    check(r.upstream == "cfm_block" and r.rpcs:find("observe", 1, true), "any other block counts as before (" .. desc(r) .. ")")
  end

  local block = fake_waf(function() return true, "WAF_X:T", 600, "block", {}, 999 end)
  r = H.run{ waf_fake = block }
  check(r.ok and r.exited == 403 and not r.rpcs:find("decision", 1, true),
        "block hit: 403 at once, no bridge decision, as before (" .. desc(r) .. ")")

  -- cfm-edge gave no verdict: the request goes on, whatever fail_open is, and says so
  local mute = fake_waf(function() return nil end)
  for _, open in ipairs({ true, false }) do
    r = H.run{ waf_fake = mute, fail_open = open }
    check(r.ok and r.action == "waf_no_verdict" and r.upstream == "cfm_apache", "no verdict: allowed, reported (" .. desc(r) .. ")")
  end
  r = H.run{ waf_fake = mute, verdict = { ip_action = "block" } }
  check(r.ok and r.exited == 403, "no verdict: the bridge's IP block still applies (" .. desc(r) .. ")")
  r = H.run{ waf_fake = mute, micro = true }
  check(r.ok and r.execd == nil, "no verdict with micro armed: origin, not the micro cache (" .. desc(r) .. ")")

  local boom = fake_waf(function() error("rule exploded") end)
  r = H.run{ waf_fake = boom, fail_open = true, verdict = { ip_action = "block" } }
  check(r.ok and r.exited == 403 and r.action == "block",
        "WAF error under fail_open: the bridge's IP block still applies (" .. desc(r) .. ")")
  local logged = false
  for _, l in ipairs(r.logs) do
    if l:find("waf_error", 1, true) and l:find("rule exploded", 1, true) and l:find("traceback", 1, true) then logged = true end
  end
  check(logged, "WAF error under fail_open is logged, with the rule's stack")
  r = H.run{ waf_fake = boom, fail_open = true }
  check(r.ok and r.action == "waf_error" and r.upstream == "cfm_apache",
        "WAF error under fail_open, nothing else: allowed, reported waf_error (" .. desc(r) .. ")")
  r = H.run{ waf_fake = boom, fail_open = false }
  check(r.ok and r.exited == 500, "WAF error under fail_closed: 500, as before (" .. desc(r) .. ")")
end

-- ── A logonly hit is never micro-cached ─────────────────────────────────────
do
  local r = H.run{ micro = true }
  check(r.ok and r.execd == "@cfm_micro_5s", "clean allow with micro armed: micro cache (" .. desc(r) .. ")")
  r = H.run{ micro = true, headers = LOG4 }
  check(r.ok and r.execd == nil and r.action == "logonly" and r.upstream == "cfm_apache",
        "logonly hit with micro armed: origin, not the micro cache (" .. desc(r) .. ")")
  local boom = { enabled = function() return true end, check = function() error("rule exploded") end }
  r = H.run{ micro = true, waf_fake = boom, fail_open = true }
  check(r.ok and r.execd == nil and r.action == "waf_error" and r.upstream == "cfm_apache",
        "WAF error with micro armed: origin, not the micro cache (" .. desc(r) .. ")")
end
-- ── Rule 337 alone (who sent it, not what it carries): measured, not flagged ─
-- Pushed like any hit, but served as a clean request: micro cache open, no
-- logonly X-CFM-Action. With another logonly rule beside it, the usual
-- logonly handling applies.
do
  local function fake(hits)
    local real = H.real_waf()
    return setmetatable({
      enabled = function() return true end,
      check = function()
        local h = hits[1]
        return true, h.reason, 600, "logonly", hits, h.waf_rule_id
      end,
    }, { __index = real })
  end
  local only337 = { { reason = "WAF_CF_NOCLIENT:NOCLIENT", action = "logonly", waf_rule_id = 337 } }
  local r = H.run{ micro = true, waf_fake = fake(only337) }
  check(r.ok and r.execd == "@cfm_micro_5s" and r.action ~= "logonly",
        "337 alone with micro armed: micro cache, no logonly action (" .. desc(r) .. ")")
  check(r.rpcs:find("ip_push", 1, true), "337 alone: still pushed (" .. desc(r) .. ")")
  r = H.run{ waf_fake = fake(only337), verdict = { ip_action = "allow", vhost_action = "challenge" } }
  check(r.ok and r.action == "challenge", "337 alone + vhost challenge → challenge (" .. desc(r) .. ")")

  local with612 = {
    { reason = "WAF_FETCH_METADATA:X", action = "logonly", waf_rule_id = 612 },
    { reason = "WAF_CF_NOCLIENT:NOCLIENT", action = "logonly", waf_rule_id = 337 },
  }
  r = H.run{ micro = true, waf_fake = fake(with612) }
  check(r.ok and r.execd == nil and r.action == "logonly",
        "337 beside another logonly rule: origin, logonly as before (" .. desc(r) .. ")")

  -- Rule 531 at logonly (the wishlist link) the same; 530 not.
  local WISH = { reason = "WAF_WISHLIST_CRAWL:NO_REFERER", action = "logonly", waf_rule_id = 531 }
  r = H.run{ micro = true, waf_fake = fake({ WISH }) }
  check(r.ok and r.execd == "@cfm_micro_5s" and r.action ~= "logonly" and r.rpcs:find("ip_push", 1, true),
        "531 alone with micro armed: micro cache, still pushed (" .. desc(r) .. ")")
  r = H.run{ micro = true, waf_fake = fake({ WISH, only337[1] }) }
  check(r.ok and r.execd == "@cfm_micro_5s", "531 and 337: micro cache (" .. desc(r) .. ")")
  r = H.run{ micro = true, waf_fake = fake({ WISH, with612[1] }) }
  check(r.ok and r.execd == nil and r.action == "logonly", "531 beside 612: origin (" .. desc(r) .. ")")
  r = H.run{ micro = true, waf_fake = fake({ { reason = "WAF_CART_CRAWL:XSITE", action = "logonly", waf_rule_id = 530 } }) }
  check(r.ok and r.execd == nil and r.action == "logonly", "530 alone: origin, as before (" .. desc(r) .. ")")
  -- 531 raised: a challenge is served, and a cleared client's is logonly_pc.
  local up = { { reason = WISH.reason, action = "challenge_v2", waf_rule_id = 531 } }
  local function raised()
    return setmetatable({
      enabled = function() return true end,
      check = function() return true, WISH.reason, 600, "challenge_v2", up, 531, { up[1], "logonly", true } end,
    }, { __index = H.real_waf() })
  end
  r = H.run{ micro = true, waf_fake = raised() }
  check(r.ok and r.execd == nil and tostring(r.action):find("^challenge") and r.upstream == "cfm_challenge",
        "531 at challenge_v2: challenged (" .. desc(r) .. ")")
  r = H.run{ micro = true, waf_fake = raised(), clearance = true, vars = { cookie_cfm_clearance = "good" } }
  check(r.ok and r.execd == nil and r.action == "logonly_pc" and r.upstream == "cfm_apache",
        "531 at challenge_v2, cleared: logonly_pc, origin (" .. desc(r) .. ")")
end
do
  local f = assert(io.open("configs/lua/cfm.lua", "r"))
  local src = f:read("*a"); f:close()
  check(src:find('local function micro_cache_target()\n  if ngx.ctx.cfm_no_micro then micro_skip("waf"); return nil end', 1, true) ~= nil,
        "micro_cache_target refuses a flagged request")
end

if fails > 0 then
  io.stderr:write(("cfm logonly fall-through tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: a logonly WAF hit goes on through Steps 2b-4; a WAF error keeps them")
