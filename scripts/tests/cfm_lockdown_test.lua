-- Vhost LOCKDOWN at the edge (internal/webdetector/vhost_lockdown.go):
--   * cfm.lua Step 0 withdraws the crawler ("1") bypass on a locked vhost, so
--     the client meets the vhost challenge; a CDN ("2") keeps its bypass;
--   * any failure to answer (cfm_tables.lua) leaves the bypass as it always was.

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local function desc(r)
  return ("ok=%s up=%s exit=%s rpcs=%s err=%s"):format(tostring(r.ok), tostring(r.upstream),
    tostring(r.exited), r.rpcs, tostring(r.err))
end
local function bypassed(r) return r.ok and r.upstream == "cfm_apache" and r.rpcs == "" end
local CHAL = { ip_action = "allow", vhost_action = "challenge" }

-- ── Step 0 ────────────────────────────────────────────────────────────────────
do
  local locked = { ["shop.gr"] = true }
  local cases = {
    { name = "crawler, no lockdown",            bp = "1", lock = {},     want = "bypass" },
    { name = "crawler, locked vhost",           bp = "1", lock = locked, want = "held" },
    { name = "CDN, locked vhost",               bp = "2", lock = locked, want = "bypass" },
    { name = "crawler, another vhost locked",   bp = "1", lock = { ["other.gr"] = true }, want = "bypass" },
    { name = "crawler, module fails to load",   bp = "1", lock = nil,    want = "bypass" },
    { name = "crawler, module check raises",    bp = "1", lock = "raise", want = "bypass" },
    { name = "not on the list, locked vhost",   bp = "0", lock = locked, want = "held" },
  }
  for _, c in ipairs(cases) do
    local r = H.run{ host = "shop.gr", vars = { cfm_bypass_ip = c.bp }, lockdown = c.lock, tables = c.lock ~= nil, verdict = CHAL }
    if c.want == "bypass" then
      check(bypassed(r), c.name .. ": must keep the Step 0 bypass: " .. desc(r))
    else
      check(r.ok and not bypassed(r) and r.rpcs:find("decision", 1, true) ~= nil,
            c.name .. ": must go on to the bridge decision (the vhost challenge): " .. desc(r))
    end
  end
  -- The lockdown is asked about the request's own host.
  local asked
  H.run{ host = "www.shop.gr", vars = { cfm_bypass_ip = "1" }, verdict = CHAL,
         lockdown = function(h) asked = h; return false end }
  check(asked == "www.shop.gr", "Step 0 asks about the request host, got " .. tostring(asked))
  -- A CDN client never even asks (no lookup on the 2 prefixes).
  asked = nil
  H.run{ host = "shop.gr", vars = { cfm_bypass_ip = "2" }, verdict = CHAL,
         lockdown = function(h) asked = h; return true end }
  check(asked == nil, "a CDN client must not consult the lockdown set")
end

-- ── A held crawler skips the inline WAF, as its bypass always did ────────────
-- (a site's bait — a sitemap link carrying SQLi — must not make an armed rule
-- push an autoblock that nft-bans Googlebot node-wide). Everyone else on the
-- locked vhost still meets the WAF.
do
  local calls = 0
  local fake = {
    enabled = function() return true end,
    check = function() calls = calls + 1; return true, "WAF_SQLI:T", 21600, "block", {}, 301 end,
    should_push = function() return true end,
    also_rule_ids = function() return {} end,
    after_clearance = function(_, a, why, ttl, id) return a, why, ttl, id, false end,
  }
  local r = H.run{ host = "shop.gr", vars = { cfm_bypass_ip = "1" }, lockdown = { ["shop.gr"] = true },
                   verdict = CHAL, waf_fake = fake }
  check(r.ok and calls == 0, "a held crawler must not reach the WAF (calls=" .. calls .. "): " .. desc(r))
  check(not r.rpcs:find("ip", 1, true) or r.rpcs:find("decision", 1, true) == 1,
        "no WAF push for a held crawler: " .. desc(r))
  calls = 0
  r = H.run{ host = "shop.gr", vars = { cfm_bypass_ip = "0" }, lockdown = { ["shop.gr"] = true },
             verdict = CHAL, waf_fake = fake }
  check(calls == 1, "a client not on the bypass list still meets the WAF on a locked vhost (calls=" .. calls .. ")")
end

if fails > 0 then
  io.stderr:write("\n" .. fails .. " test(s) failed in cfm_lockdown_test.lua\n")
  os.exit(1)
end
io.stdout:write("ok: vhost lockdown — Step 0 withdraws the crawler bypass on a locked vhost, CDN keeps it, fail-open\n")
