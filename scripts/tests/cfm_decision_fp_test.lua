-- The decision RPC carries fp=<the Step 0c cfm_tlsfp tuple> for the G1
-- shadow's pre-challenge group match (challenge_groups_shadow.go, log only).
-- Only the tuple already in ngx.ctx.cfm_tlsfp_raw is sent; false (plain
-- HTTP, a trusted-proxy relay), an empty one or a missing ngx.ctx sends none.

package.loaded["cjson.safe"] = {
  decode = function() return { ip_action = "allow", vhost_action = "allow" } end,
  encode = function() return "{}" end,
}
package.path = package.path .. ";configs/lua/?.lua;./?.lua"

_G.ngx = { WARN = 1, ERR = 2, INFO = 3, ctx = {}, header = {}, var = {},
           now = function() return 1000 end, log = function() end,
           md5 = function(s) return tostring(s) end,
           escape_uri = function(s) return (tostring(s or ""):gsub("[^%w%-%._~]", function(c) return ("%%%02X"):format(c:byte()) end)) end }

local cfm_decision = require("cfm_decision")

local fails = 0
local function check(cond, msg) if cond then return end fails = fails + 1; io.stderr:write("FAIL: " .. msg .. "\n") end

local function path_for(ctx)
  ngx.ctx = ctx
  local seen
  local c = cfm_decision.new({ token = "t" .. string.rep("x", 32), fail_open = true, decision_cache_ttl_ms = 0 },
                             { shdict = { get = function() return nil end, set = function() end, add = function() return true end } })
  c.rpc = function(_, _, _, path) seen = path; return "BODY", nil end
  c:get("203.0.113.9", "h", "/u", "", "GET", "https", "ua", "US", "web")
  return seen or ""
end

check(path_for({ cfm_tlsfp_raw = "771|4865,4866|29|h2" }):find("&fp=771%7C4865%2C4866%7C29%7Ch2", 1, true),
      "a Step 0c tuple is sent, escaped")
check(not path_for({ cfm_tlsfp_raw = false }):find("fp=", 1, true), "false (plain HTTP / relay): no fp")
check(not path_for({ cfm_tlsfp_raw = "" }):find("fp=", 1, true), "an empty tuple: no fp")
check(not path_for({}):find("fp=", 1, true), "Step 0c skipped: no fp")
check(not path_for(nil):find("fp=", 1, true), "no ngx.ctx: no fp")

if fails > 0 then
  io.stderr:write(("decision fp tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: the decision RPC carries the Step 0c tls tuple as fp=")
