-- cfm_ask.lua: who asks the daemon for its decision, by the host's $cfm_ask_mode, and what cfm_decision.lua makes of cfm-edge's word.
-- The way to the daemon and back is cfm-edge's tests/t/cfm_ask.t, that it asks the same its tests/cfm-conf.sh ("the daemon asked").

package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local dict = {}
local shd = { get = function(_, k) return dict[k] end, set = function(_, k, v) dict[k] = v return true end, add = function(_, k, v) if dict[k] then return false end dict[k] = v return true end,
  delete = function(_, k) dict[k] = nil end, incr = function(_, k, n, i) dict[k] = (dict[k] or i or 0) + n return dict[k] end }
_G.ngx = { var = {}, ctx = {}, header = {}, shared = {}, WARN = 1, ERR = 2, now = function() return 100 end, time = function() return 100 end, log = function() end,
  md5 = function(s) return "h(" .. s .. ")" end, escape_uri = function(s) return s end }
package.loaded["cjson.safe"] = { decode = function(s) if s == "allow" then return { ip_action = "allow", vhost_action = "allow" } elseif s == "block" then return { ip_action = "block", vhost_action = "allow" } end end }

-- ── cfm_decision.lua with it ────────────────────────────────────────────────
local dec = require "cfm_decision"
local edge = { asked = 0 }
function edge.get() edge.asked = edge.asked + 1 if edge.answer == nil then return nil end return edge.answer, edge.why end
function edge.compare(t, b, k) edge.saw = { t, b, k } end
function edge.open() return edge.is_open or false end
local cfg = { token = "t", fail_open = true, decision_cache_ttl_ms = 90000 }
local c = dec.new(cfg, { shdict = shd, edge = edge })
local rpcs, said = 0, "allow"
c.http = function() rpcs = rpcs + 1 return said end
local function get() return c:get("203.0.113.1", "a.gr", "/x", "", "GET", "https", "ua", "GR", "web", true) end

edge.answer = { ip_action = "block", vhost_action = "allow" }
check(get() == edge.answer and rpcs == 0, "cfm-edge's answer is the answer, and the Lua asks nobody")
edge.answer, edge.why = false, "timeout"
local d = get()
check(d.ip_action == "allow" and d.err == "timeout" and rpcs == 0, "none: as an unreachable daemon, by the policy")
cfg.fail_open = false
check(get().ip_action == "block", "and closed where that is the policy")
cfg.fail_open, edge.answer = true, nil
check(get().ip_action == "allow" and rpcs == 1, "not asked: the Lua asks")
check(edge.saw and edge.saw[1]:find("^/nginx/decision%?ip=203") and edge.saw[2] == "allow" and edge.saw[3] == true, "and cfm-edge is compared: the target, the answer, kept")
edge.saw = nil
check(get()._cache and rpcs == 1 and edge.saw == nil, "a copy of the Lua's own: nobody was asked, nothing to compare")
dict, said = {}, "block"
get()
check(edge.saw[3] == false, "an answer that is not kept")
edge.compare = function() error("x") end
check(get().ip_action == "block", "a comparison that raises changes nothing")
edge.is_open = true
check(c:breaker_should_skip("fppolicy") and not c:breaker_should_skip("ip_push"), "the client policies' question follows cfm-edge's breaker, no other does")
check(not dec.new(cfg, { shdict = shd }):breaker_should_skip("fppolicy"), "without it: the Lua's own")

-- ── the module, on a runtime without cfm-edge's functions ───────────────────
package.loaded["resty.core.base"] = { get_request = function() end }
package.loaded["ngx.semaphore"] = { new = function() return { sem = 1, wait = function() end } end }
local ask = dofile("configs/lua/cfm_ask.lua")
for _, mode in ipairs { "on", "compare", "off", false } do
  ngx.var.cfm_ask_mode = mode or nil
  check(ask.get() == nil, tostring(mode) .. ": an older cfm-edge: the Lua asks")
  ask.compare("t", "b", true)
end
check(ask.open() == false, "and leaves nobody alone")

-- ── the panel ports have none of it ─────────────────────────────────────────
local f = assert(io.open("configs/lua/cfm_panel.lua")); local panel = f:read("*a"); f:close()
check(not panel:find("cfm_ask", 1, true), "cfm_panel.lua asks through the Lua")

if fails > 0 then os.exit(1) end
print("cfm_ask_test: all checks passed")
