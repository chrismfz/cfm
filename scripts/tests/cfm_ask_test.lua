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

-- ── what the daemon is only told ────────────────────────────────────────────
local http
c.http = function(_, m, p, b) http = { m, p, b } return "" end
edge.tell = function(p, b) edge.told = { p, b } return edge.takes end
edge.takes = true
c:tell("observe", "/nginx/observe", "{}")
check(edge.told[1] == "/nginx/observe" and edge.told[2] == "{}" and http == nil, "cfm-edge tells it, and nobody waits")
edge.takes = false
c:tell("observe", "/nginx/observe", "{}")
check(http and http[1] == "POST" and http[2] == "/nginx/observe" and http[3] == "{}", "it could not: the Lua tells it")
http, edge.tell = nil, function() error("x") end
c:tell("observe", "/nginx/observe", "{}")
check(http ~= nil, "nor does an error lose it")
http, edge.tell = nil, nil
c:tell("observe", "/nginx/observe", "{}")
check(http ~= nil, "an older cfm_ask.lua")
do -- a challenge's mark has to be there before the visitor is
  local f = assert(io.open("configs/lua/cfm.lua")); local s = f:read("*a"); f:close()
  local i = assert(s:find("if waf_challenge_tier then\n", 1, true))
  local part = s:sub(i, i + 500)
  check((part:find('decision:rpc("ip_push"', 1, true) or 1e9) < (part:find(' tell("ip_push"', 1, true) or 0), "the visitor of a challenge waits for its mark, no other")
end

-- ── the module, on a runtime without cfm-edge's functions ───────────────────
package.loaded["resty.core.base"] = { get_request = function() end }
package.loaded["ngx.semaphore"] = { new = function() return { sem = 1, wait = function() end } end }
local ask = dofile("configs/lua/cfm_ask.lua")
for _, mode in ipairs { "on", "compare", "off", false } do
  ngx.var.cfm_ask_mode = mode or nil
  check(ask.get() == nil, tostring(mode) .. ": an older cfm-edge: the Lua asks")
  ask.compare("t", "b", true)
end
ngx.var.cfm_ask_mode = "on"
check(ask.tell("/nginx/observe", "{}") == false, "and tells nothing")
check(ask.open() == false, "and leaves nobody alone")

-- ── the panel ports: cfm-edge asks nothing for them here, it is told what the Lua asked and heard ─────────────────────
local f = assert(io.open("configs/lua/cfm_panel.lua")); local panel = f:read("*a"); f:close()
local uses = { panel_said = 0, panel_away = 0, panel_compare = 0, panel_solved = 0, open = 0 }
for name in panel:gmatch("ask%.(%a[%w_]*)") do
  check(uses[name], "cfm_panel.lua has cfm_ask." .. name)
  uses[name] = (uses[name] or 0) + 1
end
for name, n in pairs(uses) do check(n > 0, "cfm_panel.lua does not use cfm_ask." .. name) end
check(panel:find("edge%s*=%s*panel_ask and { get = function%(%) end,"), "cfm_panel.lua's client asks by itself")

local ffi = require "ffi"
local told = {}
package.loaded["resty.core.base"] = { get_request = function() return ffi.cast("void *", 7) end }
package.loaded["ngx.semaphore"] = { new = function() end }
package.loaded["cfm_ask"] = nil
local real, mode, solved = ffi.C, nil, 1
package.loaded["ffi"] = setmetatable({ C = setmetatable({
  cfm_panel_said_v1 = function(_, ...) told[#told + 1] = "said " .. table.concat({ ... }, " ") end,
  cfm_panel_away_v1 = function(_, n) told[#told + 1] = "away " .. n end,
  cfm_panel_gone_v1 = function() told[#told + 1] = "gone" end,
  cfm_panel_solved_v1 = function() told[#told + 1] = "solved?" return solved end,
  cfm_ask_compare_v1 = function(_, t, _, b, _, k) told[#told + 1] = "compare " .. t .. " " .. b .. " " .. k return 0 end,
  cfm_ask_start_v1 = 0, cfm_ask_take_v1 = 0, cfm_ask_open_v1 = 0,
}, { __index = real }) }, { __index = ffi })
local pa = require "cfm_ask"
local function all()
  told = {}
  pa.panel_said({ ip_action = "block", vhost_action = "challenge", rule_action = "throttle", policy_deny = true })
  pa.panel_said({ ip_action = "allow", vhost_action = "shed", rule_action = "observe" })
  pa.panel_said({ ip_action = "allow", vhost_action = "allow", err = "http 500 x" })
  pa.panel_said({ ip_action = "allow", vhost_action = "allow", err = "decode_failed" })
  pa.panel_said({ ip_action = "allow", vhost_action = "allow", err = "timeout" })
  pa.panel_away(true)
  pa.panel_away(true, true)
  pa.panel_away(false)
  pa.panel_compare("/t", "{}", true)
  return table.concat(told, "; ")
end
for _, other in ipairs({ "on", "off", "" }) do
  ngx.var.cfm_panel_mode = other
  check(all() == "", "$cfm_panel_mode " .. other .. ": nobody is told")
end
ngx.var.cfm_panel_mode = nil
check(all() == "", "a configuration without it: nobody is told")
pa.panel_gone()
check(told[1] == "gone", "the page that did not come is told whoever decides")
check(pa.panel_solved() == true, "and so is who solved a challenge asked for")
solved = 0
check(pa.panel_solved() == false, "who did not meets one")
-- an older cfm-edge has not that one: it is told the rest all the same
local lib = package.loaded["ffi"].C
local had = rawget(lib, "cfm_panel_solved_v1")
rawset(lib, "cfm_panel_solved_v1", nil)
package.loaded["cfm_ask"] = nil
local older = require "cfm_ask"
told = {}
older.panel_gone()
check(older.panel_solved() == false and older.panel_solved() == false and told[1] == "gone", "an older cfm-edge remembers nobody, and is told the rest")
rawset(lib, "cfm_panel_solved_v1", had)
ngx.var.cfm_panel_mode = "compare"
check(all() == "said 0 3 2 1 1; said 0 0 0 0 0; said 1 0 0 0 0; said 1 0 0 0 0; said 2 0 0 0 0; away 1; away 2; away 0; compare /t {} 1", "compared: " .. table.concat(told, "; "))

if fails > 0 then os.exit(1) end
print("cfm_ask_test: all checks passed")
