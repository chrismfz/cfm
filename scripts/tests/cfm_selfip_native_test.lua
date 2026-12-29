-- cfm_selfip.lua next to cfm-edge's own answers: the Lua decides, a difference counts only when it
-- stands, and nothing cfm-edge does or lacks changes an answer. And who counts a throttle
-- (cfm_rules.lua, cfm_ua_emergency.lua): cfm-edge where it can, else the shared dict as before.
package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function check(c, m) if not c then fails = fails + 1; print("FAIL - " .. m) end end

local function dict()
  local s = {}
  return { s = s, get = function(_, k) return s[k] end, set = function(_, k, v) s[k] = v return true end,
    add = function(_, k, v) if s[k] ~= nil then return false, "exists" end s[k] = v return true end,
    delete = function(_, k) s[k] = nil end,
    incr = function(_, k, n) if not s[k] then return nil, "not found" end s[k] = s[k] + n return s[k] end }
end
local now, logged = 1000, 0
local m, dec = dict(), dict()
ngx = { shared = { cfm_metrics = m, cfm_decisions = dec, cfm_ua_throttle = dict() }, time = function() return now end,
  now = function() return now end, log = function() logged = logged + 1 end, WARN = 1, ERR = 2 }
package.loaded["cfm_filecache"] = { get = function(path, o)
  if path:find("self_ips") then return o.transform({ ips = { ["192.0.2.1"] = true, ["2001:db8:0:5::7"] = true } }) end
  return o.transform({ ips = {}, v4_ranges = { { 167772160, 184549375 } } })
end }

local ans, asked = {}, 0
local fake = { addr = function(ip) asked = asked + 1 local a = ans[ip] or {} return a[1], a[2] end, client = function(ip) return (ans[ip] or {})[3] end }
package.loaded["cfm_tables"] = fake
local sip = dofile("configs/lua/cfm_selfip.lua")
local function n(k) return sip.native_stats()[k] end

ans["192.0.2.1"], ans["203.0.113.5"] = { true, false, "192.0.2.1" }, { true, false, "203.0.113.5" }
check(sip.is_self_origin("192.0.2.1") and not sip.is_self_origin("203.0.113.5"), "the Lua decides")
check(n("differ") == 0 and n("once") == 1 and logged == 1, "the first is counted apart, and said")
for i = 1, 8 do now = now + 10; ans["203.0.113.1" .. i] = { true, false }; sip.is_self_origin("203.0.113.1" .. i) end
check(n("differ") == 0 and n("once") == 9, "so are the ones soon after, as after a change of the lists: " .. n("once"))
now = now + 10; ans["203.0.113.30"] = { true, false }; sip.is_self_origin("203.0.113.30")
check(n("differ") == 1 and n("differ_at") == now, "a kind that goes on differing, each client asked once")
now = now + 5; check(sip.is_self_origin("203.0.113.5") == false and n("differ") == 2, "and the Lua still decides")
ans["2001:db8:0:7::1"] = { false, false, "x" }; sip.count_key("2001:db8:0:7::1"); check(n("differ") == 2 and n("once") == 10, "another kind has its own")
now = now + 301; sip.is_self_origin("203.0.113.5"); check(n("differ") == 2 and n("once") == 11, "a new beginning after a pause")
ans["198.51.100.9"] = { nil, nil, nil }
for _ = 1, 200 do now = now + 1; sip.is_self_origin("198.51.100.9"); sip.count_key("198.51.100.9") end
check(n("differ") == 2 and n("agree") == 0, "not reported is neither")
ans["::ffff:10.0.0.1"] = { true, false, "10.0.0.1" }
for _ = 1, 200 do now = now + 1; sip.is_self_origin("::ffff:10.0.0.1"); sip.count_key("::ffff:10.0.0.1") end
check(n("differ") == 2, "an IPv4 client written as IPv6 is left out")
ans["2001:db8:0:5::9"] = { false, false, "2001:db8:0:5::9" }
ans["2001:db8:0:6::9"] = { false, false, "2001:db8:0:6::/64" }
for _ = 1, 64 do sip.count_key("2001:db8:0:5::9"); sip.count_key("2001:db8:0:6::9") end
check(n("agree") >= 128 and sip.count_key("2001:db8:0:6::9") == "2001:db8:0:6::/64", "the keys: " .. n("agree"))
check(sip.is_trusted_proxy("203.0.113.5") == nil, "no file of proxies here: unknown, whatever cfm-edge says")
sip.is_self_origin(nil); sip.count_key(nil) -- no raise
check(asked > 0, "asked")
package.loaded["cfm_tables"] = {} -- an older one
local old = dofile("configs/lua/cfm_selfip.lua")
check(old.is_self_origin("10.1.2.3") and old.count_key("2001:db8:0:6::9") == "2001:db8:0:6::/64" and old.native_stats().differ == 2 and old.native_stats().once == 11, "without cfm-edge's")

-- the throttles
local calls, wait = {}, false
package.loaded["cfm_tables"] = { throttle = function(what, who, limit, window) calls[#calls + 1] = table.concat({ what, who, limit, window }, " ") return wait end }
package.loaded["cfm_selfip"] = { count_key = function(ip) return "k:" .. ip end }
local rules, ua = dofile("configs/lua/cfm_rules.lua"), dofile("configs/lua/cfm_ua_emergency.lua")
rules.init({})
local function rule(d) d.rule_action = "throttle" return rules.apply(d, { host = "a.test", ip = "192.0.2.9" }) end
local function counted() local c = 0 for k in pairs(dec.s) do if k:find("^tr") then c = c + 1 end end return c end
check(rule({ throttle_profile = "hard_bot" }).action == "allow" and calls[1] == "tr|hard_bot|a.test k:192.0.2.9 5 10", "a profile: " .. tostring(calls[1]))
check(rule({ rule_id = "r1", throttle_rate = 0.5, throttle_per = "vhost" }).action == "allow" and calls[2] == "trt|r1|a.test  5 10", "a vhost's budget: " .. tostring(calls[2]))
rule({ rule_id = "r1", throttle_rate = 10000, throttle_per = "node" }); check(calls[3] == "trt|r1|*  100000 10", "a node's: " .. tostring(calls[3]))
check(ua.throttle("badbot") == false and calls[4] == "ua_emerg|badbot  20 2", "a user agent's: " .. tostring(calls[4]))
wait = 7
local r = rule({ throttle_profile = "hard_bot" }); check(r.action == "throttle" and r.retry_after == 7, "refused, with cfm-edge's wait")
local hit, retry = ua.throttle("badbot"); check(hit == true and retry == 7, "and the user agent")
check(counted() == 0, "nothing is counted twice")
wait = nil
for _ = 1, 5 do check(rule({ throttle_profile = "hard_bot" }).action == "allow", "the shared dict counts") end
check(rule({ throttle_profile = "hard_bot" }).action == "throttle" and counted() == 1, "where cfm-edge does not")

if fails > 0 then os.exit(1) end
print("cfm_selfip_native_test: ok")
