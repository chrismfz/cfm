-- Who counts a throttle (cfm_rules.lua, cfm_ua_emergency.lua): cfm-edge where it can, else the shared
-- dict.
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
local now = 1000
local m, dec = dict(), dict()
ngx = { shared = { cfm_metrics = m, cfm_decisions = dec, cfm_ua_throttle = dict() }, time = function() return now end,
  now = function() return now end, log = function() end, WARN = 1, ERR = 2 }

local calls, wait = {}, false
package.loaded["cfm_tables"] = { throttle = function(what, who, limit, window) calls[#calls + 1] = table.concat({ what, who, limit, window }, " ") return wait end,
  count_key = function(ip) return "k:" .. ip end }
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
print("cfm_throttle_native_test: ok")
