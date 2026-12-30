-- cfm_rules: the budget a throttle names, which cfm-edge counts, and what cfm.lua does with its answer.
-- Run from the repo root: luajit scripts/tests/cfm_rules_test.lua
package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function eq(got, want, m) if got ~= want then fails = fails + 1; print(("FAIL - %s: %s, not %s"):format(m, tostring(got), tostring(want))) end end

local asked, answer
local function throttle(what, who, limit, window)
  asked = table.concat({ what, who, limit, window }, " ")
  return answer
end
package.loaded["cfm_tables"] = dofile("scripts/tests/tables_stub.lua"){ throttle = throttle }
local rules = require("cfm_rules")
local function of(d, ip) asked = nil; return rules.wait(d, "a.test", ip or "192.0.2.9") end

-- which budget
for d, want in pairs({
  [{ throttle_profile = "soft_bot" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  [{ throttle_profile = "medium_bot" }] = "tr|medium_bot|a.test 192.0.2.9 10 10",
  [{ throttle_profile = "hard_bot" }] = "tr|hard_bot|a.test 192.0.2.9 5 10",
  [{}] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  [{ throttle_profile = "" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  [{ throttle_profile = "nope" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  -- throttle_total: never the client's
  [{ rule_id = "r1", throttle_rate = 0.5, throttle_per = "vhost" }] = "trt|r1|a.test  5 10",
  [{ rule_id = "r1", throttle_rate = 5, throttle_per = "node", throttle_profile = "hard_bot" }] = "trt|r1|*  50 10",
  [{ rule_id = "r1", throttle_rate = 0.01, throttle_per = "node" }] = "trt|r1|*  1 10",
  [{ rule_id = "r1", throttle_rate = 10000, throttle_per = "node" }] = "trt|r1|*  100000 10",
  -- malformed: a client's
  [{ rule_id = "", throttle_rate = 5, throttle_per = "node" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  [{ rule_id = "r1", throttle_rate = 5, throttle_per = "galaxy" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  [{ rule_id = "r1", throttle_rate = 0, throttle_per = "node" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
  [{ rule_id = "r1", throttle_rate = "x", throttle_per = "node" }] = "tr|soft_bot|a.test 192.0.2.9 20 10",
}) do
  of(d); eq(asked, want, "a budget")
end
of({}, "2001:db8:1:2::7"); eq(asked, "tr|soft_bot|a.test 2001:db8:1:2::/64 20 10", "an IPv6 client is its /64")

-- what cfm-edge says of it: over, within, not counted
for a, want in pairs({ [7] = 7, [false] = "nil" }) do
  answer = a; eq(tostring(of({})), tostring(want), "the answer"); eq(tostring(rules.ua_wait("badbot")), tostring(want), "a user agent's")
end
answer = nil; eq(of({}), nil, "not counted: it passes"); eq(rules.ua_wait("badbot"), nil, "there too")
asked = nil; rules.ua_wait("badbot"); eq(asked, "ua_emerg|badbot  20 2", "a user agent's budget")
for _, ua in ipairs({ "", "-" }) do asked = nil; rules.ua_wait(ua); eq(asked, nil, "no user agent") end
rules.ua_wait(nil); eq(asked, nil, "none at all")

-- cfm.lua
local H = dofile("scripts/tests/cfm_lua_harness.lua")
local function run(o)
  package.loaded["cfm_rules"] = nil
  o.rules = function() return dofile("configs/lua/cfm_rules.lua") end
  o.throttle = throttle
  return H.run(o)
end
local rule = { ip_action = "allow", vhost_action = "allow", rule_action = "throttle", rule_id = "r9", throttle_profile = "hard_bot" }
answer = 8
local r = run{ verdict = rule }
eq(r.exited, 429, "over: refused"); eq(r.headers["Retry-After"], "8", "for how long"); eq(r.action, "throttle", "said so")
answer = false; r = run{ verdict = rule }
eq(r.exited, nil, "within: served"); eq(r.upstream, "cfm_apache", "by the origin")
answer = nil; r = run{ verdict = rule }
eq(r.exited, nil, "not counted: served")
answer = 2; r = run{ verdict = { ip_action = "allow", vhost_action = "allow" }, ua_rule = { ua = "badbot", action = "throttle" } }
eq(r.exited, 429, "a user agent over its budget"); eq(r.headers["Retry-After"], "2", "for how long")
answer = false; r = run{ verdict = { ip_action = "allow", vhost_action = "allow" }, ua_rule = { ua = "badbot", action = "throttle" } }
eq(r.exited, nil, "within its budget")

if fails > 0 then os.exit(1) end
print("cfm_rules_test: ok")
