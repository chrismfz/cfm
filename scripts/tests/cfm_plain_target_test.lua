-- cfm.lua hands the decision its plainness bit (cfm_decision.plain_target):
-- true only when the raw request target is the decoded path and there is no
-- query. The daemon lifts the crawler files (robots.txt, sitemaps) only for
-- plain=1, so a crafted raw target that decodes to /robots.txt must read
-- false here (docs/challenge-arming.md §1.5).

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local function run(uri, request_uri, args)
  return H.run{ uri = uri, request_uri = request_uri, vars = { args = args } }
end

local r = run("/robots.txt", "/robots.txt", nil)
check(r.ok and r.rpcs:find("decision", 1, true) and r.plain == true, "plain robots.txt → plain=true (ok=" .. tostring(r.ok) .. " err=" .. tostring(r.err) .. " plain=" .. tostring(r.plain) .. ")")
r = run("/robots.txt", "/%72obots.txt", nil)
check(r.ok and r.rpcs:find("decision", 1, true) and r.plain == false,
  "an escaped raw target → plain=false (rpcs=" .. r.rpcs .. " plain=" .. tostring(r.plain) .. ")")
-- The dot-segment form (`/%73earch/x/%2e%2e/%2e%2e/robots.txt`) never reaches
-- the decision here: the WAF stops the traversal first. Either way it is not
-- plain: cfm_decision_cache_key_test.lua pins plain_target on it.
r = run("/robots.txt", "/robots.txt?a=1", "a=1")
check(r.ok and r.plain == false, "a query → plain=false (plain=" .. tostring(r.plain) .. ")")
r = run("/robots.txt", "//robots.txt", nil)
check(r.ok and r.plain == false, "merged slashes → plain=false (plain=" .. tostring(r.plain) .. ")")

if fails > 0 then
  io.stderr:write("\n" .. fails .. " test(s) failed in cfm_plain_target_test.lua\n")
  os.exit(1)
end
io.stdout:write("ok: cfm.lua sends the plain bit from cfm_decision.plain_target\n")
