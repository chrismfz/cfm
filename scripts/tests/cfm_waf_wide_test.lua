-- Test: a body longer than the rules read is asked about once more (body_scan_wide), and what only
-- that finds is written down and never acted on; 427's and 428's SQLI and XSS, past the first 32 KB.
-- luajit scripts/tests/cfm_waf_wide_test.lua
package.path = "configs/lua/?.lua;" .. package.path
_G.ngx = { now = function() return 1000 end, log = function(_, ...) _G.logged = table.concat({ ... }) end, WARN = 5, ERR = 4, var = {}, ctx = {} }
local engine = dofile("scripts/tests/waf_engine_stub.lua")
local waf = require("cfm_waf")
local MODES, RULES = require("cfm_waf_modes"), require("cfm_waf_native_request").RULES

local failed = 0
local function check(ok, what)
  if not ok then failed = failed + 1; print("FAIL: " .. what) end
end
local FORM = "application/x-www-form-urlencoded"
local function ask(body, more)
  local c = { uri = "/x", args = "", method = "POST", ip = "198.51.100.7", host = "a.gr",
              headers = { ["content-type"] = FORM, ["user-agent"] = "Mozilla/5.0", accept = "*/*" }, body = body }
  for k, v in pairs(more or {}) do
    if k == "headers" then for h, x in pairs(v) do c.headers[h] = x end else c[k] = v end
  end
  local _, reason, _, action, hits = waf.check(c)
  local by = {}
  for _, h in ipairs(hits or {}) do by[#by + 1] = h.waf_rule_id .. "=" .. h.reason .. "=" .. h.action end
  return action, reason, table.concat(by, " ")
end
local function pad(n, s) return "a=" .. string.rep("A", n) .. "&b=" .. s end
local SQL, XSS = "1 union select 2", "<script>x</script>"
engine.finds({ { "union select", 301, "SQLI" }, { "<script", 330, "SCRIPT" } })

-- behind the padding: logged, not acted on
local action, reason, hits = ask(pad(9000, SQL))
check(action == "logonly" and reason == "WAF_SQLI:SQLI:WIDE" and hits == "301=WAF_SQLI:SQLI:WIDE=logonly", "behind 9 KB: " .. hits)
check(_G.logged and _G.logged:find('rule=301 .*wide=1 tag=SQLI len=9021'), "its evidence line: " .. tostring(_G.logged))
-- before it, or without it: as ever, and once
for _, body in ipairs({ "b=" .. SQL, pad(7000, SQL), "b=" .. SQL .. "&" .. pad(9000, SQL) }) do
  action, _, hits = ask(body)
  check(action == "block" and hits == "301=WAF_SQLI=block", "within 8 KB: " .. hits)
end
-- past all that cfm.lua holds the call sees nothing
check(ask(pad(33000, SQL):sub(1, 32768)) == nil, "past 32 KB")
-- beside a hit that acts
action, reason, hits = ask("b=" .. XSS .. "&" .. pad(9000, SQL))
check(action == "challenge_v2" and reason == "WAF_XSS_BODY:SCRIPT" and hits:find("301=WAF_SQLI:SQLI:WIDE=logonly", 1, true), "beside a challenge: " .. hits)
action, _, hits = ask("b=" .. XSS .. "&" .. pad(9000, "x"))
check(hits == "330=WAF_XSS_BODY:SCRIPT=challenge_v2", "what the first question found is not told twice: " .. hits)
action, _, hits = ask("b=" .. SQL .. "&" .. pad(9000, XSS))
check(action == "block" and not hits:find("WIDE"), "behind a block nothing is added: " .. hits)
-- who may post script, may behind padding
check(ask(pad(9000, XSS)) == "logonly", "script behind padding")
check(ask(pad(9000, XSS), { cookie = "wordpress_logged_in_x=1" }) == nil, "script of a logged-in user")
-- an exclude, and a site whose owner switched its WAF off
check(ask(pad(9000, SQL), { skip_rule_ids = { [301] = true } }) == nil, "an exclude of the rule")
check(ask(pad(9000, SQL), { critical_only = true }) == nil, "critical_only")
waf.set_rule("rule_sqli", "disabled")
check(ask(pad(9000, SQL)) == nil, "a rule that the node switched off")
waf.set_rule("rule_sqli", "block")
-- No rule acts on it, whatever its mode, or the mode of its hit's tag.
for id, r in pairs(MODES) do
  if RULES[id] and id ~= 614 then
    local tags = { "X" }
    for t in pairs(r.modes or {}) do tags[#tags + 1] = t end
    for _, tag in ipairs(tags) do
      engine.says(function(q) return q.budget > 8192 and { { id, tag, "x", 0 } } or {} end)
      action, _, hits = ask(pad(9000, "x"))
      check(action == nil or action == "logonly", id .. " " .. tag .. " acts: " .. hits)
    end
  end
end

-- How often it is asked.
local asked = 0
engine.says(function() asked = asked + 1 return {} end)
local function times(...) asked = 0; ask(...); return asked end
check(times(pad(9000, "x")) == 2, "a form of 9 KB")
check(times(pad(8000, "x")) == 1, "a form of 8 KB")
check(times(pad(9000, "x"), { headers = { ["content-type"] = "application/json" } }) == 1, "JSON is read whole at once")
check(times("") == 1, "no body")

-- A second question without an answer leaves the first one's; 614 there speaks of the question,
-- and that was not the request's doing.
local ffi = require("ffi")
local hit
local function second(n, id)
  hit = hit or ffi.new("cfm_waf_hit_t[1]")
  require("cfm_waf_native_request")._set(function(_, q, out)
    local first = tonumber(q.body_budget) <= 8192
    hit[0].id = first and 330 or id
    hit[0].tag.data, hit[0].tag.len = "SCRIPT", 6
    out.hits, out.unread, out.hit = 1, 0, hit
    return first and 1 or n
  end, function() return 1 end, function() return nil end)
  local _, _, said = ask(pad(9000, SQL))
  return said == "330=WAF_XSS_BODY:SCRIPT=challenge_v2"
end
check(second(-1, 301), "no answer to the second question")
check(second(1, 614), "the second question over the engine's budget")
engine.gone()

-- 427 and 428: SQLI and XSS stand past the first 32 KB, or they are 301's and 330's.
for _, id in ipairs({ 427, 428 }) do
  for _, tag in ipairs({ "SQLI", "XSS" }) do
    engine.says({ { id, tag, o = 40000, k = "b", past = true } })
    _, _, hits = ask(pad(9000, "x"))
    check(hits == id .. "=WAF_PADDED:" .. tag .. "_PAST=logonly", id .. " " .. tag .. " past: " .. hits)
    engine.says({ { id, tag, o = 9000, k = "b" } })
    check(ask(pad(9000, "x")) == nil, id .. " " .. tag .. " in the first 32 KB")
  end
  engine.says({ { id, "XSS", o = 40000, k = "b", past = true } })
  check(ask(pad(9000, "x"), { headers = { referer = "https://a.gr/form" } }) == nil, id .. " script from the site's own page")
end

-- body_scan_wide = 0 asks once
package.loaded["cfm_waf"] = nil
package.preload["cfm_waf_config"] = function() return { body_scan_wide = 0 } end
waf = require("cfm_waf")
engine.gone()
engine.says(function() asked = asked + 1 return {} end)
check(times(pad(9000, "x")) == 1, "switched off")

if failed > 0 then print(failed .. " failed"); os.exit(1) end
print("cfm_waf_wide_test: OK")
