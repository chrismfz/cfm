-- Test: a body longer than the rules read is asked about once more where nothing blocked
-- (body_scan_wide), and what only that finds is written down (427, 428: WIDE) and never acted on; and
-- 427's and 428's SQLI and XSS, past the first 32 KB.
-- luajit scripts/tests/cfm_waf_wide_test.lua
package.path = "configs/lua/?.lua;" .. package.path
local logged = {}
local now = 1000
_G.ngx = { now = function() now = now + 100 return now end, log = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
           WARN = 5, ERR = 4, var = {}, ctx = {} }
local engine = dofile("scripts/tests/waf_engine_stub.lua")
local waf = require("cfm_waf")
local native = require("cfm_waf_native_request")
local MODES, RULES = require("cfm_waf_modes"), native.RULES

local failed = 0
local function check(ok, what)
  if not ok then failed = failed + 1; print("FAIL: " .. what) end
end
local function ask(body, more)
  local c = { uri = "/x", args = "", method = "POST", ip = "198.51.100.7", host = "a.gr", body = body,
              headers = { ["content-type"] = "application/x-www-form-urlencoded", ["user-agent"] = "Mozilla/5.0", accept = "*/*" } }
  for k, v in pairs(more or {}) do
    if k == "headers" then for h, x in pairs(v) do c.headers[h] = x end else c[k] = v end
  end
  logged = {}
  local _, reason, _, action, hits = waf.check(c)
  local by = {}
  for _, h in ipairs(hits or {}) do by[#by + 1] = h.waf_rule_id .. "=" .. h.reason .. "=" .. h.action end
  return table.concat(by, " "), action, reason
end
local function pad(n, s) return "a=" .. string.rep("A", n) .. "&b=" .. s end
local SQL, XSS = "1 union select 2", "<script>x</script>"
local BLOCKED, WIDE = "301=WAF_SQLI=block", "427=WAF_PADDED:WIDE:301=logonly"
local SCRIPT = "330=WAF_XSS_BODY:SCRIPT=challenge_v2"
engine.finds({ { "union select", 301, "SQLI" }, { "<script", 330, "SCRIPT" } })

-- behind the padding: logged, not acted on
local hits, action, reason = ask(pad(9000, SQL))
check(hits == WIDE and action == "logonly", "behind 9 KB: " .. hits)
check(table.concat(logged):find('evidence rule=427 [^\n]*value="wide=301:SQLI len=9021"'), "its evidence line: " .. table.concat(logged))
check(ask(pad(17000, SQL), { headers = { ["content-type"] = "multipart/form-data; boundary=a" } }) == WIDE, "multipart")
check(ask(pad(17000, SQL), { headers = { ["content-type"] = "text/xml" } }) == "428=WAF_PADDED:WIDE:301=logonly", "XML is 428's")
check(ask(pad(9000, XSS .. SQL)) == "427=WAF_PADDED:WIDE:301,330=logonly", "two rules, one hit")
-- before it, or without it: as ever
for _, body in ipairs({ "b=" .. SQL, pad(7000, SQL), "b=" .. SQL .. "&" .. pad(9000, SQL), "b=" .. SQL .. "&" .. pad(9000, XSS) }) do
  hits = ask(body)
  check(hits == BLOCKED, "within 8 KB: " .. hits)
end
check(ask(pad(33000, SQL):sub(1, 32768)) == "", "past 32 KB")
-- beside a hit that acts: last, and never the headline
hits, action, reason = ask("b=" .. XSS .. "&" .. pad(9000, SQL))
check(action == "challenge_v2" and reason == "WAF_XSS_BODY:SCRIPT" and hits == SCRIPT .. " " .. WIDE, "beside a challenge: " .. hits)
check(ask("b=" .. XSS .. "&" .. pad(9000, XSS)) == SCRIPT, "what the first question found is not told twice")
-- another tag of the same rule is
engine.says(function(q) return { { 328, q.budget > 8192 and "PLAIN" or "ENV" } } end)
hits = ask(pad(9000, "x"))
check(hits == "328=WAF_CVE:LOG4SHELL:ENV=logonly 427=WAF_PADDED:WIDE:328=logonly", "a tag that says more: " .. hits)
-- 444 (what 431 to 439 do not reach) stands behind it
engine.says(function(q) return { { 444, "DECODE_CHAIN" }, q.budget > 8192 and { 301, "SQLI" } or nil } end)
hits, action, reason = ask(pad(9000, "x"))
check(reason == "WAF_PADDED:WIDE:301" and hits == WIDE .. " 444=WAF_PHP_HIDDEN:DECODE_CHAIN=logonly", "beside 444: " .. hits)
engine.finds({ { "union select", 301, "SQLI" }, { "<script", 330, "SCRIPT" } })
-- 445 speaks for itself, and only logs what it finds there
engine.finds({ { "union select", 301, "SQLI" }, { "{{config.items", 445, "EXPR_BODY" } })
waf.set_rule("rule_template_injection", "block")
check(ask(pad(9000, SQL .. "{{config.items()}}")) == WIDE .. " 445=WAF_SSTI:EXPR_BODY=logonly", "445 behind padding, beside 301")
check(ask(pad(9000, "{{config.items()}}"), { skip_rule_ids = { [445] = true } }) == "", "an exclude of 445")
check(ask("b={{config.items()}}") == "445=WAF_SSTI:EXPR_BODY=block", "445 in what it reads")
waf.set_rule("rule_template_injection", "disabled")
check(ask(pad(9000, "{{config.items()}}")) == "", "445 switched off")
waf.set_rule("rule_template_injection", "logonly")
engine.finds({ { "union select", 301, "SQLI" }, { "<script", 330, "SCRIPT" } })
-- who may post script, may behind padding
check(ask(pad(9000, XSS)) == "427=WAF_PADDED:WIDE:330=logonly", "script behind padding")
check(ask(pad(9000, XSS), { cookie = "wordpress_logged_in_x=1" }) == "", "script of a logged-in user")
-- excludes, and a site whose owner switched its WAF off
check(ask(pad(9000, SQL), { skip_rule_ids = { [301] = true } }) == "", "an exclude of the rule")
check(ask(pad(9000, SQL), { skip_rule_ids = { [427] = true } }) == "", "an exclude of 427")
check(ask(pad(9000, SQL), { critical_only = true }) == "", "critical_only")
for _, name in ipairs({ "rule_sqli", "rule_padded_field" }) do
  local mode = waf.get_config()[name]
  waf.set_rule(name, "disabled")
  check(ask(pad(9000, SQL)) == "", name .. " switched off")
  waf.set_rule(name, mode)
end
waf.set_rule("rule_padded_field", "block")
check(ask(pad(9000, SQL)) == WIDE, "logonly whatever 427's mode is")
waf.set_rule("rule_padded_field", "logonly")

-- No rule acts on it, whatever its mode, or the mode of its hit's tag.
for id, r in pairs(MODES) do
  if RULES[id] then
    local tags = { "X" }
    for t in pairs(r.modes or {}) do tags[#tags + 1] = t end
    for _, tag in ipairs(tags) do
      engine.says(function(q) return q.budget > 8192 and { { id, tag, "x", 0 } } or {} end)
      hits = ask(pad(9000, "x"))
      local want = id == 445 and "445=WAF_SSTI:" .. tag .. "=logonly" or "427=WAF_PADDED:WIDE:" .. id .. "=logonly"
      check(hits == "" and id ~= 445 or hits == want, id .. " " .. tag .. ": " .. hits)
    end
  end
end

-- How often it is asked.
local asked, answer = 0, {}
engine.says(function() asked = asked + 1 return answer end)
local function times(...) asked = 0; ask(...); return asked end
check(times(pad(9000, "x")) == 2, "a form of 9 KB")
check(times(pad(8000, "x")) == 1, "a form of 8 KB")
check(times(pad(9000, "x"), { headers = { ["content-type"] = "application/json" } }) == 1, "JSON is read whole at once")
check(times("") == 1, "no body")
answer = { { 301, "SQLI" } }
check(times(pad(9000, "x")) == 1, "behind a block")
answer = {}
check(times(pad(9000, "x"), { critical_only = true }) == 1, "where the site's WAF is off")

-- Whatever becomes of the second question, the first one's answer stands, and so it does for the
-- next requests. 614 there speaks of the question, and that was not the request's doing.
local ffi = require("ffi")
local hit
local function second(does, id)
  hit = hit or ffi.new("cfm_waf_hit_t[1]")
  native._set(function(_, q, out)
    local first = tonumber(q.body_budget) <= 8192
    if not first and does == "raise" then error("boom\nx") end
    hit[0].id = first and 301 or id
    hit[0].tag.data, hit[0].tag.len = "SQLI", 4
    if first then hit[0].id, hit[0].tag.data, hit[0].tag.len = 330, "SCRIPT", 6 end
    out.hits, out.unread, out.hit = 1, 0, hit
    return first and 1 or does
  end, function() return 1 end, function() return nil end)
end
second(1, 301); check(ask(pad(9000, "x")) == SCRIPT .. " " .. WIDE, "the stand-in works")
second(-1, 301); check(ask(pad(9000, "x")) == SCRIPT, "no answer to the second question")
second(1, 614); check(ask(pad(9000, "x")) == SCRIPT and not table.concat(logged):find("waf_wide_error"), "the second question over the engine's budget")
native._set(function() asked = asked + 1 return -1 end, function() return 1 end, function() return nil end)
check(times(pad(9000, "x")) == 1, "none where the first one had no answer")
second("raise", 301)
local errors = 0
for i = 1, 8 do
  check(ask(pad(9000, "x")) == SCRIPT, "an error in the second question, request " .. i)
  for _, l in ipairs(logged) do if l:find("kind=waf_wide_error", 1, true) and not l:find("\n", 1, true) then errors = errors + 1 end end
end
check(errors == 3, "three lines, and it is asked no more: " .. errors)
engine.gone()

-- 427 and 428: SQLI and XSS stand past the first 32 KB, or they are 301's and 330's.
for _, id in ipairs({ 427, 428 }) do
  for _, tag in ipairs({ "SQLI", "XSS" }) do
    engine.says({ { id, tag, o = 40000, k = "b", past = true } })
    hits = ask(pad(9000, "x"))
    check(hits == id .. "=WAF_PADDED:" .. tag .. "_PAST=logonly", id .. " " .. tag .. " past: " .. hits)
    engine.says({ { id, tag, o = 9000, k = "b" } })
    check(ask(pad(9000, "x")) == "", id .. " " .. tag .. " in the first 32 KB")
  end
  engine.says({ { id, "XSS", o = 40000, k = "b", past = true } })
  check(ask(pad(9000, "x"), { headers = { referer = "https://a.gr/form" } }) == "", id .. " script from the site's own page")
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
