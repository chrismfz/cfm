-- cfm-edge says the WAF's verdict (cfm_waf_decide_v1) and check() hands it on: what it is told, what check() makes of the
-- answer, what a cleared client gets, what a node sets for itself, and that a request without a verdict passes and is
-- counted. What the engine decides is cfm-edge's to test.
package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function eq(name, got, want)
  if got ~= want then
    fails = fails + 1
    io.stderr:write(("FAIL %s: got %s, want %s\n"):format(name, tostring(got), tostring(want)))
  end
end

local store, logged = {}, {}
local dict = {
  get = function(_, k) return store[k] end, set = function(_, k, v) store[k] = v return true end,
  add = function(_, k, v) if store[k] ~= nil then return false, "exists" end store[k] = v return true end,
  incr = function(_, k, n) if store[k] == nil then return nil, "not found" end store[k] = store[k] + n return store[k] end,
}
_G.ngx = { now = function() return 1000 end, time = function() return 5000 end, decode_base64 = function() end,
  log = function(_, ...)
    local l = {}
    for i = 1, select("#", ...) do l[i] = tostring((select(i, ...))) end
    l = table.concat(l)
    if not l:find("waf_request_native", 1, true) then logged[#logged + 1] = l end
  end, ERR = 0, WARN = 1, INFO = 2, var = { request_id = "0a1b" }, ctx = {}, shared = { cfm_metrics = dict } }
local ffi = require("ffi")
local waf = require("cfm_waf")
local engine = dofile("scripts/tests/waf_engine_stub.lua")

local LOG, CH2, BLOCK = 1, 3, 5
local say, told, keep, rc
local function decide(how, out, q)
  local function s(x) return x.data ~= nil and ffi.string(x.data, x.len) or nil end
  told = { flags = how.flags, line = s(how.line), as = s(how.count_as), wide = tonumber(how.wide), ch = how.after_challenge, hi = how.after_high_risk,
           uri = s(q.uri), body = s(q.body), skips = {} }
  for i = 0, tonumber(how.skips) - 1 do told.skips[i + 1] = how.skip[i] end
  table.sort(told.skips)
  if rc then return rc end
  local h, n, u = ffi.new("cfm_waf_ruling_t[?]", 9), ffi.new("cfm_waf_note_t[?]", 9), ffi.new("uint32_t[?]", 9, say.silent or {})
  keep = { h, n, u, say }
  for i, x in ipairs(say.hits) do
    local o = h[i - 1]
    o.id, o.action, o.ttl, o.reason.data, o.reason.len, o.was = x[1], x[2], x[3], x[4], #x[4], x[5] or 0
  end
  for i, x in ipairs(say.notes or {}) do n[i - 1].id, n[i - 1].text.data, n[i - 1].text.len = x[1], x[2], #x[2] end
  out.hits, out.notes, out.silents, out.head = #say.hits, #(say.notes or {}), #(say.silent or {}), say.head or 0
  out.cleared, out.cleared_head, out.turned = say.cleared or 0, say.cleared_head or 0, say.turned or 0
  out.uncounted, out.failed, out.hit, out.note, out.silent = say.uncounted or 0, say.failed or 0, h, n, u
  return 0
end
engine.decides(decide)

local last
local function check(more)
  local c = { uri = "/x", raw_uri = "/x?a", args = "a", method = "POST", ip = "2001:db8:1:2::9", host = "shop.example", body = "abc", cookie = "",
              headers = { ["content-type"] = "multipart/form-data; boundary=b" } }
  for k, v in pairs(more or {}) do c[k] = v end
  told = nil
  local hit, reason, ttl, action, hits, id, cleared = waf.check(c)
  last = { reason, ttl, action, hits, id, cleared }
  return hit and ("%d %s %d %s"):format(id, action, ttl, reason) or hit == false and "-" or "none"
end

-- nothing hit
say = { hits = {} }
eq("no hit", check(), "-")
eq("the path", told.uri, "/x")
eq("the body", told.body, "abc")
local LINE = "v=1 set=0123456789ab done=1 404:PHP_X;t=raw;o=3;past=0"
ngx.var.cfm_waf_hits = LINE
check()
eq("the body's hits, as the engine has them", told.line, LINE)
logged = {}
waf._native_set_loaded(function() return 1 end, 21)
ngx.var.cfm_waf_hits = "v=1 set=0123456789ab done=0"
check()
eq("a body that was not read to its end: no line", told.line, nil)
eq("and said", table.concat(logged, "\n"):find("what=body why=not_done", 1, true) ~= nil, true)
logged = {}
check({ method = "PUT" })
eq("of a POST only", store["wafsilent|body|0"], 1)
ngx.var.cfm_waf_hits = nil
waf._native_set_loaded(nil)
eq("a login counts for its /64", told.as, require("cfm_tables").count_key("2001:db8:1:2::9"))
eq("the second look", told.wide, 32768)
eq("after a challenge", told.ch .. "/" .. told.hi, "1/5")
eq("no flags", told.flags, 0)
check({ ip = "", after_challenge = "block", after_high_risk = "logonly" })
eq("nobody to count", told.as, nil)
eq("a node's own", told.ch .. "/" .. told.hi, "5/1")
check({ skip_rule_ids = { [104] = true, [301] = true }, critical_only = true, host = "Webmail.example.com" })
eq("excludes, the owner's switch, the panel's host", table.concat(told.skips, ",") .. "/" .. told.flags, "104,301/3")
eq("no body, no line", check({ body = "" }) .. tostring(told.line), "-nil")

-- hits: their order, the headline, and the list of the others
say = { hits = { { 302, CH2, 600, "WAF_XSS:SCRIPT_TAG" }, { 301, BLOCK, 10, "WAF_SQLI" }, { 612, LOG, 600, "WAF_FETCH_METADATA:X" } }, head = 2, cleared = BLOCK, cleared_head = 2,
        notes = { { 10036, "callback=sys\ntem" } } }
eq("the headline", check(), "301 block 10 WAF_SQLI")
eq("the others", table.concat(waf.also_rule_ids(last[4], last[5]), ","), "302,612")
eq("a test address", waf.test_verdict(true, last[5], last[3], last[4]), "301:block,302:challenge_v2,612:logonly")
eq("the evidence is logged", logged[#logged]:match("evidence rule=.*"), 'evidence rule=10036 host="shop.example" ip=2001:db8:1:2::9 value="callback=sys?tem"')
local n = #logged
check()
eq("once a minute", #logged, n)

-- a client who has solved a challenge gets what the engine says
local function cleared()
  local c = last[6]
  return c and ("%s %s %d %d %s"):format(c[2], c[1].reason, c[1].ttl, c[1].waf_rule_id, tostring(c[3])) or "-"
end
eq("a block stays", cleared(), "block WAF_SQLI 10 301 false")
say = { hits = { { 104, BLOCK, 10, "WAF_SECRET_FILE:ENV" }, { 322, CH2, 600, "WAF_RCE:X" } }, head = 1, cleared = BLOCK, cleared_head = 2 }
check()
eq("another heads it", cleared(), "block WAF_RCE:X 600 322 false")
say = { hits = { { 302, CH2, 600, "WAF_XSS:SCRIPT_TAG" } }, head = 1, cleared = LOG, cleared_head = 1, turned = 1 }
check()
eq("a challenge is over", cleared(), "logonly WAF_XSS:SCRIPT_TAG 600 302 true")
say = { hits = {} }
check()
eq("nothing hit", cleared(), "-")

-- a rule that does another thing on this site: the number goes to the engine as it came, and a hit says what it would have done
eq("no site set anything", tostring(waf.site_modes(last[4])) .. tostring(waf.site_modes({ { waf_rule_id = 701 } })), "nilnil")
check({ skip_rule_ids = { [402 + 5 * 65536] = true, [65536] = true } })
eq("a site's own modes", table.concat(told.skips, ","), "65536,328082")
say = { hits = { { 701, LOG, 600, "WAF_SSRF:FILE", 4 }, { 402, BLOCK, 10, "WAF_UPLOAD_CONTENT:X", 1 }, { 612, LOG, 600, "WAF_FETCH_METADATA:X" } }, head = 2, cleared = BLOCK, cleared_head = 2 }
eq("the site's own block", check(), "402 block 10 WAF_UPLOAD_CONTENT:X")
eq("what each would have done", table.concat(waf.site_modes(last[4], last[5]), ","), "402:none,701:challenge_v2")
local many = {}
for i = 1, 20 do many[i] = { waf_rule_id = 300 + i, was = "block" } end
local named = waf.site_modes(many, 320)
eq("the headline is never the one left out", #named .. named[1] .. named[16], "16320:block315:block")

-- a worker keeps nothing of the requests before
say = { hits = {}, notes = { { 10036, "callback=system" }, { 10034, "x" } } }
for _ = 1, 200 do check() end
collectgarbage() collectgarbage()
local kept = collectgarbage("count")
for _ = 1, 6000 do check() end
collectgarbage() collectgarbage()
eq("nothing grows", collectgarbage("count") - kept < 300, true)

-- what had no answer is said, as it was
logged = {}
say = { hits = {}, silent = { 402, 404 }, uncounted = 5 }
check()
local all = table.concat(logged, "\n")
eq("rules", all:find("what=rules why=nr=402,404", 1, true) ~= nil, true)
eq("a login that was not counted", all:find("what=request why=count=5", 1, true) ~= nil, true)
eq("both counted", store["wafsilent|request|0"], 2)

-- the judge fell over: its answer counts, and is said
store, logged = {}, {}
say = { hits = { { 614, CH2, 600, "WAF_UNREAD:JUDGE" } }, head = 1, cleared = LOG, cleared_head = 1, turned = 1, failed = 1 }
eq("the strongest", check(), "614 challenge_v2 600 WAF_UNREAD:JUDGE")
eq("counted", store["wafsilent|judge|0"], 1)
eq("logged", table.concat(logged, "\n"):find("kind=waf_no_answer what=judge", 1, true) ~= nil, true)

-- no verdict: the request passes, which is no "nothing hit", and each is counted
store, logged = {}, {}
for i, x in ipairs({ -1, -2, -4 }) do
  rc = x
  eq("rc " .. x, check(), "none")
  eq("rc " .. x .. " counted", store["wafsilent|verdict|0"], i)
end
eq("logged", table.concat(logged, "\n"):find("kind=waf_no_answer what=verdict why=rc=-1 host=shop.example uri=/x request_id=0a1b", 1, true) ~= nil, true)
-- a sender who brings it about does not switch the WAF off for the next request
for _ = 1, 50 do check() end
rc, say = nil, { hits = {} }
eq("the next is asked about", check(), "-")

-- a line of another rules file (-5): the request is asked about without it
store = {}
ngx.var.cfm_waf_hits = LINE
local calls = 0
engine.decides(function(how, out, q)
  calls = calls + 1
  if how.line.data ~= nil then return -5 end
  return decide(how, out, q)
end)
say = { hits = { { 301, BLOCK, 10, "WAF_SQLI" } }, head = 1, cleared = BLOCK, cleared_head = 1 }
eq("the request's own hits", check(), "301 block 10 WAF_SQLI")
eq("asked twice", calls, 2)
eq("the body counted", store["wafsilent|body|0"], 1)
engine.decides(function() return -5 end)
eq("no line, and still -5", check({ body = "" }), "none")
ngx.var.cfm_waf_hits = nil
engine.decides(decide)

-- a cfm-edge without the engine
store = {}
engine.gone()
eq("no engine", check(), "none")
eq("counted, with why", store["wafsilent|verdict|0"] == 1 and table.concat(logged, "\n"):find("what=verdict why=older", 1, true) ~= nil, true)
engine.back()
eq("and with one", check(), "301 block 10 WAF_SQLI")
eq("a request of the server's own", check({ self_origin = true }), "-")
eq("nobody is asked", told, nil)
eq("what /stats has: the rules' modes", waf.get_config().rule_sqli, "block")
eq("and the Lua's settings", waf.get_config().push_cooldown_sec, 60)

-- What a node sets for its WAF is cfm-edge's, and the Lua goes by it from the next request on, without a reload
do
  say = { hits = { { 301, BLOCK, 10, "WAF_SQLI" } }, head = 1, cleared = BLOCK, cleared_head = 1 }
  check(); eq("nobody says: as it ships", told.wide .. " " .. waf.auth_window_sec() .. " " .. waf.get_config().push_cooldown_sec, "32768 20 60")
  engine.settings = { wide = 0, login_secs = 30, push_secs = 5, json = 100, form = 50, max_headers = 100, more_headers = 2, redirect = 0 }
  eq("on", waf.enabled(), true)
  check()
  local c, util = waf.get_config(), require("cfm_waf_util")
  eq("the second look, and the login window", told.wide .. " " .. waf.auth_window_sec(), "0 30")
  eq("the rest", table.concat({ c.push_cooldown_sec, c.max_header_lines, c.max_header_lines_mode, tostring(c.wc_cart_crawl_redirect) }, " "), "5 100 block false")
  eq("how much of a body", table.concat({ util.body_budget({ ["content-type"] = "application/json" }), util.body_budget({ ["content-type"] = "application/x-www-form-urlencoded" }),
    util.body_budget({}) }, " "), "100 50 2048")
  engine.settings = { more_headers = 0, max_headers = 1000 }
  waf.enabled()
  eq("nobody minds how many header lines", table.concat({ tostring(select(1, util.header_lines())), tostring(select(2, util.header_lines())) }, " "), "1000 false")
  engine.settings = { enabled = 0 }
  eq("off, from the next request on", waf.enabled(), false)
  engine.settings = {}
  waf.enabled()
  engine.settings = { wide = 7 }
  check(); eq("a change while a body was read counts for the question", told.wide, 7)
  engine.settings = { enabled = 0 }
  waf.enabled()
  engine.settings = nil
  eq("a file that says nothing any more changes nothing", waf.enabled(), false)
  engine.settings = {}
  eq("and back", waf.enabled(), true)
  eq("as it ships", waf.get_config().push_cooldown_sec .. " " .. waf.get_config().max_header_lines .. " " .. waf.get_config().max_header_lines_mode, "60 1000 logonly")
end

if fails > 0 then os.exit(1) end
print("ok: cfm-edge's verdict, as check() hands it on")
