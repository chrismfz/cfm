-- [webdetector] WAF_JUDGE = native: cfm-edge says the verdict (cfm_waf_decide_v1, engine 21) and check() hands it on. What it
-- is told, what check() makes of the answer, what a cleared client gets, and that the Lua decides wherever there is no
-- answer. What the engine decides is cfm-edge's to test.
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
local mode = "native"
package.loaded.cfm_bridge_cfg = { get = function() return { waf_judge = mode } end }
local ffi = require("ffi")
local waf = require("cfm_waf")
local judged = require("cfm_waf_judge")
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
    o.id, o.action, o.ttl, o.reason.data, o.reason.len = x[1], x[2], x[3], x[4], #x[4]
  end
  for i, x in ipairs(say.notes or {}) do n[i - 1].id, n[i - 1].text.data, n[i - 1].text.len = x[1], x[2], #x[2] end
  out.hits, out.notes, out.silents, out.head = #say.hits, #(say.notes or {}), #(say.silent or {}), say.head or 0
  out.cleared, out.cleared_head, out.turned = say.cleared or 0, say.cleared_head or 0, say.turned or 0
  out.uncounted, out.failed, out.hit, out.note, out.silent = say.uncounted or 0, say.failed or 0, h, n, u
  return 0
end
local function other() error("the judge is not asked where the engine decides") end
engine.judges(other)
engine.decides(decide)

local last
local function check(more)
  local c = { uri = "/x", raw_uri = "/x?a", args = "a", method = "POST", ip = "2001:db8:1:2::9", host = "shop.example", body = "abc", cookie = "",
              headers = { ["content-type"] = "multipart/form-data; boundary=b" } }
  for k, v in pairs(more or {}) do c[k] = v end
  told = nil
  local hit, reason, ttl, action, hits, id = waf.check(c)
  last = { reason, ttl, action, hits, id }
  return hit and ("%d %s %d %s"):format(id, action, ttl, reason) or "-"
end

-- the Lua's own answer would be this one: whenever it is seen, the Lua decided
engine.says({ { 104, "ENV" } })
local LUA = "104 block 10 WAF_SECRET_FILE:ENV"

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
ngx.var.cfm_waf_hits = "v=1 set=0123456789ab done=1 404"
check()
eq("a line that nobody can read is handed on as none", told.line, nil)
eq("and said", table.concat(logged, "\n"):find("what=body why=malformed", 1, true) ~= nil, true)
logged = {}
check({ method = "PUT" })
eq("of a POST only", store["wafsilent|body|0"], 1)
ngx.var.cfm_waf_hits = nil
waf._native_set_loaded(nil)
eq("a login counts for its /64", told.as, require("cfm_waf_detectors").client_key("2001:db8:1:2::9"))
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

-- a client who has solved a challenge gets what the engine says, of its own list alone
local function cleared() return table.concat({ (function(a, why, ttl, id, turned) return a, why, ttl, id, tostring(turned) end)(
  waf.after_clearance(last[4], last[3], last[1], last[2], last[5], "logonly", "block")) }, " ") end
eq("a block stays", cleared(), "block WAF_SQLI 10 301 false")
say = { hits = { { 104, BLOCK, 10, "WAF_SECRET_FILE:ENV" }, { 322, CH2, 600, "WAF_RCE:X" } }, head = 1, cleared = BLOCK, cleared_head = 2 }
check()
eq("another heads it", cleared(), "block WAF_RCE:X 600 322 false")
say = { hits = { { 302, CH2, 600, "WAF_XSS:SCRIPT_TAG" } }, head = 1, cleared = LOG, cleared_head = 1, turned = 1 }
check()
eq("a challenge is over", cleared(), "logonly WAF_XSS:SCRIPT_TAG 600 302 true")
last[4] = { { reason = "WAF_RCE:X", ttl = 600, action = "challenge_v2", waf_rule_id = 322 } }
last[1], last[5] = "WAF_RCE:X", 322
eq("of another list: the Lua's", cleared(), "block WAF_RCE:X 600 322 true")

last[4] = { { reason = "WAF_SECRET_FILE:ENV", ttl = 10, action = "block", waf_rule_id = 104 }, { reason = "WAF_RCE:X", ttl = 600, action = "challenge_v2", waf_rule_id = 322 } }
last[1], last[2], last[3], last[5] = "WAF_SECRET_FILE:ENV", 10, "block", 104
eq("and there a ban is not hidden either", cleared(), "block WAF_RCE:X 600 322 false")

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
eq("counted", judged.native_stats().undecided, 1)
eq("logged", table.concat(logged, "\n"):find("kind=waf_judge_failed request_id=0a1b", 1, true) ~= nil, true)

-- no verdict: the Lua decides, whatever is wrong
for _, x in ipairs({ -1, -2, -4, -5 }) do
  rc = x
  local before = judged.native_stats().undecided
  eq("rc " .. x, check(), LUA)
  eq("rc " .. x .. " counted", judged.native_stats().undecided, before + 1)
  eq("rc " .. x .. " is none of the comparison's", judged.native_stats().failed, 0)
end
rc = -2
for _ = 1, 5 do check() end
eq("only a panic is given up", told ~= nil, true)
rc, say = nil, nil
eq("it breaks", check(), LUA)
rc = -4
for _ = 1, 5 do eq("it keeps panicking", check(), LUA) end
eq("and is asked no more", told, nil)
rc, say = nil, { hits = {} }
store = {}
engine.judges(other)
eq("a new worker asks again", check(), "-")

-- who decides, and how many
for _ = 1, 300 do check() end
eq("by", judged.native_stats().by, "native")
eq("decided", judged.native_stats().decided, 256)
mode = "compare"
engine.judges(function() return -1 end)
eq("compare: the Lua", check(), LUA)
eq("said", judged.native_stats().by, "lua")
mode = "lua"
eq("lua: the Lua", check(), LUA)
mode = "native"
engine.decides(nil)
eq("an older engine: the Lua", check(), LUA)
eq("who decides", judged.native_stats().by, "lua")
eq("and why", judged.native_stats().older, true)
eq("which is no fault of a verdict", judged.native_stats().undecided, 0)
mode = "compare"
eq("nobody asked for it", judged.native_stats().older, nil)
mode = "native"
engine.decides(decide)
store = {} -- as at its start
eq("a request of the server's own", check({ self_origin = true }), "-")
eq("nobody is asked", told, nil)
waf.set_rule("rule_sqli", "logonly")
eq("a node of its own: the Lua", check(), LUA)
eq("and not asked", told, nil)

if fails > 0 then os.exit(1) end
print("ok: cfm-edge's verdict is check()'s")
