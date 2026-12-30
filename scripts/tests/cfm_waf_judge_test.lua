-- cfm_waf_judge.lua: check()'s verdict next to that of cfm-edge's judge (cfm_waf_judge_v1): what it is told, what is
-- counted as the same and as not, and that the verdict check() gives is the same whatever the judge says. What the
-- judge itself says is cfm-edge's to test (modules/cfm_waf/tests/judge.rs, tests/cfm-conf.sh).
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
    local l = table.concat({ ... })
    if l:find("kind=waf_judge", 1, true) then logged[#logged + 1] = l end
  end, ERR = 0, WARN = 1, INFO = 2,
  var = { request_id = "0a1b" }, ctx = {}, shared = { cfm_metrics = dict } }
local mode
package.loaded.cfm_bridge_cfg = { get = function() return { waf_judge = mode } end }
local ffi = require("ffi")
local waf = require("cfm_waf")
local judged = require("cfm_waf_judge")
local engine = dofile("scripts/tests/waf_engine_stub.lua")

-- what the judge says next: { hits = { { id, action, ttl, reason } }, head, notes = { { id, text } }, asked }
local say, told, keep, broken
local function judge(how, out, q)
  told = { flags = how.flags, over = how.over, skips = tonumber(how.skips), uri = ffi.string(q.uri.data, q.uri.len),
           line = how.line.data ~= nil and ffi.string(how.line.data, how.line.len) or nil }
  for i = 0, told.skips - 1 do told[i + 1] = how.skip[i] end
  if broken then return broken end
  local h, n = ffi.new("cfm_waf_ruling_t[?]", #say.hits + 1), ffi.new("cfm_waf_note_t[?]", #(say.notes or {}) + 1)
  keep = { h, n, say }
  for i, x in ipairs(say.hits) do
    local o = h[i - 1]
    o.id, o.action, o.ttl, o.reason.data, o.reason.len = x[1], x[2], x[3], x[4], #x[4]
  end
  for i, x in ipairs(say.notes or {}) do n[i - 1].id, n[i - 1].text.data, n[i - 1].text.len = x[1], x[2], #x[2] end
  out.hits, out.notes, out.head, out.asked, out.hit, out.note = #say.hits, #(say.notes or {}), say.head, say.asked or 8, h, n
  return 0
end
engine.judges(judge)

local function check(more)
  local c = { uri = "/x", raw_uri = "/x", args = "", method = "POST", ip = "203.0.113.5", host = "shop.example", body = "abc", cookie = "",
              headers = { ["content-type"] = "multipart/form-data; boundary=b" } }
  for k, v in pairs(more or {}) do c[k] = v end
  told = nil
  local hit, reason, ttl, action, _, id = waf.check(c)
  return hit and ("%d %s %d %s"):format(id, action, ttl, reason) or "-"
end
local function many(n, more) for _ = 1, n do check(more) end end
local LOG, BLOCK = 1, 5

-- the same, counted by 32
local ENV = { 104, BLOCK, 10, "WAF_SECRET_FILE:ENV" }
engine.says({ { 104, "ENV" } })
say = { hits = { ENV }, head = 1, asked = 0 }
eq("nothing yet", judged.native_stats(), nil)
many(31)
eq("31 are not counted yet", judged.native_stats(), nil)
eq("the verdict", check(), "104 block 10 WAF_SECRET_FILE:ENV")
eq("32", judged.native_stats().agree, 32)
eq("none is not the same", judged.native_stats().differ, 0)
eq("nothing said", #logged, 0)

-- what it is told: the request, the body's line, the excludes, whose site it is, the host
eq("the path", told.uri, "/x")
eq("the line is $cfm_waf_hits", told.line, ngx.var.cfm_waf_hits)
eq("no flag", told.flags, 0)
check({ skip_rule_ids = { [104] = true, [301] = true }, critical_only = true, host = "cpanel.example.com" })
table.sort(told)
eq("the excludes", told[1] .. "," .. told[2] .. "/" .. told.skips, "104,301/2")
eq("the site owner's switch, and a panel's host", told.flags, 3)
eq("which it differs on: the judge here says 104 all the same", judged.native_stats().what, "hits:104")
eq("said once", #logged, 1)
eq("the line", logged[1]:match("kind=.*"), "kind=waf_judge_differs in=hits:104 lua=- head=- judge=104:block head=104 found=104:ENV"
  .. " skip=104,301 flags=2+critical method=POST request_id=0a1b")
check({ body = "" })
eq("no body, no line", told.line, nil)

-- each field on its own; the verdict stays the Lua's
for _, x in ipairs({
  { "order:104", { hits = { { 301, BLOCK, 10, "WAF_SQLI" } }, head = 1, asked = 0 } },
  { "action:104", { hits = { { 104, 3, 10, ENV[4] } }, head = 1, asked = 0 } },
  { "ttl:104", { hits = { { 104, BLOCK, 11, ENV[4] } }, head = 1, asked = 0 } },
  { "reason:104", { hits = { { 104, BLOCK, 10, "WAF_SECRET_FILE:GIT" } }, head = 1, asked = 0 } },
  { "head:104", { hits = { ENV }, head = 0, asked = 0 } },
  { "evidence:104", { hits = { ENV }, head = 1, asked = 0, notes = { { 104, "x" } } } },
  { "counts:1/0", { hits = { ENV }, head = 1, asked = 1 } },
  { "hits:104", { hits = {}, head = 0, asked = 0 } },
  { "hits:301", { hits = { ENV, { 301, BLOCK, 10, "WAF_SQLI" } }, head = 1, asked = 0 } },
}) do
  say = x[2]
  local before = judged.native_stats().differ
  eq(x[1] .. ": the verdict", check(), "104 block 10 WAF_SECRET_FILE:ENV")
  eq(x[1], judged.native_stats().what, x[1])
  eq(x[1] .. ": counted", judged.native_stats().differ, before + 1)
end

-- a count is handed over, and made once
engine.says({ { 501, "AUTH_WP_LOGIN" } })
say = { hits = {}, head = 0, asked = 1 + 8 } -- nothing blocked: more of the body too
for i = 1, 8 do
  local differ = judged.native_stats().differ
  check({ peer = "198.51.100.1", body = "" })
  eq("login " .. i .. ": what the count said", told.over, i >= 8 and 1 or 0)
  eq("login " .. i .. ": both asked for it", judged.native_stats().differ, differ + (i >= 8 and 1 or 0))
end
eq("counted once each", engine.counted(), 8)

-- evidence is compared even where its line in the log is the second of a minute
engine.says({ { 10036, "MEGA_MENU", "system" } })
say = { hits = { { 10036, BLOCK, 10, "WAF_CVE:CVE_2026_106125:SNEEIT:MEGA_MENU" } }, head = 1, asked = 0, notes = { { 10036, "callback=system" } } }
local differ = judged.native_stats().differ
check(); check()
eq("evidence, twice in a minute", judged.native_stats().differ, differ)

-- the client's bytes are in no line
logged = {}
engine.says({ { 410, "PATH", 'evil"\n.php' } })
say = { hits = {}, head = 0, asked = 0 }
check({ uri = "/secret-path", host = "secret.example", ip = "203.0.113.77" })
local all = table.concat(logged, "\n")
eq("a line is there", all:find("in=hits:410", 1, true) ~= nil, true)
for _, s in ipairs({ "evil", "secret", "203.0.113.77" }) do eq("not " .. s, all:find(s, 1, true), nil) end

-- no verdict: a count of its own, and never a raise
engine.says({ { 104, "ENV" } })
broken = -4
eq("it panicked", check(), "104 block 10 WAF_SECRET_FILE:ENV")
eq("not compared", judged.native_stats().failed, 1)
broken = nil
say = nil
eq("it breaks", check(), "104 block 10 WAF_SECRET_FILE:ENV")
eq("not compared either", judged.native_stats().failed, 2)

-- nothing to judge, or nobody to ask
engine.says({})
say = { hits = {}, head = 0, asked = 0 }
check({ body = "" })
eq("no hit: not asked", told, nil)
engine.says({ { 104, "ENV" } })
mode = "lua"
check()
eq("WAF_JUDGE = lua", told, nil)
mode = "compare"
check()
eq("and compare", told ~= nil, true)
local st = judged.native_stats()
engine.judges(nil)
check()
eq("an older engine", judged.native_stats().failed + judged.native_stats().differ, st.failed + st.differ)
engine.judges(judge)
check()
eq("a new one again", told ~= nil, true)
waf.set_rule("rule_sqli", "logonly")
check()
eq("a node of its own", told, nil)
package.loaded.cfm_waf, package.loaded.cfm_waf_config = nil, { rule_sqli = "logonly" }
waf = require("cfm_waf")
engine.judges(judge)
check()
eq("by its config", told, nil)

if fails > 0 then os.exit(1) end
print("ok: the WAF's verdict next to cfm-edge's judge")
