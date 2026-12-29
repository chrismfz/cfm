-- cfm_cache.lua next to cfm-edge's own Site Cache rules (cfm_cache_native.lua): with SITE_CACHE_NATIVE off
-- the Lua decides and every answer is compared; with it on cfm-edge decides, and the Lua only where it says
-- nothing. The rules themselves: cfm_cache_cases_test.lua.

package.path = "configs/lua/?.lua;" .. package.path
local ffi = require "ffi"
pcall(ffi.cdef, "typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;")

local decides = false
package.loaded["cjson.safe"] = { decode = function() end }
package.loaded["cfm_bridge_cfg"] = { get = function() return { site_cache = true, micro_cache_enforce = true, site_cache_native = decides } end }
package.loaded["cfm_selfip"] = { is_self_origin = function() return true end }

local function dict()
  local d = { data = {} }
  function d:get(k) return self.data[k] end
  function d:set(k, v) self.data[k] = v; return true end
  function d:add(k, v) if self.data[k] == nil then self.data[k] = v; return true end return false, "exists" end
  function d:incr(k, n) if self.data[k] == nil then return nil, "not found" end self.data[k] = self.data[k] + n; return self.data[k] end
  return d
end
local metrics, marks, logged, clock = dict(), dict(), {}, 1000
_G.ngx = { config = { nginx_version = 1031011 }, req = { is_internal = function() return false end },
  now = function() return clock end, time = function() return clock end, md5 = function(s) return s end,
  timer = { at = function() return true end }, log = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
  shared = { cfm_metrics = metrics, cfm_cache_uncacheable = marks }, WARN = 1, ERR = 2, var = {}, header = {}, ctx = {} }

local cache, nat = require "cfm_cache", require "cfm_cache_native"

-- cfm-edge: what it says to each question: { code, version, ttl, tracking, why, site }, nil for "not reported"
local says, asked = {}, {}
local function give(kind)
  return function(_, a, b, c, d, e)
    asked[kind] = (asked[kind] or 0) + 1
    local out, s = kind == "answer" and e or a, says[kind]
    if kind == "answer" then asked.version, asked.edge, asked.strip = tonumber(a), b, d end
    if not s then return -1 end
    out.version, out.ttl, out.tracking, out.why_len = s[2] or 0, s[3] or 0, s[4] or 0, #(s[5] or "")
    out.site, out.old = s[6] or 0, s.old or 0
    ffi.copy(out.why, s[5] or "")
    return s[1]
  end
end
local kept, dropped, can_drop, old = nil, 0, 1, nil
local whole = { cfm_cache_page_v1 = give "page", cfm_cache_asset_v1 = give "asset", cfm_cache_answer_v1 = give "answer",
  cfm_cache_keep_v1 = function(_, secs) kept = tonumber(secs); return 1 end,
  cfm_cache_old_v1 = function(_, secs) old = tonumber(secs); return 1 end,
  cfm_cache_drop_v1 = function() dropped = dropped + 1; return can_drop end }
nat._reset(whole, ffi, function() return "r" end)

local fails = 0
local function eq(got, want, what)
  if got ~= want then fails = fails + 1; io.stderr:write(("FAIL: %s: %s, not %s\n"):format(what, tostring(got), tostring(want))) end
end
local function seen(kind, what) return nat.stats()[kind][what] end

cache._rebuild_cache({ { host = "a.test", gen = 7, static = { on = true }, micro = { on = true, ttl = "60s" } },
  { host = "s.test", gen = 8, static = { on = true } } })
-- a worker with no feed yet, or an old one, has nothing to compare
says.page, says.asset = { 1, 9, 60 }, { 1, 9 }
local function quiet_gates()
  ngx.var = { host = "a.test", scheme = "https", request_method = "GET", uri = "/", cfm_micro_conf = "1", cfm_micro_max = "300" }
  local to = cache.micro_gate()
  cache.static_gate()
  return to
end
eq(quiet_gates(), "@cfm_micro_60s", "no feed yet: the Lua's own word")
eq(seen("page", "policy") + seen("asset", "policy") + (asked.page or 0) + (asked.asset or 0), 0, "and nothing is asked or counted")
cache._set_fed_at(clock - 130)
quiet_gates(); eq(nat.stats().policy_at, nil, "nor with an old one")
cache._set_fed_at(clock)
says.page, says.asset = nil, nil

local function request(host, cookie)
  marks.data = {}
  ngx.var = { host = host, scheme = "https", request_method = "GET", uri = "/", http_cookie = cookie, cfm_micro_conf = "1",
    cfm_micro_max = "300", cfm_micro_why = "-", cfm_cache_skip = "1", cfm_cache_gen = "0", server_addr = "s", request_uri = "/" }
  ngx.ctx, ngx.header = {}, {}
end
local function page(host, cookie, class)
  request(host, cookie)
  return cache.micro_gate(class), ngx.var.cfm_cache_gen, ngx.var.cfm_micro_why
end
local function asset(host)
  request(host)
  cache.static_gate()
  return ngx.var.cfm_cache_skip .. " " .. ngx.var.cfm_cache_gen
end

-- ---- the Lua decides ------------------------------------------------------------------
says.page = { 1, 7, 60 }
local to, gen = page("a.test")
eq(to, "@cfm_micro_60s", "compared: where to"); eq(gen, "t27", "compared: the key")
eq(seen("page", "same"), 1, "the same")
says.page = { 0, 7, 60, 0, "auth:PHPSESSID" }
local _, _, why = page("a.test", "PHPSESSID=1")
eq(why, "auth:PHPSESSID", "compared: why"); eq(seen("page", "same"), 2, "the same no")
eq(page("a.test"), "@cfm_micro_60s", "cfm-edge's no does not count")
eq(seen("page", "differ"), 1, "a difference"); eq(nat.stats().differ_at, clock, "and when")
eq(#logged, 1, "and in the log"); eq(logged[1]:find("Lua says ok/60/0, cfm%-edge auth:PHPSESSID/60/0 host=a.test") ~= nil, true, logged[1])
says.page = { 1, 7, 30 }
page("a.test"); eq(seen("page", "differ"), 2, "another lifetime"); eq(#logged, 1, "one line a minute")
says.page = { 1, 9, 60 }
page("a.test"); eq(seen("page", "policy"), 1, "another version is another policy"); eq(seen("page", "differ"), 2, "and no difference")
says.page = { 2 }
page("a.test"); eq(seen("page", "policy"), 2, "no policy there")
page("none.test"); eq(seen("page", "same") + seen("page", "policy"), 4, "none on both sides: not counted")
says.page = { 1, 7, 60 }
eq(page("none.test"), nil, "none here"); eq(seen("page", "policy"), 3, "a policy there only")
says.page = nil
eq(page("a.test"), "@cfm_micro_60s", "not reported"); eq(seen("page", "none"), 1, "counted")

says.asset = { 1, 7 }
eq(asset("a.test"), "0 7", "a static file"); eq(seen("asset", "same"), 1, "the same")
says.asset = { 0, 7, 0, 0, "unarmed" }
eq(asset("a.test"), "0 7", "the Lua's word"); eq(seen("asset", "differ"), 1, "a difference")
eq(asset("none.test"), "1 0", "no policy")

-- an answer: lines, the unsafe mark it leaves, and what the log phase compares
local marked
local function answer(lines, st, was, more)
  request("a.test"); kept, dropped, marked, old = nil, 0, nil, nil
  marks.set = function(self, k, v, ttl) marked = ttl; self.data[k] = v end
  local v = ngx.var
  v.cfm_upstream, v.cfm_cache_gen, v.cfm_sc_unsafe, v.cfm_edge_sc = "cfm_apache_micro", "ct27", "1", "own=1"
  v.upstream_cache_status, v.upstream_status, v.cfm_cc_nostore, v.cfm_xae_nocache, v.cfm_micro_too_big = was or "MISS", st or "200", "", "", ""
  for k, x in pairs(more or {}) do v[k] = x end
  ngx.header["Set-Cookie"] = lines
  cache.micro_setcookie_filter()
  local left = ngx.header["Set-Cookie"]
  cache.micro_note()
  return v.cfm_sc_unsafe, type(left) == "table" and table.concat(left, ",") or left, next(marks.data) and marks.data[next(marks.data)]
end
says.answer = { 1, 7, 60, 1 }
local unsafe, left = answer({ "_ga=1", "own=1" })
eq(unsafe, "", "safe"); eq(left, "own=1", "the tracking line goes"); eq(seen("answer", "same"), 1, "the same")
eq(asked.version, 7, "the version it was let in by"); eq(asked.edge, "own=1", "the edge's lines"); eq(asked.strip, 0, "nothing taken out")
says.answer = { 0, 7, 60, 0, "setcookie:x", 1 }
unsafe, left, why = answer("x=1")
eq(unsafe, "1", "unsafe"); eq(why, "setcookie:x", "marked"); eq(seen("answer", "same"), 2, "the same reason")
says.answer = { 0, 7, 60, 0, "status:_" }
answer(nil, "502, 404"); eq(seen("answer", "same"), 3, "two tries")
says.answer = { 1, 7, 60, 0 }
answer("_ga=1"); eq(seen("answer", "differ"), 1, "another count of tracking lines")
answer("x=1"); eq(seen("answer", "differ"), 2, "it would be stored")
says.answer = { 1, 9, 60, 0 } -- it has the version no more, and answers by another policy
answer("_ga=1"); eq(seen("answer", "policy"), 1, "another policy"); eq(seen("answer", "differ"), 2, "is no difference")
-- let in by cfm-edge under a version the Lua has not got, and the switch turned off since: its list, not the Lua's
cache._rebuild_cache({ { host = "a.test", gen = 6, micro = { on = true, ttl = "60s" } } })
cache._rebuild_cache({ { host = "a.test", gen = 6, micro = { on = true, ttl = "60s" } } })
says.answer = { 1, 7, 60, 1 }
unsafe = answer("own_ad=1"); eq(asked.strip, 1, "cfm-edge takes its line out"); eq(unsafe, "", "safe")
cache._rebuild_cache({ { host = "a.test", gen = 7, static = { on = true }, micro = { on = true, ttl = "60s" } } })

-- how long, and what goes: the Lua's policy says 60 s
says.answer = { 1, 7, 60, 0 }
answer(nil); eq(kept, 60, "a new page: its site's lifetime"); eq(dropped, 0, "nothing goes"); eq(marked, nil, "no mark")
answer(nil, nil, "EXPIRED"); eq(kept, 60, "one fetched again"); eq(dropped, 0, "is put in place of the old")
answer(nil, nil, "HIT"); eq(kept, nil, "a copy keeps its time")
answer(nil, nil, "STALE", { cfm_sc_unsafe = "" }); eq(kept, nil, "an old one too")
-- the copy's own turn cleared the shared variable; the page fetched behind it sets a cookie
eq(answer("PHPSESSID=1", nil, "EXPIRED", { cfm_sc_unsafe = "" }), "1", "that is never stored"); eq(dropped, 1, "and the copy goes")
says.answer = { 0, 7, 60, 0, "setcookie:x", 1 }
answer("x=1"); eq(kept, nil, "not stored: no lifetime"); eq(dropped, 0, "there was no copy"); eq(marked, 60, "marked")
answer("x=1", nil, "EXPIRED"); eq(dropped, 1, "the old copy goes"); eq(marked, 60, "and the mark is the ordinary one")
can_drop = 0
answer("x=1", nil, "EXPIRED"); eq(marked, 420, "where it cannot be taken out, the long one")
can_drop = 1
answer(nil, "404", "EXPIRED"); eq(dropped, 1, "a page that is gone")
answer(nil, nil, "EXPIRED", { cfm_cc_nostore = "1" }); eq(dropped, 1, "one that turned private")
answer(nil, "503", "EXPIRED"); eq(dropped, 0, "an origin in trouble: the copy stays"); eq(marked, nil, "no mark")
answer(nil, "429", "EXPIRED"); eq(dropped, 0, "nor for what one client provoked")

-- a site whose old copies may be given for a while longer
cache._rebuild_cache({ { host = "a.test", gen = 7, page_gen = 9, static = { on = true }, micro = { on = true, ttl = "60s", stale = "1h" } } })
request("a.test"); ngx.var.cfm_micro_max = "86400"
eq(cache.micro_gate(), "@cfm_micro_86400s", "its zone keeps them that long")
eq(ngx.var.cfm_cache_gen, "t29", "its pages have a version of their own")
cache.static_gate(); eq(ngx.var.cfm_cache_gen, "7", "and its files the site's")
says.answer = nil
answer(nil); eq(kept, 60, "the page's lifetime"); eq(old, 3600, "and the time after it")
answer("x=1"); eq(old, nil, "none for what is not stored")
cache._rebuild_cache({ { host = "a.test", gen = 7, static = { on = true }, micro = { on = true, ttl = "60s" } },
  { host = "s.test", gen = 8, static = { on = true } } })
answer(nil); eq(old, nil, "a site that did not ask for it")

-- a cfm-edge from before S4: what stands where `old` is now is nothing
do
  local C = { cfm_cache_page_v1 = give "page", cfm_cache_answer_v1 = give "answer", cfm_cache_asset_v1 = give "asset" }
  says.page = { 1, 7, 60, 0, old = 835242032 }
  nat._reset(C, ffi, function() return "r" end)
  local differ = seen("page", "differ")
  request("a.test"); cache.micro_gate()
  eq(seen("page", "differ"), differ, "no difference"); eq(nat.page().old, nil, "and no number")
  says.page = nil
  nat._reset(whole, ffi, function() return "r" end)
end

-- ---- cfm-edge decides -----------------------------------------------------------------
decides = true
says.page = { 1, 9, 30 }
to, gen = page("a.test")
eq(to, "@cfm_micro_30s", "decides: where to"); eq(gen, "t29", "decides: its version")
_, gen = page("a.test", nil, "crawler"); eq(gen, "ct29", "a crawler's key")
eq(page("none.test"), "@cfm_micro_30s", "a policy the Lua has not got yet")
says.page = { 0, 9, 30, 0, "auth:x" }
to, _, why = page("a.test"); eq(to, nil, "its no"); eq(why, "auth:x", "its reason")
says.page = { 2 }
to, _, why = page("a.test"); eq(to, nil, "no policy"); eq(why, "-", "and nothing said")
says.page = nil
local before = seen("page", "none")
eq(page("a.test"), "@cfm_micro_60s", "not reported: the Lua"); eq(seen("page", "none"), before + 1, "counted")
says.page = { 1, 7, 60 }
request("a.test"); marks.data["s|https|://a.test/"] = "status:404"
eq(cache.micro_gate(), nil, "a marked page"); eq(ngx.var.cfm_micro_why, "uncacheable:status:404", "why")

says.asset = { 1, 9 }
eq(asset("a.test"), "0 9", "a static file"); says.asset = { 0, 9, 0, 0, "panel" }
eq(asset("a.test"), "1 0", "its no"); says.asset = nil
eq(asset("a.test"), "0 7", "not reported: the Lua")

says.answer = { 1, 7, 7200, 1 }
answer("_ga=1"); eq(kept, 7200, "its lifetime")
says.answer.old = 60
answer("_ga=1"); eq(old, 60, "and the time after it")
says.answer = { 0, 7, 7200, 0, "setcookie:x", 1 }
answer("x=1", nil, "EXPIRED"); eq(kept, nil, "none for what is not stored"); eq(dropped, 1, "and the old copy goes")
says.answer = { 1, 7, 60, 1 }
unsafe, left = answer({ "_ga=1", "own=1" })
eq(asked.strip, 1, "it takes the lines out"); eq(unsafe, "", "safe"); eq(left, "_ga=1,own=1", "not the Lua")
says.answer = { 0, 7, 60, 0, "setcookie:x", 1 }
unsafe, _, why = answer("x=1"); eq(unsafe, "1", "unsafe"); eq(why, "setcookie:x", "marked")
-- a site's cookie behind another reason: the configuration's rule for that one must not be all there is
for _, r in ipairs({ "too-big", "status:_", "status:404" }) do
  says.answer = { 0, 7, 60, 0, r, 1 }
  eq(answer("PHPSESSID=1"), "1", "unsafe, whatever comes first: " .. r)
end
says.answer = { 0, 7, 60, 0, "too-big", 0 }
eq(answer("_ga=1"), "", "no cookie of the site's")
says.answer = { 1, 9, 60, 0 }
unsafe, left = answer("_ga=1"); eq(left, nil, "let in by the Lua, a version cfm-edge has no more: the Lua")
says.answer = nil
unsafe, left = answer("_ga=1"); eq(unsafe, "", "not reported: the Lua"); eq(left, nil, "takes it out")

-- the debug stamp counts nothing
says.page = { 1, 7, 60 }
decides = false
before = seen("page", "same")
request("a.test"); ngx.var.http_x_cfm_cache_debug = "1"
cache.observe()
eq((ngx.header["X-CFM-Cache"] or ""):match("microcache=.*"), "microcache=would/60s", "the stamp"); eq(seen("page", "same"), before, "not counted")

-- a cfm-edge without the functions
nat._reset(false)
metrics.data = {}
eq(page("a.test"), "@cfm_micro_60s", "an older cfm-edge"); eq(nat.stats().native, false, "says so")
eq(next(metrics.data), nil, "and nothing is counted, request after request")
decides = true
eq(page("a.test"), "@cfm_micro_60s", "and with the switch on"); eq(asset("a.test"), "0 7", "static files too")

if fails > 0 then os.exit(1) end
print("cfm_cache_native_test: ok")
