-- cfm_cache.lua next to cfm-edge's own Site Cache rules (cfm_cache_native.lua): with SITE_CACHE_NATIVE off
-- the Lua decides and every answer is compared; with it on cfm-edge decides, and the Lua only where it says
-- nothing. The rules themselves: cfm_cache_cases_test.lua.

package.path = "configs/lua/?.lua;" .. package.path
local ffi = require "ffi"
pcall(ffi.cdef, "typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t why_len; unsigned char why[144]; } cfm_cache_v1_t;")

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

-- cfm-edge: what it says to each question: { code, version, ttl, tracking, why }, nil for "not reported"
local says, asked = {}, {}
local function give(kind)
  return function(_, a, b, c, d, e)
    asked[kind] = (asked[kind] or 0) + 1
    local out, s = kind == "answer" and e or a, says[kind]
    if kind == "answer" then asked.version, asked.edge, asked.strip = tonumber(a), b, d end
    if not s then return -1 end
    out.version, out.ttl, out.tracking, out.why_len = s[2] or 0, s[3] or 0, s[4] or 0, #(s[5] or "")
    ffi.copy(out.why, s[5] or "")
    return s[1]
  end
end
nat._reset({ cfm_cache_page_v1 = give "page", cfm_cache_asset_v1 = give "asset", cfm_cache_answer_v1 = give "answer" }, ffi,
  function() return "r" end)

local fails = 0
local function eq(got, want, what)
  if got ~= want then fails = fails + 1; io.stderr:write(("FAIL: %s: %s, not %s\n"):format(what, tostring(got), tostring(want))) end
end
local function seen(kind, what) return nat.stats()[kind][what] end

cache._rebuild_cache({ { host = "a.test", gen = 7, static = { on = true }, micro = { on = true, ttl = "60s" } },
  { host = "s.test", gen = 8, static = { on = true } } })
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
eq(#logged, 1, "and in the log"); eq(logged[1]:find("Lua says ok/60, cfm%-edge auth:PHPSESSID/60 host=a.test") ~= nil, true, logged[1])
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
local function answer(lines, st)
  request("a.test")
  local v = ngx.var
  v.cfm_upstream, v.cfm_cache_gen, v.cfm_sc_unsafe, v.cfm_edge_sc = "cfm_apache_micro", "ct27", "1", "own=1"
  v.upstream_cache_status, v.upstream_status, v.cfm_cc_nostore, v.cfm_xae_nocache, v.cfm_micro_too_big = "MISS", st or "200", "", "", ""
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
says.answer = { 0, 7, 60, 0, "setcookie:x" }
unsafe, left, why = answer("x=1")
eq(unsafe, "1", "unsafe"); eq(why, "setcookie:x", "marked"); eq(seen("answer", "same"), 2, "the same reason")
says.answer = { 0, 7, 60, 0, "status:_" }
answer(nil, "502, 404"); eq(seen("answer", "same"), 3, "two tries")
says.answer = { 1, 7, 60, 0 }
answer("_ga=1"); eq(seen("answer", "differ"), 1, "another count of tracking lines")
answer("x=1"); eq(seen("answer", "differ"), 2, "it would be stored")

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

says.answer = { 1, 7, 60, 1 }
unsafe, left = answer({ "_ga=1", "own=1" })
eq(asked.strip, 1, "it takes the lines out"); eq(unsafe, "", "safe"); eq(left, "_ga=1,own=1", "not the Lua")
says.answer = { 0, 7, 60, 0, "setcookie:x" }
unsafe, _, why = answer("x=1"); eq(unsafe, "1", "unsafe"); eq(why, "setcookie:x", "marked")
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
eq(page("a.test"), "@cfm_micro_60s", "an older cfm-edge"); eq(nat.stats().native, false, "says so")
decides = true
eq(page("a.test"), "@cfm_micro_60s", "and with the switch on"); eq(asset("a.test"), "0 7", "static files too")

if fails > 0 then os.exit(1) end
print("cfm_cache_native_test: ok")
