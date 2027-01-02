-- cfm_cache.lua: what it does with cfm-edge's word. The rules are cfm-edge's (its modules/cfm_cache, held to
-- fixtures/site_cache_cases.txt); the whole on a real nginx: cfm-edge tests/cfm-conf.sh.

package.path = "configs/lua/?.lua;" .. package.path
local ffi = require "ffi"
pcall(ffi.cdef, "typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;")

local switch = { site_cache = true, micro_cache_enforce = true }
package.loaded["cfm_bridge_cfg"] = { get = function() return switch end }
local own = true
package.loaded["cfm_tables"] = { addr = function() return own end }

local function dict()
  local d = { data = {} }
  function d:get(k) return self.data[k] end
  function d:set(k, v, ttl) self.data[k], self.ttl = v, ttl; return true end
  function d:add(k, v) if self.data[k] == nil then self.data[k] = v; return true end return false, "exists" end
  function d:incr(k, n) if self.data[k] == nil then return nil, "not found" end self.data[k] = self.data[k] + n; return self.data[k] end
  return d
end
local metrics, marks, internal = dict(), dict(), false
_G.ngx = { req = { is_internal = function() return internal end }, time = function() return 1000 end, md5 = function(s) return s end,
  shared = { cfm_metrics = metrics, cfm_cache_uncacheable = marks }, var = {}, header = {}, ctx = {} }
local cache = require "cfm_cache"

local fails = 0
local function eq(got, want, what)
  if got ~= want then fails = fails + 1; io.stderr:write(("FAIL: %s: %s, not %s\n"):format(what, tostring(got), tostring(want))) end
end

-- cfm-edge: what it says to each question, { code, version, ttl, why, old =, site = }; nil: "not reported"
local says, asked, done = {}, {}, {}
local function give(kind)
  return function(_, a, b, c, d, e)
    asked[kind] = (asked[kind] or 0) + 1
    local out, s = kind == "answer" and e or a, says[kind]
    if kind == "answer" then asked.version, asked.edge, asked.strip = tonumber(a), ffi.string(b, c), d end
    if not s then return -1 end
    out.version, out.ttl, out.old, out.site, out.why_len = s[2] or 0, s[3] or 0, s.old or 0, s.site or 0, #(s[4] or "")
    ffi.copy(out.why, s[4] or "")
    return s[1]
  end
end
local edge = { cfm_cache_page_v1 = give "page", cfm_cache_asset_v1 = give "asset", cfm_cache_answer_v1 = give "answer",
  cfm_cache_keep_v1 = function(_, s) done.keep = tonumber(s); return done.none and 0 or 1 end,
  cfm_cache_old_v1 = function(_, s) done.old = tonumber(s); return 1 end,
  cfm_cache_drop_v1 = function() done.drop = true; return 1 end }
cache._reset(edge, ffi, function() return "r" end)

local function request(more)
  internal, marks.data = false, {}
  ngx.var = { host = "a.test", scheme = "https", cfm_micro_conf = "1", cfm_micro_max = "86400", cfm_micro_why = "-",
    cfm_cache_skip = "1", cfm_cache_gen = "0", server_addr = "s", request_uri = "/p?q", cf_xfp = "https" }
  for k, v in pairs(more or {}) do ngx.var[k] = v end
  ngx.ctx, ngx.header = {}, {}
end
local KEY = "s|https|https://a.test/p?q"

-- ---- a page ------------------------------------------------------------------------------
local function page(more, class)
  request(more)
  local to = cache.micro_gate(class)
  return to, ngx.var.cfm_cache_skip, ngx.var.cfm_cache_gen, ngx.var.cfm_micro_why
end
local function out(more, what)
  local to, skip, gen, why = page(more)
  eq(to, nil, what); eq(skip, "1", what .. ": the gate stays shut"); eq(gen, "0", what .. ": no key")
  return why
end
for secs, where in pairs({ [5] = "60", [60] = "60", [61] = "300", [300] = "300", [301] = "3600", [3601] = "86400", [86400] = "86400" }) do
  says.page = { 1, 9, secs }
  eq(page(), "@cfm_micro_" .. where .. "s", secs .. " s: the first tier that may hold it")
end
says.page = { 1, 9, 60, old = 3600 }
eq(page(), "@cfm_micro_86400s", "with its old copy")
says.page.old = 86400
eq(page(), "@cfm_micro_86400s", "no further than the last")
says.page = { 1, 9, 30 }
local to, skip, gen, why = page()
eq(skip .. " " .. gen .. " " .. why, "0 t29 -", "the gate, the key")
to, skip, gen = page(nil, "crawler"); eq(gen, "ct29", "a crawler's own key")
local before = asked.page
for what, more in pairs({ ["plain http"] = { scheme = "http" }, ["another location"] = { cfm_micro_conf = "" },
  ["a conf with other tiers"] = { cfm_micro_max = "300" } }) do
  eq(out(more, what), "-", what .. ": nothing said")
end
request(); ngx.var.cfm_micro_max = nil; eq(cache.micro_gate(), nil, "a conf that says none")
request(); internal = true; eq(cache.micro_gate(), nil, "an internal redirect")
switch = { site_cache = true, micro_cache_enforce = false }; out(nil, "a dry run")
switch = { site_cache = true }; out(nil, "a switch the daemon did not write")
switch = { site_cache = false, micro_cache_enforce = true }; out(nil, "SITE_CACHE = 0")
eq(asked.page, before, "none of these asks")
switch = { micro_cache_enforce = true }; eq(page(), "@cfm_micro_60s", "SITE_CACHE not written: on")
switch = { site_cache = true, micro_cache_enforce = true }

says.page = { 0, 9, 30, "auth:PHPSESSID" }; eq(out(nil, "a no"), "auth:PHPSESSID", "why, for the log")
says.page = { 0, 9, 30, "auth:" .. ("x"):rep(120) }; eq(#out(nil, "a long no"), 80, "cut")
says.page = { 0, 9, 0, "unarmed" }; eq(out(nil, "static files only"), "-", "nothing said")
says.page = { 2 }; eq(out(nil, "no policy"), "-", "nothing said")
eq(cache.stats().none, 0, "answers, all of them")
says.page = nil; eq(out(nil, "not reported"), "-", "nothing said")
eq(cache.stats().none, 1, "but counted"); eq(cache.stats().none_at, 1000, "and when")
says.page = { 1, 9, 30 }
request({ cfm_micro_why = false }); ngx.var.cfm_micro_why = nil; says.page = { 0, 9, 30, "path" }
cache.micro_gate(); eq(ngx.var.cfm_micro_why, nil, "a conf without the variable: it is not written")
says.page = { 1, 9, 30 }

-- a remembered page
for mark, text in pairs({ ["=x"] = "uncacheable:setcookie:x", ["setcookie:x"] = "uncacheable:setcookie:x", -- (a mark of the last Lua's)
  ["status:404"] = "uncacheable:status:404", [""] = "uncacheable" }) do
  request(); marks.data[KEY] = mark
  eq(cache.micro_gate(), nil, "a remembered page"); eq(ngx.var.cfm_micro_why, text, "why"); eq(ngx.var.cfm_cache_skip, "1", "shut")
end
request({ request_uri = "/other" }); marks.data[KEY] = "status:404"
eq(cache.micro_gate(), "@cfm_micro_60s", "another page is not")

-- let by without asking: said for a site with pages on only
request(); cache.note_skip("waf-logonly"); eq(ngx.var.cfm_micro_why, "waf-logonly", "a skip")
says.page = { 0, 9, 30, "auth:x" }; request(); cache.note_skip("selfip"); eq(ngx.var.cfm_micro_why, "selfip", "whoever asked")
for _, s in ipairs({ { 2 }, { 0, 9, 0, "unarmed" } }) do
  says.page = s; request(); cache.note_skip("selfip"); eq(ngx.var.cfm_micro_why, "-", "not for another site")
end

-- ---- an answer -------------------------------------------------------------------------------
-- -> $cfm_sc_unsafe, the mark, its time
local function answer(st, status, more)
  request({ cfm_upstream = "cfm_apache_micro", cfm_cache_gen = "ct27", cfm_edge_sc = "own=1", cfm_sc_unsafe = "1",
    upstream_cache_status = st, upstream_status = status or "200" })
  for k, v in pairs(more or {}) do ngx.var[k] = v end
  done, marks.ttl = { none = done.none }, nil
  cache.micro_setcookie_filter()
  cache.micro_note()
  return ngx.var.cfm_sc_unsafe, marks.data[KEY], marks.ttl
end
says.answer = { 1, 7, 60 }
eq(answer("MISS"), "", "may be stored"); eq(done.keep, 60, "for its site's time"); eq(done.old, nil, "no old copy"); eq(done.drop, nil, "nothing goes")
eq(asked.version .. asked.edge .. asked.strip, "7own=11", "asked with the version it was let in by, the edge's lines, to take the tracking ones out")
says.answer.old = 3600
answer("EXPIRED"); eq(done.keep .. " " .. done.old, "60 3600", "fetched again, and its old copy")
done.none = true; answer("MISS"); eq(done.old, nil, "keep did nothing: nor does old"); done.none = nil
for _, st in ipairs({ "HIT", "STALE", "UPDATING", "REVALIDATED" }) do
  eq(answer(st), "", st .. ": its lines too"); eq(done.keep or done.drop, nil, st .. ": and nothing else")
end
-- the copy's own turn cleared the variable they share; the page fetched behind it sets a cookie
says.answer = { 0, 7, 60, "setcookie:x", site = 1 }
eq(answer("EXPIRED", nil, { cfm_sc_unsafe = "" }), "1", "never stored after a copy that could be")
eq(done.drop, true, "the old copy goes")
local unsafe, mark, ttl = answer("MISS"); eq(unsafe .. " " .. mark .. " " .. ttl, "1 =x 60", "remembered"); eq(done.keep or done.drop, nil, "no copy to take")
says.answer = { 0, 7, 60, "setcookie:" .. ("n"):rep(60), site = 1 }
_, mark = answer("MISS"); eq(mark, "=" .. ("n"):rep(26) .. ".", "a name cut short: 28 bytes, and it says so")
says.answer = { 0, 7, 60, "setcookie:" .. ("n"):rep(27), site = 1 }
_, mark = answer("MISS"); eq(mark, "=" .. ("n"):rep(27), "one that just fits")
for _, x in ipairs({ { "status:404", "404", 60, true }, { "cache-control", "200", 60, true }, { "status:_", "502, 404", 60, true },
  { "status:503", "503", 5, false }, { "status:429", "429", 5, false }, { "status:_", "200, 504", 5, false } }) do
  says.answer = { 0, 7, 60, x[1] }
  unsafe, mark, ttl = answer("MISS", x[2])
  eq(unsafe, "", x[2] .. ": no cookie of the site's"); eq(mark, x[1], x[2] .. ": marked"); eq(ttl, x[3], x[2] .. ": for so long")
  _, mark = answer("EXPIRED", x[2])
  eq(done.drop, x[4] or nil, x[2] .. ": the old copy"); eq(mark, x[4] and x[1] or nil, x[2] .. ": the mark then")
end
says.answer = { 0, 7, 60, "too-big", site = 1 }
eq(answer("MISS"), "1", "a cookie behind another reason")
says.answer = nil
unsafe, mark = answer("MISS"); eq(unsafe, "1", "not reported: not stored"); eq(mark, nil, "nor remembered"); eq(done.keep, nil, "nor kept")
says.answer = { 0, 7, 60, "setcookie:x", site = 1 }
before = asked.answer
request({ cfm_upstream = "cfm_apache", upstream_cache_status = "MISS", upstream_status = "404", cfm_sc_unsafe = "1" })
cache.micro_setcookie_filter(); cache.micro_note()
eq(asked.answer, before, "another location's answer is not looked at"); eq(next(marks.data), nil, "nor marked")
answer("MISS", nil, { cfm_cache_gen = "7" }); eq(asked.version, 0, "a key of no page")

-- ---- a site on trial: judged, never let in ------------------------------------------------------
local function trial(status, answered, more)
  says.page, says.answer = { 0, 8, 3600, "trial" }, answered
  request(more)
  eq(cache.micro_gate(), nil, "a trial goes to no cache location"); eq(ngx.var.cfm_cache_skip, "1", "the gate stays shut")
  ngx.var.cfm_upstream, ngx.var.upstream_status, asked.answer = "cfm_apache", status, 0
  cache.micro_setcookie_filter(); cache.micro_note()
  eq(next(marks.data), nil, "a trial remembers nothing"); eq(done.keep or done.drop or done.old, nil, "nor acts on a copy")
  return ngx.var.cfm_micro_why
end
done = {}
eq(trial("200", { 1, 8, 3600 }), "trial", "it could be stored")
eq(asked.version .. " " .. asked.strip, "8 0", "by the policy it was judged by, nothing taken out")
eq(trial("200", { 0, 8, 3600, "setcookie:PHPSESSID", site = 1 }), "uncacheable:setcookie:PHPSESSID", "it could not")
eq(#trial("200", { 0, 8, 3600, "setcookie:" .. ("n"):rep(128), site = 1 }), 80, "a long name is cut")
eq(trial("200", nil), "trial", "not reported: as the request was")
for _, st in ipairs({ "304", "404", "502, 200" }) do
  eq(trial(st, { 0, 8, 3600, "status:304" }), "trial", st); eq(asked.answer, 0, st .. ": says nothing of the page")
end
says.page = { 0, 8, 3600, "auth:PHPSESSID" }; request(); cache.micro_gate(); ngx.var.upstream_status, asked.answer = "200", 0
cache.micro_setcookie_filter(); eq(ngx.var.cfm_micro_why, "auth:PHPSESSID", "the visitor's cookie came first"); eq(asked.answer, 0, "not asked")

-- ---- the stamp -------------------------------------------------------------------------------
local function stamp(more)
  request(more); if ngx.var.http_x_cfm_cache_debug == nil then ngx.var.http_x_cfm_cache_debug = "1" end
  cache.observe()
  return ngx.header["X-CFM-Cache"]
end
says.asset, says.page = { 1, 9 }, { 1, 9, 60, old = 300 }
eq(stamp(), "observe static=on micro=60s+300s gen=9 microcache=would/60s", "the stamp")
eq(stamp({ http_x_cfm_cache_debug = "" }), nil, "not asked for")
own = false; eq(stamp(), nil, "nor for anyone"); own = true
switch = { site_cache = false }; eq(stamp(), nil, "nor with SITE_CACHE = 0"); switch = { site_cache = true }
eq(stamp({ cfm_micro_conf = "" }), "observe static=on micro=60s+300s gen=9 microcache=bypass:location", "another location, in a dry run")
says.page = { 0, 9, 60, "auth:x" }
eq(stamp({ upstream_cache_status = "HIT" }), "observe static=on micro=60s gen=9 status=HIT microcache=bypass:auth:x", "a no")
says.asset, says.page = { 0, 9, 0, "unarmed" }, { 0, 9, 0, "unarmed" }
eq(stamp(), "observe static=off micro=off gen=9", "a site turned off")
says.asset = { 2 }; eq(stamp(), nil, "no policy")
says.asset = nil; eq(stamp(), "not-reported", "not reported")
says.asset, says.page, says.answer = { 1, 9 }, { 1, 9, 60 }, { 0, 7, 60, "setcookie:x", site = 1 }
answer("MISS"); ngx.var.http_x_cfm_cache_debug = "1"; marks.data = {}; cache.observe()
eq(ngx.header["X-CFM-Cache"], "observe static=on micro=60s gen=9 status=MISS store=no:setcookie:x microcache=would/60s", "why it was not stored")
says.answer = { 1, 7, 60 }
answer("MISS"); ngx.var.http_x_cfm_cache_debug = "1"; cache.observe()
eq((ngx.header["X-CFM-Cache"]):match("store=%S+"), "store=yes", "or that it was")

-- ---- where cfm-edge did it itself it says "done", and all of this stands back --------------------
do
  says.asset, says.page, says.answer = { 1, 9 }, { 1, 9, 60 }, { 0, 7, 60, "setcookie:x", site = 1 }
  for mode, here in pairs({ done = false, on = true, compare = true, off = true, [""] = true }) do
    done, asked.answer = {}, 0
    answer("EXPIRED", "404", { cfm_cache_answers = mode, cfm_sc_unsafe = "", http_x_cfm_cache_debug = "1" })
    cache.observe(); cache.micro_note()
    eq(asked.answer, here and 1 or 0, mode .. ": asked"); eq(ngx.var.cfm_sc_unsafe, here and "1" or "", mode .. ": what cfm-edge said stays")
    eq(done.drop, here or nil, mode .. ": the old copy"); eq(ngx.header["X-CFM-Cache"] ~= nil, here, mode .. ": the stamp")
    eq(next(marks.data) ~= nil, here, mode .. ": the mark")
  end
  done, switch = {}, { site_cache = true, micro_cache_enforce = true }
  eq(trial("200", { 0, 8, 3600, "vary" }, { cfm_cache_answers = "done" }), "trial", "a trial: cfm-edge wrote its word itself")
end

-- ---- a cfm-edge without the functions, and one that raises -------------------------------------
metrics.data = {}
switch = { site_cache = true, micro_cache_enforce = true }
-- ---- cfm-edge remembers the pages that cannot be stored ------------------------------------
do
  local why, calls = nil, 0
  local with = setmetatable({ cfm_cache_marked_v1 = function(_, to, cap)
    calls = calls + 1
    if not why then return 0 end
    ffi.copy(to, why, math.min(#why, tonumber(cap)))
    return #why
  end }, { __index = edge })
  cache._reset(with, ffi, function() return "r" end)
  says.page = { 1, 9, 60 }
  eq(page(), "@cfm_micro_60s", "not remembered")
  why = "uncacheable:setcookie:PHPSESSID"
  eq(out({}, "remembered by cfm-edge"), why, "and its reason, as it says it")
  eq(calls, 2, "asked once for each")
  -- the dict is an older cfm-edge's: neither read nor written
  why = nil
  request(); marks.data[KEY] = "=x"
  eq(cache.micro_gate(), "@cfm_micro_60s", "the Lua's own marks do not count")
  request({ cfm_upstream = "cfm_apache_micro", upstream_cache_status = "MISS", upstream_status = "404" })
  ngx.ctx.cfm_micro_unstorable = "status:404"
  cache.micro_note()
  eq(next(marks.data), nil, "nor does it write one")
  -- a page on trial that cfm-edge sent to its site itself: the policy's version is in the key's variable
  says.answer = { 0, 8, 3600, "setcookie:a", site = 1 }
  request({ cfm_upstream = "cfm_apache", cfm_micro_why = "trial", upstream_status = "200", cfm_cache_gen = "t277" })
  cache.micro_setcookie_filter()
  eq(asked.version, 77, "asked by the version it was let in by")
  -- one that has the function and no memory for them: the dict, read and written
  local without = setmetatable({ cfm_cache_marked_v1 = function() return -1 end }, { __index = edge })
  cache._reset(without, ffi, function() return "r" end)
  says.page = { 1, 9, 60 }
  request(); marks.data[KEY] = "=x"
  eq(cache.micro_gate(), nil, "the dict's mark counts"); eq(ngx.var.cfm_micro_why, "uncacheable:setcookie:x", "with its reason")
  request({ cfm_upstream = "cfm_apache_micro", upstream_cache_status = "MISS", upstream_status = "404" })
  ngx.ctx.cfm_micro_unstorable = "status:404"
  cache.micro_note()
  eq(marks.data[KEY], "status:404", "and one is written")
  cache._reset(edge, ffi, function() return "r" end)
end

cache._reset(false)
eq(page(), nil, "an older cfm-edge: no page"); eq(answer("MISS"), "1", "nothing stored")
eq(cache.stats().native, false, "and says so"); eq(next(metrics.data), nil, "without a count")
cache._reset(setmetatable({}, { __index = function() error("no") end }), ffi, function() return "r" end)
eq(page(), nil, "one that raises"); eq(cache.stats().none, 1, "is counted")

-- ---- the panel's names (cfm_panel_hosts.lua) are cfm-edge's too: no such host is cached
do
  local cases = io.open("scripts/tests/fixtures/site_cache_cases.txt"):read("*a"):lower()
  for _, p in ipairs(require("cfm_panel_hosts").PREFIXES) do
    eq(cases:find("\npage\t[^\n]*\t" .. p .. "%.a%.gr[^\n]*\tpanel\n") ~= nil, true, p .. ". is a panel's name to cfm-edge")
  end
end

if fails > 0 then os.exit(1) end
print("cfm_cache_test: ok")
