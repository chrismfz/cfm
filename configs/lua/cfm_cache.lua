-- configs/lua/cfm_cache.lua
--
-- Site Cache, the edge's side: asks cfm-edge and does what it says. The rules (which request may be
-- served from a stored copy, which answer may be stored and for how long, which Set-Cookie lines are taken out) and
-- the policies are cfm-edge's own: `cfm_cache_policy` in the conf reads the file the daemon writes
-- (/var/lib/cfm/site-cache.policy) within about two seconds of a change; cfm-edge NATIVE-CACHE.md. The Lua that had them:
-- edge-native/0015-site-cache-rules. Design and operating it: docs/site-cache-design.md, docs/site-cache-runbook.md.
--
-- nginx's proxy_cache stores and serves, bypass by default ($cfm_cache_skip "1" in the conf); this only
-- ever opens the gate. A static file's (Tier A) cfm-edge opens itself (cfm_flow, its NATIVE-FLOW.md).
--   micro_gate(class)         cfm.lua's plain allow, HTTPS `location /` only: the location to exec to (Tier B)
--   micro_setcookie_filter()  the HTTPS server's header filter: the cookies, the lifetime, the old copy; of a site on
--                             trial, only whether its answer could have been stored
--   micro_note()              the log phase: remembers a page that could not be stored
--   note_skip(why)            cfm.lua let a request by without asking
--   observe()                 the X-CFM-Cache debug stamp
--   stats()                   for edge_health `native-cache` (cfm_native.lua)
-- micro_setcookie_filter, micro_note and observe stand back where cfm-edge did their work itself (by_edge, below).
-- When cfm-edge says nothing (no policies loaded yet, a conf without the directive) nothing is cached, and it is
-- counted. The switches: SITE_CACHE (all of it) and MICRO_CACHE_ENFORCE (Tier B: 0 is a dry run).

local bcfg = require "cfm_bridge_cfg" -- the switches (~10 s TTL)
local shd  = require "cfm_shdict"     -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local _M = {}

-- Default on: only an explicit false is off, as fp_policy and others are read.
local function site_cache_enabled() return bcfg.get().site_cache ~= false end
-- Default off: a page is never cached unless the daemon says so.
local function micro_enforce_enabled() return bcfg.get().micro_cache_enforce == true end

-- ---------------------------------------------------------------------------
-- cfm-edge

local _ffi, _C, _out, _request
local _mark -- cfm-edge remembers the pages that cannot be stored: room for its reason

local function native()
  if _C ~= nil then return _C end
  _C = false
  local ok, ffi = pcall(require, "ffi")
  local bok, base = pcall(require, "resty.core.base")
  if not ok or not bok or type(base) ~= "table" or not base.get_request then return _C end
  pcall(ffi.cdef, [[
    typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;
    int cfm_cache_page_v1(void *r, cfm_cache_v1_t *out);
    int cfm_cache_asset_v1(void *r, cfm_cache_v1_t *out);
    int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len, int strip, cfm_cache_v1_t *out);
    int cfm_cache_keep_v1(void *r, int64_t secs);
    int cfm_cache_old_v1(void *r, int64_t secs);
    int cfm_cache_drop_v1(void *r);
  ]])
  pcall(ffi.cdef, "int cfm_cache_marked_v1(void *r, unsigned char *out, size_t cap);")
  -- all or none: `old` in an answer is a cfm-edge's that has cfm_cache_old_v1, padding in an older one's
  local found = pcall(function()
    local C = ffi.C
    return C.cfm_cache_page_v1, C.cfm_cache_asset_v1, C.cfm_cache_answer_v1, C.cfm_cache_keep_v1, C.cfm_cache_old_v1,
      C.cfm_cache_drop_v1
  end)
  if found then _C, _ffi, _out, _request = ffi.C, ffi, ffi.new("cfm_cache_v1_t"), base.get_request end
  if found and pcall(function() return ffi.C.cfm_cache_marked_v1 end) then _mark = ffi.new("unsigned char[96]") end
  return _C
end

-- An answer: { ok, gen, secs, old, site, why }; false for a host without a policy, nil for "not reported" (counted).
local function ask(f, ...)
  local C = native()
  if not C then return nil end -- (native-cache says so)
  local ok, v = pcall(f, C, ...)
  if ok and v == 2 then return false end
  if not ok or v ~= 0 and v ~= 1 then
    local d = ngx.shared.cfm_metrics
    if d then
      shd.incr(d, "ncache:none", 1)
      d:set("ncache:none_at", ngx.time())
    end
    return nil
  end
  return { ok = v == 1, gen = tonumber(_out.version), secs = tonumber(_out.ttl), old = tonumber(_out.old),
    site = tonumber(_out.site), why = v == 1 and "ok" or _ffi.string(_out.why, _out.why_len) }
end

local function c_page(C) return C.cfm_cache_page_v1(_request(), _out) end
-- Why cfm-edge remembers this page as one that cannot be stored: false, it does not; nil, it remembers none (an older one,
-- or it had no memory for it): the Lua's own dict has them then.
local function c_marked(C) return tonumber(C.cfm_cache_marked_v1(_request(), _mark, 96)) end
local function edge_marked()
  local C = native()
  if not C or not _mark then return nil end
  local ok, len = pcall(c_marked, C)
  if not ok or not len or len < 0 then return nil end
  return len > 0 and _ffi.string(_mark, len)
end
local function c_asset(C) return C.cfm_cache_asset_v1(_request(), _out) end
local function c_answer(C, gen, edge, strip) return C.cfm_cache_answer_v1(_request(), gen, edge, #edge, strip or 1, _out) end

-- What nginx is about to store, or to replace: keep, it is good for that long; old, and may be given for so
-- long after that while a new one is fetched; drop, the old copy goes. True when done.
local function act(name, ...)
  local C = native()
  if not C then return false end
  local ok, v = pcall(function(...) return C[name](_request(), ...) end, ...)
  return ok and v == 1
end

-- ---------------------------------------------------------------------------
-- Which location a page goes to: the first of the conf's tiers that may hold it that long, its old copy
-- included (a copy nobody asks for goes with its tier's `inactive`). check_site_cache_config.sh: the
-- same list as the conf's zones and @cfm_micro_<n>s locations.
-- NATIVE: cfm-edge has the same list for the requests it does itself (TIERS in its modules/ngx_cfm/src/cache.rs); its
-- tests/cfm-conf.sh holds the two to each other, and MICRO_KEY_MARK. Change both, cfm-edge first.
local MICRO_BUCKETS = { 60, 300, 3600, 86400 }
local function micro_bucket(secs)
  for _, b in ipairs(MICRO_BUCKETS) do
    if secs <= b then return b end
  end
  return MICRO_BUCKETS[#MICRO_BUCKETS]
end

-- In front of the purge generation in a page's key ($cfm_cache_gen: "t2<gen>", a crawler's "ct2<gen>"). A
-- copy keeps the first fetch's tracking lines, which only an edge that knows the name takes out on a HIT: bump
-- it when cfm-edge's built-in list grows.
-- NATIVE: cfm-edge writes it too (KEY_MARK in its cache.rs).
local MICRO_KEY_MARK = "t2"
local function policy_gen(v)
  local g = type(v.cfm_cache_gen) == "string" and v.cfm_cache_gen:match("^c?" .. MICRO_KEY_MARK .. "(%d+)$")
  return g and tonumber(g) or 0
end

local function put_ctx(k, x)
  if type(ngx.ctx) == "table" then ngx.ctx[k] = x end
end
local function get_ctx(k)
  if type(ngx.ctx) == "table" then return ngx.ctx[k] end
end

-- ---------------------------------------------------------------------------
-- Remembered pages (nginx has no hit-for-pass).
-- NATIVE: cfm-edge remembers them itself, in its log handler, and answers cfm_cache_marked_v1 (its modules/cfm_cache/src/marks.rs;
-- NATIVE-FLOW.md, step 5.4). What is here, with the dict, is for a cfm-edge from before that.
--
-- A page whose answer cannot be stored is never cached, yet every request for it still takes the cache lock:
-- the others queue behind the one in flight (in 500 ms steps, up to the 5 s lock_timeout). micro_note()
-- remembers it in the cfm_cache_uncacheable dict, and micro_gate() leaves it alone until the mark expires: served
-- as without the cache, then tried again. The key has no purge generation (a purge does not change what the site
-- sends). A full dict drops the marks used least, which only costs a try.
--
--   * a 5xx, or a 4xx about the request and not the page: an origin in trouble. On an EXPIRED page it never
--     marks: the old copy is what helps (use_stale), and any client could provoke one. On a MISS, for as
--     long as the lock would wait.
--   * any other answer that may not be stored: MARK_TTL.
-- What is left: one client's answer (a redirect by user agent, a cookie, a 403 of the site's own WAF) keeps
-- a page out for everyone until the mark expires. It is then served as without the cache.
local UNCACHEABLE_DICT = "cfm_cache_uncacheable"
local MARK_TTL, MARK_SHORT_TTL = 60, 5 -- the second: the micro proxy_cache_lock_timeout
local ABOUT_THE_REQUEST = {
  [400] = true, [405] = true, [406] = true, [408] = true, [411] = true, [412] = true, [413] = true, [414] = true,
  [415] = true, [416] = true, [417] = true, [421] = true, [429] = true, [431] = true,
}

local function mark_key()
  local v = ngx.var
  return ngx.md5((v.server_addr or "") .. "|" .. (v.scheme or "") .. "|" .. (v.cf_xfp or "") .. "://" ..
    (v.host or "") .. (v.request_uri or ""))
end

-- How long to remember a page that may not be stored, or nil. status: $upstream_status, whose last entry is
-- the answer.
local function mark_ttl(cache_status, status)
  local code = tonumber(type(status) == "string" and status:match("(%d%d%d)%s*$") or nil)
  if not code then return nil end
  if code >= 500 or ABOUT_THE_REQUEST[code] then return cache_status == "MISS" and MARK_SHORT_TTL or nil end
  return MARK_TTL
end

-- A mark's value: why, short, so that a mark stays in the dict's 128-byte slots (28 are left for it). A cookie the
-- site set is "=" and its NAME, never its value; one cut short ends in ".", which no such name has in it.
local function mark_value(why)
  local name = why:match("^setcookie:(.+)$")
  if not name then return why:sub(1, 24) end
  return "=" .. (#name > 27 and name:sub(1, 26) .. "." or name)
end

local function marked_why(m)
  if type(m) ~= "string" or m == "" then return "uncacheable" end
  return "uncacheable:" .. (m:sub(1, 1) == "=" and "setcookie:" .. m:sub(2) or m)
end

-- ---------------------------------------------------------------------------
-- NATIVE: all that follows for an answer (the next two functions, micro_note and observe) cfm-edge does itself for a host that is `on` in
-- /etc/cfm-edge/cfm-answers.conf (modules/ngx_cfm/src/answers.rs; its NATIVE-FLOW.md, step 6). With `compare`, the default, this Lua does it, and
-- cfm-edge holds what it would have done against it (edge_health `native-cache`; "answer_differ" in the edge's error log). Its filter
-- runs before this one and leaves "done" in $cfm_cache_answers; a cfm-edge from before it never does, so the Lua goes on.
local function by_edge(v) return v.cfm_cache_answers == "done" end

-- The site's answer to a page of a trial (cfm-edge said "trial": it could be a copy, and never is): could it have been
-- stored? If not, why, in the log line. Nothing is taken out of it. A 304 says nothing of the page.
local function trial_answer(v)
  if v.cfm_micro_why ~= "trial" or v.upstream_status ~= "200" then return end
  local edge = v.cfm_edge_sc
  -- (the policy it was asked by is in $cfm_cache_gen, whoever did the request)
  local n = ask(c_answer, policy_gen(v), type(edge) == "string" and edge or "", 0)
  if n and not n.ok then v.cfm_micro_why = ("uncacheable:" .. n.why):sub(1, 80) end
end

-- An answer from a micro location, fetched or a copy: the cookies of ads and statistics are taken out of it, and
-- $cfm_sc_unsafe is cleared when no other is left but the edge's own ($cfm_edge_sc). nginx reads it after the header
-- filters (proxy_no_cache). A fetched one that may be stored is told how long it is good for; the copy of a page that
-- may not be any more goes at once. Without cfm-edge's word the "1" stays: not stored.
function _M.micro_setcookie_filter()
  local v = ngx.var
  -- (an answer of the edge's own, or to a request nginx refused before it had these variables: a warning for each one read)
  if not v.upstream_cache_status and not v.upstream_status then return end
  if by_edge(v) then return end
  if v.cfm_upstream ~= "cfm_apache_micro" then return trial_answer(v) end
  -- An old copy given at once and the fetch behind it (a subrequest) share these variables, and this runs for
  -- both: what was said of the copy must not let the fetched page be stored.
  v.cfm_sc_unsafe = "1"
  local edge = v.cfm_edge_sc
  local n = ask(c_answer, policy_gen(v), type(edge) == "string" and edge or "")
  local st = v.upstream_cache_status
  local fetched = st == "MISS" or st == "EXPIRED"
  -- why it is not stored, for micro_note and the stamp; false: it may be
  if fetched then put_ctx("cfm_micro_unstorable", not n and "not-reported" or not n.ok and n.why or false) end
  if not n then return end
  if n.site == 0 then v.cfm_sc_unsafe = "" end
  if not fetched then return end
  if n.ok then
    if act("cfm_cache_keep_v1", n.secs) and n.old > 0 then act("cfm_cache_old_v1", n.old) end
  elseif st == "EXPIRED" and mark_ttl(st, v.upstream_status) then
    act("cfm_cache_drop_v1")
  end
end

-- Log phase, for a request a micro location fetched. A fetch that could have been stored and was not (its wait for
-- the lock timed out) is never marked, nor one cfm-edge said nothing of.
function _M.micro_note()
  local v = ngx.var
  local st = v.upstream_cache_status
  if st ~= "MISS" and st ~= "EXPIRED" or v.cfm_upstream ~= "cfm_apache_micro" or by_edge(v) then return end
  local why = get_ctx("cfm_micro_unstorable")
  local dict = ngx.shared[UNCACHEABLE_DICT]
  if not dict or not why or why == "not-reported" then return end
  if edge_marked() ~= nil then return end -- cfm-edge has done it, or does
  local ttl = mark_ttl(st, v.upstream_status)
  if ttl then dict:set(mark_key(), mark_value(why), ttl) end
end

-- ---------------------------------------------------------------------------
-- Why a page of a site with the page cache on was not asked of it: $cfm_micro_why, the access log's mwhy=.
local function note_why(why)
  if ngx.var.cfm_micro_why ~= nil then
    ngx.var.cfm_micro_why = tostring(why or "unknown"):gsub("[^%w_%.:%-]", "_"):sub(1, 80)
  end
end

-- cfm-edge's word on this request as a page, and whether the page is remembered as one that cannot be stored:
-- the answer (nil: no page cache here), then why not (nil: it may).
local function page_verdict()
  local n = ask(c_page)
  if not n or n.why == "unarmed" then return nil end
  if not n.ok then return n, n.why end
  local why = edge_marked()
  if why ~= nil then return n, why or nil end
  local dict = ngx.shared[UNCACHEABLE_DICT]
  local m = dict and dict:get(mark_key())
  if m ~= nil then return n, marked_why(m) end
  return n
end

-- cfm.lua let the request by before any micro entry (a WAF logonly hit, a bypass): the reason, for a site with the page
-- cache on.
function _M.note_skip(why)
  if site_cache_enabled() and page_verdict() then note_why(why) end
end

-- The internal location to serve this page from, or nil. The caller ngx.exec()s it outside its pcall.
-- class: "crawler" for a crawler of the bypass list (cfm.lua Step 0), whose copies have keys of their own: neither
-- is ever served the other's page.
--   * scheme: the micro locations are in the HTTPS server only, and an exec to a missing one is a 500.
--   * $cfm_micro_conf: "1" only in that server's `location /`; it survives an internal redirect, hence is_internal.
--   * $cfm_micro_max: a conf with other tiers than these (the package deploys the conf only when `-t` passes)
--     has other locations: nothing is cached until it is deployed.
-- NATIVE: for a host that is `on` in cfm-middle.conf cfm-edge does this itself for who passes (`way` in its cache.rs; NATIVE-FLOW.md,
-- step 5.4). What stays here: a crawler, a request that came to cfm.lua for another reason, an older cfm-edge.
function _M.micro_gate(class)
  if not site_cache_enabled() or not micro_enforce_enabled() then return nil end
  local v = ngx.var
  if v.scheme ~= "https" or v.cfm_micro_conf ~= "1" or ngx.req.is_internal() then return nil end
  if v.cfm_micro_max ~= tostring(MICRO_BUCKETS[#MICRO_BUCKETS]) then return nil end
  local n, why = page_verdict()
  if not n then return nil end
  if why then
    note_why(why)
    -- for the header filter, which asks whether the answer could have been stored; no copy is asked for
    if why == "trial" then v.cfm_cache_gen = MICRO_KEY_MARK .. tostring(n.gen) end
    return nil
  end
  v.cfm_cache_skip = "0"
  v.cfm_cache_gen  = (class == "crawler" and "c" or "") .. MICRO_KEY_MARK .. tostring(n.gen)
  return "@cfm_micro_" .. micro_bucket(n.secs + n.old) .. "s"
end

-- ---------------------------------------------------------------------------
-- The debug stamp, for `X-CFM-Cache-Debug` from the box, its own addresses or IGNORE_IPS / IGNORE_NETS only
-- (cfm_tables.addr; without it nothing is stamped):
--   curl -sk -I -H 'X-CFM-Cache-Debug: 1' --resolve site:9043:<site-ip> https://site:9043/
-- Such a request passes cfm.lua by (Step 0a), so microcache= says what a visitor's would get; what real traffic got
-- is in the access log (ucache=, up=, mwhy=).
local ok_ta, tables = pcall(require, "cfm_tables")
if not ok_ta or type(tables) ~= "table" or type(tables.addr) ~= "function" then tables = nil end

function _M.observe()
  if not site_cache_enabled() then return end
  local v = ngx.var
  local dbg = v.http_x_cfm_cache_debug
  if not dbg or dbg == "" or not tables or by_edge(v) then return end
  local ok, trusted = pcall(tables.addr, v.remote_addr)
  if not ok or trusted ~= true then return end
  local a = ask(c_asset)
  if not a then -- no policy, or not reported
    if a == nil then ngx.header["X-CFM-Cache"] = "not-reported" end
    return
  end
  local n, why = page_verdict()
  local s = "observe static=" .. ((a.ok or a.why == "panel") and "on" or "off") .. " micro=" ..
    (n and n.secs .. "s" .. (n.old > 0 and "+" .. n.old .. "s" or "") or "off") .. " gen=" .. tostring(n and n.gen or a.gen)
  local st = v.upstream_cache_status
  if st and st ~= "" then s = s .. " status=" .. st end
  if (st == "MISS" or st == "EXPIRED") and v.cfm_upstream == "cfm_apache_micro" then
    local no = get_ctx("cfm_micro_unstorable")
    s = s .. (no and " store=no:" .. no:sub(1, 64) or " store=yes")
  end
  if n then
    if not why and (v.cfm_micro_conf ~= "1" or v.cfm_upstream ~= "cfm_apache_micro" and ngx.req.is_internal()) then
      why = "location" -- not a page's
    end
    s = s .. (why and " microcache=bypass:" .. why or " microcache=would/" .. n.secs .. "s")
  end
  ngx.header["X-CFM-Cache"] = s
end

-- native: this cfm-edge has the rules; none: requests it said nothing of, since the edge's start.
function _M.stats()
  local d = ngx.shared.cfm_metrics
  return { native = native() and true or false, none = d and tonumber(d:get("ncache:none")) or 0,
    none_at = d and tonumber(d:get("ncache:none_at")) or nil }
end

function _M._reset(C, ffi, request) -- tests
  _C, _ffi, _request, _mark = C, ffi, request, nil
  if ffi and C and pcall(function() return C.cfm_cache_marked_v1 or error() end) then _mark = ffi.new("unsigned char[96]") end
  if ffi and C then _out = ffi.new("cfm_cache_v1_t") end
end
_M._mark_ttl, _M._mark_key, _M._micro_bucket = mark_ttl, mark_key, micro_bucket

return _M
