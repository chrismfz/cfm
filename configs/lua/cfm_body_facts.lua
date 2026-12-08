-- /var/lib/cfm/lua/cfm_body_facts.lua (CFM-managed canonical location)
--
-- WAF request-body coverage: a LOG-ONLY measurement. Nothing here decides a
-- request, and every entry point is called under pcall.
--
-- The WAF rules see at most the first waf_body_max_len bytes of a body (32 KB),
-- and the read gate (cfm.lua waf_should_read_body) leaves some bodies unread
-- (an uninspectable Content-Type; no Content-Length, or more than
-- waf_body_read_max_cl, where the location streams: every PUT / PATCH, and a
-- POST off the allowlist). Before deciding whether to inspect
-- more of the body (a full-body facts pass in Lua, or C in cfm-edge), we need
-- to know how many bodies fall past those limits, where, and what check()
-- costs today. This module answers that and nothing else
-- (docs/waf.md "Body coverage measurement").
--
-- What it records, per node, in fixed windows of WINDOW seconds:
--   * per request that reached the WAF's body decision (cfm.lua, access
--     phase): the outcome and the body's size bucket;
--       full   read, the rules saw all of it
--       cut    read, the rules saw only the first waf_body_max_len bytes
--       empty  read, nothing in it
--       err    the read failed (e.g. HTTP/3 without Content-Length)
--       skip_<why>  not read: why is waf_body_gate_reason's answer (ct, nocl,
--              big), "method" (a body on a method the WAF never reads) or
--              "other" (cfm_waf_util did not load)
--       wafoff the whole WAF is excluded for this host / path, or is off
--              on the node (or did not load)
--     plus how many read bodies nginx had spooled to a temp file, and how many
--     were read only because the location buffers them (burn-in);
--   * per request that ran waf.check(): its time in microseconds (both passes
--     when there is a burn-in pass), as a histogram per body class
--     (nb = no body inspected, sm = a body the rules saw whole, cut);
--   * per request with a body that never reached the WAF's body decision
--     (log phase): its size bucket under a "nowaf_<why>" outcome
--     (nowaf_reason): a crawler / CDN bypass, a panel port, the edge answered
--     itself before the WAF (a block, a challenge, a rate limit), cfm.lua let
--     it through to the origin uninspected (an exemption step), or a location
--     that runs neither cfm.lua nor cfm_panel.lua.
-- Each worker counts in its own Lua tables (no shared-dict lock per request)
-- and a per-worker timer (every TICK seconds, started on first use) adds them
-- to cfm_decisions under "bf|<window>|…" keys (TTL three windows, read back by
-- name, no get_keys scan, every counter through cfm_shdict.incr). The same
-- tick writes each closed window once, GRACE seconds after it closed (every
-- worker has flushed by then, whatever its traffic): two WARN lines in the
-- edge error log, "[cfm_body_facts] kind=bodies …" and
-- "[cfm_body_facts] kind=timing …". A few "kind=sample" lines (rate limited
-- through the shared dict) name the host and path of bodies past 32 KB or
-- unread.

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local _M = {}

local WINDOW      = 600          -- seconds per summary window
local KEY_TTL     = WINDOW * 3
local SAMPLE_CAP  = 40           -- sample lines per node per window
local SMALL_CAP   = 10           -- sample lines of bodies <= 32 KB (SAMPLE_SMALL), counted apart
local TICK        = 10           -- seconds between a worker's flush + emit
local GRACE       = 30           -- a window is written this long after it closed (> 2 ticks)
local URI_MAX     = 160
local HOST_MAX    = 100
local DICT_NAME   = "cfm_decisions"

_M.WINDOW = WINDOW

-- Size buckets: upper bounds in bytes, in order. A body with no
-- Content-Length that was never read has no size: "nocl".
local SIZE_BUCKETS = {
  { "le32k",  32 * 1024 },
  { "le256k", 256 * 1024 },
  { "le1m",   1024 * 1024 },
  { "le8m",   8 * 1024 * 1024 },
  { "le64m",  64 * 1024 * 1024 },
}
local SIZE_NAMES = { "le32k", "le256k", "le1m", "le8m", "le64m", "gt64m", "nocl" }

function _M.size_bucket(n)
  n = tonumber(n)
  if not n or n < 0 then return "nocl" end
  for i = 1, #SIZE_BUCKETS do
    if n <= SIZE_BUCKETS[i][2] then return SIZE_BUCKETS[i][1] end
  end
  return "gt64m"
end

-- check() time buckets (microseconds).
local US_BUCKETS = {
  { "lt100us", 100 }, { "lt500us", 500 }, { "lt1ms", 1000 }, { "lt5ms", 5000 },
  { "lt20ms", 20000 }, { "lt100ms", 100000 },
}
local US_NAMES = { "lt100us", "lt500us", "lt1ms", "lt5ms", "lt20ms", "lt100ms", "ge100ms" }

function _M.us_bucket(us)
  us = tonumber(us) or 0
  for i = 1, #US_BUCKETS do
    if us < US_BUCKETS[i][2] then return US_BUCKETS[i][1] end
  end
  return "ge100ms"
end

-- The outcomes, in the order the summary prints them.
local OUTCOMES = { "nowaf_bypass", "nowaf_panel", "nowaf_answered", "nowaf_exempt",
                   "nowaf_nolua", "wafoff", "full", "cut", "empty", "err",
                   "skip_ct", "skip_nocl", "skip_big", "skip_method", "skip_other" }
_M.OUTCOMES = OUTCOMES
local TIMING_CLASSES = { "nb", "sm", "cut" }

-- Outcomes worth a sample line: the body was past what the rules see, or was
-- not read at all. A sample of a small unread body says little, so only one
-- over 32 KB or of unknown size is sampled, except for the two outcomes whose
-- "where" is the question (SAMPLE_SMALL): which exemption, which location.
-- Those get SMALL_CAP lines of their own, so they never crowd out a cut.
-- nowaf_answered is not sampled: the body never reached an origin.
local SAMPLED = { nowaf_bypass = true, nowaf_panel = true, nowaf_exempt = true,
                  nowaf_nolua = true, wafoff = true, cut = true, err = true,
                  skip_ct = true, skip_nocl = true, skip_big = true, skip_method = true,
                  skip_other = true }
local SAMPLE_SMALL = { nowaf_exempt = true, nowaf_nolua = true }

-- ── monotonic clock (microseconds) ─────────────────────────────────────────
-- clock_gettime under a name of our own (__asm__ redirect), so a module that
-- declared clock_gettime with another signature cannot make this cdef fail.
-- 64-bit Linux only: struct timespec is two longs there. Any failure leaves
-- now_us nil and the timing histogram empty, never an error.
local now_us
do
  local ok_ffi, ffi = pcall(require, "ffi")
  if ok_ffi and ffi and ffi.abi and ffi.abi("64bit") and ffi.os == "Linux" then
    local ok_def = pcall(ffi.cdef, [[
      int cfm_bf_clock_gettime(int clk, long *ts) __asm__("clock_gettime");
    ]])
    if ok_def then
      local ts = ffi.new("long[2]")
      local C = ffi.C
      local ok_call = pcall(function() return C.cfm_bf_clock_gettime(1, ts) end) -- CLOCK_MONOTONIC
      if ok_call then
        now_us = function()
          if C.cfm_bf_clock_gettime(1, ts) ~= 0 then return nil end
          return tonumber(ts[0]) * 1e6 + tonumber(ts[1]) / 1000
        end
      end
    end
  end
end
_M.now_us = now_us

local function dict()
  local s = ngx.shared
  return s and s[DICT_NAME]
end

local function win_of(t) return math.floor(t / WINDOW) end

local ensure_timer -- defined with the per-worker accumulation below

local function key(w, ...) return "bf|" .. w .. "|" .. table.concat({ ... }, "|") end

local function sanitize(s, max)
  s = tostring(s or "")
  if max and #s > max then s = s:sub(1, max) end
  if s:find("[%z\1-\32\127]") then
    s = s:gsub("[%z\1-\32\127]", function(c) return string.format("\\x%02X", c:byte()) end)
  end
  return s
end

-- The media type alone (no parameters: a multipart boundary is noise).
local function media_type(ct)
  ct = tostring(ct or ""):lower()
  local mt = ct:match("^%s*([^;%s]+)") or ""
  if mt == "" then return "-" end
  return sanitize(mt, 60)
end

-- A request that carries (or may carry) a body: Content-Length > 0 on any
-- method, or a POST / PUT / PATCH without one (chunked, or HTTP/2-3 without
-- the header). A POST with Content-Length: 0 carries nothing.
function _M.has_body(method, cl_header)
  local cl = tonumber(cl_header)
  if cl then return cl > 0, cl end
  local m = tostring(method or ""):upper()
  return m == "POST" or m == "PUT" or m == "PATCH", nil
end

-- Small bodies are common (every challenge solve is one), so the small
-- samples are gated in this worker first: a path it already tried this
-- window, or a window whose small cap it saw full, costs no shared-dict
-- operation. Bounded: a path is remembered only after a shared add was tried,
-- and the tries stop once the cap is full (an add fails only for a path some
-- worker sampled, at most SMALL_CAP of them a window).
local small_w, small_tried, small_full = nil, {}, false

local function maybe_sample(sh, w, f, host, uri, method, port, waf_us, status)
  if not SAMPLED[f.o] then return end
  local small = f.sz == "le32k"
  if small and not SAMPLE_SMALL[f.o] then return end
  local path = sanitize(uri, URI_MAX)
  local pk
  if small then
    if small_w ~= w then small_w, small_tried, small_full = w, {}, false end
    if small_full then return end
    pk = f.o .. "|" .. path
    if small_tried[pk] then return end
  end
  local ck  = small and key(w, "scount_small") or key(w, "scount")
  local cap = small and SMALL_CAP or SAMPLE_CAP
  -- Cap first: past it, no per-host key is created (Host is the client's).
  if (sh:get(ck) or 0) >= cap then
    if small then small_full = true end
    return
  end
  if small then small_tried[pk] = true end
  local h = sanitize(host, HOST_MAX)
  -- One line per outcome and host; a small one per outcome and path instead,
  -- since its question is which location (every challenge solve is a small
  -- POST to /__cfm_verify on its own host, and would fill the cap).
  local dk = small and key(w, "s", f.o, "s", path) or key(w, "s", f.o, "b", h)
  if not sh:add(dk, 1, KEY_TTL) then return end
  local n = shd.incr(sh, ck, 1, KEY_TTL)
  if not n or n > cap then
    if small then small_full = true end
    return
  end
  ngx.log(ngx.WARN, "[cfm_body_facts] kind=sample o=", f.o,
          " host=", h, " port=", sanitize(port, 8), " m=", sanitize(method, 10),
          " uri=", path, " ct=", f.ct or "-",
          " cl=", f.cl and string.format("%d", f.cl) or "-",
          " len=", f.len and string.format("%d", f.len) or "-",
          " seen=", f.seen and string.format("%d", f.seen) or "-",
          " spool=", f.spool and "1" or "0", " burnin=", f.burnin and "1" or "0",
          " waf_us=", waf_us and string.format("%d", waf_us) or "-",
          " st=", sanitize(status or "-", 4))
end

-- ── per-worker accumulation ─────────────────────────────────────────────────
-- counts[key] = n and maxes[key] = us, added to the shared dict by flush().

local counts, maxes = {}, {}

local function count(k, n) counts[k] = (counts[k] or 0) + n end

local function flush(sh)
  local c, m = counts, maxes
  counts, maxes = {}, {}
  for k, n in pairs(c) do shd.incr(sh, k, n, KEY_TTL) end
  for k, us in pairs(m) do
    local cur = sh:get(k)
    if not cur or us > cur then sh:set(k, us, KEY_TTL) end
  end
end

-- Each window is written once, by the first worker whose tick sees it closed
-- for GRACE seconds; the one before it too, in case no tick ran in between.
local function emit(sh, now)
  local closed = win_of(now - GRACE) - 1
  for w = closed - 1, closed do
    if sh:add(key(w, "emitted"), 1, KEY_TTL) then
      local bodies, timing = _M.summary(function(k) return sh:get(k) end, w)
      if bodies then
        ngx.log(ngx.WARN, bodies)
        ngx.log(ngx.WARN, timing)
      end
    end
  end
end

-- The timer's work: flush this worker's counts, then write the closed
-- windows. On a premature tick (the worker is exiting) flush only.
function _M.tick(premature)
  local sh = dict()
  if not sh then return end
  flush(sh)
  if not premature then emit(sh, ngx.now()) end
end

local timer_ok = false
ensure_timer = function()
  if timer_ok then return end
  local t = ngx.timer
  if not (t and t.every) then return end
  local ok = t.every(TICK, function(premature)
    local okt, err = pcall(_M.tick, premature)
    if not okt then ngx.log(ngx.ERR, "[cfm_body_facts] tick failed: ", tostring(err)) end
  end)
  if ok then timer_ok = true end
end

-- ── access phase (cfm.lua) ──────────────────────────────────────────────────

-- The WAF's body decision for this request, before check() runs. `o` is the
-- outcome (see the header). `cl` is the Content-Length header as a number
-- (nil when absent); `len` the body length the edge read (nil when unread),
-- `seen` the bytes the rules get. Returns the facts table, which cfm.lua keeps
-- in ngx.ctx.cfm_bf for after_check; nil when the request carries no body.
function _M.body_decision(o, method, ct, cl, len, seen, spool, burnin)
  local hb = _M.has_body(method, cl)
  if not hb and not (len and len > 0) then return nil end
  local size = len
  if size == nil then size = cl end
  local f = {
    o = o, sz = _M.size_bucket(size), ct = media_type(ct),
    cl = tonumber(cl), len = len, seen = seen,
    spool = spool and true or false, burnin = burnin and true or false,
  }
  return f
end

-- After waf.check() (or in place of it, for wafoff): count the outcome and the
-- time, and write a sample line when the body is one worth naming. `f` may be
-- nil (a request without a body still has a check() time).
function _M.after_check(f, waf_us, host, uri, method, port)
  ensure_timer()
  local w = win_of(ngx.now())
  if f then
    count(key(w, "o", f.o, f.sz), 1)
    if f.spool  then count(key(w, "spool"), 1) end
    if f.burnin then count(key(w, "burnin"), 1) end
  end
  if waf_us then
    local cls = "nb"
    if f and (f.o == "full") then cls = "sm" elseif f and f.o == "cut" then cls = "cut" end
    local us = math.floor(waf_us + 0.5)
    count(key(w, "t", cls, _M.us_bucket(waf_us)), 1)
    count(key(w, "tsum", cls), us)
    local mk = key(w, "tmax", cls)
    if not maxes[mk] or us > maxes[mk] then maxes[mk] = us end
  end
  if f then
    local sh = dict()
    if sh then maybe_sample(sh, w, f, host, uri, method, port, waf_us) end
  end
end

-- ── summary ─────────────────────────────────────────────────────────────────

local function list(get, prefix_fn, names)
  local parts = {}
  for _, n in ipairs(names) do
    local v = get(prefix_fn(n))
    if v and v > 0 then parts[#parts + 1] = n .. ":" .. string.format("%d", v) end
  end
  return table.concat(parts, ",")
end

-- The two summary lines of window w, built from get(key) (nil = 0). Returns
-- nil when the window counted nothing at all.
function _M.summary(get, w)
  local any = false
  local b = { "[cfm_body_facts] kind=bodies v=2 window=" .. WINDOW .. " start=" .. (w * WINDOW) }
  local cand = get(key(w, "cand")) or 0
  b[#b + 1] = "cand=" .. string.format("%d", cand)
  if cand > 0 then any = true end
  for _, o in ipairs(OUTCOMES) do
    local s = list(get, function(sz) return key(w, "o", o, sz) end, SIZE_NAMES)
    if s ~= "" then b[#b + 1] = o .. "=" .. s; any = true end
  end
  for _, k in ipairs({ "spool", "burnin" }) do
    local v = get(key(w, k))
    if v and v > 0 then b[#b + 1] = k .. "=" .. string.format("%d", v) end
  end
  local t = { "[cfm_body_facts] kind=timing v=2 window=" .. WINDOW .. " start=" .. (w * WINDOW)
              .. " clock=" .. (now_us and "mono" or "none") }
  for _, cls in ipairs(TIMING_CLASSES) do
    local hist = list(get, function(bk) return key(w, "t", cls, bk) end, US_NAMES)
    if hist ~= "" then
      any = true
      local n = 0
      for _, bk in ipairs(US_NAMES) do n = n + (get(key(w, "t", cls, bk)) or 0) end
      t[#t + 1] = cls .. "=n:" .. string.format("%d", n)
                  .. ",sum_us:" .. string.format("%d", get(key(w, "tsum", cls)) or 0)
                  .. ",max_us:" .. string.format("%d", get(key(w, "tmax", cls)) or 0)
                  .. "," .. hist
    end
  end
  if not any then return nil end
  return table.concat(b, " "), table.concat(t, " ")
end

-- ── log phase (log-cfm.lua) ─────────────────────────────────────────────────

-- Why a body never reached the WAF's body decision, from what the log phase
-- can still see:
--   ran           ngx.ctx.cfm_bf_ran: "web" (cfm.lua ran, set before Step 0),
--                 "panel" (cfm_panel.lua ran), nil (neither ran, or an
--                 internal redirect reset ngx.ctx; the micro-cache ngx.exec
--                 is GET / HEAD only, so it never carries a body)
--   bypass        $cfm_bypass_ip: "1" crawler, "2" CDN (cfm.lua Step 0; a
--                 crawler held by a vhost lockdown skips the WAF too). Asked
--                 only where cfm.lua ran: a bypass-listed client posting to a
--                 location without it is nolua, like any other client
--   upstream_addr $upstream_addr: empty when no upstream was contacted
--   pass          $cfm_pass, read only where cfm.lua ran (its servers declare
--                 it, `set $cfm_pass ""`): "" on the edge's own answers, the
--                 origin when cfm.lua sent the request there. An origin-bound
--                 upload the client dropped mid-body has no upstream either
--                 (nginx connects after reading it) and logs 400 on HTTP/1.1,
--                 499 on HTTP/2: the status cannot tell it from an edge
--                 answer, $cfm_pass can.
-- Not told apart: nginx's own limit_req / limit_conn reject before the access
-- phase (nolua), and an internal redirect after cfm.lua (an error_page, the
-- micro-cache ngx.exec) loses ngx.ctx, so a body the WAF already counted is
-- counted again as nolua.
-- The panel ports read no body by design (cpsrvd authenticates; cfm_panel.lua
-- runs a header / URI WAF only); their challenge locations and the rsync /
-- dsync transfer tunnel run neither handler and count as nolua (/acctxfer,
-- /cgi/transfer and the rest inherit cfm_panel.lua: panel).
-- A fail_open request_failure before Step 2 sends the request to the origin,
-- so it counts as exempt. The panel is told by the ctx mark,
-- never by $cfm_panel_origin: a `set` variable read in a server that never
-- sets it logs "using uninitialized variable" (uninitialized_variable_warn
-- is on).
function _M.nowaf_reason(ran, bypass, upstream_addr, pass)
  if ran == "panel" then return "nowaf_panel" end
  if ran ~= "web" then return "nowaf_nolua" end
  if bypass == "1" or bypass == "2" then return "nowaf_bypass" end
  if (upstream_addr == nil or upstream_addr == "" or upstream_addr == "-")
     and (pass == nil or pass == "") then
    return "nowaf_answered"
  end
  return "nowaf_exempt"
end

-- Every request: starts this worker's timer, and counts a body as a
-- candidate, and under its nowaf_<why> outcome when cfm.lua never reached the
-- WAF's body decision for it.
function _M.on_log()
  ensure_timer()
  local var = ngx.var
  local method = var.request_method
  local hb, cl = _M.has_body(method, var.http_content_length)
  if not hb then return end
  local w = win_of(ngx.now())
  count(key(w, "cand"), 1)
  local ctx = ngx.ctx
  if not ctx.cfm_bf_seen then
    local ran = ctx.cfm_bf_ran
    local o = _M.nowaf_reason(ran, var.cfm_bypass_ip, var.upstream_addr,
                              ran == "web" and var.cfm_pass or nil)
    local f = { o = o, sz = _M.size_bucket(cl), ct = media_type(var.http_content_type), cl = cl }
    count(key(w, "o", o, f.sz), 1)
    local sh = dict()
    if sh then maybe_sample(sh, w, f, var.host, var.uri, method, var.server_port, nil, var.status) end
  end
end

_M._key = key
_M._win_of = win_of
_M.GRACE = GRACE

return _M
