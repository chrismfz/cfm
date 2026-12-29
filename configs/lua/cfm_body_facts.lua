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
--     were read only because the location buffers them (`burnin`);
--   * per request that ran waf.check(): its time in microseconds, as a
--     histogram per body class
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
-- unread. Two log-only passes over a cut body add their own lines:
-- kind=prof (where its check() spends its time, per detector function),
-- kind=markers (attack markers past the window, a shadow scan of the body)
-- and kind=parts (what the body is made of: multipart parts, urlencoded
-- fields).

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
local prof_names_for_summary -- defined with the per-function timing below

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
      local get = function(k) return sh:get(k) end
      if (get(key(w, "pn")) or 0) > 0 then
        local prof = _M.prof_summary(get, w, prof_names_for_summary())
        if prof then ngx.log(ngx.WARN, prof) end
      end
      local mk = _M.marker_summary(get, w)
      if mk then ngx.log(ngx.WARN, mk) end
      local pt = _M.parts_summary(get, w)
      if pt then ngx.log(ngx.WARN, pt) end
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

-- ── per-function time of a cut body's check ────────────────────────────────
-- Where check() spends its time on a body past 32 KB (the "cut" class): while
-- such a request's check runs, every function of cfm_waf_detectors and
-- cfm_waf_util is swapped for a timed wrapper (prof_begin), and swapped back
-- after it (prof_end; on_log too, for a check that raised). No rule code
-- changes and no other request pays anything: the wrappers are in place only
-- for the duration of one cut body's check. cfm_waf reads det.<fn> at each
-- call, so every detector reaches its wrapper. Not every util function does:
-- cfm_waf binds lower, cap, normalize and two upload checks as locals at load, so their time (and
-- util's inside a detector, which det.init binds the same way) is not named:
-- cfm_waf's goes to "rest", a detector's to the detector.
--
-- Only the OUTERMOST wrapped call is timed: a detector calling another through
-- the module table counts once, under the one cfm_waf called (inclusive time).
-- The time in no wrapped function (cfm_waf's own inline rules and body
-- normalisation) is "rest". A call that raised is not counted, and the calls
-- after it in the same pass are not either (no pcall per call: the error
-- keeps its traceback, though its top frame then reads as the wrapper's
-- "fn" with the detector's file:line); cfm_waf calls no det / util function
-- under pcall, so a raise there ends the check anyway. The wrappers
-- add a clock read per outermost call (vDSO, well under a microsecond), so
-- a profiled check reads a little slower than it is.
--
-- Written per window as one "kind=prof" line (the PROF_TOP functions with the
-- most time over every profiled body, us:calls each) and up to PROF_REQ_CAP
-- "kind=prof_req" lines (one body each, its PROF_REQ_TOP functions).
local PROF_TOP     = 15
local PROF_REQ_TOP = 6
local PROF_REQ_CAP = 10
local PROF_MODS    = { { "det", "cfm_waf_detectors" }, { "util", "cfm_waf_util" } }

local prof_slots  -- { {tbl, key, orig, wrapper}, ... }, built once per worker
local prof_names  -- the wrapped names, sorted (the summary reads them back)
local prof_on     = false -- wrappers installed
local prof_cur    -- { us = {}, calls = {} } of the request being profiled
local prof_co     -- its coroutine: a yield elsewhere never counts into it
local prof_depth  = 0

local function prof_done(name, t0, ...)
  local cur, t1 = prof_cur, now_us()
  if cur and t0 and t1 then
    cur.us[name] = (cur.us[name] or 0) + (t1 - t0)
    cur.calls[name] = (cur.calls[name] or 0) + 1
  end
  prof_depth = 0
  return ...
end

local function prof_wrapper(name, fn)
  return function(...)
    if prof_depth ~= 0 or prof_cur == nil or coroutine.running() ~= prof_co then
      return fn(...)
    end
    prof_depth = 1
    local t0 = now_us()
    return prof_done(name, t0, fn(...))
  end
end

-- The modules' functions, read from package.loaded (cfm_waf has required
-- them by the time a check runs). load_missing lets the summary's timer
-- require them in a worker that never ran the WAF.
local function prof_list(load_missing)
  local slots, names = {}, {}
  for _, m in ipairs(PROF_MODS) do
    local t = package.loaded[m[2]]
    if t == nil and load_missing then
      local ok, mod = pcall(require, m[2])
      if ok then t = mod end
    end
    if type(t) == "table" then
      for k, fn in pairs(t) do
        if type(k) == "string" and type(fn) == "function" then
          local name = m[1] .. "." .. k
          slots[#slots + 1] = { t, k, fn, prof_wrapper(name, fn) }
          names[#names + 1] = name
        end
      end
    end
  end
  table.sort(names)
  return slots, names
end

local function prof_uninstall()
  if not prof_on then return end
  for _, s in ipairs(prof_slots) do
    if s[1][s[2]] == s[4] then s[1][s[2]] = s[3] end
  end
  prof_on = false
end

-- Before waf.check(): start timing when f is a cut body. Returns the profile
-- to hand to prof_end, nil when this body is not profiled.
function _M.prof_begin(f)
  if not (f and f.o == "cut" and now_us) then return nil end
  if not prof_slots then
    local slots, names = prof_list(false)
    if #slots == 0 then return nil end
    prof_slots, prof_names = slots, names
  end
  if not prof_on then
    for _, s in ipairs(prof_slots) do
      if s[1][s[2]] == s[3] then s[1][s[2]] = s[4] end
    end
    prof_on = true
  end
  prof_cur = { us = {}, calls = {} }
  prof_co = coroutine.running()
  prof_depth = 0
  return prof_cur
end

-- After the check: stop timing and put the functions back.
function _M.prof_end()
  prof_cur, prof_co, prof_depth = nil, nil, 0
  prof_uninstall()
end

-- Per-request line, capped per node and window through the shared dict.
local function prof_req_line(sh, w, p, waf_us, rest, host, uri, f)
  local ck = key(w, "pcount")
  if (sh:get(ck) or 0) >= PROF_REQ_CAP then return end
  local n = shd.incr(sh, ck, 1, KEY_TTL)
  if not n or n > PROF_REQ_CAP then return end
  local order = {}
  for name in pairs(p.us) do order[#order + 1] = name end
  table.sort(order, function(a, b) return p.us[a] > p.us[b] end)
  local top = {}
  for i = 1, math.min(PROF_REQ_TOP, #order) do
    local name = order[i]
    top[#top + 1] = name .. ":" .. string.format("%d", p.us[name]) .. ":" .. string.format("%d", p.calls[name])
  end
  ngx.log(ngx.WARN, "[cfm_body_facts] kind=prof_req host=", sanitize(host, HOST_MAX),
          " uri=", sanitize(uri, URI_MAX), " ct=", f.ct or "-",
          " len=", f.len and string.format("%d", f.len) or "-",
          " waf_us=", string.format("%d", waf_us), " rest_us=", string.format("%d", rest),
          " top=", #top > 0 and table.concat(top, ",") or "-")
end

-- The profile into this worker's counts (and its line), from after_check.
local function prof_count(sh, w, p, waf_us, host, uri, f)
  local sum = 0
  for name, us in pairs(p.us) do
    local u = math.floor(us + 0.5)
    sum = sum + u
    count(key(w, "pu", name), u)
    count(key(w, "pc", name), p.calls[name] or 0)
  end
  local tot = math.floor(waf_us + 0.5)
  local rest = tot - sum
  if rest < 0 then rest = 0 end
  count(key(w, "pn"), 1)
  count(key(w, "ptot"), tot)
  count(key(w, "prest"), rest)
  if sh then prof_req_line(sh, w, p, tot, rest, host, uri, f) end
end

-- The window's "kind=prof" line from get(key) and the wrapped names, nil when
-- no body was profiled.
function _M.prof_summary(get, w, names)
  local n = get(key(w, "pn")) or 0
  if n <= 0 then return nil end
  local rows = {}
  for _, name in ipairs(names or {}) do
    local us = get(key(w, "pu", name))
    if us and us > 0 then rows[#rows + 1] = { name, us, get(key(w, "pc", name)) or 0 } end
  end
  table.sort(rows, function(a, b) return a[2] > b[2] end)
  local top = {}
  for i = 1, math.min(PROF_TOP, #rows) do
    top[#top + 1] = rows[i][1] .. ":" .. string.format("%d", rows[i][2]) .. ":" .. string.format("%d", rows[i][3])
  end
  return "[cfm_body_facts] kind=prof v=1 window=" .. WINDOW .. " start=" .. (w * WINDOW)
      .. " n=" .. string.format("%d", n)
      .. " total_us=" .. string.format("%d", get(key(w, "ptot")) or 0)
      .. " rest_us=" .. string.format("%d", get(key(w, "prest")) or 0)
      .. " top=" .. (#top > 0 and table.concat(top, ",") or "-")
end

prof_names_for_summary = function()
  if prof_names then return prof_names end
  local _, names = prof_list(true)
  if #names > 0 then prof_names = names end
  return names
end

-- ── markers past the window (shadow) ───────────────────────────────────────
-- Does a body past 32 KB carry an attack marker where the rules never look?
-- Padding puts a payload past waf_body_max_len (wp2shell 2026-11-15:
-- 2.7-3.1 MB; SessionReaper's session decoder skips any padding before
-- `_|O:`), and today only per-CVE size rules (OVERSIZE) answer it. Before
-- anything acts on a marker past the window, this measures, LOG ONLY, on
-- every cut body: one linear pass with plain string.find over the lowercased
-- body (its first MARK_MAX bytes, from memory or nginx's temp file) for a
-- short list of high-signal markers, each in the forms PHP and the apps read
-- (raw, %-encoded, JSON \u-escaped), recording for each marker whether it
-- sits in the first waf_body_max_len bytes ("head", what the rules see) and
-- the offset of its first occurrence that does not ("past"; one straddling
-- the boundary counts as past). Plus what the pass costs. Nothing decides on
-- it: the facts go to kind=markers / kind=marker_req lines only (kind=parts
-- also places the past ones in their part or field). A head hit
-- is what a later speed gate would need; a past hit is the padding question.
-- Off with body_markers = false in cfm_waf_config.lua.

local MARK_MAX     = 1024 * 1024  -- bytes scanned per body (waf_body_read_max_cl's default)
local MARK_REQ_CAP = 20           -- marker_req lines per node per window
local MARK_FN_MAX  = 256          -- multipart filename= occurrences looked at per body
local MARK_VERIFY_MAX = 4096      -- unverified needle hits per verified marker per body (~40 ns each)
local MARK_FN_NAME_MAX = 255      -- bytes of a filename value looked at (its end: basename, extension)
local MARK_BUDGET_US  = 30000     -- the needle loop stops after the marker that crossed this

-- { name, needle [, verify = pattern] }: needles are lowercase (the body is
-- lowercased first) and found plain; a `verify` pattern, anchored at the
-- needle's start, must also match there (an unanchored pattern scan of 1 MB
-- costs ~3 ms, a plain find of a needle whose first byte is rare ~10 us).
-- `word`: no base64 character ([A-Za-z0-9+/_-]) on either side (2026-12-29:
-- `b374k` alone stands by chance in a few MB of base64, and one is enough for
-- rule 418). cfm-edge's scanner does the same on what PHP decodes (cfm_body,
-- WS_B374K_V); this one reads the raw body, so an escape or a `+` that means a
-- space hides the word here, as an escape hides any needle.
local MARKERS = {
  { "php_tag",       "<?php" },
  { "php_echo",      "<?=" },
  { "php_tag_pct",   "%3c%3fphp" },
  { "php_echo_pct",  "%3c%3f%3d" },
  { "php_tag_json",  "\\u003c?php" },
  { "php_tag_json2", "\\u003c\\u003fphp" },
  { "eval",          "eval(" },
  { "assert",        "assert(" },
  { "b64_decode",    "base64_decode" },
  { "gzinflate",     "gzinflate" },
  { "str_rot13",     "str_rot13" },
  { "create_func",   "create_function" },
  { "shell_exec",    "shell_exec" },
  { "passthru",      "passthru(" },
  { "system",        "system(" },
  { "proc_open",     "proc_open" },
  { "fput_contents", "file_put_contents" },
  { "move_upload",   "move_uploaded_file" },
  { "php_obj",       "o:", verify = '^o:%d+:"' },
  { "php_cobj",      "c:", verify = '^c:%d+:"' },
  { "sess_obj",      "_|o:" },
  { "jndi",          "${jndi" },
  { "jndi_pct",      "%24%7bjndi" },
  { "gopher",        "gopher://" },
  { "phar",          "phar://" },
  { "php_wrapper",   "php://" },
  { "expect",        "expect://" },
  { "union_select",  "union select" },
  { "union_sel_enc", "union+select" },
  { "union_sel_pct", "union%20select" },
  { "union_all",     "union all select" },
  { "info_schema",   "information_schema" },
  { "ws_b374k",      "b374k", word = true },
  { "ws_c99",        "c99shell" },
  { "ws_r57",        "r57shell" },
  { "ws_indoxploit", "indoxploit" },
  { "ws_0byt3m1n1",  "0byt3m1n1" },
  { "ws_weevely",    "weevely" },
}
-- The names in summary order: the needles, then the multipart filename facts.
local MARK_NAMES = {}
for i = 1, #MARKERS do MARK_NAMES[i] = MARKERS[i][1] end
MARK_NAMES[#MARK_NAMES + 1] = "fn_php"
MARK_NAMES[#MARK_NAMES + 1] = "fn_sess"
_M.MARK_NAMES = MARK_NAMES
_M.MARK_MAX = MARK_MAX
_M.MARK_FN_MAX = MARK_FN_MAX
_M.MARK_VERIFY_MAX = MARK_VERIFY_MAX
function _M._set_mark_budget_us(us) MARK_BUDGET_US = us end -- tests only

-- A PHP-executable extension as Apache / php-fpm handlers map them.
local PHP_EXT = { php = true, php3 = true, php4 = true, php5 = true, php7 = true,
                  php8 = true, phtml = true, phar = true, pht = true, phps = true }

-- Record a marker found at [s, e] (1-based) against the window of `win` bytes.
local function mark_at(r, name, s, e, win)
  if e <= win then
    r.head[name] = true
  elseif not r.past[name] then
    r.past[name] = s - 1 -- 0-based offset, for the line
  end
end

local B64 = "[%w+/_%-]"

-- The next occurrence of marker m at or after `from`: start, end. A
-- verified marker (or a `word`) gives up after MARK_VERIFY_MAX needle hits that failed
-- verification in this body (r.vtries; a body of `o:o:o:…` would otherwise
-- cost a pattern call per two bytes) and marks r.cap_v.
local function next_hit(r, lb, m, from)
  local needle, verify, word = m[2], m.verify, m.word
  while true do
    local s, e = string.find(lb, needle, from, true)
    if not s or not (verify or word) then return s, e end
    if word then
      if not (s > 1 and string.find(string.sub(lb, s - 1, s - 1), B64))
         and not string.find(string.sub(lb, e + 1, e + 1), B64) then
        return s, e
      end
    else
      local vs, ve = string.find(lb, verify, s)
      if vs then return vs, ve end
    end
    local n = (r.vtries[m[1]] or 0) + 1
    r.vtries[m[1]] = n
    if n >= MARK_VERIFY_MAX then r.cap_v = true; return nil end
    from = s + 1
  end
end

-- One marker: its first occurrence, and when that one ends inside the
-- window, the first one that does not (searched from the first start whose
-- match could end past the window; a verified match is longer than its
-- needle, so it is searched from the needle's start instead). Each a
-- linear scan.
local function scan_needle(r, lb, m, win)
  local s, e = next_hit(r, lb, m, 1)
  if not s then return end
  mark_at(r, m[1], s, e, win)
  if e <= win and #lb > win then
    local from = m.verify and (s + 1) or (win - #m[2] + 2)
    if from < s + 1 then from = s + 1 end
    while true do
      local s2, e2 = next_hit(r, lb, m, from)
      if not s2 then return end
      if e2 > win then mark_at(r, m[1], s2, e2, win); return end
      from = s2 + 1
    end
  end
end

-- The basename of a filename value (after the last / or \), trimmed of
-- whitespace, from at most its last MARK_FN_NAME_MAX bytes. Byte loops only:
-- an unanchored pattern such as ([^/]*)$ is quadratic on a long value
-- ending in a separator, and this runs on the client's bytes.
local function fn_base(lb, vs, q)
  local from = q - MARK_FN_NAME_MAX
  if from < vs then from = vs end
  local i = q - 1
  while i >= from do
    local b = string.byte(lb, i)
    if b == 47 or b == 92 then break end -- / \
    i = i - 1
  end
  local a, z = i + 1, q - 1
  while a <= z and string.find(" \t\r\n", string.sub(lb, a, a), 1, true) do a = a + 1 end
  while z >= a and string.find(" \t\r\n", string.sub(lb, z, z), 1, true) do z = z - 1 end
  return string.sub(lb, a, z)
end

-- multipart: the stored names of the file parts (filename="…", '…' or
-- bare up to ; or whitespace), close to how PHP's rfc1867 parser reads
-- the parameter (an escaped quote inside a quoted value is not undone),
-- and the basename PHP keeps. Past MARK_FN_MAX occurrences (decoys in the
-- head would hide a part past the window) the rest is not looked at, and
-- r.cap_fn says so.
local function scan_filenames(r, lb, win)
  local from, seen = 1, 0
  while true do
    local s, e = string.find(lb, "filename=", from, true)
    if not s then return end
    if seen >= MARK_FN_MAX then r.cap_fn = true; return end
    seen = seen + 1
    -- PHP skips blanks after the `=` (filename= "x.php")
    local p = e + 1
    while true do
      local b = string.byte(lb, p)
      if b ~= 32 and b ~= 9 then break end
      p = p + 1
    end
    local c = string.sub(lb, p, p)
    local vs, q, last
    if c == '"' or c == "'" then
      -- A quoted value ends at its quote or at the line end, never past it:
      -- an unclosed quote in one part must not swallow the next part's
      -- header (it hid a shell.php past the window from a decoy in the head).
      vs = p + 1
      q = string.find(lb, c == '"' and '["\r\n]' or "['\r\n]", vs)
      if not q then q = #lb + 1 end
      last = q
    else
      vs = p
      q = string.find(lb, "[;%s]", vs) or (#lb + 1)
      last = q - 1
    end
    local base = fn_base(lb, vs, q)
    local ext = base:match("%.([%w]+)$")
    if ext and PHP_EXT[ext] then mark_at(r, "fn_php", s, last, win) end
    if base:sub(1, 5) == "sess_" then mark_at(r, "fn_sess", s, last, win) end
    from = q + 1
  end
end

-- ── what a cut body carries: multipart parts, urlencoded fields ────────────
-- Step 1b of the body scanner (docs/ROADMAP.md §9f): before a parser decides
-- what to scan and what to hand to ClamAV, this measures, LOG ONLY, what the
-- cut bodies are made of. Inside the marker scan's bytes (the same first
-- MARK_MAX, lowercased), for a multipart body: each part's kind (a file part
-- has filename=), field name, file extension, declared Content-Type, the
-- class of its first bytes (MAGIC_NAMES: zip, jpeg, php, text, bin, …), its
-- size, whether the declared type or extension names a binary class its bytes
-- are not ("mm"), and which past-window markers fall inside it. For an
-- urlencoded body: the field count, the largest fields (name, size) and the
-- field holding each past-window marker. Written as one capped
-- "kind=parts_req" line per body and a "kind=parts" window line. Read the way
-- a measurement may (the boundary from the header, else the body's first
-- line; CRLF or LF line ends), not the way PHP decides: nothing acts on it.

local PART_MAX      = 64     -- multipart parts looked at per body
local PART_HDR_MAX  = 4096   -- bytes of one part's header block
local PART_HDR_LINES = 16    -- header lines of one part
local PART_LOG_MAX  = 16     -- parts written on one parts_req line
local LINE_MAX      = 1800   -- bytes of a parts_req message: nginx cuts an error-log
                             -- line at 2048, its own prefix included (~100 bytes)
local PART_MK_MAX   = 6      -- markers named per part on the line
local UE_FIELD_MAX  = 4096   -- urlencoded fields looked at per body
local UE_TOP        = 3      -- largest fields named on the line
local PARTS_REQ_CAP = 20     -- parts_req lines per node per window
local MAGIC_LEN     = 512    -- bytes of a part looked at for its class
_M.PART_MAX = PART_MAX
_M.UE_FIELD_MAX = UE_FIELD_MAX

-- { prefix (lowercased: the body is), class }; first match wins.
local MAGIC = {
  { "pk\3\4", "zip" }, { "pk\5\6", "zip" }, { "pk\7\8", "zip" },
  { "\31\139", "gzip" }, { "bzh", "bzip2" }, { "\253" .. "7zxz\0", "xz" },
  { "rar!\26\7", "rar" }, { "7z\188\175\39\28", "7z" },
  { "%pdf-", "pdf" }, { "\208\207\17\224\161\177\26\225", "ole" }, { "{\\rtf", "rtf" },
  { "\255\216\255", "jpeg" }, { "\137png\r\n\26\n", "png" },
  { "gif87a", "gif" }, { "gif89a", "gif" },
  { "ii*\0", "tiff" }, { "mm\0*", "tiff" }, { "\0\0\1\0", "ico" },
  { "\26e\223\163", "mkv" }, { "id3", "mp3" }, { "oggs", "ogg" }, { "flac", "flac" },
  { "\127elf", "elf" },
  { "<?php", "php" }, { "<?=", "php" },
  { "<?xml", "xml" }, { "<svg", "svg" }, { "<!doctype", "html" }, { "<html", "html" },
}
-- Every class a part can be given, in summary order.
local MAGIC_NAMES = { "zip", "gzip", "bzip2", "xz", "rar", "7z", "pdf", "ole", "rtf",
  "jpeg", "png", "gif", "webp", "tiff", "ico", "heif_mp4", "riff", "mkv", "mp3", "ogg",
  "flac", "elf", "exe", "php", "xml", "svg", "html", "ps", "uu", "text", "bin", "empty" }
_M.MAGIC_NAMES = MAGIC_NAMES

-- The class of a part from its first bytes `s` (lowercased).
function _M.magic_class(s)
  if s == nil or s == "" then return "empty" end
  -- an ISO-BMFF box (mp4, heic, avif) first: its size field may be 00 00 01 00
  if string.sub(s, 5, 8) == "ftyp" then return "heif_mp4" end
  for i = 1, #MAGIC do
    local p = MAGIC[i][1]
    if string.sub(s, 1, #p) == p then return MAGIC[i][2] end
  end
  if string.sub(s, 1, 4) == "riff" then
    return string.sub(s, 9, 12) == "webp" and "webp" or "riff"
  end
  local ctrl = string.find(s, "[%z\1-\8\14-\26\28-\31]")
  if string.sub(s, 1, 2) == "mz" and ctrl then return "exe" end
  if ctrl then return "bin" end
  -- text in ASCII85 (PostScript) or uuencoded: "<?=" stands there by chance
  if string.sub(s, 1, 4) == "%!ps" then return "ps" end
  if string.find(s, "^begin [0-7][0-7][0-7][0-7]? ") then return "uu" end
  return "text"
end

-- A binary class a declared type or an extension promises; nil when it
-- promises none we check (text, json, an unknown name).
local CLASS_GROUP = {
  zip = "archive", gzip = "archive", bzip2 = "archive", xz = "archive", rar = "archive",
  ["7z"] = "archive", pdf = "pdf", jpeg = "image", png = "image", gif = "image",
  webp = "image", tiff = "image", ico = "image", heif_mp4 = "media", riff = "media",
  mkv = "media", mp3 = "media", ogg = "media", flac = "media",
}
local EXT_GROUP = {
  zip = "archive", gz = "archive", tgz = "archive", bz2 = "archive", xz = "archive",
  rar = "archive", ["7z"] = "archive", pdf = "pdf",
  jpg = "image", jpeg = "image", jpe = "image", png = "image", gif = "image", webp = "image",
  tif = "image", tiff = "image", ico = "image", heic = "media", heif = "media", avif = "media",
  mp4 = "media", m4a = "media", mov = "media", ["3gp"] = "media", webm = "media",
  mkv = "media", mp3 = "media", ogg = "media", wav = "media", flac = "media", avi = "media",
}
local ENCODED_EXT = {
  ps = { eps = true, epsf = true, epsi = true, ps = true, ai = true },
  uu = { uu = true, uue = true },
}
local function ct_group(ct)
  if not ct then return nil end
  if ct == "image/svg+xml" or ct == "image/bmp" or ct == "image/x-ms-bmp" then return nil end
  if ct == "image/heic" or ct == "image/heif" or ct == "image/avif" then return "media" end
  if string.sub(ct, 1, 6) == "image/" then return "image" end
  if string.sub(ct, 1, 6) == "video/" or string.sub(ct, 1, 6) == "audio/" then return "media" end
  if ct == "application/pdf" then return "pdf" end
  if ct == "application/zip" or ct == "application/x-zip-compressed" or ct == "application/gzip"
     or ct == "application/x-gzip" or ct == "application/x-rar-compressed"
     or ct == "application/x-7z-compressed" then return "archive" end
  return nil
end
_M._ct_group = ct_group

-- A value safe for one token of the line: no separator of the line's own.
local function tok(s, max)
  s = tostring(s or "")
  if s == "" then return "-" end
  if #s > max then s = string.sub(s, 1, max) end
  return (string.gsub(s, "[^%w%._%-%[%]/+]", "_"))
end

-- The boundary of a multipart Content-Type header, lowercased (the body is),
-- nil when it has none.
function _M.boundary_of(ct)
  ct = ";" .. tostring(ct or ""):lower()
  local b = ct:match('[;%s]boundary%s*=%s*"([^"]+)"') or ct:match("[;%s]boundary%s*=%s*([^;%s,\"]+)")
  if b and #b > 200 then b = string.sub(b, 1, 200) end
  return b
end

-- The 1-based position of each past-window marker, for the part / field scans.
local function past_positions(r)
  local list = {}
  for name, off in pairs(r.past) do
    if string.sub(name, 1, 3) ~= "fn_" then list[#list + 1] = { name, off + 1 } end
  end
  table.sort(list, function(a, b) return a[2] < b[2] end)
  return list
end

-- The basename of a filename value: after its last / or \ (a byte loop).
local function base_name(v)
  local i = #v
  while i > 0 do
    local b = string.byte(v, i)
    if b == 47 or b == 92 then break end
    i = i - 1
  end
  return string.sub(v, i + 1)
end

-- One part's header block, lines [hs, …): name, file, ext, ct and where its
-- content starts; nil content start when the block is not closed within
-- PART_HDR_LINES lines / PART_HDR_MAX bytes.
local function part_header(lb, hs)
  local p = { file = false }
  local pos = hs
  for _ = 1, PART_HDR_LINES + 1 do
    local eol = string.find(lb, "\n", pos, true)
    if not eol or eol - hs > PART_HDR_MAX then return p, nil end
    local line = string.sub(lb, pos, eol - 1)
    if string.sub(line, -1) == "\r" then line = string.sub(line, 1, -2) end
    if line == "" then return p, eol + 1 end
    if string.sub(line, 1, 20) == "content-disposition:" then
      p.name = line:match('[;%s]name%s*=%s*"([^"]*)"') or line:match("[;%s]name%s*=%s*'([^']*)'")
               or line:match("[;%s]name%s*=%s*([^;%s]+)")
      if string.find(line, "[;%s]filename%*?%s*=") then
        p.file = true
        local v = line:match('filename%s*=%s*"([^"]*)') or line:match("filename%s*=%s*'([^']*)")
                  or line:match("filename%s*=%s*([^;%s]*)")
        if v then p.ext = base_name(v):match("%.([%w]+)%s*$") end
      end
    elseif string.sub(line, 1, 13) == "content-type:" then
      p.ct = line:match("^content%-type:%s*([^;%s]+)")
    end
    pos = eol + 1
  end
  return p, nil
end

-- multipart: r.mp = { bsrc, closed, cap, parts = { {file, name, ext, ct,
-- mg, size, open, mm, mk} } }.
local function scan_parts(r, lb, bnd)
  local mp = { bsrc = "hdr", parts = {} }
  r.mp = mp
  if not bnd or bnd == "" then
    bnd = string.sub(lb, 1, 2) == "--" and lb:match("^%-%-([^\r\n]+)") or nil
    if bnd and #bnd > 200 then bnd = string.sub(bnd, 1, 200) end
    mp.bsrc = bnd and "body" or "none"
    if not bnd then return end
  end
  local delim = "--" .. bnd
  local pos = string.find(lb, delim, 1, true)
  if not pos then mp.bsrc = mp.bsrc .. "_nodelim"; return end
  while true do
    local after = pos + #delim
    if string.sub(lb, after, after + 1) == "--" then mp.closed = true; return end
    if #mp.parts >= PART_MAX then mp.cap = true; return end
    local eol = string.find(lb, "\n", after, true)
    if not eol then return end
    local p, cs = part_header(lb, eol + 1)
    mp.parts[#mp.parts + 1] = p
    if not cs then p.badhdr = true; p.mg = "-"; p.size = 0; return end
    local nd = string.find(lb, "\n" .. delim, cs, true)
    local ce
    if nd then
      ce = nd - 1
      if ce >= cs and string.byte(lb, ce) == 13 then ce = ce - 1 end
    else
      ce = #lb
      p.open = true
    end
    p.s, p.e = cs, ce
    p.size = ce - cs + 1
    local head = string.sub(lb, cs, math.min(ce, cs + MAGIC_LEN - 1))
    p.mg = _M.magic_class(head)
    -- the first line is the sender's: only a file named as one is "ps" / "uu"
    -- (cfm-edge also asks for no script extension inside the name)
    if ENCODED_EXT[p.mg] and not (p.ext and ENCODED_EXT[p.mg][p.ext]) then p.mg = "text" end
    local want = (p.ext and EXT_GROUP[p.ext]) or ct_group(p.ct)
    if want and p.size > 0 and CLASS_GROUP[p.mg] ~= want then p.mm = true end
    if not nd then return end
    pos = nd + 1
  end
end

-- urlencoded: r.ue = { n, cap, top = { {name, size} }, mk = { {marker, name} } }.
local function scan_fields(r, lb)
  local ue = { n = 0, top = {}, mk = {} }
  r.ue = ue
  local marks = past_positions(r)
  local mi = 1
  local from, len = 1, #lb
  while from <= len do
    if ue.n >= UE_FIELD_MAX then ue.cap = true; return end
    local amp = string.find(lb, "&", from, true) or (len + 1)
    ue.n = ue.n + 1
    -- the field's own "=" only: a find for "=" alone would run to the end of
    -- the body on every field of a body without one (quadratic)
    local eq = string.find(lb, "[=&]", from)
    if eq and string.byte(lb, eq) ~= 61 then eq = nil end
    local name = eq and string.sub(lb, from, math.min(eq - 1, from + 63))
                 or string.sub(lb, from, math.min(amp - 1, from + 63))
    local size = amp - from
    -- the UE_TOP largest, kept sorted (a short list: insertion)
    local t = ue.top
    if #t < UE_TOP or size > t[#t][2] then
      t[#t + 1] = { name, size }
      table.sort(t, function(a, b) return a[2] > b[2] end)
      if #t > UE_TOP then t[#t] = nil end
    end
    while marks[mi] and marks[mi][2] < amp do
      if marks[mi][2] >= from then ue.mk[#ue.mk + 1] = { marks[mi][1], name } end
      mi = mi + 1
    end
    from = amp + 1
  end
end

-- The parts / fields of a scanned body into r (after its marker pass).
function _M.parts_scan(r, lb, mt, bnd)
  local t0 = now_us and now_us()
  if mt == "multipart/form-data" then
    scan_parts(r, lb, bnd)
    -- past-window markers into the part that holds them
    local parts = r.mp.parts
    local j = 1
    for _, m in ipairs(past_positions(r)) do
      while parts[j] and (parts[j].e or 0) < m[2] do j = j + 1 end
      local p = parts[j]
      if p and p.s and m[2] >= p.s then
        p.mk = p.mk or {}
        p.mk[#p.mk + 1] = m[1]
      end
    end
  elseif mt == "application/x-www-form-urlencoded" then
    scan_fields(r, lb)
  else
    return
  end
  local t1 = t0 and now_us()
  r.pus = (t0 and t1) and (t1 - t0) or nil
end

-- The scan of one body: `body` (the whole body, from memory) or `path` (the
-- temp file nginx spooled it to), `win` = waf_body_max_len, `mt` the media
-- type (f.ct), `bnd` a multipart boundary from the header (f.bnd). Returns
-- { head = {name=true}, past = {name=offset}, bytes, trunc, us, and mp / ue
-- (parts_scan) } or nil when nothing could be read.
function _M.marker_scan(body, path, win, mt, bnd)
  local t0 = now_us and now_us()
  local trunc = false
  if not body then
    if not path then return nil end
    local fh = io.open(path, "rb")
    if not fh then return nil end
    body = fh:read(MARK_MAX + 1)
    fh:close()
    if not body then return nil end
  end
  if #body > MARK_MAX then body = string.sub(body, 1, MARK_MAX); trunc = true end
  local lb = string.lower(body)
  local r = { head = {}, past = {}, bytes = #lb, trunc = trunc, vtries = {} }
  -- File part names first, outside the budget (MARK_FN_MAX bounds them):
  -- a big upload is where they matter, and where a loaded node would
  -- otherwise run out of budget before them.
  if mt == "multipart/form-data" then scan_filenames(r, lb, win) end
  for i = 1, #MARKERS do
    scan_needle(r, lb, MARKERS[i], win)
    -- A time budget: a body made of a needle's first byte (`eeee…`) makes
    -- every find compare at every byte. Checked between markers, so it
    -- bounds the scan to the budget plus one marker's pass.
    local t = t0 and i < #MARKERS and now_us()
    if t and t - t0 > MARK_BUDGET_US then r.over = true; break end
  end
  r.vtries = nil
  local t1 = t0 and now_us()
  r.us = (t0 and t1) and (t1 - t0) or nil
  -- What the body is made of, after the markers (it places the past ones);
  -- bounded by PART_MAX / UE_FIELD_MAX / PART_HDR_MAX, one pass.
  -- under its own pcall: a fault here must not cost the marker facts. Not
  -- after the marker loop ran over its budget: a hostile body costs the
  -- parts scan up to ~16 ms more (64 parts of 4 KB headers), so such a body
  -- gets one or the other.
  if not r.over then
    local okp = pcall(_M.parts_scan, r, lb, mt, bnd)
    if not okp then r.mp, r.ue, r.perr = nil, nil, true end
  end
  return r
end

-- cfm.lua, right after reading a cut body: scan it into f.mk.
function _M.markers(f, body, path, win)
  if not (f and f.o == "cut") then return nil end
  local r = _M.marker_scan(body, path, tonumber(win) or 32768, f.ct, f.bnd)
  f.mk = r
  return r
end

-- Per-request line for a body with a marker past the window, capped per node
-- and window through the shared dict.
local function marker_req_line(sh, w, r, host, uri, f)
  local ck = key(w, "mrcount")
  if (sh:get(ck) or 0) >= MARK_REQ_CAP then return end
  local n = shd.incr(sh, ck, 1, KEY_TTL)
  if not n or n > MARK_REQ_CAP then return end
  local past, head = {}, {}
  for _, name in ipairs(MARK_NAMES) do
    if r.past[name] then past[#past + 1] = name .. "@" .. string.format("%d", r.past[name]) end
    if r.head[name] then head[#head + 1] = name end
  end
  ngx.log(ngx.WARN, "[cfm_body_facts] kind=marker_req host=", sanitize(host, HOST_MAX),
          " uri=", sanitize(uri, URI_MAX), " ct=", f.ct or "-",
          " len=", f.len and string.format("%d", f.len) or "-",
          " scanned=", string.format("%d", r.bytes), " trunc=", r.trunc and "1" or "0",
          " cap_v=", r.cap_v and "1" or "0", " cap_fn=", r.cap_fn and "1" or "0",
          " over=", r.over and "1" or "0",
          " past=", table.concat(past, ","),
          " head=", #head > 0 and table.concat(head, ",") or "-")
end

-- The per-body kind=parts_req line, capped per node and window.
local function parts_req_line(sh, w, r, host, uri, f)
  local ck = key(w, "qrcount")
  if (sh:get(ck) or 0) >= PARTS_REQ_CAP then return end
  local n = shd.incr(sh, ck, 1, KEY_TTL)
  if not n or n > PARTS_REQ_CAP then return end
  local head = "[cfm_body_facts] kind=parts_req host=" .. sanitize(host, HOST_MAX)
      .. " uri=" .. sanitize(uri, URI_MAX) .. " ct=" .. (f.ct or "-")
      .. " len=" .. (f.len and string.format("%d", f.len) or "-")
      .. " scanned=" .. string.format("%d", r.bytes) .. " trunc=" .. (r.trunc and "1" or "0")
      .. " us=" .. (r.pus and string.format("%d", math.floor(r.pus + 0.5)) or "-")
  if r.mp then
    local budget = LINE_MAX - #head - 120 -- the fixed fields after head
    local mp, list, used = r.mp, {}, 0
    for i = 1, math.min(#mp.parts, PART_LOG_MAX) do
      local p = mp.parts[i]
      -- F|f : name : .ext : declared ct : class : size[+] [~mm] [!markers]
      local t = (p.file and "F:" or "f:") .. tok(p.name, 40) .. ":" .. (p.ext and ("." .. tok(p.ext, 10)) or "-")
          .. ":" .. tok(p.ct, 60) .. ":" .. (p.mg or "-") .. ":" .. string.format("%d", p.size or 0)
          .. (p.open and "+" or "") .. (p.mm and "~mm" or "") .. (p.badhdr and "~badhdr" or "")
      if p.mk then
        local m = { unpack(p.mk, 1, math.min(#p.mk, PART_MK_MAX)) }
        t = t .. "!" .. table.concat(m, "+") .. (#p.mk > PART_MK_MAX and "+more" or "")
      end
      if used + #t + 1 > budget then break end
      used = used + #t + 1
      list[#list + 1] = t
    end
    ngx.log(ngx.WARN, head, " enc=mp bsrc=", mp.bsrc, " n=", string.format("%d", #mp.parts),
            " closed=", mp.closed and "1" or "0", " cap=", mp.cap and "1" or "0",
            " parts=", #list > 0 and table.concat(list, ";") or "-",
            #mp.parts > #list and (" more=" .. string.format("%d", #mp.parts - #list)) or "")
  elseif r.ue then
    local budget = LINE_MAX - #head - 60 - 3 * 52 -- the fixed fields and big=
    local ue, top, mk = r.ue, {}, {}
    for _, t in ipairs(ue.top) do top[#top + 1] = tok(t[1], 40) .. ":" .. string.format("%d", t[2]) end
    local used = 0
    for _, m in ipairs(ue.mk) do
      local t = m[1] .. "@" .. tok(m[2], 40)
      if used + #t + 1 > budget then mk[#mk + 1] = "more"; break end
      used = used + #t + 1
      mk[#mk + 1] = t
    end
    ngx.log(ngx.WARN, head, " enc=ue n=", string.format("%d", ue.n), " cap=", ue.cap and "1" or "0",
            " big=", #top > 0 and table.concat(top, ",") or "-",
            " mk=", #mk > 0 and table.concat(mk, ",") or "-")
  end
end

-- The parts / fields of a scanned body into this worker's counts (and its line).
local function parts_count(sh, w, r, host, uri, f)
  if not (r.mp or r.ue) then return end
  if r.pus then
    local us = math.floor(r.pus + 0.5)
    count(key(w, "qus"), us)
    local mk = key(w, "qmax")
    if not maxes[mk] or us > maxes[mk] then maxes[mk] = us end
  end
  if r.mp then
    local mp = r.mp
    count(key(w, "qn", "mp"), 1)
    count(key(w, "qb", mp.bsrc), 1)
    if mp.cap then count(key(w, "qcap"), 1) end
    for _, p in ipairs(mp.parts) do
      count(key(w, "qparts"), 1)
      if p.badhdr then
        count(key(w, "qbad"), 1)
      else
        count(key(w, p.file and "qf" or "qd", p.mg), 1)
        if p.mm then count(key(w, "qmm"), 1) end
        if p.open then count(key(w, "qopen"), 1) end
        if p.mk then count(key(w, "qk", p.mg), #p.mk) end
      end
    end
  else
    local ue = r.ue
    count(key(w, "qn", "ue"), 1)
    count(key(w, "qfields"), ue.n)
    if ue.cap then count(key(w, "qcap"), 1) end
    if #ue.mk > 0 then count(key(w, "quek"), #ue.mk) end
  end
  if sh then parts_req_line(sh, w, r, host, uri, f) end
end

local BSRC_NAMES = { "hdr", "body", "none", "hdr_nodelim", "body_nodelim" }

-- The window's "kind=parts" line from get(key), nil when no body was parsed.
function _M.parts_summary(get, w)
  local nmp, nue = get(key(w, "qn", "mp")) or 0, get(key(w, "qn", "ue")) or 0
  local nerr = get(key(w, "qerr")) or 0
  if nmp + nue + nerr <= 0 then return nil end
  local function per(prefix, names)
    local parts = {}
    for _, name in ipairs(names) do
      local v = get(key(w, prefix, name))
      if v and v > 0 then parts[#parts + 1] = name .. ":" .. string.format("%d", v) end
    end
    return #parts > 0 and table.concat(parts, ",") or "-"
  end
  local function n(k) return string.format("%d", get(key(w, k)) or 0) end
  return "[cfm_body_facts] kind=parts v=1 window=" .. WINDOW .. " start=" .. (w * WINDOW)
      .. " mp=" .. string.format("%d", nmp) .. " ue=" .. string.format("%d", nue)
      .. " parts=" .. n("qparts") .. " fields=" .. n("qfields")
      .. " cap=" .. n("qcap") .. " badhdr=" .. n("qbad") .. " open=" .. n("qopen") .. " mm=" .. n("qmm")
      .. " us_sum=" .. n("qus") .. " us_max=" .. n("qmax")
      .. " bsrc=" .. per("qb", BSRC_NAMES)
      .. " file=" .. per("qf", MAGIC_NAMES)
      .. " field=" .. per("qd", MAGIC_NAMES)
      .. " past_in=" .. per("qk", MAGIC_NAMES)
      .. " past_ue=" .. n("quek") .. " err=" .. n("qerr")
end

-- The scan into this worker's counts (and its line), from after_check.
local function marker_count(sh, w, r, host, uri, f)
  count(key(w, "mn"), 1)
  count(key(w, "mbytes"), r.bytes)
  if r.trunc then count(key(w, "mtrunc"), 1) end
  if r.cap_v then count(key(w, "mcapv"), 1) end
  if r.cap_fn then count(key(w, "mcapfn"), 1) end
  if r.over then count(key(w, "mover"), 1) end
  if r.us then
    local us = math.floor(r.us + 0.5)
    count(key(w, "mt", _M.us_bucket(r.us)), 1)
    count(key(w, "mus"), us)
    local mk = key(w, "mmax")
    if not maxes[mk] or us > maxes[mk] then maxes[mk] = us end
  end
  if not pcall(parts_count, sh, w, r, host, uri, f) or r.perr then count(key(w, "qerr"), 1) end
  local any_past = false
  for name in pairs(r.head) do count(key(w, "mh", name), 1) end
  for name in pairs(r.past) do count(key(w, "mp", name), 1); any_past = true end
  if any_past then
    count(key(w, "mpast"), 1)
    if sh then marker_req_line(sh, w, r, host, uri, f) end
  end
end

-- The window's "kind=markers" line from get(key), nil when no body was scanned.
function _M.marker_summary(get, w)
  local n = get(key(w, "mn")) or 0
  if n <= 0 then return nil end
  local function per(prefix)
    local parts = {}
    for _, name in ipairs(MARK_NAMES) do
      local v = get(key(w, prefix, name))
      if v and v > 0 then parts[#parts + 1] = name .. ":" .. string.format("%d", v) end
    end
    return #parts > 0 and table.concat(parts, ",") or "-"
  end
  local hist = {}
  for _, bk in ipairs(US_NAMES) do
    local v = get(key(w, "mt", bk))
    if v and v > 0 then hist[#hist + 1] = bk .. ":" .. string.format("%d", v) end
  end
  return "[cfm_body_facts] kind=markers v=1 window=" .. WINDOW .. " start=" .. (w * WINDOW)
      .. " n=" .. string.format("%d", n)
      .. " bytes=" .. string.format("%d", get(key(w, "mbytes")) or 0)
      .. " trunc=" .. string.format("%d", get(key(w, "mtrunc")) or 0)
      .. " cap_v=" .. string.format("%d", get(key(w, "mcapv")) or 0)
      .. " cap_fn=" .. string.format("%d", get(key(w, "mcapfn")) or 0)
      .. " over=" .. string.format("%d", get(key(w, "mover")) or 0)
      .. " us_sum=" .. string.format("%d", get(key(w, "mus")) or 0)
      .. " us_max=" .. string.format("%d", get(key(w, "mmax")) or 0)
      .. " t=" .. (#hist > 0 and table.concat(hist, ",") or "-")
      .. " past_bodies=" .. string.format("%d", get(key(w, "mpast")) or 0)
      .. " past=" .. per("mp")
      .. " head=" .. per("mh")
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
    -- only for the parts scan, never written
    bnd = o == "cut" and _M.boundary_of(ct) or nil,
    spool = spool and true or false, burnin = burnin and true or false,
  }
  return f
end

-- After waf.check() (or in place of it, for wafoff): count the outcome and the
-- time, and write a sample line when the body is one worth naming. `f` may be
-- nil (a request without a body still has a check() time).
function _M.after_check(f, waf_us, host, uri, method, port, prof)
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
    if prof and waf_us then prof_count(sh, w, prof, waf_us, host, uri, f) end
    if f.mk then marker_count(sh, w, f.mk, host, uri, f) end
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
  -- A check that raised under fail_closed never reached prof_end.
  if prof_on then _M.prof_end() end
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
