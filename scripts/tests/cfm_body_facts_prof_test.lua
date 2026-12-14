-- Tests for cfm_body_facts.lua's per-function timing of a cut body's check
-- (prof_begin / prof_pause / prof_end, the kind=prof and kind=prof_req lines).
-- Pure luajit, own process: the wrapped modules are fakes put in package.loaded
-- under the real names before cfm_body_facts builds its wrapper list.
-- Pins: only a cut body is profiled; the functions are swapped back after the
-- check (and by on_log after a check that raised); only the outermost call is
-- timed; a pause counts nothing; another coroutine counts nothing; the lines.

package.path = "configs/lua/?.lua;" .. package.path

local function new_dict()
  local store = {}
  return {
    incr = function(_, k, n, init)
      if init ~= nil then error("incr with init: use cfm_shdict.incr") end
      if store[k] == nil then return nil, "not found" end
      store[k] = store[k] + (n or 1)
      return store[k]
    end,
    add = function(_, k, v)
      if store[k] ~= nil then return false, "exists" end
      store[k] = v
      return true
    end,
    get = function(_, k) return store[k] end,
    set = function(_, k, v) store[k] = v; return true end,
    get_keys = function() error("get_keys: the summary must read its keys by name") end,
    _store = store,
  }
end

local fails = 0
local function check(c, m) if c then return end; fails = fails + 1; io.stderr:write("FAIL: " .. m .. "\n") end

local dict = new_dict()
local logs = {}
local now = 6000 * 100 + 5
local ctx, var = {}, {}
_G.ngx = {
  timer = { every = function() return true end },
  shared = { cfm_decisions = dict },
  now = function() return now end,
  ctx = ctx, var = var,
  WARN = 4, ERR = 3,
  log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
}

-- A virtual monotonic clock: the module reads clock_gettime through the FFI,
-- so the test hands it an FFI whose clock moves only when spin() says so.
-- On the real clock the order checks below failed about 1 run in 40 in CI
-- (a cold, interpreted spin outlasting a warm one; the runner's own noise).
local clock_us = 1000000
package.loaded["ffi"] = {
  abi = function(what) return what == "64bit" end,
  os = "Linux",
  cdef = function() end,
  new = function() return {} end,
  C = { cfm_bf_clock_gettime = function(_, ts)
    ts[0] = math.floor(clock_us / 1e6)
    ts[1] = (clock_us % 1e6) * 1000
    return 0
  end },
}

-- Work the clock can see: n microseconds of it.
local function spin(n) clock_us = clock_us + n / 1000 end

local det = {}
function det.detect_slow(a, b) spin(300000); return a, b, "three" end
function det.detect_fast() spin(1000); return true end
function det.detect_outer() spin(100000); return det.detect_slow(1, 2) end -- calls through the table
function det.detect_raise() error("boom") end
det.CONSTANT = 7
local util = { body_budget = function(s) return #s end }
package.loaded["cfm_waf_detectors"] = det
package.loaded["cfm_waf_util"] = util

local bf = require("cfm_body_facts")
package.loaded["ffi"] = nil -- the rest of the run gets the real one
local W = bf.WINDOW
local w = math.floor(now / W)
local function k(...) return bf._key(w, ...) end

local orig = { slow = det.detect_slow, fast = det.detect_fast, outer = det.detect_outer,
               raise = det.detect_raise, budget = util.body_budget }
local function restored()
  return det.detect_slow == orig.slow and det.detect_fast == orig.fast
     and det.detect_outer == orig.outer and det.detect_raise == orig.raise
     and util.body_budget == orig.budget
end

local cut = bf.body_decision("cut", "POST", "application/x-www-form-urlencoded", 50000, 50000, 32768, false, false)
local full = bf.body_decision("full", "POST", "application/x-www-form-urlencoded", 900, 900, 900, false, false)

-- ── only a cut body ─────────────────────────────────────────────────────────
check(bf.prof_begin(full) == nil, "a body the rules saw whole is not profiled")
check(bf.prof_begin(nil) == nil, "no body, no profile")
check(restored(), "nothing was swapped for a body that is not profiled")

-- ── a profiled check ────────────────────────────────────────────────────────
local p = bf.prof_begin(cut)
check(type(p) == "table", "a cut body is profiled")
check(det.detect_slow ~= orig.slow and util.body_budget ~= orig.budget, "the functions are wrapped during the check")
check(det.CONSTANT == 7, "a field that is not a function is left alone")
local a, b, c = det.detect_slow(1, nil)
check(a == 1 and b == nil and c == "three", "the wrapper returns every value, nils included")
det.detect_outer()
det.detect_fast(); det.detect_fast()
check(util.body_budget("abcd") == 4, "util functions are wrapped and pass through")
bf.prof_pause(true)
det.detect_slow(1, 2) -- paused: not counted
bf.prof_pause(false)
local okr = pcall(det.detect_raise)
check(not okr, "a raise still raises through the wrapper")
det.detect_fast() -- after the raise: not counted (see below)
bf.prof_end()
check(restored(), "prof_end swaps every function back")

check(p.calls["det.detect_slow"] == 1, "detect_slow counted once: the call inside detect_outer is not outermost, the paused one does not count")
check(p.calls["det.detect_outer"] == 1, "detect_outer counted once")
check(p.us["det.detect_outer"] and p.us["det.detect_slow"]
      and p.us["det.detect_outer"] > p.us["det.detect_slow"],
      "detect_outer's time includes the detect_slow it called (inclusive)")
check(p.calls["util.body_budget"] == 1, "util.body_budget counted")
check(p.calls["det.detect_raise"] == nil, "a call that raised is not counted")
-- After a raise caught OUTSIDE every wrapper (here the test's pcall; in the
-- edge only cfm.lua's, which ends the check) the depth stays set and later
-- calls pass through uncounted until a resume or prof_begin resets it. cfm_waf
-- never pcalls a det / util function, so a check never continues past one.
check(p.calls["det.detect_fast"] == 2, "the two calls before the raise count; the one after it does not")

-- ── the counts and the lines ────────────────────────────────────────────────
local sum = 0
for _, us in pairs(p.us) do sum = sum + us end
local waf_us = sum + 1500
bf.after_check(cut, waf_us, "shop.example", "/wp-admin/admin-ajax.php", "POST", "443", p)
local reqline
for _, l in ipairs(logs) do if l:find("kind=prof_req", 1, true) then reqline = l end end
check(reqline ~= nil, "a profiled body writes a kind=prof_req line")
check(reqline and reqline:find("host=shop.example", 1, true) and reqline:find("len=50000", 1, true),
      "the line names the host and the body length")
check(reqline and reqline:find("top=det.detect_outer:%d+:1,det.detect_slow:%d+:1") ~= nil,
      "the line's top is ordered by time, name:us:calls")
local rest = tonumber(reqline and reqline:match("rest_us=(%d+)"))
check(rest and rest >= 1499 and rest <= 1501, "rest_us is the check's time outside the wrapped functions")

bf.tick(true) -- flush this worker's counts
check(dict:get(k("pn")) == 1, "one profiled body")
check(dict:get(k("pc", "det.detect_fast")) == 2, "calls are summed per function")
local line = bf.prof_summary(function(key) return dict:get(key) end, w,
                             { "det.detect_fast", "det.detect_outer", "det.detect_slow", "util.body_budget" })
check(line and line:find("^%[cfm_body_facts%] kind=prof v=1 window=600 start=" .. (w * W) .. " n=1 ") ~= nil,
      "the window's kind=prof line: header and count")
check(line and line:find(" top=det.detect_outer:%d+:1,det.detect_slow:%d+:1,") ~= nil, "its top is ordered by time")
check(bf.prof_summary(function() return nil end, w, { "det.detect_fast" }) == nil, "no profiled body, no line")

-- The window line is written with the summary, without get_keys.
logs = {}
now = now + W + bf.GRACE + 1
bf.tick(false)
local wrote
for _, l in ipairs(logs) do if l:find("kind=prof v=1", 1, true) then wrote = l end end
check(wrote and wrote:find("start=" .. (w * W), 1, true), "the closed window's kind=prof line is written by the tick")
now = now - W - bf.GRACE - 1

-- ── per-request lines are capped ───────────────────────────────────────────
logs = {}
for _ = 1, 15 do
  local q = bf.prof_begin(cut)
  det.detect_fast()
  bf.prof_end()
  bf.after_check(cut, 100, "x.example", "/", "POST", "443", q)
end
local n = 0
for _, l in ipairs(logs) do if l:find("kind=prof_req", 1, true) then n = n + 1 end end
check(n == 9, "ten kind=prof_req lines per window in all (one written above): got " .. n)

-- ── a check that raised: on_log swaps back ─────────────────────────────────
bf.prof_begin(cut)
check(not restored(), "wrapped again")
var.request_method = "GET"
bf.on_log()
check(restored(), "on_log swaps the functions back when prof_end never ran")

-- ── another coroutine counts nothing ───────────────────────────────────────
local q = bf.prof_begin(cut)
local co = coroutine.create(function() det.detect_fast() end)
coroutine.resume(co)
det.detect_fast()
bf.prof_end()
check(q.calls["det.detect_fast"] == 1, "a call from another coroutine (another request) is not counted")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_body_facts_prof_test: ok")
