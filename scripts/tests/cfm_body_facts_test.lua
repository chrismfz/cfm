-- Tests for cfm_body_facts.lua — the WAF body coverage measurement (log-only).
-- Pure luajit: ngx.shared.cfm_decisions is a mock dict, ngx.log is captured.
-- Pins the size / time buckets, the counters an access-phase decision and a
-- log-phase request move, the sample rate limit, the window summary lines,
-- and that cfm_waf_util.waf_body_gate is exactly waf_body_gate_reason == nil.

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
local now = 6000 * 100 + 5 -- inside window 1000 (WINDOW = 600)
local ctx = {}
local var = {}
local timers = {}
_G.ngx = {
  timer = { every = function(iv, fn) timers[#timers + 1] = { iv = iv, fn = fn }; return true end },
  shared = { cfm_decisions = dict },
  now = function() return now end,
  ctx = ctx, var = var,
  WARN = 4, ERR = 3,
  log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
}

local bf = require("cfm_body_facts")
local W = bf.WINDOW
check(W == 600, "window is 600 s")

-- ── buckets ─────────────────────────────────────────────────────────────────
check(bf.size_bucket(0) == "le32k", "0 bytes is le32k")
check(bf.size_bucket(32768) == "le32k", "exactly 32 KB is le32k (the rules see it whole)")
check(bf.size_bucket(32769) == "le256k", "one byte past 32 KB is le256k")
check(bf.size_bucket(1048576) == "le1m", "1 MB is le1m")
check(bf.size_bucket(1048577) == "le8m", "past 1 MB is le8m")
check(bf.size_bucket(64 * 1048576 + 1) == "gt64m", "past 64 MB is gt64m")
check(bf.size_bucket(nil) == "nocl", "no size is nocl")
check(bf.us_bucket(50) == "lt100us", "50 us")
check(bf.us_bucket(100) == "lt500us", "100 us is not < 100")
check(bf.us_bucket(999) == "lt1ms", "999 us")
check(bf.us_bucket(250000) == "ge100ms", "250 ms")

-- ── has_body ────────────────────────────────────────────────────────────────
check(bf.has_body("GET", nil) == false, "a GET without Content-Length carries nothing")
check(bf.has_body("GET", "10") == true, "a GET with Content-Length > 0 carries a body")
check(bf.has_body("POST", "0") == false, "Content-Length: 0 carries nothing")
check(bf.has_body("post", nil) == true, "a POST without Content-Length may carry one")
check(bf.has_body("PATCH", nil) == true, "PATCH too")

-- ── clock ──────────────────────────────────────────────────────────────────
check(type(bf.now_us) == "function", "the monotonic clock loads under luajit on 64-bit Linux")
if bf.now_us then
  local a = bf.now_us(); local b = bf.now_us()
  check(a and b and b >= a, "the clock does not go backwards")
end

-- ── access phase: decisions and check() time ────────────────────────────────
local w = math.floor(now / W)
local function k(...) return bf._key(w, ...) end

check(bf.body_decision("skip_method", "GET", "", nil, nil, nil, false, false) == nil,
      "a GET without a body has no facts")

local f = bf.body_decision("cut", "POST", "multipart/form-data; boundary=abc", 3145728, 3145728, 32768, true, false)
check(f.o == "cut" and f.sz == "le8m" and f.ct == "multipart/form-data", "a 3 MB multipart read: cut / le8m, media type only")
bf.after_check(f, 850, "shop.example", "/wp-admin/admin-ajax.php", "POST", "443")
check(#timers == 1 and timers[1].iv == 10, "the first count starts one 10 s timer for this worker")
check(dict:get(k("o", "cut", "le8m")) == nil, "a request touches no shared counter: the worker counts locally")
local function flushed() bf.tick(true) end -- a premature tick flushes without writing a window
flushed()
check(dict:get(k("o", "cut", "le8m")) == 1, "cut counted in its size bucket")
check(dict:get(k("spool")) == 1, "a spooled body counted")
check(dict:get(k("t", "cut", "lt1ms")) == 1, "850 us counted in the cut class")
check(dict:get(k("tsum", "cut")) == 850 and dict:get(k("tmax", "cut")) == 850, "sum and max")
check(#logs == 1 and logs[1]:find("kind=sample o=cut host=shop.example", 1, true)
      and logs[1]:find("len=3145728 seen=32768 spool=1", 1, true), "one sample line for the cut body")

-- the same (outcome, host) is not sampled twice in a window
bf.after_check(f, 2000, "shop.example", "/x", "POST", "443")
flushed()
check(#timers == 1, "still one timer")
check(#logs == 1, "no second sample for the same outcome and host")
check(dict:get(k("tmax", "cut")) == 2000, "max follows the larger time")

-- a small body read whole: counted, never sampled; a request without a body: nb
local fs = bf.body_decision("full", "POST", "application/x-www-form-urlencoded", 120, 120, 120, false, true)
bf.after_check(fs, 40, "a.example", "/wp-login.php", "POST", "443")
bf.after_check(nil, 30, "a.example", "/", "GET", "443")
flushed()
check(dict:get(k("o", "full", "le32k")) == 1 and dict:get(k("burnin")) == 1, "full + burn-in counted")
check(dict:get(k("t", "sm", "lt100us")) == 1 and dict:get(k("t", "nb", "lt100us")) == 1, "sm and nb classes")
check(#logs == 1, "no sample for a small body or none")

-- an unread large PUT, an unread chunked POST: sampled, with "-" for unknowns
local fp = bf.body_decision("skip_big", "PUT", "application/json", 5000000, nil, nil, false, false)
bf.after_check(fp, 60, "b.example", "/api/x", "PUT", "443")
local fn = bf.body_decision("skip_nocl", "POST", "", nil, nil, nil, false, false)
check(fn.sz == "nocl", "an unread body without Content-Length is nocl")
bf.after_check(fn, 60, "b.example", "/up", "POST", "443")
check(#logs == 3 and logs[3]:find("o=skip_nocl", 1, true) and logs[3]:find("cl=- len=- seen=-", 1, true),
      "unread bodies sampled with unknown sizes as '-'")

-- a sample line cannot be forged: control characters and spaces in host / uri are escaped
local fx = bf.body_decision("skip_ct", "POST", "image/png", 99999, nil, nil, false, false)
bf.after_check(fx, nil, "evil\n[cfm_body_facts] kind=bodies", "/a b", "POST", "443")
check(not logs[4]:find("\n", 1, true) and logs[4]:find("host=evil\\x0A[cfm_body_facts]\\x20kind=bodies", 1, true)
      and logs[4]:find("uri=/a\\x20b", 1, true), "host and uri escaped")

-- ── log phase: candidates and nowaf_<why> ───────────────────────────────────
-- the reason, from what the log phase can still see
check(bf.nowaf_reason("panel", "1", "127.0.0.1:2083") == "nowaf_panel", "panel first (a crawler on a panel port)")
check(bf.nowaf_reason("web", "1", "1.2.3.4:443") == "nowaf_bypass", "crawler bypass")
check(bf.nowaf_reason("web", "2", "1.2.3.4:443") == "nowaf_bypass", "CDN bypass")
check(bf.nowaf_reason(nil, "2", nil) == "nowaf_nolua", "a bypass-listed client on a location without cfm.lua is nolua")
check(bf.nowaf_reason(nil, "", "1.2.3.4:443") == "nowaf_nolua", "neither handler ran")
check(bf.nowaf_reason(nil, nil, nil) == "nowaf_nolua", "no marks at all: nolua")
check(bf.nowaf_reason("web", "", nil) == "nowaf_answered", "the edge answered itself (no upstream)")
check(bf.nowaf_reason("web", "0", "") == "nowaf_answered", "empty upstream_addr")
check(bf.nowaf_reason("web", "", "1.2.3.4:443") == "nowaf_exempt", "cfm.lua ran, origin reached, no WAF")
check(bf.nowaf_reason("web", "", nil, "https://127.0.0.1:443") == "nowaf_exempt",
      "origin-bound, no upstream yet (an upload dropped mid-body: 400 / 499): not an edge answer")
check(bf.nowaf_reason("web", "", nil, "") == "nowaf_answered", "no upstream, no pass: the edge's own answer")
for _, o in ipairs({ "nowaf_bypass", "nowaf_panel", "nowaf_answered", "nowaf_exempt", "nowaf_nolua" }) do
  local found = false
  for _, x in ipairs(bf.OUTCOMES) do if x == o then found = true end end
  check(found, o .. " is a summary outcome")
end

var.request_method = "POST"; var.http_content_length = "2000000"; var.http_content_type = "multipart/form-data"
var.host = "panel.example"; var.uri = "/cpsess1/upload"; var.server_port = "2083"; var.status = "200"
ctx.cfm_bf_ran = "panel"
bf.on_log()                               -- never reached the WAF: nowaf_panel
ctx.cfm_bf_seen = true
bf.on_log()                               -- reached it: candidate only
ctx.cfm_bf_seen = nil
var.request_method = "GET"; var.http_content_length = nil
bf.on_log()                               -- no body: nothing
flushed()
check(dict:get(k("cand")) == 2, "two candidates")
check(dict:get(k("o", "nowaf_panel", "le8m")) == 1, "one nowaf_panel, in its size bucket")
check(logs[#logs]:find("o=nowaf_panel host=panel.example port=2083", 1, true), "nowaf sampled with its port")
check(logs[#logs]:find(" st=200$"), "the sample carries the response status")

-- a small body: sampled only where the location is the question (exempt, nolua)
local before = #logs
var.request_method = "POST"; var.http_content_length = "500"; var.host = "small.example"; var.uri = "/x"
local scount_before = dict:get(k("scount"))
ctx.cfm_bf_ran = "web"; var.cfm_bypass_ip = "1"; var.upstream_addr = "1.2.3.4:443"
bf.on_log()                               -- bypass, 500 B: counted, not sampled
check(#logs == before, "a small bypassed body is not sampled")
var.cfm_bypass_ip = ""; var.upstream_addr = nil; var.status = "403"
bf.on_log()                               -- answered by the edge: never sampled
check(#logs == before, "an edge-answered body is not sampled")
var.cfm_pass = "https://127.0.0.1:443"; var.status = "400"
bf.on_log()                               -- origin-bound, dropped mid-upload: exempt, sampled
check(#logs == before + 1 and logs[#logs]:find("o=nowaf_exempt host=small.example", 1, true)
      and logs[#logs]:find(" st=400$"), "small exempt sampled, a dropped upload")
var.cfm_pass = nil
var.upstream_addr = "1.2.3.4:443"; var.status = "200"
bf.on_log()                               -- exempt again on the same path: counted, not sampled again
check(#logs == before + 1, "one small sample per outcome and path")
ctx.cfm_bf_ran = nil
bf.on_log()                               -- nolua, 500 B: sampled
check(#logs == before + 2 and logs[#logs]:find("o=nowaf_nolua host=small.example", 1, true), "small nolua sampled")
-- small samples: one per outcome and path (not host), so one location on
-- many hosts (every challenge solve) takes one line, and after the first try
-- this worker skips the shared dict for that path
var.uri = "/__cfm_verify"
local sh_ops = 0
local real_get, real_add = dict.get, dict.add
dict.get = function(...) sh_ops = sh_ops + 1; return real_get(...) end
dict.add = function(...) sh_ops = sh_ops + 1; return real_add(...) end
for i = 1, 5 do var.host = "v" .. i .. ".example"; bf.on_log() end
local ops_first = sh_ops
for i = 6, 50 do var.host = "v" .. i .. ".example"; bf.on_log() end
dict.get, dict.add = real_get, real_add
check(#logs == before + 3, "one small nolua sample for a path, whatever the host")
check(ops_first > 0 and sh_ops == ops_first, "a path this worker already tried costs no shared-dict operation")
-- and they have a cap of their own, never using the main one
for i = 1, 30 do var.uri = "/p" .. i; bf.on_log() end
check(#logs == before + 10, "small samples stop at their own cap of 10")
-- once this worker has seen the small cap full, a new path costs nothing either
sh_ops = 0
dict.get = function(...) sh_ops = sh_ops + 1; return real_get(...) end
dict.add = function(...) sh_ops = sh_ops + 1; return real_add(...) end
for i = 31, 40 do var.uri = "/p" .. i; bf.on_log() end
dict.get, dict.add = real_get, real_add
check(sh_ops == 0, "past the small cap, no shared-dict operation per request")

-- $cfm_pass is read only where cfm.lua ran (a `set` variable read in a server
-- that never sets it logs "using uninitialized variable")
local pass_reads = 0
setmetatable(var, { __index = function(_, name) if name == "cfm_pass" then pass_reads = pass_reads + 1 end end })
ctx.cfm_bf_ran = nil; bf.on_log()
ctx.cfm_bf_ran = "panel"; bf.on_log()
check(pass_reads == 0, "$cfm_pass is not read outside cfm.lua's servers")
ctx.cfm_bf_ran = "web"; bf.on_log()
check(pass_reads == 1, "and is read where cfm.lua ran")
setmetatable(var, nil); ctx.cfm_bf_ran = nil
check(dict:get(k("scount")) == scount_before, "the main sample cap is untouched by small samples")
flushed()
check(dict:get(k("o", "nowaf_bypass", "le32k")) == 1 and dict:get(k("o", "nowaf_answered", "le32k")) == 1
      and dict:get(k("o", "nowaf_exempt", "le32k")) == 3 and dict:get(k("o", "nowaf_nolua", "le32k")) == 92,
      "every small body counted under its reason")
var.cfm_bypass_ip = nil; var.upstream_addr = nil; var.status = nil; ctx.cfm_bf_ran = nil

-- ── the summary of a closed window ──────────────────────────────────────────
local nlogs = #logs
now = now + W                             -- window w closed 5 s ago: inside the grace
bf.tick(false)
check(#logs == nlogs, "no summary inside the grace (another worker may not have flushed)")
now = now + bf.GRACE                      -- past the grace: the tick writes window w
bf.tick(false)
check(#logs == nlogs + 2, "two summary lines")
local bodies, timing = logs[nlogs + 1], logs[nlogs + 2]
check(bodies:find("^%[cfm_body_facts%] kind=bodies v=2 window=600 start=" .. (w * W)), "bodies line header")
check(bodies:find(" cand=100 ", 1, true), "cand")
check(bodies:find(" nowaf_panel=le32k:1,le8m:1", 1, true) and bodies:find(" nowaf_nolua=le32k:92", 1, true) and bodies:find(" cut=le8m:2", 1, true)
      and bodies:find(" full=le32k:1", 1, true) and bodies:find(" skip_big=le8m:1", 1, true)
      and bodies:find(" skip_nocl=nocl:1", 1, true) and bodies:find(" skip_ct=le256k:1", 1, true), "outcomes")
check(bodies:find(" spool=2 burnin=1", 1, true), "spool and burn-in")
check(not bodies:find("empty=", 1, true), "an outcome with no count is left out")
check(timing:find("^%[cfm_body_facts%] kind=timing v=2 window=600 start=" .. (w * W) .. " clock=mono"), "timing header")
check(timing:find(" cut=n:2,sum_us:2850,max_us:2000,lt1ms:1,lt5ms:1", 1, true), "cut timing")
check(timing:find(" nb=n:3,sum_us:150,max_us:60,lt100us:3", 1, true), "nb timing")
check(#bodies < 1900 and #timing < 1900, "each line fits nginx's 2 KB error-log line")

-- emitted once: another worker's tick does not repeat it
bf.tick(false)
now = now + 11
bf.tick(false)
check(#logs == nlogs + 2, "the window is written once (the emitted mark)")

-- a window with traffic, then a whole idle window: the late tick still writes it
local wq = math.floor(now / W)
bf.after_check(nil, 70, "q.example", "/", "GET", "443")
now = (wq + 2) * W + bf.GRACE + 1         -- no tick ran during window wq+1
local nq = #logs
bf.tick(false)
local found = false
for i = nq + 1, #logs do
  if logs[i]:find("kind=timing v=2 window=600 start=" .. (wq * W), 1, true) then found = true end
end
check(found, "a window followed by an idle one is still written")

-- a window that counted nothing writes nothing
local empty_b = bf.summary(function() return nil end, 12345)
check(empty_b == nil, "an empty window writes no line")

-- the sample cap holds per window
local w2 = math.floor(now / W)
local nsampled = #logs
for i = 1, 60 do
  bf.after_check(bf.body_decision("cut", "POST", "", 50000, 50000, 32768, false, false), 10,
                 "h" .. i .. ".example", "/", "POST", "443")
end
check(dict:get(bf._key(w2, "scount")) == 40, "past the cap no host is asked (no key per client Host)")
local samples = 0
for i = nsampled + 1, #logs do if logs[i]:find("kind=sample", 1, true) then samples = samples + 1 end end
check(samples == 40, "at most 40 sample lines per window (got " .. samples .. ")")

-- ── the gate and its reason are one truth table ─────────────────────────────
local ok_u, wutil = pcall(require, "cfm_waf_util")
check(ok_u, "cfm_waf_util loads: " .. tostring(wutil))
if ok_u then
  local cases = {
    { "image/png", 10, 1048576, false, "ct" },
    { "application/json", nil, 1048576, false, "nocl" },
    { "application/json", nil, 1048576, true, nil },
    { "application/json", 2000000, 1048576, false, "big" },
    { "application/json", 2000000, 1048576, true, nil },
    { "", 100, 1048576, false, nil },
    { "multipart/form-data; boundary=x", 1048576, 1048576, false, nil },
  }
  for i, c in ipairs(cases) do
    local why = wutil.waf_body_gate_reason(c[1], c[2], c[3], c[4])
    check(why == c[5], "reason case " .. i .. ": " .. tostring(why))
    check(wutil.waf_body_gate(c[1], c[2], c[3], c[4]) == (why == nil), "gate == (reason == nil), case " .. i)
  end
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_body_facts_test: ok")
