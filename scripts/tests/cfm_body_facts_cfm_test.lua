-- cfm.lua's hooks into cfm_body_facts (the WAF body coverage measurement).
-- Runs the real cfm.lua and cfm_waf under the shared harness and reads the
-- counters back: every hook is pcall'd, so only this test shows that the
-- access phase actually records the body decision and the check() time.

local H = dofile("scripts/tests/cfm_lua_harness.lua")

-- The module counts per worker and its timer adds the counts to the shared
-- dict; the harness has no timer, so each run is flushed by hand, into that
-- run's dict (a premature tick flushes without writing a window).
local real_run = H.run
H.run = function(req)
  local r = real_run(req)
  require("cfm_body_facts").tick(true)
  return r
end

local fails = 0
local function check(c, m) if c then return end; fails = fails + 1; io.stderr:write("FAIL: " .. m .. "\n") end

-- Keep the last profile cfm.lua started, to read its calls.
local bfm = require("cfm_body_facts")
local real_begin = bfm.prof_begin
local last_prof
bfm.prof_begin = function(f) local p = real_begin(f); if p then last_prof = p end; return p end

-- the harness clock is 1000 s: window 1 of 600 s
local function key(...) return "bf|1|" .. table.concat({ ... }, "|") end

local function post(uri, body, ct, extra)
  local vars = { http_content_type = ct, http_content_length = body and tostring(#body) or nil,
                 server_port = "443", cfm_body_buffered = "1" }
  for k, v in pairs(extra or {}) do vars[k] = v end
  return H.run{ method = "POST", uri = uri, body = body, vars = vars }
end

-- a 40 KB form POST to an allowlisted route: read, the rules see 32 KB of it
local big = "a=" .. string.rep("x", 40 * 1024)
local r = post("/wp-login.php", big, "application/x-www-form-urlencoded")
check(r.ok, "cfm.lua ran: " .. tostring(r.err))
check(r.SH:get(key("o", "cut", "le256k")) == 1, "a 40 KB body read: cut / le256k")
local timed = 0
for k, v in pairs(r.SH.store) do if k:find("^bf|1|t|cut|") then timed = timed + v end end
check(timed == 1, "its check() time counted in the cut class")
local sampled = false
for _, l in ipairs(r.logs) do
  if l:find("kind=sample o=cut", 1, true) and l:find("len=" .. #big .. " seen=32768", 1, true) then sampled = true end
end
check(sampled, "a sample line names the cut body")
-- the cut body's check was timed per function, against the real cfm_waf
check(r.SH:get(key("pn")) == 1, "the cut body was profiled")
local profiled = false
for _, l in ipairs(r.logs) do
  if l:find("kind=prof_req", 1, true) and l:find("uri=/wp-login.php", 1, true)
     and l:find(" top=[du][et][ti][l.]") then profiled = true end
end
check(profiled, "a kind=prof_req line names det./util. functions of the real cfm_waf's check")
local det = package.loaded["cfm_waf_detectors"]
local det_fn = det and det.detect_sqli
check(det_fn ~= nil, "cfm_waf_detectors is loaded")
local ok_restored = true
for name, fn in pairs(det or {}) do
  if type(fn) == "function" and debug.getinfo(fn, "S").short_src:find("cfm_body_facts", 1, true) then
    ok_restored = false; io.stderr:write("still wrapped: det." .. name .. "\n")
  end
end
check(ok_restored, "after the check every det function is the module's own again")

-- The profiler never changes the WAF's answer. The real cfm_waf runs behind
-- a proxy that records every pass's full hit list (rule, action, reason) and
-- the headline; with browser headers no header rule (201) masks the body's.
-- Each attack must hit its own body rule, and the whole record must be the
-- same with the functions wrapped and without.
local real_waf = H.real_waf()
local passes
local recording_waf = setmetatable({ check = function(c)
  local res = { real_waf.check(c) }
  local hits = {}
  for _, h in ipairs(res[5] or {}) do
    hits[#hits + 1] = tostring(h.waf_rule_id) .. "/" .. tostring(h.action) .. "/" .. tostring(h.reason)
  end
  passes[#passes + 1] = table.concat({ tostring(res[1]), tostring(res[2]), tostring(res[4]),
                                       tostring(res[6]), table.concat(hits, ",") }, ";")
  return unpack(res, 1, table.maxn(res))
end }, { __index = real_waf })
local browser = { ["user-agent"] = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
                  accept = "text/html", referer = "https://www.google.com/", ["accept-language"] = "en" }
local function run_attack(b)
  passes = {}
  local h = {}
  for k, v in pairs(browser) do h[k] = v end
  h["content-type"] = "application/x-www-form-urlencoded"; h["content-length"] = tostring(#b)
  local rr = H.run{ method = "POST", uri = "/wp-login.php", body = b, headers = h, waf_fake = recording_waf,
                    vars = { http_content_type = "application/x-www-form-urlencoded",
                             http_content_length = tostring(#b), server_port = "443", cfm_body_buffered = "1" } }
  return table.concat(passes, " | ") .. " => " .. tostring(rr.ok) .. "|" .. tostring(rr.exited) .. "|"
         .. tostring(rr.action) .. "|" .. tostring(rr.upstream)
end
for _, case in ipairs({
  { "a=", nil },
  { "q=1' union select password from wp_users-- -&x=", "301/" },
  { "c=<?php eval(base64_decode($_POST['z'])); ?>&x=", "404/" },
  { "m=<script>alert(document.cookie)</script>&x=", "330/" },
  { "u=gopher://127.0.0.1:6379/_x&x=", "701/" },
  { "c=${jndi:ldap://x.y/a}&x=", "328/" },
}) do
  local b = case[1] .. string.rep("x", 40 * 1024)
  last_prof = nil
  local on = run_attack(b)
  local was_profiled = last_prof ~= nil and next(last_prof.calls) ~= nil
  bfm.prof_begin = function() return nil end
  local off = run_attack(b)
  bfm.prof_begin = function(f) local p = real_begin(f); if p then last_prof = p end; return p end
  check(was_profiled, "the body was profiled: " .. case[1])
  if case[2] then
    check(on:find(case[2], 1, true) ~= nil, "the body rule " .. case[2] .. " fired for " .. case[1] .. ": " .. on)
  else
    check(not on:find("/", 1, true), "a clean body hits nothing: " .. on)
  end
  check(on == off, "same WAF result with and without the profiler for " .. case[1] .. ":\n  on:  " .. on .. "\n  off: " .. off)
end

-- A raise out of the check under fail_closed goes to request_failure, which
-- puts the functions back itself (the harness runs no log phase).
local det_mod = package.loaded["cfm_waf_detectors"]
local function wrapped_left()
  for name, fn in pairs(det_mod) do
    if type(fn) == "function" and debug.getinfo(fn, "S").short_src:find("cfm_body_facts", 1, true) then return name end
  end
end
local raising = setmetatable({ check = function() error("rule raised") end }, { __index = real_waf })
local rb = "a=" .. string.rep("x", 40 * 1024)
last_prof = nil
H.run{ method = "POST", uri = "/wp-login.php", body = rb, waf_fake = raising, fail_open = false,
       vars = { http_content_type = "application/x-www-form-urlencoded", http_content_length = tostring(#rb),
                server_port = "443", cfm_body_buffered = "1" } }
check(last_prof ~= nil, "the raising check was profiled")
check(wrapped_left() == nil, "request_failure put every det function back: " .. tostring((wrapped_left())))

-- a small body is not profiled
r = post("/wp-login.php", "log=a&pwd=b", "application/x-www-form-urlencoded")
check(r.SH:get(key("o", "full", "le32k")) == 1 and r.SH:get(key("pn")) == nil, "a body the rules saw whole is not profiled")
check(r.SH:get(key("mn")) == nil, "a body the rules saw whole is not marker-scanned")

-- The shadow marker scan: every cut body is scanned once, in the access
-- phase, from memory or from nginx's temp file; a marker past 32 KB is
-- counted and named on a kind=marker_req line.
r = post("/wp-login.php", "a=" .. string.rep("x", 40 * 1024), "application/x-www-form-urlencoded")
check(r.SH:get(key("mn")) == 1 and r.SH:get(key("mpast")) == nil, "a clean cut body: scanned, nothing past")
local padded = "a=" .. string.rep("x", 40 * 1024) .. "&c=<?php eval($_POST[1]);"
r = post("/wp-login.php", padded, "application/x-www-form-urlencoded")
check(r.SH:get(key("mn")) == 1 and r.SH:get(key("mp", "php_tag")) == 1 and r.SH:get(key("mp", "eval")) == 1,
      "a padded body: php_tag and eval past the window")
local named = false
for _, l in ipairs(r.logs) do
  if l:find("kind=marker_req", 1, true) and l:find("uri=/wp-login.php", 1, true)
     and l:find("past=php_tag@" .. (2 + 40 * 1024 + 3), 1, true) then named = true end
end
check(named, "a kind=marker_req line names the padded body and the offset")
local tmp = os.tmpname()
local tf = assert(io.open(tmp, "wb")); tf:write(padded); tf:close()
r = H.run{ method = "POST", uri = "/wp-login.php", body_file = tmp,
           vars = { http_content_type = "application/x-www-form-urlencoded", http_content_length = tostring(#padded),
                    server_port = "443", cfm_body_buffered = "1" } }
os.remove(tmp)
check(r.SH:get(key("o", "cut", "le256k")) == 1 and r.SH:get(key("spool")) == 1, "a spooled body: cut, spool")
check(r.SH:get(key("mn")) == 1 and r.SH:get(key("mp", "php_tag")) == 1, "a spooled body is scanned from its temp file")

-- A scan that raises changes nothing: same answer, same body to the WAF.
local function outcome(rr) return tostring(rr.ok) .. "|" .. tostring(rr.exited) .. "|" .. tostring(rr.action)
  .. "|" .. tostring(rr.upstream) .. "|" .. tostring(rr.pass) end
local probe = "a=" .. string.rep("x", 40 * 1024) .. "&q=1' union select 1,2-- " .. string.rep("y", 10)
                .. "&s=" .. "<script>alert(1)</script>"
local seen_body = {}
local function body_waf(tag)
  local real = H.real_waf()
  return setmetatable({ check = function(...)
    seen_body[tag] = tostring(ngx.ctx.waf_body)
    return real.check(...)
  end }, { __index = real })
end
local function run_probe(tag)
  return H.run{ method = "POST", uri = "/wp-login.php", body = "z=<?php eval(1);&" .. probe, waf_fake = body_waf(tag),
                vars = { http_content_type = "application/x-www-form-urlencoded",
                         http_content_length = tostring(#probe + 17), server_port = "443", cfm_body_buffered = "1" } }
end
local base = run_probe("base")
local real_markers = bfm.markers
bfm.markers = function() error("scan boom") end
local raised = run_probe("raised")
bfm.markers = real_markers
check(base.ok and raised.ok, "a raising scan: cfm.lua still ran: " .. tostring(raised.err))
check(outcome(base) == outcome(raised), "a raising scan leaves the answer: " .. outcome(base) .. " vs " .. outcome(raised))
check(seen_body.base and #seen_body.base == 32768 and seen_body.base == seen_body.raised,
      "a raising scan leaves the WAF's body (32 KB, unchanged)")
check(raised.SH:get(key("mn")) == nil, "a raising scan counts nothing")

-- cfm.lua marks every request it runs on, so the log phase can tell an
-- exemption (nowaf_exempt / _answered) from a location without it (nolua)
local seen_ctx
H.run{ method = "GET", uri = "/", ctx_init = function(c) seen_ctx = c end }
check(seen_ctx and seen_ctx.cfm_bf_ran == "web", "cfm.lua sets ngx.ctx.cfm_bf_ran = \"web\"")

-- the WAF off on the node (or not loaded): the body counts as wafoff, never
-- as an exemption step (the log phase would otherwise call it nowaf_exempt)
r = H.run{ method = "POST", uri = "/wp-login.php", body = "log=a&pwd=b",
           waf_fake = { enabled = function() return false end, check = function() error("must not run") end },
           vars = { http_content_type = "application/x-www-form-urlencoded", http_content_length = "11",
                    server_port = "443", cfm_body_buffered = "1" } }
check(r.ok, "cfm.lua ran with the WAF off: " .. tostring(r.err))
check(r.SH:get(key("o", "wafoff", "le32k")) == 1, "WAF off: the body counts as wafoff")
-- and a request without a body costs nothing there
r = H.run{ method = "GET", uri = "/",
           waf_fake = { enabled = function() return false end, check = function() error("must not run") end } }
local bf_keys = 0
for k in pairs(r.SH.store) do if k:find("^bf|") then bf_keys = bf_keys + 1 end end
check(bf_keys == 0, "WAF off: a GET without a body writes no body-facts key")

-- a crawler a vhost lockdown holds skips the WAF on purpose: the log phase
-- calls it nowaf_bypass, so the access phase must not count it as wafoff
local held_checks = 0
r = H.run{ method = "POST", uri = "/wp-login.php", body = "log=a&pwd=b", lockdown = { ["example.com"] = true },
           waf_fake = { enabled = function() return true end,
                        check = function() held_checks = held_checks + 1; return false end },
           vars = { http_content_type = "application/x-www-form-urlencoded", http_content_length = "11",
                    server_port = "443", cfm_body_buffered = "1", cfm_bypass_ip = "1" } }
check(r.ok, "cfm.lua ran for a held crawler: " .. tostring(r.err))
check(held_checks == 0, "the crawler was held (the WAF did not run for it)")
local wafoff_keys = 0
for k in pairs(r.SH.store) do if k:find("^bf|1|o|wafoff|") then wafoff_keys = wafoff_keys + 1 end end
check(wafoff_keys == 0, "a lockdown-held crawler is not counted as wafoff")

-- a small one: full
r = post("/wp-login.php", "log=a&pwd=b", "application/x-www-form-urlencoded")
check(r.SH:get(key("o", "full", "le32k")) == 1, "a small body read whole: full")

-- an image POST to a clean route on a streaming location: not read, why = ct
r = post("/gallery", string.rep("\0", 50000), "image/png", { cfm_body_buffered = "" })
check(r.SH:get(key("o", "skip_ct", "le256k")) == 1, "an uninspectable body: skip_ct")

-- a chunked POST to a clean route on a streaming location: why = nocl
r = post("/gallery", nil, "application/json", { cfm_body_buffered = "", http_content_length = nil })
check(r.SH:get(key("o", "skip_nocl", "nocl")) == 1, "no Content-Length on a streaming location: skip_nocl")

-- a chunked 50 KB JSON POST to a clean route on `location /`: read only
-- because the location buffers it. Burn-in: two check() passes, one time.
r = H.run{ env = { CFM_WAF_BODY_BUFFERED_ENFORCE = "0" }, method = "POST", uri = "/checkout", body = '{"a":"' .. string.rep("y", 50000) .. '"}',
           vars = { http_content_type = "application/json", server_port = "443", cfm_body_buffered = "1" } }
check(r.ok, "burn-in run: " .. tostring(r.err))
check(r.SH:get(key("o", "cut", "le256k")) == 1 and r.SH:get(key("burnin")) == 1, "a buffered chunked body: cut + burnin")
local bt = 0
for k, v in pairs(r.SH.store) do if k:find("^bf|1|t|cut|") then bt = bt + v end end
check(bt == 1, "both passes are one check() time")
check(r.SH:get(key("pn")) == 1, "both passes are one profile")
check(last_prof and last_prof.calls["det.detect_rce"] == 2,
      "the burn-in pass is timed too: detect_rce counted in both passes, got "
      .. tostring(last_prof and last_prof.calls["det.detect_rce"]))
-- Enforced (the default): one pass, still counted as a buffered body.
last_prof = nil
r = H.run{ method = "POST", uri = "/checkout", body = '{"a":"' .. string.rep("y", 50000) .. '"}',
           vars = { http_content_type = "application/json", server_port = "443", cfm_body_buffered = "1" } }
check(r.ok and r.SH:get(key("burnin")) == 1, "enforced, a buffered chunked body is still counted")
check(last_prof and last_prof.calls["det.detect_rce"] == 1, "enforced, the body is checked once")

-- a large PUT: why = big
r = H.run{ method = "PUT", uri = "/api/thing", vars = { http_content_type = "application/json",
           http_content_length = "5000000", server_port = "443" } }
check(r.SH:get(key("o", "skip_big", "le8m")) == 1, "a 5 MB PUT: skip_big")

-- a GET: no body facts, but a check() time in the nb class, and marked seen
r = H.run{ method = "GET", uri = "/" }
local nb, bodies = 0, 0
for k, v in pairs(r.SH.store) do
  if k:find("^bf|1|t|nb|") then nb = nb + v end
  if k:find("^bf|1|o|") then bodies = bodies + v end
end
check(nb == 1 and bodies == 0, "a GET: one nb time, no body outcome")

-- The switches: body_prof = false and body_markers = false in
-- cfm_waf_config.lua, through a fresh load of the real cfm_waf (as
-- cfm_waf_cart_crawl_test does): nothing is wrapped, nothing scanned.
-- LAST in this file: a fresh load re-runs det.init / util.init on the shared
-- detector modules with its own CFG, which the harness's cached cfm_waf
-- (H.real_waf) does not see, so no test may run on that one after this.
do
  local saved_cfg = package.loaded["cfm_waf_config"]
  package.loaded["cfm_waf"] = nil
  package.loaded["cfm_waf_config"] = { body_prof = false, body_markers = false }
  local off_waf = require("cfm_waf")
  check(off_waf.body_prof_enabled() == false, "body_prof = false: body_prof_enabled() is false")
  check(off_waf.body_markers_enabled() == false, "body_markers = false: body_markers_enabled() is false")
  last_prof = nil
  local sb = "a=" .. string.rep("x", 40 * 1024)
  local rs = H.run{ method = "POST", uri = "/wp-login.php", body = sb, waf_fake = off_waf,
                    vars = { http_content_type = "application/x-www-form-urlencoded",
                             http_content_length = tostring(#sb), server_port = "443", cfm_body_buffered = "1" } }
  check(rs.ok and rs.SH:get(key("o", "cut", "le256k")) == 1, "switched off, the cut body is still counted")
  check(last_prof == nil and rs.SH:get(key("pn")) == nil, "switched off, the cut body is not profiled")
  check(rs.SH:get(key("mn")) == nil, "switched off, the cut body is not marker-scanned")
  package.loaded["cfm_waf"] = nil
  package.loaded["cfm_waf_config"] = {}
  local def_waf = require("cfm_waf")
  check(def_waf.body_prof_enabled() == true, "the default (no key) is on")
  check(def_waf.body_markers_enabled() == true, "body_markers: the default (no key) is on")
  package.loaded["cfm_waf_config"] = saved_cfg
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_body_facts_cfm_test: ok")
