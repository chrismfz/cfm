-- Tests for the native WAF engine's reader in cfm_waf.lua (cfm-edge's
-- $cfm_waf_hits, NATIVE-WAF.md phase 1): the line's parser, the verdict
-- (with its fallbacks: no line, not done, a rule this worker did not load,
-- a challenge-resumed POST), and rule 416 under the source switch: shadow
-- logs a disagreement (kind=waf_parity) and the Lua decides; native takes the
-- engine's tag plus the Lua's Content-Type class; lua never asks.
--
-- The lines are the module's format (cfm-edge modules/cfm_waf rules.rs
-- RuleSet::line).

local logged = {}
_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
  ERR           = 0, WARN = 1, INFO = 2,
  ctx           = {},
  var           = {},
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local SET = "0123456789ab"
local LINE = "v=1 set=" .. SET .. " done=1 416:PHP_FILE;t=raw_head;o=0;past=0"
local NONE = "v=1 set=" .. SET .. " done=1"

-- ── The parser ───────────────────────────────────────────────────────────────
do
  local p = waf.native_parse(LINE)
  check(p and p.set == SET, "set parsed")
  check(p and p.hits[416] and p.hits[416].tag == "PHP_FILE" and p.hits[416].t == "raw_head"
        and next(p.past) == nil and next(p.nr) == nil, "416 hit parsed")
  local q = waf.native_parse("v=1 set=" .. SET .. " done=1 9:X;t=header;k=x-a;o=3;past=1")
  check(q and q.past[9] and q.past[9].t == "header" and q.hits[9] == nil, "past=1 and a key: not a hit of the rule")
  -- an id may stand once on each side of the window
  q = waf.native_parse(NONE .. " 9:IN;t=raw;o=3;past=0 9:FAR;t=raw;o=40000;past=1")
  check(q and q.hits[9].tag == "IN" and q.past[9].tag == "FAR", "one hit inside, one past")
  -- nr=: the rules not reported, first after done=1
  q = waf.native_parse(NONE .. " nr=402")
  check(q and q.nr[402] and not q.nr[416] and next(q.hits) == nil, "nr= alone")
  q = waf.native_parse(NONE .. " nr=402,10044 416:PHP_FILE;t=raw_head;o=0;past=0")
  check(q and q.nr[402] and q.nr[10044] and q.hits[416].tag == "PHP_FILE", "nr= and a hit")
  check(waf.native_parse(NONE).hits[416] == nil, "a done line without hits")
  for _, bad in ipairs({ "", "v=1 set=" .. SET, "v=1 set=zz done=1", "v=2 set=" .. SET .. " done=1" }) do
    check(waf.native_parse(bad) == nil, "refused: " .. bad)
  end
  -- strict: anything after done=1 that is not a hit is malformed, never a miss
  for _, bad in ipairs({ LINE .. " 416:PHP_FILE;t=raw_head;o=0;past=0", NONE .. " budget=1",
                         NONE .. " 416:php_file;t=raw_head;o=0;past=0", NONE .. " 416:PHP_FILE;o=0;past=0",
                         NONE .. " 416:PHP_FILE;t=raw_head", NONE .. " 416:PHP_FILE;t=raw_head;o=0;past=2",
                         NONE .. " 9:A;t=raw;o=1;past=1 9:B;t=raw;o=2;past=1",
                         NONE .. " nr=", NONE .. " nr=,402", NONE .. " nr=402,", NONE .. " nr=402,,416",
                         NONE .. " nr=402,402", NONE .. " nr=x", NONE .. " nr=402;416", NONE .. " nr=402 nr=416",
                         LINE .. " nr=402", NONE .. " nr=416 416:PHP_FILE;t=raw_head;o=0;past=0" }) do
    local q, why = waf.native_parse(bad)
    check(q == nil and why == "malformed", "malformed: " .. bad .. " (" .. tostring(why) .. ")")
  end
  check(waf.native_parse(nil) == nil, "nil")
end

-- ── The verdict ──────────────────────────────────────────────────────────────
local function yes(set, _, id) return (set == SET and id == 416) and 1 or 0 end
local function no() return 0 end
do
  local v, t = waf.native_verdict(416, LINE, yes)
  check(v == "hit" and t == "PHP_FILE", "hit")
  check(waf.native_verdict(416, NONE, yes) == "miss", "miss")
  local _, why = waf.native_verdict(416, LINE, no)
  check(why == "not_loaded", "a rule this worker did not load: the Lua decides (" .. tostring(why) .. ")")
  _, why = waf.native_verdict(416, nil, yes)
  check(why == "no_line", "no line")
  _, why = waf.native_verdict(416, "v=1 set=" .. SET, yes)
  check(why == "not_done", "not done")
  local q = waf.native_parse(NONE .. " 7:A;t=file_sha256;o=0;past=0")
  check(q and q.hits[7].t == "file_sha256", "a digit in a target's name")
  -- nr=: only the rules it names go to the Lua
  v, why = waf.native_verdict(416, NONE .. " nr=402,416", yes)
  check(v == nil and why == "nr", "a rule in nr=: the Lua decides")
  check(waf.native_verdict(416, NONE .. " nr=402", yes) == "miss", "another rule's nr=: this one's miss stands")
  _, why = waf.native_verdict(416, NONE .. " nr=416", no)
  check(why == "not_loaded", "not loaded comes before nr=")
  -- a match past the window is not the rule's hit
  local far
  v, t, far = waf.native_verdict(416, NONE .. " 416:PHP_FILE;t=raw;o=40000;past=1", yes)
  check(v == "miss" and t == nil and far == "PHP_FILE", "past=1 alone: a miss, its tag apart")
  v, t, far = waf.native_verdict(416, LINE .. " 416:FAR;t=raw;o=40000;past=1", yes)
  check(v == "hit" and t == "PHP_FILE" and far == "FAR", "a hit inside and one past")
  -- the window's part not read, a match past it found
  v, why, far = waf.native_verdict(416, NONE .. " nr=416 416:FAR;t=raw;o=40000;past=1", yes)
  check(v == nil and why == "nr" and far == "FAR", "nr= and past=1: the Lua decides, the past one is told")
  ngx.ctx.cfm_resumed_post = true
  _, why = waf.native_verdict(416, LINE, yes)
  check(why == "resumed", "a challenge-resumed POST: the line describes nothing")
  ngx.ctx.cfm_resumed_post = nil
end

-- ── Rule 416 under the source switch ─────────────────────────────────────────
local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end
set_only({ rule_php_file_body = "logonly" })

local function upload(ct, body)
  return { uri = "/up.php", args = "", method = "POST", raw_uri = "/up.php", host = "www.example.gr",
           ip = "194.36.27.8", cookie = "", body = body,
           headers = { host = "www.example.gr", ["content-type"] = ct,
                       ["user-agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0" } }
end
local SHELL = "<?php system($_GET['c']);"
local B = "WAF_PHP_WEBSHELL_BODY:BODY_IS_"
local cfg = waf.get_config()
check(cfg.native_source and cfg.native_source[416] == "shadow", "416 ships in shadow")

waf._native_set_loaded(yes)
local function parity_lines()
  local n = 0
  for _, l in ipairs(logged) do if l:find("kind=waf_parity", 1, true) then n = n + 1 end end
  return n
end

-- shadow, both agree: the Lua's tag, nothing logged
ngx.var.cfm_waf_hits = LINE
local _, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET", "shadow, agree: " .. tostring(reason))
check(parity_lines() == 0, "shadow, agree: no parity line")

-- shadow, the engine misses: the Lua still decides, one parity line
ngx.var.cfm_waf_hits = NONE
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET", "shadow, native misses: the Lua decides")
check(parity_lines() == 1, "shadow, native misses: one parity line")
check(logged[#logged]:find("rule=416 lua=PHP_FILE_OCTET native=- host=www.example.gr uri=/up.php request_id=-", 1, true) ~= nil,
      "the parity line: " .. tostring(logged[#logged]))

-- a client's host / uri cannot forge or split the line (\ and bytes >= 0x80 too)
do
  local c = upload("application/octet-stream", SHELL)
  c.uri = "/a b\\x0A\n\128.php"
  waf.check(c)
  check(logged[#logged]:find("uri=/a\\x20b\\x5Cx0A\\x0A\\x80.php", 1, true) ~= nil,
        "escaped uri: " .. tostring(logged[#logged]))
end

-- shadow, the engine hits where the Lua does not: the Lua decides (no hit)
ngx.var.cfm_waf_hits = LINE
local hit = waf.check(upload("application/octet-stream", "hello"))
check(hit ~= true, "shadow, native-only hit: the Lua decides")
check(parity_lines() == 3, "shadow, native-only hit: a parity line")

-- native: the engine decides, the class is the Lua's
cfg.native_source[416] = "native"
ngx.var.cfm_waf_hits = LINE
_, reason = waf.check(upload("text/plain", "hello"))
check(reason == B .. "PHP_FILE_TEXT", "native: the engine's kind, the Lua's class: " .. tostring(reason))
ngx.var.cfm_waf_hits = NONE
hit = waf.check(upload("application/octet-stream", SHELL))
check(hit ~= true, "native: the engine's miss decides")
-- native, but the hits cannot speak for the body: the Lua twin decides
ngx.var.cfm_waf_hits = nil
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET", "native, no line: the Lua twin")
waf._native_set_loaded(no)
ngx.var.cfm_waf_hits = NONE
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET", "native, not loaded: the Lua twin")
waf._native_set_loaded(yes)
ngx.ctx.cfm_resumed_post = true
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET", "native, resumed POST: the Lua twin")
ngx.ctx.cfm_resumed_post = nil

-- native, a match past the window only: never 416's block, and nr= is the
-- Lua twin's
ngx.var.cfm_waf_hits = NONE .. " 416:PHP_FILE;t=raw;o=40000;past=1"
hit = waf.check(upload("text/plain", "hello"))
check(hit ~= true, "native, past=1 only: not the rule's hit")
ngx.var.cfm_waf_hits = NONE .. " nr=416 416:PHP_FILE;t=raw;o=40000;past=1"
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET", "native, nr=416: the Lua twin")

-- a vhost that excludes 416 (or runs critical_only): nothing compared
do
  local before = parity_lines()
  ngx.var.cfm_waf_hits = NONE
  local c = upload("application/octet-stream", SHELL)
  c.skip_rule_ids = { [416] = true }
  waf.check(c)
  local c2 = upload("application/octet-stream", SHELL)
  c2.critical_only = true
  waf.check(c2)
  check(parity_lines() == before, "skipped / critical_only: no parity line")
end

-- lua: the engine is never asked
cfg.native_source[416] = "lua"
local before = parity_lines()
ngx.var.cfm_waf_hits = NONE
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET" and parity_lines() == before, "lua: as before")
cfg.native_source[416] = "shadow"

-- the multipart leg in shadow: the engine's kind plus the Lua's class
-- MULTIPART agrees with the Lua's tag; an engine miss is a disagreement
do
  waf._native_set_loaded(yes)
  local before = parity_lines()
  ngx.var.cfm_waf_hits = LINE
  local _, r = waf.check(upload("multipart/mixed; boundary=x", SHELL))
  check(r == B .. "PHP_FILE_MULTIPART" and parity_lines() == before, "multipart leg, agree: " .. tostring(r))
  ngx.var.cfm_waf_hits = NONE
  _, r = waf.check(upload("multipart/mixed; boundary=x", SHELL))
  check(r == B .. "PHP_FILE_MULTIPART" and parity_lines() == before + 1, "multipart leg, native misses: a parity line")
end

-- the summary: every comparison and every reason counted, one line per
-- window per rule once the window ends
do
  local S = waf._native_summary
  local c = S.by_id[416] or {}
  check((c.compared or 0) >= 4 and (c.differ or 0) >= 2 and (c.agree or 0) >= 1,
        "counted: compared " .. tostring(c.compared) .. " agree " .. tostring(c.agree) .. " differ " .. tostring(c.differ))
  -- exact: the comparisons above, by side (a case added there moves these)
  check(c.agree + c.differ == c.compared and c.both_hit == 2 and c.lua_only == 4 and c.native_only == 2,
        "hits by side: both " .. tostring(c.both_hit) .. " lua " .. tostring(c.lua_only) ..
        " native " .. tostring(c.native_only))
  check(c.nr == 1 and c.past == 2, "nr and past counted: " .. tostring(c.nr) .. " " .. tostring(c.past))
  check((c.no_line or 0) >= 1 and (c.not_loaded or 0) >= 1 and (c.resumed or 0) >= 1, "the reasons counted")
  ngx.now = function() return 1000 + 300 end
  ngx.var.cfm_waf_hits = LINE
  waf._native_set_loaded(yes)
  waf.check(upload("application/octet-stream", SHELL))
  local found
  for _, l in ipairs(logged) do
    if l:find("kind=waf_parity_summary v=1 rule=416 window=300 start=900 compared=", 1, true) then found = l end
  end
  check(found ~= nil and found:find(" no_line=%d+ not_done=0 not_loaded=%d+ no_ffi=0 resumed=%d+ malformed=0 nr=1 both_hit=%d+ lua_only=%d+ native_only=%d+ past=2$") ~= nil,
        "the summary line: " .. tostring(found))
  check((S.by_id[416] or {}).compared == 1, "a new window starts from zero")
end

-- ── native_state: this worker's rules for /__ssl_debug ──────────────────────
do
  local v1 = function() return 1 end
  -- the FFI takes an unsigned int: a longer id never reaches it
  waf._native_set_loaded(function(s, n, id)
    assert(id < 2 ^ 32, "an id past unsigned int")
    return yes(s, n, id)
  end, v1)
  check(waf.native_state(SET, "4294967296") == "waf=ok\nwaf_engine=1\nwaf_loaded=", "an id past 9 digits")
  waf._native_set_loaded(yes, v1)
  check(waf.native_state(SET, "416,402") == "waf=ok\nwaf_engine=1\nwaf_loaded=416", "the loaded ids")
  check(waf.native_state("ffffffffffff", "416") == "waf=ok\nwaf_engine=1\nwaf_loaded=", "another set: none")
  waf._native_set_loaded(nil)
  check(waf.native_state(SET, "416") == "waf=none", "no engine")
  waf._native_set_loaded(yes)
  check(waf.native_state(SET, "416") == "waf=none", "no version symbol")
  waf._native_set_loaded(yes, v1)
  for _, q in ipairs({ { nil, nil }, { SET, nil }, { "zz", "416" }, { SET .. "0", "416" }, { SET, "" },
                       { SET, "416;x" }, { SET, ("1,"):rep(2100) } }) do
    check(waf.native_state(q[1], q[2]) == nil, "not asked: " .. tostring(q[1]) .. " " .. tostring(q[2]):sub(1, 20))
  end
  check(waf.native_state(SET, "99999999999999999999") == "waf=ok\nwaf_engine=1\nwaf_loaded=", "an id out of range")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_test: ok")
