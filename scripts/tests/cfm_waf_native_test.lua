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
        and p.hits[416].past == false, "416 hit parsed")
  local q = waf.native_parse("v=1 set=" .. SET .. " done=1 9:X;t=header;k=x-a;o=3;past=1")
  check(q and q.hits[9].past == true and q.hits[9].t == "header", "past=1 and a key")
  check(waf.native_parse(NONE).hits[416] == nil, "a done line without hits")
  for _, bad in ipairs({ "", "v=1 set=" .. SET, "v=1 set=zz done=1", "v=2 set=" .. SET .. " done=1",
                         LINE .. " 416:PHP_FILE;t=raw_head;o=0;past=0" }) do
    check(waf.native_parse(bad) == nil, "refused: " .. bad)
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
check(logged[#logged]:find("rule=416 lua=PHP_FILE_OCTET native=- host=www.example.gr uri=/up.php", 1, true) ~= nil,
      "the parity line: " .. tostring(logged[#logged]))

-- shadow, the engine hits where the Lua does not: the Lua decides (no hit)
ngx.var.cfm_waf_hits = LINE
local hit = waf.check(upload("application/octet-stream", "hello"))
check(hit ~= true, "shadow, native-only hit: the Lua decides")
check(parity_lines() == 2, "shadow, native-only hit: a parity line")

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

-- lua: the engine is never asked
cfg.native_source[416] = "lua"
local before = parity_lines()
ngx.var.cfm_waf_hits = NONE
_, reason = waf.check(upload("application/octet-stream", SHELL))
check(reason == B .. "PHP_FILE_OCTET" and parity_lines() == before, "lua: as before")
cfg.native_source[416] = "shadow"

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_test: ok")
