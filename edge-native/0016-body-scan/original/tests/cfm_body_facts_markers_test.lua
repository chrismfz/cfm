-- Tests for cfm_body_facts.lua's shadow marker scan of a cut body
-- (marker_scan / markers, the kind=markers and kind=marker_req lines).
-- Pure luajit, own process. Pins: a marker inside the first waf_body_max_len
-- bytes is "head", one ending past them is "past" (a straddling one too), a
-- head hit does not hide a later past one, the verified php_obj needle, the
-- multipart filename facts, the MARK_MAX cap, the temp-file read, only a cut
-- body is scanned, the counts, the window line and the capped request line.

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
_G.ngx = {
  timer = { every = function() return true end },
  shared = { cfm_decisions = dict },
  now = function() return now end,
  ctx = {}, var = {},
  WARN = 4, ERR = 3,
  log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
}

local bf = require("cfm_body_facts")
local WIN = 32768

local function pad(n) return string.rep("a", n) end

-- every needle is lowercase (the body is lowercased before the scan)
for _, name in ipairs(bf.MARK_NAMES) do check(name == name:lower(), "marker name lowercase: " .. name) end

-- head / past / straddle
local r = bf.marker_scan("x=<?php " .. pad(40000), nil, WIN, "application/x-www-form-urlencoded")
check(r.head.php_tag and not r.past.php_tag, "a marker in the first 32 KB is head only")
r = bf.marker_scan(pad(40000) .. "<?PHP eval($_POST[1]);", nil, WIN, "application/x-www-form-urlencoded")
check(not r.head.php_tag and r.past.php_tag == 40000, "a marker past 32 KB is past, at its 0-based offset (case ignored)")
check(r.past.eval == 40006, "eval( past too")
r = bf.marker_scan(pad(WIN - 2) .. "<?php" .. pad(100), nil, WIN, "text/plain")
check(r.past.php_tag == WIN - 2 and not r.head.php_tag, "a marker straddling the boundary is past")
r = bf.marker_scan(pad(WIN - 5) .. "<?php" .. pad(100), nil, WIN, "text/plain")
check(r.head.php_tag and not r.past.php_tag, "a marker ending on the last byte of the window is head")
r = bf.marker_scan("<?php " .. pad(50000) .. "<?php", nil, WIN, "text/plain")
check(r.head.php_tag and r.past.php_tag == 50006, "a head hit does not hide a later past one")
r = bf.marker_scan("<?php " .. pad(50000), nil, WIN, "text/plain")
check(r.head.php_tag and r.past.php_tag == nil, "one head hit only: no past")

-- encoded forms PHP / the apps decode
r = bf.marker_scan(pad(40000) .. "&c=%3C%3Fphp+system(%24_GET%5B1%5D)", nil, WIN, "application/x-www-form-urlencoded")
check(r.past.php_tag_pct and r.past.system, "%-encoded php tag past")
r = bf.marker_scan('{"a":"' .. pad(40000) .. '","b":"\\u003c?php"}', nil, WIN, "application/json")
check(r.past.php_tag_json, "JSON \\u-escaped php tag past")
r = bf.marker_scan(pad(40000) .. "${jndi:ldap://x/a} %24%7Bjndi:x", nil, WIN, "text/plain")
check(r.past.jndi and r.past.jndi_pct, "jndi raw and %-encoded past")

-- php_obj: "o:" alone is not a serialized object; O:<n>:" is, past decoys
r = bf.marker_scan(pad(40000) .. "video: info:o:x o:12 ", nil, WIN, "text/plain")
check(not r.past.php_obj and not r.head.php_obj, "o: without O:<n>:\" is not php_obj")
r = bf.marker_scan("video: o:3 " .. pad(40000) .. 'a:1:{i:0;O:8:"stdClass":0:{}}', nil, WIN, "text/plain")
check(r.past.php_obj == 11 + 40000 + 9, "O:<n>:\" past, after an unverified o: in the head: " .. tostring(r.past.php_obj))
r = bf.marker_scan('O:8:"stdClass":0:{} ' .. pad(40000) .. 'O:1:"x":0:{}', nil, WIN, "text/plain")
check(r.head.php_obj and r.past.php_obj == 40020, "php_obj in head and again past: " .. tostring(r.past.php_obj))
r = bf.marker_scan(pad(WIN - 4) .. 'O:12345:"x"', nil, WIN, "text/plain")
check(r.past.php_obj == WIN - 4, "a verified match starting in the window and ending past it is past")

-- C:<n>:" (a Serializable object, still built by PHP 8) and a JSON body
-- escaping both characters of the tag
r = bf.marker_scan(pad(40000) .. 'C:3:"Foo":0:{} {"x":"\\u003C\\u003Fphp"}', nil, WIN, "application/json")
check(r.past.php_cobj == 40000 and r.past.php_tag_json2, "C:<n>:\" and \\u003c\\u003fphp past")

-- b374k is five characters of the base64 alphabet: it counts as a word only
-- (cfm-edge's modules/cfm_body/tests/word_markers.rs, the same cases)
for _, run in ipairs({ "xb374k ", " b374kx", "+B374K/", "/b374k ", " b374k+", "_b374k ", " b374k-", "9b374k0" }) do
  r = bf.marker_scan(pad(40000) .. run .. pad(100), nil, WIN, "text/plain")
  check(not r.past.ws_b374k and not r.head.ws_b374k, "in a base64 run it is no name: " .. run)
end
for _, word in ipairs({ " b374k ", "'B374K'", "*b374k*", "=b374k=", "\nb374k\r" }) do
  r = bf.marker_scan(pad(40000) .. word .. pad(100), nil, WIN, "text/plain")
  check(r.past.ws_b374k == 40001, "as a word it is: " .. word)
end
r = bf.marker_scan("b374k" .. " " .. pad(40000) .. "b374k " .. pad(9) .. " b374k", nil, WIN, "text/plain")
check(r.head.ws_b374k and r.past.ws_b374k == 6 + 40000 + 6 + 9 + 1, "at either end of the body, past a run: " .. tostring(r.past.ws_b374k))
r = bf.marker_scan(pad(WIN - 6) .. " b374k " .. pad(9), nil, WIN, "text/plain")
check(r.head.ws_b374k and not r.past.ws_b374k, "a word ending on the window's last byte is head")
r = bf.marker_scan(pad(WIN - 5) .. " b374k " .. pad(9), nil, WIN, "text/plain")
check(r.past.ws_b374k == WIN - 4 and not r.head.ws_b374k, "one byte on it is past")

-- a body of decoys for a verified needle stops after MARK_VERIFY_MAX failed
-- verifications and says so (o:o:o:… cost a pattern call per two bytes)
r = bf.marker_scan(string.rep("o:", 200000) .. 'O:1:"x"', nil, WIN, "text/plain")
check(r.cap_v and not r.cap_fn and not r.past.php_obj, "verify cap: marked cap, the rest not looked at")
r = bf.marker_scan(string.rep("o:", bf.MARK_VERIFY_MAX - 2) .. 'O:1:"x"', nil, WIN, "text/plain")
check(not r.cap_v and r.head.php_obj, "under the verify cap a real object is still found")

-- the time budget: the scan stops between markers once past it, and says so
bf._set_mark_budget_us(0)
r = bf.marker_scan(pad(40000) .. "<?php ${jndi:x}", nil, WIN, "text/plain")
check(r.over and r.past.php_tag and not r.past.jndi, "over budget: stopped after the first marker, marked over")
bf._set_mark_budget_us(30000)
r = bf.marker_scan(pad(40000) .. "<?php ${jndi:x}", nil, WIN, "text/plain")
check(not r.over and r.past.jndi, "within budget: every marker scanned")

-- multipart filenames: only in multipart, basename as PHP stores it
local function part(fname, body)
  return '--b\r\nContent-Disposition: form-data; name="f"; filename="' .. fname .. '"\r\n\r\n' .. body .. "\r\n"
end
local mp = part("a.jpg", pad(40000)) .. part("../../Shell.PHTML", "x") .. part("dir\\sess_abc", "_|O:3:\"Foo\":0:{}") .. "--b--"
r = bf.marker_scan(mp, nil, WIN, "multipart/form-data")
check(r.past.fn_php and r.past.fn_sess and r.past.sess_obj and r.past.php_obj, "multipart: .phtml and sess_ file parts past")
r = bf.marker_scan(part("x.php.jpg", "y") .. part("sess.php", pad(40000)), nil, WIN, "multipart/form-data")
check(not r.past.fn_php and r.head.fn_php and not r.head.fn_sess, "x.php.jpg is no php name; sess.php in the head is fn_php only")
r = bf.marker_scan(mp, nil, WIN, "application/json")
check(not r.past.fn_php and not r.past.fn_sess, "filename= is looked at only in multipart")
-- single-quoted and unquoted, as PHP's rfc1867 parser reads them
local mpq = '--b\r\nContent-Disposition: form-data; name="a"; filename=a.jpg\r\n\r\n' .. pad(40000)
  .. "\r\n--b\r\nContent-Disposition: form-data; name='f'; filename='x.php'\r\n\r\ny\r\n"
  .. "--b\r\nContent-Disposition: form-data; name=g; filename=sess_q\r\n\r\nz\r\n--b--"
r = bf.marker_scan(mpq, nil, WIN, "multipart/form-data")
check(r.past.fn_php and r.past.fn_sess and not r.head.fn_php, "single-quoted and unquoted filenames past")
-- a bare value ends at whitespace; a quoted one is trimmed
r = bf.marker_scan(part("a.jpg", pad(40000)) .. "--b\r\nContent-Disposition: form-data; name=g; filename=a b.php\r\n\r\nz\r\n", nil, WIN, "multipart/form-data")
check(not r.past.fn_php, "filename=a b.php is a (a bare value ends at whitespace)")
r = bf.marker_scan(part("a.jpg", pad(40000)) .. part("  dir/ x.PHP  ", "z"), nil, WIN, "multipart/form-data")
check(r.past.fn_php, "a quoted value is trimmed before the extension test")
-- the client's filename value never costs more than a linear pass: 1 MB of
-- one name ending in a separator, or of spaces, took minutes with patterns
for _, v in ipairs({ string.rep("a", bf.MARK_MAX - 200) .. "/", "a" .. string.rep(" ", bf.MARK_MAX - 200) .. "b.php",
                     string.rep("a", bf.MARK_MAX - 200) .. "\\" }) do
  local body = '--b\r\nContent-Disposition: form-data; name="f"; filename="' .. v .. '"\r\n\r\nx'
  local t0 = os.clock()
  r = bf.marker_scan(body, nil, WIN, "multipart/form-data")
  local dt = os.clock() - t0
  check(dt < 0.25, string.format("a 1 MB filename value scans in linear time (%.3f s)", dt))
end
-- an unclosed quote in a head part ends at its line: it must not swallow
-- the next part's header (that hid a shell.php past the window)
local unclosed = '--b\r\nContent-Disposition: form-data; name="a"; filename="a.jpg\r\n\r\n' .. pad(40000)
  .. '\r\n--b\r\nContent-Disposition: form-data; name=f; filename="shell.php"\r\n\r\nx\r\n--b--'
r = bf.marker_scan(unclosed, nil, WIN, "multipart/form-data")
check(r.past.fn_php, "an unclosed quoted filename in the head does not hide the one past the window")
-- blanks after the = are skipped, as PHP does
r = bf.marker_scan(part("a.jpg", pad(40000)) .. '--b\r\nContent-Disposition: form-data; name=g; filename=  "x.php"\r\n\r\nz', nil, WIN, "multipart/form-data")
check(r.past.fn_php, 'filename=  "x.php" is x.php')
-- a bare value ending on the window's last byte is head
local pre = '--b\r\nContent-Disposition: form-data; name=g; filename='
local bare = string.rep("a", WIN - #pre - 5) .. pre .. "x.php" .. "\r\n\r\n" .. pad(1000)
r = bf.marker_scan(bare, nil, WIN, "multipart/form-data")
check(r.head.fn_php and not r.past.fn_php, "a bare value whose last byte is the window's last byte is head")
-- the budget never skips the file part names (they run first, bounded by MARK_FN_MAX)
bf._set_mark_budget_us(0)
r = bf.marker_scan(mp, nil, WIN, "multipart/form-data")
check(r.over and r.past.fn_php and r.past.fn_sess, "over budget, the file part names were still scanned")
bf._set_mark_budget_us(30000)
-- decoy filename= in the head beyond MARK_FN_MAX: the rest is not looked at, cap says so
local decoys = string.rep('filename="a.jpg" ', bf.MARK_FN_MAX)
r = bf.marker_scan(decoys .. pad(40000) .. part("shell.php", "x"), nil, WIN, "multipart/form-data")
check(r.cap_fn and not r.cap_v and not r.past.fn_php, "filename cap: marked cap")
r = bf.marker_scan(string.rep('filename="a.jpg" ', bf.MARK_FN_MAX - 1) .. pad(40000) .. part("shell.php", "x"), nil, WIN, "multipart/form-data")
check(not r.cap_fn and r.past.fn_php, "under the filename cap the part past the window is found")

-- MARK_MAX: the scan stops there, and says so
local huge = pad(bf.MARK_MAX + 10) .. "<?php"
r = bf.marker_scan(huge, nil, WIN, "text/plain")
check(r.trunc and r.bytes == bf.MARK_MAX and not r.past.php_tag, "past MARK_MAX nothing is scanned, trunc set")
r = bf.marker_scan(pad(bf.MARK_MAX - 5) .. "<?php", nil, WIN, "text/plain")
check(not r.trunc and r.past.php_tag, "a marker ending at MARK_MAX is found")

-- a spooled body: read from nginx's temp file, the same facts
local path = os.tmpname()
local fh = assert(io.open(path, "wb")); fh:write(mp); fh:close()
local rf = bf.marker_scan(nil, path, WIN, "multipart/form-data")
check(rf and rf.past.fn_php == bf.marker_scan(mp, nil, WIN, "multipart/form-data").past.fn_php
      and rf.bytes == #mp, "a temp-file body is scanned like the same body in memory")
fh = assert(io.open(path, "wb")); fh:write(huge); fh:close()
rf = bf.marker_scan(nil, path, WIN, "text/plain")
check(rf and rf.trunc and rf.bytes == bf.MARK_MAX, "a temp file reads at most MARK_MAX bytes")
os.remove(path)
check(bf.marker_scan(nil, path, WIN, "text/plain") == nil, "an unreadable temp file: nil")
check(bf.marker_scan(nil, nil, WIN, "text/plain") == nil, "no body, no file: nil")

-- only a cut body is scanned
local f_full = bf.body_decision("full", "POST", "text/plain", 10, 10, 10, false, false)
check(bf.markers(f_full, "<?php", nil, WIN) == nil and f_full.mk == nil, "a body the rules saw whole is not scanned")

-- counts, the window line and the request line
local W = math.floor(now / bf.WINDOW)
local function k(...) return bf._key(W, ...) end
local attack = pad(40000) .. "<?php eval(1);"
-- first (before the cap fills): bodies with nothing past the window, which
-- must write no request line
local clean = '{"a":"' .. pad(40000) .. '"}'
local fc = bf.body_decision("cut", "POST", "application/json", #clean, #clean, WIN, false, false)
bf.markers(fc, clean, nil, WIN)
bf.after_check(fc, 1000, "clean.example", "/api", "POST", "443")
local fh2 = bf.body_decision("cut", "POST", "text/plain", #attack, #attack, WIN, false, false)
bf.markers(fh2, "<?php " .. pad(40000), nil, WIN)
bf.after_check(fh2, 1000, "head.example", "/h", "POST", "443")
local capped = string.rep("o:", 20000)
local fcap = bf.body_decision("cut", "POST", "text/plain", #capped, #capped, WIN, false, false)
bf.markers(fcap, capped, nil, WIN)
bf.after_check(fcap, 1000, "head.example", "/c", "POST", "443")
for i = 1, 25 do
  local f = bf.body_decision("cut", "POST", "text/plain", #attack, #attack, WIN, false, false)
  bf.markers(f, attack, nil, WIN)
  bf.after_check(f, 1000, "h" .. i .. ".example", "/up.php", "POST", "443")
end
bf.tick(true)
check(dict:get(k("mn")) == 28, "28 scanned bodies counted: " .. tostring(dict:get(k("mn"))))
check(dict:get(k("mpast")) == 25, "25 with a marker past the window")
check(dict:get(k("mp", "php_tag")) == 25 and dict:get(k("mp", "eval")) == 25, "per-marker past counts")
check(dict:get(k("mh", "php_tag")) == 1, "the head-only body counts as head")
check((dict:get(k("mbytes")) or 0) == 25 * #attack + #clean + #("<?php " .. pad(40000)) + #capped, "bytes scanned")
local req_lines = 0
for _, l in ipairs(logs) do
  if l:find("[cfm_body_facts] kind=marker_req ", 1, true) then
    req_lines = req_lines + 1
    check(l:find(" past=php_tag@40000,eval@40006 ", 1, true) and l:find(" head=-", 1, true), "marker_req line: " .. l)
    check(not l:find("clean.example", 1, true) and not l:find("head.example", 1, true),
          "no request line for a body with nothing past the window")
  end
end
check(req_lines == 20, "marker_req lines capped at 20 per node and window: " .. req_lines)

-- the window line, written by the tick after the window closed
now = (W + 1) * bf.WINDOW + bf.GRACE + 1
bf.tick(false)
local line
for _, l in ipairs(logs) do if l:find("[cfm_body_facts] kind=markers ", 1, true) then line = l end end
check(line ~= nil, "a kind=markers window line")
if line then
  check(line:find(" n=28 ", 1, true) and line:find(" past_bodies=25 ", 1, true), "window line counts: " .. line)
  check(line:find(" cap_v=1 cap_fn=0 over=0 ", 1, true), "window line cap / over: " .. line)
  check(line:find(" past=php_tag:25,eval:25 ", 1, true), "window line past list: " .. line)
  check(line:find(" head=php_tag:1", 1, true), "window line head list: " .. line)
  check(line:find(" us_sum=%d+ us_max=%d+ t=lt") ~= nil, "window line timing: " .. line)
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_body_facts_markers_test: ok")
