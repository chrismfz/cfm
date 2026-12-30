-- Tests for cfm_body_facts.lua's parts scan of a cut body (parts_scan, the
-- kind=parts and kind=parts_req lines): what a multipart or urlencoded body
-- past waf_body_max_len is made of. Pure luajit, own process. Pins: the class
-- of a part's first bytes, the boundary from the header and from the body,
-- each part's name / extension / declared type / size, a declared binary
-- type its bytes are not (mm), an open (truncated) part, a header block that
-- never closes, the past-window markers placed in their part or field, the
-- urlencoded largest fields, the caps and their linear cost, what a scan over
-- its time budget returns, and the lines.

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

-- A virtual monotonic clock, as in cfm_body_facts_prof_test.lua: the module
-- reads clock_gettime through the FFI, so the test hands it an FFI whose clock
-- moves by step_us at each read, and by nothing else. On the real clock the
-- 1 MB bodies below ran over the marker budget on a busy machine (half the
-- runs beside 12 busy loops), and such a scan rightly has no mp / ue. The
-- linear-cost checks use os.clock (CPU time), not this clock.
local clock_us, step_us = 1000000, 0
package.loaded["ffi"] = {
  abi = function(what) return what == "64bit" end,
  os = "Linux",
  cdef = function() end,
  new = function() return {} end,
  C = { cfm_bf_clock_gettime = function(_, ts)
    clock_us = clock_us + step_us
    ts[0] = math.floor(clock_us / 1e6)
    ts[1] = (clock_us % 1e6) * 1000
    return 0
  end },
}

local bf = require("cfm_body_facts")
package.loaded["ffi"] = nil -- the rest of the run gets the real one
local WIN = 32768
local MP = "multipart/form-data"
local UE = "application/x-www-form-urlencoded"
local function pad(n) return string.rep("a", n) end

-- the class of a part's first bytes (the body is lowercased first)
local mc = bf.magic_class
check(mc(("PK\3\4abc"):lower()) == "zip", "zip")
check(mc("\255\216\255\224") == "jpeg", "jpeg")
check(mc(("\137PNG\r\n\26\n"):lower()) == "png", "png")
check(mc(("%PDF-1.7"):lower()) == "pdf", "pdf")
check(mc(("RIFF\0\0\0\0WEBPVP8"):lower()) == "webp", "webp")
check(mc(("\0\0\0\24ftypheic"):lower()) == "heif_mp4", "heic / mp4")
check(mc(("<?PHP echo 1;"):lower()) == "php" and mc("<?= 1 ?>") == "php", "php")
check(mc("hello world\r\n") == "text", "text")
check(mc("mzansi tours") == "text" and mc("mz\144\0\3\0") == "exe", "MZ only with binary bytes is exe")
check(mc("ab\0cd") == "bin", "a NUL is bin")
check(mc(("%!PS-Adobe-3.0 EPSF-3.0\n"):lower()) == "ps" and mc("%!tex program") == "text", "PostScript")
check(mc("%!ps\0") == "bin", "PostScript with binary bytes is bin")
check(mc("begin 644 a.gif\n") == "uu" and mc("begin 0644 a\n") == "uu", "uuencoded")
check(mc("begin 64 a") == "text" and mc("begin 689 a") == "text" and mc("begin 64444 a") == "text", "no file mode, no uuencode")
check(mc("") == "empty" and mc(nil) == "empty", "empty")
for _, name in ipairs(bf.MAGIC_NAMES) do check(name:match("^[%w_]+$"), "class name is one token: " .. name) end

-- the boundary of the header
check(bf.boundary_of('multipart/form-data; boundary=----WebKitFormBoundaryAbC') == "----webkitformboundaryabc", "bare boundary, lowercased")
check(bf.boundary_of('multipart/form-data; boundary="a b"; charset=x') == "a b", "quoted boundary")
check(bf.boundary_of("multipart/form-data") == nil and bf.boundary_of(nil) == nil, "no boundary")

local function part(disp, ct, body)
  return "--xyz\r\nContent-Disposition: form-data; " .. disp .. "\r\n"
      .. (ct and ("Content-Type: " .. ct .. "\r\n") or "") .. "\r\n" .. body .. "\r\n"
end
local zip = "PK\3\4" .. pad(50000)
local shell = "<?php " .. pad(1000) .. " shell_exec($_GET[1]); move_uploaded_file($a,$b);"
local body = part('name="action"', nil, "upload")
  .. part('name="files[]"; filename="plugin.zip"', "application/zip", zip)
  .. part('name="photo"; filename="dir/IMG.JPG"', "image/jpeg", shell)
  .. "--xyz--\r\n"
local r = bf.marker_scan(body, nil, WIN, MP, "xyz")
local mp = r.mp
check(mp and mp.bsrc == "hdr" and mp.closed and not mp.cap and #mp.parts == 3, "three parts, closed, boundary from the header")
if mp and #mp.parts == 3 then
  local a, z, j = mp.parts[1], mp.parts[2], mp.parts[3]
  check(not a.file and a.name == "action" and a.mg == "text" and a.size == 6 and not a.mm, "a text field: " .. tostring(a.size))
  check(z.file and z.name == "files[]" and z.ext == "zip" and z.ct == "application/zip" and z.mg == "zip"
        and z.size == #zip and not z.mm and not z.mk, "a zip file part")
  check(j.file and j.ext == "jpg" and j.ct == "image/jpeg" and j.mg == "php" and j.mm, "a .jpg whose bytes are php: mm")
  check(j.mk and table.concat(j.mk, "+"):find("shell_exec", 1, true)
        and table.concat(j.mk, "+"):find("move_upload", 1, true), "the past markers fall in the jpg part")
end
check(r.pus == nil or r.pus >= 0, "a parse time")

-- the boundary from the body's first line when the header has none; none
r = bf.marker_scan(body, nil, WIN, MP, nil)
check(r.mp.bsrc == "body" and #r.mp.parts == 3, "boundary from the body")
r = bf.marker_scan("x=1&" .. body, nil, WIN, MP, nil)
check(r.mp.bsrc == "none" and #r.mp.parts == 0, "no boundary anywhere")
r = bf.marker_scan(body, nil, WIN, MP, "other")
check(r.mp.bsrc == "hdr_nodelim" and #r.mp.parts == 0, "a header boundary the body never uses")

-- PostScript's first line counts only in a file named so, never in a field
local ps = "%!PS-Adobe-3.0\n" .. pad(40000)
r = bf.marker_scan(part('name="a"; filename="logo.EPS"', nil, ps) .. part('name="b"; filename="a.txt"', nil, ps)
  .. part('name="c"', nil, ps) .. "--xyz--\r\n", nil, WIN, MP, "xyz")
check(r.mp.parts[1].mg == "ps" and r.mp.parts[2].mg == "text" and r.mp.parts[3].mg == "text", "ps by its name too")

-- LF-only line ends, and an open part (the scan ended inside it)
local lf = "--q\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\n\n" .. "\137PNG\r\n\26\n" .. pad(40000)
r = bf.marker_scan(lf, nil, WIN, MP, "q")
local p = r.mp.parts[1]
check(p and p.ext == "png" and p.mg == "png" and p.open and p.size == 8 + 40000 and not p.mm and not r.mp.closed,
      "LF line ends; a part with no closing delimiter is open")

-- a header block that never closes
r = bf.marker_scan("--q\r\n" .. string.rep("X-H: 1\r\n", 40) .. pad(40000), nil, WIN, MP, "q")
check(#r.mp.parts == 1 and r.mp.parts[1].badhdr, "a header block past its line cap: badhdr, parse stops")

-- a declared type its bytes are not, and the ones that promise nothing
r = bf.marker_scan(part('name="d"; filename="x.pdf"', "application/pdf", "%PDF-1.4" .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(not r.mp.parts[1].mm, "a pdf that is a pdf")
r = bf.marker_scan(part('name="d"; filename="x.svg"', "image/svg+xml", "<svg>" .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(not r.mp.parts[1].mm and r.mp.parts[1].mg == "svg", "an svg promises no binary class")
r = bf.marker_scan(part('name="d"; filename="notes.txt"', "application/octet-stream", pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(not r.mp.parts[1].mm, "octet-stream / .txt promise nothing")
r = bf.marker_scan(part('name="d"; filename="a.zip"', "application/octet-stream", "<?php " .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(r.mp.parts[1].mm, "the extension decides first: a .zip of php is mm")

-- the part cap, and its cost on a body of delimiters
local many = string.rep(part('name="x"', nil, "1"), bf.PART_MAX + 10) .. pad(40000)
r = bf.marker_scan(many, nil, WIN, MP, "xyz")
check(r.mp.cap and #r.mp.parts == bf.PART_MAX, "PART_MAX parts, then cap")
local t0 = os.clock()
r = bf.marker_scan(string.rep("--xyz\r\n", math.floor(bf.MARK_MAX / 7)), nil, WIN, MP, "xyz")
check(os.clock() - t0 < 0.25, "1 MB of delimiters parses in linear time")

-- urlencoded: the largest fields, and the field that holds a past marker
-- (the theme editor's save, its shell past 32 KB)
local ue = "action=edit-theme-plugin-file&nonce=abc&file=404.php&theme=x&newcontent="
  .. "%3C%3Fphp" .. pad(40000) .. "shell_exec(%24_GET%5B1%5D)" .. pad(5000) .. "base64_decode&docs-list=" .. pad(300)
r = bf.marker_scan(ue, nil, WIN, UE, nil)
local u = r.ue
check(u and u.n == 6 and not u.cap, "six fields: " .. tostring(u and u.n))
check(u and u.top[1][1] == "newcontent" and u.top[2][1] == "docs-list" and #u.top == 3, "the largest fields, largest first")
local where = {}
for _, m in ipairs(u and u.mk or {}) do where[m[1]] = m[2] end
check(where.shell_exec == "newcontent" and where.b64_decode == "newcontent", "past markers placed in newcontent")
check(not r.mp, "no parts on an urlencoded body")
local t1 = os.clock()
r = bf.marker_scan(string.rep("a=1&", math.floor(bf.MARK_MAX / 4)), nil, WIN, UE, nil)
check(r.ue.cap and r.ue.n == bf.UE_FIELD_MAX and os.clock() - t1 < 0.25, "UE_FIELD_MAX fields, then cap, quickly")

local t2 = os.clock()
r = bf.marker_scan(string.rep("a&", math.floor(bf.MARK_MAX / 2)), nil, WIN, UE, nil)
check(r.ue.cap and os.clock() - t2 < 0.25, "fields without = parse in linear time")
r = bf.marker_scan("a&b=" .. pad(40000) .. "&c", nil, WIN, UE, nil)
check(r.ue.n == 3 and r.ue.top[1][1] == "b" and r.ue.top[2][1] == "a", "a field without = is named by itself, not by the next field's")

-- a fault in the parts scan never costs the marker facts
local real = bf.parts_scan
bf.parts_scan = function() error("boom") end
r = bf.marker_scan(pad(40000) .. "<?php", nil, WIN, MP, "xyz")
check(r and r.past.php_tag and r.perr and r.mp == nil, "parts fault: markers kept, perr set")
bf.parts_scan = real

-- review fixes: the EBML header lowercased; "filename" inside a field's
-- name; heic / avif typed images; the line's byte budget; over budget
check(mc(("\26\69\223\163\159"):lower()) == "mkv", "webm / mkv after lowercasing")
r = bf.marker_scan(part('name="v"; filename="clip.webm"', "video/webm", "\26\69\223\163" .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(r.mp.parts[1].mg == "mkv" and not r.mp.parts[1].mm, "a webm is no mismatch")
r = bf.marker_scan(part('name="upload_filename"', nil, "a.jpg") .. part('name="filename"', nil, pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(not r.mp.parts[1].file and not r.mp.parts[2].file, "a field named *filename is a field")
r = bf.marker_scan(part('name="f"; filename*=UTF-8\'\'a.zip', nil, "PK\3\4" .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(r.mp.parts[1].file, "filename*= is a file part")
for _, ct in ipairs({ "image/heic", "image/avif" }) do
  r = bf.marker_scan(part('name="f"; filename="blob"', ct, "\0\0\0\24ftypheic" .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
  check(r.mp.parts[1].mg == "heif_mp4" and not r.mp.parts[1].mm, ct .. " with ftyp bytes is no mismatch")
end
r = bf.marker_scan(part('name="f"; filename="blob"', "image/bmp", "BM" .. pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(not r.mp.parts[1].mm, "a bmp promises nothing we check")
r = bf.marker_scan(pad(40000) .. "<?php ${jndi:x}", nil, WIN, MP, "xyz")
check(r.mp, "within budget the parts are scanned")
-- What a scan over the shipped budget (30 ms) returns. The clock is read once
-- at the start and once after each marker, so at 10 ms a read the 3rd marker
-- ends on the budget (not over it) and the 4th, php_echo_pct, crosses it: that
-- one is still recorded, no later one is looked for, and there is no parts
-- scan, so no mp, no ue, no parse time and no perr.
local past4 = pad(40000) .. "%3C%3F%3D shell_exec("
for _, c in ipairs({ { UE, "x=<?php&y=" .. past4 }, { MP, part('name="x"', nil, "<?php") .. part('name="y"', nil, past4) .. "--xyz--" } }) do
  local mt, b = c[1], c[2]
  step_us = 10000
  r = bf.marker_scan(b, nil, WIN, mt, "xyz")
  check(r.over == true and r.us == 50000, mt .. ": over the budget after the 4th marker: " .. tostring(r.us))
  check(r.head.php_tag and r.past.php_echo_pct and not r.past.shell_exec, mt .. ": over budget keeps the markers found so far, only those")
  check(r.mp == nil and r.ue == nil and r.pus == nil and r.perr == nil, mt .. ": over budget: no parts scan, and no fault")
  check(r.bytes == #b and r.trunc == false, mt .. ": over budget: the size facts stay")
  step_us = 0
  r = bf.marker_scan(b, nil, WIN, mt, "xyz")
  check(not r.over and r.past.shell_exec and (r.mp or r.ue), mt .. ": the same body within budget: every marker, and the parts")
end
-- the budget is not checked after the last marker: nothing is left to skip
local needles = #bf.MARK_NAMES - 2 -- less fn_php / fn_sess, which are no needles
step_us = 1
bf._set_mark_budget_us(needles - 1)
r = bf.marker_scan(pad(40000), nil, WIN, UE, nil)
check(not r.over and r.ue and r.pus == 1, "the budget reached exactly, before the last marker: not over, parts scanned and timed")
bf._set_mark_budget_us(needles - 2)
r = bf.marker_scan(pad(40000), nil, WIN, UE, nil)
check(r.over and r.ue == nil, "one microsecond less: over")
bf._set_mark_budget_us(0)
r = bf.marker_scan(pad(40000) .. "<?php ${jndi:x}", nil, WIN, MP, "xyz")
check(r.over and r.mp == nil and r.ue == nil, "over budget: no parts scan")
bf._set_mark_budget_us(30000)
step_us = 0

-- second review: an empty file promises nothing; an ftyp box of 256 bytes;
-- boundary= as a parameter only
r = bf.marker_scan(part('name="f"; filename="e.png"', "image/png", "") .. part('name="g"', nil, pad(40000)) .. "--xyz--", nil, WIN, MP, "xyz")
check(r.mp.parts[1].mg == "empty" and not r.mp.parts[1].mm, "an empty .png is no mismatch")
check(mc("\0\0\1\0ftypisom") == "heif_mp4" and mc("\0\0\1\0\1\0") == "ico", "ftyp before ico")
check(bf.boundary_of("multipart/form-data; xboundary=foo; boundary=bar") == "bar", "xboundary= is not boundary=")
check(bf.boundary_of('multipart/form-data; boundary="abc') == "abc" or bf.boundary_of('multipart/form-data; boundary="abc') == nil,
      "an unclosed quoted boundary keeps no quote")
check(bf.boundary_of("multipart/form-data;boundary=b1") == "b1", "boundary= right after ;")

-- other types carry no parts facts
r = bf.marker_scan('{"a":"' .. pad(40000) .. '"}', nil, WIN, "application/json", nil)
check(r.mp == nil and r.ue == nil, "json: nothing")

-- the boundary reaches the scan through body_decision, and the lines
local f = bf.body_decision("cut", "POST", 'multipart/form-data; boundary=xyz', #body, #body, WIN, false, false)
check(f.bnd == "xyz" and f.ct == MP, "body_decision keeps the boundary for the scan")
local ff = bf.body_decision("full", "POST", 'multipart/form-data; boundary=xyz', 10, 10, 10, false, false)
check(ff.bnd == nil, "a full body keeps no boundary")
local W = math.floor(now / bf.WINDOW)
for i = 1, 22 do
  local fi = bf.body_decision("cut", "POST", 'multipart/form-data; boundary=xyz', #body, #body, WIN, false, false)
  bf.markers(fi, body, nil, WIN)
  bf.after_check(fi, 1000, "h" .. i .. ".example", "/wp-admin/async-upload.php", "POST", "443")
end
local fu = bf.body_decision("cut", "POST", UE, #ue, #ue, WIN, false, false)
bf.markers(fu, ue, nil, WIN)
bf.after_check(fu, 1000, "ue.example", "/wp-admin/admin-ajax.php", "POST", "443")
bf.tick(true)
local n = 0
for _, l in ipairs(logs) do
  if l:find("[cfm_body_facts] kind=parts_req ", 1, true) then
    n = n + 1
    if n == 1 then
      check(l:find(" enc=mp bsrc=hdr n=3 closed=1 cap=0 parts=f:action:-:-:text:6;F:files[]:.zip:application/zip:zip:" .. #zip
                   .. ";F:photo:.jpg:image/jpeg:php:", 1, true), "parts_req line: " .. l)
      check(l:find("~mm!", 1, true) and l:find("shell_exec", 1, true), "mm and markers on the line: " .. l)
    end
  end
end
check(n == 20, "parts_req lines capped at 20 per node and window: " .. n)

-- a hostile line stays under nginx's 2 KB: long names, types, markers
local nm, ctl = string.rep("n", 60), "x/" .. string.rep("t", 80)
local hostile = ""
for i = 1, 17 do hostile = hostile .. part('name="' .. nm .. i .. '"; filename="a.' .. string.rep("e", 20) .. '"', ctl, "z") end
hostile = hostile .. part('name="last"', nil, pad(40000) .. "<?php eval( assert( base64_decode gzinflate str_rot13 shell_exec passthru( system( proc_open")
local fh = bf.body_decision("cut", "POST", "multipart/form-data; boundary=xyz", #hostile, #hostile, WIN, false, false)
bf.markers(fh, hostile, nil, WIN)
local before = #logs
dict:set(bf._key(W, "qrcount"), 0)
bf.after_check(fh, 1000, "x.example", "/u", "POST", "443")
local hl
for i = before + 1, #logs do if logs[i]:find("kind=parts_req", 1, true) then hl = logs[i] end end
check(hl and #hl < 1700 and hl:find(" more=", 1, true), "a hostile parts_req line stays short and says more=: " .. tostring(hl and #hl))
-- with a host and path that escape to 4x their caps, still under 1.8 KB
local fh3 = bf.body_decision("cut", "POST", "multipart/form-data; boundary=xyz", #hostile, #hostile, WIN, false, false)
bf.markers(fh3, hostile, nil, WIN)
before = #logs
dict:set(bf._key(W, "qrcount"), 0)
bf.after_check(fh3, 1000, string.rep("\1", 200), string.rep("\1", 300), "POST", "443")
hl = nil
for i = before + 1, #logs do if logs[i]:find("kind=parts_req", 1, true) then hl = logs[i] end end
check(hl and #hl <= 1800 and hl:find(" more=", 1, true), "an escaped host / path: the line still fits: " .. tostring(hl and #hl))

now = (W + 1) * bf.WINDOW + bf.GRACE + 1
bf.tick(false)
local line
for _, l in ipairs(logs) do if l:find("[cfm_body_facts] kind=parts ", 1, true) then line = l end end
check(line ~= nil, "a kind=parts window line")
if line then
  check(line:find(" mp=24 ue=1 parts=102 fields=6 ", 1, true), "window counts: " .. line)
  check(line:find(" mm=22 ", 1, true) and line:find(" bsrc=hdr:24 ", 1, true), "mm / bsrc: " .. line)
  check(line:find(" file=zip:22,php:22,text:34 ", 1, true) and line:find(" field=text:24 ", 1, true), "file / field classes: " .. line)
  check(line:find(" past_in=php:", 1, true) and line:find(" past_ue=2 err=0", 1, true), "past markers by class: " .. line)
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_body_facts_parts_test: ok")
