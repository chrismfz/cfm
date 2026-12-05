-- Rule 401's bad_fname (cfm_waf_detectors.lua detect_upload_filename) runs
-- its ~50 matchers only on a name that holds one of UPLOAD_FNAME_PIECES.
-- (1) Every matcher's literal holds one of those pieces, so a new matcher
-- with no piece in the list fails here instead of never firing.
-- (2) A sample of names the matchers catch still fires through the gate.

_G.ngx = { now = function() return 1000 end, decode_base64 = function() return nil end,
  log = function() end, ERR = 0, WARN = 1, INFO = 2, var = {}, ctx = {} }
package.path = "configs/lua/?.lua;" .. package.path
require("cfm_waf")
local det = require("cfm_waf_detectors")
local pieces = assert(det.UPLOAD_FNAME_PIECES, "UPLOAD_FNAME_PIECES exported")

local src = assert(io.open("configs/lua/cfm_waf_detectors.lua")):read("*a")
local fn_start = assert(src:find("local function bad_fname(fname)", 1, true), "bad_fname found")
local fn_end = assert(src:find("\n    return nil\n  end\n", fn_start, true), "bad_fname end found")
local body = src:sub(fn_start, fn_end)

-- The literal text a Lua pattern needs: drop anchors, classes and the char
-- before an optional `?`; `%.` is a dot.
-- The longest run of characters a Lua pattern needs verbatim: a class, an
-- unescaped `.`, an anchor or a char quantified by `*`, `-`, `?` breaks it
-- (`+` keeps one copy), `%x` is a literal x.
local function literal(pat)
  local runs, cur, i, n = {}, {}, 1, #pat
  local function cut() runs[#runs + 1] = table.concat(cur); cur = {} end
  while i <= n do
    local c, lit = pat:sub(i, i), nil
    if c == "[" then
      local j = i + 1
      if pat:sub(j, j) == "^" then j = j + 1 end
      if pat:sub(j, j) == "]" then j = j + 1 end
      while j <= n and pat:sub(j, j) ~= "]" do
        if pat:sub(j, j) == "%" then j = j + 1 end
        j = j + 1
      end
      i = j + 1; cut()
    elseif c == "%" then
      local e = pat:sub(i + 1, i + 1)
      if e:match("%a") then cut() else lit = e end   -- %d, %w … are classes
      i = i + 2
    elseif c == "." or c == "^" or c == "$" then
      cut(); i = i + 1
    else
      lit = c; i = i + 1
    end
    if c == "[" or (c == "%" and not lit) or c == "." then
      if pat:sub(i, i):match("[%*%-%?%+]") then i = i + 1 end
    end
    if lit then
      local q = pat:sub(i, i)
      if q == "*" or q == "-" or q == "?" then cut(); i = i + 1
      elseif q == "+" then cur[#cur + 1] = lit; cut(); i = i + 1
      else cur[#cur + 1] = lit end
    end
  end
  cut()
  local best = ""
  for _, r in ipairs(runs) do if #r > #best then best = r end end
  return best
end

local checked, failed = 0, 0
-- every string-literal pattern in bad_fname: `x:match("…")`, `x:find("…")`
-- on any receiver, named("…"), whole("…")
for _, form in ipairs({ ':match%("([^"]+)"%)', ':find%("([^"]+)"', '%f[%w]named%("([^"]+)"%)', '%f[%w]whole%("([^"]+)"%)' }) do
  for pat in body:gmatch(form) do
    local lit = literal(pat)
    local ok = false
    for _, p in ipairs(pieces) do if lit:find(p, 1, true) then ok = true; break end end
    checked = checked + 1
    if not ok then failed = failed + 1; print("FAIL: matcher " .. pat .. " (literal " .. lit .. ") holds no piece") end
  end
end
if checked < 30 then failed = failed + 1; print("FAIL: only " .. checked .. " matchers found in bad_fname (parser out of step?)") end

local h = { ["content-type"] = "multipart/form-data; boundary=b" }
local function up(fname)
  return det.detect_upload_filename('--b\r\nContent-Disposition: form-data; name="f"; filename="' .. fname .. '"\r\n\r\nx\r\n--b--\r\n', h)
end
for _, n in ipairs({ "shell.php", "x.PHP7", "a.phtml", "a.pht", "a.phar.jpg", "a.aspx", "a.asax", "a.asmx", "a.ascx",
    "a.jspx", "a.cer", "a.cdx", "a.war", "A.class", "a.exe", "a.sh", "a.cgi", "a.pl", ".htaccess", ".htpasswd",
    ".env", "user.ini", "php.ini", "web.config", "x%2f.env", "%2ehtaccess", "shell&#46;php" }) do
  checked = checked + 1
  if not up(n) then failed = failed + 1; print("FAIL: " .. n .. " not caught") end
end
for _, n in ipairs({ "photo.jpg", "report.pdf", "company.pharma.pdf", "Q3.environmental-report.pdf" }) do
  checked = checked + 1
  if up(n) then failed = failed + 1; print("FAIL: " .. n .. " caught") end
end

if failed > 0 then print(failed .. " failure(s)"); os.exit(1) end
print("cfm_waf_upload_fname_pieces_test: ok (" .. checked .. " checks)")
