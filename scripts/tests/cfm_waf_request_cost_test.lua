-- What one request may cost the edge. A worker serves nobody else while the
-- WAF reads a request, and a Lua pattern that tries again from every byte of a
-- long run reads that run once per byte: seconds, for what one client may send.
-- Each request below took cfm 2026.12.23 from 0.2 s to 30 s; read once, it
-- takes a few ms. waf.check runs whole, with every rule in its default mode, so
-- the test holds whichever detector does the reading. (The scans rewritten
-- before that: cfm_waf_linear_scan_test.lua.)
--
-- The rewritten matches must also still answer: the cases at the end.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local N = 30000      -- the WAF reads 32 KB of a body; a request line may be 64 KB
local LIMIT = 120    -- ms; 1 to 20 measured
local FORM = "application/x-www-form-urlencoded"
local MP = "multipart/form-data; boundary=b"
local CART = "/rest/V1/guest-carts/1/items"

local function run(s, n) return s:rep(math.floor((n or N) / #s)) end
local function part(cd, v)
  return "--b\r\nContent-Disposition: form-data; " .. cd .. "\r\n\r\n" .. (v or "x") .. "\r\n--b--\r\n"
end

local function request(r)
  local h = {
    ["user-agent"] = "Mozilla/5.0", accept = "*/*", host = r.host,
    ["content-type"] = r.ct, ["transfer-encoding"] = r.te,
    ["content-length"] = r.body and not r.te and tostring(#r.body) or nil,
  }
  return {
    uri = r.uri or "/index.php", args = r.args or "", method = r.body and "POST" or "GET",
    host = r.host or "example.com", ip = "203.0.113.9", headers = h, body = r.body or "",
  }
end

-- The faster of two: a runner's pause is not the WAF's cost.
local function took(fn)
  local best = math.huge
  for _ = 1, 2 do
    local t0 = os.clock()
    fn()
    best = math.min(best, (os.clock() - t0) * 1000)
    if best < LIMIT then break end
  end
  return best
end

for _, c in ipairs({
  -- the last piece of a name, after a long one
  { "a long path segment",        { uri = "/" .. run("a") .. "/x" } },
  { "a long file name",           { ct = MP, body = part('name="f"; filename="' .. run("a") .. '/x"') } },
  { "a long customer file name",  { uri = "/customer/address_file/upload", ct = MP,
                                    body = part('name="f"; filename="' .. run("a") .. '/x"') } },
  { "a long XML element prefix",  { uri = CART, ct = "text/xml", body = "<" .. run("a") .. ":x>" } },
  { "a long XML attribute prefix", { uri = CART, ct = "text/xml", body = "<q " .. run("a") .. ":x=1>" } },
  { "a long transfer coding",     { ct = FORM, te = run("a") .. ", x", body = "x" } },
  -- blanks two parts of a pattern may both take
  { "blanks in an XML tag",       { uri = CART, ct = "text/xml", body = "<" .. run("\n") } },
  { "blanks after filename",      { ct = MP, body = part('name="a"; filename="a.jpg"', "filename" .. run(" ")) } },
  { "blanks in the host",         { host = "a" .. run(" ") .. "a" } },
  { "blanks after chr()||",       { args = "q=chr(0)||" .. run("+") .. "x" } },
  { "blanks after chr()+",        { args = "q=chr(0)+" .. run(" ") .. "x" } },
  -- openers without their end
  { "brackets in a form name",    { uri = CART, ct = FORM, body = run("[") .. "=1" } },
  { "brackets in a query name",   { uri = CART, ct = FORM, body = "a=1", args = run("[") .. "=1" } },
  { "on, on, on",                 { ct = FORM, body = "q=<" .. run("on") } },
  { "dashes in a boundary",       { ct = "multipart/form-data; boundary=" .. run("-") .. "%", body = "x" } },
}) do
  local r = request(c[2])
  local ms = took(function() waf.check(r) end)
  check(ms < LIMIT, ("%s: %.0f ms (limit %d)"):format(c[1], ms, LIMIT))
end

-- cfm.lua decides by the path whether a POST's body is read, before the WAF.
do
  local H = dofile("scripts/tests/cfm_lua_harness.lua")
  local fake = { enabled = function() return true end, check = function() return false end }
  local function post(uri)
    return H.run{ method = "POST", uri = uri, body = "a=1", waf_fake = fake,
                  vars = { http_content_type = "application/octet-stream", http_content_length = "9999999" } }
  end
  local ms = took(function() post(("/files/"):rep(9000) .. "x") end)
  check(ms < LIMIT, ("a POST to /files//files//…: %.0f ms (limit %d)"):format(ms, LIMIT))
  check(post("/a/files/b.phpx").reads == 1, "a POST below /files/ that names .php: read")
  check(post("/a/files/b.txt").reads == 0, "a POST below /files/ that does not: streamed")
  check(post("/a.phpx/files/b").reads == 0, "a POST with .php before /files/ only: streamed")
end

-- ── The rewritten matches answer as they did ────────────────────────────────
local function fname(cd) return { ct = MP, body = part(cd) } end
for _, c in ipairs({
  { { uri = "/a/b/c99.php" }, "WAF_WEBSHELL:PATH:c99.php" },
  { { uri = "/c99.php/x" }, nil },
  { { uri = "/x/.env~" }, "WAF_SECRET_FILE:ENV" },
  { { uri = "/.env" }, "WAF_SECRET_FILE:ENV" },
  { fname("name=f; filename * = a.php"), "WAF_UPLOAD_FNAME:UPLOAD_FNAME:php:a.php" },
  { fname("name=f; filename = a.php"), "WAF_UPLOAD_FNAME:UPLOAD_FNAME:php:a.php" },
  { { ct = FORM, te = "chunked, identity", body = "x" }, "WAF_HTTP_SMUGGLING:MULTI_TE" },
  { { ct = FORM, te = "gzip, chunked ", body = "x" }, nil },
  { { ct = FORM, te = "chunked, ,", body = "x" }, nil },
  { { args = "q=<img src=x onerror =alert(1)>" }, "WAF_XSS" },
  { { args = "q=1) and 1=(chr(113)||chr(106))" }, "WAF_SQLI_SHAPE:CHR_CONCAT" },
  { { args = "q=1) and 1=(chr(113)|| ( chr(106)))" }, "WAF_SQLI_SHAPE:CHR_CONCAT" },
  { { args = "q=1 and char(113) + ( char(106)" }, "WAF_SQLI_SHAPE:CHR_CONCAT" },
  { { args = "q=1 and char(113)+char(106)" }, "WAF_SQLI_SHAPE:CHR_CONCAT" },
  { { ct = FORM, body = "q=<?php $_SERVER ['HTTP_X'] ('id');" }, "WAF_BACKDOOR:SG_SERVER_HTTP_CALL" },
  { { ct = FORM, body = "q=<?php $_SERVER['REQUEST_URI'] ('id');" }, nil },
  { { ct = "multipart/form-data; boundary=----=_x", body = "x" }, nil },
  { { ct = "multipart/form-data; boundary=--a<b", body = "x" }, "WAF_CT_ANOMALY:CT_BAD_BOUNDARY" },
  { { args = "q=;echo+a+>+'/tmp/x/shell.php')];" }, "WAF_RCE:SHELL_REDIRECT_TO_EXEC" },
}) do
  local _, reason = waf.check(request(c[1]))
  check(reason == c[2], ("%s %s %s: %s, not %s"):format(c[1].uri or "", c[1].args or "", c[1].body or "",
    tostring(reason), tostring(c[2])))
end

if fails > 0 then
  io.stderr:write(("cfm_waf request-cost tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf request cost")
