-- The CVE rules (10001 to 10045) through cfm.lua. What such a rule finds is cfm-edge's to say
-- (edge-native/0013-waf-cve-rules); here a stand-in for it, and what is cfm.lua's: that the body
-- reaches the engine however it was sent, padded or not, on a path that is not on the read list
-- too, that a hit is a 403 and is pushed, and what a client with a clearance gets.
local H = dofile("scripts/tests/cfm_lua_harness.lua")
H.real_waf()
local engine = dofile("scripts/tests/waf_engine_stub.lua")
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function desc(r)
  return ("ok=%s action=%s up=%s exit=%s err=%s"):format(tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.exited), tostring(r.err))
end
local FORM, MP = "application/x-www-form-urlencoded", "multipart/form-data; boundary=XB"

-- What it finds: a word of the body's start or its end (32 KB is what cfm.lua hands over), or a
-- body it did not get
local seen
engine.says(function(q)
  seen = q
  local list = {}
  local function add(cond, ...) if cond then list[#list + 1] = { ... } end end
  add(q.uri:find("^/soap") and q.body:find("base64EncodedData", 1, true), 10027, "FILE_INFO")
  add(q.body:find("revslider_ajax_action", 1, true), 10005, "UPDATE_PLUGIN")
  add(q.body:find("sess_e2e", 1, true), q.uri == "/customer/address_file/upload" and 10039 or 10040,
    q.uri == "/customer/address_file/upload" and "SESSION_FILE" or "OTHER_ROUTE")
  add(q.body:find("PHP_SESSION_UPLOAD_PROGRESS", 1, true), 10024, q.headers["sec-fetch-site"] == "same-origin" and "SAME_SITE" or "NO_REFERER")
  add((q.headers["user-agent"] or ""):find("php2shell", 1, true), 10023, "TOOL_UA")
  add(q.body:find("%23post_render", 1, true), 10030, "POST_RENDER")
  add(q.body:find('filename=""', 1, true), 10021, "EMPTY_FILES")
  add(q.unmeasured, 10022, "NO_CL")
  -- a body that goes on past what the engine has: by its length, or by how much came
  add(q.uri:find("/index.php", 1, true) and q.method == "POST" and (#q.body >= 32768 or q.body:find("pagenum=(1).(2)", 1, true)), 10043,
    #q.body >= 32768 and "OVERSIZE" or "PAYLOAD")
  local guest = q.body:find("_0_", 1, true)
  add(guest, 10045, "GUEST_TOKEN")
  if q.query:find("p=customizer", 1, true) then list[#list + 1] = { 10045, "TOKEN", "challenge_v2", low = true } end
  add(q.query:find("/dev/tcp/", 1, true), 322, "BASH_TCP")
  add(q.query:find("<script", 1, true), 302, "XSS")
  add(q.body:find("UNION SELECT", 1, true), 301, "SQLI")
  return list
end)

local function send(t)
  local headers = { ["content-type"] = t.ct, ["user-agent"] = t.ua or "Mozilla/5.0", host = t.host or "shop.example" }
  for k, v in pairs(t.headers or {}) do headers[k] = v end
  local vars = { http_content_type = t.ct, http_content_length = t.length and tostring(#t.body) or nil,
                 cookie_cfm_clearance = t.cleared and "good" or nil }
  if t.buffered ~= nil then vars.cfm_body_buffered = t.buffered and "1" or "" end
  return H.run{ method = t.method or "POST", uri = t.uri or "/", args = t.args or "", body = t.body or "", headers = headers, vars = vars,
                clearance = t.cleared, read_body_error = t.read_body_error }
end
local function refused(t, what)
  local r = send(t)
  check(r.ok and r.exited == 403 and r.action == "block", what .. ": refused (" .. desc(r) .. ")")
  return r
end
local function served(t, what)
  local r = send(t)
  check(r.ok and r.exited == nil and (r.action == "allow" or r.action == "logonly"), what .. ": served (" .. desc(r) .. ")")
  return r
end

-- ── A body with a length and chunked, on the paths these exploits take ──────
local OOM = "--XB\r\nContent-Disposition: form-data; name=\"f[]\"; filename=\"\"\r\n\r\n\r\n--XB--\r\n"
local PROGRESS = "--XB\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nx\r\n--XB--\r\n"
local SESS = "--XB\r\nContent-Disposition: form-data; name=\"a\"; filename=\"sess_e2e1\"\r\n\r\nx\r\n--XB--\r\n"
local CLEAN = "--XB\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nhello\r\n--XB--\r\n"
for _, t in ipairs({
  { "10021", "/", MP, OOM }, { "10024", "/", MP, PROGRESS }, { "10039", "/customer/address_file/upload", MP, SESS },
  { "10040", "/checkout/x", MP, SESS }, { "10030", "/user/register", FORM, "form_id=x&mail%5B%23post_render%5D%5B%5D=exec" },
  { "10045", "/", FORM, "customizer_session=aa_0_bb" },
}) do
  local r = refused({ uri = t[2], ct = t[3], body = t[4], buffered = true }, t[1] .. ", chunked")
  check(r.rpcs:find("ip_push", 1, true) ~= nil, t[1] .. " is pushed (" .. r.rpcs .. ")")
  refused({ uri = t[2], ct = t[3], body = t[4], buffered = true, length = true }, t[1] .. ", with a length")
  served({ uri = t[2], ct = t[3], body = t[3] == MP and CLEAN or "a=1", buffered = true }, t[1] .. ", a clean body")
  -- another rule's block on the same request changes nothing for the client
  refused({ uri = t[2], ct = t[3], body = t[4] .. "&q=1' UNION SELECT 1", buffered = true }, t[1] .. " beside 301")
end
-- off `location /` a .php path is read; a `?wc-ajax=` hides nothing
refused({ uri = "/wp-admin/async-upload.php", ct = MP, body = OOM, length = true, buffered = false }, "10021 at a .php")
refused({ uri = "/customer/address_file/upload", args = "wc-ajax=1", ct = MP, body = SESS, buffered = true }, "10039 with ?wc-ajax=")
-- padded past what is read: cfm.lua hands over the first 32 KB, and the rule that goes by size hits
for _, pad in ipairs({ 30000, 60000, 1100000 }) do
  for _, length in ipairs({ true, false }) do
    refused({ uri = "/forum/index.php", ct = FORM, body = "x=" .. ("a"):rep(pad) .. "&pagenum=(1).(2)", length = length, buffered = true },
      "10043 behind " .. pad .. " bytes, " .. (length and "with a length" or "chunked"))
    check(#seen.body == math.min(32768, pad + 18), "the body handed over: " .. #seen.body)
  end
end
-- 10023 goes by the head: before any body
refused({ method = "GET", ua = "php2shell-scanner" }, "10023 on a GET")
refused({ ct = MP, body = PROGRESS, ua = "php2shell-scanner", buffered = true, headers = { ["sec-fetch-site"] = "same-origin" } }, "10023 on its POST")
-- a tag that is only logged
served({ ct = MP, body = PROGRESS, buffered = true, headers = { ["sec-fetch-site"] = "same-origin" } }, "10024's SAME_SITE")

-- ── Magento's SOAP: a type the gate does not inspect is read for these rules ─
do
  local CART = { uri = "/soap/default", args = "services=quoteGuestCartItemRepositoryV1", ct = "application/octet-stream",
                 body = "<x><base64EncodedData>R0</base64EncodedData></x>", length = true, buffered = false }
  local r = refused(CART, "10027, octet-stream")
  check(r.reads == 1, "read for it")
  CART.uri, CART.args = "/a", ""
  r = send(CART)
  check(r.reads == 0 and r.exited == nil, "the same type elsewhere is not (" .. desc(r) .. ")")
  refused({ uri = "/soap/default", args = "services=x", ct = "text/xml", body = CART.body .. "<n>revslider_ajax_action</n>", buffered = true },
    "10027 beside 10005")
  refused({ uri = "/wp-admin/admin-ajax.php/soap", args = "services=1", ct = FORM, body = "q=1' UNION SELECT 1", buffered = true },
    "the gate's own reads keep their rules")
end

-- which call that is (cfm.lua asks before it reads)
do
  local soap = require("cfm_waf_util").magento_soap_call
  for _, t in ipairs({ { "/soap/default", "services=a" }, { "/soap", "x=1&services[]=a" }, { "/shop/soap/", "wsdl&services=a" }, { "//soap//all", "%73ervices=a" }, { "/soap", "Services=a" } }) do
    check(soap(t[1], t[2]) == true, "a SOAP call: " .. t[1] .. "?" .. t[2])
  end
  for _, t in ipairs({ { "/soap/default", "" }, { "/soap/default" }, { "/soap/default", "wsdl=1" }, { "/soapy", "services=a" }, { "/a", "services=a" }, { nil, "services=a" } }) do
    check(soap(t[1], t[2]) == false, "none: " .. tostring(t[1]) .. "?" .. tostring(t[2]))
  end
end

-- ── 10022: a multipart body without a length that nobody read ───────────────
do
  local H3 = "http3 requests are not supported without content-length header"
  local r = served({ uri = "/wp-login.php", ct = MP, body = CLEAN, buffered = false }, "chunked to an allowlisted .php")
  check(r.reads == 1, "it is read: " .. tostring(r.reads))
  served({ ct = MP, body = CLEAN, buffered = true }, "chunked on `location /`")
  refused({ uri = "/wp-login.php", ct = MP, body = CLEAN, buffered = false, read_body_error = H3 }, "one that could not be read")
  r = refused({ uri = "/sysadmin/", ct = MP, body = CLEAN, buffered = false }, "a streaming path")
  check(r.reads == 0, "it is not read: " .. tostring(r.reads))
  served({ uri = "/sysadmin/", ct = MP, body = CLEAN }, "a conf that does not say whether nginx buffers")
  served({ uri = "/sysadmin/", ct = MP, body = CLEAN, buffered = false, length = true }, "with a length")
end

-- ── A client that solved a challenge ────────────────────────────────────────
refused({ args = "q=<script>alert(1)</script>", ct = MP, body = OOM, buffered = true, cleared = true }, "cleared, 302 beside 10021")
for _, cleared in ipairs({ false, true }) do
  refused({ args = "p=customizer", ct = FORM, body = "customizer_session=aa_0_bb", buffered = true, cleared = cleared },
    "10045's POST with p=customizer in the query, cleared=" .. tostring(cleared))
end
do
  local r = send({ method = "GET", uri = "/index.php", args = "p=customizer" })
  check(r.ok and (r.action == "challenge_v2" or r.action == "challenge"), "10045's TOKEN: challenged (" .. desc(r) .. ")")
  r = send({ method = "GET", uri = "/index.php", args = "p=customizer", cleared = true })
  check(r.ok and r.exited ~= 403 and r.action ~= "block", "TOKEN of a cleared visitor: served (" .. desc(r) .. ")")
  r = send({ method = "GET", uri = "/index.php", args = "p=customizer&x=/dev/tcp/1", cleared = true })
  check(r.ok and r.exited == 403, "but not with a reverse shell beside it (" .. desc(r) .. ")")
end

-- ── What cfm_body said of the body reaches the WAF (418 to 420 have nothing else) ──
for _, resumed in ipairs({ false, true }) do
  local got = "not asked"
  local fake = { enabled = function() return true end, check = function(c) got = c.body_facts_line return false end,
                 native_replay = function(b) return b == "a=1" and "v=1 of the one put back" or nil end }
  local r = H.run{ method = "POST", uri = "/wp-login.php", body = "a=1", waf_fake = fake, headers = { ["content-type"] = FORM },
    ctx_init = resumed and function(c) c.cfm_resumed_post, c.cfm_resumed_body = true, "a=1" end or nil,
    vars = { http_content_type = FORM, http_content_length = "3", cfm_body_facts = "v=1 as it came" } }
  check(r.ok and got == (resumed and "v=1 of the one put back" or "v=1 as it came"), "the facts line, put back=" .. tostring(resumed) .. ": " .. tostring(got))
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_e2e_test: ok")
