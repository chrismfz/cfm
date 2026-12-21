-- Tests for log-cfm.lua's form-facts column (idx 15; docs/form-abuse.md §4,
-- P9 F0, shadow): the gate is a superset of the endpoint table, the body's
-- field NAMES (never values) are read as PHP reads them, li / aj / j, and the
-- line keeps its old shape for every other request.

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. tostring(msg) .. "\n")
end

local sent, timers = {}, {}
local function unesc(x) return (x:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)) end
_G.ngx = {
  now = function() return 1000 end, log = function() end,
  WARN = 1, ERR = 0, INFO = 2, DEBUG = 3,
  var = {}, header = {}, shared = {},
  timer = { at = function(_, cb, kind) timers[#timers + 1] = { cb = cb, kind = kind }; return true end },
  socket = { tcp = function()
    return {
      settimeouts = function() end, connect = function() return true end,
      send = function(_, p) sent[#sent + 1] = p; return true end,
      setkeepalive = function() return true end, close = function() end,
    }
  end },
  unescape_uri = unesc,
  decode_base64 = function() return nil end,
  re = { find = function() return nil end, match = function() return nil end, gsub = function(s) return s end },
}
-- ngx.crc32_long: a real CRC-32 (IEEE), as ngx_lua's
do
  local bit = require("bit")
  local tbl = {}
  for i = 0, 255 do
    local c = i
    for _ = 1, 8 do
      if bit.band(c, 1) == 1 then c = bit.bxor(bit.rshift(c, 1), 0xEDB88320) else c = bit.rshift(c, 1) end
    end
    tbl[i] = c
  end
  ngx.crc32_long = function(str)
    local c = 0xFFFFFFFF
    for i = 1, #str do
      c = bit.bxor(bit.rshift(c, 8), tbl[bit.band(bit.bxor(c, str:byte(i)), 0xFF)])
    end
    c = bit.bxor(c, 0xFFFFFFFF)
    if c < 0 then c = c + 4294967296 end
    return c
  end
end
ngx.req = {
  get_uri_args = function() return {} end,
  get_headers = function() return ngx._headers or {} end,
  get_body_data = function() return ngx._body end,
}

-- the stack's JA4N comes from cfm_ja4 (the ssl_client_hello hook): a stub
package.loaded.cfm_ja4 = { lookup = function() return _G.__ja4, _G.__ja4n, _G.__qtp end }
local m = require("log-cfm")
local gate, ff = m._form_gate, m._form_field

-- ── The gate takes every pattern of the endpoint table ───────────────────────
-- A pattern's '*' stands for any text (traffic_rules.go wildcardMatch); the
-- gate must take the shortest URL each pattern matches, so it takes them all.
local fx = assert(io.open("scripts/tests/fixtures/form_abuse_challenge.txt", "r"))
local npat = 0
for line in fx:lines() do
  local p = line:match("^pattern\t(.+)$")
  if p then
    npat = npat + 1
    local url = p:gsub("%*", "")
    check(gate(url), "the form gate misses the recipe pattern " .. p .. " (" .. url .. ")")
  end
end
fx:close()
check(npat > 50, "read the fixture's patterns (" .. npat .. ")")
-- Every "known" line of the daemon's endpoint table (form_abuse_endpoints.go;
-- the recipe lines plus CFM's newsletter / contact additions): a POST the
-- daemon would count must carry the facts.
local fe = assert(io.open("scripts/tests/fixtures/form_endpoints.txt", "r"))
local nknown = 0
for line in fe:lines() do
  local p = line:match("^known\t[^\t]+\t([^\t]+)\t")
  if p then
    nknown = nknown + 1
    local url = p:gsub("%*", "")
    check(gate(url), "the form gate misses the endpoint table's " .. p .. " (" .. url .. ")")
  end
end
fe:close()
check(nknown > 90, "read the endpoint table's known lines (" .. nknown .. ")")
-- The endpoint table's additions beyond the recipe (form_abuse.go).
for _, url in ipairs({
  "/wp-admin/admin-ajax.php?action=tnp&na=s", "/?na=s", "/?na=ajaxsub", "/wp-json/contact-form-7/v1/contact-forms/12/feedback",
  "/my-account/", "/my-account/?action=register", "/%CE%BF-%CE%BB%CE%BF%CE%B3%CE%B1%CF%81%CE%B9%CE%B1%CF%83%CE%BC%CF%8C%CF%82-%CE%BC%CE%BF%CF%85/",
  "/%CE%B5%CF%80%CE%B9%CE%BA%CE%BF%CE%B9%CE%BD%CF%89%CE%BD%CE%AF%CE%B1/", "/epikinonia/", "/REGISTER/",
  "/wp-login.php?action=rp&key=x", "/wp-login.php?action=resetpass", "/eggrafi", "/%CE%B5%CE%B3%CE%B3%CF%81%CE%B1%CF%86%CE%AE/",
}) do
  check(gate(url), "the form gate misses " .. url)
end
-- Most POSTs stop at the gate.
for _, url in ipairs({
  "/wp-admin/admin-ajax.php?action=heartbeat", "/?wc-ajax=get_refreshed_fragments", "/wp-comments-post.php",
  "/wp-login.php", "/xmlrpc.php", "/wp-cron.php?doing_wp_cron=1", "/cart/", "/?wc-ajax=checkout",
}) do
  check(not gate(url), "the form gate should not take " .. url)
end

-- ── The value ────────────────────────────────────────────────────────────────
local LI = "wordpress_logged_in_0123abcd=bob%7C1790000000%7CtOkEn%7Chm4c; path=/; secure; HttpOnly"
local function run(method, uri, body, headers, resp)
  ngx._headers = headers or {}
  ngx._body = body
  ngx.header = resp or {}
  return ff({ request_method = method, request_uri = uri })
end
local FORM = { ["content-type"] = "application/x-www-form-urlencoded", ["sec-fetch-mode"] = "navigate" }

check(run("GET", "/my-account/", nil, FORM) == nil, "a GET has no form column")
check(run("POST", "/wp-comments-post.php", "a=b", FORM) == nil, "a POST the gate refuses has none")

local v = run("POST", "/my-account/?action=register",
  "email=victim%40x.gr&woocommerce-register-nonce=abc&_wp_http_referer=%2Fmy-account%2F&register=Register", FORM,
  { ["Set-Cookie"] = { LI } })
check(v == "b=1;ac=1;aj=0;j=0;f=email,register,woocommerce-register-nonce",
  "a WooCommerce registration that created an account: " .. tostring(v))
check(not v:find("victim", 1, true), "never a value")

v = run("POST", "/my-account/", "username=bob&password=x&woocommerce-login-nonce=n&login=Log+in", FORM, {})
check(v == "b=1;ac=0;aj=0;j=0;f=login,password,username,woocommerce-login-nonce", "the login form on the same page: " .. tostring(v))

v = run("POST", "/my-account/?email=q", "a=b", FORM, {})
check(v == "b=1;ac=0;aj=0;j=0;f=", "a query field is not read (no args string is passed): " .. tostring(v))

v = run("POST", "/my-account/", "email=a%40b.c&" .. string.rep("x", 65536), FORM, {})
check(v == "b=0;ac=0;aj=0;j=0;f=", "a body over FORM_BODY_MAX is not read: b=0 (" .. tostring(v) .. ")")

v = run("POST", "/my-account/", nil, FORM, {})
check(v == "b=0;ac=0;aj=0;j=0;f=", "no body to read: b=0 (unknown), never an empty form: " .. tostring(v))

v = run("POST", "/wp-admin/admin-ajax.php?action=tnp&na=s", "ne=a%40b.c&nn=Bob",
  { ["content-type"] = "application/x-www-form-urlencoded", ["x-requested-with"] = "XMLHttpRequest" }, {})
check(v == "b=1;ac=0;aj=1;j=0;f=ne,nn", "a newsletter AJAX subscribe: " .. tostring(v))

v = run("POST", "/wp-json/contact-form-7/v1/contact-forms/7/feedback",
  "--XX\r\nContent-Disposition: form-data; name=\"your-email\"\r\n\r\na@b.c\r\n--XX\r\nContent-Disposition: form-data; name=\"your-message\"\r\n\r\nhi\r\n--XX--\r\n",
  { ["content-type"] = "multipart/form-data; boundary=XX", ["sec-fetch-mode"] = "cors" }, {})
check(v == "b=1;ac=0;aj=1;j=0;f=your-email,your-message", "a CF7 REST submit (multipart, fetch): " .. tostring(v))

v = run("POST", "/register", '{"email":"a@b.c"}', { ["content-type"] = "application/json" }, {})
check(v == "b=1;ac=0;aj=1;j=1;f=", "a JSON body: j=1, aj=1, no form fields: " .. tostring(v))

-- A header read cut at 1000 lines is an unknown, never "no fields".
do
  local saved = ngx.req.get_headers
  ngx.req.get_headers = function() return FORM, "truncated" end
  v = run("POST", "/register", "email=a%40b.c", FORM, {})
  check(v == "b=0;ac=0;aj=0;j=0;f=", "truncated headers: b=0 (" .. tostring(v) .. ")")
  ngx.req.get_headers = saved
end
-- "json" inside a multipart boundary is not a JSON body.
v = run("POST", "/register",
  "--json\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\na\r\n--json--\r\n",
  { ["content-type"] = "multipart/form-data; boundary=json", ["sec-fetch-mode"] = "navigate" }, {})
check(v == "b=1;ac=0;aj=0;j=0;f=email", "a boundary named json: j=0 (" .. tostring(v) .. ")")
v = run("POST", "/register", '{"a":1}', { ["content-type"] = "application/vnd.api+json" }, {})
check(v:find(";j=1;", 1, true), "a +json media type is JSON (" .. tostring(v) .. ")")
-- Every field name present: the value still fits FORM_MAX (the flags come
-- first, so a cut could only lose names).
do
  local parts = {}
  for _, n in ipairs({ "register", "login", "email", "user_email", "username", "user_login", "password", "pwd",
    "log", "user_pass", "woocommerce-register-nonce", "woocommerce-login-nonce", "woocommerce-lost-password-nonce",
    "your-email", "your-name", "your-message", "message", "subject", "ne", "nn" }) do
    parts[#parts + 1] = n .. "=1"
  end
  v = run("POST", "/register", table.concat(parts, "&"), FORM, {})
  check(v:find("^b=1;ac=0;aj=0;j=0;f=") ~= nil, "flags first (" .. v .. ")")
  check(select(2, v:gsub(",", ",")) == 19 and v:sub(-9) == "your-name",
        "all 20 names fit FORM_MAX (" .. #v .. " bytes: " .. v .. ")")
end

-- ── admin-ajax forms: the body's action (aa) ─────────────────────────────────
-- The edge's list is the endpoint table's admin-ajax action lines (the
-- daemon's kinds): one list, two copies, pinned equal here.
do
  local want = {}
  local fe2 = assert(io.open("scripts/tests/fixtures/form_endpoints.txt", "r"))
  for line in fe2:lines() do
    local a = line:match("^known\t[^\t]+\t/%*wp%-admin/admin%-ajax%.php%?action=([^&\t]+)\t")
    if a then want[a] = true end
  end
  fe2:close()
  local n = 0
  for a in pairs(want) do
    n = n + 1
    check(m._AJAX_FORM_ACTIONS[a], "the endpoint table's admin-ajax action " .. a .. " is not on AJAX_FORM_ACTIONS")
  end
  for a in pairs(m._AJAX_FORM_ACTIONS) do
    check(want[a], "AJAX_FORM_ACTIONS' " .. a .. " has no known line in form_endpoints.txt")
    check(a:match("^[a-z0-9_-]+$"), "an action is [a-z0-9_-] only: " .. a)
  end
  check(n >= 9, "read the table's admin-ajax action lines (" .. n .. ")")
end
local AJ = { ["content-type"] = "application/x-www-form-urlencoded", ["x-requested-with"] = "XMLHttpRequest" }
-- the gate: a listed query action, and every admin-ajax path is flagged
check(gate("/wp-admin/admin-ajax.php?action=wpforms_submit"), "the gate takes a listed query action")
check(gate("/blog/WP-ADMIN/admin-ajax.php?x=1&action=nf_ajax_submit"), "a subdirectory install, any case")
check(not gate("/wp-admin/admin-ajax.php?action=wpforms_submit&action=heartbeat"), "the query's LAST action decides")
check(select(2, gate("/wp-admin/admin-ajax.php")) == true, "an admin-ajax path is flagged for the body read")
check(select(2, gate("/wp-admin/admin-ajax.php.bak")) == false, "the exact suffix only")
check(select(2, gate("/register")) == false, "not admin-ajax")

-- urlencoded, ungated (no query): a listed body action takes it
v = run("POST", "/wp-admin/admin-ajax.php", "wpforms%5Bfields%5D%5B1%5D=a%40b.c&action=wpforms_submit&page_url=x", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=", "a WPForms AJAX submit (urlencoded): " .. tostring(v))
-- multipart
v = run("POST", "/wp-admin/admin-ajax.php",
  "--XX\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\na@b.c\r\n--XX\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\nforminator_submit_form_custom-forms\r\n--XX--\r\n",
  { ["content-type"] = "multipart/form-data; boundary=XX", ["sec-fetch-mode"] = "cors" }, {})
check(v == "b=1;ac=0;aj=1;j=0;aa=forminator_submit_form_custom-forms;f=email", "a Forminator submit (multipart): " .. tostring(v))
-- an unlisted body action, ungated: no column, the line as it was
check(run("POST", "/wp-admin/admin-ajax.php", "action=heartbeat&interval=60&data%5Bx%5D=1", AJ, {}) == nil,
  "a heartbeat keeps its line")
check(run("POST", "/wp-admin/admin-ajax.php?action=heartbeat", "interval=60", AJ, {}) == nil,
  "no body action, no listed query action: no column")
-- a forged value: never written (a ';' / '=' / TAB would forge fields)
check(run("POST", "/wp-admin/admin-ajax.php", "action=wpforms_submit%3Bf%3Dx", AJ, {}) == nil, "a forged value is never written")
check(run("POST", "/wp-admin/admin-ajax.php", "action=WPFORMS_SUBMIT", AJ, {}) == nil, "case-sensitive (WordPress' hook name is)")
-- the edge writes the body's listed action whatever the query says (the
-- daemon decides: a query action keeps its key, form_abuse.go)
v = run("POST", "/wp-admin/admin-ajax.php?action=heartbeat", "action=fluentform_submit&data=x", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;aa=fluentform_submit;f=", "a listed body action under another query action: " .. tostring(v))
-- an unlisted body action never writes aa: the line is what it was before
-- aa (a crafted field must not hide the Newsletter's tnp endpoint)
v = run("POST", "/wp-admin/admin-ajax.php?action=wpforms_submit", "action=heartbeat", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;f=", "an unlisted body action under a listed query one: " .. tostring(v))
v = run("POST", "/wp-admin/admin-ajax.php?action=tnp&na=s", "action=tnp&ne=a%40b.c", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;f=ne", "the Newsletter's own body action: " .. tostring(v))
v = run("POST", "/wp-admin/admin-ajax.php?action=tnp&na=s", "ACTION=x&ne=a%40b.c", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;f=ne", "a different-case name: no aa: " .. tostring(v))
-- the query's action alone (no body action): no aa, the daemon keys on the query
v = run("POST", "/wp-admin/admin-ajax.php?action=wpforms_submit", "email=a%40b.c", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;f=email", "a listed query action with no body action: " .. tostring(v))
-- several body actions that disagree (a decoy past max_input_vars): no aa
v = run("POST", "/wp-admin/admin-ajax.php?action=wpforms_submit", "action=wpforms_submit&action=heartbeat", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;f=", "disagreeing body actions write no aa: " .. tostring(v))
check(run("POST", "/wp-admin/admin-ajax.php", "action=wpforms_submit&action=heartbeat", AJ, {}) == nil,
  "and take no ungated POST")
v = run("POST", "/wp-admin/admin-ajax.php?action=nf_ajax_submit", "action=", AJ, {})
check(v == "b=1;ac=0;aj=1;j=0;f=", "an empty body action: " .. tostring(v))
-- a body over FORM_BODY_MAX: b=0 and no aa (unknown); ungated it has no column
v = run("POST", "/wp-admin/admin-ajax.php?action=wpforms_submit", "action=wpforms_submit&x=" .. string.rep("x", 65536), AJ, {})
check(v == "b=0;ac=0;aj=1;j=0;f=", "a body over FORM_BODY_MAX: b=0, no aa (" .. tostring(v) .. ")")
check(run("POST", "/wp-admin/admin-ajax.php", "action=wpforms_submit&x=" .. string.rep("x", 65536), AJ, {}) == nil,
  "ungated, an unread body takes no column")
-- a JSON body: PHP registers no $_POST, so no body action
check(run("POST", "/wp-admin/admin-ajax.php", '{"action":"wpforms_submit"}', { ["content-type"] = "application/json" }, {}) == nil,
  "a JSON body carries no PHP action")
-- `action` is never listed among the names, and not on another path
v = run("POST", "/register", "action=wpforms_submit&email=a%40b.c", FORM, {})
check(v == "b=1;ac=0;aj=0;j=0;f=email", "no aa off admin-ajax: " .. tostring(v))
-- every name plus the longest action: FORM_MAX may cut the names (no real
-- form posts all 20), never the flags or aa, which come before f
do
  local longest = ""
  for a in pairs(m._AJAX_FORM_ACTIONS) do if #a > #longest then longest = a end end
  local parts = { "action=" .. longest }
  for _, n in ipairs({ "register", "login", "email", "user_email", "username", "user_login", "password", "pwd",
    "log", "user_pass", "woocommerce-register-nonce", "woocommerce-login-nonce", "woocommerce-lost-password-nonce",
    "your-email", "your-name", "your-message", "message", "subject", "ne", "nn" }) do
    parts[#parts + 1] = n .. "=1"
  end
  v = run("POST", "/wp-admin/admin-ajax.php", table.concat(parts, "&"), AJ, {})
  check(#v <= 240 and v:find("^b=1;ac=0;aj=1;j=0;aa=" .. longest:gsub("%-", "%%-") .. ";f=email,") ~= nil,
    "the cut loses names only (" .. #v .. " bytes: " .. v .. ")")
end

-- ── The line ─────────────────────────────────────────────────────────────────
local function line_for(var, body, headers, resp)
  ngx._headers, ngx._body, ngx.header = headers or {}, body, resp or {}
  ngx.var = var
  local before = #sent
  m.log()
  for _, t in ipairs(timers) do t.cb(false, t.kind) end
  timers = {}
  return sent[#sent] ~= nil and #sent > before and sent[#sent] or nil
end
local base = { msec = "1000.000", remote_addr = "203.0.113.9", host = "x.gr", server_protocol = "HTTP/2.0",
  status = "302", body_bytes_sent = "0", request_time = "0.1", upstream_response_time = "0.1",
  cfm_upstream = "cfm_apache", cfm_bypass_ip = "0", scheme = "https" }
local function var(method, uri)
  local t = {}
  for k, x in pairs(base) do t[k] = x end
  t.request_method, t.request_uri = method, uri
  return t
end
local function cols(l) local t = {} for c in (l:gsub("\n$", "") .. "\t"):gmatch("([^\t]*)\t") do t[#t + 1] = c end return t end

local l = line_for(var("POST", "/my-account/?action=register"), "email=a%40b.c&register=1", FORM, {})
local c = cols(l)
check(#c == 16 and c[15] == "-" and c[16] == "b=1;ac=0;aj=0;j=0;f=email,register",
  "a form POST that is not a login: the login column (0-based 14) is '-', the form column (0-based 15) the facts (" .. l .. ")")

l = line_for(var("POST", "/wp-login.php?action=register"), "user_login=bob&user_email=a%40b.c", FORM, {})
c = cols(l)
check(#c == 16 and c[15]:find("^WP_LOGIN;") and c[16] == "b=1;ac=0;aj=0;j=0;f=user_email,user_login",
  "wp-login.php?action=register carries both columns (" .. l .. ")")

l = line_for(var("GET", "/my-account/"), nil, FORM, {})
check(#cols(l) == 14, "every other line keeps 14 columns (" .. l .. ")")

-- ── Column 16: the extension object (ingest_ext.go, SHADOW) ─────────────────
-- Always the 17th field when sent; 14 and 15 are "-" where they carry nothing.
do
  local v = var("GET", "/")
  v.connection_requests, v.https, v.ssl_session_reused = "1", "on", "r"
  l = line_for(v, nil, FORM, {})
  c = cols(l)
  check(#c == 17 and c[15] == "-" and c[16] == "-" and c[17] == '{"sf":16,"cr":1,"rs":1,"ck":0,"al":"n","ac":"n"}',
    "a GET with the readings: 17 fields, 14/15 '-' (" .. l .. ")")
  v.ssl_session_reused = "."
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":1,"rs":0,"ck":0,"al":"n","ac":"n"}', "a full handshake: rs 0 (" .. tostring(c[17]) .. ")")
  -- a keep-alive request (cr > 1): no rs and no stack (read on cr = 1 only)
  v.connection_requests = "3"
  _G.__ja4n = "t13d1516h2_8daaf6152771_bc9a4605e104"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":3,"ck":0,"al":"n","ac":"n"}', "cr 3: no rs, no stack (" .. tostring(c[17]) .. ")")
  _G.__ja4n = nil
  v.connection_requests = "1"
  v.https, v.connection_requests = "", "1"
  c = cols(line_for(v, nil, FORM, {}))
  check(#c == 17 and c[17] == '{"cr":1,"ck":0,"al":"n","ac":"n"}', "plain HTTP: no rs (" .. tostring(c[17]) .. ")")
  v.connection_requests = "abc"
  check(#cols(line_for(v, nil, FORM, {})) == 14, "an unreadable cr and no TLS: no column, 14 fields")
  v.connection_requests = "0"
  check(#cols(line_for(v, nil, FORM, {})) == 14, "cr 0 is out of range: no column")
  -- relayed by a trusted proxy (realip rewrote the address): the connection
  -- is the proxy's, so none of its readings
  v.connection_requests, v.https, v.ssl_session_reused = "9", "on", "r"
  v.remote_addr, v.realip_remote_addr = "198.51.100.7", "172.70.1.1"
  -- only the visitor's headers, marked px; $https (the proxy's hop) is not
  -- the TLS bit, CF-Visitor's scheme is
  c = cols(line_for(v, nil, FORM, {}))
  check(#c == 17 and c[17] == '{"px":1,"ck":0,"al":"n","ac":"n"}', "a proxied request: px and cookies only, no connection readings (" .. tostring(c[17]) .. ")")
  v.http_cf_visitor = '{"scheme":"https"}'
  v.http_sec_fetch_mode, v.http_sec_ch_ua = "navigate", '"Chromium";v="131"'
  v.http_cookie = "wp_lang=el; cfm_clearance=x; _ga=1"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"px":1,"sf":26,"ck":2,"al":"n","ac":"n"}', "proxied over https: the visitor's bits and cookies (" .. tostring(c[17]) .. ")")
  v.http_cf_visitor = '{"scheme":"http"}'
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"px":1,"sf":10,"ck":2,"al":"n","ac":"n"}', "proxied, visitor on http: no TLS bit (" .. tostring(c[17]) .. ")")
  v.http_cf_visitor, v.http_sec_fetch_mode, v.http_sec_ch_ua, v.http_cookie = nil, nil, nil, nil
  -- the stack (step 2): JA4N, $cfm_tls_rtt, $cfm_tcpfp in cfm_tlsfp's shapes
  v.remote_addr, v.realip_remote_addr = "203.0.113.9", "203.0.113.9"
  v.connection_requests, v.https, v.ssl_session_reused = "1", "on", "."
  _G.__ja4, _G.__ja4n = "t13d1516h2_8daaf6152771_02713d6af862", "t13d1516h2_8daaf6152771_bc9a4605e104"
  v.cfm_tls_rtt, v.cfm_tcpfp = "4842/3953/1142/0", "64240_2-1-3-1-1-4_1452_8|123|d"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":1,"rs":0,"j":"t13d1516h2_8daaf6152771_bc9a4605e104","rtt":"4842/3953/1142/0","tcp":"64240_2-1-3-1-1-4_1452_8/123/d","ck":0,"al":"n","ac":"n"}',
    "the stack in the object (" .. tostring(c[17]) .. ")")
  check(not c[17]:gsub('"[a-z]+":', ""):find("[;=\t]"), "no ';', '=' or TAB")
  -- the HTTP/2 fingerprint, hashed (2026-12-14): on the connection's
  -- first request only, never the fingerprint itself
  v.cfm_h2fp = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p|1:0:256"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"tcp":"64240_2%-1%-3%-1%-1%-4_1452_8/123/d","h2":"%x%x%x%x%x%x%x%x",'), "h2 hashed after the stack (" .. tostring(c[17]) .. ")")
  check(not c[17]:find("65536", 1, true), "never the fingerprint in the clear")
  v.connection_requests = "2"
  c = cols(line_for(v, nil, FORM, {}))
  check(not c[17]:find('"h2"', 1, true), "a reused connection: no h2 (" .. tostring(c[17]) .. ")")
  v.connection_requests, v.cfm_h2fp = "1", nil
  -- qt: the QUIC transport parameters' fingerprint (cfm_ja4 qtp), right
  -- after the JA4N, on a connection's first request only, shape-checked
  _G.__qtp = "12_2334d4173f3b_0d9afe9b2f6b"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"j":"t13d1516h2_8daaf6152771_bc9a4605e104","qt":"12_2334d4173f3b_0d9afe9b2f6b","rtt":', 1, true), "qt after j (" .. tostring(c[17]) .. ")")
  v.connection_requests = "2"
  c = cols(line_for(v, nil, FORM, {}))
  check(not c[17]:find('"qt"', 1, true), "a reused connection: no qt (" .. tostring(c[17]) .. ")")
  v.connection_requests = "1"
  for _, bad in ipairs({ "12_2334D4173F3B_0d9afe9b2f6b", "12_2334d4173f3b", "1_2334d4173f3b_0d9afe9b2f6b", '12_2334d4173f3b_0d9afe9b2f6"', 42 }) do
    _G.__qtp = bad
    c = cols(line_for(v, nil, FORM, {}))
    check(not c[17]:find('"qt"', 1, true) and c[17]:find('"j":', 1, true), "a malformed qt is dropped, the JA4N kept (" .. tostring(bad) .. ")")
  end
  _G.__qtp = "12_2334d4173f3b_0d9afe9b2f6b"
  _G.__ja4n = "not-a-ja4"
  c = cols(line_for(v, nil, FORM, {}))
  check(not c[17]:find('"qt"', 1, true), "no JA4N, no qt (" .. tostring(c[17]) .. ")")
  _G.__qtp, _G.__ja4n = nil, "t13d1516h2_8daaf6152771_bc9a4605e104"
  -- an upper-case ALPN character is JA4-shaped (Go accepts it too)
  _G.__ja4n = "t13d1516A2_8daaf6152771_bc9a4605e104"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"j":"t13d1516A2_8daaf6152771_bc9a4605e104"', 1, true), "upper-case ALPN kept (" .. tostring(c[17]) .. ")")
  -- the browser-header presence bits (step 3): presence only, never a value
  v.http_sec_fetch_site, v.http_sec_fetch_mode, v.http_sec_fetch_dest, v.http_sec_ch_ua = "same-origin", "navigate", "document", '"Chromium";v="131"'
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('^{"sf":31,'), "all four headers over TLS: sf 31 (" .. tostring(c[17]) .. ")")
  check(not c[17]:find("Chromium", 1, true) and not c[17]:find("navigate", 1, true), "never a header's value")
  v.http_sec_fetch_site, v.http_sec_fetch_mode, v.http_sec_fetch_dest, v.http_sec_ch_ua = nil, nil, nil, nil
  -- site cookies (step 4): a count of names, CFM's own left out, never a name or value
  v.http_cookie = "_ga=GA1.2.3; cfm_clearance=abc; PHPSESSID=xyz; cfm_vd_loop=1; woocommerce_cart_hash=q"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"ck":3,"al":"n","ac":"n"}$'), "three site cookies, cfm_* left out (" .. tostring(c[17]) .. ")")
  check(not c[17]:find("PHPSESSID", 1, true) and not c[17]:find("xyz", 1, true), "never a cookie name or value")
  -- only the text before a pair's FIRST "=" is a name: base64 padding and
  -- "a=b=c" are one cookie each, a pair without "=" is none
  v.http_cookie = "tok=YWJj==; a=b=c; cfm_x=YWJj==; flag; =orphan"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"ck":2,"al":"n","ac":"n"}$'), "two site cookies, no phantom names (" .. tostring(c[17]) .. ")")
  -- a hostile header is read in linear time (one pattern over the whole
  -- header backtracked: 8 KB without ";" or "=" took 0.3 s per request)
  for _, hostile in ipairs({ string.rep("a", 8192), string.rep(" a", 4096), string.rep("a=", 4096), string.rep(";", 8192), string.rep("a;", 4096), string.rep("a=1;", 2048) }) do
    v.http_cookie = hostile
    local t0 = os.clock()
    for _ = 1, 20 do line_for(v, nil, FORM, {}) end
    local dt = os.clock() - t0
    check(dt < 0.2, string.format("20 hostile cookie headers (%d bytes) took %.3f s", #hostile, dt))
  end
  v.http_cookie = nil
  -- malformed values are left out, never guessed
  _G.__ja4n = "not-a-ja4"
  v.cfm_tls_rtt, v.cfm_tcpfp = "1/2/3", "64240_2_1452_8|123|q"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":1,"rs":0,"ck":0,"al":"n","ac":"n"}', "malformed stack values dropped (" .. tostring(c[17]) .. ")")
  _G.__ja4, _G.__ja4n = nil, nil
  v.cfm_tls_rtt, v.cfm_tcpfp = nil, nil
  -- $tcpinfo_rtt (step 5): microseconds, on a connection's first request only
  v.tcpinfo_rtt = "15234"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":1,"rs":0,"trt":15234,"ck":0,"al":"n","ac":"n"}', "trt on cr 1 (" .. tostring(c[17]) .. ")")
  v.connection_requests = "2"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":2,"ck":0,"al":"n","ac":"n"}', "no trt on a reused connection (" .. tostring(c[17]) .. ")")
  v.connection_requests = "1"
  for _, bad in ipairs({ "0", "-1", "abc", "60000001", "1.5e9", "15.5", "0x10" }) do
    v.tcpinfo_rtt = bad
    c = cols(line_for(v, nil, FORM, {}))
    check(not c[17]:find('"trt"', 1, true), "trt " .. bad .. " left out (" .. tostring(c[17]) .. ")")
  end
  v.tcpinfo_rtt = nil
  -- the header order (step 6): names in arrival order, Cookie / Referer /
  -- Host / x-cfm-* and the per-page headers (revalidation, reload, click,
  -- prefetch) left out, hashed; a GET for a page only
  local real_names = m.native_header_names
  local page = { "host", "user-agent", "cache-control", "cookie", "accept", "sec-fetch-user", "accept-language", "referer",
    "if-none-match", "x-cfm-tls", "accept-encoding", "pragma", "if-modified-since", "sec-purpose", "purpose" }
  m.native_header_names = function() return page end
  v.connection_requests = "3"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":3,"ho":"6cc0e47b","hn":4,"ck":0,"al":"n","ac":"n"}', "the header order (" .. tostring(c[17]) .. ")")
  check(not c[17]:find("user-agent", 1, true), "never a header name in the clear")
  -- the names come only from $cfm_hdr_names (cfm-edge patch 0007) since
  -- stage 4; the FFI reading and its comparison are gone
  -- (edge-native/0001-header-order)
  do
    local logs, real_log = {}, ngx.log
    ngx.log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end
    m.native_header_names = function() return { "host", "accept", "user-agent", "accept-language", "accept-encoding" } end
    c = cols(line_for(v, nil, FORM, {}))
    check(c[17]:find('"hn":4,', 1, true) and not c[17]:find('"ho":"6cc0e47b"', 1, true), "another list: another order (" .. tostring(c[17]) .. ")")
    check(#logs == 0, "no comparison line any more (" .. table.concat(logs, " | ") .. ")")
    ngx.log = real_log
    m.native_header_names = function() return nil end
    c = cols(line_for(v, nil, FORM, {}))
    check(c[17] == '{"sf":16,"cr":3,"ck":0,"al":"n","ac":"n"}', "an edge without 0007: no order, the line intact (" .. tostring(c[17]) .. ")")
    m.native_header_names = function() return page end
    -- the reader of the variable itself
    local saved = ngx.var
    ngx.var = { cfm_hdr_names = "host:user-agent:accept" }
    local nn = real_names()
    check(type(nn) == "table" and #nn == 3 and nn[1] == "host" and nn[3] == "accept", "the variable split on ':'")
    ngx.var = { cfm_hdr_names = "host:a,b:accept" }
    nn = real_names()
    check(type(nn) == "table" and #nn == 3 and nn[2] == "a,b", "a ',' kept in a name (ignore_invalid_headers off) stays one name")
    ngx.var = {}
    check(real_names() == nil, "an edge without 0007: nil")
    ngx.var = { cfm_hdr_names = "" }
    check(real_names() == nil, "an empty variable: nil")
    ngx.var = setmetatable({}, { __index = function() error("no ngx.var here") end })
    check(real_names() == nil, "a failing variable read: nil, never an error")
    ngx.var = saved
  end
  v.http_sec_fetch_dest = "document"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"ho":"6cc0e47b"', 1, true), "Sec-Fetch-Dest document: read (" .. tostring(c[17]) .. ")")
  v.http_sec_fetch_dest = "image"
  c = cols(line_for(v, nil, FORM, {}))
  check(not c[17]:find('"ho"', 1, true), "a sub-resource: no order (" .. tostring(c[17]) .. ")")
  v.http_sec_fetch_dest = nil
  local pv = var("POST", "/x")
  pv.connection_requests = "2"
  c = cols(line_for(pv, nil, FORM, {}))
  check(not c[17]:find('"ho"', 1, true), "a POST: no order (" .. tostring(c[17]) .. ")")
  m.native_header_names = function() return { "cookie", "referer" } end
  c = cols(line_for(v, nil, FORM, {}))
  check(not c[17]:find('"ho"', 1, true), "nothing left after the exclusions: no order")
  m.native_header_names = function() error("boom") end
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17] == '{"sf":16,"cr":3,"ck":0,"al":"n","ac":"n"}', "a failing read: no order, the line intact (" .. tostring(c[17]) .. ")")
  m.native_header_names = function() local t = {} for i = 1, 120 do t[i] = "h" .. i end return t end
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"ho":"3a16fcf4","hn":99,', 1, true), "hn capped at 99, the hash over the same 99 (" .. tostring(c[17]) .. ")")
  -- page hints (2026-12-14): Sec-CH-UA-Platform / Accept-Language /
  -- Accept as classes on a page GET, never a value; not on a sub-resource
  -- or a POST
  v.http_sec_ch_ua_platform, v.http_accept_language, v.http_accept =
    '"Windows"', "el-GR,el;q=0.9,en;q=0.8", "text/html,application/xhtml+xml,*/*;q=0.8"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"pf":"w","al":"el","ac":"h"}$'), "a browser's page: w / el / h (" .. tostring(c[17]) .. ")")
  check(not c[17]:find("Windows", 1, true) and not c[17]:find("el-GR", 1, true), "never a hint's value")
  v.http_sec_ch_ua_platform, v.http_accept_language, v.http_accept = '"Plan9"', "fil-PH", "*/*"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"pf":"o","al":"x","ac":"s"}$'), "another platform, a 3-letter tag, a library's Accept (" .. tostring(c[17]) .. ")")
  v.http_sec_ch_ua_platform, v.http_accept_language, v.http_accept = '"macOS"', "en", "application/json"
  c = cols(line_for(v, nil, FORM, {}))
  check(c[17]:find('"pf":"m","al":"en","ac":"o"}$'), "macOS / en / another Accept (" .. tostring(c[17]) .. ")")
  v.http_sec_fetch_dest = "image"
  c = cols(line_for(v, nil, FORM, {}))
  check(not c[17]:find('"pf"', 1, true) and not c[17]:find('"al"', 1, true), "a sub-resource: no hints (" .. tostring(c[17]) .. ")")
  v.http_sec_fetch_dest, v.http_sec_ch_ua_platform, v.http_accept_language, v.http_accept = nil, nil, nil, nil
  m.native_header_names = real_names
  check(m.native_header_names() == nil, "no $cfm_hdr_names here: no names, never a guess")
  v.connection_requests = "1"
  local p = var("POST", "/my-account/?action=register")
  p.connection_requests = "2"
  c = cols(line_for(p, "email=a%40b.c&register=1", FORM, {}))
  check(#c == 17 and c[15] == "-" and c[16] == "b=1;ac=0;aj=0;j=0;f=email,register" and c[17] == '{"cr":2,"ck":0}',
    "a form POST with the readings: the form facts keep column 15 (" .. table.concat(c, "|") .. ")")
  check(not c[17]:find("[;=\t]"), "no ';', '=' or TAB in the object (an older daemon's form parser finds no fact)")
end

-- the module's own cost (measurement only, docs/ROADMAP.md §9f job 9): one
-- call in 64 timed, one summary line a worker every 10 minutes, and the
-- logged line never changes whether a call is timed or not
do
  local logs, real_log, real_now = {}, ngx.log, ngx.now
  ngx.log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end
  local t = 5000
  ngx.now = function() return t end
  local v = var("GET", "/cost")
  local first = line_for(v, nil, FORM, {}) -- closes the earlier tests' period (now = 1000)
  logs = {}
  local same = true
  for _ = 1, 200 do
    if line_for(v, nil, FORM, {}) ~= first then same = false end
  end
  check(same, "a timed call logs the same line as an untimed one")
  local summaries = 0
  for _, l in ipairs(logs) do if l:find("[cfm_log_cost]", 1, true) then summaries = summaries + 1 end end
  check(summaries == 0, "no summary inside the period (" .. table.concat(logs, " | ") .. ")")
  t = t + 600
  line_for(v, nil, FORM, {})
  local sum = logs[#logs] or ""
  check(sum:find("^%[cfm_log_cost%] kind=summary calls=%d+ sampled=%d+ every=64 us_avg=") ~= nil
    and sum:find("cpu_ms_per_min=", 1, true) and sum:find("flushes=%d+ lines=%d+ kb_sent="),
    "the 10-minute summary (" .. sum .. ")")
  check(tonumber(sum:match("us_max=([%d.]+)")) and tonumber(sum:match("us_max=([%d.]+)")) > 0
    and sum:find("body_us_avg=", 1, true), "the clock really timed the calls (" .. sum .. ")")
  local sampled = tonumber(sum:match("sampled=(%d+)"))
  local calls = tonumber(sum:match("calls=(%d+)"))
  check(calls and sampled and calls >= 200 and sampled >= 3 and sampled <= calls / 64 + 1,
    "about one call in 64 is timed (" .. sum .. ")")
  check(tonumber(sum:match("flushes=(%d+)")) and tonumber(sum:match("flushes=(%d+)")) >= 1, "the sends are counted")
  logs = {}
  line_for(v, nil, FORM, {})
  check(#logs == 0, "a new period starts: no second summary at once")
  -- a broken clock never touches the line: no timing, the line still sent
  local saved_ffi, saved_pre = package.loaded.ffi, package.preload.ffi
  package.loaded.ffi = nil
  package.preload.ffi = function() error("no ffi") end
  m._cost_reset_clock_for_test()
  local ok = true
  for _ = 1, 130 do if line_for(v, nil, FORM, {}) ~= first then ok = false end end
  check(ok, "no clock: the line is unchanged")
  t = t + 600
  logs = {}
  line_for(v, nil, FORM, {})
  check((logs[#logs] or ""):find("sampled=0 ", 1, true), "no clock: nothing timed (" .. tostring(logs[#logs]) .. ")")
  package.preload.ffi = saved_pre
  package.loaded.ffi = saved_ffi
  m._cost_reset_clock_for_test()
  ngx.log, ngx.now = real_log, real_now
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_log_form_test: OK")
