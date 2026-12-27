-- Rule 10045 (rule_cve_yootheme_customizer, CVE-2026-154967): the YOOtheme Pro
-- customizer RCE. Driven through the REAL engine (waf.check) with the shipped
-- modes. The bodies have the shape read from two sites' sessions on virgo
-- (2026-12-26 / 27), but not the exploit: the callable and the layout are
-- placeholders, and the PHP in them only prints a word. Keep it that way.

local B64 = dofile("scripts/tests/cfm_b64.lua")
_G.ngx = {
  now = function() return 1000 end, decode_base64 = B64.decode, log = function() end,
  ERR = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function enc(s) return (s:gsub("[^%w]", function(c) return ("%%%02X"):format(c:byte()) end)) end

local PHP = B64.encode("<?php echo 'cfm-test'; ?>")
local WRITE = "printf %s '" .. PHP .. "' | base64 -d > 'Nx_test01.php'"
local FORM = "application/x-www-form-urlencoded"
local ADMIN_TOKEN = ("a"):rep(32) .. "_42_" .. ("b"):rep(32)
local GUEST_TOKEN = ("a"):rep(32) .. "_0_" .. ("b"):rep(32)
local OLD_TOKEN = ("c"):rep(26) .. "_" .. ("b"):rep(32)   -- 5.0.58: no user in it
local SESSION = ("0123456789abcdef"):rep(2) .. "=k3u0q2"

local function layout(o)
  o = o or {}
  local directive = o.directive or ([[{"name":"call","arguments":{"func":"cfm\\Test::none","args":"{\"a\": \"b\"}"}}]])
  return [[{"config":[{"type":"SET","path":["x","y"],"value":{"type":"section","props":[],"children":[{"type":"section","source":{"data":"]] ..
    (o.data or WRITE):gsub("/", "\\/") .. [[","query":{"name":"site","directives":[]] .. directive ..
    [[]},"props":{"x":{"name":"title"}}}}]}}]}]]
end
local function body(json, token) return "customizer=" .. enc(B64.encode(json)) .. "&customizer_session=" .. (token or ADMIN_TOKEN) end

local n = 0
local function run(t)
  n = n + 1
  local uri, args, b = t.uri or "/", t.args or "", t.body or ""
  local _, _, _, action, hits, id = waf.check({
    uri = uri, args = args, raw_uri = uri .. (args ~= "" and ("?" .. args) or ""),
    method = t.method or "POST", ip = "203.0.113." .. (n % 250 + 1), host = "shop.example.gr", body = b,
    cookie = t.cookie or "", burnin_pass = t.burnin,
    headers = {
      ["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0 Safari/537.36",
      ["Accept"] = t.accept or "text/html,*/*;q=0.8", ["Accept-Language"] = "el", ["Referer"] = "https://shop.example.gr/",
      ["Content-Type"] = (t.method or "POST") == "POST" and (t.ct or FORM) or nil,
      ["Content-Length"] = (t.method or "POST") == "POST" and tostring(t.clen or #b) or nil, ["Cookie"] = t.cookie,
    },
  })
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id == 10045 then return h.reason, h.action, id, action end
  end
  return nil, nil, id, action
end
local function fires(t, tag, label, tier)
  local r, a, id = run(t)
  check(r == "WAF_CVE:CVE_2026_154967:YOOTHEME:" .. tag and a == (tier or "block") and id == 10045,
    label .. ": want " .. tag .. " (got " .. tostring(r) .. " " .. tostring(a) .. " headline " .. tostring(id) .. ")")
end
local function clean(t, label)
  local r = run(t)
  check(r == nil, label .. ": must not fire (got " .. tostring(r) .. ")")
end

-- ── The payload ─────────────────────────────────────────────────────────────
for _, uri in ipairs({ "/", "/index.php", "/el", "/index.php/el/" }) do
  fires({ uri = uri, body = body(layout()) }, "CALL", "the exploit on " .. uri)
end
fires({ body = body(layout({ data = "id" })) }, "CALL", "a plain command, no PHP in it")
fires({ body = body(layout(), OLD_TOKEN) }, "CALL", "the 5.0.58 token")
fires({ body = "customizer_session=" .. ADMIN_TOKEN .. "&customizer=" .. enc(B64.encode(layout())) }, "CALL", "the token first")
fires({ body = body(layout({ directive = [[{"arguments" : {"func":"x"}, "name" : "call"}]] })) }, "CALL", "spaces, name last")
fires({ body = body(layout({ directive = [[{"name":"\u0063all","arguments":{"\u0066unc":"x"}}]] })) }, "CALL", "\\u escapes")
fires({ body = body("\n " .. layout()) }, "CALL", "blanks before the JSON")
-- The directive named by a second change, and by one dotted path.
do
  local list = layout({ directive = [[{"name":"x","arguments":{"func":"none"}}]] }):sub(1, -3)
  fires({ body = body(list .. [[,{"type":"SET","path":["x","y","children",0,"source","query","directives",0,"name"],"value":"call"}]}]], OLD_TOKEN) },
    "CALL", "the name in a second change")
  fires({ body = body([[{"config":[{"type":"SET","path":["x.y.source.query.directives.0.arguments.func"],"value":"none"},]] ..
    [[{"type":"SET","path":["x.y.source.query.directives.0.name"],"value":"call"}]}]], OLD_TOKEN) }, "CALL", "dotted paths")
end
-- Joomla's BASE64 filter drops every other byte before the decode.
do
  local b = B64.encode(layout())
  fires({ body = "customizer=" .. enc(b:sub(1, 9) .. "-!*" .. b:sub(10, 40) .. "\r\n" .. b:sub(41)) }, "CALL", "junk bytes in the base64")
  fires({ body = "customizer=" .. enc(b:sub(1, 8) .. "=" .. b:sub(9)) }, "CALL", "padding in the middle")
  fires({ body = "%63ustomizer=" .. enc(b) }, "CALL", "an encoded field name")
  local mp = "--b1\r\nContent-Disposition: form-data; name=\"customizer\"\r\n\r\n" .. b .. "\r\n--b1--\r\n"
  fires({ body = mp, ct = "multipart/form-data; boundary=b1" }, "CALL", "a multipart body")
end
fires({ body = body(layout()), burnin = true }, "CALL", "the burn-in second pass")
-- Cut by the edge before `call`: the opener is enough.
do
  local whole = body(layout({ data = WRITE .. " # " .. ("x"):rep(40000) }))
  -- four cuts in a row: every length the base64 can be left with
  for at = 32764, 32767 do
    fires({ body = whole:sub(1, at), clen = #whole }, "PHP", "a payload cut before the directive, at " .. at)
  end
end
fires({ body = body([[{"config":[]}]], GUEST_TOKEN) }, "GUEST_TOKEN", "a token of user 0")
fires({ body = "customizer_session=%20" .. GUEST_TOKEN:gsub("_0_", "_*0_") }, "GUEST_TOKEN", "bytes Joomla's CMD filter drops")
fires({ body = "customizer_session=" .. GUEST_TOKEN .. "&customizer=" .. ("A"):rep(32000), clen = 90000 }, "GUEST_TOKEN", "a padded body, the token first")

-- ── The token request: a challenge, never a block ───────────────────────────
local AJAX = "option=com_ajax&p=customizer&format=html"
for _, uri in ipairs({ "/", "/index.php", "/el", "/index.php/administrator/" }) do
  fires({ method = "GET", uri = uri, args = AJAX }, "TOKEN", "a guest's customizer page on " .. uri, "challenge_v2")
end
fires({ method = "GET", args = "p=customizer" }, "TOKEN", "p alone", "challenge_v2")
fires({ method = "GET", args = "option=com_ajax&p=/customizer" }, "TOKEN", "a byte Joomla's CMD filter drops", "challenge_v2")
fires({ method = "GET", args = "option=com_ajax&%70=cust%20omizer" }, "TOKEN", "an encoded key, a space in the value", "challenge_v2")
fires({ method = "GET", args = "option=com_ajax&p=.customizer" }, "TOKEN", "a leading dot", "challenge_v2")
fires({ body = "option=com_ajax&p=custom%2Fizer" }, "TOKEN", "the same in a POST body", "challenge_v2")
fires({ method = "GET", uri = "/administrator/index.php", args = AJAX, accept = "*/*", cookie = "a=b" }, "TOKEN", "a cookie that is no session", "challenge_v2")
fires({ method = "GET", uri = "/wp-admin/", args = AJAX }, "TOKEN", "a WordPress folder on a Joomla request", "challenge_v2")
fires({ method = "GET", uri = "/index.php/wp-admin/", args = "p=customizer" }, "TOKEN", "wp-admin behind a script", "challenge_v2")
fires({ body = AJAX }, "TOKEN", "the page asked for with a POST", "challenge_v2")
fires({ method = "GET", uri = "/administrator/index.php", args = AJAX, accept = "*/*" }, "TOKEN", "the admin page past the login redirect", "challenge_v2")
waf.set_rule("rule_cve_yootheme_customizer", "logonly")
fires({ method = "GET", args = AJAX }, "TOKEN", "never above the rule's own mode", "logonly")
waf.set_rule("rule_cve_yootheme_customizer", "block")

-- ── Legitimate traffic ──────────────────────────────────────────────────────
local slice = [[{"name":"slice","arguments":{"offset":0,"limit":3}}]]
clean({ body = body(layout({ data = "Τίτλος", directive = slice })), cookie = SESSION }, "an administrator's preview with a directive")
clean({ body = body([[{"config":[{"type":"SET","path":["menu"],"value":{"name":"call","title":"Call us"}}]}]]) }, "an element named call")
clean({ body = body(layout({ data = "x", directive = slice:gsub("}}$", [[},"label":"call"}]]) })) }, "a directive next to the word call, no func")
clean({ body = body([[{"config":[{"value":{"name":"call","func":"x"}}]}]]) }, "call and func, no directives")
clean({ body = body([[{"config":[{"value":{"directives":[1],"text":"call me","func":"x"}}]}]]) }, "call only inside a sentence")
clean({ body = body([[{"config":[{"value":{"directives":[1],"name":"call","js":"function(a){}"}}]}]]) }, "function is not func")
clean({ body = body([[{"config":[{"img":"xxPD9waHAyy"}]}]]) }, "the opener's letters inside other base64")
clean({ body = "customizer=" .. enc(B64.encode("not JSON " .. layout())) }, "a value that is no JSON object")
clean({ body = body([[{"config":[{"value":"<pre>&lt;?php echo 1;</pre> <?php echo 1;"}]}]]) }, "PHP shown as text")
clean({ body = body([[{"config":[]}]]) }, "an administrator's token")
clean({ body = "customizer=blue&customizer_session=" }, "the names with other values")
clean({ body = "message=" .. enc(layout()) }, "the JSON in another field")
clean({ method = "GET", args = "customizer=" .. enc(B64.encode(layout())) }, "the theme reads $_POST only")
clean({ method = "GET", uri = "/administrator/index.php", args = AJAX }, "the admin's page load")
clean({ method = "GET", uri = "/administrator", args = AJAX, cookie = SESSION }, "the admin's page without its slash")
clean({ method = "GET", uri = "/v3/administrator/index.php", args = AJAX }, "a Joomla in a folder")
clean({ method = "GET", uri = "/administrator/index.php", args = AJAX, accept = "*/*", cookie = SESSION }, "the admin's own fetch")
clean({ uri = "/administrator/index.php", args = AJAX, body = "username=a&task=login" }, "the login form of that page")
clean({ method = "GET", uri = "/wp-admin/admin.php", args = "p=customizer", accept = "*/*" }, "wp-admin")
clean({ method = "GET", args = AJAX, cookie = SESSION .. "; joomla_user_state=logged_in" }, "an editor logged in on the site")
clean({ method = "GET", args = "p=123" }, "a WordPress post id")
clean({ method = "GET", args = "s=customizer&zip=1" }, "a search for the word")
clean({ method = "GET", args = "p=customizer-guide" }, "another page's name")
check(det.detect_cve_yootheme_customizer(nil, "post", nil, nil, nil, nil, nil) == nil, "nil inputs are clean")
do -- after clearance: the token request is logged, the exploit's POST blocked
  local R = "WAF_CVE:CVE_2026_154967:YOOTHEME:"
  check(waf.post_clearance_action("challenge_v2", R .. "TOKEN", "logonly", "block") == "logonly", "TOKEN after clearance: logonly")
  check(waf.is_high_risk_reason(R .. "CALL") and not waf.is_high_risk_reason(R .. "TOKEN"), "only TOKEN is let down")
end
check(waf.get_config().rule_cve_yootheme_customizer == "block", "10045 ships block")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_yootheme_customizer_test: ok")
