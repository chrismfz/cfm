-- Tests for the unauthenticated PHP object-injection detector (rule 329,
-- WAF_RCE:PHP_OBJECT_INJECTION). Production tier: block (WAF_RCE is armed).
--
-- A PHP serialized OBJECT marker (O:N:"…" / C:N:"…") in an UNAUTHENTICATED
-- request is deserialization -> RCE (kirki/jet-engine/woodmart/…). Legit
-- serialized blobs (WooCommerce/Elementor) ride AUTHENTICATED admin-ajax with
-- the WP logged-in cookie, so with that cookie the hit is rule 333's
-- (`:WP_LOGGED_IN`, block since 2026-12-07, ban held): the edge cannot check
-- the cookie, so it never skips the scan. Scans args AND body incl. base64.

local B64_OBJECT = "Tzo0OiJFdmlsIjowOnt9"              -- base64 of O:4:"Evil":0:{}
local B64_ARRAY  = "YToxOntpOjA7czoyOiJoaSI7fQ=="      -- base64 of a:1:{...} (array)
local DECODE = {
  [B64_OBJECT] = 'O:4:"Evil":0:{}',
  [B64_ARRAY]  = 'a:1:{i:0;s:2:"hi";}',
}

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(c) return DECODE[c] end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local DET = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local WP_COOKIE = "wordpress_logged_in_deadbeef0000=admin%7C1700000000%7Cabc"
local function post(body, cookie)
  return { uri = "/wp-admin/admin-ajax.php", args = "", method = "POST", ip = "203.0.113.210",
           headers = { ["Content-Type"] = "application/x-www-form-urlencoded" },
           body = body, cookie = cookie or "" }
end
local function get(qs, cookie)
  return { uri = "/", args = qs, method = "GET", ip = "203.0.113.210",
           headers = {}, body = "", cookie = cookie or "" }
end

local function fires(c, label, want_reason)
  local hit, reason = waf.check(c)
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == want_reason, label .. " — reason=" .. want_reason .. " (got " .. tostring(reason) .. ")")
end
local function clean(c, label)
  local hit = waf.check(c)
  check(hit ~= true, label .. " — must NOT fire (got hit=" .. tostring(hit) .. ")")
end

set_only({ rule_php_object_injection = "block" })

local PLAIN  = "WAF_RCE:PHP_OBJECT_INJECTION:PLAIN"
local BASE64 = "WAF_RCE:PHP_OBJECT_INJECTION:BASE64"

-- ── Positives (unauth) ──────────────────────────────────────────────────────
fires(post('payload=O:8:"Evil_Gadget":1:{s:3:"cmd";s:2:"id";}'),
      "unauth object marker in BODY (rule 306 is args-only)", PLAIN)
fires(get('data=O:4:"Evil":0:{}'),
      "unauth object marker in ARGS", PLAIN)
fires(post('c=C:16:"SplObjectStorage":0:{}'),
      "unauth custom-object (C:) marker", PLAIN)
fires(post("blob=" .. B64_OBJECT),
      "unauth base64'd object (closes 304 logonly gap)", BASE64)

-- ── Negatives ───────────────────────────────────────────────────────────────
-- ── WordPress logged-in cookie: rule 333, never skipped ────────────────────
-- The edge cannot check the cookie, so it must not be a bypass: the hit is
-- rule 333's (`:WP_LOGGED_IN`), block since 2026-12-07 with its ban held,
-- recorded late so it never takes the headline from an armed block.
set_only({ rule_php_object_injection = "block", rule_php_object_injection_wp_cookie = "block" })
local function cookie_hit(c, label, want_reason, want_action)
  local hit, reason, _, action, _, rid = waf.check(c)
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == want_reason, label .. " — reason=" .. want_reason .. " (got " .. tostring(reason) .. ")")
  check(action == want_action, label .. " — " .. want_action .. " (got " .. tostring(action) .. ")")
  if rid ~= nil then check(tonumber(rid) == 333, label .. " — rule 333 (got " .. tostring(rid) .. ")") end
end
cookie_hit(post('payload=O:8:"Evil_Gadget":1:{s:3:"cmd";s:2:"id";}', WP_COOKIE),
       "AUTHENTICATED object marker — 333 blocks", PLAIN .. ":WP_LOGGED_IN", "block")
cookie_hit(post("blob=" .. B64_OBJECT, "wordpress_logged_in_x=1"),
       "a junk cookie is no bypass: base64 object", BASE64 .. ":WP_LOGGED_IN", "block")
cookie_hit(get('data=O:4:"Evil":0:{}', "a=1; WORDPRESS_LOGGED_IN_x=1"),
       "cookie name matched case-insensitively", PLAIN .. ":WP_LOGGED_IN", "block")
clean(post('data=a:2:{i:0;s:1:"x";i:1;s:1:"y";}', WP_COOKIE),
      "AUTHENTICATED serialized ARRAY — not an object")
-- 333 is never stronger than 329: 329 disabled, weaker, or excluded for the
-- vhost silences (or caps) the cookie case too
set_only({ rule_php_object_injection = "disabled", rule_php_object_injection_wp_cookie = "block" })
clean(post('payload=O:4:"Evil":0:{}', WP_COOKIE), "333 off with 329 disabled")
clean(post('payload=O:4:"Evil":0:{}'), "no cookie with 329 disabled")
set_only({ rule_php_object_injection = "logonly", rule_php_object_injection_wp_cookie = "block" })
cookie_hit(post('payload=O:4:"Evil":0:{}', WP_COOKIE), "333 capped at 329's logonly", PLAIN .. ":WP_LOGGED_IN", "logonly")
set_only({ rule_php_object_injection = "block", rule_php_object_injection_wp_cookie = "block" })
do
  local c = post('payload=O:4:"Evil":0:{}', WP_COOKIE); c.skip_rule_ids = { [329] = true }
  clean(c, "a vhost exclude of 329 covers 333")
  c = post('payload=O:4:"Evil":0:{}', WP_COOKIE); c.skip_rule_ids = { [333] = true }
  clean(c, "a vhost exclude of 333")
  c = post('payload=O:4:"Evil":0:{}', WP_COOKIE); c.critical_only = true
  clean(c, "critical_only drops 333 (WAF_RCE is not kept)")
end
-- A rule that raises after 31b: the deferred 333 block still blocks.
do
  local orig = DET.detect_cve_pixelyoursite_session_xss
  if orig then
    set_only({ rule_php_object_injection = "block", rule_php_object_injection_wp_cookie = "block",
               rule_cve_pixelyoursite_session_xss = "block" })
    DET.detect_cve_pixelyoursite_session_xss = function() error("boom") end
    local hit, reason, _, action, _, rid = waf.check(post('payload=O:4:"Evil":0:{}', WP_COOKIE))
    check(hit == true and action == "block" and tonumber(rid) == 333 and reason == PLAIN .. ":WP_LOGGED_IN",
      "a raise after 31b blocks as the deferred 333 (got " .. tostring(reason) .. " " .. tostring(rid) .. ")")
    local c = post('payload=O:4:"Evil":0:{}', WP_COOKIE); c.skip_rule_ids = { [333] = true }
    local ok = pcall(waf.check, c)
    check(not ok, "a raise with 333 excluded goes up as before")
    DET.detect_cve_pixelyoursite_session_xss = orig
  else
    check(false, "test setup: detect_cve_pixelyoursite_session_xss missing")
  end
end
set_only({ rule_php_object_injection = "block", rule_php_object_injection_wp_cookie = "logonly" })
cookie_hit(post('payload=O:4:"Evil":0:{}', WP_COOKIE), "333 at logonly records logonly", PLAIN .. ":WP_LOGGED_IN", "logonly")
fires(post('payload=O:4:"Evil":0:{}'), "no cookie: 329's own mode", PLAIN)
set_only({ rule_php_object_injection = "block", rule_php_object_injection_wp_cookie = "disabled" })
clean(post('payload=O:4:"Evil":0:{}', WP_COOKIE), "333 disabled stays disabled with the cookie")
fires(post('payload=O:4:"Evil":0:{}'), "333 disabled: no cookie still 329", PLAIN)

-- ── WP All Import's upload of a product export (333 only) ──────────────────
set_only({ rule_php_object_injection = "block", rule_php_object_injection_wp_cookie = "block" })
do
  local CSV = 'sku,meta\r\n1,"a:1:{i:0;O:8:""stdClass"":1:{s:1:""a"";i:1;}}"\r\n2,O:8:"stdClass":0:{}\r\n'
  local function part(name, value, file)
    return '--b\r\nContent-Disposition: form-data; name="' .. name .. '"'
      .. (file and ('; filename="' .. file .. '"\r\nContent-Type: text/csv') or "") .. "\r\n\r\n" .. value .. "\r\n"
  end
  local function import(o)
    o = o or {}
    return { uri = o.uri or "/wp-admin/admin.php", method = o.method or "POST", ip = "203.0.113.210",
             args = o.args or "page=pmxi-admin-settings&action=upload&_wpnonce=0123456789",
             headers = { ["Content-Type"] = o.ct or "multipart/form-data; boundary=b" }, host = "shop.example",
             body = o.body or (part("name", o.name or "export.csv") .. part("chunk", "0")
                               .. part("async-upload", CSV, o.file or "export.csv") .. (o.tail or "--b--\r\n")),
             cookie = o.cookie or WP_COOKIE }
  end
  clean(import(), "WP All Import: an export with serialized objects in its cells")
  clean(import({ uri = "/shop/wp-admin/admin.php" }), "WordPress one directory down")
  clean(import({ tail = "" }), "a file cut at the edge's window")
  local hit333 = PLAIN .. ":WP_LOGGED_IN"
  cookie_hit(import({ name = 'O:4:"Evil":0:{}' }), "an object in a field beside the file", hit333, "block")
  cookie_hit(import({ args = "page=pmxi-admin-settings&action=upload&x=O:4:%22Evil%22:0:{}" }),
    "an object in the query", hit333, "block")
  cookie_hit(import({ name = B64_OBJECT }), "a base64 object in a field", hit333, "block")
  cookie_hit(import({ body = part("x", CSV) .. "--b--\r\n" }), "no file part at all", hit333, "block")
  cookie_hit(import({ args = "page=pmxi-admin-import&action=upload" }), "another page", hit333, "block")
  cookie_hit(import({ args = "page=pmxi-admin-settings&action=index" }), "another action", hit333, "block")
  cookie_hit(import({ args = "page=pmxi-admin-settings&action=upload&page=x" }), "two page values", hit333, "block")
  cookie_hit(import({ uri = "/customer/address_file/upload/wp-admin/admin.php" }),
    "the path behind another application's route", hit333, "block")
  cookie_hit(import({ uri = "/index.php/wp-admin/admin.php" }), "the path behind a front controller", hit333, "block")
  cookie_hit(import({ uri = "/wp-admin/admin-ajax.php" }), "another script", hit333, "block")
  cookie_hit(import({ ct = "application/x-www-form-urlencoded", body = 'a=O:4:"Evil":0:{}' }), "not a multipart body", hit333, "block")
  fires(import({ cookie = "a=1" }), "no login cookie: rule 329's, as before", PLAIN)
end

-- An armed block keeps the headline (and the ban): 333's block is deferred
-- to the late group, so an armed block hit ends the check first. Rule 301
-- (WAF_SQLI, armed) on the same request:
set_only({ rule_php_object_injection_wp_cookie = "block", rule_sqli = "block" })
do
  local probe = get("id=1' UNION SELECT username,password FROM wp_users-- -&d=O:4:\"Evil\":0:{}", WP_COOKIE)
  local _, reason, _, action, _, rid = waf.check(probe)
  check(reason == "WAF_SQLI" and action == "block" and tonumber(rid) == 301,
    "an armed block keeps the headline over 333 (got " .. tostring(reason) .. " " .. tostring(rid) .. ")")
end
-- A non-block 333 never takes the headline from a later logonly rule.
set_only({ rule_php_object_injection_wp_cookie = "logonly", rule_serialize = "logonly" })
do
  dofile("scripts/tests/waf_engine_stub.lua").says({ { 306, "SER_O_PLAIN" } }) -- it has no Lua
  local _, reason, _, action = waf.check(get('d=O:4:"Evil":0:{}', WP_COOKIE))
  check(type(reason) == "string" and reason:find("^WAF_SERIALIZE") ~= nil and action == "logonly",
    "a later logonly rule keeps the headline over a logonly 333 (got " .. tostring(reason) .. ")")
end
set_only({ rule_php_object_injection = "block" })
clean(post('data=a:2:{i:0;s:1:"x";i:1;s:1:"y";}'),
      "serialized ARRAY (a:N:) is common/benign — not matched")
clean(post("blob=" .. B64_ARRAY),
      "base64'd ARRAY — not an object")
clean(post("message=Hello, please email me at o:3 tomorrow"),
      "benign text resembling o:N but no :\" object shape")
clean(get("q=how to unserialize in php"),
      "benign prose")

if fails > 0 then
  io.stderr:write(("cfm_waf PHP object-injection tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf unauth PHP object injection (rule 329, WAF_RCE)")
