-- Tests for the unauthenticated PHP object-injection detector (rule 329,
-- WAF_RCE:PHP_OBJECT_INJECTION). Production tier: block (WAF_RCE is armed).
--
-- A PHP serialized OBJECT marker (O:N:"…" / C:N:"…") in an UNAUTHENTICATED
-- request is deserialization -> RCE (kirki/jet-engine/woodmart/…). Legit
-- serialized blobs (WooCommerce/Elementor) ride AUTHENTICATED admin-ajax with
-- the WP logged-in cookie, so with that cookie the hit is only recorded
-- (logonly, `:WP_LOGGED_IN`): the edge cannot check the cookie, so it never
-- skips the scan. Scans args AND body incl. base64.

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
-- ── WordPress logged-in cookie: scanned, logonly (shadow), never skipped ──
-- The edge cannot check the cookie, so it must not be a bypass: the hit is
-- recorded with a `:WP_LOGGED_IN` tag at logonly, whatever the rule's mode.
local function logged(c, label, want_reason)
  local hit, reason, _, action = waf.check(c)
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == want_reason, label .. " — reason=" .. want_reason .. " (got " .. tostring(reason) .. ")")
  check(action == "logonly", label .. " — logonly (got " .. tostring(action) .. ")")
end
logged(post('payload=O:8:"Evil_Gadget":1:{s:3:"cmd";s:2:"id";}', WP_COOKIE),
       "AUTHENTICATED object marker — recorded, not enforced", PLAIN .. ":WP_LOGGED_IN")
logged(post("blob=" .. B64_OBJECT, "wordpress_logged_in_x=1"),
       "a junk cookie is no bypass: base64 object recorded", BASE64 .. ":WP_LOGGED_IN")
logged(get('data=O:4:"Evil":0:{}', "a=1; WORDPRESS_LOGGED_IN_x=1"),
       "cookie name matched case-insensitively", PLAIN .. ":WP_LOGGED_IN")
clean(post('data=a:2:{i:0;s:1:"x";i:1;s:1:"y";}', WP_COOKIE),
      "AUTHENTICATED serialized ARRAY — not an object")
set_only({ rule_php_object_injection = "challenge" })
logged(post('payload=O:4:"Evil":0:{}', WP_COOKIE),
       "logonly with the cookie under the challenge mode too", PLAIN .. ":WP_LOGGED_IN")
fires(post('payload=O:4:"Evil":0:{}'), "no cookie: the rule's own mode", PLAIN)
set_only({ rule_php_object_injection = "disabled" })
clean(post('payload=O:4:"Evil":0:{}', WP_COOKIE), "disabled stays disabled with the cookie")
set_only({ rule_php_object_injection = "block" })

-- The shadow hit never ends evaluation, and never takes the headline from
-- another hit (it is recorded last).
set_only({ rule_php_object_injection = "block", rule_traversal = "block" })
do
  local hit, reason, _, action, hits = waf.check(get('f=../../../../etc/passwd&d=O:4:"Evil":0:{}', WP_COOKIE))
  check(hit == true and action == "block" and type(reason) == "string" and reason:find("^WAF_TRAVERSAL") ~= nil,
    "cookie + object + traversal: 101 still blocks (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  local seen = false
  for _, h in ipairs(hits or {}) do
    if h.reason == PLAIN .. ":WP_LOGGED_IN" then seen = true end
  end
  check(seen, "the shadow hit is still listed next to 101's block")
end
set_only({ rule_php_object_injection = "block", rule_serialize = "logonly" })
do
  local _, reason, _, action = waf.check(get('d=O:4:"Evil":0:{}', WP_COOKIE))
  check(type(reason) == "string" and reason:find("^WAF_SERIALIZE") ~= nil and action == "logonly",
    "a later logonly rule keeps the headline over the shadow (got " .. tostring(reason) .. ")")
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
