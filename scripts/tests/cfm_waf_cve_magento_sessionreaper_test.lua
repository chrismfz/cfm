-- Tests for the Magento "SessionReaper" detector (rule 10039, WAF_CVE;
-- CVE-2025-54236) and its held legs (10040 OTHER_ROUTE, 10041 SESSION_OBJECT /
-- SESSION_CONFIG). Production tier: block (10039 armed, 10040 / 10041 held).
--
-- Stage 1 of the chain (Sansec; Magento 2.3.7 / 2.4.7 source): an
-- unauthenticated multipart POST to /customer/address_file/upload
-- (`custom_attributes[<attr>]`) stores a PHP session file; stage 2 points the
-- session save path at it and PHP's files handler unserializes
-- `<save_path>/sess_<id>`. Sansec's IOC content: `_|O:31:"GuzzleHttp\Cookie\
-- FileCookieJar"…`. PHP's session decoder accepts any padding before the key
-- (checked against PHP 8.3.6), which hides the object from rule 329's 32 KB
-- body scan: OVERSIZE.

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

local snap = waf.get_config()
check(snap.rule_cve_magento_sessionreaper == "block",
  "rule 10039 ships at block (got " .. tostring(snap.rule_cve_magento_sessionreaper) .. ")")
for k, _ in pairs(snap) do
  if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
end
check(snap.rule_cve_magento_sessionreaper_elsewhere == "block",
  "rule 10040 ships at block (got " .. tostring(snap.rule_cve_magento_sessionreaper_elsewhere) .. ")")
check(snap.rule_cve_magento_sessionreaper_held == "block",
  "rule 10041 ships at block (got " .. tostring(snap.rule_cve_magento_sessionreaper_held) .. ")")
waf.set_rule("rule_cve_magento_sessionreaper", "block")
waf.set_rule("rule_cve_magento_sessionreaper_elsewhere", "block")
waf.set_rule("rule_cve_magento_sessionreaper_held", "block")

local UP = "/customer/address_file/upload"
local IOC = '_|O:31:"GuzzleHttp\\Cookie\\FileCookieJar":0:{}'
local BND = "----cfmtest7MA4YWxk"

local function multipart(fname, content, field)
  return "--" .. BND .. "\r\n" ..
    'Content-Disposition: form-data; name="' .. (field or "custom_attributes[file_attr]") ..
    '"; filename="' .. fname .. '"\r\n' ..
    "Content-Type: application/octet-stream\r\n\r\n" .. content .. "\r\n" ..
    "--" .. BND .. "--\r\n"
end

local function req(uri, body, opts)
  opts = opts or {}
  local headers = { ["content-type"] = opts.ct or ("multipart/form-data; boundary=" .. BND) }
  headers["content-length"] = tostring(opts.clen or #body)
  return {
    uri = uri, raw_uri = opts.raw or uri, args = opts.args or "", method = opts.method or "POST",
    ip = "203.0.113.7", headers = headers, body = body, cookie = "",
    body_unread = opts.unread, body_deferred = opts.deferred,
  }
end

local function fires(ctx, tag, label)
  local hit, reason, _, action, _, rule_id = waf.check(ctx)
  check(hit == true, label .. " — hit (got " .. tostring(hit) .. ")")
  check(reason == "WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:" .. tag,
    label .. " — reason …:" .. tag .. " (got " .. tostring(reason) .. ")")
  -- every tag blocks: SESSION_FILE / OVERSIZE as 10039 (armed), the rest
  -- as the held 10040 / 10041
  check(action == "block", label .. " — block (got " .. tostring(action) .. ")")
  local want_id = (tag == "OTHER_ROUTE") and 10040
    or ((tag == "SESSION_OBJECT" or tag == "SESSION_CONFIG") and 10041) or 10039
  if rule_id ~= nil then
    check(tonumber(rule_id) == want_id, label .. " — rule " .. want_id .. " (got " .. tostring(rule_id) .. ")")
  end
end
local function clean(ctx, label)
  local hit, reason = waf.check(ctx)
  check(hit ~= true, label .. " — must not fire (got " .. tostring(reason) .. ")")
end

-- ── Stage 1 on the upload route ────────────────────────────────────────────
fires(req(UP, multipart("sess_abc123", IOC)), "SESSION_FILE", "the session file (name + IOC)")
fires(req(UP, multipart("sess_abc123", "plain text")), "SESSION_FILE", "a sess_ name alone")
fires(req(UP, multipart("SESS_ABC", "x")), "SESSION_FILE", "upper-case name")
fires(req(UP, multipart("C:\\tmp\\sess_abc", "x")), "SESSION_FILE", "a Windows path in the name")
fires(req(UP, multipart("../../sess_abc", "x")), "SESSION_FILE", "a / path in the name")
fires(req(UP, multipart("sess abc", "x")), "SESSION_FILE", "Magento turns the blank into _")
fires(req(UP, multipart("invoice.png", IOC)), "SESSION_OBJECT", "the IOC under another name")
fires(req(UP, multipart("a.pdf", 'x|C:11:"ArrayObject":0:{}')), "SESSION_OBJECT", "a C: object")
fires(req(UP, multipart("a.pdf", '_|O:08:"stdClass":0:{}')), "SESSION_OBJECT", "a zero-padded length (PHP takes it)")
fires(req(UP, multipart("a.pdf", '_|O:+8:"stdClass":0:{}')), "SESSION_OBJECT", "a signed length (older PHP)")
fires(req("/x/upload", multipart("sess_q", '_|O:+8:"stdClass":0:{}', "file")), "OTHER_ROUTE", "signed length elsewhere")

-- ── Routes Magento sends to the same controller ────────────────────────────
fires(req("/index.php/customer/address_file/upload", multipart("sess_x", "x")), "SESSION_FILE", "/index.php/")
fires(req("/en/customer/address_file/upload/", multipart("sess_x", "x")), "SESSION_FILE", "store code, trailing /")
fires(req("/Customer/Address_File/Upload", multipart("sess_x", "x")), "SESSION_FILE", "mixed case")
fires(req(UP .. "/form_key/abc", multipart("sess_x", "x")), "SESSION_FILE", "/param/value after the action")

-- ── OVERSIZE: padding past the 32 KB scan (rule 329's blind spot) ──────────
do
  local full = multipart("pic.png", string.rep("A", 40000) .. IOC)
  local seen = full:sub(1, 32768)  -- what the edge hands the WAF
  fires(req(UP, seen, { clen = #full }), "OVERSIZE", "padded session file, cut at 32 KB")
  fires(req(UP, multipart("pic.png", "x"), { clen = 900000 }), "OVERSIZE", "declared longer than read")
  fires(req(UP, "", { clen = 900000 }), "OVERSIZE", "a body the edge could not read")
  -- padding in a field BEFORE the sess_ part: the name is past the cut
  local padded = "--" .. BND .. '\r\nContent-Disposition: form-data; name="form_key"\r\n\r\n' ..
    string.rep("A", 40000) .. "\r\n" .. multipart("sess_x", IOC)
  fires(req(UP, padded:sub(1, 32768), { clen = #padded }), "OVERSIZE", "padding field before the sess_ part")
  -- a decoy object in an early file part must not turn OVERSIZE into the
  -- logonly SESSION_OBJECT (the sess_ part is past the cut)
  local decoy = "--" .. BND .. '\r\nContent-Disposition: form-data; name="custom_attributes[country_id]"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n' ..
    'O:1:"a":0:{}' .. string.rep("A", 40000) .. "\r\n" .. multipart("sess_abc", IOC)
  fires(req(UP, decoy:sub(1, 32768), { clen = #decoy }), "OVERSIZE", "decoy object before a cut sess_ part")
  -- rule 329 alone does not see the padded object
  waf.set_rule("rule_cve_magento_sessionreaper", "disabled")
  waf.set_rule("rule_php_object_injection", "block")
  clean(req(UP, seen, { clen = #full }), "rule 329 alone misses the padded object")
  waf.set_rule("rule_php_object_injection", "disabled")
  waf.set_rule("rule_cve_magento_sessionreaper", "block")
end

-- ── Any other route: a sess_ file holding an object ────────────────────────
fires(req("/some/module/upload", multipart("sess_q1", IOC, "file")), "OTHER_ROUTE", "sess_ + object elsewhere")

-- ── Stage 2: the save_path redirect (public PoC alexb616/SessionReaper-
-- CVE-2025-54236: every vector ends at context → urlBuilder → session →
-- sessionConfig → savePath) ─────────────────────────────────────────────────
local SINK = '"context":{"urlBuilder":{"session":{"sessionConfig":{"savePath":"media/customer_address/s/e"}}}}'
local function api(uri, js, opts)
  opts = opts or {}
  opts.ct = opts.ct or "application/json"
  return req(uri, js, opts)
end
local PAY = '{"paymentMethod":{"paymentData":{' .. SINK .. '}}}'
local ADDR = '{"address":{"addressConfig":{"addressHelper":{' .. SINK .. '}}}}'
fires(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }), "SESSION_CONFIG", "PoC order (PUT)")
fires(api("/rest/default/V1/guest-carts/abc/set-payment-information", PAY), "SESSION_CONFIG", "PoC checkmo")
fires(api("/rest/default/V1/guest-carts/abc/estimate-shipping-methods", ADDR), "SESSION_CONFIG", "PoC address")
fires(api("/rest/V1/carts/mine/payment-information", PAY), "SESSION_CONFIG", "customer cart")
fires(api("/index.php/rest/all/V1/guest-carts/abc/order", PAY, { method = "PUT" }), "SESSION_CONFIG", "/index.php/rest/")
fires(api("/rest/default/V1/guest-carts/abc/order",
  '{"paymentMethod":{"payment_data":{"context":{"url_builder":{"session":{"session_config":{"save_path":"x"}}}}}}}',
  { method = "PUT" }), "SESSION_CONFIG", "snake_case spelling")
fires(api("/rest/default/V1/guest-carts/abc/order", '{"paymentMethod":{"\\u0073essionConfig":{"savePath":"x"}}}', { method = "PUT" }),
  "SESSION_CONFIG", "\\u-escaped key")
fires(api("/rest/default/V1/guest-carts/abc/order",
  '<paymentMethod><paymentData><sessionConfig><savePath>x</savePath></sessionConfig></paymentData></paymentMethod>',
  { method = "PUT", ct = "application/xml" }), "SESSION_CONFIG", "REST XML body")
clean(api("/rest/default/V1/guest-carts/abc/order",
  '{"paymentMethod":{"method":"checkmo","additional_data":{"note":"savePath sessionConfig in a value"}}}',
  { method = "PUT" }), "the names in a value, not a key")
clean(api("/rest/V1/acme-export/run", '{"export":{"save_path":"var/export","savePath":"x"}}', { method = "PUT" }),
  "a module's own save_path field (generic name, not keyed)")
clean(api("/rest/default/V1/guest-carts/abc/payment-information",
  '{"email":"a@b.gr","paymentMethod":{"method":"checkmo"},"billingAddress":{"city":"Athens"}}'),
  "a real checkout")
clean(api("/catalog/product/save", PAY), "not a web API path")
clean(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "GET" }), "REST GET")
clean(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT", unread = true }), "body unread")
do
  clean(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT", deferred = true }),
    "stage 2, burn-in first pass (body deferred)")
  local second = api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }); second.burnin_pass = true
  fires(second, "SESSION_CONFIG", "stage 2, burn-in second pass")
end

-- ── Must not fire ──────────────────────────────────────────────────────────
clean(req(UP, multipart("photo.png", "\137PNG\r\n\26\n....IHDR")), "a plain image on the route")
clean(req(UP, multipart("session-notes.txt", "x")), "a name that is not sess_")
clean(req(UP, multipart("assess_report.pdf", "x")), "sess_ not at the start")
clean(req("/customer/address_file/uploadx", multipart("sess_x", "x")), "another action")
clean(req("/customer/address_file", multipart("sess_x", "x")), "no action")
clean(req("/some/module/upload", multipart("sess_q1", "x", "file")), "sess_ name alone elsewhere")
clean(req("/some/module/upload", multipart("a.txt", IOC, "file")), "object alone elsewhere (rule 329's)")
clean(req(UP, "custom_attributes=sess_x", { ct = "application/x-www-form-urlencoded" }), "not multipart")
clean(req(UP, multipart("sess_x", "x"), { method = "GET" }), "GET")
clean(req(UP, multipart("sess_x", "x"), { unread = true }), "body unread")
clean(req(UP, "", { clen = 0 }), "an empty upload")
clean(req("/x/upload", "", { clen = 900000 }), "unreadable body elsewhere")

-- ── Burn-in: the first pass defers the body, the second reads it ───────────
do
  clean(req(UP, multipart("sess_x", IOC), { deferred = true }), "burn-in first pass (body deferred)")
  local second = req(UP, multipart("sess_x", IOC)); second.burnin_pass = true
  fires(second, "SESSION_FILE", "burn-in second pass")
  clean(req("/some/module/upload", multipart("sess_q1", IOC, "file"), { deferred = true }),
    "10040, burn-in first pass")
  local other = req("/some/module/upload", multipart("sess_q1", IOC, "file")); other.burnin_pass = true
  fires(other, "OTHER_ROUTE", "10040, burn-in second pass (early)")
end

-- ── With rule 329 on: logonly 10039 / 10041 never end the check, 329 blocks ─
waf.set_rule("rule_cve_magento_sessionreaper", "logonly")
waf.set_rule("rule_cve_magento_sessionreaper_held", "logonly")
waf.set_rule("rule_php_object_injection", "block")
do
  local hit, reason, _, action = waf.check(req(UP, multipart("x.png", IOC)))
  check(hit == true and reason == "WAF_RCE:PHP_OBJECT_INJECTION:PLAIN" and action == "block",
    "rule 329 still blocks the plain upload with 10041 logonly (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  -- 10039 alone (no object for 329): logged
  hit, reason, _, action = waf.check(req(UP, multipart("sess_x", "plain")))
  check(reason == "WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:SESSION_FILE" and action == "logonly",
    "10039 logs a sess_ upload (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
end
do
  -- the logonly 10041 is listed with 329's block
  local _, _, _, _, hits, rid = waf.check(req(UP, multipart("x.png", IOC)))
  local also = waf.also_rule_ids(hits, rid)
  local seen = false
  for _, id in ipairs(also or {}) do if tonumber(id) == 10041 then seen = true end end
  check(seen, "logonly 10041 listed with 329's block (also_rule_ids)")
end
waf.set_rule("rule_cve_magento_sessionreaper_held", "block")
do
  -- at block, 10041 is deferred: 329 (armed) owns the headline and the ban,
  -- 10041's block is kept beside it (recorded at ::done::)
  local _, reason, _, action, hits, rid = waf.check(req(UP, multipart("x.png", IOC)))
  check(reason == "WAF_RCE:PHP_OBJECT_INJECTION:PLAIN" and action == "block",
    "armed 329 keeps the headline over the held 10041 (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  local seen = false
  for _, id in ipairs(waf.also_rule_ids(hits, rid) or {}) do if tonumber(id) == 10041 then seen = true end end
  check(seen, "held 10041 listed with 329's block (also_rule_ids)")
end
waf.set_rule("rule_php_object_injection", "disabled")

-- ── Stage 2 with 10027 / 10028 / 10038 on (shared per-request context) ─────
waf.set_rule("rule_cve_magento_polyshell", "block")
waf.set_rule("rule_cve_magento_polyshell_unseen", "block")
waf.set_rule("rule_cve_magento_cosmicsting", "logonly")
do
  local hit, reason, _, action = waf.check(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }))
  check(reason == "WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:SESSION_CONFIG" and action == "block",
    "10041 blocks stage 2 with 10027/10028/10038 on (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  -- 32 KB padding in front of the chain: 10038's OVERSIZE sees the cut
  local full = '{"pad":"' .. string.rep("A", 40000) .. '",' .. PAY:sub(2)
  hit, reason = waf.check(api("/rest/default/V1/guest-carts/abc/order", full:sub(1, 32768),
    { method = "PUT", clen = #full }))
  check(reason == "WAF_CVE:CVE_2024_34102:MAGENTO_COSMICSTING:OVERSIZE",
    "padded stage 2 is 10038's OVERSIZE (got " .. tostring(reason) .. ")")
end
waf.set_rule("rule_cve_magento_polyshell", "disabled")
waf.set_rule("rule_cve_magento_polyshell_unseen", "disabled")
waf.set_rule("rule_cve_magento_cosmicsting", "disabled")

-- ── At its shipped mode, with rule 329 on ─────────────────────────────────
waf.set_rule("rule_cve_magento_sessionreaper", "block")
waf.set_rule("rule_php_object_injection", "block")
do
  -- the PoC upload: 10039's block owns the headline
  local hit, reason, _, action, _, rid = waf.check(req(UP, multipart("sess_abc", IOC)))
  check(reason == "WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:SESSION_FILE" and action == "block",
    "the PoC upload is 10039's block (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  if rid ~= nil then check(tonumber(rid) == 10039, "rule id 10039 (got " .. tostring(rid) .. ")") end
  -- with the WordPress cookie (329 only records it, logonly), still blocked
  local c = req(UP, multipart("sess_abc", IOC)); c.cookie = "wordpress_logged_in_x=1"
  hit, reason, _, action = waf.check(c)
  check(action == "block" and reason == "WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:SESSION_FILE",
    "a wordpress_logged_in_ cookie does not skip 10039 (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  -- the object under another name: 329 (armed) blocks it, 10041 beside it
  hit, reason, _, action = waf.check(req(UP, multipart("x.png", IOC)))
  check(reason == "WAF_RCE:PHP_OBJECT_INJECTION:PLAIN" and action == "block",
    "SESSION_OBJECT under 329's block (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  -- 10039's mode does not drive 10041's tags
  waf.set_rule("rule_php_object_injection", "disabled")
  waf.set_rule("rule_cve_magento_sessionreaper", "challenge")
  local _, rid
  hit, reason, _, action, _, rid = waf.check(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }))
  check(action == "block" and tonumber(rid) == 10041,
    "SESSION_CONFIG is 10041's block with 10039 at challenge (got " .. tostring(action) .. " " .. tostring(rid) .. ")")
  -- 10041 at a non-block mode records at that mode
  waf.set_rule("rule_cve_magento_sessionreaper_held", "logonly")
  hit, reason, _, action = waf.check(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }))
  check(action == "logonly", "SESSION_CONFIG logonly with 10041 logonly (got " .. tostring(action) .. ")")
  waf.set_rule("rule_cve_magento_sessionreaper_held", "block")
  waf.set_rule("rule_cve_magento_sessionreaper", "block")
end
waf.set_rule("rule_php_object_injection", "disabled")

-- ── 10041: excludes, critical_only, a later rule that raises ─────────────
do
  local c = api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }); c.skip_rule_ids = { [10041] = true }
  clean(c, "a vhost exclude of 10041")
  c = api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }); c.critical_only = true
  fires(c, "SESSION_CONFIG", "critical_only keeps 10041 (WAF_CVE is kept)")
  local DET = require("cfm_waf_detectors")
  local orig = DET.detect_cve_pixelyoursite_session_xss
  waf.set_rule("rule_cve_pixelyoursite_session_xss", "block")
  DET.detect_cve_pixelyoursite_session_xss = function() error("boom") end
  local hit, reason, _, action, _, rid = waf.check(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }))
  check(hit == true and action == "block" and tonumber(rid) == 10041,
    "a raise after 10039's pass blocks as the deferred 10041 (got " .. tostring(reason) .. " " .. tostring(rid) .. ")")
  c = api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }); c.skip_rule_ids = { [10041] = true }
  check(not pcall(waf.check, c), "a raise with 10041 excluded goes up as before")
  DET.detect_cve_pixelyoursite_session_xss = orig
  waf.set_rule("rule_cve_pixelyoursite_session_xss", "disabled")
end

-- ── Modes ──────────────────────────────────────────────────────────────────
waf.set_rule("rule_cve_magento_sessionreaper", "disabled")
clean(req(UP, multipart("sess_x", "plain")), "disabled")
fires(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }), "SESSION_CONFIG",
  "10041 runs with 10039 disabled")
waf.set_rule("rule_cve_magento_sessionreaper_held", "disabled")
clean(api("/rest/default/V1/guest-carts/abc/order", PAY, { method = "PUT" }), "10041 disabled")
clean(req(UP, multipart("sess_x", IOC)), "10039 and 10041 disabled")
fires(req("/some/module/upload", multipart("sess_q1", IOC, "file")), "OTHER_ROUTE", "10040 runs with 10039 disabled")
waf.set_rule("rule_cve_magento_sessionreaper_elsewhere", "disabled")
clean(req("/some/module/upload", multipart("sess_q1", IOC, "file")), "10040 disabled")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_magento_sessionreaper_test: OK")
