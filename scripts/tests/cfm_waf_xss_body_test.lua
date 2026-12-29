-- Tests for rule 330 rule_xss_body (WAF_XSS_BODY, challenge_v2): explicit XSS
-- markup in a POST body, which rule 302 (path + query) never read. On
-- 2026-10-22 a stored-XSS payload posted in Live Helper Chat's chat-start
-- email field (`x" onmouseover="alert(document.domain)" data-x="`) ran in the
-- operator's browser with no WAF line at all.
--
-- Driven through the real cfm_waf.check with every other rule disabled.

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
for k, _ in pairs(snap) do
  if k:sub(1, 5) == "rule_" and k ~= "rule_xss_body" then waf.set_rule(k, "disabled") end
end
local markup = "content=%3Cp+onclick%3D%22x()%22%3E%3Cscript%3Ea()%3C%2Fscript%3E"
check(snap.rule_xss_body == "challenge_v2", "rule_xss_body ships challenge_v2 (got " .. tostring(snap.rule_xss_body) .. ")")

-- What markup is is cfm-edge's to say (edge-native/0011-waf-query-body-rules); here a stand-in
-- for it that says so of every POST: who may send it is what is asked.
dofile("scripts/tests/waf_engine_stub.lua").says(function(q)
  return q.method == "POST" and q.body ~= "" and { { 330, "TAG_HANDLER" } } or {}
end)
local function post(body, opts)
  opts = opts or {}
  return {
    uri = opts.uri or "/index.php/chat/chatwidget/(department)/1",
    args = opts.args or "",
    method = "POST",
    ip = "203.0.113.91",
    cookie = opts.cookie or "",
    headers = { ["content-type"] = opts.ct or "application/x-www-form-urlencoded" },
    body = body,
  }
end

local function fires(ctx, tag, label)
  local hit, reason, _, action = waf.check(ctx)
  check(hit == true, label .. " — hit (got " .. tostring(hit) .. ")")
  check(reason == "WAF_XSS_BODY:" .. tag, label .. " — reason WAF_XSS_BODY:" .. tag .. " (got " .. tostring(reason) .. ")")
  check(action == "challenge_v2", label .. " — challenge_v2 (got " .. tostring(action) .. ")")
end
local function clean(ctx, label)
  local hit, reason = waf.check(ctx)
  check(hit ~= true, label .. " — must not fire (got " .. tostring(reason) .. ")")
end

do
  local fm = "content=%3Chtml%3E%3Cscript%3Ex()%3C%2Fscript%3E"
  local c = post(fm, { uri = "/cpsess2562032739/json-api/cpanel" })
  c.host = "cpanel.trouvas.gr"
  clean(c, "cPanel File Manager save on a cpanel.* proxy host")
  c = post(fm, { uri = "/CPSESS2562032739/json-api/cpanel" }); c.host = "cpanel.trouvas.gr"
  clean(c, "uppercase CPSESS on a proxy host")
  c = post(fm, { uri = "/cpsess1/x" }); c.host = "www.wp-site.gr"
  fires(c, "TAG_HANDLER", "/cpsess on a non-panel host is still scanned (WordPress boots for it)")
  c = post(fm, { uri = "/cpsess1/x" })
  fires(c, "TAG_HANDLER", "/cpsess with no host is still scanned")
  c = post(fm, { uri = "/cpsess1/x" }); c.host = "cpanel.gr"
  fires(c, "TAG_HANDLER", "cpanel.<public suffix> is a tenant domain, not a proxy host")
end
fires(post("content=%3Cscript%3Ex()%3C%2Fscript%3E", { uri = "/x/cpsess12/y" }), "TAG_HANDLER",
  "cpsess only as the first path segment")
fires(post("Email=x%22+onclick%3D1", { uri = "/wp-admin/admin-post.php" }), "TAG_HANDLER",
  "anonymous admin-post (front-end forms post there) is scanned")
clean(post(markup, { uri = "/index.php/site_admin/chat/single/5" }), "LHC operator area")

-- ── Editors and admins ──────────────────────────────────────────────────────
clean(post(markup, { uri = "/wp-admin/admin-ajax.php", cookie = "wordpress_logged_in_abc=admin%7C1" }),
  "a logged-in WordPress user (page builder via admin-ajax)")
clean(post(markup, { uri = "/wp-json/wp/v2/posts/12", cookie = "wordpress_logged_in_abc=x" }),
  "a logged-in WordPress user (REST editor)")
clean(post(markup, { uri = "/wp-admin/post.php" }), "WordPress admin page")
clean(post(markup, { uri = "/administrator/index.php" }), "Joomla administrator")
do
  local c = post(markup, { uri = "/wp-json/wc/v3/products" })
  c.headers.authorization = "Basic Y2tfeDpjc195"
  clean(c, "an API client (Authorization)")
end
fires(post(markup, { uri = "/wp-admin/admin-ajax.php" }), "TAG_HANDLER",
  "anonymous admin-ajax (front-end forms post there) is scanned")

-- ── The site's own pages, and programs with a key ──────────────────────────
-- Every legitimate hit of the burn-in carried its own site's Referer (editors
-- and shop admins CFM does not know); the scanners sent none, or a search
-- engine's.
local function from(h, host, uri)
  local c = post(markup, { uri = uri or "/course/modedit.php" })
  c.host = host or "www.shop.example"
  for k, v in pairs(h) do c.headers[k] = v end
  return c
end
clean(from({ referer = "https://www.shop.example/course/edit.php?id=3" }), "an editor on the site's own page")
clean(from({ Referer = "https://www.shop.example/x" }), "Referer, the other spelling")
clean(from({ referer = "https://shop.example/x" }), "the apex page of a www. host")
clean(from({ referer = "https://www.shop.example:443/x" }, "www.shop.example:443"), "a port on either side")
clean(from({ origin = "https://www.shop.example" }), "a same-site Origin alone")
clean(from({ origin = "null", ["sec-fetch-site"] = "same-origin" }), "Referrer-Policy: no-referrer")
clean(from({ ["sec-fetch-site"] = "same-origin" }), "same-origin fetch with neither header")
fires(from({}), "TAG_HANDLER", "no Referer")
fires(from({ referer = "" }), "TAG_HANDLER", "an empty Referer")
fires(from({ referer = "https://www.google.com/" }), "TAG_HANDLER", "a search engine's Referer")
fires(from({ referer = "https://duckduckgo.com/?q=www.shop.example" }), "TAG_HANDLER", "the host in another site's query")
fires(from({ referer = "https://www.shop.example.evil.test/" }), "TAG_HANDLER", "the host as another host's prefix")
fires(from({ referer = "https://www.shop.example@evil.test/" }), "TAG_HANDLER", "the host as userinfo")
fires(from({ referer = "/course/edit.php" }), "TAG_HANDLER", "a relative Referer names no site")
fires(from({ referer = "https://evil.test/", ["sec-fetch-site"] = "same-origin" }), "TAG_HANDLER",
  "same-origin with another site's Referer contradicts itself")
fires(from({ ["sec-fetch-site"] = "cross-site" }), "TAG_HANDLER", "a cross-site fetch")
do  -- no host known on either side: nothing is same-site
  local c = from({ referer = "https://www.shop.example/" }); c.host = nil
  fires(c, "TAG_HANDLER", "no host to compare with")
end
clean(from({ ["x-hub-signature-256"] = "sha256=ab" }), "a signed webhook")
clean(from({ ["Stripe-Signature"] = "t=1,v1=ab" }), "a signed webhook, no X-")
clean(from({ ["X-Api-Key"] = "k" }), "an API key header")
clean(from({ ["x-shopsync-token"] = "k" }), "a plugin's own token header")
fires(from({ ["x-shopsync-token"] = "" }), "TAG_HANDLER", "an empty token header")
fires(from({ ["x-csrf-token"] = "k" }), "TAG_HANDLER", "a CSRF token is no credential")
fires(from({ ["x-xsrf-token"] = "k" }), "TAG_HANDLER", "an XSRF token is no credential")
clean(from({}, nil, "/xmlrpc.php"), "a WordPress app posting an article")
fires(from({}, nil, "/xmlrpc.php/x"), "TAG_HANDLER", "/xmlrpc.php only as the whole script")

-- ── Unit: the gate directly ────────────────────────────────
local det = require("cfm_waf_detectors")
check(det.xss_body_admin_request("/wp-admin/admin-ajax.php", "") == false, "admin-ajax alone is not admin")
check(det.xss_body_admin_request("/x", "a=1; WordPress_Logged_In_x=y") == true, "cookie name, any case")

-- ── 330 runs late: among logonly hits the first recorded owns the headline,
-- so it must follow the dropper / backdoor scanners (421-439) ──────────────
do
  local f = assert(io.open("configs/lua/cfm_waf.lua"))
  local src = f:read("*a"); f:close()
  local at = src:find("RULE_IDS.rule_xss_body", 1, true)
  local s60 = src:find("── 60) Generic phpfuck", 1, true)
  local last = src:find("── Fetch-metadata missing (headless", 1, true)
  check(at and s60 and last and s60 < at and at < last, "rule 330 sits after step 60 and before 612")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("OK: cfm_waf xss_body tests passed")
