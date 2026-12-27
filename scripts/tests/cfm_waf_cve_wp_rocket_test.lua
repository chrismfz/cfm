-- Tests for the WP Rocket beacon detectors (CVE-2026-125812; WP Rocket
-- < 3.24.2):
--
--   rule 10034  rule_cve_wp_rocket_beacon         (WAF_CVE, block, autoblock held)
--     POST admin-ajax.php action=rocket_beacon whose `results` JSON carries a
--     preconnect_external_domain entry that is not a bare origin (NON_ORIGIN),
--     a preload_fonts entry naming fonts.googleapis.com as PHP will store it
--     (PRELOAD_FONTS),
--     or a cut body that is not a legitimate beacon's shape (OVERSIZE).
--
--   rule 10035  rule_cve_wp_rocket_beacon_unseen  (WAF_CVE, logonly)
--     beacon JSON the edge could not decode (UNPARSED), or a body cut inside
--     results, the shape of a large legitimate beacon (OVERSIZE_RESULTS).
--
-- The legitimate request is the one wpr-beacon.js builds
-- (BeaconManager._saveFinalResultIntoDB, 3.24.1):
-- FormData action, rocket_beacon_nonce, url, is_mobile, status, results, the
-- preconnect entries `url.origin` values. The fix is OriginTrait::get_origin
-- (3.24.2): only scheme://host[:port] is kept.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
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

local cfg = waf.get_config()
check(cfg.rule_cve_wp_rocket_beacon == "block",
      "rule_cve_wp_rocket_beacon ships at block (got " .. tostring(cfg.rule_cve_wp_rocket_beacon) .. ")")
check(cfg.rule_cve_wp_rocket_beacon_unseen == "logonly",
      "rule_cve_wp_rocket_beacon_unseen ships at logonly (got " .. tostring(cfg.rule_cve_wp_rocket_beacon_unseen) .. ")")

local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local UE = "application/x-www-form-urlencoded"
local AJAX = "/wp-admin/admin-ajax.php"
local function post(path, args, body, ct, extra_headers)
  local h = { ["Content-Type"] = ct or UE, ["Content-Length"] = tostring(#body) }
  for k, v in pairs(extra_headers or {}) do h[k] = v end
  return { uri = path, raw_uri = path .. (args ~= "" and ("?" .. args) or ""), args = args,
           method = "POST", ip = "203.0.113.93", headers = h, body = body, cookie = "" }
end
local function multipart(fields)
  local b = {}
  for _, f in ipairs(fields) do
    b[#b + 1] = "------WebKitFormBoundaryR\r\nContent-Disposition: form-data; name=\"" .. f[1] .. "\"\r\n\r\n" .. f[2] .. "\r\n"
  end
  b[#b + 1] = "------WebKitFormBoundaryR--\r\n"
  return table.concat(b), "multipart/form-data; boundary=----WebKitFormBoundaryR"
end
local function urlenc(s)
  return (s:gsub("[^%w%-_%.~]", function(c) return string.format("%%%02X", c:byte()) end))
end

-- the beacon's own request, `results` as given
local function beacon(results, ct_kind)
  local fields = {
    { "action", "rocket_beacon" }, { "rocket_beacon_nonce", "4f1c2e9ab0" },
    { "url", "https://shop.example.gr/product/x" }, { "is_mobile", "false" },
    { "status", "success" }, { "results", results },
  }
  if ct_kind == "ue" then
    local parts = {}
    for _, f in ipairs(fields) do parts[#parts + 1] = f[1] .. "=" .. urlenc(f[2]) end
    return post(AJAX, "", table.concat(parts, "&"), UE)
  end
  local b, ct = multipart(fields)
  return post(AJAX, "", b, ct)
end

local function fires(c, label, want, want_id, want_action)
  local hit, reason, _, action, _, id = waf.check(c)
  want_action = want_action or "block"
  check(hit == true and action == want_action, label .. " — " .. want_action .. " (got hit=" .. tostring(hit) .. " action=" .. tostring(action) .. ")")
  check(reason == want, label .. " — reason=" .. want .. " (got " .. tostring(reason) .. ")")
  if want_id then
    check(id == want_id, label .. " — rule id " .. want_id .. " (got " .. tostring(id) .. ")")
  end
end
local function clean(c, label)
  local hit, reason = waf.check(c)
  check(hit ~= true, label .. " — must NOT fire (got " .. tostring(reason) .. ")")
end

local NON = "WAF_CVE:CVE_2026_125812:WP_ROCKET:NON_ORIGIN"
local UNPARSED = "WAF_CVE:CVE_2026_125812:WP_ROCKET:UNPARSED"
local OVERSIZE = "WAF_CVE:CVE_2026_125812:WP_ROCKET:OVERSIZE"
local OVERSIZE_RESULTS = "WAF_CVE:CVE_2026_125812:WP_ROCKET:OVERSIZE_RESULTS"

set_only({ rule_cve_wp_rocket_beacon = "block", rule_cve_wp_rocket_beacon_unseen = "logonly" })

-- ═══ Legitimate beacons ══════════════════════════════════════════════════════
local LEGIT = '{"lcp":{"type":"img","src":"https://shop.example.gr/wp-content/uploads/hero.webp"},' ..
  '"lrc":["a1b2c3","d4e5f6"],"preload_fonts":["/wp-content/themes/t/fonts/inter.woff2"],' ..
  '"preconnect_external_domain":["https://fonts.googleapis.com","https://www.googletagmanager.com",' ..
  '"https://cdn.example.com:8443","http://[2001:db8::1]","null"]}'
clean(beacon(LEGIT), "real beacon (multipart, as FormData sends it)")
clean(beacon(LEGIT, "ue"), "real beacon, urlencoded")
clean(beacon('{"lcp":null,"lrc":null,"preload_fonts":null,"preconnect_external_domain":null}'),
      "beacon with every feature off")
clean(beacon('{"lcp":null,"lrc":null,"preload_fonts":null,"preconnect_external_domain":[]}'),
      "beacon with no external domain")
clean(beacon('{"preconnect_external_domain":["https://fonts.googleapis.com/"]}'),
      "origin with a trailing slash (the fix accepts it)")
clean(post(AJAX, "", "action=rocket_check_beacon&rocket_beacon_nonce=x&url=https%3A%2F%2Fa.gr&is_mobile=false"),
      "rocket_check_beacon (the read-back call)")
clean(post(AJAX, "", "action=other_action&results=" .. urlenc('{"preconnect_external_domain":["http://x/y.php"]}')),
      "another action with the same field")
do
  local c = beacon('{"preconnect_external_domain":["http://203.0.113.5/s.php"]}', "ue")
  c.method = "GET"
  clean(c, "GET (add_data reads $_POST)")
end

-- ═══ Rule 10034 — NON_ORIGIN ═════════════════════════════════════════════════
fires(beacon('{"preconnect_external_domain":["http://203.0.113.5/shell.php"]}'),
      "bare-IP payload host, .php path", NON, 10034)
fires(beacon('{"lcp":null,"lrc":null,"preload_fonts":null,"preconnect_external_domain":["https://fonts.googleapis.com","https://x.203-0-113-5.nip.io/a/wp-media-1.php"]}', "ue"),
      "nip.io payload behind a real origin, urlencoded", NON, 10034)
fires(beacon('{"preconnect_external_domain":["https://fonts.googleapis.com/css2?family=x"]}'),
      "the Host Fonts Locally leg (a Google Fonts CSS URL)", NON, 10034)
fires(beacon('{"preconnect_external_domain":"https://abc.trycloudflare.com/x.css.php"}'),
      "a single string, not a list ((array) cast)", NON, 10034)
fires(beacon('{"preconnect_external_domain":{"a":"https://ok.example","b":"//evil.example/x.php"}}'),
      "an object of entries, scheme-relative URL", NON, 10034)
fires(beacon('{"preconnect\\u005fexternal\\u005fdomain":["http:\\/\\/evil.example\\/x.ph\\u0070"]}'),
      "key and value written with JSON escapes", NON, 10034)
fires(beacon('{"preconnect_external_domain":[],"preconnect_external_domain":["http://e.example/?x=1"]}'),
      "duplicate key, the last one carries the payload", NON, 10034)
fires(beacon('{"preconnect_external_domain":["http://user@evil.example"]}'),
      "userinfo in the authority", NON, 10034)
fires(beacon('{"preconnect_external_domain":["http://evil.example\\\\x.php"]}'),
      "backslash", NON, 10034)
fires(beacon('{"preconnect_external_domain":["http://evil.example#frag"]}'),
      "fragment", NON, 10034)
fires(post(AJAX, "action=rocket_beacon", "results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "action in the query ($_REQUEST), results in the body", NON, 10034)
fires(post("/blog/wp-admin/admin-ajax.php", "", "action=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "multisite subdirectory admin-ajax", NON, 10034)
fires(post("/wp-admin/admin-ajax.php/x", "", "action=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "PATH_INFO after admin-ajax.php", NON, 10034)
fires(post("/ajax", "", "action=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "renamed admin-ajax URL (Hide My WP) — keyed on the fields, not the path", NON, 10034)
fires(post(AJAX, "", "action=rocket%5Fbeacon&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "percent-encoded action value", NON, 10034)
fires(post(AJAX, "", "action=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":[]}') .. "&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "two results fields (PHP keeps the last)", NON, 10034)
fires(post("/WP-ADMIN/ADMIN-AJAX.PHP", "", "action=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "upper-case path", NON, 10034)
fires(post(AJAX, "", "action%00x=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":["http://e.example/x.php"]}')),
      "NUL-cut action name (PHP registers `action`)", NON, 10034)
fires(post(AJAX, "", "action=rocket_beacon&results=" .. urlenc(' \n{ "preconnect_external_domain" : [ "http://e.example/x.php" ] } ')),
      "JSON whitespace around the document", NON, 10034)

-- ═══ Rule 10034 — PRELOAD_FONTS ═════════════════════════════════════════════
local PF = "WAF_CVE:CVE_2026_125812:WP_ROCKET:PRELOAD_FONTS"
clean(beacon('{"preload_fonts":["https://fonts.gstatic.com/s/inter/v13/UcC73FwrK3iLTeHuS_fvQtMwCp50KnMa1ZL7.woff2","/wp-content/themes/t/fonts/x.woff2","https://shop.example.gr/wp-content/uploads/fonts/a.ttf"],"preconnect_external_domain":["https://fonts.gstatic.com"]}'),
      "legitimate preload_fonts (gstatic, theme and uploads font files)")
fires(beacon('{"preload_fonts":["https://152.89.170.194.nip.io//fonts.googleapis.com/css2/u.woff2"]}'),
      "the in-the-wild preload_fonts payload, alone (no preconnect list)", PF, 10034)
fires(beacon('{"preload_fonts":"https://x.trycloudflare.com/?//FONTS.GOOGLEAPIS.COM/css?family=a"}', "ue"),
      "a single string, upper case, urlencoded", PF, 10034)
fires(beacon('{"preload_fonts":{"a":"https:\\/\\/e.example\\/\\/fonts.googleapis\\u002ecom\\/css2\\/x.woff2"}}'),
      "an object of entries written with JSON escapes", PF, 10034)
fires(beacon('{"preload_fonts":[],"preload_fonts":["//fonts.googleapis.com/css?family=x"]}'),
      "duplicate key, the last one carries it", PF, 10034)
fires(beacon('{"preload_fonts":["https://152.89.170.194.nip.io//fonts.googleapis.com/css2/u.woff2"],"preconnect_external_domain":["https://152.89.170.194.nip.io//fonts.googleapis.com/css2/u.woff2"]}'),
      "both lists (the mars request), first bad list in document order wins", PF, 10034)

-- review 5: the forms PHP stores as fonts.googleapis.com (wp_unslash +
-- esc_url), each a bypass of a plain find
for _, form in ipairs({
  'googleapis\\\\.com', 'googleapis.c<om', 'google\\"apis.com', 'googleapis.%0Acom',
  'googleapis.co\\tm', 'googleapis.c\\u0000om', 'googleapis.c{}om', 'googleapis.%0%0aAcom',
  -- review 6: stripslashes turns backslash-zero into a NUL, which esc_url deletes
  'googleapis.c\\\\0om', 'google\\\\0apis.com', 'googleapis.c\\\\\\\\\\\\0om',
}) do
  fires(beacon('{"preload_fonts":["https://e.example//fonts.' .. form .. '/css2/u.woff2"]}'),
        "preload_fonts stored as fonts.googleapis.com from `" .. form .. "`", PF, 10034)
end
-- font files in a Google bucket are legitimate (review 5): never refused
clean(beacon('{"preload_fonts":["https://storage.googleapis.com/acme-assets/fonts/brand.woff2","https://firebasestorage.googleapis.com/v0/b/app.appspot.com/o/fonts%2Fx.woff2?alt=media"]}'),
      "fonts in Cloud Storage / Firebase buckets")
-- origins a browser serializes from odd markup (review 5): host-only, never refused
clean(beacon('{"preconnect_external_domain":["https://{{cdn}}","https://a.com,https","https://ex~a.com","https://xn--mxail5aa.gr:8443"]}'),
      "browser origins from an unrendered template, a comma-joined href, a tilde host")
fires(beacon('{"preconnect_external_domain":["https://{{cdn}}/x.php"]}'), "odd host with a path", NON, 10034)
fires(beacon('{"preconnect_external_domain":["https://a.com:x"]}'), "a colon that is no port", NON, 10034)
fires(beacon('{"preconnect_external_domain":["https://a.com%2fx.php"]}'), "a percent-encoded slash in the host", NON, 10034)
-- a space in the host: Chrome serializes it from broken markup (dryator.gr,
-- 2026-12-01/02, real visitors from Google Ads); host-only, so harmless
clean(beacon('{"preconnect_external_domain":["https://dryator.grlink href=https","https://a.com x.php"]}'),
      "a space in the host, no path (a browser origin from a broken <link href>)")
-- what Chromium 158 actually sends for that page (checked with Playwright's
-- Chromium 158.0.8127.36): the space is escaped in the origin
clean(beacon('{"preconnect_external_domain":["https://dryator.grlink%20href=https","https://a.com%22%3C%7B%7D"]}'),
      "a host escape a browser writes (%20, %22 %3C %7B %7D), no path")
-- Chromium writes back only %20 and %2A in a host (review 8's sweep); both
-- cases of the hex are escapes
clean(beacon('{"preconnect_external_domain":["https://a%2Ab.example","https://a%2ab.example"]}'),
      "the %2A Chromium writes for `*`, either case")
fires(beacon('{"preconnect_external_domain":["https://caf%C3%A9.example"]}'),
      "a non-ASCII escape (a browser writes punycode instead)", NON, 10034)
for _, esc in ipairs({ "%2f", "%2F", "%3f", "%23", "%40", "%5c", "%25", "%3a", "%2e", "%00", "%0a", "%7f", "%zz", "%2" }) do
  fires(beacon('{"preconnect_external_domain":["https://evil.example' .. esc .. 'x"]}'),
        "a host escape for a separator, a dot, a control char or a bad escape: " .. esc, NON, 10034)
end
fires(beacon('{"preconnect_external_domain":["https://dryator.grlink href=https/x.php"]}'),
      "a space in the host, with a path", NON, 10034)
fires(beacon('{"preconnect_external_domain":["https://a.com\\tx"]}'), "a tab (control character) in the host", NON, 10034)

-- ═══ Cut bodies (10034 OVERSIZE / 10035 OVERSIZE_RESULTS) and UNPARSED ═══════
fires(beacon('{"preconnect_external_domain":["http://e.example/x.php"]'),
      "truncated JSON naming preconnect", UNPARSED, 10035, "logonly")
fires(beacon('{"\\u0070reconnect_external_domain":["http://e.example/x.php"],}'),
      "escaped key in JSON the reader refuses", UNPARSED, 10035, "logonly")
clean(beacon('{"lcp":'), "broken JSON that names no preconnect entry")
do
  -- Content-Length says more than the edge holds: the list may be past the
  -- cut (the review's PoC: a padding field, or a benign results then an evil one)
  local c = post(AJAX, "", "action=rocket_beacon&pad=" .. string.rep("A", 100) .. "&results=" .. urlenc('{"preconnect_external_domain":[]}'))
  c.headers["Content-Length"] = "40000"
  fires(c, "body cut past waf_body_max_len (benign results seen, evil one past the cut)", OVERSIZE, 10034)
  -- the edge's own cap: a body of waf_body_max_len bytes is cut
  local pad = string.rep("A", 33000)
  local c2 = post(AJAX, "", "action=rocket_beacon&pad=" .. pad .. "&results=x")
  c2.body = c2.body:sub(1, 32768)
  fires(c2, "body at the edge's read cap", OVERSIZE, 10034)
  -- declared and never read (an HTTP/3 read failure under fail_open), action in the query
  local c3 = post(AJAX, "action=rocket_beacon", "")
  c3.headers["Content-Length"] = "900"
  fires(c3, "body declared and not read", OVERSIZE, 10034)
  -- a legitimate beacon over the cap (results is last and unbounded: every LCP
  -- candidate, data: URIs included) is cut inside results: logged, not refused
  local big = '{"lcp":{"type":"img","src":"data:image/png;base64,' .. string.rep("Q", 40000) .. '"},"preconnect_external_domain":["https://fonts.googleapis.com"]}'
  local bb, bct = multipart({ { "action", "rocket_beacon" }, { "rocket_beacon_nonce", "4f1c2e9ab0" },
    { "url", "https://shop.example.gr/gallery" }, { "is_mobile", "false" }, { "status", "success" }, { "results", big } })
  local cl = post(AJAX, "", bb:sub(1, 32768), bct)
  cl.headers["Content-Length"] = tostring(#bb)
  fires(cl, "large legitimate beacon cut inside results (multipart)", OVERSIZE_RESULTS, 10035, "logonly")
  local ul = beacon(big, "ue")
  ul.headers["Content-Length"] = tostring(#ul.body)
  ul.body = ul.body:sub(1, 32768)
  fires(ul, "large legitimate beacon cut inside results (urlencoded)", OVERSIZE_RESULTS, 10035, "logonly")
  -- a legitimate beacon of 32768 to ~32812 bytes: the cut lands in the
  -- closing delimiter, after results (review 4)
  for total = 32760, 32830 do
    local fields = { { "action", "rocket_beacon" }, { "rocket_beacon_nonce", "4f1c2e9ab0" },
      { "url", "https://shop.example.gr/gallery" }, { "is_mobile", "false" }, { "status", "success" } }
    local function build(n)
      local f = {}
      for i, x in ipairs(fields) do f[i] = x end
      f[#f + 1] = { "results", '{"lcp":{"src":"data:' .. string.rep("Q", n) .. '"},"preconnect_external_domain":[]}' }
      return multipart(f)
    end
    local b0 = build(0)
    local b, bct = build(total - #b0)
    assert(#b == total)
    local cw = post(AJAX, "", b:sub(1, 32768), bct)
    cw.headers["Content-Length"] = tostring(#b)
    local hit, reason, _, action = waf.check(cw)
    check(not (hit and action == "block"),
          "legitimate beacon of " .. total .. " bytes must not be refused (got " .. tostring(reason) .. ")")
  end
  -- a complete results, then a second one past the cut (PHP keeps the last)
  local two = post(AJAX, "", "action=rocket_beacon&results=" .. urlenc('{"preconnect_external_domain":[]}') .. "&results=" .. urlenc('{"lcp":"' .. string.rep("A", 100)))
  two.headers["Content-Length"] = "40000"
  fires(two, "second results past the cut", OVERSIZE, 10034)
  -- padding in a field the beacon sends short
  local longurl = post(AJAX, "", "action=rocket_beacon&url=" .. string.rep("A", 5000) .. "&results=x")
  longurl.headers["Content-Length"] = "40000"
  fires(longurl, "padding in url", OVERSIZE, 10034)
  -- multipart padding the field reader does not report as a field (review 3,
  -- each checked against PHP 8.3.6: $_POST['results'] is the payload, past
  -- the cut): every one leaves results out of the held body -> 10034
  local BND = "----WebKitFormBoundaryR"
  local EVIL = '{"preconnect_external_domain":["http://203.0.113.5/shell.php"]}'
  local function part(hdrs, value) return "--" .. BND .. "\r\n" .. hdrs .. "\r\n\r\n" .. value .. "\r\n" end
  local function cut_mp(label, pad_part, results_hdrs)
    local b = part('Content-Disposition: form-data; name="action"', "rocket_beacon")
      .. part('Content-Disposition: form-data; name="rocket_beacon_nonce"', "4f1c2e9ab0")
      .. pad_part
      .. part(results_hdrs or 'Content-Disposition: form-data; name="results"', EVIL)
      .. "--" .. BND .. "--\r\n"
    local c = post(AJAX, "", b:sub(1, 32768), "multipart/form-data; boundary=" .. BND)
    c.headers["Content-Length"] = tostring(#b)
    fires(c, label, OVERSIZE, 10034)
  end
  local A40 = string.rep("A", 40000)
  cut_mp("padding in a file part", part('Content-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain', A40))
  cut_mp("padding in a file part with an empty filename", part('Content-Disposition: form-data; name="f"; filename=""', A40))
  cut_mp("padding in a part with an empty name", part('Content-Disposition: form-data; name=""', A40))
  cut_mp("padding in a part with no Content-Disposition", part('Content-Type: text/plain', A40))
  cut_mp("padding in one long header line of a beacon part",
         part('Content-Disposition: form-data; name="status"\r\nX-P: ' .. A40, "success"))
  do
    local lines = {}
    for i = 1, 15 do lines[i] = "X-P" .. i .. ": " .. string.rep("A", 2600) end
    cut_mp("padding in 15 header lines of a beacon part",
           part('Content-Disposition: form-data; name="status"\r\n' .. table.concat(lines, "\r\n"), "success"))
  end
  cut_mp("padding in the results part's own headers", "",
         'Content-Disposition: form-data; name="results"\r\nX-P: ' .. A40)
  -- cfm.lua's burn-in first pass holds the body back for the second: no hit
  local c4 = post(AJAX, "action=rocket_beacon", "")
  c4.headers["Content-Length"] = "900"
  c4.body_deferred = true
  clean(c4, "burn-in first pass (body deferred)")
  -- the panel gate reads no body
  local c5 = post(AJAX, "action=rocket_beacon", "")
  c5.headers["Content-Length"] = "900"
  c5.body_unread = true
  clean(c5, "a gate that reads no body")
end

-- ═══ Burn-in second pass: 10034 runs early and blocks ════════════════════════
do
  local c = beacon('{"preconnect_external_domain":["http://203.0.113.5/shell.php"]}')
  c.burnin_pass = true
  fires(c, "burn-in second pass (renamed path, chunked body)", NON, 10034)
end
-- the early copy must not double-record outside the burn-in pass, nor the late one inside it
do
  set_only({ rule_cve_wp_rocket_beacon = "block", rule_cve_wp_rocket_beacon_unseen = "logonly" })
  local c = beacon('{"preconnect_external_domain":["http://203.0.113.5/shell.php"]}')
  local _, _, _, _, hits = waf.check(c)
  local n = 0
  for _, h in ipairs(hits or {}) do if tostring(h):find("WP_ROCKET", 1, true) or (type(h) == "table" and tostring(h.reason or ""):find("WP_ROCKET", 1, true)) then n = n + 1 end end
  check(n <= 1, "one WP_ROCKET record per request (got " .. n .. ")")
end

-- ═══ Origin shapes ═══════════════════════════════════════════════════════════
clean(beacon('{"preconnect_external_domain":["chrome-extension://abcdefghijklmnop"]}'),
      "an extension origin (any scheme)")
fires(beacon('{"preconnect_external_domain":["http://e.example:80:x"]}'), "two ports", NON, 10034)
fires(beacon('{"preconnect_external_domain":["http://e.example:x"]}'), "a non-numeric port", NON, 10034)
fires(beacon('{"preconnect_external_domain":["http://a]b.php"]}'), "a bracket in a DNS host", NON, 10034)
-- host-only, however odd: no path, so no cache file name (review 5 widened
-- the host so a browser's odd origin is never refused)
clean(beacon('{"preconnect_external_domain":["http://.evil"]}'), "a host starting with a dot, no path")

-- ═══ The JSON reader ═════════════════════════════════════════════════════════
local J = det._rocket_json
check(J('{"a":[1,-2.5e3,true,false,null,"x"]}') ~= nil, "json: scalars")
check(J('{"a":01}') == nil, "json: a leading zero is refused (as json_decode does)")
check(J('{"a":1.}') == nil, "json: `1.` is refused")
check(J('{"a":"\\x"}') == nil, "json: an unknown escape is refused")
check(J('{"a":"' .. "\t" .. '"}') == nil, "json: a raw control character is refused")
check(J('[1] x') == nil, "json: trailing text is refused")
check(J('"\\ud83d\\ude00"') == "\240\159\152\128", "json: a surrogate pair decodes to UTF-8")
do
  -- PHP 8.3.6, default depth 512: 511 nested containers decode, 512 do not
  local deep = string.rep("[", 511) .. string.rep("]", 511)
  check(J(deep) ~= nil, "json: 511 nested containers decode")
  check(J("[" .. deep .. "]") == nil, "json: 512 are refused (Maximum stack depth exceeded)")
end

-- ═══ Evidence: the entry that fired is returned, sanitised for the log ═══════
do
  -- the hit logs the entry that fired (the body is logged nowhere else);
  -- the value is titan's first evidence line (diet-coaching.gr, 2026-12-02).
  -- dryator.gr's `https://dryator.grlink%20href=https` was the first false
  -- positive and is accepted now (see the host-escape cases above)
  local o = "http://54.217.237.150/fonts/style.css"
  local logged = {}
  local saved = ngx.log
  ngx.log = function(lvl, ...) if lvl == ngx.WARN then logged[#logged + 1] = table.concat({ ... }) end end
  set_only({ rule_cve_wp_rocket_beacon = "block" })
  -- an IP of its own: the cases above already logged (and throttled) theirs
  local function ev_beacon() local c = beacon('{"preconnect_external_domain":["' .. o .. '"]}'); c.ip = "198.51.100.77"; return c end
  fires(ev_beacon(), "evidence: an attack entry", NON, 10034)
  local line
  for _, l in ipairs(logged) do if l:find("[cfm_waf] evidence", 1, true) then line = l end end
  check(line ~= nil, "evidence: an evidence line is logged")
  check(line and line:find('rule=10034', 1, true) ~= nil, "evidence: the line names the rule (got " .. tostring(line) .. ")")
  check(line and line:find('value="' .. o .. '"', 1, true) ~= nil, "evidence: the line carries the entry (got " .. tostring(line) .. ")")
  check(line and line:find('host="', 1, true) ~= nil, "evidence: host is quoted")
  -- the same IP again within a minute: no second line
  logged = {}
  fires(ev_beacon(), "evidence: repeat", NON, 10034)
  check(#logged == 0, "evidence: one line per IP per minute (got " .. #logged .. ")")
  logged = {}
  set_only({})
  clean(beacon('{"preconnect_external_domain":["' .. o .. '"]}'), "evidence: rule disabled")
  check(#logged == 0, "evidence: nothing logged when the rule is disabled")
  ngx.log = saved
  local E = waf._evidence_text
  check(E('a"b\\c\nd') == "a?b?c?d", "evidence: quotes, backslashes, control chars become ? (got " .. E('a"b\\c\nd') .. ")")
  check(#E(string.rep("x", 500)) == 200, "evidence: clipped at 200 bytes")
  check(E("\195\169") == "??", "evidence: non-ASCII bytes become ?")
  check(E(nil) == "", "evidence: nil is empty")
end

-- ═══ %0a / %0d go as esc_url's _deep_replace takes them out ══════════════════
do
  local D = require("cfm_waf_detectors")._drop_crlf_escapes
  -- WordPress's own way: again until nothing is left to take
  local function deep_replace(s)
    local n
    repeat s, n = s:gsub("%%0[aAdD]", "") until n == 0
    return s
  end
  local bits = { "%", "0", "a", "D", "%0", "%0a", "0A", "d", "x", "%%", "\0", "\255" }
  local seed, same, nested = 7, true, 0
  local function rnd(k) seed = (seed * 16807) % 2147483647 return seed % k + 1 end
  for _ = 1, 20000 do
    local t = {}
    for i = 1, rnd(24) do t[i] = bits[rnd(#bits)] end
    local s = table.concat(t)
    if s:gsub("%%0[aAdD]", ""):find("%%0[aAdD]") then nested = nested + 1 end
    if D(s) ~= deep_replace(s) then same = false break end
  end
  check(same, "%0a / %0d: one pass leaves what the repeated replace leaves")
  check(nested > 500, "%0a / %0d: enough values where one removal forms another (" .. nested .. ")")
  local long = ("ab%0%0aac"):rep(3000) .. "%0a" .. ("x"):rep(5000)
  check(D(long) == deep_replace(long), "%0a / %0d: a value longer than one piece")
end

-- ═══ Both disabled → silent ══════════════════════════════════════════════════
set_only({})
clean(beacon('{"preconnect_external_domain":["http://203.0.113.5/shell.php"]}'), "rules disabled")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_wp_rocket_test: OK")
