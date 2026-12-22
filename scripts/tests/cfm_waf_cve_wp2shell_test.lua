-- Tests for the WordPress-core "wp2shell" detector (rule 10011, WAF_CVE).
-- Chained CVE-2026-63030 (REST batch route confusion) + CVE-2026-60137 (core
-- SQLi). Production tier: block. Modelled on the public PoC (Icex0/wp2shell-poc):
-- an anonymous POST to the batch endpoint (/wp-json/batch/v1 or /?rest_route=
-- /batch/v1) whose JSON body nests a batch and a "///" desync primer, smuggling a
-- GET to /wp/v2/users?author_exclude=<url-encoded SQLi>. The batch value is
-- url-encoded on the wire (urllib.quote), which normalize()'s url-decode reveals.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR = 0, WARN = 1, INFO = 2,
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

local function post(uri, args, body)
  return { uri = uri, args = args or "", method = "POST", ip = "198.51.100.66",
           headers = { ["Content-Type"] = "application/json" }, body = body, cookie = "" }
end

local function fires(c, label, want)
  local hit, reason = waf.check(c)
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == want, label .. " — reason=" .. want .. " (got " .. tostring(reason) .. ")")
end
local function clean(c, label)
  local hit = waf.check(c)
  check(hit ~= true, label .. " — must NOT fire (got hit=" .. tostring(hit) .. ")")
end

set_only({ rule_cve_wp2shell = "block", rule_cve_wp2shell_oversize = "block" })

local SQLI   = "WAF_CVE:CVE_2026_60137:WP_CORE:BATCH_SQLI"
local DESYNC = "WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_DESYNC"

-- The smuggled author_exclude value as it rides the wire: urllib.quote(safe="")
-- of `0) OR SLEEP(0)-- -` => `0%29%20OR%20SLEEP%280%29--%20-`
local ENC_SQLI = "0%29%20OR%20SLEEP%280%29--%20-"

-- ── Positives ───────────────────────────────────────────────────────────────
-- Leg A: SQLi in author_exclude, via /wp-json/batch/v1
fires(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"POST","path":"/wp/v2/posts","body":{"requests":['
      .. '{"method":"POST","path":"///"},'
      .. '{"method":"GET","path":"/wp/v2/users?author_exclude=' .. ENC_SQLI .. '"},'
      .. '{"method":"GET","path":"/wp/v2/posts"}]}}]}'),
      "wp2shell SQLi via /wp-json/batch/v1", SQLI)

-- Leg A via ?rest_route=/batch/v1 form (endpoint in args), author_not_in variant
fires(post("/", "rest_route=/batch/v1",
      '{"requests":[{"method":"GET","path":"/wp/v2/users?author_not_in=0%29%20AND%20%281%3D1%29--%20-"}]}'),
      "wp2shell SQLi via ?rest_route=/batch/v1 (author_not_in)", SQLI)

-- Endpoint-encoding evasion: rest_route=%2fbatch%2fv1 still routes in WP, so the
-- gate must url-decode. SQLi present -> still fires.
fires(post("/", "rest_route=%2fbatch%2fv1",
      '{"requests":[{"method":"GET","path":"/wp/v2/users?author_exclude=' .. ENC_SQLI .. '"}]}'),
      "wp2shell SQLi via URL-encoded rest_route batch endpoint", SQLI)

-- Leg B: the "///" desync primer alone (route confusion), no SQL present
fires(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"POST","path":"///"},{"method":"POST","path":"/wp/v2/posts"}]}'),
      "wp2shell batch desync primer (///)", DESYNC)

-- Pretty-printed JSON (spaced colon) must still match the primer.
fires(post("/wp-json/batch/v1", "",
      '{"requests": [{"method": "POST", "path": "///"}]}'),
      "wp2shell desync primer, pretty-printed JSON", DESYNC)

-- Escape evasion: "\/\/\/" is a valid JSON spelling of "///" that WordPress still
-- routes to the primer path; normalize() does not JSON-unescape, so the primer
-- match must tolerate the optional backslash before each slash.
fires(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"POST","path":"\\/\\/\\/"}]}'),
      "wp2shell desync primer, JSON-escaped slashes (\\/\\/\\/)", DESYNC)

-- Comment-obfuscated SQLi (MySQL # comment, /**/ around OR) must NOT be dodgeable:
-- author_exclude=0)/**/OR/**/(1=1)#  — no sleep/union/`) or `/`-- -` keyword present,
-- but the extracted value has non-integer bytes, so the value-scoped check fires.
fires(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"GET","path":"/wp/v2/users?author_exclude='
      .. '0%29%2F%2A%2A%2FOR%2F%2A%2A%2F%281%3D1%29%23"}]}'),
      "wp2shell SQLi via /**/+# comment obfuscation (no keyword marker)", SQLI)

-- ── Negatives ───────────────────────────────────────────────────────────────
-- Legit batch request: real integer author_exclude, no primer, no SQL.
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"GET","path":"/wp/v2/posts?author_exclude=5,6"}]}'),
      "legit batch: integer author_exclude CSV")

-- Legit REST array form + a second query param: value must be extracted per-param.
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"GET","path":"/wp/v2/posts?author_exclude[]=5&author_exclude[]=6&per_page=10"}]}'),
      "legit batch: author_exclude[] array form")

-- Legit space-separated id list (wp_parse_id_list tolerates spaces).
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"GET","path":"/wp/v2/posts?author_exclude=5%2C%206"}]}'),
      "legit batch: author_exclude=5, 6 (spaced list)")

-- Legit list whose separator space is form-encoded as `+` (normalize() decodes
-- %xx but NOT `+`, so the `+` reaches the value check literally). wp_parse_id_list
-- treats it as a space, so it must stay clean — `+` alone can't form an injection.
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"GET","path":"/wp/v2/posts?author_exclude=5,+6"}]}'),
      "legit batch: author_exclude=5,+6 (plus-encoded space)")

-- FP GUARD: a legit batch that filters by integer author_exclude AND creates a post
-- whose PROSE contains ") or " / ") and " — the old whole-body keyword match blocked
-- this; the value-scoped check must not. This is the core WordPress-fleet FP.
clean(post("/wp-json/batch/v1", "",
      '{"requests":[' ..
      '{"method":"GET","path":"/wp/v2/posts?author_exclude=5"},' ..
      '{"method":"POST","path":"/wp/v2/posts","body":{"content":"Pick option (a) or (b), then (this) and (that)."}}' ..
      ']}'),
      "FP guard: integer author_exclude + prose ') or '/') and ' in another sub-request")

-- FP GUARD: a post that merely *mentions* author_exclude in prose (no `=` param).
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"POST","path":"/wp/v2/posts","body":{"content":'
      .. '"Use author_exclude to hide authors; combine (this) and (that)."}}]}'),
      "FP guard: author_exclude named in prose, not a query param")

-- FP GUARD: a field VALUE that happens to be /// must not read as the primer path.
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"POST","path":"/wp/v2/posts","body":{"slug":"foo","title":"about /// slashes"}}]}'),
      "FP guard: /// inside content, not a path value")

-- SQL-looking payload but NOT the batch endpoint -> this rule stays scoped
-- (generic SQLi rule 301 is what would catch it elsewhere).
clean(post("/wp-json/wp/v2/users", "author_exclude=" .. ENC_SQLI, "{}"),
      "author_exclude SQLi but NOT the batch endpoint (out of scope here)")

-- Batch endpoint but a completely benign nested batch (no primer, no SQL).
clean(post("/wp-json/batch/v1", "",
      '{"requests":[{"method":"POST","path":"/wp/v2/comments","body":{"content":"hello"}}]}'),
      "legit nested batch, benign body")

-- ── Shapes the two markers miss (antalaktica.gr, 2026-11-15) ────────────────
local OVERSIZE = "WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_OVERSIZE"
local OVERSIZE_LI = "WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_OVERSIZE:WP_LOGGED_IN"
local PATHC = "WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_PATH_CONFUSION"
local NESTED = "WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_NESTED"
local WP_COOKIE = "wordpress_logged_in_0123456789abcdef0123456789abcdef=admin%7C1%7Cx"

local function req(t)
  local c = { uri = t.uri or "/", args = t.args or "", method = t.method or "POST",
              ip = "198.51.100.66", headers = t.headers or { ["Content-Type"] = "application/json" },
              body = t.body or "", cookie = t.cookie or "",
              body_deferred = t.deferred, body_unread = t.unread }
  return c
end
local function acts(c, label, want, want_action, want_rule)
  local hit, reason, _, action, _, rule = waf.check(c)
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == want, label .. " — reason=" .. want .. " (got " .. tostring(reason) .. ")")
  check(action == want_action, label .. " — action=" .. want_action .. " (got " .. tostring(action) .. ")")
  -- OVERSIZE is rule 10042's (ban held); every other tag is 10011's.
  want_rule = want_rule or ((want == OVERSIZE or want == OVERSIZE_LI) and 10042 or 10011)
  check(tonumber(rule) == want_rule, label .. " — rule=" .. want_rule .. " (got " .. tostring(rule) .. ")")
end

-- The exploit's shape: a 3 MB body padded in front, of which the edge holds
-- the first 32 KB (Content-Length says more). The payload is out of view.
local PAD = string.rep("A", 32768)
local function json_cut_headers(cl)
  return { ["Content-Type"] = "application/json", ["Content-Length"] = tostring(cl) }
end
acts(req{ args = "rest_route=/batch/v1", body = '{"pad":"' .. PAD:sub(1, 32760), headers = json_cut_headers(3091262) },
     "OVERSIZE: padded batch on ?rest_route=, cut at waf_body_max_len", OVERSIZE, "block")
acts(req{ uri = "/wp-json/batch/v1", body = PAD, headers = json_cut_headers(2700000) },
     "OVERSIZE: padded batch on /wp-json/batch/v1", OVERSIZE, "block")
-- Chunked (no Content-Length): the edge holds exactly waf_body_max_len bytes.
acts(req{ args = "rest_route=/batch/v1", body = PAD },
     "OVERSIZE: chunked padded body, window full", OVERSIZE, "block")
-- cfm.lua's deferred first pass (body read only in the burn-in pass): a
-- declared length past the window decides there.
acts(req{ args = "rest_route=/batch/v1", deferred = true, headers = json_cut_headers(3091262) },
     "OVERSIZE: deferred first pass, Content-Length past the window", OVERSIZE, "block")
-- A body the edge never read.
acts(req{ args = "rest_route=/batch/v1", unread = true, headers = json_cut_headers(3091262) },
     "OVERSIZE: unread body", OVERSIZE, "block")
-- Order: in cfm.lua's body burn-in only BURNIN_ENFORCE_IDS blocks are
-- enforced and the pass ends at the first block, so padding built to trip an
-- earlier block rule (10005's revslider words) must not shadow 10042 there.
-- Outside the burn-in the held 10042 is recorded late: the armed 10005 block
-- is the headline (a block either way), and 10042 rides along.
do
  set_only({ rule_cve_wp2shell = "block", rule_cve_wp2shell_oversize = "block", rule_cve_revslider = "block" })
  local body = 'action=revslider_ajax_action&client_action=update_plugin&pad=' .. PAD
  local FORMH = { ["Content-Type"] = "application/x-www-form-urlencoded", ["Content-Length"] = "3091262" }
  local c = req{ args = "rest_route=/batch/v1", body = body:sub(1, 32768), headers = FORMH }
  c.burnin_pass = true
  acts(c, "OVERSIZE wins over a revslider block in the padding (burn-in second pass)", OVERSIZE, "block")
  local hit, reason, _, action, hits, rule = waf.check(req{ args = "rest_route=/batch/v1", body = body:sub(1, 32768),
                                                             headers = FORMH })
  check(hit == true and action == "block" and tonumber(rule) == 10005,
        "outside the burn-in the armed revslider block is the headline (got " .. tostring(reason) .. " " .. tostring(rule) .. ")")
  local seen = false
  for _, h in ipairs(hits or {}) do if tonumber(h.waf_rule_id) == 10042 then seen = true end end
  check(seen, "the held 10042 is still recorded after an earlier block (::done::)")
  set_only({ rule_cve_wp2shell = "block", rule_cve_wp2shell_oversize = "block" })
end
-- A rule that raises after step 0: the deferred 10042 still blocks (an
-- operator's exclude of it lets the error go up, as before).
do
  local DET = require("cfm_waf_detectors")
  local orig = DET.detect_cve_pixelyoursite_session_xss
  set_only({ rule_cve_wp2shell = "block", rule_cve_wp2shell_oversize = "block",
             rule_cve_pixelyoursite_session_xss = "block" })
  DET.detect_cve_pixelyoursite_session_xss = function() error("boom") end
  local function cut() return req{ args = "rest_route=/batch/v1", body = PAD, headers = json_cut_headers(2700000) } end
  acts(cut(), "a raise after 10042's pass blocks as the deferred 10042", OVERSIZE, "block")
  local c = cut(); c.skip_rule_ids = { [10042] = true }
  check(not pcall(waf.check, c), "a raise with 10042 excluded goes up as before")
  DET.detect_cve_pixelyoursite_session_xss = orig
  set_only({ rule_cve_wp2shell = "block", rule_cve_wp2shell_oversize = "block" })
end
-- The size is a fact about the core route only: a plugin's own batch-like
-- namespace, a /batch/v12 or another app's API with a large body is not it.
clean(req{ uri = "/wp-json/acme-batch/v1/import", body = PAD, headers = json_cut_headers(900000) },
      "a plugin's acme-batch/v1 route with a large body")
clean(req{ uri = "/api/batch/v12/upload", body = PAD, headers = json_cut_headers(900000) },
      "a /batch/v12 path with a large body")
clean(req{ uri = "/apis/batch/v1/namespaces/x/jobs", body = PAD, headers = json_cut_headers(900000) },
      "another app's batch/v1 API with a large body")
clean(req{ args = "rest_route=/acme-batch/v1/import", body = PAD, headers = json_cut_headers(900000) },
      "a rest_route naming a plugin's acme-batch/v1 route")
clean(req{ args = "next=/batch/v1", body = PAD, headers = json_cut_headers(900000) },
      "batch/v1 in another query parameter")
-- ... while every spelling WordPress routes to the core batch route is.
acts(req{ uri = "/wp-json/batch/v1/", body = PAD, headers = json_cut_headers(900000) },
     "OVERSIZE: /wp-json/batch/v1/ (trailing slash)", OVERSIZE, "block")
acts(req{ uri = "/index.php/wp-json/batch/v1", body = PAD, headers = json_cut_headers(900000) },
     "OVERSIZE: /index.php/wp-json/batch/v1", OVERSIZE, "block")
acts(req{ args = "rest_route=%2FBATCH%2FV1%2F", body = PAD, headers = json_cut_headers(900000) },
     "OVERSIZE: rest_route encoded, upper case, trailing slash", OVERSIZE, "block")
acts(req{ args = "rest.route=/batch/v1", body = PAD, headers = json_cut_headers(900000) },
     "OVERSIZE: rest.route (PHP registers it as rest_route)", OVERSIZE, "block")
acts(req{ uri = "/", headers = { ["Content-Type"] = "application/x-www-form-urlencoded",
                                 ["Content-Length"] = "3000000" },
          body = ("rest_route=%2Fbatch%2Fv1&pad=" .. PAD):sub(1, 32768) },
     "OVERSIZE: POST-body rest_route, body cut", OVERSIZE, "block")
-- The markers in what the edge holds come first: a DESYNC in the first 32 KB
-- of a cut form batch is 10011's armed block, not the held size.
acts(req{ uri = "/wp-json/batch/v1",
          headers = { ["Content-Type"] = "application/x-www-form-urlencoded", ["Content-Length"] = "3000000" },
          body = ("requests[0][path]=%2F%2F%2F&pad=" .. PAD):sub(1, 32768) },
     "DESYNC in the held part of a cut form batch", DESYNC, "block")
-- Each rule stands alone.
set_only({ rule_cve_wp2shell_oversize = "block" })
acts(req{ uri = "/wp-json/batch/v1", body = PAD, headers = json_cut_headers(2700000) },
     "OVERSIZE with 10011 disabled", OVERSIZE, "block")
-- ... also when the held part shows a marker 10011 does not block (10011
-- disabled or logonly): the marker must not hide the cut body.
do
  local cut_desync = req{ uri = "/wp-json/batch/v1",
    headers = { ["Content-Type"] = "application/x-www-form-urlencoded", ["Content-Length"] = "3000000" },
    body = ("requests[0][path]=%2F%2F%2F&pad=" .. PAD):sub(1, 32768) }
  acts(cut_desync, "OVERSIZE with 10011 disabled and a DESYNC in the held part", OVERSIZE, "block")
  set_only({ rule_cve_wp2shell = "logonly", rule_cve_wp2shell_oversize = "block" })
  local hit, reason, _, action, hits, rule = waf.check(cut_desync)
  check(hit == true and action == "block" and tonumber(rule) == 10042,
        "10011 logonly: 10042 still blocks the cut body (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  local seen = false
  for _, h in ipairs(hits or {}) do if tonumber(h.waf_rule_id) == 10011 then seen = true end end
  check(seen, "10011 logonly: its DESYNC is still recorded")
  local c = req{ uri = "/wp-json/batch/v1", headers = cut_desync.headers, body = cut_desync.body }
  c.burnin_pass = true
  acts(c, "10011 logonly, burn-in second pass: 10042 still blocks", OVERSIZE, "block")
end
set_only({ rule_cve_wp2shell = "block" })
clean(req{ uri = "/wp-json/batch/v1", body = PAD, headers = json_cut_headers(2700000) },
      "10042 disabled: a cut batch is not refused")
set_only({ rule_cve_wp2shell = "block", rule_cve_wp2shell_oversize = "block" })
-- A login cookie (the block editor's widget save can be large): logonly.
do
  local h = json_cut_headers(90000); h["X-WP-Nonce"] = "0123456789"
  acts(req{ uri = "/wp-json/batch/v1", body = PAD, headers = h, cookie = WP_COOKIE },
       "OVERSIZE with a WordPress login cookie and a REST nonce: recorded, not refused", OVERSIZE_LI, "logonly")
end
acts(req{ uri = "/wp-json/batch/v1", args = "_wpnonce=0123456789", body = PAD, headers = json_cut_headers(90000),
          cookie = WP_COOKIE },
     "OVERSIZE with a login cookie and ?_wpnonce=: recorded, not refused", OVERSIZE_LI, "logonly")
-- A forged cookie alone is anonymous to WordPress (no nonce: cookie auth
-- dropped), so it does not soften OVERSIZE.
acts(req{ uri = "/wp-json/batch/v1", body = PAD, headers = json_cut_headers(90000), cookie = WP_COOKIE },
     "OVERSIZE: login cookie with no REST nonce", OVERSIZE, "block")
do
  local h = json_cut_headers(90000); h["X-WP-Nonce"] = "0123456789"
  acts(req{ uri = "/wp-json/batch/v1", body = PAD, headers = h, cookie = "x=wordpress_logged_in_abc=1" },
       "OVERSIZE: the cookie name only inside another cookie's value", OVERSIZE, "block")
end
-- A GET / PUT the gate takes as a POST: WordPress reads the body from
-- php://input whatever the method; the edge reads none of a GET's.
acts(req{ method = "GET", args = "rest_route=/batch/v1",
          headers = { ["X-HTTP-Method-Override"] = "POST", ["Content-Type"] = "application/json",
                      ["Content-Length"] = "4000" } },
     "OVERSIZE: GET with a body under X-HTTP-Method-Override: POST", OVERSIZE, "block")
acts(req{ method = "GET", args = "rest_route=/batch/v1&_method=POST",
          headers = { ["Transfer-Encoding"] = "chunked" } },
     "OVERSIZE: chunked GET under ?_method=POST", OVERSIZE, "block")
acts(req{ method = "PUT", args = "rest_route=/batch/v1&_method=POST", body = PAD:sub(1, 2000),
          headers = json_cut_headers(200000) },
     "OVERSIZE: PUT under ?_method=POST, body held in part", OVERSIZE, "block")

-- Form-encoded batch: WordPress reads `requests` from $_POST / $_GET too.
local FORM = { ["Content-Type"] = "application/x-www-form-urlencoded" }
acts(req{ uri = "/wp-json/batch/v1", headers = FORM,
          body = "requests%5B0%5D%5Bmethod%5D=POST&requests%5B0%5D%5Bpath%5D=%2F%2F%2F" },
     "DESYNC in a form-encoded batch", DESYNC, "block")
-- rest_route in the POST body (WordPress reads public query vars from $_POST).
acts(req{ uri = "/", headers = FORM,
          body = "rest_route=%2Fbatch%2Fv1&requests[0][path]=///" },
     "DESYNC, batch route named by a POST-body rest_route", DESYNC, "block")
-- A query-only batch under GET ?_method=POST.
acts(req{ method = "GET", headers = {},
          args = "rest_route=/batch/v1&_method=POST&requests[0][path]=%2F%2F%2F" },
     "DESYNC, GET under _method=POST, requests in the query", DESYNC, "block")
-- ... and under X-HTTP-Method-Override.
acts(req{ method = "GET", headers = { ["X-HTTP-Method-Override"] = "POST" },
          args = "rest_route=/batch/v1&requests[0][path]=///" },
     "DESYNC, GET under X-HTTP-Method-Override: POST", DESYNC, "block")
-- SQLi in a multipart batch's path field.
do
  local bnd = "----x"
  local mp = "--" .. bnd .. "\r\nContent-Disposition: form-data; name=\"requests[0][path]\"\r\n\r\n"
    .. "/wp/v2/users?author_exclude=0) OR SLEEP(1)-- -\r\n--" .. bnd .. "--\r\n"
  acts(req{ uri = "/wp-json/batch/v1", headers = { ["Content-Type"] = "multipart/form-data; boundary=" .. bnd },
            body = mp },
       "SQLI in a multipart batch path field", SQLI, "block")
end

-- Burn-in tags: logonly.
acts(req{ uri = "/wp-json/batch/v1",
          body = '{"requests":[{"method":"POST","path":"//:"},{"method":"GET","path":"/wp/v2/posts"}]}' },
     "PATH_CONFUSION: //: path", PATHC, "logonly")
acts(req{ uri = "/wp-json/batch/v1",
          body = '{"requests":[{"method":"POST","path":"/wp/v2/posts////"}]}' },
     "PATH_CONFUSION: //// at the end of a path", PATHC, "logonly")
acts(req{ uri = "/wp-json/batch/v1",
          body = '{"requests":[{"method":"POST","path":"/wp/v2/posts","body":{"requests":[{"path":"/wp/v2/users"}]}}]}' },
     "NESTED: a batch inside a sub-request body (JSON)", NESTED, "logonly")
acts(req{ uri = "/wp-json/batch/v1", headers = FORM,
          body = "requests[0][path]=/wp/v2/posts&requests[0][body][requests][0][path]=/wp/v2/users" },
     "NESTED: a batch inside a sub-request body (form)", NESTED, "logonly")

-- Negatives.
-- A `[path]` deeper in a sub-request's body is not its path, and a key that
-- only starts with `requests` is not the requests param.
clean(req{ uri = "/wp-json/batch/v1", headers = FORM,
           body = "requests[0][path]=/wp/v2/posts&requests[0][body][path]=///" },
      "form: a body field named path holding ///")
clean(req{ uri = "/wp-json/batch/v1", headers = FORM, body = "requestsx[0][path]=///" },
      "form: requestsx is not the requests param")
-- WordPress reads _method from the query only: a PUT whose body says
-- _method=POST is a PUT (the batch route answers 404).
clean(req{ method = "PUT", args = "rest_route=/batch/v1",
           headers = { ["Content-Type"] = "application/x-www-form-urlencoded", ["Content-Length"] = "200000" },
           body = ("_method=POST&pad=" .. PAD):sub(1, 2000) },
      "PUT with _method=POST in the body only")
clean(req{ uri = "/wp-json/batch/v1", cookie = WP_COOKIE,
           body = '{"validation":"require-all-validate","requests":[{"method":"PUT","path":"/wp/v2/widgets/block-2",'
             .. '"body":{"id":"block-2","sidebar":"sidebar-1","instance":{"raw":{"content":"<p>hi</p>"}}}},'
             .. '{"method":"POST","path":"/wp/v2/sidebars/sidebar-1","body":{"widgets":["block-2"]}}]}' },
      "legit widget-screen save batch")
clean(req{ uri = "/wp-json/batch/v1",
           body = '{"requests":[{"method":"POST","path":"/wp/v2/posts","body":{"meta":{"path":"//cdn.example.com/a.js"}}}]}' },
      "protocol-relative URL in a sub-request field named path")
clean(req{ uri = "/wp-json/batch/v1",
           body = '{"requests":[{"method":"GET","path":"/wp/v2//posts"}]}' },
      "a double slash before a route segment is not the confusion")
clean(req{ method = "GET", headers = { ["X-HTTP-Method-Override"] = "POST" }, args = "rest_route=/batch/v1" },
      "query-only GET under the override, no body declared")
clean(req{ method = "GET", headers = {}, args = "rest_route=/batch/v1&requests[0][path]=///" },
      "plain GET to the batch route (WordPress does not serve it)")
clean(req{ args = "rest_route=/batch/v1", deferred = true, headers = { ["Content-Type"] = "application/json" } },
      "deferred first pass with no Content-Length: decided in the second pass")
clean(req{ args = "rest_route=/batch/v1", body = '{"requests":[]}',
           headers = { ["Content-Type"] = "application/json", ["Content-Length"] = "15" } },
      "small complete batch body with its Content-Length")
clean(req{ uri = "/", headers = FORM, body = "rest_route=%2Fwp%2Fv2%2Fposts&s=batch" .. PAD:sub(1, 100) },
      "POST-body rest_route naming another route")
clean(req{ uri = "/contact", body = PAD, headers = json_cut_headers(900000) },
      "a cut body off the batch route is not this rule's")

if fails > 0 then
  io.stderr:write(("cfm_waf wp2shell CVE tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf WordPress-core wp2shell (rule 10011, CVE-2026-63030 + CVE-2026-60137)")
