-- What cfm_waf_tier_review_2026_11_17_test.lua held of 701 and 601 (from the 2026-11-17 review)
-- and of 307 before their Lua went.
_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
require("cfm_waf") -- gives the detectors their config
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- ── Rule 701: SSRF_DWORD_IP only for an IPv4-sized value ─────────────────────
do
  check(det.detect_ssrf_proto("u=http://2130706433/", "") == "SSRF_DWORD_IP", "://2130706433 (127.0.0.1)")
  check(det.detect_ssrf_proto("u=http://4294967295/", "") == "SSRF_DWORD_IP", "://4294967295 (the top)")
  check(det.detect_ssrf_proto("search=https://4932498770&per_page=20", "") == nil,
        "://4932498770 is no address (a shop's search, 2026-11-16)")
  check(det.detect_ssrf_proto("a=https://4932498770&b=http://3232235777/", "") == "SSRF_DWORD_IP",
        "a later valid DWORD still fires")
  check(det.detect_ssrf_proto("u=http://21307064330/", "") == nil, "11 digits")
end

-- ── Rule 601: not on the Optimization Detective beacon ───────────────────────
do
  local ctl = '{"url":"https://example.gr/en/","elements":[{"xpath":"\1"}]}'
  local h = { ["content-type"] = "application/json" }
  check(det.detect_ctrl_chars("", ctl, h, "/wp-json/wp/v2/posts") == true, "premise: control bytes in JSON")
  check(det.detect_ctrl_chars("slug=b9ca&current_etag=1962", ctl, h,
          "/en/wp-json/optimization-detective/v1/url-metrics:store") == false, "OD beacon, /en/ prefix")
  check(det.detect_ctrl_chars("rest_route=%2Foptimization-detective%2Fv1%2Furl-metrics%3Astore", ctl, h,
          "/index.php") == false, "OD beacon, ?rest_route= (encoded)")
  check(det.detect_ctrl_chars("rest_route=/optimization-detective/v1/url-metrics:store", ctl, h,
          "/") == false, "OD beacon, ?rest_route= (raw)")
  check(det.detect_ctrl_chars("", ctl, h, "/wp-json/optimization-detective/v1/other") == true,
        "another OD route still checked")
  -- Anchored: the string elsewhere skips nothing.
  check(det.detect_ctrl_chars("", ctl, h, "/x.php/wp-json/optimization-detective/v1/url-metrics:store") == true,
        "PATH_INFO behind a script is still checked")
  check(det.detect_ctrl_chars("", ctl, h, "/a/b/wp-json/optimization-detective/v1/url-metrics:store") == true,
        "two segments in front are still checked")
  check(det.detect_ctrl_chars("x=1&rest_route=/optimization-detective/v1/url-metrics:store", ctl, h,
          "/wp-login.php") == true, "rest_route on /wp-login.php is still checked")
  check(det.detect_ctrl_chars("rest_route=/optimization-detective/v1/url-metrics:store/../../x", ctl, h,
          "/") == true, "a rest_route that only starts with the route is still checked")
  check(det.detect_ctrl_chars("q=rest_route=/optimization-detective/v1/url-metrics:store", ctl, h,
          "/") == true, "the string inside another field's value is still checked")
  check(det.detect_ctrl_chars("rest_route=/optimization-detective/v1/url-metrics:store", ctl, h,
          "/login") == true, "rest_route on another app's /login is still checked")
  check(det.detect_ctrl_chars("rest_route=/optimization-detective/v1/url-metrics:store", ctl, h,
          "/en/") == false, "rest_route under a language prefix")
end

do
  check(det.xxe_external_entity('<!DOCTYPE html SYSTEM "about:legacy-compat"><html/>') == false,
        "HTML5 legacy doctype is no external DTD")
end

if fails > 0 then
  io.stderr:write(("cfm_waf 701 / 601 cases of 2026-11-17: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: 701 numbers, 601 beacon, 307 doctype")
