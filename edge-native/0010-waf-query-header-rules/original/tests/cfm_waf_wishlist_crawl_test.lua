-- Tests for rule 531 (rule_wc_wishlist_get_crawl, WAF_WISHLIST_CRAWL,
-- logonly): rule 530's crawl on the wishlist link, ?add_to_wishlist=<id>
-- (YITH WooCommerce Wishlist). The detector is 530's with another field, so
-- its stand-downs are tested in full in cfm_waf_cart_crawl_test.lua; here:
-- each tag, each stand-down once, and how the two rules share a request.
-- The positives are links from the fleet's edge logs (2026-12-25).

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

local function set_only(map)
  for k, _ in pairs(waf.get_config()) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0.1 Safari/605.1.15"
local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
local META = "Mozilla/5.0 (compatible; meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))"
local TIKTOK = "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/154.0.0.0 Mobile Safari/537.36 musical_ly_2023909030"
local WISH = "_wpnonce=5eb54ed5cf&add_to_wishlist=14838"

local function req(o)
  local host = "shop.example.gr"
  return { skip_rule_ids = o.skip, critical_only = o.critical,
           uri = "/product/tea/", args = o.args or WISH, method = o.method or "GET",
           raw_uri = "/product/tea/?" .. (o.args or WISH), host = host, ip = "198.51.100.7",
           headers = { host = host, ["user-agent"] = o.ua or SAFARI, referer = o.referer,
                       ["sec-fetch-site"] = o.site, cookie = o.cookie, accept = "text/html" },
           body = o.body or "", cookie = o.cookie or "" }
end

local function is(o, label, want_reason, want_rid, want_action)
  local hit, reason, _, action, hits, rid = waf.check(req(o))
  if not want_reason then
    check(not hit, label .. ": no hit (got " .. tostring(reason) .. ")")
    return hits
  end
  check(hit == true and reason == want_reason and rid == want_rid and action == want_action,
    ("%s: want %s/%d/%s, got %s/%s/%s"):format(label, want_reason, want_rid, want_action,
      tostring(reason), tostring(rid), tostring(action)))
  return hits
end

-- ── Shipped configuration ─────────────────────────────────────────────────
check(waf.get_config().rule_wc_wishlist_get_crawl == "challenge_v2", "531 ships at challenge_v2")
is({}, "defaults: a wishlist link with no Referer", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "challenge_v2")

-- ── Tags ──────────────────────────────────────────────────────────────────
set_only({ rule_wc_wishlist_get_crawl = "logonly" })
is({}, "browser UA, no Referer", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")
is({ method = "HEAD" }, "HEAD", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")
is({ referer = "https://www.google.com/" }, "another site's Referer", "WAF_WISHLIST_CRAWL:XSITE", 531, "logonly")
local hits = is({ ua = META }, "a declared crawler", "WAF_WISHLIST_CRAWL:CRAWLER", 531, "logonly")
check(waf.cart_crawl_redirect(hits) == false, "530's redirect never follows a 531 hit")

-- ── Stand-downs ───────────────────────────────────────────────────────────
is({ referer = "https://www.shop.example.gr/shop/" }, "a click in the shop")
is({ site = "same-origin" }, "Fetch Metadata same-origin")
is({ cookie = "wp_woocommerce_session_ab=1" }, "a WooCommerce session")
is({ cookie = "a=b; wordpress_logged_in_ab=1" }, "a login")
is({ method = "POST", body = WISH }, "a POST (the plugin's AJAX)")
is({ args = "add_to_wishlist=" }, "an empty id")
is({ args = "remove_from_wishlist=14838" }, "another field")
is({ args = "add_to_wishlist_x=14838" }, "a field that only starts the same")
is({ args = "add-to-cart=14838" }, "530's field alone, 530 off")

-- ── Next to 530: a link with both fields is 530's, once ───────────────────
local BOTH = "_wpnonce=a9d354fe6f&add-to-cart=11748&add_to_wishlist=12470"
local function ids(h)
  local t = {}
  for _, x in ipairs(h or {}) do t[#t + 1] = tostring(x.waf_rule_id) end
  return table.concat(t, ",")
end
set_only({ rule_wc_cart_get_crawl = "challenge_v2", rule_wc_wishlist_get_crawl = "logonly" })
check(ids(is({ args = BOTH }, "both fields", "WAF_CART_CRAWL:NO_REFERER", 530, "challenge_v2")) == "530", "both fields: 530 only")
check(ids(is({ args = BOTH, ua = META }, "both fields, a crawler", "WAF_CART_CRAWL:CRAWLER", 530, "logonly")) == "530",
  "both fields, a crawler: 530 only")
is({}, "the wishlist field alone, 530 on", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")
-- an add-to-cart that 530 does not count (no id) leaves the wishlist to 531
is({ args = "add-to-cart=&add_to_wishlist=12470" }, "an empty add-to-cart", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")
is({ args = BOTH, skip = { [530] = true } }, "both fields, 530 excluded on the vhost", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")
check(ids(is({ args = BOTH, skip = { [612] = true } }, "both fields, another rule excluded", "WAF_CART_CRAWL:NO_REFERER", 530, "challenge_v2")) == "530",
  "another rule excluded: 530 only")
is({ skip = { [531] = true } }, "531 excluded on the vhost")
is({ critical = true }, "a tenant's whole-WAF switch")
-- 612 runs first and owns a logonly headline; 531 rides along
set_only({ rule_fetch_metadata_missing = "logonly", rule_wc_wishlist_get_crawl = "logonly" })
local engine = dofile("scripts/tests/waf_engine_stub.lua")
engine.says({ { 612, "NO_FETCH_META_NO_ACCEPT_LANG" } })
check(ids(is({ ua = CHROME }, "612 and 531", "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG", 612, "logonly")) == "612,531", "612 and 531: both recorded")
engine.says({})
set_only({ rule_wc_wishlist_get_crawl = "logonly" })
is({ args = BOTH }, "both fields, 530 off", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")

-- ── The clamp, for the day the mode is raised ─────────────────────────────
set_only({ rule_wc_wishlist_get_crawl = "challenge_v2" })
is({}, "raised: NO_REFERER", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "challenge_v2")
is({ ua = META }, "raised: CRAWLER", "WAF_WISHLIST_CRAWL:CRAWLER", 531, "logonly")
is({ ua = TIKTOK }, "raised: an in-app browser", "WAF_WISHLIST_CRAWL:NO_REFERER", 531, "logonly")
is({ referer = "https://www.google.com/" }, "raised: XSITE", "WAF_WISHLIST_CRAWL:XSITE", 531, "logonly")
set_only({ rule_wc_wishlist_get_crawl = "disabled" })
is({}, "disabled")

-- ── The push window: an hour per (ip, tag) at logonly ─────────────────────
do
  local adds = {}
  local fake = { add = function(_, k, _, ttl) if adds[k] then return false, "exists" end; adds[k] = ttl; return true end }
  check(waf.should_push(fake, "198.51.100.7", "WAF_WISHLIST_CRAWL:CRAWLER", "logonly", 531) == true, "first push")
  check(waf.should_push(fake, "198.51.100.7", "WAF_WISHLIST_CRAWL:CRAWLER", "logonly", 531) == false, "second in the window")
  check(waf.should_push(fake, "198.51.100.7", "WAF_WISHLIST_CRAWL:NO_REFERER", "logonly", 531) == true, "another tag pushes")
  check(adds["wafpush|WAF_WISHLIST_CRAWL:CRAWLER|logonly|198.51.100.7"] == 3600, "531's window is an hour")
end

if fails > 0 then os.exit(1) end
print("cfm_waf_wishlist_crawl_test: OK")
