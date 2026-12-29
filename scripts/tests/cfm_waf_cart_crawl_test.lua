-- What CFM does with a hit of rule 530 (rule_wc_cart_get_crawl, WAF_CART_CRAWL: a WooCommerce
-- add-to-cart GET from a crawler, or from a browser UA with nothing of a shopper's): how often
-- it is pushed, its place behind 612, the CRAWLER redirect and its switch. What counts as one
-- is cfm-edge's engine's to say, and is tested there (edge-native/0009-waf-query-header-rules);
-- the modes of its tags are in cfm_waf_engine_alone_test.lua.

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
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
local META = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 (compatible; meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))"
-- o: { method, uri, args, ua, referer, site, cookie, host }
local function req(o)
  local host = o.host or "shop.example"
  local h = { host = host, ["user-agent"] = o.ua or CHROME, referer = o.referer,
              ["sec-fetch-site"] = o.site, cookie = o.cookie,
              accept = "text/html,application/xhtml+xml", ["accept-language"] = "el-GR,el;q=0.9" }
  if o.ua == false then h["user-agent"] = nil end
  return { uri = o.uri or "/", args = o.args or "", method = o.method or "GET",
           raw_uri = (o.uri or "/") .. ((o.args and o.args ~= "") and ("?" .. o.args) or ""),
           host = host, ip = "57.141.20.29", headers = h, body = o.body or "",
           cookie = o.cookie or "" }
end

-- ── Shipped configuration ──────────────────────────────────────────────────
check(waf.get_config().rule_wc_cart_get_crawl == "challenge_v2", "530 ships challenge_v2 (2026-12-15)")
local engine = dofile("scripts/tests/waf_engine_stub.lua")
set_only({ rule_wc_cart_get_crawl = "logonly" })

-- ── Push window: an hour per (ip, tag) for this family, 60 s for others ───
do
  local adds = {}
  local fake = { add = function(_, k, _, ttl)
    if adds[k] then return false end
    adds[k] = ttl; return true
  end }
  check(waf.should_push(fake, "1.2.3.4", "WAF_CART_CRAWL:CRAWLER", "logonly", 530) == true, "first push")
  check(waf.should_push(fake, "1.2.3.4", "WAF_CART_CRAWL:CRAWLER", "logonly", 530) == false, "second push in the window")
  check(waf.should_push(fake, "1.2.3.4", "WAF_CART_CRAWL:NO_REFERER", "logonly", 530) == true, "another tag pushes")
  check(adds["wafpush|WAF_CART_CRAWL:CRAWLER|logonly|1.2.3.4"] == 3600, "530 window is an hour")
  check(waf.should_push(fake, "1.2.3.4", "WAF_SQLI:X", "block", 301) == true, "other family pushes")
  check(adds["wafpush|WAF_SQLI#301|block|1.2.3.4"] == 60, "other families keep 60 s")
  check(waf.should_push(fake, "1.2.3.4", "WAF_CART_CRAWL:CRAWLER", "block", 530) == true, "530 at block: own key")
  check(adds["wafpush|WAF_CART_CRAWL:CRAWLER#530|block|1.2.3.4"] == 60, "530 promoted keeps the 60 s window")
  -- 612 (2026-12-01): an hour per (ip, tag) at logonly, 60 s once promoted
  check(waf.should_push(fake, "1.2.3.4", "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG", "logonly", 612) == true, "612 pushes")
  check(adds["wafpush|WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG|logonly|1.2.3.4"] == 3600, "612 window is an hour")
  check(waf.should_push(fake, "1.2.3.4", "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG", "logonly", 612) == false, "612: second push in the window")
  check(waf.should_push(fake, "1.2.3.4", "WAF_FETCH_METADATA:NO_FETCH_META_IN_APP", "logonly", 612) == true, "612: another tag pushes")
  check(waf.should_push(fake, "1.2.3.4", "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG", "challenge_v2", 612) == true, "612 promoted: own key")
  check(adds["wafpush|WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG|challenge_v2|1.2.3.4"] == 60, "612 promoted keeps the 60 s window")
end

-- ── Order: 612 keeps the headline when both match (its burn-in population) ─
set_only({ rule_wc_cart_get_crawl = "logonly", rule_fetch_metadata_missing = "logonly" })
do
  engine.says({ { 530, "NO_REFERER" }, { 612, "NO_FETCH_META_NO_ACCEPT_LANG" } })
  local c = req({ uri = "/index.php", args = "add-to-cart=3308" })
  c.headers["accept-language"] = nil
  local hit, reason, _, action, hits, rid = waf.check(c)
  check(hit == true and rid == 612, "both match: 612 is the headline (got " .. tostring(reason) .. ")")
  local also = waf.also_rule_ids(hits, rid) or {}
  check(also[1] == 530, "both match: 530 in also_rule_ids")
  -- 530 alone still headlines.
  engine.says({ { 530, "CRAWLER" } })
  hit, reason, _, action, hits, rid = waf.check(req({ uri = "/x/", args = "add-to-cart=1", ua = META }))
  check(rid == 530, "530 is the headline")
end
set_only({ rule_wc_cart_get_crawl = "logonly" })

-- ── The CRAWLER redirect (cfm.lua, 2026-11-24) ────────────────────────────
do
  -- a CRAWLER's verdict is logonly at the shipped challenge_v2 too: the redirect follows one
  set_only({ rule_wc_cart_get_crawl = "challenge_v2" })
  local _, action, hits
  engine.says({ { 530, "CRAWLER" } })
  _, _, _, action, hits = waf.check(req({ uri = "/shop/", args = "add-to-cart=3801", ua = META }))
  check(action == "logonly", "a CRAWLER is only logged (got " .. tostring(action) .. ")")
  META_HITS = hits
  check(waf.cart_crawl_redirect(hits) == true, "redirect: meta-externalagent CRAWLER")
  engine.says({ { 530, "NO_REFERER" } })
  _, _, _, _, hits = waf.check(req({ uri = "/shop/", args = "add-to-cart=3801", ua = CHROME }))
  check(waf.cart_crawl_redirect(hits) == false, "no redirect: NO_REFERER (a browser UA)")
  engine.says({ { 530, "XSITE" } })
  _, _, _, _, hits = waf.check(req({ uri = "/shop/", args = "add-to-cart=3801", ua = CHROME }))
  check(waf.cart_crawl_redirect(hits) == false, "no redirect: XSITE")
  check(waf.cart_crawl_redirect(nil) == false and waf.cart_crawl_redirect({}) == false, "no hits: no redirect")
  -- The switch, and the rule disabled.
  local q = waf.query_without_field
  check(q("add-to-cart=3801", "add-to-cart") == "", "only field: empty query")
  check(q("orderby=price&add-to-cart=3801&paged=2", "add-to-cart") == "orderby=price&paged=2", "kept in order, as sent")
  check(q("add%2Dto%2Dcart=1&x=%41", "add-to-cart") == "x=%41", "encoded name dropped, kept value as sent")
  check(q("add-to-cart[]=1&add-to-cart=2&quantity=1", "add-to-cart") == "quantity=1", "array form and duplicates dropped")
  check(q("add_to_cart=1", "add-to-cart") == "add_to_cart=1", "a different field kept")
  local _, n = q("a=1&add-to-cart=2&add-to-cart=3", "add-to-cart")
  check(n == 2, "dropped count")
  -- cfm.lua: the step is on a logonly verdict, skips proxied requests,
  -- collapses leading slashes in the Location and marks no-store.
  local src = io.open("configs/lua/cfm.lua"):read("*a")
  local at = src:find("waf.cart_crawl_redirect(waf_hits)", 1, true)
  check(at ~= nil, "cfm.lua calls cart_crawl_redirect")
  local blk = at and src:sub(at - 200, at + 2200) or ""
  check(blk:find('waf_action == "logonly"', 1, true) ~= nil, "only on a logonly verdict")
  check(blk:find("realip_remote_addr", 1, true) ~= nil and blk:find("if not proxied then", 1, true) ~= nil, "skips proxied requests")
  check(blk:find('gsub("^[/\\\\]+", "/")', 1, true) ~= nil, "Location: leading slashes collapsed")
  check(blk:find('"Cache-Control"] = "no-store"', 1, true) ~= nil, "no-store on the 301")
  check(blk:find('path:sub(1, 1) ~= "/"', 1, true) ~= nil, "Location: a non-path target becomes a local path")
  check(blk:find("301)", 1, true) ~= nil, "status 301")
  local allow_at = src:find('waf_allow_action = converted_from_challenge and "logonly_pc" or "logonly"', 1, true)
  check(allow_at and at < allow_at, "before the logonly fall-through to Steps 2b-4")
end

-- The operator's switch, as cfm_waf_config.lua sets it: a fresh load, last
-- (re-loading cfm_waf re-initialises the shared detectors module).
do
  package.loaded["cfm_waf"] = nil
  package.loaded["cfm_waf_config"] = { wc_cart_crawl_redirect = false }
  local w2 = require("cfm_waf")
  check(w2.cart_crawl_redirect(META_HITS) == false, "wc_cart_crawl_redirect = false: off")
  package.loaded["cfm_waf"] = nil
  package.loaded["cfm_waf_config"] = { wc_cart_crawl_redirect = true }
  local w3 = require("cfm_waf")
  check(w3.cart_crawl_redirect(META_HITS) == true, "control: the same hits redirect with the switch on")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cart_crawl_test: OK")
