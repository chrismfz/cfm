-- Tests for cfm_cache.lua — edge-local per-vhost Site Cache policy (PHASE 2,
-- observe-only). Pure luajit: ngx is mocked (now/timer/log + var/header for
-- observe), cjson.safe is stubbed (only needed so `require` succeeds — the
-- async bridge fetch is never driven here). We drive the per-worker cache
-- directly via the exposed _rebuild_cache and assert policy_for / label_for /
-- observe.

package.path = "configs/lua/?.lua;" .. package.path

package.loaded["cjson.safe"] = { decode = function() return nil end }

-- Master SITE_CACHE gate stub (cfm_bridge_cfg). Default ON so the lookup/observe
-- assertions below exercise the real path; flipped to false for the gate test.
local _site_cache_on = true
local _micro_enforce = false   -- Tier B enforce gate (each case sets it; starts in dry run)
package.loaded["cfm_bridge_cfg"] = { get = function()
  return { site_cache = _site_cache_on, micro_cache_enforce = _micro_enforce }
end }

-- Trusted-source predicate for the debug stamp (cfm_selfip). Default trusted so
-- the observe assertions below run; flipped for the gate test.
local _self_ok = true
package.loaded["cfm_selfip"] = { is_self_origin = function() return _self_ok end }

-- A lua_shared_dict stand-in (get/set with a TTL, no expiry needed here).
local function new_dict()
  local d = { data = {}, sets = 0, last_ttl = nil }
  function d:get(k) return self.data[k] end
  function d:set(k, v, ttl) self.data[k] = v; self.sets = self.sets + 1; self.last_ttl = ttl; return true end
  return d
end
local _uncacheable = new_dict()

local _header = {}
local _now = 0            -- mutable clock (0 keeps schedule_refresh a no-op)
local _timer_calls = 0   -- counts async-refresh schedules
local _internal = false  -- ngx.req.is_internal()
_G.ngx = {
  config    = { nginx_version = 1025003 },
  req       = { is_internal = function() return _internal end },
  now       = function() return _now end,
  timer     = { at = function() _timer_calls = _timer_calls + 1; return true end },
  log       = function() end,
  md5       = function(s) return "md5:" .. s end,
  shared    = { cfm_cache_uncacheable = _uncacheable },
  WARN      = 1,
  ERR       = 2,
  var       = { host = "" },
  header    = _header,
}

local cache = require("cfm_cache")

local fails = 0
local function check(c, m)
  if c then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. m .. "\n")
end

-- ── normalize_host parity with the Go store / cfm_h3_config ───────────────────
check(cache._normalize_host("MyIP.gr.") == "myip.gr", "normalize lowercases + strips trailing dot")
check(cache._normalize_host("example.com:443") == "example.com", "normalize strips :port")
check(cache._normalize_host("") == "", "normalize empty stays empty")

-- ── empty cache: nothing armed ────────────────────────────────────────────────
check(cache._has_any() == false, "fresh cache has_any=false")
check(cache.policy_for("myip.gr") == nil, "no policy when cache empty")

-- ── rebuild + lookup (exact, wildcard, miss, unsupported drop) ────────────────
cache._rebuild_cache({
  { host = "myip.gr", gen = 3,
    static = { on = true, recipe = "static_aggressive", ttl = "7d" },
    micro  = { on = true, recipe = "micro_safe", ttl = "5s" } },
  { host = "www.myip.gr", gen = 0,
    micro = { on = true, recipe = "micro_aggressive", ttl = "30s" } },
  { host = "*.cdn.example.com", gen = 1,
    static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "cdn.*.bad.com", gen = 0,           -- unsupported pattern → dropped
    static = { on = true, recipe = "static_lean" } },
})

check(cache._has_any() == true, "has_any true after rebuild")

local p = cache.policy_for("MyIP.gr")           -- case-insensitive via normalize
check(p ~= nil and p.gen == 3, "exact host resolves (case-insensitive)")
check(p and p.static and p.static.on and p.static.ttl == "7d", "static tier carried")
check(p and p.micro and p.micro.ttl == "5s", "micro tier carried")

check(cache.policy_for("www.myip.gr") ~= nil, "exact-host www is its OWN entry (not *.myip.gr)")
check(cache.policy_for("sub.myip.gr") == nil, "no implicit wildcard for myip.gr")

local w = cache.policy_for("assets.cdn.example.com")
check(w ~= nil and w.static and w.static.recipe == "static_lean", "*.suffix wildcard matches")
check(cache.policy_for("cdn.example.com") == nil, "wildcard does not match the bare suffix host")

check(cache.policy_for("other.com") == nil, "unarmed host → nil")
check(cache.policy_for("anything.bad.com") == nil, "unsupported pattern was dropped, never matches")

-- ── policy_key_for: stats key by CANONICAL policy, never the raw request host ──
-- (bounds cfm_cache_stats cardinality: an armed *.suffix must not let a client
-- explode the dict with distinct sub-hosts — all fold onto the pattern key.)
check(cache.policy_key_for("MyIP.gr") == "myip.gr", "exact match → the exact host key")
check(cache.policy_key_for("www.myip.gr") == "www.myip.gr", "the www exact entry keys on itself")
check(cache.policy_key_for("assets.cdn.example.com") == "*.cdn.example.com", "wildcard match → the PATTERN key, not the sub-host")
check(cache.policy_key_for("images.cdn.example.com") == "*.cdn.example.com", "a different sub-host folds onto the SAME pattern key")
check(cache.policy_key_for("other.com") == nil, "unarmed host → nil key (uncounted)")
check(cache.policy_key_for("cdn.example.com") == nil, "wildcard bare-suffix does not match → nil")

-- stats_keys: the armed keys the stats push reads, as a sorted string
local function stats_keys_str()
  local ks = {}
  for _, k in ipairs(cache._stats_keys()) do ks[#ks + 1] = k end
  table.sort(ks)
  return table.concat(ks, ",")
end
check(stats_keys_str() == "*.cdn.example.com,myip.gr,www.myip.gr",
      "stats_keys = every armed key policy_key_for can return: " .. stats_keys_str())

-- ── label_for: compact, greppable, tiers omitted when off ─────────────────────
check(cache._label_for({ gen = 3,
        static = { on = true, recipe = "static_aggressive", ttl = "7d" },
        micro  = { on = true, recipe = "micro_safe", ttl = "5s" } })
      == "static=static_aggressive/7d micro=micro_safe/5s gen=3", "full label")
check(cache._label_for({ gen = 0, micro = { on = true, recipe = "micro_safe" } })
      == "micro=micro_safe gen=0", "micro-only label, no ttl")
check(cache._label_for({ gen = 2 }) == "gen=2", "no tiers → just gen")

-- ── master gate: SITE_CACHE off → full no-op even with the debug header ───────
_site_cache_on = false
_now = 1000000
_timer_calls = 0
for k in pairs(_header) do _header[k] = nil end
ngx.var.http_x_cfm_cache_debug = "1"
ngx.var.host = "myip.gr"
cache.observe()
check(_header["X-CFM-Cache"] == nil, "SITE_CACHE off → observe stamps nothing even with the debug header")
check(_timer_calls == 0, "SITE_CACHE off → observe schedules no refresh (full no-op)")
_site_cache_on = true    -- restore for the remaining assertions

-- ── observe warms the cache from ALL traffic, not only debug requests ─────────
-- (regression guard: gating the refresh behind the debug header made every
-- debug report reflect the PREVIOUS debug request's state.)
_now = 1000000            -- make a refresh "due"
_timer_calls = 0
ngx.var.http_x_cfm_cache_debug = nil
ngx.var.host = "on.com"
cache.observe()
check(_timer_calls >= 1, "observe schedules a refresh even WITHOUT the debug header (cache stays warm)")

-- ── observe: only stamps when the request carries X-CFM-Cache-Debug ───────────
-- Without the debug header, observe() is a no-op (header-wise) even for an armed
-- vhost (no disclosure to ordinary clients).
for k in pairs(_header) do _header[k] = nil end
ngx.var.host = "myip.gr"
ngx.var.http_x_cfm_cache_debug = nil
cache.observe()
check(_header["X-CFM-Cache"] == nil, "observe stamps nothing without the debug header")

-- With the debug header present: stamps for an armed vhost, nothing for unarmed.
ngx.var.http_x_cfm_cache_debug = "1"
for k in pairs(_header) do _header[k] = nil end
ngx.var.host = "myip.gr"
cache.observe()
check(_header["X-CFM-Cache"] ~= nil and _header["X-CFM-Cache"]:find("static=", 1, true),
      "observe stamps X-CFM-Cache for an armed vhost when the debug header is present")

for k in pairs(_header) do _header[k] = nil end
ngx.var.host = "unarmed.com"
cache.observe()
check(_header["X-CFM-Cache"] == nil, "observe stamps nothing for an unarmed vhost")

-- ── master gate defaults ON when the field is absent (older daemon / no file) ─
-- Kill switch, not opt-in: only an explicit false disarms it.
_site_cache_on = nil     -- {site_cache = nil} → absent field
for k in pairs(_header) do _header[k] = nil end
ngx.var.http_x_cfm_cache_debug = "1"
ngx.var.host = "myip.gr"
cache.observe()
check(_header["X-CFM-Cache"] ~= nil, "absent SITE_CACHE field defaults ON (kill switch, not opt-in)")
_site_cache_on = true

-- ── static_gate: PHASE 3b access-phase hook — the bypass-by-default flip ───────
-- The conf pre-sets $cfm_cache_skip="1" / $cfm_cache_gen="0"; static_gate() flips
-- skip→"0" and stamps the purge generation ONLY for a vhost whose STATIC tier is
-- armed AND while the master switch is on. Every other path leaves the vars
-- untouched — the fail-safe direction is "do not cache".
local function reset_cache_vars()
  ngx.var.cfm_cache_skip = "1"   -- conf default (bypass)
  ngx.var.cfm_cache_gen  = "0"
end

-- armed static vhost → arm cache + carry generation
reset_cache_vars()
ngx.var.host = "myip.gr"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "0", "static_gate arms cache ($cfm_cache_skip=0) for a static-armed vhost")
check(ngx.var.cfm_cache_gen == "3", "static_gate carries the purge generation into $cfm_cache_gen")

-- wildcard static match → same behaviour, its own generation
reset_cache_vars()
ngx.var.host = "assets.cdn.example.com"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "0", "static_gate arms cache for a *.suffix static-armed vhost")
check(ngx.var.cfm_cache_gen == "1", "static_gate stamps the wildcard entry's generation")

-- MICRO-ONLY vhost → static_gate must NOT touch the static cache (skip stays 1)
reset_cache_vars()
ngx.var.host = "www.myip.gr"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "static_gate leaves a micro-ONLY vhost uncached at the static tier (bypass stays)")

-- unarmed host → untouched
reset_cache_vars()
ngx.var.host = "other.com"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "static_gate leaves an unarmed host uncached (bypass stays)")

-- master switch OFF → full no-op even for an armed vhost
_site_cache_on = false
reset_cache_vars()
ngx.var.host = "myip.gr"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "SITE_CACHE off → static_gate is a full no-op (bypass stays)")
_site_cache_on = true

-- ── Tier B: a stored TTL in seconds, and the location for it ───────────────────
for _, x in ipairs({ { 5, 5 }, { "5s", 5 }, { "37s", 37 }, { 300, 300 }, { "1m", 60 }, { "10m", 600 }, { "2h", 7200 }, { "1d", 86400 },
    { "9d", 86400 }, { 1e12, 86400 }, { "1s", 5 }, { 0, 5 }, { -5, 5 }, { "", 5 }, { "junk", 5 }, { "30 s", 30 }, { "5M", 300 },
    { "7x", 5 }, { "1.5s", 5 }, { "10s5", 5 }, { "+6s", 6 } }) do
  check(cache._micro_seconds(x[1]) == x[2], "seconds of " .. tostring(x[1]) .. ": " .. tostring(cache._micro_seconds(x[1])))
end
check(cache._micro_seconds(nil) == 5, "no TTL is the least")
-- this conf: the first tier that may hold it; an older one: the nearest bucket it has
for _, x in ipairs({ { "86400", 5, 60 }, { "86400", 60, 60 }, { "86400", 61, 300 }, { "86400", 300, 300 }, { "86400", 301, 3600 }, { "86400", 3600, 3600 }, { "86400", 3601, 86400 },
    { "86400", 86400, 86400 }, { "3600", 86400, 3600 }, { "300", 5, 5 }, { "300", 7, 5 }, { "300", 8, 10 }, { "300", 45, 30 },
    { "300", 105, 90 }, { "300", 211, 300 }, { "300", 86400, 300 }, { "100", 300, 90 } }) do
  ngx.var.cfm_micro_max = x[1]
  check(cache._micro_bucket(x[2]) == x[3], ("max %s, %d s: %s"):format(x[1], x[2], tostring(cache._micro_bucket(x[2]))))
end
ngx.var.cfm_micro_max = nil

-- ── Tier B micro-cache: cookie verdict (Phase B2, observe-only) ────────────────
-- (anonymous:bool, reason). Non-strict: bypass ONLY on a named app-session
-- cookie; unknown/analytics/cfm_* cookies stay anonymous. Strict: bypass on any
-- cookie not on the ignore-list.
local function anon(c, strict, extra) local a = cache._micro_cookie(c, strict, extra); return a end
local function why(c, strict, extra) local _, r = cache._micro_cookie(c, strict, extra); return r end
check(anon(nil) == true, "no cookie header → anonymous")
check(anon("") == true, "empty cookie header → anonymous")
check(anon("cfm_clearance=abc123") == true, "cfm_clearance only → anonymous (cleared visitor is cacheable)")
check(anon("_ga=GA1.2.3; _fbp=fb.1; _gid=x") == true, "analytics-only cookies → anonymous (non-strict)")
check(anon("PHPSESSID=deadbeef") == false, "PHPSESSID → bypass (app session)")
check(why("phpsessid=x") == "auth:phpsessid", "auth match is case-insensitive")
check(anon("wordpress_logged_in_9a8b=v") == false, "wordpress_logged_in_* prefix → bypass")
check(anon("woocommerce_cart_hash=1; _ga=2") == false, "woocommerce_* prefix → bypass even mixed with analytics")
check(anon("cpsession=1") == false and anon("roundcube_sessauth=1") == false, "cpanel/roundcube sessions → bypass")
check(anon("Horde=abc") == false, "Horde session cookie (exact, case-insensitive) → bypass")
check(anon("horde_secret_key=1") == false, "horde_* prefix → bypass")
-- mainstream non-PHP stacks (over-inclusion is the safe direction)
check(anon("JSESSIONID=0x1") == false, "Java JSESSIONID → bypass")
check(anon("ASP.NET_SessionId=x") == false, "classic ASP.NET session → bypass")
check(anon(".AspNetCore.Session=x") == false, ".AspNetCore.* prefix → bypass")
check(anon("connect.sid=s%3Aabc") == false, "Express connect.sid → bypass")
check(anon("sessionid=django") == false, "Django sessionid → bypass")
check(anon("_myapp_session=rails") == false, "*_session suffix (Rails) → bypass")
check(anon("_ga=1; _gat_gtag_UA_123=1", true) == true, "strict: _gat* analytics is ignore-listed → anonymous")
check(anon("_dc_gtm_UA-1=1", true) == true, "strict: _dc_gtm_* (GTM) is ignore-listed → anonymous")
-- value that itself contains '=' must not fabricate a phantom auth name
check(anon("blob=PHPSESSID=d29ybGQ=") == true, "cookie value with '=' does not create a phantom name → anonymous")
check(anon("a=1; PHPSESSID=x; b=2") == false, "auth cookie detected mid-list")
-- strict mode
check(anon("_ga=1", true) == true, "strict: ignore-listed analytics cookie stays anonymous")
check(anon("cfm_clearance=x", true) == true, "strict: cfm_ cookies are ignore-listed → anonymous")
check(anon("randomapp=1", true) == false, "strict: any non-ignored cookie → bypass")
check(why("randomapp=1", true) == "strict:randomapp", "strict bypass names the offending cookie")
check(anon("randomapp=1", false) == true, "non-strict: an unknown cookie stays anonymous")
-- strict: a tracking cookie the response side strips is not refused on the request side
do
  local pol = { tracking_cookies = { "_clck", "_app*" } }
  local A = function(c, p) return (cache._micro_cookie(c, true, nil, p)) end
  check(A("_ttp=1; _uetvid=2; _pin_unauth=3", nil) == true, "strict: the new built-in tracking cookies count as analytics")
  check(A("_clck=1", pol) == true and A("_clck=1", nil) == false, "strict: the vhost's own tracking cookies count, only on that vhost")
  check(A("_app_login=1", pol) == false, "strict: a session-looking name under a vhost prefix is still refused")
  check(A("_ttp=1; PHPSESSID=2", nil) == false, "strict: the auth rails still win")
  check(A("_clck.x=1", pol) == false, "strict: a name no browser would store is not matched as tracking")
end
-- per-vhost extra auth cookie names
check(anon("myapp_sess=1", false, { ["myapp_sess"] = true }) == false, "per-vhost auth_cookies → bypass")
-- more app sessions (PR-3) and the __Host- / __Secure- prefixes
for _, c in ipairs({ "__Host-PHPSESSID=1", "__Secure-laravel_session=1", "SESS0a1b2c=1",
                     "SSESSff=1", "wp_edd_session_x=1", "edd_items_in_cart=1", "OCSESSID=1",
                     "frontend=1", "mage-cache-sessid=1", "private_content_version=1",
                     "MoodleSession=1", "app_sid=1", "token=1", "wmc_current_currency=EUR",
                     "wp-wpml_current_language=el" }) do
  check(anon(c, false) == false, "auth/variant cookie → bypass: " .. c)
end
check(anon("__Host-foo=1", false) == true, "a __Host- prefixed non-session cookie stays anonymous")
check(anon("sbjs_session=pgs%3D2; sbjs_current=typ%3Dtypein", false) == true,
      "WooCommerce Order Attribution's sbjs_session is not a session (exempt from the _session suffix)")
check(anon("sbjs_session=1", false, { [cache._cookie_key("sbjs_session")] = true }) == false,
      "a per-vhost auth_cookies entry still wins over the exemption")
-- consent / age-gate cookies read server-side: never anonymous, strict or not
for _, c in ipairs({ "cookie_notice_accepted=true", "hu-consent=x", "viewed_cookie_policy=yes",
                     "moove_gdpr_popup=x", "cmplz_marketing=allow", "age_gate=99", "age_gate_failed=1" }) do
  check(anon(c, false) == false and anon(c, true) == false, "consent / age-gate cookie → bypass: " .. c)
end
-- CookieYes legacy sets its checkbox cookies for every visitor on the first view
-- (viewed_cookie_policy is what marks consent), so they alone stay anonymous
check(anon("cookielawinfo-checkbox-necessary=yes; cookielawinfo-checkbox-analytics=no", false) == true,
      "CookieYes checkbox cookies alone stay anonymous (set before any consent)")
-- CSRF cookies whose token the page renders, whatever the framework names them
for _, c in ipairs({ "_csrf=abc", "csrftoken=abc", "csrfToken=abc", "csrf_cookie_name=x",
                     "YII_CSRF_TOKEN=x", "my_xsrf=1" }) do
  check(anon(c, false) == false, "CSRF cookie → bypass: " .. c)
end
-- WordPress core: the comment form pre-fills from comment_author_*, and
-- wp-postpass_* unlocks a password-protected post
for _, c in ipairs({ "comment_author_abc=Alice", "comment_author_email_abc=a%40x", "wp-postpass_abc=x" }) do
  check(anon(c, false) == false, "WordPress core per-visitor cookie → bypass: " .. c)
end
check(anon("euconsent-v2=CO", true) == true, "strict: the TCF consent string stays ignore-listed (read client-side)")
-- a name as PHP / Rack read it: "." / " " / "[" → "_", percent-decoded
for _, c in ipairs({ "wordpress.logged.in_abc=1", "ci.session=x", "laravel.session=x",
                     "wordpress logged in_abc=1", "wordpress%5Flogged%5Fin_abc=1",
                     "__Host-wordpress.logged.in_x=1", "connect.sid=1", ".AspNetCore.Session=1",
                     "ASP.NET_SessionId=1", "PHPSESSID[x]=1" }) do
  check(anon(c, false) == false, "session cookie in an app-equivalent spelling → bypass: " .. c)
end
check(anon("my_app=1", false, { [cache._cookie_key("my.app")] = true }) == false,
      "a per-vhost auth cookie matches its app-equivalent spelling")
check(anon("_ga=GA1.2.3; _gid=x", true) == true, "strict: analytics cookies stay ignore-listed after normalisation")
-- older PHP URL-decoded names ("+" = space, a NUL ends the name)
for _, c in ipairs({ "wordpress+logged+in_abc=1", "ci+session=x", "PHPSESSID%00x=1", "laravel_session%00=1",
                     "+PHPSESSID=1", "%20PHPSESSID=1", "+wordpress_logged_in_x=1", "%20%20ci_session=x" }) do
  check(anon(c, false) == false, "old-PHP spelling of a session cookie → bypass: " .. c)
end
check(anon("a%2Bb=1", false) == true, "an encoded + stays a plain name character (anonymous)")
-- names: no '=' / empty / spaces-only pairs
check(anon("PHPSESSID", false) == false, "a bare name without '=' is still a name")
check(anon("=v; ;   ", false) == true, "empty and blank pairs are skipped")
check(anon("  PHPSESSID  =x", false) == false, "outer spaces around a name are trimmed")
-- client input is parsed in linear time (a backtracking pattern here pinned a
-- worker for minutes on a run of spaces) and a huge header is not micro-cached
do
  -- ~1.2 KB inputs: enough for a cubic/quadratic pattern to take seconds
  -- (and fail here, rather than hang the suite), instant when linear
  local t0 = os.clock()
  local samples = {
    string.rep(" ", 1200) .. "b",
    "a" .. string.rep(" ", 1200) .. "b=1",
    "x;" .. string.rep(" ", 1200) .. "b",
    string.rep("a ", 600) .. "=1",
    string.rep("; ", 600),
    string.rep("%41", 400),
  }
  for _ = 1, 5 do
    for _, c in ipairs(samples) do
      cache._micro_cookie(c, true)   -- strict: returns at the first unlisted pair
      cache._micro_cookie(c, false)  -- non-strict: walks every pair
    end
  end
  local dt = os.clock() - t0
  check(dt < 0.25, string.format("adversarial cookie headers parse in linear time (%.3fs)", dt))
  local t1 = os.clock()
  cache._micro_cookie("a" .. string.rep(" ", 8000) .. "b=1", true)
  check(os.clock() - t1 < 0.1, "an 8 KB run of spaces (just under the cap) parses at once")
  local oka, whya = cache._micro_cookie("wordpress_logged_in_" .. string.rep("x", 300) .. "=1", false)
  check(oka == false and #whya <= #"auth:" + 64, "the bypass reason clips a long cookie name")
  local okc, whyc = cache._micro_cookie(string.rep("a", 9000) .. "=1", false)
  check(okc == false and whyc == "cookie-size", "a Cookie header over 8 KB → bypass:cookie-size")
end

-- ── Tier B micro-cache: full request decision ─────────────────────────────────
local function armed(ttl) return { micro = { on = true, ttl = ttl }, strict_cookies = false } end
local function dec(pol, m, u, c, a)
  return cache._micro_decision(pol, { method = m, uri = u, cookie = c, auth = a })
end
do
  local ok1, bkt1, r1 = dec(armed("5s"), "GET", "/", nil)
  check(ok1 == true and bkt1 == 5 and r1 == "ok", "armed GET, no cookie → would-cache at 5s bucket")
  local ok2, _, r2 = dec(armed("5s"), "POST", "/", nil)
  check(ok2 == false and r2 == "method", "POST → bypass:method")
  local ok3, _, r3 = dec(armed("5s"), "GET", "/acctxfer/xfer.tar", nil)
  check(ok3 == false and r3 == "path", "/acctxfer* → bypass:path")
  local ok4, _, r4 = dec(armed("5s"), "GET", "/", "PHPSESSID=x")
  check(ok4 == false and r4 == "auth:PHPSESSID", "armed GET with app session → bypass:cookie")
  local ok5, _, r5 = dec({ micro = { on = false } }, "GET", "/", nil)
  check(ok5 == false and r5 == "unarmed", "micro tier off → unarmed")
  local ok6, _, r6 = dec({ static = { on = true } }, "GET", "/", nil)
  check(ok6 == false and r6 == "unarmed", "static-only vhost → micro unarmed")
  local ok7, bkt7 = dec(armed("30s"), "HEAD", "/x", "_ga=1")
  check(ok7 == true and bkt7 == 30, "HEAD + analytics cookie + 30s ttl → would-cache at 30s")
  -- Authorization: a credentialed request (basic auth / bearer) is per-user by
  -- definition — the origin may gate on it (cPanel Directory Privacy) and nginx
  -- does not bypass on it by itself, so micro must never route it.
  local ok8, _, r8 = dec(armed("5s"), "GET", "/private/", nil, "Basic dXNlcjpwYXNz")
  check(ok8 == false and r8 == "authorization", "GET with Authorization: Basic → bypass:authorization")
  local ok9, _, r9 = dec(armed("5s"), "GET", "/api/me", nil, "Bearer abc.def.ghi")
  check(ok9 == false and r9 == "authorization", "GET with Authorization: Bearer → bypass:authorization")
  local ok10, _, r10 = dec(armed("5s"), "GET", "/", "_ga=1", "Basic eDp5")
  check(ok10 == false and r10 == "authorization", "Authorization wins over an otherwise-anonymous cookie set")
  local ok11, bkt11 = dec(armed("5s"), "GET", "/", nil, "")
  check(ok11 == true and bkt11 == 5, "empty Authorization value does not count as credentialed")
  -- "0" is still a credential here (the conf-side $cfm_req_auth map agrees; a
  -- raw nginx predicate would have read "0" as false).
  local ok13, _, r13 = dec(armed("5s"), "GET", "/", nil, "0")
  check(ok13 == false and r13 == "authorization", "Authorization: 0 → bypass:authorization (matches the conf map)")
  local ok12, _, r12 = dec(armed("5s"), "POST", "/", nil, "Basic eDp5")
  check(ok12 == false and r12 == "method", "method rail still reported first for a credentialed POST")
end

check(cache._has_micro() == true, "has_micro true (fixture arms micro on myip.gr / www.myip.gr)")

-- ── observe() surfaces the micro verdict (debug-gated, OBSERVE-ONLY) ───────────
_site_cache_on = true
ngx.var.http_x_cfm_cache_debug = "1"
ngx.var.request_method = "GET"; ngx.var.uri = "/"; ngx.var.http_cookie = nil
ngx.var.cfm_micro_conf = "1"   -- a request in the HTTPS `location /`
for k in pairs(_header) do _header[k] = nil end
ngx.var.host = "myip.gr"
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=would/5s", 1, true),
      "observe stamps microcache=would/5s for an anonymous request to a micro-armed vhost")
for k in pairs(_header) do _header[k] = nil end
ngx.var.http_cookie = "PHPSESSID=abc"
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:auth:PHPSESSID", 1, true),
      "observe stamps microcache=bypass for a request carrying an app session cookie")
for k in pairs(_header) do _header[k] = nil end
ngx.var.http_cookie = nil; ngx.var.http_authorization = "Basic dXNlcjpwYXNz"
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:authorization", 1, true),
      "observe stamps microcache=bypass:authorization for a credentialed request")
ngx.var.http_authorization = nil
for k in pairs(_header) do _header[k] = nil end
ngx.var.host = "assets.cdn.example.com"; ngx.var.http_cookie = nil
cache.observe()
check(_header["X-CFM-Cache"] and not _header["X-CFM-Cache"]:find("microcache=", 1, true),
      "observe omits the microcache token for a static-only vhost")
ngx.var.request_method = nil; ngx.var.uri = nil; ngx.var.http_cookie = nil

-- ── Tier B micro-cache: the enforce gate (Phase B3b) ──────────────────────────
-- micro_gate() returns the @cfm_micro_<n>s target to ngx.exec into, or nil to
-- proceed uncached. DRY-RUN (enforce off) NEVER returns a target; HTTPS-only.
local function reset_gate_vars()
  ngx.var.cfm_cache_skip = "1"; ngx.var.cfm_cache_gen = "0"
  ngx.var.scheme = "https"; ngx.var.request_method = "GET"; ngx.var.uri = "/"
  ngx.var.http_cookie = nil; ngx.var.http_authorization = nil
  ngx.var.cfm_micro_conf = "1"   -- the HTTPS `location /` sentinel
end
_site_cache_on = true

-- dry-run: enforce OFF → nil, and the bypass gate is left untouched
_micro_enforce = false
reset_gate_vars(); ngx.var.host = "myip.gr"
check(cache.micro_gate() == nil, "dry-run (MICRO_CACHE_ENFORCE off) → micro_gate returns nil (no exec)")
check(ngx.var.cfm_cache_skip == "1", "dry-run leaves $cfm_cache_skip=1 (nothing cached)")

-- enforce ON: an armed+anonymous GET over HTTPS routes to its bucket
_micro_enforce = true
reset_gate_vars(); ngx.var.host = "myip.gr"
check(cache.micro_gate() == "@cfm_micro_5s", "enforce: myip.gr (micro ttl 5s) → @cfm_micro_5s")
check(ngx.var.cfm_cache_skip == "0", "enforce: micro_gate opens the bypass gate ($cfm_cache_skip=0)")
check(ngx.var.cfm_cache_gen == "t23", "enforce: micro_gate stamps the purge generation, behind the tracking-list key mark")
-- a crawler of the bypass list (cfm.lua Step 0) gets its own keyspace: the key
-- starts "g$cfm_cache_gen|", so "gc3|" never meets a visitor's "g3|"
reset_gate_vars(); ngx.var.host = "myip.gr"
check(cache.micro_gate("crawler") == "@cfm_micro_5s", "a crawler routes to the same bucket")
check(ngx.var.cfm_cache_gen == "ct23", "a crawler's purge generation is prefixed c: " .. tostring(ngx.var.cfm_cache_gen))
reset_gate_vars(); ngx.var.host = "myip.gr"
check(cache.micro_gate("visitor") == "@cfm_micro_5s" and ngx.var.cfm_cache_gen == "t23", "any other class is the visitor keyspace")
reset_gate_vars(); ngx.var.host = "myip.gr"; ngx.var.http_cookie = "PHPSESSID=x"; ngx.var.cfm_micro_why = "-"
check(cache.micro_gate("crawler") == nil and ngx.var.cfm_micro_why == "auth:PHPSESSID", "a crawler with a session cookie bypasses like anyone")
ngx.var.http_cookie = nil
reset_gate_vars(); ngx.var.host = "www.myip.gr"
check(cache.micro_gate() == "@cfm_micro_30s", "enforce: www.myip.gr (micro ttl 30s) → @cfm_micro_30s bucket")

-- scheme gate: the micro locations exist only in the HTTPS server (B3a)
reset_gate_vars(); ngx.var.scheme = "http"; ngx.var.host = "myip.gr"
check(cache.micro_gate() == nil, "enforce: http scheme → nil (no @cfm_micro location on :80)")
check(ngx.var.cfm_cache_skip == "1", "scheme-gated miss leaves the bypass gate closed")

-- request-side rails still apply under enforce
reset_gate_vars(); ngx.var.host = "myip.gr"; ngx.var.http_cookie = "PHPSESSID=x"; ngx.var.cfm_micro_why = "-"
check(cache.micro_gate() == nil, "enforce: an app-session cookie → nil (bypass, never cached)")
check(ngx.var.cfm_micro_why == "auth:PHPSESSID", "the bypass reason reaches the log variable: " .. tostring(ngx.var.cfm_micro_why))
reset_gate_vars(); ngx.var.host = "myip.gr"; ngx.var.request_method = "POST"; ngx.var.cfm_micro_why = "-"
check(cache.micro_gate() == nil, "enforce: POST → nil (GET/HEAD only)")
check(ngx.var.cfm_micro_why == "method", "POST is logged as method: " .. tostring(ngx.var.cfm_micro_why))
reset_gate_vars(); ngx.var.host = "myip.gr"; ngx.var.cfm_micro_why = "-"
check(cache.micro_gate() == "@cfm_micro_5s" and ngx.var.cfm_micro_why == "-", "a micro-cached request leaves mwhy at -")
reset_gate_vars(); ngx.var.host = "myip.gr"; ngx.var.http_authorization = "Basic dXNlcjpwYXNz"
check(cache.micro_gate() == nil, "enforce: Authorization header → nil (credentialed, never micro-cached)")
check(ngx.var.cfm_cache_skip == "1", "credentialed miss leaves the bypass gate closed")
reset_gate_vars(); ngx.var.host = "assets.cdn.example.com"
check(cache.micro_gate() == nil, "enforce: static-only vhost → nil (micro tier not armed)")

-- master kill switch beats enforce
_site_cache_on = false
reset_gate_vars(); ngx.var.host = "myip.gr"
check(cache.micro_gate() == nil, "SITE_CACHE off → micro_gate nil even with enforce on")
_site_cache_on = true; _micro_enforce = false
ngx.var.scheme = nil; ngx.var.request_method = nil; ngx.var.uri = nil; ngx.var.http_cookie = nil
ngx.var.http_authorization = nil

-- ── wildcard precedence, opt-out rows, wall-clock generations (PR-4a) ─────────
-- The broader wildcard is fed FIRST on purpose: the edge must sort on its own,
-- most specific (longest) pattern first, or x.shop.example.com would take the
-- *.example.com policy.
cache._rebuild_cache({
  { host = "*.example.com", gen = 10,
    static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "*.shop.example.com", gen = 20,
    micro = { on = true, recipe = "micro_safe", ttl = "5s" } },
  -- opt-out row: an all-off exact host under an armed wildcard (no tier)
  { host = "tenant.example.com", gen = 30 },
  -- a wall-clock millisecond generation must render exactly (%.14g)
  { host = "big.gen", gen = 1758585600123,
    static = { on = true, recipe = "static_lean", ttl = "7d" } },
})
check(cache.policy_for("x.shop.example.com").gen == 20, "most specific wildcard wins regardless of feed order")
check(cache.policy_key_for("x.shop.example.com") == "*.shop.example.com", "stats key is the most specific wildcard")
check(cache.policy_for("a.example.com").gen == 10, "the broader wildcard still covers its other sub-hosts")
local oo = cache.policy_for("tenant.example.com")
check(oo ~= nil and oo.gen == 30 and oo.static == nil and oo.micro == nil,
      "opt-out row: the exact (tier-less) policy wins over the armed wildcard")
check(cache.policy_key_for("tenant.example.com") == nil, "opt-out row is uncounted (nil stats key)")
check(stats_keys_str() == "*.example.com,*.shop.example.com,big.gen",
      "stats_keys leaves the exact opt-out row out: " .. stats_keys_str())
reset_cache_vars(); ngx.var.host = "tenant.example.com"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "opt-out row: static_gate leaves the host uncached despite the wildcard")
_micro_enforce = true
reset_gate_vars(); ngx.var.host = "tenant.example.com"
check(cache.micro_gate() == nil, "opt-out row: micro_gate never routes it")
reset_gate_vars(); ngx.var.host = "x.shop.example.com"
check(cache.micro_gate() == "@cfm_micro_5s", "the wildcard's own sub-hosts still route (control)")
_micro_enforce = false
reset_cache_vars(); ngx.var.host = "big.gen"
cache.static_gate()
check(ngx.var.cfm_cache_gen == "1758585600123", "a millisecond generation renders exactly (no 1.7e+12)")
-- the debug header names an opt-out row as such (not a bare "gen=N")
for k in pairs(_header) do _header[k] = nil end
ngx.var.http_x_cfm_cache_debug = "1"
ngx.var.host = "tenant.example.com"
cache.observe()
check(_header["X-CFM-Cache"] == "observe opt-out gen=30", "observe labels an opt-out row: " .. tostring(_header["X-CFM-Cache"]))
for k in pairs(_header) do _header[k] = nil end
ngx.var.host = "a.example.com"
cache.observe()
check(_header["X-CFM-Cache"] ~= nil and not _header["X-CFM-Cache"]:find("opt-out", 1, true),
      "an armed (wildcard) policy is not labelled opt-out")
ngx.var.http_x_cfm_cache_debug = nil
ngx.var.scheme = nil; ngx.var.request_method = nil; ngx.var.uri = nil; ngx.var.http_cookie = nil
ngx.var.http_authorization = nil

-- ── a narrower WILDCARD turned off under a broader armed one opts out too ─────
cache._rebuild_cache({
  { host = "*.example.com", gen = 10, static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "*.shop.example.com", gen = 40 },   -- opt-out row (no tier)
})
local sw = cache.policy_for("x.shop.example.com")
check(sw ~= nil and sw.gen == 40 and sw.static == nil, "a wildcard opt-out wins over the broader armed wildcard")
check(cache.policy_key_for("x.shop.example.com") == nil, "a wildcard opt-out is uncounted (nil stats key)")
check(cache.policy_key_for("y.example.com") == "*.example.com", "the broader wildcard still counts its other sub-hosts")
check(stats_keys_str() == "*.example.com", "stats_keys leaves a wildcard opt-out out: " .. stats_keys_str())
cache._rebuild_cache({
  { host = "Dup.example", gen = 1, static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "dup.example.", gen = 2, static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "*.w.example", gen = 1, static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "*.W.example", gen = 2, micro = { on = true, recipe = "micro_safe", ttl = "5s" } },
})
check(stats_keys_str() == "*.w.example,dup.example", "a key listed twice (any spelling) is read once: " .. stats_keys_str())
cache._rebuild_cache({
  { host = "*.example.com", gen = 10, static = { on = true, recipe = "static_lean", ttl = "1h" } },
  { host = "*.shop.example.com", gen = 40 },
})
reset_cache_vars(); ngx.var.host = "x.shop.example.com"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "a wildcard opt-out: static_gate leaves its sub-hosts uncached")

-- ── PR-3: request rails (range / event-stream / admin & script paths / panel) ──
do
  local function d(r) r.method = r.method or "GET"; return cache._micro_decision(armed("5s"), r) end
  local ok, _, why = d({ uri = "/", range = "bytes=0-99" })
  check(not ok and why == "range", "a Range request → bypass:range")
  ok, _, why = d({ uri = "/", accept = "Text/Event-Stream" })
  check(not ok and why == "event-stream", "Accept: text/event-stream (any case) → bypass:event-stream")
  ok = d({ uri = "/", accept = "text/html,application/xhtml+xml" })
  check(ok, "an ordinary Accept stays cacheable")
  ok, _, why = d({ uri = "/", fragment = true })
  check(not ok and why == "fragment", "a partial-page request (X-Requested-With etc.) → bypass:fragment")
  ok, _, why = d({ uri = "/", cred_header = true })
  check(not ok and why == "credential-header", "a credential-style request header → bypass:credential-header")
  for _, u in ipairs({ "/wp-admin/", "/WP-Admin/edit.php", "/wp-login.php", "/xmlrpc.php",
                       "/wp-cron.php", "/index.php", "/a/B.PHP", "/administrator/index",
                       "/admin/x", "/sysadmin/", "/acctxfer_x", "/x.phtml", "/x.php7",
                       "/X.PHP5", "/x.phar", "/x.pht", "/wp-login.php/", "/index.php/checkout/cart",
                       "/index.php/2024/post", "/___proxy_subdomain_cpanel/x" }) do
    ok, _, why = d({ uri = u })
    check(not ok and why == "path", "path rail bypasses " .. u)
  end
  for _, u in ipairs({ "/", "/about/", "/php/", "/administration-news", "/v1.photos/",
                       "/a.phpx", "/phtml/", "/x.ph" }) do
    ok = d({ uri = u })
    check(ok, "path rail leaves " .. u .. " cacheable")
  end
  ok, _, why = d({ uri = "/", args = "Doing_WP_Cron=1758585600.12" })
  check(not ok and why == "path", "?doing_wp_cron → bypass:path")
  ok, _, why = d({ uri = "/wp-json/wc/store/v1/cart", args = "_envelope=1" })
  check(not ok and why == "path", "?_envelope (REST headers moved into the body) → bypass:path")
  ok = d({ uri = "/", args = "p=2" })
  check(ok, "an ordinary query string stays cacheable")
  for _, h in ipairs({ "cpanel.example.com", "WHM.example.com", "webmail.example.com:443",
                       "webdisk.example.com", "mail.example.com", "autodiscover.example.com",
                       "autoconfig.example.com", "cpcalendars.example.com", "cpcontacts.example.com" }) do
    ok, _, why = d({ uri = "/", host = h })
    check(not ok and why == "panel", "panel rail bypasses " .. h)
  end
  for _, h in ipairs({ "www.example.com", "cpanelx.example.com", "example.com", "shop.mail-example.com" }) do
    ok = d({ uri = "/", host = h })
    check(ok, "panel rail leaves " .. h .. " cacheable")
  end
  ok, _, why = d({ method = "POST", uri = "/", range = "bytes=0-1" })
  check(why == "method", "the method rail is still reported first")
end

-- ── PR-3: micro_storable mirrors the micro location's store rails ─────────────
do
  local S = cache._micro_storable
  check(S("200", "", "", "", nil) == true, "a plain 200 is storable")
  check(S("200", "", "", "", "Accept-Encoding") == true, "Vary: Accept-Encoding is storable")
  check(S("404", "", "", "", nil) == false, "a 404 is not storable")
  check(S("502, 200", nil, "", "", nil) == false, "a retried status list is not storable (like the only-200 map)")
  check(S(nil, "", "", "", nil) == false, "no upstream status is not storable")
  check(S("200", "1", "", "", nil) == false, "$cfm_sc_unsafe=1 (a non-tracking Set-Cookie) is not storable")
  check(S("200", nil, "", "", nil) == false, "$cfm_sc_unsafe unset (the filter never ran) is not storable: fail-closed")
  check(S("200", "", "1", "", nil) == false, "$cfm_cc_nostore=1 is not storable")
  check(S("200", "", "", "1", nil) == false, "$cfm_xae_nocache=1 is not storable")
  check(S("200", "", "", "", "*") == false, "Vary: * is not storable")
  check(S("200", "", "", "", string.rep("a", 129)) == false, "a Vary longer than nginx stores is not storable")
  check(S("200", "", "", "", "Accept-Encoding, *") == false, "a * inside a Vary list is not storable")
  -- $cfm_micro_too_big (5 MB+): never stored; nil (an older conf) or "" is not too big
  check(S("200", "", "", "", nil, nil, nil, "1") == false, "a 5 MB+ response ($cfm_micro_too_big=1) is not storable")
  check(S("200", "", "", "", nil, nil, nil, "") == true, "$cfm_micro_too_big empty → storable")
  check(S("200", "", "", "", nil, nil, nil, nil) == true, "$cfm_micro_too_big absent (older conf) → storable as before")
  -- and a too-big MISS is remembered, so the next requests go to the origin direct
  check(cache._micro_mark_ttl("MISS", "200", "", "", "", nil, nil, nil, "1") == 60, "a 5 MB+ MISS marks the key for 60s")
  check(cache._micro_mark_ttl("EXPIRED", "200", "", "", "", nil, nil, nil, "1") == 420, "a 5 MB+ EXPIRED refresh marks for the long TTL")
  check(cache._micro_mark_ttl("MISS", "200", "", "", "", nil, nil, nil, nil) == nil, "a storable MISS is not marked")
end

-- The size map's regex (configs/cfm-edge.conf $cfm_micro_too_big), read from the
-- conf itself, against lengths around the 5 MB line (as nginx's PCRE reads it,
-- the same pattern in Lua's ngx-free form: anchored digits only).
do
  local f = assert(io.open("configs/cfm-edge.conf", "rb")); local conf = f:read("*a"); f:close()
  local re = conf:match('map%s+%$upstream_http_content_length%s+%$cfm_micro_too_big%s*{.-"~%^%(%?:([^"]-)%)%$"')
  check(re ~= nil, "the $cfm_micro_too_big map regex is readable from the conf")
  if re then
    -- the two alternatives, as Lua patterns ([0-9] classes, a trailing +)
    local alts = {}
    for alt in (re .. "|"):gmatch("([^|]+)|") do alts[#alts + 1] = "^" .. alt .. "$" end
    local function big(len)
      for _, p in ipairs(alts) do if len:match(p) then return true end end
      return false
    end
    for _, c in ipairs({ { "0", false }, { "4999999", false }, { "5000000", true }, { "9999999", true },
                         { "10000000", true }, { "123456789", true }, { "999999", false }, { "", false } }) do
      check(big(c[1]) == c[2], "Content-Length " .. c[1] .. " → too_big " .. tostring(c[2]))
    end
  end
end

-- ── PR-3: micro_mark_ttl — which fetches are remembered, and for how long ─────
do
  local T = cache._micro_mark_ttl
  check(T("MISS", "404") == 60, "MISS 404 → 60s")
  check(T("EXPIRED", "404") == 420, "EXPIRED 404 → 420s (outlives the largest zone inactive)")
  check(T("MISS", "200", "1") == 60, "MISS with an unsafe Set-Cookie → 60s")
  check(T("EXPIRED", "200", nil, "1") == 420, "EXPIRED private → 420s")
  for _, code in ipairs({ "401", "403", "410", "301", "302" }) do
    check(T("EXPIRED", code) == 420, "EXPIRED " .. code .. " (the page changed) marks")
  end
  for _, code in ipairs({ "500", "502", "503", "504", "508" }) do
    check(T("EXPIRED", code) == nil, "EXPIRED " .. code .. " never marks (the stale copy absorbs it)")
    check(T("MISS", code) == 5, "MISS " .. code .. " marks only for the lock timeout (5s)")
  end
  for _, code in ipairs({ "400", "405", "406", "408", "411", "413", "414", "429", "431" }) do
    check(T("EXPIRED", code) == nil, "EXPIRED request-level " .. code .. " never marks")
    check(T("MISS", code) == 5, "MISS request-level " .. code .. " marks only for 5s")
  end
  check(T("MISS", "502, 404") == 60, "a retried fetch is judged by its LAST answer")
  check(T("MISS", "404, 503") == 5, "a retried fetch ending in 5xx: the short mark")
  check(T("MISS", "200 : 404") == 60, "an internal-redirect status list is judged by its last entry")
  check(T("MISS", "200", "", "", "", nil, "No") == 60, "X-Accel-Buffering: no (any case) → not storable → marks")
  check(T("MISS", "200", "", "", "", nil, "yes") == nil, "X-Accel-Buffering: yes stays storable")
  check(T("MISS", "200", "", "", "", nil, nil, "jwt.t_abc") == 60, "a response handing out a Cart-Token is not storable → marks")
  check(cache._micro_storable("200", "", "", "", nil, nil, "jwt.t_abc") == false, "micro_storable: a session-token response header is not storable")
  check(T("MISS", "200", "") == nil, "a storable MISS is not marked")
  check(T("MISS", "200") == 60, "a MISS whose cookie verdict is missing is marked (fail-closed)")
  check(T("HIT", "404") == nil and T("STALE", "404") == nil and T("UPDATING", "404") == nil, "no fetch → no mark")
  check(T("MISS", nil) == nil and T("MISS", "-") == nil, "no upstream answer → no mark")
end

-- ── PR-3: remember-uncacheable, the conf sentinel, the panel rail ─────────────
cache._rebuild_cache({
  { host = "m.com", gen = 7, micro = { on = true, recipe = "micro_safe", ttl = "5s" } },
  { host = "*.example.org", gen = 8,
    static = { on = true, recipe = "static_lean", ttl = "1h" },
    micro = { on = true, recipe = "micro_safe", ttl = "10s" } },
})
local function micro_req(host, uri)
  reset_gate_vars(); ngx.var.host = host; ngx.var.request_uri = uri or "/"
  ngx.var.uri = uri or "/"; ngx.var.server_addr = "192.0.2.1"; ngx.var.cf_xfp = "https"
  ngx.var.cfm_micro_conf = "1"; ngx.var.args = nil; ngx.var.http_range = nil; ngx.var.http_accept = nil
end
local function log_micro(cache_status, status, set_cookie, cc, xae, vary, xab, cart)
  ngx.var.cfm_upstream = "cfm_apache_micro"; ngx.var.upstream_cache_status = cache_status
  -- set_cookie: nil = the response set no cookie (the header filter cleared
  -- $cfm_sc_unsafe); anything else stands for an unsafe one (left at "1")
  ngx.var.upstream_status = status; ngx.var.cfm_sc_unsafe = (set_cookie == nil) and "" or "1"
  ngx.var.cfm_cc_nostore = cc or ""; ngx.var.cfm_xae_nocache = xae or ""
  ngx.var.upstream_http_vary = vary; ngx.var.upstream_http_x_accel_buffering = xab
  ngx.var.upstream_http_cart_token = cart; ngx.var.upstream_http_woocommerce_session = nil
  cache.micro_note()
end
_micro_enforce = true

-- the conf sentinel: no "1" → never routes (an older conf, or not location /)
micro_req("m.com"); ngx.var.cfm_micro_conf = nil
check(cache.micro_gate() == nil, "no $cfm_micro_conf sentinel → micro_gate never routes")
micro_req("m.com"); ngx.var.cfm_micro_conf = ""
check(cache.micro_gate() == nil, "an empty sentinel → never routes")
micro_req("m.com")
check(cache.micro_gate() == "@cfm_micro_5s", "sentinel \"1\" → routes (control)")
for _, h in ipairs({ "http_x_requested_with", "http_x_pjax", "http_hx_request", "http_turbo_frame", "http_x_inertia" }) do
  micro_req("m.com"); ngx.var[h] = "1"
  check(cache.micro_gate() == nil, "a partial-page request header never routes: " .. h)
  ngx.var[h] = ""
  check(cache.micro_gate() == nil, "an EMPTY partial-page request header never routes either: " .. h)
  ngx.var[h] = nil
end
for _, h in ipairs({ "http_cart_token", "http_woocommerce_session", "http_x_wp_nonce",
                     "http_x_api_key", "http_x_auth_token", "http_x_access_token" }) do
  micro_req("m.com"); ngx.var[h] = ""
  check(cache.micro_gate() == nil, "a credential-style request header (even empty) never routes: " .. h)
  ngx.var[h] = nil
end
micro_req("m.com"); ngx.var.http_x_requested_with = ""; ngx.var.http_hx_request = "true"
check(cache.micro_gate() == nil, "an empty earlier header cannot mask a later one")
ngx.var.http_x_requested_with = nil; ngx.var.http_hx_request = nil

-- a storable fetch leaves no mark; the next request still routes
_uncacheable.data = {}; _uncacheable.sets = 0
micro_req("m.com", "/page")
log_micro("MISS", "200", nil, "", "", nil)
check(_uncacheable.sets == 0, "a storable MISS is not marked")
micro_req("m.com", "/page")
check(cache.micro_gate() == "@cfm_micro_5s", "an unmarked key routes to micro")

-- each uncacheable reason marks the key; the next request skips micro
local reasons = {
  { "404", nil, "", "", nil, "a 404" },
  { "200", "wp_woocommerce_session_x=1", "", "", nil, "a Set-Cookie" },
  { "200", nil, "1", "", nil, "Cache-Control private/no-store/no-cache" },
  { "200", nil, "", "1", nil, "X-Accel-Expires: 0" },
  { "200", nil, "", "", "*", "Vary: *" },
  { "200", nil, "", "", nil, "X-Accel-Buffering: no", "no" },
  { "200", nil, "", "", nil, "a Cart-Token response header", nil, "jwt.t_abc" },
}
for i, rr in ipairs(reasons) do
  _uncacheable.data = {}; _uncacheable.last_ttl = nil
  local uri = "/r" .. i
  micro_req("m.com", uri)
  log_micro("MISS", rr[1], rr[2], rr[3], rr[4], rr[5], rr[7], rr[8])
  check(_uncacheable.last_ttl == 60, rr[6] .. ": marked for 60s")
  micro_req("m.com", uri)
  check(cache.micro_gate() == nil, rr[6] .. ": the marked key skips micro")
  check(ngx.var.cfm_cache_skip == "1", rr[6] .. ": the skip leaves the bypass gate closed")
  micro_req("m.com", uri .. "?other")
  check(cache.micro_gate() == "@cfm_micro_5s", rr[6] .. ": another URL of the vhost still routes")
end

-- the mark is per cache identity: the same path on another address/host routes
_uncacheable.data = {}
micro_req("m.com", "/x"); log_micro("MISS", "404")
micro_req("m.com", "/x"); ngx.var.server_addr = "192.0.2.2"
check(cache.micro_gate() == "@cfm_micro_5s", "a mark on one destination IP does not skip another")
micro_req("www.example.org", "/x")
check(cache.micro_gate() == "@cfm_micro_10s", "a mark on one host does not skip another host's same path")
micro_req("m.com", "/x"); ngx.var.cf_xfp = "http"
check(cache.micro_gate() == "@cfm_micro_5s", "a mark does not cross the scheme the origin is told")
micro_req("m.com", "/x")
check(cache.micro_gate() == nil, "the marked identity itself is skipped (control)")
-- a marked key still reports the request rail that applies first
micro_req("m.com", "/x"); ngx.var.request_method = "POST"; ngx.var.http_x_cfm_cache_debug = "1"
for k in pairs(_header) do _header[k] = nil end
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:method", 1, true),
      "a POST to a marked key reports bypass:method, not uncacheable")
ngx.var.http_x_cfm_cache_debug = nil

-- an empty Cart-Token does not hide a woocommerce-session token (nginx reads ""
-- as false on proxy_no_cache; the Lua mirror must too)
_uncacheable.data = {}; _uncacheable.sets = 0
micro_req("m.com", "/wcs"); ngx.var.cfm_upstream = "cfm_apache_micro"; ngx.var.upstream_cache_status = "MISS"
ngx.var.upstream_status = "200"; ngx.var.cfm_sc_unsafe = ""; ngx.var.cfm_cc_nostore = ""
ngx.var.cfm_xae_nocache = ""; ngx.var.upstream_http_vary = nil; ngx.var.upstream_http_x_accel_buffering = nil
ngx.var.upstream_http_cart_token = ""; ngx.var.upstream_http_woocommerce_session = "sess-x"
cache.micro_note()
check(_uncacheable.sets == 1, "an empty Cart-Token plus a woocommerce-session token is remembered")
ngx.var.upstream_http_cart_token = nil; ngx.var.upstream_http_woocommerce_session = nil

-- a 5xx refresh keeps the stale copy in play: nothing is marked; a cold 5xx
-- is marked only for the lock timeout
_uncacheable.data = {}; _uncacheable.sets = 0
micro_req("m.com", "/busy"); log_micro("EXPIRED", "503"); log_micro("EXPIRED", "429")
check(_uncacheable.sets == 0, "EXPIRED 5xx and a 429 never mark")
log_micro("MISS", "502")
check(_uncacheable.sets == 1 and _uncacheable.last_ttl == 5, "a cold (MISS) 5xx marks for 5s")
log_micro("EXPIRED", "404")
check(_uncacheable.last_ttl == 420, "an EXPIRED page-changed refresh marks for the long TTL")

-- an internal redirect never routes (the sentinel would survive it)
micro_req("m.com", "/int"); _internal = true
check(cache.micro_gate() == nil, "an internal redirect → micro_gate nil")
_internal = false

-- only a real fetch (MISS / EXPIRED) of a micro request marks
_uncacheable.data = {}; _uncacheable.sets = 0
micro_req("m.com", "/y")
for _, st in ipairs({ "HIT", "STALE", "UPDATING", "BYPASS", "", nil }) do log_micro(st, "404") end
check(_uncacheable.sets == 0, "HIT/STALE/UPDATING/BYPASS/none never mark")
log_micro("EXPIRED", "404")
check(_uncacheable.sets == 1, "an EXPIRED refetch that is not storable marks")
_uncacheable.sets = 0
ngx.var.cfm_upstream = "cfm_apache"; ngx.var.upstream_cache_status = "MISS"; ngx.var.upstream_status = "404"
cache.micro_note()
check(_uncacheable.sets == 0, "a request no micro location served is never marked")

-- the debug stamp names the skip
_uncacheable.data = {}
micro_req("m.com", "/z"); log_micro("MISS", "200", "a=b")
micro_req("m.com", "/z"); ngx.var.http_x_cfm_cache_debug = "1"
for k in pairs(_header) do _header[k] = nil end
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:uncacheable:setcookie", 1, true),
      "observe names a remembered-uncacheable key and why: " .. tostring(_header["X-CFM-Cache"]))
ngx.var.http_x_cfm_cache_debug = nil

-- the mark keeps the reason; mwhy= / the stamp name it
do
  local function mark(...)
    _uncacheable.data = {}
    micro_req("m.com", "/why"); log_micro(...)
    for _, v in pairs(_uncacheable.data) do return v end
  end
  check(mark("MISS", "404") == "status:404", "a 404 marks status:404")
  check(mark("MISS", "200", "x", "") == "setcookie", "a Set-Cookie with no recorded name marks setcookie")
  check(mark("MISS", "200", nil, "1") == "cache-control", "Cache-Control no-store marks cache-control")
  check(mark("MISS", "200", nil, "", "1") == "x-accel-expires", "X-Accel-Expires 0 marks x-accel-expires")
  check(mark("MISS", "200", nil, "", "", "*") == "vary", "Vary * marks vary")
  check(mark("MISS", "200", nil, "", "", nil, "no") == "x-accel-buffering", "X-Accel-Buffering no")
  check(mark("MISS", "200", nil, "", "", nil, nil, "jwt") == "session-header", "a Cart-Token header marks session-header")
  ngx.ctx = { cfm_micro_sc_why = "setcookie:PHPSESSID" }
  check(mark("MISS", "200", "x") == "setcookie:PHPSESSID", "the header filter's cookie name is kept in the mark")
  ngx.ctx = { cfm_micro_sc_why = 'setcookie:a"b c' }
  check(mark("MISS", "200", "x") == "setcookie:a_b_c", "the stored reason is sanitized")
  ngx.ctx = { cfm_micro_sc_why = "setcookie:PHPSESSID" }
  mark("MISS", "200", "x")
  ngx.ctx = nil
  micro_req("m.com", "/why"); ngx.var.cfm_micro_why = "-"
  check(cache.micro_gate() == nil and ngx.var.cfm_micro_why == "uncacheable:setcookie:PHPSESSID",
        "mwhy= names the cookie behind a remembered mark: " .. tostring(ngx.var.cfm_micro_why))
  -- a mark an older Lua stored (true) still skips, with the bare reason
  _uncacheable.data = { ["md5:192.0.2.1|https|https://m.com/old"] = true }
  micro_req("m.com", "/old"); ngx.var.scheme = "https"; ngx.var.cfm_micro_why = "-"
  local r = cache.micro_gate()
  check(r == nil and ngx.var.cfm_micro_why == "uncacheable", "an old boolean mark reads as bare uncacheable: " .. tostring(ngx.var.cfm_micro_why))
  ngx.var.cfm_micro_why = nil
  -- the debug stamp on the FETCH itself says store=no:<why> / store=yes
  local function fetch_stamp(sc_why, ...)
    for k in pairs(_header) do _header[k] = nil end
    micro_req("m.com", "/fetch"); ngx.var.http_x_cfm_cache_debug = "1"
    ngx.ctx = { cfm_micro_sc_why = sc_why }
    log_micro(...)
    cache.observe()
    ngx.ctx = nil; ngx.var.http_x_cfm_cache_debug = nil
    return _header["X-CFM-Cache"] or ""
  end
  check(fetch_stamp("setcookie:_hjid", "MISS", "200", "x"):find("status=MISS store=no:setcookie:_hjid", 1, true),
        "the fetch's stamp names the cookie: " .. fetch_stamp("setcookie:_hjid", "MISS", "200", "x"))
  check(fetch_stamp(nil, "MISS", "200", nil):find("status=MISS store=yes", 1, true), "a storable fetch reads store=yes")
  check(not fetch_stamp(nil, "HIT", "200", nil):find("store=", 1, true), "a HIT carries no store= verdict")
  _uncacheable.data = {}
  local R = cache._micro_unstorable_reason
  check(R("200", "", "", "", nil, nil, nil, nil) == nil, "unstorable_reason: a storable answer → nil")
  check(R("502, 200", "", "", "", nil) == "status:502, 200", "a retried fetch names every status (sanitized when stored)")
  check(R("200", "", "", "", nil, nil, nil, "1") == "too-big", "unstorable_reason: too-big")
end

-- no dict (an older conf) → nothing is remembered, micro still routes
ngx.shared.cfm_cache_uncacheable = nil
micro_req("m.com", "/nodict"); log_micro("MISS", "404")
micro_req("m.com", "/nodict")
check(cache.micro_gate() == "@cfm_micro_5s", "without the dict the gate routes (nothing remembered)")
ngx.shared.cfm_cache_uncacheable = _uncacheable

-- the debug stamp names an internal redirect and an old nginx core, like the gate
micro_req("m.com", "/int2"); ngx.var.http_x_cfm_cache_debug = "1"; _internal = true
ngx.var.cfm_upstream = "cfm_apache"
for k in pairs(_header) do _header[k] = nil end
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:location", 1, true),
      "observe reports bypass:location on an internal redirect")
ngx.var.cfm_upstream = "cfm_apache_micro"
for k in pairs(_header) do _header[k] = nil end
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=would/5s", 1, true),
      "a response the micro location served (itself internal) still reads would/")
_internal = false; ngx.var.cfm_upstream = nil; ngx.var.http_x_cfm_cache_debug = nil

-- the debug stamp names a location without the sentinel
micro_req("m.com", "/loc"); ngx.var.cfm_micro_conf = ""; ngx.var.http_x_cfm_cache_debug = "1"
for k in pairs(_header) do _header[k] = nil end
cache.observe()
check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:location", 1, true),
      "observe reports bypass:location outside `location /`")
ngx.var.http_x_cfm_cache_debug = nil

-- an unarmed host never reads the sentinel (no warn noise, no extra work)
do
  local backing, reads = ngx.var, {}
  ngx.var = setmetatable({}, { __index = function(_, k) reads[k] = (reads[k] or 0) + 1; return backing[k] end,
                               __newindex = backing })
  backing.host = "unarmed.example"; backing.scheme = "https"
  check(cache.micro_gate() == nil, "unarmed host → nil")
  check(reads.cfm_micro_conf == nil, "an unarmed host's request never reads $cfm_micro_conf")
  ngx.var = backing
end

-- the panel rail under an armed wildcard: neither tier caches a panel host
micro_req("cpanel.example.org")
check(cache.micro_gate() == nil, "micro never routes a panel host under an armed wildcard")
micro_req("www.example.org")
check(cache.micro_gate() == "@cfm_micro_10s", "the wildcard's ordinary sub-host routes (control)")
reset_cache_vars(); ngx.var.host = "webmail.example.org"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "static_gate never caches a panel host under an armed wildcard")
reset_cache_vars(); ngx.var.host = "autodiscover.example.org"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "1", "static_gate never caches a cache-only service host (autodiscover)")
reset_cache_vars(); ngx.var.host = "www.example.org"
cache.static_gate()
check(ngx.var.cfm_cache_skip == "0", "static_gate caches the wildcard's ordinary sub-host (control)")
_micro_enforce = false

-- ── PR-3: the debug stamp needs a trusted source, not just the header ─────────
for k in pairs(_header) do _header[k] = nil end
ngx.var.http_x_cfm_cache_debug = "1"; ngx.var.host = "m.com"
_self_ok = false
cache.observe()
check(_header["X-CFM-Cache"] == nil, "an untrusted source gets no debug stamp even with the header")
_self_ok = true
cache.observe()
check(_header["X-CFM-Cache"] ~= nil, "a trusted source gets the stamp (control)")
ngx.var.http_x_cfm_cache_debug = nil

-- ── PR-3: fail closed without cfm_panel_hosts / cfm_selfip ────────────────────
do
  package.loaded["cfm_cache"] = nil
  local saved_ph, saved_si = package.loaded["cfm_panel_hosts"], package.loaded["cfm_selfip"]
  package.loaded["cfm_panel_hosts"] = nil; package.loaded["cfm_selfip"] = nil
  package.preload["cfm_panel_hosts"] = function() error("missing") end
  package.preload["cfm_selfip"] = function() error("missing") end
  local c2 = require("cfm_cache")
  c2._rebuild_cache({ { host = "m.com", gen = 1,
    static = { on = true, recipe = "static_lean" }, micro = { on = true, recipe = "micro_safe", ttl = "5s" } } })
  _micro_enforce = true
  micro_req("m.com")
  check(c2.micro_gate() == nil, "no cfm_panel_hosts → micro routes nothing (fail closed)")
  reset_cache_vars(); ngx.var.host = "m.com"
  c2.static_gate()
  check(ngx.var.cfm_cache_skip == "1", "no cfm_panel_hosts → static caches nothing (fail closed)")
  for k in pairs(_header) do _header[k] = nil end
  ngx.var.http_x_cfm_cache_debug = "1"
  c2.observe()
  check(_header["X-CFM-Cache"] == nil, "no cfm_selfip → no debug stamp")
  ngx.var.http_x_cfm_cache_debug = nil
  _micro_enforce = false
  package.preload["cfm_panel_hosts"] = nil; package.preload["cfm_selfip"] = nil
  package.loaded["cfm_panel_hosts"] = saved_ph; package.loaded["cfm_selfip"] = saved_si
end

-- ── PR-3: an nginx core that does not join repeated headers never routes ──────
do
  package.loaded["cfm_cache"] = nil
  ngx.config.nginx_version = 1021004
  local c3 = require("cfm_cache")
  c3._rebuild_cache({ { host = "m.com", gen = 1, micro = { on = true, recipe = "micro_safe", ttl = "5s" } } })
  _micro_enforce = true
  micro_req("m.com")
  check(c3.micro_gate() == nil, "nginx < 1.23 → micro_gate never routes")
  ngx.var.http_x_cfm_cache_debug = "1"
  for k in pairs(_header) do _header[k] = nil end
  c3.observe()
  check(_header["X-CFM-Cache"] and _header["X-CFM-Cache"]:find("microcache=bypass:nginx-version", 1, true),
        "observe reports bypass:nginx-version on an old core")
  ngx.var.http_x_cfm_cache_debug = nil
  package.loaded["cfm_cache"] = nil
  ngx.config.nginx_version = 1025003
  local c4 = require("cfm_cache")
  c4._rebuild_cache({ { host = "m.com", gen = 1, micro = { on = true, recipe = "micro_safe", ttl = "5s" } } })
  micro_req("m.com")
  check(c4.micro_gate() == "@cfm_micro_5s", "nginx 1.25 → routes (control)")
  _micro_enforce = false
end

-- ── Response-side tracking cookies (2026-10-13) ───────────────────────────────
-- A micro response whose Set-Cookie headers ALL name a tracking cookie (_fbp,
-- _fbc, _ga, _ga_<ID>, _gid, _gat, _gcl_{au,aw,dc,gb,gf,ha,gs}) is storable:
-- the header filter strips every tracking line and clears $cfm_sc_unsafe when
-- nothing else is left. Anything else keeps the fail-closed "1" and reaches
-- the visitor untouched.
do
  local TO = cache._setcookie_tracking_only
  check(TO("_fbp=fb.1.123; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT") == true, "a lone _fbp is tracking")
  check(TO({ "_ga=GA1.1.1; Path=/", "_ga_ABC123=GS1.1; Path=/", "_gcl_au=1.1.1" }) == true, "Google identifiers are tracking")
  check(TO({ "_fbc=fb.1.x", "_gid=GA1.2.3", "_gat=1" }) == true, "_fbc / _gid / _gat are tracking")
  check(TO("_gat_UA123=1") == false, "_gat_<id> is not on the list (JS-set only)")
  -- review round (2026-10-13): stricter names, no comma-joined lines
  check(TO("_fbp=fb.1.x, wordpress_logged_in_x=u; path=/") == false, "a comma-joined line hiding a login cookie is never tracking")
  check(TO("_fbp=a,b") == false, "a comma anywhere in the name-value pair → unreadable")
  check(TO("_ga_session=x") == false and TO("_ga_abc123=x") == false, "_ga_<id> needs Google's upper-case id")
  check(TO("_ga_ABC123XYZ=GS1.1") == true, "a GA4 _ga_<ID> is tracking")
  check(TO("_gcl_session=x") == false and TO("_gcl_au=1") == true, "_gcl_ only for the known conversion-linker names")
  check(TO("_ga.sid=x") == false and TO("_ga%20=x") == false and TO("_ga[x]=y") == false,
        "names are read as the browser stores them, not through PHP's request rules")
  check(TO("__Secure-_fbp=x") == true and TO("__Host-_ga=x") == true, "a __Secure- / __Host- prefix is stripped before matching")
  check(TO("_FBP=x") == false and TO("_GA_ABC123=x") == false, "names are case-sensitive, as the browser stores them")
  check(TO("__Host-PHPSESSID=x") == false and TO("__Secure-wordpress_logged_in_x=u") == false,
        "a __Host- / __Secure- prefix never makes a session cookie tracking")
  check(TO("PHPSESSID=abc; Path=/; HttpOnly") == false, "a session cookie is not tracking")
  check(TO({ "_fbp=x", "wordpress_logged_in_x=u" }) == false, "one non-tracking cookie makes the whole response unsafe")
  check(TO({ "wp_woocommerce_session_x=w", "_fbp=x" }) == false, "order does not matter")
  check(TO("noequals") == false, "a Set-Cookie without '=' is never tracking")
  check(TO("=value") == false and TO("  =v") == false, "an empty name is never tracking")
  check(TO("; _fbp=x") == false, "the name is read before the first ';' only")
  check(TO("x; _fbp=y") == false, "a pair without '=' before the first ';' is never tracking")
  check(TO("cfm_clearance=x") == false, "CFM's own cookies are not on the response list")
  check(TO("euconsent-v2=x") == false and TO("_hjSessionUser_1=x") == false,
        "consent and other analytics cookies are not on the (narrow) response list")
  check(TO("_fbpx=1") == false and TO("_gax=1") == false, "exact names do not match as prefixes")
  check(TO({}) == false and TO(nil) == false, "nothing to classify → not 'tracking only'")
  check(TO({ "_fbp=x", 42 }) == false, "a non-string value is never tracking")
  -- 2026-12-15: TikTok / Pinterest / Microsoft UET, from each vendor's table
  check(TO({ "_ttp=abc", "ttclid=x", "ttcsid=1", "ttcsid_C4ABC123DEF=1" }) == true, "TikTok pixel cookies are tracking")
  check(TO("ttcsid_abc=1") == false and TO("ttcsid_=1") == false, "ttcsid_<code> needs TikTok's upper-case pixel code")
  check(TO({ "_pin_unauth=u", "_epik=e", "_derived_epik=d" }) == true, "Pinterest tag cookies are tracking")
  check(TO("_pinterest_sess=x") == false and TO("_routing_id=x") == false,
        "a Pinterest login and the generic _routing_id are not on the list")
  check(TO({ "_uetsid=s", "_uetvid=v", "_uetmsclkid=c" }) == true, "Microsoft UET cookies are tracking")
  check(TO("_TTP=x") == false and TO("_uetsidx=1") == false, "still exact and case-sensitive")

  -- a vhost's own tracking_cookies (policy.tracking_cookies)
  local pol = { tracking_cookies = { "_hjSessionUser_*", "_clck", "_clsk", "PHPSESSID", "wordpress_logged_in_*",
                                     "my_cart", "cfm_x", "bad name", "ab*", "*" },
                auth_cookies = { "my_cart" } }
  check(TO("_clck=1", pol) == true and TO("_clsk=1", pol) == true, "a vhost's exact tracking names count")
  check(TO("_hjSessionUser_123=1", pol) == true, "a vhost's prefix entry (name*) counts")
  check(TO("_clck=1") == false, "without the policy the vhost's names do not count")
  check(TO("_CLCK=1", pol) == false, "a vhost's names are case-sensitive too")
  check(TO("PHPSESSID=1", pol) == false, "a session name on the vhost list is ignored (built-in auth rails)")
  check(TO("wordpress_logged_in_abc=1", pol) == false, "a login prefix on the vhost list is ignored")
  check(TO("my_cart=1", pol) == false, "a name on the vhost's own auth_cookies is never tracking")
  check(TO("cfm_x=1", pol) == false, "a cfm_* name is never tracking")
  check(TO("abc=1", pol) == false, "a prefix shorter than 3 is ignored")
  check(TO("anything=1", pol) == false, "a bare * is ignored")
  check(TO({ "_clck=1", "_fbp=2" }, pol) == true, "built-in and vhost names mix")
  check(TO({ "_clck=1", "sessid=2" }, pol) == false, "one other cookie still makes it unsafe")
  local long = string.rep("a", 128)
  check(TO(long .. "=1", { tracking_cookies = { long .. "*" } }) == true, "a 128-byte prefix entry (plus its *) is kept, as the daemon accepts it")
  check(TO(long .. "a=1", { tracking_cookies = { long .. "a*" } }) == false, "a 129-byte prefix is dropped")
  check(TO("_hjx_session=1", { tracking_cookies = { "_hj*" } }) == false,
        "a name a vhost prefix covers but the auth rails call a session (sess…/…_session) is never tracking")

  -- micro_setcookie_filter (the HTTPS server's header filter)
  local function run(up, sc, start)
    for k in pairs(_header) do _header[k] = nil end
    _header["Set-Cookie"] = sc
    ngx.var.cfm_upstream = up
    ngx.var.cfm_sc_unsafe = start
    cache.micro_setcookie_filter()
    return _header["Set-Cookie"], ngx.var.cfm_sc_unsafe
  end
  local h, u = run("cfm_apache_micro", nil, "1")
  check(h == nil and u == "", "micro, no Set-Cookie → $cfm_sc_unsafe cleared")
  h, u = run("cfm_apache_micro", "_fbp=fb.1.1; Path=/", "1")
  check(h == nil and u == "", "micro, only _fbp → stripped and cleared")
  h, u = run("cfm_apache_micro", { "_ga=1", "_gcl_au=2" }, "1")
  check(h == nil and u == "", "micro, only Google ids → stripped and cleared")
  h, u = run("cfm_apache_micro", { "_fbp=1", "PHPSESSID=2" }, "1")
  check(h == "PHPSESSID=2" and u == "1", "micro, a session among them → the session stays, _fbp is removed, stays unsafe")
  -- the reason: the first unsafe cookie's NAME, through ngx.ctx
  ngx.ctx = {}
  run("cfm_apache_micro", { "_fbp=1", "PHPSESSID=2; Path=/", "other=3" }, "1")
  check(ngx.ctx.cfm_micro_sc_why == "setcookie:PHPSESSID", "the first unsafe cookie is named: " .. tostring(ngx.ctx.cfm_micro_sc_why))
  ngx.ctx = {}
  run("cfm_apache_micro", "noequals", "1")
  check(ngx.ctx.cfm_micro_sc_why == "setcookie:?", "an unreadable line reads as setcookie:?")
  ngx.ctx = {}
  run("cfm_apache_micro", "_fbp=1", "1")
  check(ngx.ctx.cfm_micro_sc_why == nil, "a tracking-only response records no reason")
  ngx.ctx = nil
  h, u = run("cfm_apache_micro", "PHPSESSID=2", "1")
  check(u == "1", "no ngx.ctx (a mock) → the filter still works")
  -- the vhost's own tracking_cookies, through policy_for(host)
  cache._rebuild_cache({ { host = "trk.com", gen = 1, micro = { on = true, recipe = "micro_safe", ttl = "5s" },
                           tracking_cookies = { "_clck", "_hjSessionUser_*" } } })
  ngx.var.host = "trk.com"; ngx.var.cfm_cache_gen = "t21"
  h, u = run("cfm_apache_micro", { "_clck=1", "_hjSessionUser_9=2", "_fbp=3" }, "1")
  check(h == nil and u == "", "a vhost's tracking cookies are stripped and the response is storable")
  ngx.var.host = "other.com"; ngx.var.cfm_cache_gen = nil
  h, u = run("cfm_apache_micro", "_clck=1", "1")
  check(h == "_clck=1" and u == "1", "another vhost's tracking list does not apply")
  -- a feed refresh between micro_gate and the filter: the copy keyed on gen 1
  -- is still stripped with gen 1's list, not the new (shorter) one
  cache._rebuild_cache({ { host = "trk.com", gen = 2, micro = { on = true, recipe = "micro_safe", ttl = "5s" } } })
  ngx.var.host = "trk.com"; ngx.var.cfm_cache_gen = "t21"
  h, u = run("cfm_apache_micro", { "_clck=storedA" }, "1")
  check(h == nil, "a copy keyed on the previous generation is stripped with that generation's list")
  ngx.var.cfm_cache_gen = "ct21"
  h, u = run("cfm_apache_micro", { "_clck=storedA" }, "1")
  check(h == nil, "the crawler keyspace reads its generation too")
  ngx.var.cfm_cache_gen = "t22"
  h, u = run("cfm_apache_micro", { "_clck=new" }, "1")
  check(type(h) == "table" and h[1] == "_clck=new" and u == "1", "the new generation uses the new list")
  ngx.var.cfm_cache_gen = "t29"
  h, u = run("cfm_apache_micro", { "_clck=new" }, "1")
  check(type(h) == "table" and h[1] == "_clck=new", "an unknown generation falls back to the host's current policy")
  -- a prefix entry never covers a name the daemon's session words match
  cache._rebuild_cache({ { host = "trk.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "5s" },
                           tracking_cookies = { "_app*", "rem*" } } })
  ngx.var.cfm_cache_gen = "t23"
  for _, bad in ipairs({ "_app_login=1", "_app_token=1", "_app_cart=1", "_app_nonce=1", "remember_web_x=1",
                         "_app_wordpress=1", "_app_sessid=1", "_appx_sid=1" }) do
    h, u = run("cfm_apache_micro", bad, "1")
    check(h == bad and u == "1", "a vhost prefix never makes a session-looking name tracking: " .. bad)
  end
  h, u = run("cfm_apache_micro", "_app_id=1", "1")
  check(h == nil and u == "", "a plain analytics name under the prefix still counts")
  ngx.var.host = ""; ngx.var.cfm_cache_gen = nil
  h, u = run("cfm_apache_micro", { "cfm_clearance=B", "_fbp=storedA" }, "1")
  check(h == "cfm_clearance=B" and u == "1",
        "a HIT whose stored _fbp sits next to a cookie set before the micro exec never lets the stored _fbp out")
  -- The edge's own lines ($cfm_edge_sc, the Step 2b cfm_clearance refresh):
  -- kept on the response, never counted as unsafe — and only an EXACT match.
  local EDGE = "cfm_clearance=edgeA; Path=/; Max-Age=2700; HttpOnly; SameSite=Lax; Secure"
  ngx.var.cfm_edge_sc = EDGE
  h, u = run("cfm_apache_micro", EDGE, "1")
  check(h == EDGE and u == "", "only the edge's cookie → kept on the response, storable: " .. tostring(u))
  h, u = run("cfm_apache_micro", { EDGE, "_ga=1" }, "1")
  check(h == EDGE and u == "", "edge's cookie + a tracking one → tracking stripped, edge kept, storable")
  h, u = run("cfm_apache_micro", { EDGE, "PHPSESSID=s" }, "1")
  check(type(h) == "table" and #h == 2 and u == "1", "edge's cookie + a session → both kept, unsafe")
  h, u = run("cfm_apache_micro", "cfm_clearance=origin; Path=/", "1")
  check(h == "cfm_clearance=origin; Path=/" and u == "1", "a cfm_clearance line the edge did not set exactly → unsafe")
  h, u = run("cfm_apache_micro", EDGE .. "x", "1")
  check(u == "1", "a line that only starts like the edge's → unsafe")
  ngx.var.cfm_edge_sc = EDGE .. "\n" .. "cfm_other=1"
  h, u = run("cfm_apache_micro", { EDGE, "cfm_other=1" }, "1")
  check(u == "", "several recorded edge lines → all left out of the decision")
  ngx.var.cfm_edge_sc = ""
  h, u = run("cfm_apache_micro", EDGE, "1")
  check(h == EDGE and u == "1", "nothing recorded → the clearance line is unsafe, as before")
  ngx.var.cfm_edge_sc = nil
  h, u = run("cfm_apache_micro", EDGE, "1")
  check(h == EDGE and u == "1", "an older conf (no $cfm_edge_sc) → unsafe, as before")
  h, u = run("cfm_apache_micro", "_fbp=fb.1.x, wordpress_logged_in_x=u", "1")
  check(h == "_fbp=fb.1.x, wordpress_logged_in_x=u" and u == "1", "a comma-joined line is kept whole and unsafe")
  h, u = run("cfm_apache_micro", "noequals", "1")
  check(h == "noequals" and u == "1", "micro, an unreadable cookie → untouched, stays unsafe")
  h, u = run("cfm_apache_micro", {}, "1")
  check(u == "", "micro, an empty Set-Cookie table counts as none")
  -- 100+ values: ngx.header stops reading at 100 (lua-resty-core)
  local many = {}
  for i = 1, 100 do many[i] = "_fbp=" .. i end
  many[101] = "wordpress_logged_in_x=u"
  local function capped(t) local c = {} for i = 1, math.min(#t, 100) do c[i] = t[i] end return c end
  -- (a) ngx.header only, which truncates at 100 → left alone, unsafe
  for k in pairs(_header) do _header[k] = nil end
  setmetatable(_header, { __index = function(_, k) if k == "Set-Cookie" then return capped(many) end end })
  ngx.var.cfm_upstream = "cfm_apache_micro"; ngx.var.cfm_sc_unsafe = "1"
  cache.micro_setcookie_filter()
  check(ngx.var.cfm_sc_unsafe == "1" and rawget(_header, "Set-Cookie") == nil,
        "ngx.header-only, 100 values (maybe truncated) → nothing cleared, nothing rewritten")
  setmetatable(_header, nil)
  -- (b) ngx.resp.get_headers(0) reads every line → the login cookie keeps it unsafe and is kept
  ngx.resp = { get_headers = function(n)
    assert(n == 0, "get_headers must be called uncapped")
    return { ["set-cookie"] = _header["Set-Cookie"] }
  end }
  h, u = run("cfm_apache_micro", many, "1")
  check(u == "1" and h == "wordpress_logged_in_x=u",
        "101 lines via get_headers(0): 100 tracking lines stripped, the login line kept, stays unsafe")
  local all = {}
  for i = 1, 150 do all[i] = "_ga=" .. i end
  h, u = run("cfm_apache_micro", all, "1")
  check(u == "" and h == nil, "150 tracking-only lines via get_headers(0) → stripped and cleared")
  h, u = run("cfm_apache_micro", { "_fbp=1", "PHPSESSID=2" }, "1")
  check(h == "PHPSESSID=2" and u == "1", "get_headers path: same verdicts as ngx.header")
  ngx.resp = { get_headers = function() return nil end }
  ngx.ctx = {}
  h, u = run("cfm_apache_micro", "_fbp=1", "1")
  check(u == "1" and ngx.ctx.cfm_micro_sc_why == "setcookie:unreadable", "headers that cannot be read → unsafe, setcookie:unreadable")
  ngx.ctx = nil
  ngx.resp = nil
  h, u = run("cfm_apache", "_fbp=1", "1")
  check(h == "_fbp=1" and u == "1", "not a micro response → never touched")
  h, u = run(nil, "_fbp=1", "1")
  check(h == "_fbp=1" and u == "1", "no $cfm_upstream → never touched")
  for k in pairs(_header) do _header[k] = nil end
  ngx.var.cfm_upstream = nil; ngx.var.cfm_sc_unsafe = nil
end

-- ── a purged path has its own version (site_cache_purge.go; cfm-edge's version_of has the same cases) ──
do
  _micro_enforce = true
  cache._rebuild_cache({ { host = "pp.com", gen = 10, static = { on = true }, micro = { on = true, ttl = "30s" }, purged = {
    { path = "/shop/*", gen = 12 }, { path = "/shop/x", gen = 11 }, { path = "/a%20b%2A", gen = 13 }, { path = "/old", gen = 9 }, { path = "/", gen = 14 } } } })
  for uri, want in pairs({ ["/"] = 14, ["/x"] = 10, ["/shop"] = 10, ["/shop/"] = 12, ["/shop/x"] = 12, ["/a b*"] = 13, ["/a b"] = 10, ["/old"] = 10 }) do
    micro_req("pp.com", uri); ngx.var.uri = uri
    cache.micro_gate()
    check(ngx.var.cfm_cache_gen == "t2" .. want, "page " .. uri .. ": " .. tostring(ngx.var.cfm_cache_gen))
    ngx.var.cfm_cache_gen = nil
    cache.static_gate()
    check(ngx.var.cfm_cache_gen == tostring(want), "file " .. uri .. ": " .. tostring(ngx.var.cfm_cache_gen))
  end
  cache._rebuild_cache({ { host = "pp.com", gen = 10, micro = { on = true, ttl = "30s" }, purged = { { gen = 15 } } } })
  micro_req("pp.com", "/any"); ngx.var.uri = "/any"
  cache.micro_gate()
  check(ngx.var.cfm_cache_gen == "t215", "one that cannot be read counts for the whole site")
  _micro_enforce = false
end

-- ── Version skew: this Lua with an edge conf from before 2026-10-13 ─────────
-- The package always installs the Lua; the conf only when `-t` passes. An old
-- conf has no @cfm_micro_90s/120s and no $cfm_sc_unsafe (its presence marks a
-- new conf).
do
  _micro_enforce = true
  cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "2m" } } })
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"
  check(cache.micro_gate() == "@cfm_micro_120s", "new conf: a 2m TTL routes to the 120s bucket")
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = nil
  check(cache.micro_gate() == "@cfm_micro_60s", "old conf (no $cfm_sc_unsafe): never exec into a bucket it lacks — clamp to 60s")
  cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "30s" } } })
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = nil
  check(cache.micro_gate() == "@cfm_micro_30s", "old conf: buckets it has are untouched")
  -- a conf that says its largest bucket ($cfm_micro_max, 2026-11-20)
  cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "5m" } } })
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"; ngx.var.cfm_micro_max = "300"
  check(cache.micro_gate() == "@cfm_micro_300s", "conf with $cfm_micro_max=300: a 5m TTL routes to the 300s bucket")
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"; ngx.var.cfm_micro_max = nil
  check(cache.micro_gate() == "@cfm_micro_120s", "conf from before 300s ($cfm_sc_unsafe, no $cfm_micro_max): clamp to 120s")
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = nil; ngx.var.cfm_micro_max = nil
  check(cache.micro_gate() == "@cfm_micro_60s", "conf from before 2026-10-13: clamp to 60s")
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"; ngx.var.cfm_micro_max = "100"
  check(cache.micro_gate() == "@cfm_micro_90s", "an off-menu $cfm_micro_max clamps to the largest bucket at or below it")
  micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"; ngx.var.cfm_micro_max = "junk"
  check(cache.micro_gate() == "@cfm_micro_120s", "an unreadable $cfm_micro_max falls back to the marker rule")
  -- the conf of 2026-12-29: four tiers, and the stamp says the lifetime itself
  for ttl, want in pairs({ ["37s"] = "60", ["10m"] = "3600", ["6h"] = "86400" }) do
    cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = ttl } } })
    micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"; ngx.var.cfm_micro_max = "86400"
    check(cache.micro_gate() == "@cfm_micro_" .. want .. "s", "a " .. ttl .. " page is in the tier of " .. want)
  end
  cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "5m" } } })
  -- the debug stamp names the bucket micro_gate would exec, after the clamp
  local function stamp(max)
    for k in pairs(_header) do _header[k] = nil end
    micro_req("skew.com"); ngx.var.cfm_sc_unsafe = "1"; ngx.var.cfm_micro_max = max
    ngx.var.http_x_cfm_cache_debug = "1"; ngx.var.request_method = "GET"; ngx.var.http_cookie = nil
    cache.observe()
    return _header["X-CFM-Cache"] or ""
  end
  check(stamp("300"):find("microcache=would/300s", 1, true), "debug stamp: 300s on a conf that has it: " .. stamp("300"))
  check(stamp(nil):find("microcache=would/120s", 1, true), "debug stamp: clamped to 120s on an older conf: " .. stamp(nil))
  cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "37s" } } })
  check(stamp("86400"):find("microcache=would/37s", 1, true), "debug stamp: the site's own lifetime: " .. stamp("86400"))
  for k in pairs(_header) do _header[k] = nil end
  ngx.var.cfm_micro_max = nil
  cache._rebuild_cache({ { host = "skew.com", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "30s" } } })
  -- micro_note on an old conf reads the origin's Set-Cookie as before
  local function note(sc)
    _uncacheable.data = {}; _uncacheable.sets = 0
    micro_req("skew.com", "/n")
    ngx.var.cfm_upstream = "cfm_apache_micro"; ngx.var.upstream_cache_status = "MISS"; ngx.var.upstream_status = "200"
    ngx.var.cfm_sc_unsafe = nil; ngx.var.upstream_http_set_cookie = sc
    ngx.var.cfm_cc_nostore = ""; ngx.var.cfm_xae_nocache = ""; ngx.var.upstream_http_vary = nil
    ngx.var.upstream_http_x_accel_buffering = nil; ngx.var.upstream_http_cart_token = nil; ngx.var.upstream_http_woocommerce_session = nil
    cache.micro_note()
    return _uncacheable.sets
  end
  check(note(nil) == 0, "old conf, no Set-Cookie: a storable MISS is not marked (micro keeps working)")
  check(note("PHPSESSID=x") == 1, "old conf, a Set-Cookie: marked, as nginx refused to store it")
  ngx.var.upstream_http_set_cookie = nil
  _micro_enforce = false
end

-- ── mwhy: the micro-bypass reason for the access log ─────────────────────────
-- nginx raises on a write to a variable the conf never declared: a strict var
-- table stands in, so an older conf (no $cfm_micro_why) must see no write.
do
  local saved = ngx.var
  local strict = setmetatable({}, { __newindex = function(_, k) error("variable \"" .. k .. "\" not found for writing") end })
  ngx.var = strict
  local ok, err = pcall(cache._note_micro_why, "auth:wordpress_logged_in_abc")
  check(ok, "an old conf without $cfm_micro_why must not raise: " .. tostring(err))
  -- a new conf declares it ("-"): the reason lands, sanitized and capped
  ngx.var = { cfm_micro_why = "-" }
  cache._note_micro_why("auth:wordpress_logged_in_0123abcd")
  check(ngx.var.cfm_micro_why == "auth:wordpress_logged_in_0123abcd", "reason written: " .. tostring(ngx.var.cfm_micro_why))
  cache._note_micro_why('auth:x" y=1\nz')
  check(ngx.var.cfm_micro_why == "auth:x__y_1_z", "quotes, spaces, = and newlines become _: " .. tostring(ngx.var.cfm_micro_why))
  cache._note_micro_why(string.rep("a", 200))
  check(#ngx.var.cfm_micro_why == 80, "capped at 80")
  cache._note_micro_why(nil)
  check(ngx.var.cfm_micro_why == "unknown", "nil reads as unknown")
  ngx.var = saved
end
-- note_skip: an allow before Step 4 (clearance fast-path, WAF logonly,
-- self-IP) records its reason, on a micro-armed vhost only.
do
  local saved = ngx.var
  _site_cache_on = true
  cache._rebuild_cache({
    { host = "myip.gr", gen = 3, micro = { on = true, recipe = "micro_safe", ttl = "5s" } },
    { host = "assets.cdn.example.com", gen = 1, static = { on = true, recipe = "static_lean", ttl = "1h" } },
  })
  ngx.var = { host = "myip.gr", cfm_micro_why = "-" }
  cache.note_skip("clearance")
  check(ngx.var.cfm_micro_why == "clearance", "note_skip on a micro-armed vhost: " .. tostring(ngx.var.cfm_micro_why))
  ngx.var = { host = "assets.cdn.example.com", cfm_micro_why = "-" }
  cache.note_skip("clearance")
  check(ngx.var.cfm_micro_why == "-", "note_skip on a vhost without micro leaves -")
  ngx.var = { host = "nope.example", cfm_micro_why = "-" }
  cache.note_skip("clearance")
  check(ngx.var.cfm_micro_why == "-", "note_skip on a vhost with no policy leaves -")
  ngx.var = setmetatable({ host = "myip.gr" }, { __newindex = function(_, k) error("no " .. k) end })
  check(pcall(cache.note_skip, "clearance"), "note_skip with an old conf does not raise")
  ngx.var = saved
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("OK cfm_cache_test")
