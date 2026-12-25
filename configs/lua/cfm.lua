-- /var/lib/cfm/lua/cfm.lua (CFM-managed canonical location)
--
-- CFM in-path enforcement (cfm-edge)
-- Based on the proven Mars version with minimal additions:
--   [R1] Traffic rules: ua/country passed to bridge, rule_action/throttle handled
--   [R2] pcall fail-open: any uncaught Lua error defaults to serving via Apache
--   [R3] cfm_rules throttle module support (optional)
--
-- Design principles:
--   - Per-request bridge RPC with a 90-second shared-dict cache for allows
--     (decision_cache_ttl_ms; see the CFG note there)
--   - No timer callbacks, no event queues, no snapshot polling
--   - Socket calls are best-effort with short timeouts and fail-open
--   - Cache means 95%+ of requests never touch the socket
--
-- ─────────────────────────────────────────────────────────────────────────────
-- PITFALL: access_by_lua_file top-level locals reset on every request.
-- Read this BEFORE adding new state to this file.
-- ─────────────────────────────────────────────────────────────────────────────
--
-- This file is loaded by the edge (cfm-edge) via `access_by_lua_file`. With
-- the default `lua_code_cache on`, the openresty docs say "the code
-- chunk is cached per worker" — which is true. What's NOT obvious until
-- you trip on it: cached means COMPILED ONCE. The chunk's body is
-- RE-EXECUTED on every request. Top-level `local` declarations are
-- inside that body, so they re-initialise to their declared values on
-- every invocation.
--
-- The two failure modes this caused on production (May 2026):
--
--   (1) GeoIP mmap leak. `local _geo_init_done = false` reset every
--       request. The "have I initialised mmdb yet?" guard never
--       triggered, so lua-resty-maxminddb's `init` mmap'd the ~60 MB
--       GeoLite2-City.mmdb afresh each call. Lua's GC doesn't release
--       FFI mmaps without a `__gc` metamethod, so mappings accumulated:
--       200+ duplicate maps per worker, 13 GB virtual address space,
--       ~10 MB/min RSS growth. Confirmed via /proc/<pid>/maps captured
--       by `cfm debug`. Fixed by extracting state to `cfm_geo.lua`
--       (loaded via `require`, which uses `package.loaded[name]` —
--       per-worker cache that DOES survive across requests).
--
--   (2) WAF excludes cache miss. `local wx_local_ts = 0` reset every
--       request. The shortcut `if ts == wx_local_ts then return end`
--       in load_waf_excludes_local_cache was a permanent miss because
--       wx_local_ts was always 0 at the start of a request, while the
--       shdict's ts was non-zero (set by an earlier refresh on this or
--       another worker). Result: every WAF-eligible request paid an
--       unnecessary cjson.decode of the wxhosts/wxpaths shdict snapshot.
--       Not a leak (Lua tables GC cleanly) but a perf hit. Fixed by
--       moving the cache state to `cfm_waf_excl.lua`.
--
-- THE RULE for new code in this file:
--
--   * If a piece of state must persist across requests (init flags,
--     caches, FFI handles, anything created by an expensive operation
--     you don't want to repeat), put it in a separate `.lua` file and
--     load it via `require`. The module's top-level scope persists.
--   * If state is per-request (request-id, the response action being
--     decided, the matched rule, anything derived from `ngx.var.*` or
--     `ngx.req.*`), top-level locals here are fine — they're meant to
--     re-initialise per request.
--   * If you're not sure, default to "make it a module". The cost of
--     an extra `require` is one map lookup per request; the cost of
--     getting it wrong is the kind of thing operators only catch with
--     `cfm debug` after a memory chart turns the wrong shape.
--
-- See:
--   * configs/lua/cfm_geo.lua  — the geo-state module (case 1 above)
--   * configs/lua/cfm_waf_excl.lua  — the excludes-cache module (case 2)
--   * The two require sites in this file are commented to point back here.
-- ─────────────────────────────────────────────────────────────────────────────

local cjson = require "cjson.safe"
-- Per-worker TTL cache for the small Lua data files read on the hot path
-- (bridge token/config, self-ips, ignore-nets, clamav config). Lives in a
-- require'd module because top-level locals here reset every request —
-- see the PITFALL block above and cfm_filecache.lua for the full story.
local fc = require "cfm_filecache"
local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)
local function fallback_normalize_host(raw)
  local h = string.lower(tostring(raw or "")):gsub("%.$", "")
  if h == "" then return "" end
  if h:sub(1, 1) == "[" then
    local inner, rest = h:match("^%[([^%]]+)%](.*)$")
    if not inner then return "" end
    if rest ~= "" and rest:sub(1, 1) ~= ":" then return "" end
    return inner
  end
  local c = select(2, h:gsub(":", ""))
  if c == 1 then
    local host_no_port = h:match("^(.-):%d+$")
    if host_no_port then h = host_no_port end
  end
  return h
end
-- Canonical panel-subdomain prefixes (shared with cfm_panel.lua — single
-- source, no drift). nil on upgrade lag → Step 0 falls back to its old
-- inline list below.
local ok_panel_hosts, panel_hosts = pcall(require, "cfm_panel_hosts")
if not ok_panel_hosts then panel_hosts = nil end

local ok_clearance, clearance_validator = pcall(require, "cfm_clearance")
if not ok_clearance then
  ngx.log(ngx.ERR, "[cfm] clearance module load failed module=cfm_clearance err=", tostring(clearance_validator))
  clearance_validator = {
    validate = function(...) return false, "module_error" end,
    normalize_host = fallback_normalize_host,
    panel_scope = function(...) return "web" end,
  }
end
local bit = require "bit"


-- ─────────────────────────────────────────────────────────────────────────────
-- BRIDGE TOKEN (auto-generated by cfm daemon, written to /var/lib/cfm/lua).
-- Deliberately loaded from one canonical path so stale legacy copies cannot
-- shadow the current token.
-- ─────────────────────────────────────────────────────────────────────────────
-- Both the token and the runtime knobs come through the canonical cached
-- accessor (cfm_bridge_cfg → cfm_filecache, 10s TTL / 2s missing-retry):
-- the validity rule and freshness policy live in one module shared by every
-- edge consumer. The token persists in /var/lib/cfm/secrets/openresty_token
-- and changes only when the daemon resolves another one (that file deleted,
-- replaced or unusable; see internal/hostsecrets), rarely, so 10s staleness
-- is safe.
local _bridge = require "cfm_bridge_cfg"

local _bridge_token, _bridge_token_err
if type(_bridge.token) == "function" then
  _bridge_token, _bridge_token_err = _bridge.token()
else
  -- Version skew (this file newer than the cfm_bridge_cfg.lua on disk, or
  -- the old module still cached in package.loaded): fail with a
  -- self-describing message instead of an "attempt to call field 'token'
  -- (a nil value)" traceback.
  _bridge_token_err = "cfm_bridge_cfg has no token() — module set older than cfm.lua; redeploy /var/lib/cfm/lua and reload the proxy"
end
-- A missing/unreadable bridge token is NOT fatal (audit F47). access_by_lua_file
-- re-runs this whole chunk per request, so error()ing here returned HTTP 500 for
-- EVERY request while the token was absent — e.g. on a reboot where nginx starts
-- before the cfm daemon writes the token. That fail-CLOSED behaviour also diverged
-- from the present-but-unreachable-daemon case (which fails OPEN under
-- CFG.fail_open) purely on token-file presence. Operator decision (F47): keep the
-- two uniform and NEVER interrupt service — a missing token now flows through the
-- SAME fail_decision() path in get_decision() (fail-open by default), logged
-- loudly but throttled so it is visible, and recovers on its own once the daemon
-- writes the token (cfm_bridge_cfg missing-retry). CFG.token stays nil: rpc_call()
-- omits the auth header (so other bridge RPCs just fail-and-degrade), and the
-- clearance mint/validate paths fail CLOSED on the resulting nil secret (mint
-- returns missing_secret and falls back to the original cookie; validate rejects
-- with missing_secret so a forged empty-key clearance can't validate — see
-- cfm_clearance.lua). `_bridge_token_err` is kept for the get_decision log line.

-- Webdetector → Lua runtime knobs (sibling file to the bridge token).
-- Optional: if the file is missing or unloadable we fall back to safe defaults
-- so an upgrade lag (cfm daemon old, Lua new) doesn't break the request path.
-- Operator edits propagate within the 10s cache TTL (see cfm_bridge_cfg.lua).
local _bridge_cfg = _bridge.get()


-- ─────────────────────────────────────────────────────────────────────────────
-- CONFIG
-- ─────────────────────────────────────────────────────────────────────────────
-- The request-INVARIANT fields (env reads + constants) are built ONCE per
-- worker in cfm_cfg.lua (require'd, so its body runs once and persists in
-- package.loaded). access_by_lua_file re-runs THIS chunk per request, so the old
-- inline CFG literal re-read ~21 os.getenv() and re-allocated temp tables + a
-- closure every request; those inputs are process-lifetime constants (and the
-- CFM_* knobs are never set — nginx strips env vars not declared with `env` —
-- so they always take the defaults), making the once-per-worker read
-- byte-identical. See cfm_cfg.lua.
--
-- Only the bridge-derived fields stay per-request: they refresh on the
-- bridge file's 10s TTL (_bridge_token / _bridge_cfg via cfm_bridge_cfg), so an
-- operator toggle (ORIGIN_KEEPALIVE, clearance refresh, cookie life) still takes
-- effect within 10s instead of freezing at worker start. They ride a small
-- per-request table whose metatable __index falls through to the static module,
-- so every existing `CFG.<field>` read is unchanged. CFG is only ever
-- field-READ (never iterated with pairs), and the single in-place mutation —
-- cfm_decision's `cfg.token = fresh` on a token rotation — writes the `token`
-- key that lives in THIS top table, so it never mutates the shared static module.
local _cfg_static = require "cfm_cfg"
local CFG = setmetatable({
  token             = _bridge_token,
  ok_ttl_sec        = _cfg_static.resolve_ok_ttl(_bridge_cfg.cookie_life_sec),
  -- Sliding clearance: when true, accepted requests re-mint cfm_clearance with
  -- exp = now + ok_ttl_sec so active panel/webmail users don't get re-challenged
  -- mid-session. Sourced from [webdetector] CHALLENGE_COOKIE_REFRESH via
  -- /var/lib/cfm/lua/cfm_bridge_config.lua. Defaults to true.
  clearance_refresh = _bridge_cfg.clearance_refresh,
  -- Opt-in origin keepalive: route allow-traffic through the
  -- cfm_origin_http/cfm_origin_https upstream blocks (pooled backend
  -- connections) instead of a fresh proxy_pass connection per request. Single
  -- knob: detectors.conf [webdetector] ORIGIN_KEEPALIVE, published via
  -- cfm_bridge_config.lua (field absent on older daemons = off). Routing also
  -- requires the live proxy conf to declare the cfm_origin_* upstreams — see the
  -- $cfm_origin_ka_conf sentinel in origin_pass_for(). Default OFF. See
  -- cfm_origin_ka.lua and docs/proxy-performance.md.
  origin_keepalive  = (_bridge_cfg.origin_keepalive == true),
  -- Post-clearance nav-cadence shadow (cfm_pcw, B2). Bridge-derived so it
  -- refreshes on the 10s TTL — flip [webdetector] POST_CLEARANCE_CADENCE with no
  -- proxy reload. Default on (nil/absent → true), matching the fail-safe idiom.
  post_clearance_cadence = (_bridge_cfg.post_clearance_cadence ~= false),
  -- Fingerprint-policy edge gate (Step 0c). Bridge-derived, 10s TTL: flipping
  -- [webdetector] FP_POLICY=0 removes the WHOLE per-request Step-0c cost
  -- (tlsfp tuple build + md5 + dict + any /nginx/fppolicy lookup), not just
  -- the daemon's answers. Default on (nil/absent → true), fail-safe idiom.
  fp_policy = (_bridge_cfg.fp_policy ~= false),
}, { __index = _cfg_static })

local clamav_ok, clamav = pcall(require, "cfm_clamav")
if clamav_ok then
  -- Hook on/off lives in /var/lib/cfm/lua/cfm_clamav_config.lua, written
  -- by the cfm daemon on every cfm.conf reload (CLAMD_ENABLED &&
  -- CLAMD_NGINX_HOOK_ENABLED). Missing/unloadable file falls back to
  -- enabled=true so an upgrade lag (cfm daemon old, Lua new) does not
  -- silently turn the hook off. Cached (10s TTL) via cfm_filecache so the
  -- toggle no longer costs a loadfile() on every request.
  local _CLAMAV_CONFIG_FILE = "/var/lib/cfm/lua/cfm_clamav_config.lua"
  local clamav_hook_enabled = true
  local clamav_scan_default = false
  local clamav_scan_mode = "async"
  local clamav_inline_timeout_ms = 3000
  do
    local val = fc.get(_CLAMAV_CONFIG_FILE, {
      ttl = 10,
      transform = function(v)
        if type(v) ~= "table" then error("did not return a table") end
        -- enabled fails SAFE to true (upgrade lag must not silently disable the
        -- hook); scan_default fails SAFE to false — if the rendered config is
        -- missing/corrupt we do NOT scan (conservative in an unknown state; the
        -- ON deploy default lives in the Go config, not this degraded fallback).
        -- scan_mode fails SAFE to async — blocking must never arm through a
        -- corrupt render.
        return {
          enabled           = (v.enabled ~= false),
          scan_default      = (v.scan_default == true),
          scan_mode         = (v.scan_mode == "inline") and "inline" or "async",
          inline_timeout_ms = tonumber(v.inline_timeout_ms) or 3000,
        }
      end,
    })
    if type(val) == "table" then
      clamav_hook_enabled = val.enabled
      clamav_scan_default = val.scan_default
      clamav_scan_mode = val.scan_mode
      clamav_inline_timeout_ms = val.inline_timeout_ms
    end
  end
  clamav.init({
    token             = CFG.token,
    sock_path         = CFG.sock_path,
    enabled           = clamav_hook_enabled,
    scan_default      = clamav_scan_default,
    scan_mode         = clamav_scan_mode,
    inline_timeout_ms = clamav_inline_timeout_ms,
  })
end

-- [R3] cfm_rules is optional (throttle enforcement)
local rules_ok, rules = pcall(require, "cfm_rules")
if rules_ok and rules and rules.init then rules.init(CFG) end

-- Box-wide UA emergency rules. The module reads /var/lib/cfm/ua_emergency.json
-- lazily (per-worker, 3s refresh interval). When pcall fails, the check is
-- silently disabled and traffic flows through the normal pipeline.
local ua_emerg_ok, ua_emerg = pcall(require, "cfm_ua_emergency")

-- Vhost LOCKDOWN set (cfm_lockdown.lua, fed from the daemon): Step 0 withdraws
-- the crawler bypass on a locked vhost. A load failure leaves the bypass as it
-- always was (fail-open to the old behaviour).
local lockdown_ok, lockdown = pcall(require, "cfm_lockdown")

-- WAF module loaded once at worker init, not on every request.
-- pcall here behaves identically to the previous per-request pcall:
-- a load failure sets waf_ok=false and disables inline WAF checks.
local waf_ok, waf = pcall(require, "cfm_waf")

-- cfm_pcw: post-clearance nav-cadence shadow (Track-2 B2). Pure logic, log-only;
-- wired at Step 2b under a pcall so a bug here can never break the clearance
-- fast-path. If it fails to load, the observe call below is simply skipped.
local pcw_ok, pcw = pcall(require, "cfm_pcw")

-- cfm_cache: Site Cache Tier B micro-cache gate. Loaded under pcall
-- so a load failure can never break enforcement — the gate is simply skipped.
-- The gate itself is a NO-OP unless MICRO_CACHE_ENFORCE is armed (dry-run
-- otherwise), and returns the @cfm_micro_<n>s location to serve from, or nil.
local cache_ok, cfm_cache = pcall(require, "cfm_cache")

-- micro_cache_target: run the Tier B gate under a pcall (so a bug in it can
-- never break the allow path) and return the ngx.exec target, or nil. The
-- caller must ngx.exec the non-nil result OUTSIDE this pcall — ngx.exec never
-- returns, so wrapping it in pcall would swallow the internal redirect.
-- A request the WAF flagged (a logonly hit, but for 337 and 531 alone: see
-- identity_only) or could not inspect (waf.check
-- raised) is never micro-cached (ngx.ctx.cfm_no_micro, set at Step 2): both
-- went to the origin uncached before they went on to Step 4, and the cache
-- must not keep a response to a payload the WAF flagged or never saw.
-- micro_skip: record why a micro-armed request will not be micro-cached when
-- it is allowed before a micro entry (Step 4; Step 2b for a clearance holder,
-- Step 0 for a bypass-list crawler, one a vhost lockdown holds reaching Step 4
-- with the crawler class) (mwhy= in the access log;
-- cfm_cache.note_skip writes only on a micro-armed vhost and a conf that
-- declares the variable). Under a pcall: logging never breaks an allow path.
local function micro_skip(why)
  if cache_ok and cfm_cache and cfm_cache.note_skip then pcall(cfm_cache.note_skip, why) end
end

-- A crawler of the bypass list (Step 0, kind "1") is micro-cached in its own
-- keyspace (ngx.ctx.cfm_micro_class = "crawler"; cfm_cache.micro_gate keys it
-- apart): it skipped the WAF, and a page an origin renders for a crawler (an
-- SEO prerender, a hacked site's spam cloaked for Googlebot) must never reach a
-- visitor, nor a visitor's page a crawler.
local function micro_cache_target()
  if ngx.ctx.cfm_no_micro then micro_skip("waf"); return nil end
  if not cache_ok or not cfm_cache or not cfm_cache.micro_gate then return nil end
  local ok, target = pcall(cfm_cache.micro_gate, ngx.ctx.cfm_micro_class)
  if ok and type(target) == "string" then return target end
  return nil
end

-- cfm_waf_util is a dependency of cfm_waf (already loaded); require it directly
-- for the pure ct_is_inspectable() classifier used by the body-read gate (F07).
-- If it fails to load, the F07 Content-Type branch fails closed (skips the read).
local wutil_ok, wutil = pcall(require, "cfm_waf_util")
-- WAF body coverage measurement (log-only; docs/waf.md "Body coverage
-- measurement"). Every call into it is pcall'd: it never decides a request.
local bf_ok, bf = pcall(require, "cfm_body_facts")
-- cfm_waf_detectors (a dependency of cfm_waf): its Magento SOAP matcher
-- decides which SOAP bodies waf_should_read_body_or_soap reads.
local wdet_ok, wdet = pcall(require, "cfm_waf_detectors")

-- HTTP/3 Alt-Svc emission is intentionally NOT hooked here. It lives in a
-- server-level header_filter_by_lua_block (see cfm-edge.conf)
-- so every served response is covered regardless of which allow path fires
-- (Step 4, clearance-cookie fast-path, panel/self-IP bypass, ...). Wiring
-- it into the access phase would silently miss the clearance-cookie path
-- — which is the bulk of real production traffic on logged-in vhosts.

local SH = ngx.shared.cfm_decisions
-- Dedicated bounded dict for the post-clearance cadence shadow (B2). May be nil
-- on an edge conf that predates the `lua_shared_dict cfm_pcw` declaration — the
-- Step 2b observe call guards on it, so an old conf just no-ops the feature.
local PCW_SH = ngx.shared.cfm_pcw

-- ─────────────────────────────────────────────────────────────────────────────
-- UTILS
-- ─────────────────────────────────────────────────────────────────────────────

-- Neutralise ASCII control characters (NUL, C0 controls incl. CR/LF, DEL)
-- before they reach a log line. The live vector is ngx.var.uri, which nginx
-- serves percent-DECODED, so a request path with %0A/%0D decodes to a literal
-- newline inside `uri`; ngx.log does not sanitize, so an unauthenticated client
-- could otherwise forge extra "[cfm] ..." lines into error.log (F39).
-- (Sanitising $host/scope too is defence-in-depth: nginx's validate_host
-- already rejects control bytes in $host and scope is a controlled enum, but
-- it's cheap and keeps every logged value safe if some future value isn't
-- pre-validated.) Hex-escaping keeps the byte visible for forensics without
-- breaking one-line-per-event parsing. The find-first guard keeps the hot
-- path allocation-free for the normal (clean) case.
local function log_sanitize(s)
  if type(s) ~= "string" then return s end
  if s:find("[%z\1-\31\127]") then
    s = s:gsub("[%z\1-\31\127]", function(c) return string.format("\\x%02X", c:byte()) end)
  end
  return s
end
-- log_route is the hot path (one call per allow/challenge/block decision); the
-- caller pre-concatenates `msg`, so a single sanitize of the whole string is
-- the cheapest complete neutralisation (no per-arg table churn).
local function log_route(level, msg) ngx.log(level or ngx.WARN, "[cfm] ", log_sanitize(msg)) end

-- exit_refused ends the request with a refusal of this one client (a 403
-- ban, WAF block, fingerprint deny, ClamAV or replay loop; a 429 throttle; a
-- 431): never cacheable. A shared cache in front (a CDN; the edge ban answers
-- only proxied clients) that kept it would serve it to every other visitor of
-- that URL. Only a CDN that honours the origin's Cache-Control is helped: a
-- rule that overrides it (an edge TTL forced by status) still caches.
local function exit_refused(code)
  ngx.header["Cache-Control"] = "private, no-store"
  return ngx.exit(code)
end
-- log_ev: ngx.log that neutralises control chars in EVERY argument, for the few
-- multi-arg direct-ngx.log sites (cold error paths) that log user-controlled
-- fields (host/uri/scope) without pre-concatenating — so those call sites can't
-- forge a "[cfm] ..." line either (F39). Unlike log_route it does NOT prepend
-- "[cfm] " — callers put the prefix in their first argument. ngx.log
-- concatenates its varargs; pre-sanitising each keeps a clean message
-- byte-identical.
local function log_ev(level, ...)
  local n = select("#", ...)
  local parts = {}
  for i = 1, n do
    local v = select(i, ...)
    parts[i] = log_sanitize(type(v) == "string" and v or tostring(v))
  end
  return ngx.log(level, table.concat(parts))
end
local function esc(s) return ngx.escape_uri(s or "") end

-- A request header for the /nginx/ip push, as ONE string. A repeated header
-- arrives from ngx.req.get_headers() as a table, which cjson encodes as a
-- JSON array, and the daemon's string field then fails the decode of the
-- whole push: no ban, no cfm.waf.log record, no history, no v2 mark. The
-- first non-empty value (cfm_waf_util.header_string; the push runs only when
-- cfm_waf loaded, and it requires that module); else absent.
local function push_header(v)
  if type(v) == "string" then return v end
  if not wutil_ok then return nil end
  local s = wutil.header_string(v)
  if s == "" then return nil end
  return s
end

local function with_query_arg(u, k, v)
  u = tostring(u or "/")
  local sep = u:find("?", 1, true) and "&" or "?"
  return u .. sep .. tostring(k or "") .. "=" .. esc(v or "")
end

-- append_set_cookie: add one Set-Cookie line the EDGE sets (cfm_clearance),
-- and record it in $cfm_edge_sc ("\n"-joined; a header line never holds a
-- newline). That variable survives the ngx.exec into an @cfm_micro_<n>s
-- location (ngx.ctx does not), so cfm_cache.micro_setcookie_filter can leave
-- the edge's own lines out of "may this response be stored?" while keeping them
-- on the response: the cookie is the visitor's own, added to every response,
-- HIT included, and never part of the stored copy (nginx stores the origin's
-- headers). An older conf does not declare the variable (reading it gives nil,
-- writing it would raise): nothing is recorded, and Step 2b stays out of micro.
local function append_set_cookie(v)
  local h = ngx.header["Set-Cookie"]
  if not h then ngx.header["Set-Cookie"] = v
  elseif type(h) == "table" then table.insert(h, v); ngx.header["Set-Cookie"] = h
  else ngx.header["Set-Cookie"] = { h, v } end
  local e = ngx.var.cfm_edge_sc
  if e ~= nil then ngx.var.cfm_edge_sc = (e == "") and v or (e .. "\n" .. v) end
end

local function real_ip()
  local rip = ngx.var.remote_addr
  if rip and rip ~= "" then return rip end
  local cf = ngx.var.http_cf_connecting_ip
  if cf and cf ~= "" then return cf end
  return "-"
end

local function lower(s) if not s then return "" end; return string.lower(s) end

local function has(s, pat)
  if not s or s == "" then return false end
  return string.find(s, pat, 1, true) ~= nil
end

local function normalize_host(raw)
  local h = lower(tostring(raw or "")):gsub("%.$", "")
  if h == "" then return "" end
  if h:sub(1, 1) == "[" then
    local inner, rest = h:match("^%[([^%]]+)%](.*)$")
    if not inner then return "" end
    if rest ~= "" and rest:sub(1, 1) ~= ":" then return "" end
    return inner
  end
  local c = select(2, h:gsub(":", ""))
  if c == 1 then
    local host_no_port = h:match("^(.-):%d+$")
    if host_no_port then h = host_no_port end
  end
  return h
end

local function b64url_decode(s)
  s = tostring(s or ""):gsub("-", "+"):gsub("_", "/")
  local pad = #s % 4
  if pad == 2 then s = s .. "=="
  elseif pad == 3 then s = s .. "="
  elseif pad == 1 then return nil end
  return ngx.decode_base64(s)
end

local function hex_from_bin(bin)
  if not bin then return "" end
  return (bin:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end

local function ct_eq_hex(a, b)
  if #a ~= #b then return false end
  local diff = 0
  for i = 1, #a do
    diff = bit.bor(diff, bit.bxor(a:byte(i), b:byte(i)))
  end
  return diff == 0
end

-- Self-origin / IGNORE_NETS bypass predicate — extracted to cfm_selfip so the
-- web edge and cfm_panel.lua share ONE implementation (no drift; §5). The module
-- encapsulates the cfm_filecache-backed self-ips + ignore-nets caches and the
-- loopback/link-local rule; see cfm_selfip.lua for the fc-cache PITFALL and the
-- IGNORE_NETS semantics. Deployed by the installer manifest, so require is safe.
local selfip = require("cfm_selfip")
local normalize_ip = selfip.normalize_ip
local is_self_origin = selfip.is_self_origin
-- count_key: a per-client counter's key (an IPv6 client's /64; cfm_selfip),
-- the client key alone when an older cfm_selfip lacks it.
local count_key = selfip.count_key or require("cfm_ipkey").client

-- ─────────────────────────────────────────────────────────────────────────────
-- WAF BODY INSPECTION
-- ─────────────────────────────────────────────────────────────────────────────

local function waf_should_read_body(uri, method)
  uri    = lower(uri    or "")
  method = lower(method or "")
  if method ~= "post" and method ~= "put" and method ~= "patch" then return false end

  -- A resumed POST (challenge replay, try_apply_post_resume) carries a body we
  -- captured and re-injected via ngx.req.set_body_data. Its length lives in the
  -- request's content_length_n, NOT in the $http_content_length HEADER the gate
  -- below reads — the resume carrier was a bodiless GET, so that header is nil and
  -- waf_body_gate() would return false on a clean-URL / non-allowlisted route,
  -- skipping WAF body inspection entirely. The captured body is bounded
  -- (post_resume_max_len) and already in memory, so inspect it on the SAME terms as
  -- any other POST (get_req_body_for_waf still caps the scan at waf_body_max_len)
  -- instead of skipping it wholesale — otherwise a solved-challenge client could
  -- replay a body-borne payload to a clean-URL route with no body inspection at all.
  if ngx.ctx.cfm_resumed_post then return true end

  local ct = lower(ngx.var.http_content_type or "")
  local cl = tonumber(ngx.var.http_content_length or "")
  -- A POST body with no Content-Length (chunked, or HTTP/2 without the
  -- header), or one longer than waf_body_read_max_cl, is read where the
  -- location buffers bodies anyway (the confs' `location /` sets
  -- $cfm_body_buffered; the server default and the streaming locations clear
  -- it). Both used to go unread on every route outside the allowlist below,
  -- so a chunked or padded POST to a clean-URL route reached the app
  -- uninspected. POST only: a PUT / PATCH (sync and REST clients) keeps the
  -- size gate. The cost: such a body is spooled here, before Step 3 decides,
  -- where nginx would have spooled it for the proxy after; a client Step 3
  -- then refuses had it discarded before.
  local buffered = method == "post" and ngx.var.cfm_body_buffered == "1"

  -- F07: PUT/PATCH were NOT body-inspected before this change (the gate was
  -- POST-only), so there is no legacy "read regardless of size" expectation for
  -- them — bounding them now is strictly safer than the pre-F07 baseline. Route
  -- them through the size/CT gate BEFORE the POST allowlist so a large REST
  -- `PUT /uploads/x.zip` (which the allowlist would otherwise wave through)
  -- keeps STREAMING on a proxy_request_buffering=off location instead of being
  -- force-buffered just to scan its first waf_body_max_len bytes.
  if method ~= "post" then
    return wutil_ok and wutil.waf_body_gate(ct, cl, CFG.waf_body_read_max_cl, buffered) or false
  end

  -- POST: known-dynamic endpoints are read regardless of size. This is the
  -- pre-F07 status quo (these paths were already read+buffered), preserved
  -- verbatim so F07 introduces ZERO behavioural change for existing POST flows.
  if has(uri, "/xmlrpc.php")      then return true end
  if has(uri, "/wp-login.php")    then return true end
  if has(uri, "/wp-signup.php")   then return true end
  if has(uri, "/wp-activate.php") then return true end
  if has(uri, "/admin-ajax.php")  then return true end
  if has(uri, "/ajax")            then return true end
  if has(uri, "/api/")            then return true end
  if has(uri, "/graphql")         then return true end
  if has(uri, "/rest/")           then return true end
  if has(uri, "/wp-json/")        then return true end
  if has(uri, "/wp-admin/")       then return true end
  if has(uri, "/wp-content/")     then return true end
  if has(uri, "/wp-includes/")    then return true end
  if has(uri, "/wc-api/")         then return true end
  if has(uri, "/administrator/")  then return true end
  if has(uri, "/components/")     then return true end
  if has(uri, "/modules/")        then return true end
  if has(uri, "/plugins/")        then return true end
  if has(uri, "/templates/")      then return true end
  if has(uri, "/media/")          then return true end
  if has(uri, "/user/login")      then return true end
  if has(uri, "/admin")           then return true end
  if has(uri, "/login")           then return true end
  if has(uri, "/auth")            then return true end
  if has(uri, "/upload")          then return true end
  if has(uri, "/import")          then return true end
  if has(uri, "/install")         then return true end
  if has(uri, "/setup")           then return true end
  if has(uri, "/update")          then return true end
  if has(uri, "/filemanager")     then return true end
  if has(uri, "/connector")       then return true end
  if has(uri, "/shell")           then return true end
  if has(uri, "/cmd")             then return true end
  if has(uri, "/cgi-bin/")        then return true end
  if has(uri, "/_ignition/")      then return true end
  if has(uri, "timthumb.php")     then return true end
  if has(uri, "/webservice/")     then return true end
  if has(uri, "/backend/")        then return true end
  if has(uri, "/catalog/")        then return true end
  if has(uri, "/system/")         then return true end
  if has(uri, "/extension/")      then return true end
  if has(uri, "/sites/default/")  then return true end
  if uri:match("/upload[s]?/.*%.php") then return true end
  local at = uri:find("/files/", 1, true)
  if at and uri:find(".php", at + 7, true) then return true end
  if uri:match("%.php[%?/].*")   then return true end
  if uri:match("%.phtml[%?/].*") then return true end
  if uri:match("%.php$")         then return true end
  if uri:match("%.phtml$")       then return true end
  -- `uri` is the path ($uri carries no query string): WooCommerce's
  -- `/?wc-ajax=…` endpoint is matched on the query, by argument name. This
  -- entry was dead until 2026-10-09: a body the size/CT gate would not have
  -- read here is marked like the buffered ones (burn-in when switched off).
  -- AFTER the path allowlist: anyone can append `wc-ajax=` to any URL, and
  -- checked above them it put a chunked or large body to most of them (read
  -- and enforced without it) in burn-in, where only BURNIN_ENFORCE_IDS
  -- blocks; e.g. a Magento upload with `?wc-ajax=1` (fixed 2026-12-05).
  if ("&" .. lower(ngx.var.args or "")):find("&wc-ajax=", 1, true) then
    if not (wutil_ok and wutil.waf_body_gate(ct, cl, CFG.waf_body_read_max_cl, false)) then
      ngx.ctx.cfm_body_burnin = true
    end
    return true
  end
  -- F07: the allowlist above is a fast-path for known-dynamic endpoints. Beyond
  -- it, still inspect body-borne payloads on ANY other POST — extension-less /
  -- clean-URL app routes (/checkout, /order, /cart, custom routers) — which the
  -- old positive allowlist let smuggle a body-borne SQLi/RCE/webshell past the
  -- WAF entirely (the Go log engine sees no body). Gate on an inspectable
  -- Content-Type + a measured, bounded Content-Length so binary/media uploads
  -- keep STREAMING (never force-buffer the proxy_request_buffering=off media
  -- location) and we don't buffer a large body just to scan its first
  -- waf_body_max_len bytes. A body with no Content-Length is read only where
  -- the location buffers it anyway (`buffered`, above); elsewhere it streams.
  local read = wutil_ok and wutil.waf_body_gate(ct, cl, CFG.waf_body_read_max_cl, buffered) or false
  -- Read only because the location buffers it (the old gate would not have):
  -- marked, so Step 2 can put it in burn-in when buffered bodies are not
  -- enforced (CFG.waf_body_buffered_enforce, waf.body_buffered_enforced).
  if read and buffered and not wutil.waf_body_gate(ct, cl, CFG.waf_body_read_max_cl, false) then
    ngx.ctx.cfm_body_burnin = true
  end
  return read
end

-- Magento's SOAP endpoint (…/soap, …/soap/<store>, with `services` in the
-- query, which every SOAP call carries; one matcher, in the detector): its
-- SoapServer reads the body whatever the Content-Type, so a cart-item save
-- sent as application/octet-stream reached it unread, past rules 10027 /
-- 10028 (CVE-2026-48356). Read only where the gate above would not, and
-- never more than it would read (waf_body_read_max_cl, or a buffering
-- location), so a large or chunked PUT / PATCH keeps streaming (an unread
-- body is 10028's to refuse). Such a body is marked like a buffered one: in
-- burn-in for every rule outside BURNIN_ENFORCE_IDS when switched off.
local function waf_should_read_body_or_soap(uri, method)
  if waf_should_read_body(uri, method) then return true end
  local m = lower(method or "")
  if m ~= "post" and m ~= "put" and m ~= "patch" then return false end
  if not (waf_ok and wdet_ok) then return false end
  local ok, soap = pcall(wdet.magento_soap_call, lower(uri or ""), ngx.var.args)
  if not (ok and soap == true) then return false end
  local cl = tonumber(ngx.var.http_content_length or "")
  local buffered = m == "post" and ngx.var.cfm_body_buffered == "1"
  if not ((cl and cl <= (CFG.waf_body_read_max_cl or 0)) or buffered) then return false end
  ngx.ctx.cfm_body_burnin = true
  return true
end

-- Body coverage measurement: this request's body decision, kept in
-- ngx.ctx.cfm_bf for the count after waf.check() (cfm_body_facts). The
-- cfm_bf_seen mark tells the log phase the WAF reached the decision.
local function note_body(o, len, seen, spool)
  ngx.ctx.cfm_bf_seen = true
  if not bf_ok then return end
  local ok, f = pcall(bf.body_decision, o, ngx.req.get_method(), ngx.var.http_content_type,
                      tonumber(ngx.var.http_content_length or ""), len, seen, spool,
                      ngx.ctx.cfm_body_burnin)
  if ok then ngx.ctx.cfm_bf = f end
end

-- Why waf_should_read_body_or_soap left a body unread, for note_body: the
-- gate's own reason (cfm_waf_util.waf_body_gate_reason) on the inputs the
-- gate was given.
local function body_skip_reason(method)
  local m = lower(method or "")
  if m ~= "post" and m ~= "put" and m ~= "patch" then return "skip_method" end
  if not (wutil_ok and wutil.waf_body_gate_reason) then return "skip_other" end
  local buffered = m == "post" and ngx.var.cfm_body_buffered == "1"
  local why = wutil.waf_body_gate_reason(lower(ngx.var.http_content_type or ""),
                                         tonumber(ngx.var.http_content_length or ""),
                                         CFG.waf_body_read_max_cl, buffered)
  return why and ("skip_" .. why) or "skip_other"
end

local function body_read_outcome(len, max_len)
  if len == 0 then return "empty" end
  if len > max_len then return "cut" end
  return "full"
end

-- Shadow marker scan of a cut body (cfm_body_facts kind=markers): which
-- attack markers sit past waf_body_max_len, where the rules never look, and
-- what one pass over the whole body costs. Log only, under pcall; off with
-- body_markers = false in cfm_waf_config.lua (waf.body_markers_enabled).
local function note_markers(body, path, max_len)
  local f = ngx.ctx.cfm_bf
  if not (bf_ok and bf.markers and f and f.o == "cut") then return end
  if not waf_ok or (waf.body_markers_enabled and not waf.body_markers_enabled()) then return end
  pcall(bf.markers, f, body, path, max_len)
end

local function get_req_body_for_waf(uri, method, max_len)
  if not waf_should_read_body_or_soap(uri, method) then
    if not ngx.ctx.cfm_bf_seen then
      -- Most requests are a GET without a body: mark them seen, count nothing.
      local m = lower(method or "")
      if ngx.var.http_content_length ~= nil or m == "post" or m == "put" or m == "patch" then
        note_body(body_skip_reason(method))
      else
        ngx.ctx.cfm_bf_seen = true
      end
    end
    return ""
  end
  if ngx.ctx.waf_body ~= nil then return ngx.ctx.waf_body end
  -- pcall: lua-nginx-module raises on a body it cannot read here, e.g. an
  -- HTTP/3 request without Content-Length ("http3 requests are not supported
  -- without content-length header"; HTTP/2 too on older builds). Unguarded,
  -- that took the request to request_failure, which under fail_open skips
  -- every check after the WAF. The body then stays unread, as a stream.
  -- Under fail_closed the error still goes to request_failure (500) for a
  -- body the size gate or the path allowlist reads; one read only because the
  -- location buffers it (cfm_body_burnin) stays unread and goes on, enforced
  -- or not: a 500 for a client whose only fault is HTTP/3 without a length is
  -- its own decision (docs/waf.md "Which request bodies the WAF reads").
  local read_ok, read_err = pcall(ngx.req.read_body)
  if not read_ok then
    if not CFG.fail_open and not ngx.ctx.cfm_body_burnin then error(read_err, 0) end
    local rip = real_ip()
    if not SH or SH:add("bodyunread|" .. tostring(rip), 1, 60) then
      log_ev(ngx.WARN, "[cfm] waf_body_unread ip=", rip, " uri=", uri, " err=", tostring(read_err))
    end
    note_body("err")
    ngx.ctx.waf_body = ""; return ""
  end
  -- Read in full here, so nginx sends the origin a real Content-Length even
  -- on a proxy_request_buffering=off location (rule 10022 reads this).
  ngx.ctx.cfm_body_read = true
  local data = ngx.req.get_body_data()
  if data and data ~= "" then
    local result = (#data > max_len) and string.sub(data, 1, max_len) or data
    note_body(body_read_outcome(#data, max_len), #data, #result, false)
    note_markers(data, nil, max_len)
    ngx.ctx.waf_body = result; return result
  end
  local body_file = ngx.req.get_body_file()
  if body_file and body_file ~= "" then
    local f = io.open(body_file, "rb")
    if f then
      local chunk = f:read(max_len) or ""
      local size = f:seek("end") -- the whole body's length, for note_body only
      f:close()
      size = tonumber(size) or #chunk
      note_body(body_read_outcome(size, max_len), size, #chunk, true)
      note_markers(nil, body_file, max_len)
      ngx.ctx.waf_body = chunk; return chunk
    end
    note_body("err")
    ngx.ctx.waf_body = ""; return ""
  end
  note_body("empty", 0, 0, false)
  ngx.ctx.waf_body = ""; return ""
end

-- ─────────────────────────────────────────────────────────────────────────────
-- POST RESUME
-- ─────────────────────────────────────────────────────────────────────────────

local function ct_allows_resume(ct)
  ct = lower(ct or "")
  if ct == "" then return false end
  if has(ct, "application/x-www-form-urlencoded") then return true end
  if has(ct, "application/json")  then return true end
  if has(ct, "text/plain")        then return true end
  -- multipart/form-data joined the allowlist 2026-07-21: ticket/forum forms
  -- with a (often unused) file field submit multipart, and a challenged reply
  -- was lost because only the challenge-server no-replay fallback ran. Replay
  -- is byte-identical (raw body + the original Content-Type keeps the
  -- boundary), so the origin reparses it fine. The post_resume_max_len cap
  -- (512KB default since 2026-12-07, 64KB before) still governs: a reply with
  -- a screenshot fits; a larger attachment overflows the cap (or spools to
  -- disk, where get_body_data returns nil) and falls back to no_replay. A body
  -- over 64KB is held to the dict-pressure rules in store_post_resume.
  if has(ct, "multipart/form-data") then return true end
  return false
end

local function build_resume_token()
  return ngx.md5(table.concat({
    ngx.var.request_id or "", tostring(ngx.worker.pid()), tostring(ngx.now()),
  }, "|"))
end

local function store_post_resume(ip, host, uri, method)
  if not CFG.post_resume_enable or not SH then return nil, "disabled" end
  if lower(method or "") ~= "post" then return nil, "not_post" end
  local ctype = ngx.var.content_type or ""
  if not ct_allows_resume(ctype) then return nil, "ctype_not_allowed" end
  local clen = tonumber(ngx.var.content_length or "0") or 0
  if clen <= 0 or clen > CFG.post_resume_max_len then return nil, "size_limit" end
  ngx.req.read_body()
  local body = ngx.req.get_body_data()
  if not body or #body == 0 or #body > CFG.post_resume_max_len then return nil, "body_size" end
  local token = build_resume_token()
  local value = cjson.encode({
    ip = ip, host = host, uri = uri, method = "POST",
    ctype = ctype, body_b64 = ngx.encode_base64(body), ts = ngx.time(),
  })
  if #body <= CFG.post_resume_small_len then
    SH:set("pr|" .. token, value, CFG.post_resume_ttl_sec)
    return token, nil
  end
  -- A large body (an attachment; ~4/3 of it after base64) shares cfm_decisions
  -- with the ban and decision state, so it never takes the dict's last
  -- min_free bytes, never evicts another key (safe_set) and is one per client
  -- IP: the IP's previous large entry is dropped once the new one is in (so
  -- a refused store keeps it). The slot spans hosts, so two people behind one
  -- NAT address replaying large forms within the TTL keep only the newer one.
  -- Any refusal is the old no_replay fallback, never a lost ban. free_space()
  -- counts whole free pages only, so a dict that once filled can read low and
  -- refuse here although expired keys are reclaimable: the WARN below says so.
  local free = SH.free_space and SH:free_space()
  local ok
  if free and free >= CFG.post_resume_min_free then
    ok = SH:safe_set("pr|" .. token, value, CFG.post_resume_ttl_sec)
  end
  if not ok then
    log_ev(ngx.WARN, "[cfm] post_resume_dict_low ip=", tostring(ip), " host=", tostring(host),
      " body=", #body, " free=", tostring(free))
    return nil, "dict_low"
  end
  local ik = "pri|" .. tostring(ip)
  local old = SH:get(ik)
  if old then SH:delete("pr|" .. old) end
  SH:safe_set(ik, token, CFG.post_resume_ttl_sec)
  return token, nil
end

-- A challenged POST stored for replay is answered here with a 303 to the
-- challenge: it never reached the origin, so its log line must not say so.
-- Left at the server's default $cfm_upstream ("cfm_apache") it read as an
-- origin answer (form-abuse.md §1.1). "cfm_challenge_resume" keeps the
-- HasPrefix("cfm_challenge") readers (the arm ledger, Signal P) and fails the
-- HasPrefix("cfm_apache") ones (origin time, the auth corpus); the traffic
-- mix and the $log_cfm map name it.
local function set_resume_upstream()
  ngx.var.cfm_upstream = "cfm_challenge_resume"; ngx.var.cfm_pass = ""
end

local function try_apply_post_resume(ip, host)
  if not CFG.post_resume_enable or not SH then return false end
  if lower(ngx.req.get_method() or "") ~= "get" then return false end
  -- Cheap presence gate BEFORE the full query-string parse: ngx.var.arg_cfm_rt
  -- reads just this one arg without building the whole args table. The vast
  -- majority of GETs carry no cfm_rt (it rides only on our post-challenge resume
  -- redirect), so bail here before get_uri_args() parses+allocates. Behaviour-
  -- identical: an absent/empty cfm_rt made the old code fall through to tok=""
  -- and return false anyway; a raw non-empty value can only mean a present arg,
  -- so this never skips a real resume token (exact value extraction stays below).
  if (ngx.var.arg_cfm_rt or "") == "" then return false end
  local args = ngx.req.get_uri_args()
  local tok = args and args["cfm_rt"]
  if type(tok) == "table" then tok = tok[1] end
  tok = tostring(tok or "")
  if tok == "" then return false end
  -- Consumed by its OWNER only (the same ip and host): check BEFORE the
  -- delete. It used to delete first, so the first GET carrying the token,
  -- from ANY client, spent it and the visitor's replay was lost. The token
  -- sits in the visitor's address bar while they solve (escaped inside the
  -- challenge page's next=), and a fetcher handed that URL that solves the
  -- challenge and follows next (Google-Read-Aloud does both) could get here
  -- first. A foreign GET now leaves the entry to its owner, and
  -- post_resume_ttl_sec expires an unclaimed one.
  local key = "pr|" .. tok
  local raw = SH:get(key)
  if not raw then return false end
  local obj = cjson.decode(raw)
  if not obj then SH:delete(key); return false end
  if tostring(obj.ip or "") ~= tostring(ip or "") then return false end
  if tostring(obj.host or "") ~= tostring(host or "") then return false end
  SH:delete(key)
  local body = ngx.decode_base64(obj.body_b64 or "")
  if not body or #body == 0 or #body > CFG.post_resume_max_len then return false end
  -- set_body_data() requires the current request body to have been read first,
  -- or it raises "request body not read yet". The resume carrier is a bodiless
  -- GET (/…?cfm_rt=…), and nothing reads its (absent) body before this point —
  -- the WAF body-read gate only fires for POST/PUT/PATCH, not this GET. Without
  -- this read_body() the set_body_data() below THROWS; the access phase runs
  -- under xpcall+fail_open, so the throw is swallowed and the request proceeds
  -- as the original GET with NO body — post.php then sees an empty submit and
  -- WordPress bounces to edit.php, silently losing the user's save. read_body()
  -- on a bodiless GET is a cheap no-op that marks the body read; it must run
  -- BEFORE set_body_data(). Idempotent w.r.t. a later WAF body-read on the now
  -- POST-shaped request.
  ngx.req.read_body()
  ngx.req.set_method(ngx.HTTP_POST)
  ngx.req.set_header("Content-Type", obj.ctype or "application/x-www-form-urlencoded")
  ngx.req.set_body_data(body)
  local target_uri = obj.uri or "/"
  local qidx = target_uri:find("?", 1, true)
  if qidx then
    ngx.req.set_uri(target_uri:sub(1, qidx - 1), false)
    ngx.req.set_uri_args(target_uri:sub(qidx + 1))
  else
    -- No query on the original POST: clear the carrier's (`cfm_rt=…`). An
    -- empty table, not nil: set_uri_args(nil) raises ("string, number, or
    -- table expected"), and under fail_open that ended the access phase here,
    -- with the replayed POST sent on still carrying ?cfm_rt= (edge Lua sweep
    -- 2026-10-09; `/wp-admin/post.php` saves on rigel and orion).
    ngx.req.set_uri(target_uri, false); ngx.req.set_uri_args({})
  end
  ngx.ctx.cfm_resumed_post = true
  log_route(ngx.INFO, "post_resume_applied ip=" .. tostring(ip) ..
    " host=" .. tostring(host) .. " uri=" .. tostring(target_uri))
  return true
end

-- ─────────────────────────────────────────────────────────────────────────────
-- NETWORK LAYER
-- ─────────────────────────────────────────────────────────────────────────────

-- Bridge decision-RPC client (unix-socket transport + /nginx/decision verdict
-- with clean-allow caching) lives in cfm_decision.lua. Forward-declared here
-- and constructed once below, after its injected hooks (is_static_asset_uri,
-- real_ip, log_route, the token-refresh hook) are defined; the RPC callers
-- defined between here and the construction capture it as an upvalue.
local decision


-- ─────────────────────────────────────────────────────────────────────────────
-- HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

local function observe_waf(ip, host, uri, method, status, reason, waf_rule_id)
  if not ip or ip == "" then return end
  decision:rpc("observe", "POST", "/nginx/observe", cjson.encode({
    ip = ip, host = host or "", uri = uri or "/",
    method = method or "", status = status or 403, reason = reason or "",
    waf_rule_id = waf_rule_id,
    ua = string.sub(ngx.var.http_user_agent or "", 1, 256),
  }), { ip = ip, host = host, uri = uri, method = method })
end

-- ── WAF inspection counters (hit-rate denominator) ──────────────────────────
-- Counts every waf.check() call into per-host hour-bucketed shdict keys.
-- Operator queries via /api/v1/waf/hit-rates compute hit-count / inspections
-- per rule per window — needed by the rollout playbook to gate promotions.
--
-- Shdict layout (TTL 25h so the previous hour's bucket survives one rollover):
--   waf_insp:hr=<hour_unix>|host=<host>   per-host counter
--   waf_insp:hr=<hour_unix>|host=          empty host = global total
--   waf_insp:last_flush                   ngx.now() of the last successful flush
--   waf_insp:flush_lock                   one-worker mutex (TTL ~= flush window)
local function waf_insp_incr(host)
  if not SH or not CFG.waf_stats_enable then return end
  local hr = math.floor(ngx.time() / 3600) * 3600
  local h = host or ""
  -- Bound the host used as a bucket key to the DNS maximum (253 octets).
  -- $host is taken untruncated from the request, so on a catch-all/default
  -- vhost a client can send multi-KB Host headers; unclamped, those inflate
  -- both this shdict key and the /nginx/waf/stats flush batch (which the Go
  -- MaxBytesReader would then reject wholesale, dropping co-resident legit
  -- rows). No legitimate FQDN exceeds 253 octets, so this is a no-op for real
  -- traffic.
  if #h > 253 then h = h:sub(1, 253) end
  -- 25h TTL so an hourly bucket lives long enough for the post-rollover flush
  -- to push its final value before SQLite-side eviction.
  shd.incr(SH, "waf_insp:hr=" .. hr .. "|host=" .. h, 1, 90000)
  if h ~= "" then
    shd.incr(SH, "waf_insp:hr=" .. hr .. "|host=", 1, 90000)
  end
end

-- The flush timer's callback: everything it touches comes in as an argument,
-- never as an upvalue of this per-request chunk. A request that ends in
-- ngx.exit / ngx.exec / ngx.redirect never returns from the chunk, so its
-- locals stay OPEN upvalues on the request coroutine's stack; OpenResty puts
-- that coroutine back in its thread cache with lua_resetthread, which nils
-- the stack without closing them (luajit2 closes the parent's list), and a
-- closure that fires later reads nil — "attempt to index upvalue 'SH' (a nil
-- value)", about once a day per node until 2026-10-09. The same hazard holds
-- for any closure of this file that outlives its request.
local function waf_insp_flush_cb(premature, sh, dec, encode)
  if premature or not sh or not dec then return end
  local rows = {}
  local keys = sh:get_keys(2000) or {}
  for _, k in ipairs(keys) do
    if k:sub(1, 12) == "waf_insp:hr=" then
      local hr_str, h = k:match("^waf_insp:hr=(%d+)|host=(.*)$")
      local cnt = sh:get(k)
      if hr_str and cnt and cnt > 0 then
        rows[#rows + 1] = { hour_unix = tonumber(hr_str), host = h or "", count = cnt }
      end
    end
  end
  if #rows == 0 then return end
  dec:rpc("waf_stats", "POST", "/nginx/waf/stats", encode({ rows = rows }))
end

-- maybe_flush_waf_insp opportunistically pushes the current shdict snapshot
-- to /nginx/waf/stats. Called inline from cfm.lua's request hot path; cheap
-- in the common case (one shdict get + numeric compare). Only runs the
-- flush body once per CFG.waf_stats_flush_sec across all workers, gated by
-- shdict:add() (atomic claim on the lock key).
--
-- The actual snapshot+RPC happens in a background light-thread via
-- ngx.timer.at(0, ...) so the originating request never pays the RPC
-- round-trip latency (~5-10ms typical, up to decision_timeout_ms worst
-- case). The lock-winning request pays only the lock-claim cost (~µs).
--
-- Pushes ABSOLUTE counts per (hour, host); Go upserts. Repeated pushes for
-- the same hour overwrite cleanly. At hour rollover the current bucket
-- starts fresh; the previous hour's bucket gets one more push then ages out.
local function maybe_flush_waf_insp()
  if not SH or not CFG.waf_stats_enable then return end
  local last = SH:get("waf_insp:last_flush") or 0
  local now = ngx.now()
  if (now - last) < CFG.waf_stats_flush_sec then return end
  -- Atomic claim: SH:add returns false if the key already exists. TTL on
  -- the lock matches the flush window so a crashed flusher unblocks others.
  local ok = SH:add("waf_insp:flush_lock", 1, CFG.waf_stats_flush_sec)
  if not ok then return end
  SH:set("waf_insp:last_flush", now)

  -- Off the request path. premature=true means the worker is exiting; in
  -- that case skip the RPC (the next worker / next minute will retry).
  -- cosocket APIs (used by http_unix → rpc_call) are supported in
  -- ngx.timer.at callbacks.
  --
  -- State goes in as timer ARGUMENTS (see waf_insp_flush_cb).
  local sched_ok, sched_err = ngx.timer.at(0, waf_insp_flush_cb, SH, decision, cjson.encode)
  if not sched_ok and CFG.debug then
    ngx.log(ngx.WARN, "cfm: waf_insp flush schedule failed: ", tostring(sched_err))
  end
end

local function touch_ok_scoped(ip, host, scope)
  if not SH then return end
  local k = "ok_touch|" .. (ip or "-") .. "|" .. normalize_host(host) .. "|" .. tostring(scope or "")
  local now = ngx.now()
  local last = SH:get(k)
  if last and (now - last) < CFG.ok_touch_every_sec then return end
  SH:set(k, now, CFG.ok_touch_every_sec)
  decision:rpc("ok_touch", "POST", "/nginx/ok/touch",
    cjson.encode({ ip = ip, host = normalize_host(host), scope = scope, ttl_sec = CFG.ok_ttl_sec }),
    { ip = ip, host = host })
end

local function refresh_clearance_cookie(cookie_val, ip, host, scope)
  if not cookie_val or cookie_val == "" then return end
  local attrs = "Path=/; Max-Age=" .. tostring(CFG.ok_ttl_sec) .. "; HttpOnly; SameSite=Lax"
  if ngx.var.scheme == "https" then attrs = attrs .. "; Secure" end

  local out_val = cookie_val
  if CFG.clearance_refresh and ip and host then
    local fresh, mint_err = clearance_validator.mint(ip, host, scope or "web", CFG.token, CFG.ok_ttl_sec)
    if fresh and fresh ~= "" then
      out_val = fresh
    elseif mint_err and not ngx.ctx.cfm_clearance_mint_err_logged then
      ngx.ctx.cfm_clearance_mint_err_logged = true
      log_ev(ngx.WARN, "[cfm] clearance re-mint failed err=", tostring(mint_err),
        " host=", tostring(host or "-"), " scope=", tostring(scope or "-"),
        "; falling back to original cookie value")
    end
  end
  append_set_cookie("cfm_clearance=" .. out_val .. "; " .. attrs)
end

local function validate_clearance_token(token, ip, host, scope)
  local secret = CFG.token
  local ok_call, ok, reason = pcall(clearance_validator.validate, token, ip, host, scope, secret)
  if not ok_call then
    local validate_err = ok
    ok = false
    reason = "module_error"
    if not ngx.ctx.cfm_clearance_error_logged then
      ngx.ctx.cfm_clearance_error_logged = true
      log_ev(ngx.ERR,
        "[cfm] clearance validator runtime error",
        " module=cfm_clearance",
        " err=", tostring(validate_err),
        " host=", tostring(host or "-"),
        " uri=", tostring(ngx.var.request_uri or "-"),
        " scope=", tostring(scope or "-"),
        " mode=", tostring(CFG.fail_open and "fail_open" or "fail_closed"))
    end
  end
  if reason == "module_error" then return false, "module_error" end
  return ok, reason
end



-- Static asset extensions whose bridge verdict is purely a function of
-- (ip, host, scope) — never CHALLENGE_PATHS-eligible (no .git/.env/wp-config
-- has a .png/.css/.woff suffix), no SQLi/XSS surface in the URL itself.
-- For these we share a single cache entry per (ip, host, scope) so a page
-- with 50 embedded assets makes 1 bridge call per visitor per 90s window
-- instead of 50. Massive reduction in cosocket scheduling pressure on the
-- nginx worker — this is what was causing intermittent
-- "lua tcp socket read timed out" under modest load even though the bridge
-- itself was responding in 0ms (verified via EDGE_BRIDGE_TRACE=1).
local STATIC_ASSET_EXT = {
  css=true, js=true, mjs=true, map=true,
  png=true, jpg=true, jpeg=true, gif=true, webp=true, avif=true,
  svg=true, ico=true, bmp=true, tiff=true, tif=true,
  woff=true, woff2=true, ttf=true, otf=true, eot=true,
}

-- Script extensions a path segment can carry and still run as a script with
-- the rest of the path as PATH_INFO (`/xmlrpc.php/x.css`), or through a
-- multi-extension handler (`x.php.css` under Apache's AddHandler). Mirrored
-- by scriptExt in internal/webdetector/engine.go (the /.well-known/ scoring
-- exemption); both read scripts/tests/fixtures/wellknown_exempt.txt. The
-- static-asset nginx location and cfm_cache.lua's script_ext keep their own,
-- PHP-only lists on purpose.
local SCRIPT_EXT = {
  php = true, phtml = true, pht = true, phar = true, phps = true,
  cgi = true, fcgi = true, pl = true, plx = true, ppl = true, perl = true, py = true,
  asp = true, aspx = true, jsp = true, shtml = true,
}
-- An extension (a run of letters and digits after a dot) followed by `.`, `/`
-- or the end that names a script. Each dot is tried: the `.` that ends one
-- extension can start the next (`/a.css.php/x.png`).
local function path_has_script_ext(path)
  local lp, i = path:lower(), 1
  while true do
    local _, e, ext = lp:find("%.(%w+)", i)
    if not e then return false end
    local nx = lp:sub(e + 1, e + 1)
    if (nx == "" or nx == "." or nx == "/") and (SCRIPT_EXT[ext] or ext:match("^php%d+$")) then
      return true
    end
    i = e + 1
  end
end

-- Step 0a1's test: a plain fetch under /.well-known/ (method as nginx gives
-- it, path decoded, args the raw query, raw the request target as sent). GET /
-- HEAD of a file (not a directory: DirectoryIndex would run an index.php
-- there) with no query and no script extension; and CalDAV / CardDAV
-- discovery (RFC 6764: PROPFIND / OPTIONS on the two redirect stubs), which
-- clients send with no query. The raw target must be the decoded path byte
-- for byte: nginx passes the RAW target upstream, and the app routes on it —
-- `/%73earch/…/%2e%2e/%2e%2e/%2ewell-known/x` is `/.well-known/x` here and a
-- WordPress search for the bytes before it there. Validator names (base64url
-- tokens, HEX.txt) never need escaping.
local function well_known_plain(m, path, args, raw)
  if args and args ~= "" then return false end
  if raw ~= path then return false end
  local lp = path:lower()
  if lp:sub(1, 13) ~= "/.well-known/" or lp:sub(-1) == "/" then return false end
  local stub = lp:match("^/%.well%-known/(c[a-z]+dav)$")
  if (stub == "caldav" or stub == "carddav")
     and (m == "GET" or m == "HEAD" or m == "PROPFIND" or m == "OPTIONS") then
    return true
  end
  if m ~= "GET" and m ~= "HEAD" then return false end
  return not path_has_script_ext(lp)
end

local function is_static_asset_uri(uri)
  if type(uri) ~= "string" or uri == "" then return false end
  -- The extension after the final dot. `uri` is ngx.var.uri, decoded and with
  -- no query: a `?` / `#` in it came from %3F / %23 and is part of the file
  -- name (`/up/a.svg%23.php` runs a.svg#.php), so nothing is stripped.
  local path = uri
  local ext = path:match("%.([%w]+)$")
  if not ext then return false end
  if STATIC_ASSET_EXT[ext:lower()] ~= true then return false end
  -- `/xmlrpc.php/x.css` is xmlrpc.php: it must not share the coalesced
  -- per-(ip,host) static allow, or its traffic rules and throttles never run.
  return not path_has_script_ext(path)
end

-- Build the cfm_decisions cache key for a request.
--   * Static assets share ONE coalesced entry per (ip, host, scope) — prefix
--     "ds|", disjoint from the per-URL "d|" namespace.
--   * The per-URL key hashes the FULL decoded path with ngx.md5. The old key
--     used uri:sub(1, 64), so two paths sharing a 64-byte prefix mapped to one
--     entry; since only clean allows are cached, an attacker could warm the
--     cache with a benign same-prefix request and reuse the "allow" for a longer
--     path whose per-path bridge rule would challenge/block — the bridge was
--     never consulted for the second path (audit F38). md5 keeps the key bounded
--     (a path can be kilobytes) while being per-path unique.
--
-- Verdict inputs vs key dimensions: get_decision's RPC also sends ua, country
-- and scope. This key must not conflate two requests the bridge would decide
-- differently, so:
--   * scope IS keyed (both branches) — a scoped verdict is never reused
--     cross-scope. (Today clearance_scope is the constant "web" at the call
--     site, so this is defensive symmetry, not yet load-bearing.)
--   * country is ip-derived (geo_country_cached(ip)) and ip is already keyed,
--     so two key-colliding requests share a country — safe to omit.
--   * the query string IS part of the key (the RPC carries the decoded path in
--     "uri" and the raw query in a separate "qs" param) so traffic rules can
--     match on it. It is folded into the hashed per-URL key below, so a
--     clean-allow warmed by "/x" is never reused for "/x?mode=register" whose
--     query-scoped rule would challenge/block. A query-less request hashes
--     exactly the path (== the old key), so no-query traffic keeps its previous
--     cache entry. Static assets coalesce only for a GET / HEAD with no query
--     (cfm_decision.cache_key); one with a query takes the per-URL key. Only
--     dynamic endpoints — where query-scoped rules live — pay the extra
--     per-query cache cardinality.
--   * ua IS a verdict input (UAAny traffic rules can block/challenge) yet is
--     deliberately omitted: it is client-controlled (a determined attacker sets
--     any UA anyway), only clean allows are cached, and the TTL is short, so the
--     residual exposure is a benign shared-IP client reusing a browser-warmed
--     allow. Tightening this (fold ngx.md5(ua) in, or skip caching when
--     UA-sensitive rules exist) is a tracked audit follow-up, separate from the
--     F38 path-truncation fix — do not silently assume the key covers ua.
-- Construct the shared bridge decision client now that its injected hooks
-- exist. CFG is passed BY REFERENCE: cfm_decision reads cfg.token live and
-- mutates it in place on a token rotation, exactly as the inline get_decision
-- did (so this file's other bridge RPCs pick up the fresh token too).
decision = require("cfm_decision").new(CFG, {
  shdict       = SH,
  is_static    = is_static_asset_uri,
  real_ip      = real_ip,
  log_route    = log_route,
  on_token_403 = function() return _bridge.refresh_token_throttled(2) end,
  token_path   = _bridge.TOKEN_PATH,
  token_err    = function() return _bridge_token_err end,
})


-- WAF-excludes module: the per-worker cache state, the row builder and the
-- matcher. The cache state MUST be in a require'd module — it once was
-- `local wx_local_ts = 0` etc. here, but top-level locals reset on every
-- request under access_by_lua_file (see the "PITFALL" block at the top of
-- this file). The reset made the timestamp-equality shortcut in
-- load_waf_excludes_local_cache a permanent miss, so every WAF-eligible
-- request paid an unnecessary cjson.decode of the shdict snapshot. Moving the
-- state to a require'd module restores the cache.
local wx = require "cfm_waf_excl"

-- WAF excludes snapshot
--
-- Each entry from /nginx/waf/excludes has shape {type, value, scope_hosts?,
-- rule_ids?}. rule_ids is an optional array of integers; absent/empty means
-- "whole-WAF skip" (legacy semantics). Present means "skip only these rule
-- IDs when the WAF runs". scope_hosts narrows the entry to those vhosts
-- (absent = every vhost). The two cached lists carry both alongside the
-- value (cfm_waf_excl.rows_from_entries) so per-request matching honours
-- them the way the Go matcher does.
--
-- The shdict keys carry a "4" (wxsnap4_ts / wxsnap4_lock / wxhosts4 /
-- wxpaths4; "2" until rows gained keep_critical and the expiry, 2026-11-26,
-- "3" until country_in / asn_in: a draining worker of the older Lua would
-- rewrite the snapshot without them, and an owner's switch would read as a
-- plain whole-WAF exclude; one that reads a newer row would apply an exclude
-- for some clients to all of them). client=1 tells the daemon that this Lua
-- knows country_in / asn_in; without it the daemon leaves those entries out.
-- A number of their own since rows carry the scope: the shdict outlives a
-- reload, and an
-- old worker still draining connections after one would otherwise keep
-- rewriting the snapshot with scope-less rows (every scoped exclude global
-- again, each time it refreshed). With its own keys the new code ignores
-- them and refreshes on its first request.
local function refresh_waf_excludes_if_needed()
  if not SH then return end
  local now = ngx.now()
  local last = tonumber(SH:get("wxsnap4_ts") or "0") or 0
  if (now - last) < CFG.waf_excl_refresh_sec then return end
  if not SH:add("wxsnap4_lock", "1", 1) then return end
  local body, _ = decision:rpc("waf_excludes", "GET", "/nginx/waf/excludes?client=1")
  if not body then
    SH:set("wxsnap4_ts", now, math.max(1, CFG.waf_excl_refresh_sec))
    SH:delete("wxsnap4_lock"); return
  end
  local entries = (cjson.decode(body) or {}).entries or {}
  local hosts, paths = wx.rows_from_entries(entries)
  SH:set("wxhosts4", cjson.encode(hosts), math.max(1, CFG.waf_excl_meta_ttl_sec))
  SH:set("wxpaths4", cjson.encode(paths), math.max(1, CFG.waf_excl_meta_ttl_sec))
  SH:set("wxsnap4_ts", now, math.max(1, CFG.waf_excl_refresh_sec))
  SH:delete("wxsnap4_lock")
end

-- Exclude matching (scope, then value) lives in cfm_waf_excl (the excludes
-- module) so it is unit-testable and has one canonical Lua home; it mirrors
-- the Go enforcement matcher (internal/webdetector/exclude_store.go
-- MatchWAFRules: compiledScopeMatcher + compiledValueMatcher). See that
-- module for the scope and host/path boundary semantics.

local function load_waf_excludes_local_cache()
  if not SH then wx.ts = 0; wx.hosts = {}; wx.paths = {}; return end
  local ts = tonumber(SH:get("wxsnap4_ts") or "0") or 0
  -- This shortcut is the whole point of the cache; before the
  -- access_by_lua_file pitfall fix, wx.ts (then `wx_local_ts`) reset
  -- to 0 on every request and this comparison was always false. Now
  -- wx.ts persists across requests via package.loaded, so subsequent
  -- requests on a worker that's already at the latest snapshot
  -- short-circuit here without re-decoding the shdict snapshot.
  if ts == wx.ts then return end
  wx.ts = ts
  wx.hosts = cjson.decode(SH:get("wxhosts4") or "[]") or {}
  wx.paths = cjson.decode(SH:get("wxpaths4") or "[]") or {}
end

-- waf_skip_for(host, uri, client) returns (cfm_waf_excl.skip_for; client: its
-- country and ASN as functions, for an exclude on some clients only):
--   skip_all (bool)     true if any matching exclude whose scope_hosts take
--                        host is whole-WAF (no rule_ids)
--   skip_ids (table)    set of waf_rule_id integers to suppress when WAF runs;
--                        nil if no rule-scoped exclude applies
--   critical_only (bool) a site owner switched this site's WAF off: the WAF
--                        runs, and only the CVE / webshell families count
-- A whole-WAF exclude short-circuits: caller skips the WAF entirely. Otherwise
-- the WAF runs and skip_ids is passed through ctx.skip_rule_ids so cfm_waf
-- silently drops any rule-fire whose ID is in the set. An exclude narrowed to
-- other vhosts (scope_hosts) is skipped. A bare-string row (the cache shape of
-- a Lua before rule_ids) stays a whole-WAF exclude on every host, its old
-- meaning.
local function waf_skip_for(host, uri, client)
  refresh_waf_excludes_if_needed(); load_waf_excludes_local_cache()
  return wx.skip_for(wx.hosts, wx.paths, host, uri, client)
end

-- ─────────────────────────────────────────────────────────────────────────────
-- GEO LOOKUP (lazy, per-worker singleton — see cfm_geo.lua)
--
-- This is one of the two PITFALL: access_by_lua_file fixes documented
-- at the top of this file. The geo state lives in cfm_geo.lua because
-- `mmdb.init` opens an FFI mmap that Lua's GC won't release — a
-- per-request init was the cause of the 13 GB GeoIP mmap leak observed
-- on virgo 2026-05-09. The require'd module's state survives across
-- requests via package.loaded so init runs exactly once per worker.
local native_ok, native = pcall(require, "cfm_native")
local deny_ok, client_deny = pcall(require, "cfm_client_deny")
-- Returns (country, resolved). `resolved` is true only when an mmdb lookup
-- completed (a real code or a definitive ""); false when geo is unavailable or
-- the lookup could not be performed. The module require failing is itself a
-- not-resolved case. See cfm_geo.country. The third value is the build of the
-- database that answered, for the comparison.
--
-- The module is loaded at the first lookup, not above: where cfm-edge's table
-- answers alone (`cfm edge geo alone on`) nothing asks, so neither it nor
-- libmaxminddb is ever loaded, and the edge runs the same with the file gone.
local function geo_country(ip_str)
  local ok, geo = pcall(require, "cfm_geo")
  if not ok or type(geo) ~= "table" or type(geo.country) ~= "function" then
    return "", false
  end
  local cc, resolved = geo.country(ip_str)
  return cc, resolved, geo.build and geo.build()
end

-- ─────────────────────────────────────────────────────────────────────────────
-- GEO CACHE  (shared-dict layer over the per-worker mmdb lookup)
-- ─────────────────────────────────────────────────────────────────────────────

-- geo_country() performs a MaxMind DB lookup on every call.  Cache the result
-- per source IP so repeated lookups for the same IP (across concurrent requests
-- and across the decision-cache window) are cheap.
--
-- The cache lives in its OWN shared dict (cfm_geocache), NOT cfm_decisions
-- (audit F25): geo writes one entry per source IP, so under a high-distinct-IP
-- flood they would dominate cfm_decisions and LRU-evict the 90s decision allows
-- AND the abuse counters that also live there (cfm_rules throttle buckets,
-- ua_emergency state, waf-push dedup) — silently weakening rate/abuse protection
-- during exactly the flood the decision cache exists to shed. Isolating geo
-- keeps that eviction pressure off the security state. TTL is aligned to the 90s
-- decision-allow window (was 5 min); geo is stable per-IP, so the extra lookups
-- are a cheap mmap FFI call. gsh:get returns nil for a missing key; "" is a valid
-- cached value meaning "no country found", so nil is the cache-miss sentinel.
--
-- Only a RESOLVED lookup is cached (F25 part 2): geo_country returns a second
-- value that is true only when an mmdb lookup completed (a real code, or ""
-- meaning definitively no country). A not-resolved result — geo down, DB caught
-- mid atomic-rename, or within the retry cooldown — still returns "" fail-open
-- but is NOT cached, so a transient hiccup can't pin an IP's country as "" for
-- the whole TTL; the next request retries (cfm_geo's cooldown bounds any storm).
-- If the dict is absent (a conf not yet reloaded to declare it) fall back to an
-- uncached lookup so geo still works.
--
-- Where cfm-edge's own table decides (`cfm edge geo native on`), it answers
-- before all of this and needs no cache; nil from it (no table, no such
-- cfm-edge) comes back here. Unless it answers alone: then the country is not
-- known at the edge, "" as from a failed lookup, and the daemon looks it up.
local function geo_country_cached(ip_str)
  if native_ok then
    local ok, cc, check = pcall(native.country, ip_str)
    if ok and cc then
      if check then -- one in 16 is looked up here too, and compared
        local lua_cc, resolved, build = geo_country(ip_str)
        pcall(native.geo_compare, ip_str, lua_cc or "", resolved, build)
      end
      return cc
    end
    local aok, alone = pcall(native.alone)
    if aok and alone then return "" end
  end
  local gsh = ngx.shared.cfm_geocache
  if not gsh or not ip_str or ip_str == "" or ip_str == "-" then
    return (geo_country(ip_str))
  end
  local k      = "geo|" .. ip_str
  local cached = gsh:get(k)
  if cached ~= nil then return cached end
  local cc, resolved, build = geo_country(ip_str)
  cc = cc or ""
  -- the native country next to it, counted (cfm_native.lua)
  if native_ok then pcall(native.geo_compare, ip_str, cc, resolved, build) end
  if resolved then
    gsh:set(k, cc, 90)   -- cache definitive answers only; aligned to the 90s decision-cache TTL
  end
  return cc
end

-- ─────────────────────────────────────────────────────────────────────────────
-- MAIN ENFORCEMENT
-- ─────────────────────────────────────────────────────────────────────────────

-- cfm_body_facts: the log phase tells "cfm.lua ran here" from a location
-- without it (nowaf_reason). One ngx.ctx field, set before any step can exit.
ngx.ctx.cfm_bf_ran = "web"

local ip      = real_ip()
local peer_ip = ngx.var.realip_remote_addr or ""
local cf_ip   = ngx.var.http_cf_connecting_ip or ""
local host    = ngx.var.host   or "-"
local uri     = ngx.var.uri    or "-"
local method  = ngx.req.get_method() or "-"
local scheme  = ngx.var.scheme or "http"

local function origin_pass_for(s_in)
  -- Instrumentation: total access-phase time (header read + all Lua above
  -- + this routing decision) in ms, logged as luams= in the cfm access-log
  -- format. Only stamped on origin-allow paths — challenge/block responses
  -- keep the "-" default. Reading an undeclared nginx var returns nil
  -- (writes would throw), so this degrades cleanly under an older conf
  -- that lacks `set $cfm_lua_ms`.
  if ngx.var.cfm_lua_ms ~= nil then
    ngx.var.cfm_lua_ms = string.format("%.1f", (ngx.now() - ngx.req.start_time()) * 1000)
  end
  -- Opt-in origin keepalive (detectors.conf [webdetector] ORIGIN_KEEPALIVE):
  -- route through the cfm_origin_* upstream blocks. This routes by CLIENT
  -- scheme (below): HTTP goes to cfm_origin_http:80, which cfm_origin_ka.lua
  -- POOLS (reused TCP to Apache). HTTPS goes to cfm_origin_https:443, which is
  -- deliberately NOT pooled — a fresh TCP + TLS/SNI connection per request, to
  -- avoid cross-vhost 443 reuse (Apache 421). So only the HTTP origin hop saves
  -- a connection here; 443 keeps its per-request handshake by design. See
  -- cfm_origin_ka.lua for the full SNI-safety rules (native keepalive off,
  -- Lua pool off on 443, TLS session reuse off).
  --
  -- $cfm_origin_ka_conf is a sentinel set ONLY by proxy confs that declare
  -- the cfm_origin_* upstream blocks. The knob travels the fast channel
  -- (bridge-config file, ~10s) but the upstreams travel the slow one (live
  -- proxy conf + reload); without this guard, arming the knob against an
  -- older live conf would proxy_pass to a nonexistent upstream and 502
  -- every allowed request. With the guard it degrades to direct proxying.
  if CFG.origin_keepalive and ngx.var.cfm_origin_ka_conf == "1" then
    return (s_in == "https") and "https://cfm_origin_https" or "http://cfm_origin_http"
  end
  -- An IPv6 destination goes in brackets: nginx parses "https://2001:db8::1:443"
  -- as host "2001" with an invalid port and fails the request ("invalid port
  -- in upstream"). IPv4 is byte-for-byte unchanged.
  local dst = ngx.var.server_addr or "127.0.0.1"
  if dst:find(":", 1, true) then dst = "[" .. dst .. "]" end
  return (s_in == "https" and "https://" or "http://") .. dst ..
         (s_in == "https" and ":443" or ":80")
end

-- ── Pre-step: drop the challenge server's CDN cache-bust (cfm_nc) ───────────
-- A visitor holding a valid clearance whom a CDN bounced back to the challenge
-- (a cached challenge page or redirect, challenge_cdn_cache.go) is sent to
-- next once more with ?cfm_nc=<random>, a URL the CDN has never cached. The
-- parameter is for the CDN only: the origin must get the URL the visitor asked
-- for, or an app that signs its URLs (Laravel's signed routes: email
-- verification, password reset, unsubscribe; payment callbacks with an HMAC
-- over the query) rejects the extra parameter as a bad signature. So it is
-- removed here, before anything reads the query, and every other byte of the
-- query is kept as sent (order, encoding, empty pairs; cdnBustNext keeps them
-- too, so the origin gets the original query back). Keyed exactly like
-- cdnBustNext: a raw `cfm_nc=` key, case-sensitive. ngx.var.arg_cfm_nc is the
-- cheap presence gate (nil when no `cfm_nc=` pair; a bare `cfm_nc` without `=`
-- never opens it and is kept), so the common request pays one arg lookup;
-- set_uri_args runs only when a pair was actually dropped. It runs again after
-- the POST resume, whose replay restores the stored query (taken from
-- $request_uri, so it can carry cfm_nc).
-- ONLY FOR A PLAIN PATH: a changed query makes nginx rebuild the upstream URI
-- from the DECODED path (r->uri), which it re-escapes only partly — %3C would
-- reach the origin as a literal '<', %2F as '/', and dot segments and '//'
-- resolved. Anyone can append ?cfm_nc=x, so that would be an on-demand switch
-- from the client's bytes to decoded ones (an app echoing REQUEST_URI). The
-- strip therefore runs only when the raw path in $request_uri equals ngx.var.uri
-- byte for byte (no '%', no '//', no dot segment): then the rebuilt URI is the
-- one the client sent. A percent-encoded path keeps its cfm_nc, as before this
-- step — except on an applied POST resume, whose set_uri already holds the raw
-- stored path (the equality then passes) and has already made nginx rebuild
-- the upstream URI, so dropping the pair there changes only the query.
-- $request_uri itself is never changed (the logs, the challenge redirect's
-- next and the Site Cache keys keep cfm_nc: a busted URL is one extra,
-- never-hit cache entry).
local function strip_cdn_bust_arg()
  if ngx.var.arg_cfm_nc == nil then return false end
  local args = ngx.var.args
  if not args or args == "" then return false end
  local raw = ngx.var.request_uri or ""
  local q = raw:find("?", 1, true)
  if (q and raw:sub(1, q - 1) or raw) ~= ngx.var.uri then return false end
  local kept, removed, pos, n = {}, false, 1, #args
  while true do
    local amp = args:find("&", pos, true)
    local seg = args:sub(pos, (amp or (n + 1)) - 1)
    if seg:match("^[^=]*") == "cfm_nc" then
      removed = true
    else
      kept[#kept + 1] = seg
    end
    if not amp then break end
    pos = amp + 1
  end
  if not removed then return false end
  if #kept == 0 then
    ngx.req.set_uri_args({})
  else
    ngx.req.set_uri_args(table.concat(kept, "&"))
  end
  return true
end
-- pcall: a failure here must never end the access phase (fail-open would then
-- skip every step below); the request just keeps its cfm_nc.
pcall(strip_cdn_bust_arg)

-- ── Step 0: Static IP/CIDR bypass ───────────────────────────────────────────
-- challenge_waf_bypass.conf: "1" = a crawler, "2" = a CDN fetching for a
-- site's visitors (QUIC.cloud). A vhost in LOCKDOWN (a manual vhost challenge
-- armed with lockdown; internal/webdetector/vhost_lockdown.go) withdraws the
-- crawler bypass, so a "1" client there goes on through the steps below and
-- meets the vhost challenge; a "2" client keeps its bypass. A held client
-- skips the inline WAF (Step 2), as its bypass always did: a crawler fed bait
-- by a site (a sitemap link carrying SQLi) would otherwise trip an armed rule,
-- and waf_security, which has no good-bot exemption, would nft-ban Googlebot
-- for the whole node, outliving the lockdown. The challenge is all it meets.
-- A crawler ("1") on a micro-armed vhost is served from the micro-cache (the
-- crawler keyspace, see micro_cache_target), so a crawl storm costs the origin
-- one fetch per page per TTL instead of every request. This is the second
-- micro entry, besides Step 4, and safe here because nothing below applies to
-- a bypassed client: the bypass already sends it to the origin unchecked, and
-- the entries it reads were stored by crawler requests only. A held crawler
-- keeps the crawler keyspace when it reaches Step 4. A CDN ("2") fetches for
-- a site's visitors and is never micro-cached here.
local lockdown_held = false
do
  local bp = ngx.var.cfm_bypass_ip
  if bp == "1" or bp == "2" then
    local held = false
    if bp == "1" then
      ngx.ctx.cfm_micro_class = "crawler"
      if lockdown_ok and lockdown then
        local ok, act = pcall(lockdown.active, host)
        held = ok and act == true
      end
    end
    lockdown_held = held
    if not held then
      ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
      if bp == "2" then micro_skip("cdn") return end
      local crawler_target = micro_cache_target()
      if crawler_target then return ngx.exec(crawler_target) end
      return
    end
  end
end

-- ── Step 0e: Edge ban (a banned client behind a trusted proxy) ──────────────
-- An nft ban never reaches a client that comes through Cloudflare: on the
-- wire it is Cloudflare's address. The daemon's web-related and manual bans
-- (internal/edgeban) are therefore enforced here too, for proxied requests
-- only (a direct client is nft's), from a copy cfm_edgeban.lua keeps current
-- every ~5 s. It runs before every bypass below but the static IP/CIDR one
-- above: the panel proxy hostnames (0d), /.well-known/ (0a1), a clearance
-- cookie (2b) and a cached clean allow (Step 3, up to 90 s) must not let a
-- banned client through, as nft would not for a direct one. In
-- EDGE_BAN_MODE=log it only counts and logs (enforce, 403, is the default). Never
-- raises (step pcalls itself) and fails open: a missing module or list
-- answers "not banned".
do
  local ok, eb = pcall(require, "cfm_edgeban")
  if ok and type(eb) == "table" and eb.step and eb.step(ip, decision, cjson.decode) == "block" then
    ngx.header["X-CFM-Action"] = "block"
    ngx.header["X-CFM-Edge-Ban"] = "1"
    ngx.var.cfm_upstream = "cfm_block"; ngx.var.cfm_pass = ""
    return exit_refused(CFG.block_code)
  end
end

-- ── Step 0: cPanel / webmail targeted bypass ──────────────────────────────────
do
  local function panel_challenge_policy_active(h)
    local mode = lower(ngx.var.cfm_panel_challenge_mode or "")
    if mode == "forced" then return true end

    -- If nginx maps host policy state into one of these vars, honor it.
    local host_policy = lower(
      ngx.var.cfm_panel_challenge_host
      or ngx.var.cfm_panel_challenge_policy
      or ngx.var.cfm_challenge_vhost
      or ""
    )
    if host_policy == "1" or host_policy == "on" or host_policy == "true"
       or host_policy == "active" or host_policy == "forced" or host_policy == "challenge" then
      return true
    end

    local mode_by_host = lower(ngx.var.cfm_panel_challenge_host_mode or "")
    if mode_by_host == "forced" or mode_by_host == "challenge" or mode_by_host == "active" then
      return true
    end

    return false
  end

  local h = lower(host); local u = lower(uri)
  local pfx = h:match("^([^%.]+)%.")

  -- Shared canonical list (cfm_panel_hosts.lua); inline fallback for deploy lag.
  local is_panel_host
  if panel_hosts then
    is_panel_host = panel_hosts.is_panel_prefix(pfx)
  else
    is_panel_host = (pfx == "cpanel" or pfx == "webmail" or pfx == "whm" or pfx == "mail")
  end
  local is_panel_uri  = (u:sub(1, 7) == "/cpanel") or (u:sub(1, 8) == "/webmail") or (u:sub(1, 4) == "/whm")
  local panel_like_req = is_panel_host or is_panel_uri

  -- Keep Step 0 bypass only for explicit trusted/internal controls.
  local explicit_trusted_bypass = (ngx.var.cfm_panel_trusted_bypass == "1") or (ngx.var.cfm_bypass_panel == "1")

  if panel_like_req and explicit_trusted_bypass and not panel_challenge_policy_active(h) then
    ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
    return
  end
end

-- ── Step 0a: Local-origin hard bypass ────────────────────────────────────────
do
  local p = peer_ip; local has_cf = cf_ip ~= ""; local srv = ngx.var.server_addr or ""
  if is_self_origin(ip) then
    ngx.header["X-CFM-Bypass"] = "self_ip"
    log_route(ngx.INFO, "bypass=self_ip ip=" .. tostring(ip) .. " peer=" .. tostring(peer_ip) .. " host=" .. host)
    ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
    micro_skip("self-ip")
    return
  end
  if not has_cf and p ~= "" then
    p = normalize_ip(p)
    local b2 = tonumber(p:match("^172%.(%d+)%."))
    if (p == normalize_ip(srv))
       or (p:sub(1, 8) == "192.168.") or (p:sub(1, 3) == "10.")
       or (b2 and b2 >= 16 and b2 <= 31) then
      ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
      return
    end
  end
  if has_cf and srv ~= "" and normalize_ip(ip) == normalize_ip(srv) then
    ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
    return
  end
end

-- ── Step 0a1: /.well-known/ carve-out (ACME + CA HTTP DCV + RFC 8615) ─────────
-- /.well-known/ is the IETF-reserved namespace (RFC 8615) for site-wide
-- validation and metadata. The load-bearing case is domain-control validation,
-- fetched by the CA over plain HTTP and which MUST reach the origin
-- (Apache/cPanel serves the file from the docroot):
--   - Let's Encrypt / AutoSSL HTTP-01:  /.well-known/acme-challenge/<token>
--   - commercial CAs (Sectigo/DigiCert) HTTP DCV: /.well-known/pki-validation/<file>
-- If a forced/auto vhost challenge — e.g.
--   detectors.conf: CHALLENGE_VHOST = cpanel.*, whm.*, webmail.*
-- — or any per-IP challenge intercepts these, the CA receives the CFM
-- interstitial HTML instead of the token and validation fails with
--   403 urn:ietf:params:acme:error:unauthorized
-- on exactly the cpanel./webmail./whm. service subdomains.
--
-- Plain fetches anywhere under the prefix are exempted (not just
-- acme-challenge): pki-validation, security.txt, mta-sts,
-- apple-app-site-association, etc.; a standardized static/metadata namespace.
-- An exempted request skips the WAF rule engine too, not only the challenge.
--
-- Only a plain fetch is exempted (since 2026-10-09, well_known_plain): GET /
-- HEAD, no query string, no script extension in the path, plus CalDAV /
-- CardDAV discovery. That is every validator and metadata fetch above. A
-- front-controller app (WordPress routes any missing path to index.php) was
-- otherwise reachable whole under `/.well-known/x?rest_route=…` or a POST,
-- with no WAF, no IP block and no challenge; a shell dropped in
-- `.well-known/` (a common spot) was too, when commanded through its query or
-- a POST. Those now take the normal pipeline. `/.well-known/webfinger?…`
-- does as well, so it can be challenged while its vhost is. Residual: a shell
-- under the prefix commanded by a header, a cookie or a request body on a
-- plain GET, or run by a handler the list does not name (an `.htaccess`
-- AddHandler for `.txt`); a path-only payload reaching a plugin that logs
-- the path (the path is still a plain file name); a Tomcat-style
-- `x.jsp;jsessionid=` (irrelevant on Apache).
-- The panel ports (cfm_panel.lua) still exempt the whole prefix: cpsrvd is
-- not a front controller. The log-driven engine mirrors this test
-- (isWellKnownChallengeExempt).
do
  if lower(uri):find("/.well-known/", 1, true) == 1
     and well_known_plain(method, uri, ngx.var.args, ngx.var.request_uri) then
    ngx.header["X-CFM-Bypass"] = "well-known"
    log_route(ngx.INFO, "bypass=well-known host=" .. host .. " uri=" .. uri)
    ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
    return
  end
end

-- ── Step 0b: Box-wide UA emergency rules ─────────────────────────────────────
-- Operators install these via the bot-top control surface. Matches happen
-- on the normalized User-Agent only (one bucket per UA across all vhosts).
-- Empty UA / unknown UA → falls through to the normal pipeline.
--
-- Only "throttle" and "block" are supported. An "allow" action keyed on
-- the UA string would be a trivially spoofable WAF bypass.
if ua_emerg_ok and ua_emerg then
  local emerg = ua_emerg.check(ngx.var.http_user_agent)
  if emerg then
    if emerg.action == "block" then
      log_route(ngx.WARN, "ua_emerg=block ua=" .. tostring(emerg.ua) ..
        " ip=" .. tostring(ip) .. " host=" .. host)
      return ngx.exit(444)
    elseif emerg.action == "throttle" then
      local hit, retry = ua_emerg.throttle(emerg.ua)
      if hit then
        ngx.header["X-CFM-UA-Emergency"] = "throttle"
        ngx.header["Retry-After"] = tostring(math.max(1, math.floor(retry + 0.5)))
        log_route(ngx.WARN, "ua_emerg=throttle ua=" .. tostring(emerg.ua) ..
          " retry=" .. tostring(retry) .. " ip=" .. tostring(ip))
        return exit_refused(429)
      end
    end
  end
end


-- ─────────────────────────────────────────────────────────────────────────────
-- [R2] pcall wrapper: Steps 1–4 wrapped so any error defaults to Apache.
-- ─────────────────────────────────────────────────────────────────────────────
local function cfm_enforce()

-- ── Step 0c: Fleet-armed fingerprint policy (Phase C, docs/challenge.md, E3) ─
-- The operator arms a per-fingerprint action in cfm-web; the daemon pulls the
-- list and answers /nginx/fppolicy lookups; cfm_fppolicy caches per distinct
-- fingerprint so the hot path pays one shdict get. Runs BEFORE clearance on
-- purpose: `deny` must bite a client that SOLVED the challenge (the farm
-- does), and the fingerprint rides every request's handshake. challenge /
-- challenge_v2 are a FLOOR only — recorded here, honoured at Step 3 for
-- uncleared clients (valid clearance still passes at Step 2b: the floor is
-- satisfied by solving; v2 behaves as v1 until the Rung-1 engine ships).
-- pcall-guarded + fail-open: any failure means no fingerprint action.
-- CFG.fp_policy (bridge-published FP_POLICY, 10s TTL) gates the whole step:
-- off = zero per-request cost here, not merely empty answers.
local fp_action = ""
if CFG.fp_policy then
  local ok_fp, act, fpid = pcall(function()
    -- Stashed in ngx.ctx so the WAF push (Step 2) reuses the tuple instead of
    -- rebuilding it from the ssl_* vars.
    local raw = require("cfm_tlsfp").value()
    ngx.ctx.cfm_tlsfp_raw = raw or false
    if not raw then return "", nil end
    return require("cfm_fppolicy").lookup({
      raw = raw,
      -- Dedicated dict (churn isolation — see cfm_fppolicy.lua); fall back to
      -- the decisions dict only on upgrade lag before the proxy reloads the
      -- conf that declares it.
      sh  = ngx.shared.cfm_fppolicy or SH,
      rpc = function(path)
        return decision:rpc("fppolicy", "GET", path, nil, { ip = ip, host = host })
      end,
    })
  end)
  if ok_fp and type(act) == "string" and act ~= "" then
    fp_action = act
    if fp_action == "deny" then
      ngx.header["X-CFM-Action"] = "fp_deny"
      ngx.var.cfm_upstream = "cfm_block"; ngx.var.cfm_pass = ""
      log_route(ngx.WARN, "fp_deny ip=" .. ip .. " host=" .. host ..
        " fpid=" .. tostring(fpid or "-"))
      return exit_refused(CFG.block_code)
    end
  end
end

-- ── POST resume ──────────────────────────────────────────────────────────────
try_apply_post_resume(ip, host)
if ngx.ctx.cfm_resumed_post then
  pcall(strip_cdn_bust_arg) -- the replay's stored query (see the pre-step)
end
method = ngx.req.get_method() or method
uri    = ngx.var.uri          or uri

-- ── Step 0d: cPanel proxy-subdomain API passthrough (panel-port parity) ─────
-- cpanel.X / whm.X / webmail.X on 80/443 are Apache proxy subdomains in front
-- of cpsrvd, the same panel the 2083/2087/2096 listeners front. Those
-- listeners pass cPanel's API / SSO / transfer endpoints straight through
-- (cfm_panel.lua step 1: no challenge, no WAF), because cpsrvd authenticates
-- every one of them itself (/cpsess<N>/ token bound to the session cookie, API
-- token, SSO assertion). Here the same request used to meet the full web WAF
-- and the vhost challenge. On orion (2026-09-28) the File Manager editor's
-- save (POST /cpsess<N>/json-api/cpanel, a PHP source file as the body) and
-- its upload (/cpsess<N>/execute/Fileman/upload_files) got 403 from rules
-- 404/402/401 and a challenge 303, which the editor reports as "Your login
-- session has expired". This passes them through with the panel ports' own
-- matcher module (cfm_panel_hosts).
--
-- Three gates, all required:
--   * is_proxy_panel_host: cpanel./whm./webmail. only (not mail./webdisk.),
--     on a name of at least three labels (a two-label `webmail.gr` can only
--     be a tenant's own domain);
--   * is_session_api(uri): only the /cpsess<N>/{json-api,execute,xml-api,
--     login,websocket}/ subset of the ports' is_panel_api_or_sso list, which
--     is all of cPanel's own UI traffic. The rest of that list (/api/,
--     /session, /execute/, /json-api/ …) are ordinary app route names: if a
--     Host ever did not really reach cpsrvd, they would hand a docroot app's
--     routes to it without the WAF. Token API clients use :2083/:2087;
--   * proxy_hosts_reach_panel: cPanel with proxysubdomains=1 AND
--     proxysubdomainsoverride=0. Only then does EVERY such Host reach cpsrvd
--     (catch-all proxy vhost, and no tenant can own a real `webmail.x`
--     subdomain). Anywhere else (DirectAdmin, proxy subdomains off, override
--     on, the cPanel default) a `Host: cpanel.x` can land on a docroot or the
--     default vhost, and this step would be a WAF bypass into that site.
-- Placement: AFTER Step 0b (UA emergency block/throttle) and Step 0c
-- (fingerprint `deny`), so explicit operator-armed denies still bite; a
-- challenge-tier fingerprint is observe-only here, as on the panel ports
-- (step 2f) — an XHR cannot solve a challenge. AFTER the POST resume, so a
-- resumed save on an API path is replayed with its body, not passed through
-- as the bodyless GET carrier.
-- Skipped for these paths, as on the panel ports: the WAF, clearance, and
-- Step 3, i.e. traffic rules (block/throttle/challenge) and the daemon's
-- per-IP L7 decision. Kernel (nft) blocks, including autoblock, still apply
-- to a DIRECT client only: one behind a trusted proxy (Cloudflare) reaches
-- here from the proxy's address, so an nft ban does not stop it on this path.
-- Residual: a domain whose own vhost carries a wildcard alias (*.example.com)
-- ahead of cPanel's proxy vhost would send cpanel.example.com to its docroot.
-- The module missing (upgrade lag) → no passthrough (the old behaviour).
if panel_hosts and panel_hosts.is_session_api and panel_hosts.is_proxy_panel_host
   and panel_hosts.proxy_hosts_reach_panel
   and panel_hosts.is_proxy_panel_host(host) and panel_hosts.is_session_api(uri)
   and panel_hosts.proxy_hosts_reach_panel(nil, SH) then
  ngx.header["X-CFM-Bypass"] = "panel-api"
  log_route(ngx.INFO, "bypass=panel-api host=" .. host .. " uri=" .. uri)
  ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
  return
end

-- ── Step 1: Validate clearance (do NOT allow yet — WAF runs first) ──────────
-- cfm_clearance proves the client passed the challenge gate. It does not
-- prove the payload is safe, so the allow-to-origin is deferred until after
-- WAF inspection in Step 2. The validation result is captured in
-- `clearance_allow`, which the post-clearance WAF challenge converter (Step 2)
-- and the Step 2b clearance fast-path read.
local clearance_scope = "web"
local clearance_cookie = ngx.var.cookie_cfm_clearance
local clearance_ok, clearance_status = validate_clearance_token(clearance_cookie, ip, host, clearance_scope)
-- A malpath challenge revokes the IP's clearance (cfm_clearance.lua "Clearance
-- revocation"): its cookie is not honoured while the daemon lists the IP, so
-- the request takes the decision path (Step 3) and gets that challenge. Only a
-- cleared request reads the list, and only one starts its poll. A module
-- without these functions (upgrade lag) revokes nothing.
if clearance_ok and SH and clearance_validator.revoked then
  clearance_validator.revoke_tick("cfm_decisions", decision, cjson.decode)
  if clearance_validator.revoked(SH, ip) then
    clearance_ok, clearance_status = false, "revoked"
    if not SH:get("clrrv_log|" .. ip) then
      SH:set("clrrv_log|" .. ip, 1, 60)
      log_ev(ngx.WARN, "[cfm] clearance_revoked ip=", ip, " host=", host, " uri=", uri)
    end
  end
end
if CFG.debug_headers then ngx.header["X-CFM-Clearance"] = clearance_status end
-- A resumed POST (challenge replay) holding valid clearance is treated EXACTLY
-- like any cleared client: the WAF still runs unconditionally in Step 2 (a solved
-- challenge never authorises an exploit — a block-tier hit blocks, and
-- post_clearance_action risk-downgrades a challenge-tier hit: high-risk → block,
-- low-risk → logonly), then a clean request takes the Step 2b clearance fast-path
-- so the stashed save lands at origin. Keying on clearance_ok (NOT the former
-- `and not ngx.ctx.cfm_resumed_post`) is the fix: that exclusion pushed a cleared
-- replay past Step 2b into the Step 3 block_replayed guard and 403'd the save. The
-- block_replayed guards (Step 2 challenge branch + Step 3) now fire only for an
-- UNCLEARED replay — the loop they exist to stop.
local clearance_allow = clearance_ok

-- Burn-in (Step 2): the strongest of the body's own hits is the one recorded.
local BURNIN_SEV = { logonly = 1, challenge = 2, challenge_v2 = 3, block = 4 }
-- Body rules whose block is enforced in burn-in too (it matters only where
-- buffered bodies are switched back to burn-in; Step 2). 10021 (CVE-2026-109618,
-- the PHP multipart OOM shapes) and 10024 (CVE-2026-109619, the session
-- upload progress field PHP2Shell sends) are new to every body, and their
-- exploit is exactly a large or chunked body on `location /` (POST / to
-- WordPress's index.php), which the burn-in would otherwise turn into a
-- logonly hit: on 2026-10-21 PHP2Shell's POST / passed this edge.
-- 10027 / 10028 (CVE-2026-48356, Magento PolyShell) gate themselves on a
-- Magento cart-save request, and their exploit can arrive as a SOAP body the
-- edge reads in burn-in (waf_should_read_body_or_soap).
-- 10030 (Drupal render-array callback keys, Drupalgeddon2) is keyed on a
-- field name or JSON key Drupal alone builds, and its POST /user/register
-- can come chunked or large (not on the POST allowlist), so in burn-in.
-- 10034 (CVE-2026-125812, the WP Rocket beacon) can come on a renamed ajax
-- path off the read list, chunked or large. 10031 / 10033 (CVE-2026-129289,
-- a FastCGI request smuggled behind a multipart body PHP stops reading) are
-- body shapes like 10021's, so a chunked or > 1 MB POST / carries them too.
-- 10039 / 10040 (CVE-2025-54236, Magento SessionReaper) block a `sess_`
-- file upload (10039 SESSION_FILE / OVERSIZE on the address file upload,
-- 10040 OTHER_ROUTE, ban held, run early in the second pass like 10028);
-- off the read list, a chunked or large upload is in burn-in (a renamed
-- route, `?wc-ajax=` on a clean URL); 10041 (10039's SESSION_OBJECT /
-- SESSION_CONFIG, ban held) is the stage-2 cart call, a SOAP body or a large
-- REST one.
-- 10011 (wp2shell, CVE-2026-63030 / -60137) is gated on WordPress's REST batch
-- route, and its exploit came as a 2.7-3.1 MB POST /?rest_route=/batch/v1
-- (antalaktica.gr, 2026-11-15): past waf_body_read_max_cl on `location /`,
-- read only in burn-in. Its block tags (DESYNC, SQLI) and 10042 (its
-- OVERSIZE without a login, ban held) are enforced there too.
-- 10043 (vBulletin runMaths, CVE-2026-61511) is a POST to index.php, which
-- can come chunked.
-- 10044 (Tatsu font upload, CVE-2021-25094) is an admin-ajax.php upload; a
-- chunked or large one is in burn-in.
-- check() runs the held ones (10028, 10040, 10041, 10042, 10034, 10043, 10044,
-- 10031 / 10033) early in the burn-in second pass only.
local BURNIN_ENFORCE_IDS = { ["10011"] = true, ["10021"] = true, ["10024"] = true, ["10027"] = true, ["10028"] = true,
                             ["10030"] = true, ["10031"] = true, ["10033"] = true, ["10034"] = true,
                             ["10039"] = true, ["10040"] = true, ["10041"] = true, ["10042"] = true, ["10043"] = true,
                             ["10044"] = true }

-- Set by a logonly WAF hit, which records and pushes it, then goes on through
-- Steps 2b-4 like a clean request (it used to route to the origin there and
-- then, so an IP block, a vhost challenge, a traffic rule, a throttle and the
-- fingerprint floor never ran for it), and by a WAF that raised under
-- fail_open. The value ("logonly" / "logonly_pc" / "waf_error") is the
-- X-CFM-Action reported when the request ends allowed.
local waf_allow_action

-- ── Step 2: Inline WAF ───────────────────────────────────────────────────────
-- Runs even when clearance is valid: a solved challenge does not authorise
-- exploit payloads, and a logonly hit must not silently let a webshell
-- upload through just because the client is browser-capable.
-- A crawler a vhost lockdown held at Step 0 skips it (see there).
local waf_runs = not lockdown_held and waf_ok and waf and waf.enabled and waf.enabled()
if not waf_runs and not lockdown_held then
  -- The WAF is off on this node or did not load: cfm_body_facts counts the
  -- body as wafoff, not as an exemption step (nowaf_exempt). A request
  -- without a body costs nothing here (the log phase skips it as well).
  local m = lower(method or "")
  if ngx.var.http_content_length ~= nil or m == "post" or m == "put" or m == "patch" then
    note_body("wafoff")
    if bf_ok then pcall(bf.after_check, ngx.ctx.cfm_bf, nil, host, uri, method, ngx.var.server_port) end
  end
end
if waf_runs then
  local skip_all, skip_rule_ids, waf_critical_only = waf_skip_for(host, uri, {
    country = function() return geo_country_cached(ip) end,
    -- only where cfm-edge's own table decides: there is no other here
    asn = function()
      local ok, asn = pcall(function() return native.asn(ip) end)
      return ok and asn or nil
    end,
  })
  if skip_all then
    if CFG.debug_headers then ngx.header["X-CFM-WAF-Excluded"] = "1" end
    note_body("wafoff")
    if bf_ok then pcall(bf.after_check, ngx.ctx.cfm_bf, nil, host, uri, method, ngx.var.server_port) end
  else
    if CFG.debug_headers and waf_critical_only then ngx.header["X-CFM-WAF-Critical-Only"] = "1" end
    if CFG.debug_headers and skip_rule_ids then
      -- Visibility for operators tuning per-vhost rule exclusions. Sorted
      -- output makes the header diffable across requests.
      local ids = {}
      for id in pairs(skip_rule_ids) do ids[#ids+1] = id end
      table.sort(ids)
      ngx.header["X-CFM-WAF-Skip-Rules"] = table.concat(ids, ",")
    end
    local req_headers, too_many_headers, refuse_headers
    if wutil_ok and wutil.waf_request_headers then
      req_headers, too_many_headers, refuse_headers = wutil.waf_request_headers()
    else
      req_headers = ngx.req.get_headers()
    end
    if too_many_headers then
      -- More header lines than the WAF reads (cfm_waf_util; max_header_lines /
      -- max_header_lines_mode in cfm_waf_config.lua). Logged (one line per IP a
      -- minute, through log_ev: host/uri are client-controlled, F39), and
      -- refused only under max_header_lines_mode = "block".
      if not SH or SH:add("hdrlines|" .. tostring(ip), 1, 60) then
        log_ev(ngx.WARN, "[cfm] header_lines=over_max action=", refuse_headers and "block" or "logonly",
               " ip=", ip, " host=", host, " uri=", uri)
      end
      if refuse_headers then return exit_refused(431) end
    end
    local req_body    = get_req_body_for_waf(uri, method, CFG.waf_body_max_len)
    -- cfm-edge's body facts ($cfm_body_facts, ngx_cfm): complete once the body
    -- is read, since the module finishes the line at the body's last buffer.
    -- nil = not reported (an edge without ngx_cfm, cfm_body off, no body read):
    -- rules 418 / 419 / 420 then stand down. pcall: an edge without the variable.
    local body_facts
    if req_body ~= "" and waf.parse_body_facts then
      local okf, line = pcall(function() return ngx.var.cfm_body_facts end)
      if okf and line then
        local okp, f = pcall(waf.parse_body_facts, line)
        if okp then body_facts = f end
      end
    end
    local self_origin = is_self_origin(ip)
    -- A body read only because the location buffers it (chunked, or over
    -- waf_body_read_max_cl, on `location /`) decides like any other since
    -- 2026-12-22. Switched off (body_buffered_enforce = false in
    -- cfm_waf_config.lua, or cfm_cfg waf_body_buffered_enforce), it is in
    -- burn-in: the request is decided without it, and its own hits are
    -- checked after, pushed and logged as logonly (BURNIN_ENFORCE_IDS block).
    local buffered_enforced = CFG.waf_body_buffered_enforce
                              and not (waf.body_buffered_enforced and not waf.body_buffered_enforced())
    local body_burnin = ngx.ctx.cfm_body_burnin and not buffered_enforced
                        and req_body ~= ""
    local waf_ctx = {
      uri = uri, args = ngx.var.args or "", method = method,
      raw_uri = ngx.var.request_uri,
      host = host, ip = ip, cookie = ngx.var.http_cookie or "",
      peer = peer_ip, cf_ip = cf_ip, shdict = SH,
      headers = req_headers, body = body_burnin and "" or req_body, self_origin = self_origin,
      body_facts = body_facts,
      -- The body is held back for the second (burn-in) pass below: a rule
      -- that reads an empty body as "not read" must not decide on it here.
      body_deferred = body_burnin or nil,
      skip_rule_ids = skip_rule_ids,
      critical_only = waf_critical_only or nil,
      -- Rule 10022 (CVE-2026-109618): the request declared no body length
      -- (chunked, or HTTP/2-3 without the header) and nginx will stream it to
      -- the origin without one. A body read in full first goes upstream with
      -- a real Content-Length, even on a proxy_request_buffering=off
      -- location: read here (get_req_body_for_waf, so nearly every .php /
      -- admin POST), or buffered by `location /`, or a replayed challenged
      -- POST rebuilt from a stored body. What is left is a body the edge
      -- never read: a failed read (HTTP/3 without a length) or a streaming
      -- path off the body allowlist (/sysadmin/).
      -- An edge conf older than $cfm_body_buffered (2026-10-09) cannot say
      -- whether the location buffers, so the rule stays off there.
      no_body_length = (ngx.var.http_content_length == nil)
                       and not ngx.ctx.cfm_body_read
                       and ngx.var.cfm_body_buffered ~= nil
                       and ngx.var.cfm_body_buffered ~= "1"
                       and not ngx.ctx.cfm_resumed_post,
    }
    -- A rule that raised used to take the whole request into the
    -- request_failure handler, which under fail_open skipped every step after
    -- the WAF as well (IP block, challenges, traffic rules). Under fail_open
    -- the request now goes on without the WAF; under fail_closed the check
    -- runs unwrapped, so a raise still reaches that handler (500), as before.
    local waf_ran, hit, reason, ttl, waf_action, waf_hits, waf_rule_id
    -- check() time for the body coverage measurement (both passes, below).
    -- A cut body's check is also timed per detector function (bf.prof_begin
    -- swaps in timed wrappers until bf.prof_end; log-only, cfm_body_facts).
    -- Off with body_prof = false in cfm_waf_config.lua (waf.body_prof_enabled).
    local bf_prof
    if bf_ok and bf.prof_begin and not (waf.body_prof_enabled and not waf.body_prof_enabled()) then
      local okp, p = pcall(bf.prof_begin, ngx.ctx.cfm_bf)
      if okp then bf_prof = p end
    end
    local waf_t0 = bf_ok and bf.now_us and bf.now_us()
    if CFG.fail_open then
      waf_ran, hit, reason, ttl, waf_action, waf_hits, waf_rule_id = xpcall(waf.check, debug.traceback, waf_ctx)
    else
      waf_ran = true
      hit, reason, ttl, waf_action, waf_hits, waf_rule_id = waf.check(waf_ctx)
    end
    local waf_us = waf_t0 and bf.now_us()
    if waf_us then waf_us = waf_us - waf_t0 end
    -- Paused between the passes: the burn-in pass below resumes it.
    if bf_prof then pcall(bf.prof_pause, true) end
    if not waf_ran then
      -- `hit` is the error with the rule's stack (debug.traceback). Logged
      -- per request, as request_failure was.
      log_ev(ngx.ERR, "[cfm] waf_error request_id=", ngx.var.request_id or "-", " ip=", ip,
             " host=", host, " uri=", uri, " err=", tostring(hit))
      waf_allow_action = "waf_error"
      ngx.ctx.cfm_no_micro = true  -- uninspected: never micro-cached
      hit = false
    else
      -- Hit-rate denominator: every WAF inspection counts, regardless of
      -- whether a rule fired (one that raised inspected nothing).
      -- maybe_flush_waf_insp piggybacks on the request to push the snapshot
      -- to Go without needing an init_worker timer.
      waf_insp_incr(host)
      if body_burnin and (not hit or waf_action ~= "block") then
        -- The body's own hits: shdict nil, so the burst counters the check
        -- above already moved are not counted twice (those rules need it,
        -- and they decided above). With no hit above, a body hit becomes the
        -- (logonly) hit; after a logonly or challenge one it is only logged.
        -- A BURNIN_ENFORCE_IDS block is the exception: it is enforced, over a
        -- challenge too (which a cleared client would otherwise turn into
        -- logonly below and pass upstream with the body).
        waf_ctx.body, waf_ctx.shdict, waf_ctx.body_deferred = req_body, nil, nil
        -- check() orders the held 10028, 10034 and 10031 / 10033 early in
        -- this pass only (it ends at the first block, and only
        -- BURNIN_ENFORCE_IDS blocks are enforced).
        waf_ctx.burnin_pass = true
        if bf_prof then pcall(bf.prof_pause, false) end
        local b_t0 = waf_us and bf.now_us()
        local b_ok, b_hit, b_reason, b_ttl, b_action, b_hits, b_rule = pcall(waf.check, waf_ctx)
        local b_t1 = b_t0 and bf.now_us()
        if bf_prof then pcall(bf.prof_pause, true) end
        if b_t1 then waf_us = waf_us + (b_t1 - b_t0) end
        if not b_ok then
          if not SH or SH:add("bodyburnin|" .. tostring(ip), 1, 60) then
            log_ev(ngx.ERR, "[cfm] waf_body_burnin error ip=", ip, " host=", host, " uri=", uri,
                   " err=", tostring(b_hit))
          end
        elseif b_hit then
          -- Only the body's own hits: a rule the body-free check above also
          -- produced (a logonly URI / header rule) fires again here and is
          -- not the body's. The strongest of the rest is the burn-in record.
          local seen, best = {}, nil
          for _, h in ipairs(waf_hits or {}) do seen[tostring(h.waf_rule_id)] = true end
          for _, h in ipairs(b_hits or {}) do
            if not seen[tostring(h.waf_rule_id)]
               and (not best or (BURNIN_SEV[h.action] or 0) > (BURNIN_SEV[best.action] or 0)) then
              best = h
            end
          end
          if best then
            if not SH or SH:add("bodyburnin|" .. tostring(ip), 1, 60) then
              log_ev(ngx.WARN, "[cfm] waf_body_burnin would=", tostring(best.action), " ip=", ip, " host=", host,
                     " uri=", uri, " reason=", tostring(best.reason), " waf_rule_id=", tostring(best.waf_rule_id))
            end
            local enf
            for _, h in ipairs(b_hits or {}) do
              if h.action == "block" and BURNIN_ENFORCE_IDS[tostring(h.waf_rule_id)] then enf = h; break end
            end
            if enf then
              hit, reason, ttl, waf_action, waf_hits, waf_rule_id = true, enf.reason, enf.ttl, "block", b_hits, enf.waf_rule_id
            elseif not hit then
              hit, reason, ttl, waf_action, waf_hits, waf_rule_id = true, best.reason, best.ttl, "logonly", b_hits, best.waf_rule_id
            end
          end
        end
      end
    end
    -- A body-PHP rule's hit on a body whose facts hold no marker: what a facts
    -- pre-filter would miss (measurement only, cfm_waf body_facts_prefilter_log).
    if body_facts and waf_ran and waf.body_facts_prefilter_miss then
      local okm, miss = pcall(waf.body_facts_prefilter_miss, body_facts, waf_hits)
      if okm and miss and (not SH or SH:add("bfpfmiss|" .. tostring(miss), 1, 60)) then
        log_ev(ngx.WARN, "[cfm] body_facts_prefilter_miss waf_rule_id=", tostring(miss),
               " request_id=", ngx.var.request_id or "-")
      end
    end
    if bf_prof then pcall(bf.prof_end) end
    if bf_ok then pcall(bf.after_check, ngx.ctx.cfm_bf, waf_us, host, uri, method, ngx.var.server_port, bf_prof) end
    maybe_flush_waf_insp()
    -- A WAF test address ([webdetector] WAF_TEST_IPS) is told the verdict:
    -- the matched rule ids and actions ("none" when the WAF ran clean), so a
    -- test script needs no log access. Nobody else ever gets this header.
    if waf_ran and waf.test_verdict and (_bridge_cfg.waf_test_ips or {})[ip] then
      ngx.header["X-CFM-WAF"] = waf.test_verdict(hit, waf_rule_id, waf_action, waf_hits)
    end
    if hit then
      waf_action = waf_action or "challenge"
      local p_host = ngx.var.host or host
      local p_uri  = ngx.var.request_uri or uri
      local p_meth = method

      -- Post-clearance challenge-loop prevention: if the request already
      -- holds a valid cfm_clearance, re-challenging is pointless. Delegate
      -- the conversion to cfm_waf so the high-risk reason classifier stays
      -- next to the WAF code that emits the reason strings.
      local converted_from_challenge = false
      if clearance_allow and waf and waf.post_clearance_action then
        local converted, did_convert = waf.post_clearance_action(
          waf_action, reason,
          CFG.waf_after_clearance_challenge,
          CFG.waf_after_clearance_high_risk)
        if did_convert then
          log_route(ngx.INFO, "waf_post_clearance_convert ip=" .. ip ..
            " reason=" .. tostring(reason) ..
            " from=" .. tostring(waf_action) .. " to=" .. tostring(converted))
          waf_action = converted
          converted_from_challenge = true
          if CFG.debug_headers then ngx.header["X-CFM-WAF-Converted"] = converted end
        end
      end

      -- ClamAV upload scan (notify-only): spend it only when the WAF did NOT
      -- block this request. A `block` already stops the malware at the edge,
      -- so rescanning the same payload wastes ClamAV resources and produces a
      -- redundant infected-upload notification. For everything else — a clean
      -- pass, a logonly hit, or a challenge — the payload may reach origin
      -- or is a rule-gap signal worth an alert, which is exactly what the scan
      -- is for. (Gated on the routing action, taken after the post-clearance
      -- challenge→block promotion so a promoted block is correctly skipped.)
      -- An UNCLEARED resumed POST that re-hits a CHALLENGE-tier rule (either
      -- rung) is force-blocked below (block_replayed) while waf_action is still
      -- challenge/challenge_v2, so exclude that combination too — otherwise
      -- we'd scan a payload we're about to 403. (A CLEARED resumed POST never
      -- keeps a challenge-tier waf_action here: post_clearance_action converts
      -- it to logonly/block above.) The exclusion must stay challenge-tier-only:
      -- a resumed POST whose hit degraded to logonly on replay — the
      -- post-clearance downgrade, or a burst-window rule that is quiet now
      -- while a logonly rule still matches — can reach origin and must still
      -- be scanned. (A logonly hit is scanned before Step 3 decides; one
      -- Step 3 then blocks or challenges costs a scan that was not needed,
      -- the same trade as a challenge-tier hit.)
      local waf_challenge_tier = (waf_action == "challenge" or waf_action == "challenge_v2")
      if clamav_ok and waf_action ~= "block"
         and not (waf_challenge_tier and ngx.ctx.cfm_resumed_post) then
        -- notify() returns non-nil ONLY when the vhost runs in inline mode and
        -- the bridge answered block=true (infected, not sig-ignored, not
        -- dry-run). Every failure inside is fail-open (nil) by contract.
        local cv = clamav.notify(ip, reason, waf_action, waf_rule_id)
        if cv and cv.block then
          ngx.header["X-CFM-Action"] = "clam_block"
          log_route(ngx.WARN, "clam_block ip=" .. ip .. " host=" .. host ..
            " sig=" .. tostring(cv.signature))
          return exit_refused(CFG.block_code)
        end
      end

      -- ONE place for the ip_push + the waf_<action> log line, so every route
      -- that issues this hit's decision reports it — including the
      -- challenge-resume redirect, which returns before the shared
      -- fallthrough. (The one exception is the block_replayed 403: an
      -- uncleared resumed POST re-hitting a challenge-tier rule reports via
      -- observe_waf instead — the original challenge that minted its resume
      -- token already pushed+logged, and a blocked client never reaches
      -- verify, so no v2 mark is owed.) The resume path used to skip both
      -- (an under-report: a
      -- challenged POST left no cfm.waf.log record, no waf_trigger history
      -- and no ipState decision), and for challenge_v2 the push is
      -- load-bearing: it is what writes the (per-IP) rung mark the verify
      -- gate keys on, so a body-carried payload must not dodge it.
      local function push_and_log_waf_hit()
        -- A WAF test address ([webdetector] WAF_TEST_IPS) skips the push
        -- cooldown: a test run wants every hit in cfm.waf.log (the daemon
        -- keeps no state for it and logs it "test":true).
        if waf.should_push and ((_bridge_cfg.waf_test_ips or {})[ip]
                                or waf.should_push(SH, ip, reason, waf_action, waf_rule_id)) then
          -- Forensic fields (UA / Referer / Content-Type) are always
          -- attached. The single cfm.waf.log now emits one JSON record
          -- per trigger carrying everything Go knows: timestamp, action,
          -- TTL, ASN/country enrichment + these per-request headers.
          -- Client TLS fingerprint for the fleet reputation ledger (source #3),
          -- computed edge-side from the handshake ($ssl_* via cfm_tlsfp.value()) —
          -- NOT the client-supplied X-CFM-TLS header, which this WAF path does not
          -- clear (only /__cfm_verify does) and so would be client-SPOOFABLE. value()
          -- is unspoofable and charset/length-bounded; Go parses it to the canonical
          -- fp id. Step 0c (the fingerprint-policy lookup) already computed the
          -- tuple and stashed it in ngx.ctx.cfm_tlsfp_raw (false = plain-HTTP,
          -- a trusted-proxy relay, or none), so reuse it and rebuild only when the stash is absent (Step 0c
          -- pcall failed, or skipped entirely under FP_POLICY=0 — WAF-hit fp
          -- attribution keeps working either way, paid only on WAF-hit
          -- requests). pcall-guarded (like the /__cfm_verify stamp) so a
          -- missing/broken cfm_tlsfp module can never 500 the request.
          local stash = ngx.ctx.cfm_tlsfp_raw
          local ok_fp, tls_fp
          if stash ~= nil then
            ok_fp, tls_fp = true, (stash or nil)
          else
            ok_fp, tls_fp = pcall(function() return require("cfm_tlsfp").value() end)
          end
          if not ok_fp then tls_fp = nil end
          local push = {
            ip = ip, action = waf_action, ttl_sec = ttl or 600,
            reason = reason, host = p_host, uri = p_uri, method = p_meth,
            waf_rule_id  = waf_rule_id,
            ua           = push_header(req_headers["user-agent"]),
            referer      = push_header(req_headers["referer"]),
            content_type = push_header(req_headers["content-type"]),
            fingerprint  = tls_fp,
          }
          -- The OTHER rules that matched this request, behind the headline:
          -- without them a logonly rule that runs after a stronger one (the
          -- 421-439 dropper/backdoor scanners sit behind 402/404) never shows
          -- in cfm.waf.log, so its burn-in has no data at all. Record-only:
          -- nothing downstream enforces on it. Omitted when empty (cjson would
          -- encode an empty table as an object).
          local also = waf.also_rule_ids and waf.also_rule_ids(waf_hits, waf_rule_id)
          if also and #also > 0 then push.also_rule_ids = also end
          -- CF-Worker (the Cloudflare zone whose Worker made the request,
          -- what an abuse report to Cloudflare names): attached only when
          -- rule 337 matched, i.e. the edge itself placed the peer in its
          -- trusted Cloudflare ranges (any client can send the header).
          -- Bounded here; the daemon keeps it only as a hostname.
          for _, h in ipairs(waf_hits or {}) do
            if h and h.waf_rule_id == 337 then
              local cfw = push_header(req_headers["cf-worker"])
              if cfw and cfw ~= "" then push.cf_worker = cfw:sub(1, 253) end
              break
            end
          end
          decision:rpc("ip_push", "POST", "/nginx/ip", cjson.encode(push),
            { ip = ip, host = p_host, uri = p_uri, method = p_meth })
        end
        log_route(ngx.INFO, "waf_" .. waf_action .. " ip=" .. ip .. " host=" .. host ..
          " reason=" .. tostring(reason) ..
          (waf_rule_id and (" waf_rule_id=" .. tostring(waf_rule_id)) or ""))
      end

      -- Rule 501 under a valid clearance: the post-clearance conversion makes
      -- its challenge a logonly, and a client that solved the challenge once
      -- could then post logins without limit from its IP. Refuse its posts
      -- from the threshold-th on instead (403 until the window closes,
      -- auth_window_sec), and push the hit as logonly as before, so
      -- this never earns a waf_security ban: the cleared clients that crossed
      -- 501 in the three weeks before (7 on seven nodes) were Greek ISPs and a
      -- panel login, not attackers. A ban for a cleared brute force is the log
      -- detector's job, on failed logins. 501 counts wherever it sits in the
      -- hit list: an equal-tier rule that runs earlier (302 on a `<script`
      -- arg) takes the headline, and keying on the headline let a cleared
      -- client switch the cap off with one junk arg; the refusal is reported
      -- as 501's. A resumed POST is the login the client was challenged for
      -- and has just solved: one per client per window is let through (501
      -- counts per client across vhosts: an IPv6 client is its /64,
      -- count_key), since a client can mint resume tokens by posting without
      -- its cookie.
      local abh = waf_action == "logonly" and converted_from_challenge
        and waf.hits_auth_burst and waf.hits_auth_burst(waf_hits)
      if abh and not (ngx.ctx.cfm_resumed_post and SH
                      and SH:add("abrs|" .. count_key(ip), 1, waf.auth_window_sec and waf.auth_window_sec() or 20)) then
        reason, ttl, waf_rule_id = abh.reason, abh.ttl or ttl, abh.waf_rule_id
        push_and_log_waf_hit()
        -- The push and its waf_logonly line say logonly (no ban); this line
        -- records that the request was refused.
        log_route(ngx.INFO, "login_capped_pc ip=" .. ip .. " host=" .. host ..
          " reason=" .. tostring(reason) .. " waf_rule_id=" .. tostring(waf_rule_id))
        ngx.header["X-CFM-Action"] = "login_capped_pc"
        ngx.var.cfm_upstream = "cfm_block"; ngx.var.cfm_pass = ""
        observe_waf(ip, host, p_uri, p_meth, 403, reason, waf_rule_id)
        return exit_refused(CFG.block_code)
      end

      -- Rule 530's crawler redirect: a declared crawler (CRAWLER tag) that
      -- asks for ?add-to-cart=<id> gets a 301 to the same URL without it, so
      -- the shop writes no session and cart (meta-externalagent wrote ~27 000
      -- on titan in three hours on 2026-11-24, at ~1.5 s of PHP each). The
      -- page itself stays reachable. Only on a logonly verdict (a stronger
      -- hit keeps its own answer), never behind a trusted proxy: a CDN cache
      -- rule that ignores Cache-Control could serve the 301 to shoppers on
      -- the same URL (docs/waf.md, "Rule 530"). The Location is a path,
      -- leading slashes collapsed (`//host/` would be another site's URL).
      -- It answers before Step 3: a blocked or challenged crawler gets the
      -- 301 first, and its block or challenge on the URL it is sent to.
      if waf_action == "logonly" and waf.cart_crawl_redirect and waf.cart_crawl_redirect(waf_hits) then
        local okp, peer, addr = pcall(function() return ngx.var.realip_remote_addr, ngx.var.remote_addr end)
        local proxied = okp and peer and peer ~= "" and addr and peer ~= addr
        if not proxied then
          local ruri = ngx.var.request_uri or uri or "/"
          local path, q = ruri:match("^([^?]*)%??(.*)$")
          path = (path or "/"):gsub("^[/\\]+", "/")
          -- Always a local path: an absolute-form target loses its
          -- scheme://host, anything else that is not a path becomes "/".
          if path:sub(1, 1) ~= "/" then
            path = path:match("^%a[%w+.-]*://[^/]*(/.*)$") or "/"
            path = path:gsub("^[/\\]+", "/")
          end
          local nq = waf.query_without_field(q or "", "add-to-cart")
          push_and_log_waf_hit()
          log_route(ngx.INFO, "cart_crawl_redirect ip=" .. ip .. " host=" .. host ..
            " waf_rule_id=" .. tostring(waf_rule_id))
          ngx.header["X-CFM-Action"] = "cart_crawl_redirect"
          ngx.header["Cache-Control"] = "no-store"
          ngx.header["Vary"] = "User-Agent"
          ngx.var.cfm_upstream = "cfm_redirect"; ngx.var.cfm_pass = ""
          return ngx.redirect(path .. ((nq ~= "") and ("?" .. nq) or ""), 301)
        end
      end

      -- Rule 337 (a Cloudflare address naming no client) is about who sent
      -- the request, not what it carries: when it is the only rule that
      -- matched, the request is measured (pushed and logged below) and
      -- served exactly as without it: no logonly X-CFM-Action, and the micro
      -- cache stays open (its legitimate share is Worker-hosted feed readers
      -- and monitors, and the scan's `/` fetches are what the cache absorbs).
      -- Rule 531 (the wishlist link) at logonly the same: it measures what
      -- crawling costs the shop, and sending the pages the cache already
      -- answers to the origin would raise that cost.
      local identity_only = waf_action == "logonly" and not converted_from_challenge
      if identity_only then
        for _, h in ipairs(waf_hits or {}) do
          if not h or (h.waf_rule_id ~= 337 and h.waf_rule_id ~= 531) then identity_only = false; break end
        end
        if not waf_hits or #waf_hits == 0 then identity_only = false end
      end
      if identity_only then
        -- Not a decision and nothing flagged in the payload: as no hit.
      elseif waf_action == "logonly" then
        -- Not a decision: Steps 2b-4 decide (see waf_allow_action).
        -- The steps after this one set X-CFM-Action from it.
        waf_allow_action = converted_from_challenge and "logonly_pc" or "logonly"
        ngx.ctx.cfm_no_micro = true  -- see micro_cache_target
      elseif waf_action == "block" then
        ngx.header["X-CFM-Action"] = converted_from_challenge and "block_pc" or "block"
        ngx.var.cfm_upstream = "cfm_block"; ngx.var.cfm_pass = ""
        observe_waf(ip, host, p_uri, p_meth, 403, reason, waf_rule_id)
      else -- challenge tier: "challenge" or "challenge_v2" (only reachable when
           -- clearance_allow == false). Both rungs serve the SAME challenge
           -- page here — the v2 rung difference bites at verify, keyed on the
           -- per-IP mark the ip_push below records daemon-side.
        if ngx.ctx.cfm_resumed_post then
          ngx.header["X-CFM-Action"] = "block_replayed"
          ngx.var.cfm_upstream = "cfm_block"; ngx.var.cfm_pass = ""
          observe_waf(ip, host, p_uri, p_meth, 403, "REPLAYED_POST_RECHALLENGED", waf_rule_id)
          return exit_refused(CFG.block_code)
        end
        local rtok, rerr = store_post_resume(ip, host, ngx.var.request_uri or uri, method)
        if rtok then
          -- This return leaves the branch before the shared fallthrough, so
          -- push+log NOW: a body-carried challenge_v2 hit must still write
          -- its rung mark (and every resumed challenge must still be
          -- visible in cfm.waf.log / history).
          push_and_log_waf_hit()
          ngx.header["X-CFM-Action"] = "challenge_resume"
          ngx.header["Cache-Control"] = "no-store"
          set_resume_upstream()
          -- /__cfm_challenge, never "/?next=": a sibling tab may clear this
          -- browser before the redirect is followed, and "/" would then pass
          -- to the site's homepage and drop the stashed POST. The challenge
          -- server sends a cleared client straight to next (the cfm_rt resume).
          return ngx.redirect("/__cfm_challenge?next=" .. esc(with_query_arg((ngx.var.request_uri or uri), "cfm_rt", rtok)), ngx.HTTP_SEE_OTHER)
        end
        -- Both rungs present to the CLIENT as a plain challenge: echoing
        -- "challenge_v2" here would hand a signal-aware solver farm the
        -- exact solves that face v2 scrutiny (it could fabricate a clean
        -- humanity report only where needed, and A/B-probe which rules are
        -- v2-armed). The rung is visible operator-side in cfm.waf.log and
        -- the waf_trigger history; CFM_DEBUG_HEADERS=1 exposes it here too.
        ngx.header["X-CFM-Action"] = CFG.debug_headers and waf_action or "challenge"
        ngx.var.cfm_upstream = "cfm_challenge"; ngx.var.cfm_pass = "http://cfm_challenge"
      end

      push_and_log_waf_hit()
      if waf_action == "block" then return exit_refused(CFG.block_code) end
      if waf_action ~= "logonly" then return end
      -- A logonly hit goes on to Steps 2b-4. Its upload was scanned above.
    else
      -- No WAF rule fired (or the WAF raised under fail_open and inspected
      -- nothing): scan the upload.
      if clamav_ok then
        local cv = clamav.notify(ip, nil, not waf_ran and "off" or (waf_critical_only or skip_rule_ids) and "partial" or "none")
        if cv and cv.block then
          ngx.header["X-CFM-Action"] = "clam_block"
          log_route(ngx.WARN, "clam_block ip=" .. ip .. " host=" .. host ..
            " sig=" .. tostring(cv.signature))
          return exit_refused(CFG.block_code)
        end
      end
    end
  end
end
if not waf_ok and clamav_ok then
  local cv = clamav.notify(ip, nil, "off")
  if cv and cv.block then
    ngx.header["X-CFM-Action"] = "clam_block"
    log_route(ngx.WARN, "clam_block ip=" .. ip .. " host=" .. host ..
      " sig=" .. tostring(cv.signature))
    return exit_refused(CFG.block_code)
  end
end

-- NATIVE: an armed client deny (country / ASN / ip) is matched here, from
-- cfm-edge's own country and ASN and the daemon's list (cfm_client_deny.lua),
-- before the daemon is asked: at Step 2b for a cleared client, at Step 3 for
-- the rest. [webdetector] EDGE_CLIENT_DENY = enforce is the default; log only
-- compares: the daemon decides. true: refuse. nil: ask as before. The daemon leaves
-- IGNORE_IPS (Step 0a here) and the WAF test addresses out, so does this.
local function edge_client_deny(country)
  if not (deny_ok and CFG.fp_policy) or (_bridge_cfg.waf_test_ips or {})[ip] then return nil end
  local ok, v = pcall(client_deny.deny, ip, country, native_ok and native.asn or nil)
  return ok and v == true or nil
end

-- ── Step 2b: Honour clearance allow (deferred from Step 1) ──────────────────
-- WAF either passed cleanly, only logged (a logonly hit, see
-- waf_allow_action), or is disabled/excluded for this host. Now we
-- can safely apply the clearance fast-path: refresh the cookie, touch the
-- ok cache, and route to origin. This intentionally short-circuits the
-- forced-challenge and bridge-decision steps below — clearance means
-- "don't repeatedly challenge this client for the same gate."
if clearance_allow then
  -- A client deny armed in cfm-web (an address / CIDR, a country or an ASN:
  -- the emergency lever) must reach a client that already solved: it would
  -- otherwise pass on its cookie until the cookie expires. One cached lookup
  -- (cfm_fppolicy.lookup_ip); nothing per client while no deny is armed.
  -- pcall-guarded and fail-open; gated by FP_POLICY like Step 0c.
  if CFG.fp_policy then
    local ok_ipp, ipp_act = pcall(function()
      local cc = geo_country_cached(ip)
      if edge_client_deny(cc) then return "deny" end
      return require("cfm_fppolicy").lookup_ip({
        ip      = ip,
        host    = host,
        country = cc,
        asn_arg = native_ok and native.asn_first or nil,
        sh      = ngx.shared.cfm_fppolicy or SH,
        rpc     = function(path)
          return decision:rpc("fppolicy", "GET", path, nil, { ip = ip, host = host })
        end,
      })
    end)
    if ok_ipp and ipp_act == "deny" then
      ngx.header["X-CFM-Action"] = "policy_deny"
      ngx.var.cfm_upstream = "cfm_block_policy"; ngx.var.cfm_pass = ""
      log_route(ngx.WARN, "policy_deny ip=" .. ip .. " host=" .. host .. " cleared=1")
      return exit_refused(CFG.block_code)
    end
  end
  refresh_clearance_cookie(clearance_cookie, ip, host, clearance_scope)
  touch_ok_scoped(ip, host, clearance_scope)
  -- Post-clearance cadence shadow (Track-2 B2), edge-local + LOG-ONLY. A cleared
  -- client is invisible to the in-path decision path (this short-circuit skips the
  -- /nginx/decision RPC), so we measure its nav rate here. pcall-guarded so a bug
  -- in the observer can NEVER break the clearance fast-path — the bulk of real
  -- production traffic. observe() returns a verdict ONLY when a line is due.
  if pcw_ok and pcw and CFG.post_clearance_cadence and PCW_SH then
    -- Key at the clearance grain (ip|host|scope) so a shared egress isn't pooled
    -- across hosts, and pass the fetch-metadata headers so is_nav counts only a
    -- top-level document nav (not iframes / prefetch).
    local keyid = ip .. "|" .. (host or "-") .. "|" .. clearance_scope
    local ok, v, navs = pcall(pcw.observe, PCW_SH, keyid, method,
      ngx.var.http_accept, ngx.var.http_sec_fetch_dest,
      ngx.var.http_sec_purpose or ngx.var.http_purpose)
    if ok and v then
      log_ev(ngx.WARN, "[cfm_pcw] post_clearance_burst ip=", ip, " host=", host or "-",
        " navs=", navs, " window=", pcw.WINDOW_SEC, " verdict=", v)
    end
  end
  ngx.header["X-CFM-Action"] = waf_allow_action or "allow_cookie"
  ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
  -- Site Cache Tier B: the clearance fast path is a micro entry (design
  -- §5.5.1), in the visitor keyspace: the WAF ran (Step 2) before this step,
  -- so what a cleared visitor stores is what a Step 4 visitor would. The
  -- refreshed cfm_clearance line above is set in this access phase and
  -- survives the ngx.exec, HIT included (verified on nginx 1.24 + lua-nginx
  -- 0.10.26); recorded in $cfm_edge_sc by append_set_cookie, it is left out of
  -- the store decision and never part of the stored copy, so every cleared
  -- visitor gets their own cookie back. An older conf without $cfm_edge_sc
  -- keeps the old behaviour (origin, mwhy=clearance): there the edge's line
  -- would keep $cfm_sc_unsafe at "1" and nothing would be stored anyway.
  if ngx.var.cfm_edge_sc ~= nil then
    local clearance_target = micro_cache_target()
    if clearance_target then return ngx.exec(clearance_target) end
  else
    micro_skip("clearance")
  end
  return
end

-- ── Step 2.5: Forced challenge for marked locations ──────────────────────────
-- Triggered via `set $cfm_force_challenge 1;` in nginx location blocks
-- (e.g. /cfm-admin/login). Runs AFTER WAF so rules still inspect the request,
-- and is skipped entirely when a valid cfm_clearance cookie is present
-- (Step 2b above returns before we reach this block).
-- NOTE: a plain /.well-known/ fetch (GET / HEAD, no query, no script
-- extension) never reaches here — Step 0a1 routes it to the origin upstream
-- before WAF/forced/bridge challenge (see Step 0a1 for the ACME/CA-DCV
-- rationale). Anything else under the prefix takes the normal pipeline.
if ngx.var.cfm_force_challenge == "1" then
  ngx.header["X-CFM-Action"]  = "challenge_forced"
  ngx.header["Cache-Control"] = "no-store"
  ngx.var.cfm_upstream = "cfm_challenge"
  ngx.var.cfm_pass     = "http://cfm_challenge"
  log_route(ngx.INFO, "challenge_forced ip=" .. ip .. " host=" .. host .. " uri=" .. uri)
  return
end

-- ── Step 3: Bridge Decision ──────────────────────────────────────────────────
-- [R1] ua + country passed so Go can evaluate traffic rules.
-- Pass the DECODED path (ngx.var.uri) and the raw query (ngx.var.args) as
-- SEPARATE arguments so the bridge can match traffic rules on the query
-- (has_qs / qs pass-through, and "/path?token" patterns) without re-splitting a
-- concat. Keep the path DECODED: do NOT use ngx.var.request_uri, whose path
-- segment is raw/undecoded and would let path_any rules be evaded by
-- percent-encoding (e.g. /wp-%6cogin.php). ngx.var.uri stays the WAF/excludes
-- source; only the decision RPC additionally carries the query.
local ua_raw   = ngx.var.http_user_agent or ""
local country  = geo_country_cached(ip)
local qs_raw    = ngx.var.args or ""
-- plain: the raw request target IS the decoded path (no escapes, dot
-- segments, `//`) and there is no query. The daemon lifts the crawler files
-- (robots.txt, sitemaps; isCrawlerFileRequest) only for plain=1: nginx sends
-- the RAW target upstream, where `/%73earch/x/%2e%2e/%2e%2e/robots.txt` is a
-- WordPress search (the well_known_plain lesson). It also splits the decision
-- cache key, so a crafted target never reuses a plain request's allow.
local plain_target = require("cfm_decision").plain_target(ngx.var.request_uri, uri, qs_raw)
-- Refused by the edge itself: the same 403 and label the daemon's policy_deny
-- gets below, without asking it (edge_client_deny above).
if edge_client_deny(country) then
  ngx.header["X-CFM-Action"] = "block"
  ngx.var.cfm_upstream = "cfm_block_policy"; ngx.var.cfm_pass = ""
  log_route(ngx.WARN, "block ip=" .. ip .. " host=" .. host .. " policy_deny=edge")
  return exit_refused(CFG.block_code)
end
local d        = decision:get(ip, host, uri, qs_raw, method, scheme, ua_raw, country, clearance_scope, plain_target)
if deny_ok and CFG.fp_policy then
  pcall(client_deny.compare, ip, country, native_ok and native.asn or nil, d)
end
-- A revoked clearance the daemon has since ended (the client solved): drop the
-- edge's copy now rather than on the next poll, or the fresh cookie is ignored
-- for up to RV_POLL_SEC. Only an explicit 0 from a live (uncached) decision:
-- a fail-open answer or an older daemon carries no clrrv.
if clearance_status == "revoked" and SH and d and not d._cache and d.clrrv == 0 then
  SH:delete("clrrv|" .. ip)
end

local ip_action        = d.ip_action        or "allow"
local vh_action        = d.vhost_action      or "allow"
local rule_action      = d.rule_action       or nil
local rule_id          = d.rule_id           or ""
local throttle_profile = d.throttle_profile  or ""
local cache_flag       = d._cache and " cache=1" or ""

if CFG.debug_headers then
  ngx.header["X-CFM-IP"] = ip; ngx.header["X-CFM-Host"] = host
  ngx.header["X-CFM-Dec-IP"] = ip_action; ngx.header["X-CFM-Dec-VH"] = vh_action
  if rule_action then ngx.header["X-CFM-Dec-Rule"] = rule_action end
  if rule_id ~= "" then ngx.header["X-CFM-Rule-ID"] = rule_id end
  if throttle_profile ~= "" then ngx.header["X-CFM-Throttle"] = throttle_profile end
  if d.err then ngx.header["X-CFM-Err"] = tostring(d.err) end
  if d._cache then ngx.header["X-CFM-Cache"] = "1" end
end

-- Block
if ip_action == "block" or vh_action == "block" or rule_action == "block" then
  ngx.header["X-CFM-Action"] = "block"
  -- A refusal that only a traffic rule asked for is logged as cfm_block_rule:
  -- the daemon's 403 counters skip it (webdetector isRuleBlock403), so a
  -- rule's block never grows into a node-wide nft ban for 403_flood.
  -- A refusal only an armed client policy deny asked for (cfm-web emergency
  -- lever, d.policy_deny) is cfm_block_policy, skipped the same way
  -- (webdetector isClientPolicyDeny403): the deny expires, an nft ban would not.
  if ip_action ~= "block" and vh_action ~= "block" then
    ngx.var.cfm_upstream = "cfm_block_rule"
  elseif d.policy_deny == true and vh_action ~= "block" then
    ngx.var.cfm_upstream = "cfm_block_policy"
  else
    ngx.var.cfm_upstream = "cfm_block"
  end
  ngx.var.cfm_pass = ""
  log_route(ngx.WARN, "block ip=" .. ip .. " host=" .. host .. cache_flag ..
    (rule_id ~= "" and (" rule_id=" .. rule_id) or ""))
  return exit_refused(CFG.block_code)
end

-- Challenge — fp_action is the Step-0c fingerprint-policy FLOOR: an uncleared
-- client whose fingerprint is armed challenge/challenge_v2 is challenged as if
-- the vhost were challenge-armed (a cleared one already passed at Step 2b).
if ip_action == "challenge" or vh_action == "challenge" or rule_action == "challenge"
  or fp_action == "challenge" or fp_action == "challenge_v2" then
  if ngx.ctx.cfm_resumed_post then
    -- Only an UNCLEARED replay reaches here: a resumed POST that holds valid
    -- clearance took the Step 2b fast-path to origin (clearance_allow now keys on
    -- clearance_ok), and a block / challenge WAF hit exited in Step 2 (a logonly
    -- hit comes on to here, like a clean replay). A replay that is still being
    -- challenged and holds no clearance is the loop block_replayed exists to stop.
    ngx.header["X-CFM-Action"] = "block_replayed"
    ngx.var.cfm_upstream = "cfm_block"; ngx.var.cfm_pass = ""
    return exit_refused(CFG.block_code)
  end
  local rtok, rerr = store_post_resume(ip, host, ngx.var.request_uri or uri, method)
  if rtok then
    ngx.header["X-CFM-Action"] = "challenge_resume"; ngx.header["Cache-Control"] = "no-store"
    set_resume_upstream()
    -- /__cfm_challenge, not "/?next=" (see the Step 2 challenge_resume redirect).
    return ngx.redirect("/__cfm_challenge?next=" .. esc(with_query_arg((ngx.var.request_uri or uri), "cfm_rt", rtok)), ngx.HTTP_SEE_OTHER)
  end
  ngx.header["X-CFM-Action"] = "challenge"
  ngx.var.cfm_upstream = "cfm_challenge"; ngx.var.cfm_pass = "http://cfm_challenge"
  log_route(ngx.INFO, "challenge ip=" .. ip .. " host=" .. host .. cache_flag ..
    ((fp_action == "challenge" or fp_action == "challenge_v2") and (" fp_floor=" .. fp_action) or ""))
  return
end

-- [R1] Throttle
if rule_action == "throttle" then
  if rules_ok and rules and rules.apply then
    local r = rules.apply({ rule_action = rule_action, throttle_profile = throttle_profile,
        rule_id = rule_id, throttle_rate = d.throttle_rate, throttle_per = d.throttle_per },
      { ip = ip, host = host, uri = uri, method = method, profile = throttle_profile })
    if r and r.action == "throttle" then
      ngx.header["X-CFM-Action"] = "throttle"
      if r.retry_after and tonumber(r.retry_after) then
        ngx.header["Retry-After"] = tostring(math.max(1, math.floor(tonumber(r.retry_after))))
      end
      log_route(ngx.WARN, "throttle ip=" .. ip .. " host=" .. host ..
        (rule_id ~= "" and (" rule_id=" .. rule_id) or ""))
      return exit_refused(429)
    end
  else
    ngx.header["X-CFM-Action"] = "throttle"; ngx.header["Retry-After"] = "5"
    return exit_refused(429)
  end
end

-- ── Step 4: Allow ────────────────────────────────────────────────────────────
ngx.header["X-CFM-Action"] = waf_allow_action or "allow"
ngx.var.cfm_upstream = "cfm_apache"; ngx.var.cfm_pass = origin_pass_for(scheme)
if CFG.log_allows or CFG.debug then
  log_route(ngx.INFO, "allow ip=" .. ip .. " host=" .. host .. " pass=" .. ngx.var.cfm_pass .. cache_flag)
end
-- Site Cache Tier B: plain-allow path — the micro-cache entry for every client
-- that neither holds a clearance cookie (Step 2b has that one) nor is a
-- bypass-list crawler (Step 0 has that one). A no-op unless
-- MICRO_CACHE_ENFORCE is armed and this request matched the HTTPS `location /`
-- (the $cfm_micro_conf sentinel). ngx.exec to the @cfm_micro_<n>s bucket is the
-- last thing here (it never returns).
local micro_target = micro_cache_target()
if micro_target then return ngx.exec(micro_target) end

end -- cfm_enforce()

local function main()
  return cfm_enforce()
end

local ok, err = xpcall(main, debug.traceback)
if not ok then
  -- A raise between bf.prof_begin and bf.prof_end (outside waf.check, which
  -- is xpcall'd): put the detector functions back now, not at the log phase,
  -- which for a proxied upload under fail_open can be minutes away.
  if bf_ok and bf.prof_end then pcall(bf.prof_end) end
  local req_id = ngx.var.request_id or "-"
  local client = ngx.var.remote_addr or "-"
  -- host/uri are client-controlled and ngx.var.uri is percent-decoded (can
  -- carry literal CR/LF); log_ev() neutralises control chars in every arg to
  -- prevent log forging (F39).
  local host_v = ngx.var.host or "-"
  local uri_v = ngx.var.request_uri or ngx.var.uri or "-"
  log_ev(ngx.ERR, "[cfm] request_failure",
    " request_id=", req_id,
    " client=", client,
    " host=", host_v,
    " uri=", uri_v,
    " policy=", (CFG.fail_open and "fail_open" or "fail_closed"),
    " stack=", tostring(err))
  if CFG.fail_open then
    ngx.var.cfm_upstream = "cfm_apache"
    ngx.var.cfm_pass     = origin_pass_for(ngx.var.scheme)
    return
  end
  return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
end
