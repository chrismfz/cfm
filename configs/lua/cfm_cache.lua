-- configs/lua/cfm_cache.lua
--
-- Site Cache — per-vhost edge caching policy, EDGE SIDE.
-- Design / plan of record: docs/site-cache-design.md.
--
-- WHAT IT DOES
-- ------------
-- Pulls the per-vhost cache policy the cfm daemon serves on /nginx/cache/config
-- (a per-worker cache, refreshed every 60s) and decides, per request, whether
-- the edge may cache it. Caching itself is nginx's proxy_cache in the confs,
-- bypass-by-default ($cfm_cache_skip "1" at server level); this module only
-- ever flips the gate open:
--   * static_gate()  — Tier A, from the static-asset location's access phase:
--     an armed static tier opens the cfm_static zone (origin headers decide the
--     TTL, 1h fallback; the stored static recipe/TTL are labels only).
--   * micro_gate()   — Tier B, from cfm.lua's Step 4 plain allow (HTTPS
--     `location /` only): the request-side rails (micro_verdict) and, while
--     MICRO_CACHE_ENFORCE is on, the @cfm_micro_<n>s bucket to ngx.exec to.
--   * observe()      — the X-CFM-Cache debug stamp (header filter, HTTPS
--     server, trusted sources with X-CFM-Cache-Debug only).
--   * policy_key_for() / maybe_flush_stats() — the per-vhost stats key and
--     the node-wide stats push to /nginx/cache/stats (log phase).
--   * micro_note()   — remember a micro key whose answer could not be stored
--     (log phase), so its next requests skip the lock queue.
--
-- Structure mirrors cfm_h3_config.lua on purpose (same proven per-worker
-- async-refresh model, same fail-safe posture): a load error or an unreachable
-- bridge degrades silently to "no policy" — it can never affect the request.
--
-- COST PER REQUEST
-- ----------------
-- * SITE_CACHE off (the operator kill switch): one cached-config bool read
--   per gate/stamp call, then return — no feed poll, no cache gate, no stamp,
--   no stats push (the log phase still counts; nothing is pushed). The table
--   is not refreshed meanwhile: after the switch is restored a worker applies
--   the current feed (e.g. a purge) on its next poll.
-- * Nothing armed on the node (SITE_CACHE on): static_gate / observe do that
--   same read + one schedule-refresh check (a flag + one time compare, ~10 ns
--   when a poll is not due), then return; micro_gate does too, and asks
--   cfm-edge to compare (one table lookup there).
--   The config read is a cfm_filecache 10s-TTL hit (a table lookup).
-- * Something armed: a static asset does one policy_for (normalize_host + one
--   table lookup + a scan of the wildcard list, ~0.5-2 µs); a Step-4 allow
--   does one too only with micro armed, enforce on and HTTPS, plus the
--   request-side rails; a counted cache response does one policy_key_for in
--   the log phase.
--
-- REFRESH MODEL
-- -------------
-- Each request that finds the cache stale schedules an ASYNC refresh via
-- ngx.timer.at(0, ...) and serves with whatever cache it has. The bridge fetch
-- never blocks the request path; a per-worker flag dedupes in-flight refreshes.
-- Fixed 60s poll (no env, no knob — CFM is config-file driven, not env-driven).
-- No nginx reload needed. Bridge unreachable → keep the LAST KNOWN policy
-- (the gates keep running on it; a disarm or purge waits for the bridge to
-- answer again, or for an edge reload, whose fresh workers cache nothing
-- until their first poll succeeds).

local cjson = require "cjson.safe"
local bcfg  = require "cfm_bridge_cfg"   -- master SITE_CACHE gate (~10s TTL)

local _M = {}

-- NATIVE: cfm-edge has these rules too (cfm_cache_native.lua; cfm-edge NATIVE-CACHE.md, S1 and S2). What it
-- decides with [webdetector] SITE_CACHE_NATIVE = 1: static_gate, micro_request, and which Set-Cookie lines
-- keep a page out of the cache. The marks of uncacheable pages, the counts and the locations stay here.
local nat_ok, nat = pcall(require, "cfm_cache_native")
if not nat_ok or type(nat) ~= "table" then nat = nil end
local function native_decides()
    return nat ~= nil and bcfg.get().site_cache_native == true
end
local feed_fresh -- below, with the feed

-- site_cache_enabled reads the daemon-published master KILL SWITCH
-- ([webdetector] SITE_CACHE, via cfm_bridge_cfg's ~10s-TTL cache). Default ON:
-- only an EXPLICIT false disarms the module (absent field / missing file → on),
-- matching how fp_policy et al. are consumed. This is a kill switch, not an
-- opt-in — the per-vhost policy feed (empty by default) still governs whether
-- any vhost is armed, so nothing caches until one is (docs §0).
local function site_cache_enabled()
    return bcfg.get().site_cache ~= false
end

-- micro_enforce_enabled reads the daemon-published Tier B ENFORCE gate
-- ([webdetector] MICRO_CACHE_ENFORCE, via the same ~10s-TTL bridge cache).
-- OPT-IN: default FALSE (absent field / older daemon → dry-run). Only an
-- explicit true lets micro_gate() ngx.exec to a cache location — HTML
-- micro-caching never turns itself on (mirror image of site_cache_enabled).
local function micro_enforce_enabled()
    return bcfg.get().micro_cache_enforce == true
end

-- nginx >= 1.23 joins repeated response headers in $upstream_http_<name>; older
-- cores expose only the first line (see micro_gate). Every edge build defines
-- nginx_version like any build lua-nginx-module compiles against.
-- (Guarded on ngx itself too, so the module still loads where no ngx global
-- exists, e.g. a plain-LuaJIT require, instead of failing at load time;
-- scripts/tests/cfm_cache_load_test.lua pins it.)
local NGX_JOINS_HEADERS = type(ngx) == "table" and type(ngx.config) == "table"
    and (tonumber(ngx.config.nginx_version) or 0) >= 1023000

-- ---------------------------------------------------------------------------
-- Per-worker cache state (module-level locals persist across requests in the
-- same worker process). `policies` maps an exact host to its policy table;
-- `wild` is an array of { pattern = "*.suffix", policy = {...} }, MOST SPECIFIC
-- (longest) pattern first — the lookups take the first match. A policy with no
-- armed tier is an OPT-OUT row (the daemon emits one for an all-off exact host
-- or narrower wildcard under a broader armed wildcard): being the more
-- specific match it wins, and it caches nothing.

local _cache = {
    policies   = {},    -- map[host] -> policy table
    wild       = {},    -- array of { pattern, policy }
    has_any    = false,
    stats_keys = {},    -- every key policy_key_for can return (the armed ones)
}
local _last_refresh_at     = 0
local _refresh_in_progress = false
local _fed_at              = -math.huge   -- the last feed that was taken
-- Fixed feed-poll interval (60s, as the H3 sibling): a policy change or purge
-- reaches each worker within about a minute. CFM is config-file driven, not
-- env-driven, so there is
-- deliberately nothing to override here (an earlier os.getenv gate was wrong:
-- nginx strips undeclared worker env, so it never fired on a real box).
local _refresh_sec = 60

-- Stats push (3c): the reverse direction of the config pull — the edge POSTs a
-- per-vhost cache-verdict snapshot to the daemon every _stats_sec. Same fixed
-- interval, config-driven ethos (no env). A node-wide cross-worker lock in the
-- cfm_cache_stats dict ensures only ONE worker pushes per window.
local _last_stats_flush_at   = 0
local _stats_flush_in_progress = false
local _stats_sec = 60

-- The X-CFM-Cache observe header is a PER-REQUEST operator opt-in: it is stamped
-- ONLY when the request carries `X-CFM-Cache-Debug` (any non-empty value) AND
-- comes from a trusted source (debug_source_trusted: the box, its own IPs,
-- IGNORE_IPS / IGNORE_NETS), so internal cache policy (recipe / TTL bucket /
-- purge generation / HIT-MISS) is never disclosed to an ordinary client. Design
-- §11.3 ("behind a debug flag"). No env var and no config plumbing — an
-- operator runs, on the box, against the edge's HTTPS listener (:9043; :443 on
-- loopback reaches the origin, not the edge):
--   curl -sk -I -H 'X-CFM-Cache-Debug: 1' --resolve site:9043:<site-ip> https://site:9043/
-- (a self-origin request bypasses cfm.lua at Step 0a, so it never takes the
-- micro path itself: the micro token is the would-cache verdict; the served
-- verdict of real traffic is the access log's ucache= / up= fields and the
-- stats — docs/site-cache-design.md §5.7).
-- The persistent per-node on/off gate is the SITE_CACHE config knob (via
-- cfm_bridge_cfg), not this observe header.
local OBSERVE_HEADER_VAR = "http_x_cfm_cache_debug"

-- ---------------------------------------------------------------------------
-- Host helpers: shared with cfm_h3_config.lua via cfm_hostmatch (one matcher,
-- no drift — CLAUDE.md §5). Aliased to locals so the call sites below read the
-- same as before.
local hm = require "cfm_hostmatch"
local normalize_host      = hm.normalize_host
local glob_match          = hm.glob_match
local is_supported_pattern = hm.is_supported_pattern

-- Panel / webmail rail (BOTH tiers): a cPanel / WHM / webmail / webdisk / mail
-- host is never cached, even under an armed wildcard — those front per-user
-- sessions (a login page, a /cpsess<token>/ URL), which are not things to
-- replay to another client. The prefix list is the canonical one cfm.lua and
-- cfm_panel.lua share (cfm_panel_hosts.lua — one list, no drift). A missing or
-- broken module FAILS CLOSED: neither tier caches anything (there is no second
-- copy of the list to fall back on).
local ok_ph, panel_hosts = pcall(require, "cfm_panel_hosts")
if not ok_ph or type(panel_hosts) ~= "table" or type(panel_hosts.has_panel_prefix) ~= "function" then
    ngx.log(ngx.WARN, "[cfm_cache] cfm_panel_hosts unavailable — Site Cache caches nothing: ", tostring(panel_hosts))
    panel_hosts = nil
end
-- Cache-only additions: cPanel service subdomains that are not panels (so they
-- are not in the shared list, which also drives the challenge policy) but
-- answer per account: mail autodiscover/autoconfig, CalDAV / CardDAV.
local CACHE_SERVICE_PREFIXES = {
    autodiscover = true, autoconfig = true, cpcalendars = true, cpcontacts = true,
}

-- panel_host: true when `host` must never be cached (see above).
local function panel_host(host)
    if not panel_hosts then return true end
    local h = normalize_host(host)
    if panel_hosts.has_panel_prefix(h) then return true end
    local label = h:match("^([^%.]+)%.")
    return label ~= nil and CACHE_SERVICE_PREFIXES[label] == true
end

-- The debug stamp (observe) is served only to a trusted source: loopback /
-- link-local, the box's own IPs, or IGNORE_IPS / IGNORE_NETS — the same
-- predicate the self-origin bypass uses (cfm_selfip.lua). A missing module
-- stamps nothing.
local ok_si, selfip = pcall(require, "cfm_selfip")
if not ok_si or type(selfip) ~= "table" or type(selfip.is_self_origin) ~= "function" then
    ngx.log(ngx.WARN, "[cfm_cache] cfm_selfip unavailable — no X-CFM-Cache debug stamp: ", tostring(selfip))
    selfip = nil
end

local function debug_source_trusted()
    if not selfip then return false end
    local ok, trusted = pcall(selfip.is_self_origin, ngx.var.remote_addr)
    return ok and trusted == true
end

-- ---------------------------------------------------------------------------
-- Bridge fetch (identical wire format to cfm_h3_config.lua: HTTP/1.1 over the
-- cfm_nginx.sock unix socket with the X-CFM-Token header, run in a timer so it
-- never blocks the request path).

local SOCK_PATH     = "/var/run/cfm/cfm_nginx.sock"
local BRIDGE_PATH   = "/nginx/cache/config"
local TOKEN_HEADER  = "X-CFM-Token"
local IO_TIMEOUT_MS = 200

local function load_bridge_token()
    local ok, bc = pcall(require, "cfm_bridge_cfg")
    if ok and type(bc) == "table" and bc.token then
        return (bc.token())
    end
    return nil
end

-- bridge_send: the shared client both directions use. Connects to the bridge
-- unix socket, sends one request (GET when body is nil; POST with a JSON body +
-- explicit Content-Length otherwise — the daemon's minimal reader wants a
-- non-chunked body), reads the status line, and returns the STILL-OPEN socket +
-- HTTP code so the caller can read (or discard) the response. On any pre-status
-- failure the socket is closed and (nil, nil, err) is returned. One copy of the
-- token/connect/send/status plumbing — no drift between fetch and push.
local function bridge_send(method, path, body)
    local token = load_bridge_token()
    if not token then return nil, nil, "no bridge token yet" end

    local s, err = ngx.socket.tcp()
    if not s then return nil, nil, "socket.tcp: " .. (err or "?") end
    s:settimeouts(IO_TIMEOUT_MS, IO_TIMEOUT_MS, IO_TIMEOUT_MS)
    local ok, cerr = s:connect("unix:" .. SOCK_PATH)
    if not ok then s:close(); return nil, nil, "connect: " .. (cerr or "?") end

    local req = method .. " " .. path .. " HTTP/1.1\r\n" ..
                "Host: localhost\r\n" ..
                "Connection: close\r\n" ..
                TOKEN_HEADER .. ": " .. token .. "\r\n"
    if body then
        req = req .. "Content-Type: application/json\r\n" ..
                     "Content-Length: " .. #body .. "\r\n\r\n" .. body
    else
        req = req .. "\r\n"
    end
    local _, werr = s:send(req)
    if werr then s:close(); return nil, nil, "send: " .. (werr or "?") end

    local status_line, rerr = s:receive("*l")
    if not status_line then s:close(); return nil, nil, "recv status: " .. (rerr or "?") end
    return s, tonumber(status_line:match("%s(%d%d%d)%s")), nil
end

local function bridge_fetch()
    local s, code, err = bridge_send("GET", BRIDGE_PATH, nil)
    if err then return nil, err end
    if code ~= 200 then s:close(); return nil, "http " .. tostring(code) end
    while true do                          -- discard the response headers
        local line = s:receive("*l")
        if not line or line == "" then break end
    end
    local body = s:receive("*a") or ""
    s:close()
    return body, nil
end

-- bridge_push: POST a JSON body to a bridge path (the reverse of bridge_fetch);
-- only the status matters. Returns true on HTTP 200, else nil+err. Timer-only.
local STATS_PATH = "/nginx/cache/stats"

local function bridge_push(path, body)
    local s, code, err = bridge_send("POST", path, body)
    if err then return nil, err end
    s:close()
    if code ~= 200 then return nil, "http " .. tostring(code) end
    return true, nil
end

-- policy_armed: true when at least one tier of the policy is on (false for an
-- opt-out row).
local function policy_armed(p)
    if type(p.static) == "table" and p.static.on then return true end
    if type(p.micro) == "table" and p.micro.on then return true end
    return false
end

-- ---------------------------------------------------------------------------
-- Cache rebuild. Only exact hosts and "*.suffix" wildcards are honored (same
-- rule as the Go store); anything else is dropped with a one-shot warning so a
-- pattern the Lua matcher cannot find never silently disappears.

-- The paths purged apart, as the daemon has them (site_cache_purge.go): { path (%XX), a * at its end for all
-- that starts with it, gen }. One that cannot be read counts as the whole site.
local function purged_paths(t)
    if type(t) ~= "table" then return nil end
    local out = {}
    for _, e in ipairs(t) do
        local path = type(e) == "table" and type(e.path) == "string" and e.path or "/*"
        local starts = path:sub(-1) == "*"
        if starts then path = path:sub(1, -2) end
        path = path:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)
        out[#out + 1] = { path = path, starts = starts, gen = type(e) == "table" and tonumber(e.gen) or 0 }
    end
    return #out > 0 and out or nil
end
-- The version of this request's path: the site's, or that of the last purge the path was in. Versions
-- only go up, all sites' together, so the greatest is the last.
-- pages: a page's, which a purge of the site's pages alone changes too (page_gen).
local function gen_of(p, pages)
    local gen = p.gen or 0
    if pages and p.page_gen > gen then gen = p.page_gen end
    if not p.purged then return gen end
    local uri = ngx.var.uri or ""
    for _, e in ipairs(p.purged) do
        if e.gen > gen and (uri == e.path or e.starts and uri:sub(1, #e.path) == e.path) then gen = e.gen end
    end
    return gen
end

local _warned_unsupported = {}

local function rebuild_cache(entries)
    local policies, wild = {}, {}
    local n, micro_n = 0, 0
    for _, e in ipairs(entries or {}) do
        if type(e) == "table" and type(e.host) == "string" then
            local norm = normalize_host(e.host)
            if norm ~= "" and is_supported_pattern(norm) then
                local pol = {
                    gen            = tonumber(e.gen) or 0,
                    page_gen       = tonumber(e.page_gen) or 0,
                    static         = (type(e.static) == "table") and e.static or nil,
                    micro          = (type(e.micro) == "table") and e.micro or nil,
                    strict_cookies = e.strict_cookies and true or false,
                    auth_cookies   = (type(e.auth_cookies) == "table") and e.auth_cookies or nil,
                    tracking_cookies = (type(e.tracking_cookies) == "table") and e.tracking_cookies or nil,
                    purged         = purged_paths(e.purged),
                }
                n = n + 1
                if type(pol.micro) == "table" and pol.micro.on then micro_n = micro_n + 1 end
                if norm:sub(1, 2) == "*." then
                    wild[#wild + 1] = { pattern = norm, policy = pol }
                else
                    policies[norm] = pol
                end
            elseif norm ~= "" and not _warned_unsupported[norm] then
                _warned_unsupported[norm] = true
                ngx.log(ngx.WARN,
                    "[cfm_cache] dropping unsupported host pattern (only exact and '*.suffix' supported): ",
                    norm)
            end
        end
    end
    -- Most specific wildcard first: with *.example.com AND *.shop.example.com
    -- armed, x.shop.example.com must get the narrower policy. The daemon sends
    -- this order already; sorting here keeps the edge right on its own (and
    -- the alphabetical tie-break keeps it deterministic).
    table.sort(wild, function(a, b)
        if #a.pattern ~= #b.pattern then return #a.pattern > #b.pattern end
        return a.pattern < b.pattern
    end)
    -- stats_keys: the keys the stats are counted under — exactly the values
    -- policy_key_for can return (an armed exact host, or an armed "*.suffix"
    -- pattern; an opt-out row counts nothing) — which the stats push reads.
    -- Built from the final tables, so an exact host listed twice counts once.
    local stats_keys, seen = {}, {}
    for h, p in pairs(policies) do
        if policy_armed(p) then stats_keys[#stats_keys + 1] = h; seen[h] = true end
    end
    for _, w in ipairs(wild) do
        if policy_armed(w.policy) and not seen[w.pattern] then
            stats_keys[#stats_keys + 1] = w.pattern; seen[w.pattern] = true
        end
    end
    -- by_gen: each policy by its generation, this feed's and the previous
    -- one's, so the header filter strips with the tracking list of the policy
    -- whose generation picked the cache key, even when a refresh landed in
    -- between (a list change issues a new generation, so gen → list is fixed).
    local by_gen = {}
    local function name(p)
        by_gen[tostring(p.gen)] = p
        if p.page_gen > 0 then by_gen[tostring(p.page_gen)] = p end
        for _, e in ipairs(p.purged or {}) do by_gen[tostring(e.gen)] = p end
    end
    for _, p in pairs(policies) do name(p) end
    for _, w in ipairs(wild) do name(w.policy) end
    _cache.prev_by_gen = _cache.by_gen
    _cache.by_gen      = by_gen
    _cache.policies   = policies
    _cache.wild       = wild
    _cache.has_any    = n > 0
    _cache.stats_keys = stats_keys
    -- has_micro: "some vhost has its micro tier armed" (mirrors has_any; the tests
    -- read it).
    _cache.has_micro = micro_n > 0
end

-- ---------------------------------------------------------------------------
-- Async refresh (identical model to cfm_h3_config.lua).

local function async_refresh_handler(premature)
    local ok, err = pcall(function()
        if premature then return end
        local body, ferr = bridge_fetch()
        _last_refresh_at = ngx.now()
        if body then
            local decoded = cjson.decode(body)
            if type(decoded) == "table" then
                rebuild_cache(decoded.entries)
                _fed_at = ngx.now()
            else
                ngx.log(ngx.WARN, "[cfm_cache] bad bridge response (not JSON)")
            end
        else
            ngx.log(ngx.WARN, "[cfm_cache] refresh failed: ", tostring(ferr),
                    " (keeping last cached policy)")
        end
    end)
    _refresh_in_progress = false
    if not ok then
        ngx.log(ngx.ERR, "[cfm_cache] refresh handler raised: ", tostring(err))
    end
end

-- Whether the policies here are about as new as the daemon's. A worker just started has none, and one that
-- had no request for a while has old ones: no time to compare with cfm-edge, which has them at once.
feed_fresh = function() return ngx.now() - _fed_at < 2 * _refresh_sec end

local function schedule_refresh_if_needed()
    if _refresh_in_progress then return end
    local now = ngx.now()
    if (now - _last_refresh_at) < _refresh_sec then return end
    _refresh_in_progress = true
    local ok, err = ngx.timer.at(0, async_refresh_handler)
    if not ok then
        _refresh_in_progress = false
        ngx.log(ngx.WARN, "[cfm_cache] could not schedule refresh timer: ", tostring(err))
    end
end

-- ---------------------------------------------------------------------------
-- Stats push: snapshot the per-vhost cache-verdict counters (cfm_cache_log)
-- and POST them to the daemon. Absolute counts; the daemon UPSERTs per vhost.

local STATS_LOCK_KEY = "cache:stats:flush_lock"

local function stats_flush_handler(premature)
    local ok, err = pcall(function()
        if premature then return end
        local ok2, cl = pcall(require, "cfm_cache_log")
        if not (ok2 and cl and cl.snapshot_vhosts) then return end
        local vhosts = cl.snapshot_vhosts(_cache.stats_keys)
        local rows = {}
        for host, counts in pairs(vhosts) do
            rows[#rows + 1] = { host = host, counts = counts }
        end
        if #rows == 0 then return end   -- nothing armed / no traffic yet
        local _, perr = bridge_push(STATS_PATH, cjson.encode({ rows = rows }))
        if perr then
            ngx.log(ngx.WARN, "[cfm_cache] stats push failed: ", tostring(perr))
        end
    end)
    _stats_flush_in_progress = false
    if not ok then
        ngx.log(ngx.ERR, "[cfm_cache] stats flush handler raised: ", tostring(err))
    end
end

-- schedule_stats_flush_if_needed: per-worker throttle + a node-wide cross-worker
-- lock (dict:add with TTL) so exactly one worker pushes per window. Fail-safe:
-- any hiccup just skips this window; the counters keep accumulating.
--
-- INVARIANT: the per-worker throttle interval and the cross-worker lock TTL are
-- BOTH _stats_sec, deliberately. A worker that loses the add() race has already
-- advanced _last_stats_flush_at, so its own throttle and the lock free up at the
-- same time and exactly one push lands per window. Keep them equal if you touch
-- either.
local function schedule_stats_flush_if_needed()
    if _stats_flush_in_progress then return end
    local now = ngx.now()
    if (now - _last_stats_flush_at) < _stats_sec then return end
    _last_stats_flush_at = now
    -- The lock lives in cfm_decisions (a large, long-lived dict), NOT
    -- cfm_cache_stats — so it can never be LRU-evicted by counter-key growth in
    -- the stats dict (which would silently halt every push).
    local sh = ngx.shared
    local d = sh and sh.cfm_decisions
    if d then
        -- add() succeeds only for the worker that wins the window; the TTL
        -- releases it after _stats_sec so the next window has a fresh race.
        local won = d:add(STATS_LOCK_KEY, 1, _stats_sec)
        if not won then return end
    end
    _stats_flush_in_progress = true
    local ok, err = ngx.timer.at(0, stats_flush_handler)
    if not ok then
        _stats_flush_in_progress = false
        ngx.log(ngx.WARN, "[cfm_cache] could not schedule stats flush: ", tostring(err))
    end
end

-- ---------------------------------------------------------------------------
-- Public API

-- policy_for: returns the policy table for the given host, or nil. Cheap path
-- when nothing is armed: short-circuits BEFORE any string work.
function _M.policy_for(host)
    if not _cache.has_any then
        schedule_refresh_if_needed()
        return nil
    end
    schedule_refresh_if_needed()
    local h = normalize_host(host)
    if h == "" then return nil end
    local p = _cache.policies[h]
    if p then return p end
    for _, w in ipairs(_cache.wild) do
        if glob_match(w.pattern, h) then return w.policy end
    end
    return nil
end

-- policy_key_for: like policy_for, but returns the CANONICAL policy KEY that
-- matched — the exact host, or the "*.suffix" pattern for a wildcard match — or
-- nil when nothing is armed for `host` (an opt-out row included — exact or
-- wildcard: it caches nothing, so it has nothing to count). Stats are keyed on THIS, never on the
-- raw request Host: under an armed wildcard (`*.example.com`) a client can send
-- unbounded distinct sub-hosts, so keying per request-host would blow the
-- cfm_cache_stats dict; keying per policy bounds cardinality to the number of
-- armed policies. Read-only (no refresh scheduling) — the log phase must not
-- drive I/O; static_gate / micro_gate / observe keep the cache fresh.
function _M.policy_key_for(host)
    if not _cache.has_any then return nil end
    local h = normalize_host(host)
    if h == "" then return nil end
    local p = _cache.policies[h]
    if p then
        if policy_armed(p) then return h end
        return nil
    end
    for _, w in ipairs(_cache.wild) do
        if glob_match(w.pattern, h) then
            -- the most specific match decides, like policy_for: an opt-out
            -- wildcard (a narrower one turned off under a broader armed one)
            -- counts nothing
            if policy_armed(w.policy) then return w.pattern end
            return nil
        end
    end
    return nil
end

-- maybe_flush_stats: public tick for the stats push, called from the HTTP-level
-- log_by_lua so it fires for ALL traffic (both the :9080 and :9043 servers) —
-- observe() runs only in the HTTPS header_filter, which would leave an HTTP-only
-- box's armed vhosts counted but never pushed. Master-gated + internally
-- throttled/locked, so calling it per request is a cheap time compare.
function _M.maybe_flush_stats()
    if not site_cache_enabled() then return end
    schedule_stats_flush_if_needed()
end

-- ---------------------------------------------------------------------------
-- Tier B micro-cache — TTL-bucket snapping (pure helper).
--
-- proxy_cache_valid is a per-LOCATION directive and is NOT variablizable
-- (verified against nginx: `proxy_cache $var` selects only the storage zone; a
-- single location's proxy_cache_valid applies to every zone it caches into). So
-- a per-vhost micro TTL is served by one internal location per bucket
-- (`@cfm_micro_<n>s`), each pinning `proxy_cache cfm_micro_<n>s;` +
-- `proxy_cache_valid 200 <n>s;`. micro_gate returns the bucket location for a
-- vhost's armed micro policy (cfm.lua ngx.execs to it); this is the mapping. A stored
-- TTL (recipe preset or operator custom) SNAPS to the nearest bucket — for herd
-- protection the gap between 7s and 8s is operationally meaningless
-- (design §5.4), so the snapped menu behaves as effectively continuous.
-- That was so until 2026-12-29, and is with a conf from before. Since then cfm-edge sets the lifetime
-- on the answer (cfm_cache_keep_v1, micro_settle below), any from 5 s to a day, and the conf has four
-- tiers by the most their pages may have: a copy nobody asks for goes with its tier's `inactive`.
local MICRO_BUCKETS = { 60, 300, 3600, 86400 } -- seconds; mirrors the declared cfm_micro_<n>s zones
local OLD_BUCKETS   = { 5, 10, 30, 60, 90, 120, 300 } -- a conf whose $cfm_micro_max is 300 or less
local MICRO_MIN, MICRO_MAX = 5, 86400
-- The largest bucket an older conf declares (see micro_gate): a conf from
-- before 2026-10-13 stops at 60s, one from before 2026-11-20 at 120s. A conf
-- since says its own largest bucket in $cfm_micro_max. (Both older sets also
-- declared 1s and 2s, which MICRO_BUCKETS no longer routes to; 5s..60s are in
-- every set.)
local LEGACY_MAX_BUCKET    = 60
local PRE_300S_MAX_BUCKET  = 120

-- micro_seconds: a stored TTL as seconds, 5 to 86400. Accepts a
-- number of seconds or a string "[+]<n><unit>" with unit s/m/h/d, as the
-- daemon's parseCacheTTL stores it ("5s", "+5s", "1m", "2h"; a bare number or
-- inner spaces, which the daemon rejects, are read as seconds); nil/empty/
-- unparseable or <=0 is the least (the safest, closest to not caching).
local TTL_UNIT_SECONDS = { [""] = 1, s = 1, m = 60, h = 3600, d = 86400 }
local function micro_seconds(ttl)
    local n
    if type(ttl) == "number" then
        n = ttl
    elseif type(ttl) == "string" then
        local q, unit = ttl:lower():match("^%s*%+?(%d+)%s*([a-z]?)%s*$")
        if q and TTL_UNIT_SECONDS[unit] then n = tonumber(q) * TTL_UNIT_SECONDS[unit] end
    end
    if not n or n <= MICRO_MIN then return MICRO_MIN end
    return n < MICRO_MAX and n or MICRO_MAX
end

-- old_seconds: how long after its lifetime an old copy may still be given while a new one is fetched (a site's
-- own choice, off unless set).
local function old_seconds(micro)
    local s = micro and type(micro.stale) == "string" and micro.stale ~= "" and micro_seconds(micro.stale)
    return s or 0
end

-- micro_bucket: the location for a lifetime in the running conf. Its tier: the first that may hold it.
-- In an older conf the nearest of its buckets, the lower at a tie, up to the largest it has.
local function micro_bucket(secs)
    local max = tonumber(ngx.var.cfm_micro_max)
    if not max then
        max = (ngx.var.cfm_sc_unsafe ~= nil) and PRE_300S_MAX_BUCKET or LEGACY_MAX_BUCKET
    end
    if max > 300 then
        for _, b in ipairs(MICRO_BUCKETS) do
            if secs <= b or b >= max then return b end
        end
    end
    local best, bestd = OLD_BUCKETS[1], math.huge
    for _, b in ipairs(OLD_BUCKETS) do
        local d = b - secs; if d < 0 then d = -d end
        if b <= max and d < bestd then best, bestd = b, d end
    end
    return best
end

-- ---------------------------------------------------------------------------
-- Tier B micro-cache — request classification.
--
-- Decides whether an ALLOWED request may be micro-cached and to which TTL
-- bucket: the REQUEST-side rails (armed, method, credentials, Range /
-- event-stream, path, panel host, cookies). micro_gate() routes on the verdict
-- under MICRO_CACHE_ENFORCE=1; observe() shows it on the debug-gated
-- X-CFM-Cache header (the dry-run burn-in surface). The RESPONSE-side rails
-- (only a 200; Set-Cookie; Cache-Control private / no-store / no-cache /
-- s-maxage=0; X-Accel-Expires 0 or @…) are enforced by the micro locations
-- at store time, and micro_mark_ttl() below mirrors them.
--
-- Cookie model (design §4.1): the bypass is NOT "the request has a Cookie
-- header". It is a positive AUTH allowlist (a named app-session cookie → bypass,
-- possibly a logged-in user) plus, for the opt-in strict_cookies vhost, an
-- IGNORE-list of cookies treated as anonymous (CFM's own cfm_* cookies — incl.
-- cfm_clearance — and common analytics/consent cookies). A cleared but
-- app-anonymous visitor (only cfm_clearance) passes these rails — that
-- post-challenge burst is what micro-cache exists to absorb; cfm.lua's Step 2b
-- (the clearance fast path) is a micro entry (design §5.5.1).

-- Exact lowercase auth-cookie names + name PREFIX / SUFFIX families. A request
-- carrying any of these bypasses micro-cache (never stored), on every vhost.
-- Bias toward OVER-inclusion: a false bypass only costs a cache miss, while a
-- missed session cookie would serve one user's page to another. The set
-- is PHP/cPanel-primary (the fleet) plus the mainstream non-PHP session cookies;
-- a stack with an unlisted session-cookie name still relies on the response-side
-- rails (Set-Cookie / Cache-Control: private) and the opt-in strict_cookies.
local MICRO_AUTH_EXACT = {
    -- PHP / cPanel ecosystem
    ["phpsessid"] = true, ["cpsession"] = true, ["whmsession"] = true,
    ["roundcube_sessid"] = true, ["roundcube_sessauth"] = true,
    ["laravel_session"] = true, ["ci_session"] = true, ["xsrf-token"] = true,
    ["horde"] = true,
    -- mainstream non-PHP stacks
    ["ocsessid"] = true,          -- OpenCart
    ["frontend"] = true,          -- Magento 1
    ["private_content_version"] = true, -- Magento 2 (per-customer blocks)
    ["moodlesession"] = true,     -- Moodle
    ["edd_items_in_cart"] = true, -- Easy Digital Downloads
    ["sid"] = true, ["token"] = true, ["auth"] = true,
    -- CSRF cookies whose token the page renders (Yii2 / Express csurf _csrf,
    -- Django csrftoken, CakePHP csrfToken): a stored page would hand one
    -- visitor's token to the next, whose first form POST then fails
    ["_csrf"] = true, ["csrftoken"] = true,
    -- a page that varies on a language / currency cookie without Vary
    ["wp-wpml_current_language"] = true, ["_icl_current_language"] = true,
    ["wmc_current_currency"] = true, ["woocs_current_currency"] = true,
    ["aelia_cs_selected_currency"] = true,
    -- consent / age-gate cookies the plugin reads SERVER-side (no Set-Cookie on
    -- the GETs that carry them, no Vary): Cookie Notice prints the consented
    -- scripts only when cookie_notice_accepted / hu-consent says so, CookieYes
    -- legacy when viewed_cookie_policy is set (its cookielawinfo-checkbox-*
    -- are set for every visitor on the first view, so they are not listed),
    -- Moove GDPR on moove_gdpr_popup, Complianz on cmplz_* (prefix below; a
    -- vhost whose pages do not change with it may let it by: consent_name), Age
    -- Gate (PHP mode) on age_gate / age_gate_failed (prefix below). A stored
    -- copy would hand one visitor's consent (or age) to everyone.
    ["cookie_notice_accepted"] = true, ["hu-consent"] = true,
    ["viewed_cookie_policy"] = true, ["moove_gdpr_popup"] = true,
    -- mainstream non-PHP stacks
    ["jsessionid"] = true,        -- Java / Tomcat / JSP
    ["asp.net_sessionid"] = true, -- classic ASP.NET
    ["connect.sid"] = true,       -- Express / Node
    ["sessionid"] = true,         -- Django
}
local MICRO_AUTH_PREFIX = {
    "wordpress_logged_in_", "wordpress_sec_", "wp-postpass_", "comment_author_",
    "woocommerce_", "wp_woocommerce_session_", "wp_edd_session_", "prestashop-",
    "horde_", "mage-", "cmplz_", "age_gate",
    "sess", "ssess",              -- Drupal SESS<hash> / SSESS<hash>, and any sess*
    ".aspnetcore.",               -- ASP.NET Core session/antiforgery/auth
}
-- SUFFIX families: the `*_session` convention (Rails `_<app>_session`, and the
-- generic framework pattern) and `*_sid`. Redundant-but-harmless with the exact
-- _session names above.
local MICRO_AUTH_SUFFIX = { "_session", "_sid" }
-- Names a list above would catch that are known NOT to be sessions: WooCommerce
-- Order Attribution (default since 8.5) sets sbjs_session client-side on every
-- page and never reads it server-side — it would make every returning shopper
-- bypass. A per-vhost auth_cookies entry still wins.
local MICRO_AUTH_EXEMPT = { ["sbjs_session"] = true }
-- The __Host- / __Secure- cookie prefixes (RFC 6265bis) are stripped before
-- matching, so __Host-PHPSESSID is PHPSESSID.
local COOKIE_NAME_PREFIXES = { "__host-", "__secure-" }
-- Ignore-list (consulted ONLY under strict_cookies): a strict vhost bypasses on
-- ANY cookie not matched here. cfm_ covers cfm_clearance + every CFM-set cookie;
-- the rest are common non-session analytics/consent cookies.
local MICRO_IGNORE_EXACT = {
    ["_ga"] = true, ["_gid"] = true, ["_fbp"] = true, ["_gat"] = true,
    ["euconsent"] = true, ["euconsent-v2"] = true,
}
local MICRO_IGNORE_PREFIX = {
    "cfm_", "_ga_", "_gat", "_gcl_", "_gac_", "_dc_gtm_",
    "__cmp", "_hj",
}

-- cookie_key: a cookie name as the app sees it, so a session cookie cannot be
-- smuggled past the lists in a form the app still reads. PHP reads "a[b]" as
-- the array a and turns " ", "." and a lone "[" into "_" when it builds
-- $_COOKIE (wordpress.logged.in_x is wordpress_logged_in_x to WordPress);
-- PHP before 7.2.34 / 7.3.23 / 7.4.11 (still served as EOL MultiPHP
-- versions) also URL-decoded the name first ("+" is a space, %xx a byte, a
-- NUL ends it, leading spaces are skipped), and Rack <= 2.1 decoded %xx.
-- Current PHP does not decode, so
-- decoding here only ever over-includes (a cache miss). Then lowercased and a
-- __Host- / __Secure- prefix stripped. The lists are normalised the same way
-- at load (connect.sid and .aspnetcore. still match). Linear: plain finds and
-- single-class gsubs only (the name comes from the client).
local function hex_byte(h) return string.char(tonumber(h, 16)) end
local function cookie_key(name)
    local n = name
    if n:find("+", 1, true) then n = n:gsub("%+", " ") end
    if n:find("%", 1, true) then n = n:gsub("%%(%x%x)", hex_byte) end
    local z = n:find("\0", 1, true)
    if z then n = n:sub(1, z - 1) end
    -- PHP skips leading spaces of the (decoded) name: +PHPSESSID is PHPSESSID
    if n:byte(1) == 32 then
        local s = n:find("[^ ]")
        n = s and n:sub(s) or ""
    end
    local b = n:find("[", 1, true)
    if b and n:find("]", b, true) then n = n:sub(1, b - 1) end
    n = n:lower()
    if n:find("[ %.%[]") then n = n:gsub("[ %.%[]", "_") end
    for _, cp in ipairs(COOKIE_NAME_PREFIXES) do
        if n:sub(1, #cp) == cp then return n:sub(#cp + 1) end
    end
    return n
end
local function norm_set(t)
    local out = {}
    for k, v in pairs(t) do out[cookie_key(k)] = v end
    return out
end
local function norm_list(t)
    local out = {}
    for i, v in ipairs(t) do out[i] = cookie_key(v) end
    return out
end
MICRO_AUTH_EXACT    = norm_set(MICRO_AUTH_EXACT)
MICRO_AUTH_PREFIX   = norm_list(MICRO_AUTH_PREFIX)
MICRO_AUTH_SUFFIX   = norm_list(MICRO_AUTH_SUFFIX)
MICRO_IGNORE_EXACT  = norm_set(MICRO_IGNORE_EXACT)
MICRO_IGNORE_PREFIX = norm_list(MICRO_IGNORE_PREFIX)

-- Names that CONTAIN one of these are auth / anti-forgery cookies whatever the
-- framework calls them (CodeIgniter csrf_cookie_name, Yii YII_CSRF_TOKEN, …):
-- a page renders their token, so a stored copy would be the next visitor's.
local MICRO_AUTH_CONTAINS = { "csrf", "xsrf" }

local function name_matches(lname, exact, prefixes, suffixes, contains)
    if exact[lname] then return true end
    if contains then
        for _, c in ipairs(contains) do
            if lname:find(c, 1, true) then return true end
        end
    end
    for _, p in ipairs(prefixes) do
        if lname:sub(1, #p) == p then return true end
    end
    if suffixes then
        for _, s in ipairs(suffixes) do
            if #lname >= #s and lname:sub(-#s) == s then return true end
        end
    end
    return false
end

-- micro_cookie_verdict: classify a request's Cookie header. Returns
-- (anonymous:bool, reason:string|nil). Anonymous (cacheable) when no auth cookie
-- is present and — under strict — every cookie name is ignore-listed. Cookies
-- are split on ';' FIRST, then the name taken before the first '=' (inner
-- spaces included, outer ones trimmed), so a value that itself contains '='
-- (base64/JWT) can never fabricate a phantom name; the name is then compared
-- as cookie_key() sees it. extra_auth is an optional {cookie_key=true} set of
-- per-vhost auth cookies. The header is client input of up to 64 KB, so
-- everything here is linear (plain finds; no pattern that backtracks — an
-- anchored "%s*…-%s*=" form was cubic in a run of spaces and could pin a
-- worker for minutes), and a header over MICRO_COOKIE_MAX bytes is simply not
-- micro-cached.
local MICRO_COOKIE_MAX = 8192
local function cookie_name(pair)
    local eq = pair:find("=", 1, true)
    local raw = eq and pair:sub(1, eq - 1) or pair
    local s = raw:find("%S")
    if not s then return nil end
    local e = #raw
    while e > s and raw:find("^%s", e) do e = e - 1 end
    return raw:sub(s, e)
end
-- tracking_name: set below (setcookie_is_tracking); micro_cookie_verdict reads
-- it under strict so a returning visitor carrying a tracking cookie the
-- response side would strip (_ttp, the vhost's own) is not refused for it.
local tracking_name
-- consent_name: set below; a consent cookie the site's own list lets by.
local consent_name
local function micro_cookie_verdict(cookie_header, strict, extra_auth, pol)
    if not cookie_header or cookie_header == "" then return true, nil end
    if #cookie_header > MICRO_COOKIE_MAX then return false, "cookie-size" end
    for pair in cookie_header:gmatch("[^;]+") do
        local name = cookie_name(pair)
        if name and name ~= "" then
            local lname = cookie_key(name)
            local consent = consent_name(name, lname, pol)
            if not consent and ((not MICRO_AUTH_EXEMPT[lname]
                and name_matches(lname, MICRO_AUTH_EXACT, MICRO_AUTH_PREFIX, MICRO_AUTH_SUFFIX, MICRO_AUTH_CONTAINS))
               or (extra_auth and extra_auth[lname])) then
                return false, "auth:" .. name:sub(1, 64)
            end
            if strict and not consent and not name_matches(lname, MICRO_IGNORE_EXACT, MICRO_IGNORE_PREFIX)
               and not (tracking_name and tracking_name(name, pol)) then
                return false, "strict:" .. name:sub(1, 64)
            end
        end
    end
    return true, nil
end

-- Response-side tracking cookies (Tier B only). A response whose Set-Cookie
-- headers ALL name one of these is still micro-cached (the lines themselves
-- are removed from every micro response): the micro locations
-- ignore Set-Cookie for nginx's own store decision and put $cfm_sc_unsafe on
-- proxy_no_cache instead, and the HTTPS server's header filter
-- (micro_setcookie_filter) clears $cfm_sc_unsafe and REMOVES those headers on
-- every micro response, fetched or served from cache, so no visitor is ever
-- handed another visitor's identifier. Any other cookie (a session, a cart, a
-- login, a consent or currency choice, a name it cannot parse) keeps
-- $cfm_sc_unsafe at its fail-closed "1": not stored, and its Set-Cookie reaches
-- the visitor untouched. Why: Facebook for WooCommerce and similar plugins set
-- _fbp server-side on EVERY page, so before this no page of such a site could
-- be micro-cached (titan/earth 2026-10-13). Deliberately narrow — identifiers
-- that only an analytics script reads, never the app: Meta's _fbp/_fbc and
-- Google's _ga/_ga_<ID>/_gid/_gat/_gcl_{au,aw,dc,gb,gf,ha,gs}, TikTok's
-- first-party _ttp/ttclid/ttcsid/ttcsid_<pixel code>, Pinterest's
-- _pin_unauth/_epik/_derived_epik and Microsoft UET's _uetsid/_uetvid/
-- _uetmsclkid — each from its vendor's own cookie table (TikTok "About using
-- cookies with TikTok Pixel", Pinterest "Pinterest tag parameters and
-- cookies", Microsoft Advertising's UET help), never from memory. Pinterest's
-- _pinterest_sess / _pinterest_ct* (a Pinterest login) and _routing_id (a name
-- an app could use) are left out on purpose. A vhost adds its own names
-- through the policy's tracking_cookies (setcookie_vhost_tracking). It is NOT the request
-- ignore-list above (cfm_* and consent cookies are not here: an origin that
-- sets one of those is telling the visitor something per visitor). The
-- challenge's own cookies (cfm_clearance[_p<port>], cfm_ok, cfm_chal) never get this far
-- from an origin: cfm-edge's cfm_clear_guard removes those lines before any Lua
-- sees them, on every response, HIT included.
-- Matched on the name AS THE BROWSER STORES IT: case-sensitive (a cookie
-- named _FBP is not Meta's), after a __Secure- / __Host- prefix, never through
-- cookie_key() (PHP's request-side readings: "_ga.sid" or "_ga%20" is not
-- Google's). A name must be [A-Za-z0-9_-] only.
local MICRO_SETCOOKIE_TRACKING_EXACT = {
    ["_fbp"] = true, ["_fbc"] = true,
    ["_ga"] = true, ["_gid"] = true, ["_gat"] = true,
    -- Google Ads / Floodlight conversion linker
    ["_gcl_au"] = true, ["_gcl_aw"] = true, ["_gcl_dc"] = true, ["_gcl_gb"] = true,
    ["_gcl_gf"] = true, ["_gcl_ha"] = true, ["_gcl_gs"] = true,
    -- TikTok Pixel (first-party; ttcsid_<pixel code> below)
    ["_ttp"] = true, ["ttclid"] = true, ["ttcsid"] = true,
    -- Pinterest tag
    ["_pin_unauth"] = true, ["_epik"] = true, ["_derived_epik"] = true,
    -- Microsoft Advertising UET
    ["_uetsid"] = true, ["_uetvid"] = true, ["_uetmsclkid"] = true,
}

-- setcookie_name: the cookie name of ONE Set-Cookie header value (RFC 6265
-- §5.2: the name-value pair is everything before the first ';', the name what
-- precedes its first '='). nil when that pair has no '=', an empty name, a
-- name outside [A-Za-z0-9_-], or a ',' anywhere in it: a line joining several
-- cookies ("_fbp=x, wordpress_logged_in_y=z") is never read as its first one.
-- Linear: plain finds, one anchored single-class match on a short name.
local function setcookie_name(line)
    if type(line) ~= "string" then return nil end
    local semi = line:find(";", 1, true)
    local pair = semi and line:sub(1, semi - 1) or line
    if not pair:find("=", 1, true) or pair:find(",", 1, true) then return nil end
    local name = cookie_name(pair)
    if not name or name == "" or #name > 128 or name:find("[^%w_%-]") then return nil end
    return name
end

-- policy_auth_set: the policy's per-vhost auth_cookies as a {cookie_key=true}
-- set (nil when it has none), memoised on the policy table (rebuilt on every
-- feed refresh).
local function policy_auth_set(pol)
    if type(pol) ~= "table" then return nil end
    local extra = pol._auth_set
    if extra == nil and type(pol.auth_cookies) == "table" then
        extra = {}
        for _, nm in ipairs(pol.auth_cookies) do
            if type(nm) == "string" then extra[cookie_key(nm)] = true end
        end
        pol._auth_set = extra
    end
    return extra
end

-- policy_tracking: the policy's per-vhost tracking_cookies, compiled once per
-- feed refresh into { exact = {name=true}, prefix = {"p", …} } (a name ending
-- in "*" is a prefix). Only names of [A-Za-z0-9_-] (a prefix of at least 3)
-- are kept: anything else could never match a name setcookie_name returns,
-- and the daemon refuses it anyway. false when the policy has none.
local function policy_tracking(pol)
    if type(pol) ~= "table" then return false end
    local t = pol._track
    if t ~= nil then return t end
    t = false
    if type(pol.tracking_cookies) == "table" then
        local exact, prefix = {}, {}
        for _, nm in ipairs(pol.tracking_cookies) do
            if type(nm) == "string" then
                if nm:sub(-1) == "*" then
                    local p = nm:sub(1, -2)
                    if #p >= 3 and #p <= 128 and not p:find("[^%w_%-]") then prefix[#prefix + 1] = p end
                elseif nm ~= "" and #nm <= 128 and not nm:find("[^%w_%-]") then
                    exact[nm] = true
                end
            end
        end
        if next(exact) or #prefix > 0 then t = { exact = exact, prefix = prefix } end
    end
    pol._track = t
    return t
end

-- The daemon's own session shapes (site_cache.go siteCacheTrackingSession*,
-- pinned equal by TestSiteCacheTrackingEdgeMirrorsDaemonWords): a vhost entry
-- is checked by the daemon only as written, so a prefix such as "_app*" is
-- accepted there, and the NAME it matches here ("_app_login", "_app_token")
-- must be refused here. Checked on cookie_key(name).
local VHOST_TRACKING_SESSION_WORDS = {
    "sessid", "auth", "login", "logged", "token", "csrf", "xsrf", "cart",
    "wordpress", "woocommerce", "cfm_", "nonce", "remember",
}
local VHOST_TRACKING_SESSION_PREFIXES = {
    "sess", "ssess", "wp_", "wp-", "age_gate", "cmplz_", "horde", "mage-", "prestashop-",
}
local VHOST_TRACKING_SESSION_EXACT = {
    ["sid"] = true, ["frontend"] = true, ["private_content_version"] = true, ["cpsession"] = true,
    ["whmsession"] = true, ["moodlesession"] = true, ["jsessionid"] = true,
    ["cookie_notice_accepted"] = true, ["hu-consent"] = true, ["viewed_cookie_policy"] = true,
    ["moove_gdpr_popup"] = true, ["_icl_current_language"] = true, ["wmc_current_currency"] = true,
    ["woocs_current_currency"] = true, ["aelia_cs_selected_currency"] = true,
}
local VHOST_TRACKING_SESSION_SUFFIXES = { "_session", "_sid" }

-- setcookie_vhost_tracking: is name (prefix already stripped) on the vhost's
-- own tracking_cookies? Never for a name the request-side auth rails would
-- call a session (the built-in lists, the vhost's auth_cookies) or a cfm_*
-- cookie: a list entry such as "wordpress_logged_in_*" or "PHPSESSID" is
-- ignored here, whatever the daemon let through. Case-sensitive, as the
-- browser stores the name.
local function setcookie_vhost_tracking(name, pol)
    local t = policy_tracking(pol)
    if not t then return false end
    local hit = t.exact[name]
    if not hit then
        for _, p in ipairs(t.prefix) do
            if name:sub(1, #p) == p then hit = true; break end
        end
    end
    if not hit then return false end
    local k = cookie_key(name)
    if k:sub(1, 4) == "cfm_" then return false end
    if VHOST_TRACKING_SESSION_EXACT[k]
       or name_matches(k, {}, VHOST_TRACKING_SESSION_PREFIXES, VHOST_TRACKING_SESSION_SUFFIXES,
                       VHOST_TRACKING_SESSION_WORDS) then
        return false
    end
    if not MICRO_AUTH_EXEMPT[k]
       and name_matches(k, MICRO_AUTH_EXACT, MICRO_AUTH_PREFIX, MICRO_AUTH_SUFFIX, MICRO_AUTH_CONTAINS) then
        return false
    end
    local auth = policy_auth_set(pol)
    if auth and auth[k] then return false end
    return true
end

-- setcookie_is_tracking: PURE (but for the memo on pol). A name from
-- setcookie_name; pol (optional) is the vhost's policy, whose own
-- tracking_cookies count too.
local function setcookie_is_tracking(name, pol)
    local l = name:lower()
    if l:sub(1, 9) == "__secure-" then name = name:sub(10)
    elseif l:sub(1, 7) == "__host-" then name = name:sub(8) end
    if MICRO_SETCOOKIE_TRACKING_EXACT[name] then return true end
    -- GA4: _ga_<measurement id>, the id upper-case letters and digits as Google
    -- writes it (so not "_ga_session")
    if name:sub(1, 4) == "_ga_" and name:sub(5):find("^[A-Z0-9]+$") then return true end
    -- TikTok: ttcsid_<pixel code>, the code upper-case letters and digits
    if name:sub(1, 7) == "ttcsid_" and name:sub(8):find("^[A-Z0-9]+$") then return true end
    if pol and setcookie_vhost_tracking(name, pol) then return true end
    return false
end

-- strict's request-side ignore: a name the response side strips counts as
-- analytics too (the auth rails ran first, and setcookie_vhost_tracking
-- refuses session shapes). Only names a browser would store ([A-Za-z0-9_-]).
tracking_name = function(name, pol)
    if type(name) ~= "string" or #name > 128 or name:find("[^%w_%-]") then return false end
    return setcookie_is_tracking(name, pol)
end

-- consent_name: is this request cookie one of Complianz' (cmplz_*), and does the
-- vhost's own tracking_cookies let it by? By default it makes the visitor pass by
-- the page cache, because Complianz CAN render a page by the visitor's answer. On
-- a site where it does not, the operator lists "cmplz_*" (or exact names). Only
-- an entry that itself starts with cmplz_, only a name spelled as the plugin
-- writes it, never one with a session word (VHOST_TRACKING_SESSION_WORDS, _session,
-- _sid) or on the vhost's auth_cookies. Requests only: a Set-Cookie of one stays the site's own
-- (setcookie_vhost_tracking refuses it), so that answer is not stored and the
-- line reaches the visitor. lname: cookie_key(name).
local CONSENT_PREFIX = "cmplz_"
consent_name = function(name, lname, pol)
    if name:sub(1, #CONSENT_PREFIX) ~= CONSENT_PREFIX or not pol then return false end
    if #name > 128 or name:find("[^%w_%-]") then return false end
    local t = policy_tracking(pol)
    if not t then return false end
    local hit = t.exact[name]
    if not hit then
        for _, p in ipairs(t.prefix) do
            if p:sub(1, #CONSENT_PREFIX) == CONSENT_PREFIX and name:sub(1, #p) == p then hit = true; break end
        end
    end
    if not hit or name_matches(lname, {}, {}, VHOST_TRACKING_SESSION_SUFFIXES, VHOST_TRACKING_SESSION_WORDS) then
        return false
    end
    local auth = policy_auth_set(pol)
    return not (auth and auth[lname])
end

-- setcookie_tracking_only: PURE. true when every Set-Cookie value (a string, or
-- the table ngx.header returns for several) names a tracking cookie; false for
-- any other or unreadable one, and for nil / an empty table (there is nothing
-- to strip, the caller handles "no Set-Cookie" itself).
local function setcookie_tracking_only(sc, pol)
    local lines = type(sc) == "table" and sc or { sc }
    if #lines == 0 then return false end
    for _, l in ipairs(lines) do
        local name = setcookie_name(l)
        if not name or not setcookie_is_tracking(name, pol) then return false end
    end
    return true
end

-- micro_setcookie_filter: header-filter hook (the HTTPS server's
-- header_filter_by_lua_block; a location-level one would replace that block,
-- check_site_cache_config.sh refuses it). Acts only on a response a
-- @cfm_micro_<n>s location produced ($cfm_upstream "cfm_apache_micro"):
--   * every tracking Set-Cookie line is REMOVED, always — whatever else the
--     response carries, fetched or served from cache. A stored copy keeps the
--     first fetch's tracking line (nginx stores the origin's headers), and a
--     line added to the request before the micro exec must not turn a HIT
--     into "not tracking-only" and let that stored line out.
--   * $cfm_sc_unsafe = "" when nothing else is left (no Set-Cookie, or only
--     tracking ones); any other or unreadable line stays, untouched, and keeps
--     the fail-closed "1".
-- nginx tests proxy_no_cache after the header filters ran (verified on nginx
-- 1.24 + lua-nginx-module 0.10.26), so this decides the
-- store. An error here leaves "1" and the headers as sent: nothing stored. The
-- micro cache key carries "sc1|" so an older conf without this filter (a
-- downgrade) can never HIT an entry stored with a tracking line in it.
-- The lines are read with ngx.resp.get_headers(0): an ngx.header read stops at
-- 100 values (lua-resty-core MAX_HEADER_VALUES), so 100 tracking lines before a
-- login cookie read as "tracking only" — the page was stored and the login
-- line, assigned back from the truncated list, dropped. Where only ngx.header
-- exists (a mock, an old module) a list of 100 or more is left alone, unsafe.
local SETCOOKIE_READ_CAP = 100

-- MICRO_KEY_MARK goes in front of the purge generation in a micro cache key
-- ($cfm_cache_gen: "t2<gen>", a crawler "ct2<gen>"). A copy stored while a
-- tracking name was on the built-in list still holds the origin's line for
-- it, and only a Lua that knows the name strips it on a HIT; a Lua rolled back
-- to before 2026-12-15 (TikTok / Pinterest / UET) uses the bare generation and
-- so never HITs such a copy. Bump it whenever the built-in list grows. The
-- conf's "sc1|" marker covers a conf rollback the same way.
local MICRO_KEY_MARK = "t2"
local function response_setcookie()
    local resp = ngx.resp
    if resp and resp.get_headers then
        local h = resp.get_headers(0)
        if type(h) ~= "table" then return nil, false, "setcookie:unreadable" end
        return h["set-cookie"], true
    end
    local sc = ngx.header["Set-Cookie"]
    if type(sc) == "table" and #sc >= SETCOOKIE_READ_CAP then return sc, false, "setcookie:too-many" end
    return sc, true
end

-- edge_setcookie_lines: the Set-Cookie lines CFM's edge added itself to this
-- response (cfm.lua append_set_cookie records each, "\n"-joined, in
-- $cfm_edge_sc: the refreshed cfm_clearance of the Step 2b fast path), as a
-- set of exact lines, or nil. A line only counts when it is EXACTLY what the
-- edge set: an origin cannot guess a freshly minted clearance value, so it can
-- never exempt a cookie of its own this way.
local function edge_setcookie_lines(v)
    local e = v.cfm_edge_sc
    if type(e) ~= "string" or e == "" then return nil end
    local set = {}
    for l in e:gmatch("[^\n]+") do set[l] = true end
    return set
end

-- micro_policy_for_response: the policy whose generation micro_gate put in
-- the cache key ($cfm_cache_gen = ["c"] .. MICRO_KEY_MARK .. gen), from this
-- feed or the previous one; else the host's current policy. A feed refresh
-- between the access phase and this filter must not strip a stored copy with
-- a newer, shorter list (or none) and let its tracking line out.
local function micro_policy_for_response(v)
    local g = v.cfm_cache_gen
    if type(g) == "string" then
        if g:sub(1, 1) == "c" then g = g:sub(2) end
        if g:sub(1, #MICRO_KEY_MARK) == MICRO_KEY_MARK then
            g = g:sub(#MICRO_KEY_MARK + 1)
            local p = (_cache.by_gen and _cache.by_gen[g]) or (_cache.prev_by_gen and _cache.prev_by_gen[g])
            if p then return p end
        end
    end
    return _M.policy_for(v.host)
end

-- The version of the policy a micro request was let in by; nil when it cannot be read.
local function policy_gen(v)
    local g = type(v.cfm_cache_gen) == "string" and v.cfm_cache_gen:match("^c?" .. MICRO_KEY_MARK .. "(%d+)$")
    return g and tonumber(g)
end
local function set_native_answer(n)
    local ctx = ngx.ctx
    if type(ctx) == "table" then ctx.cfm_micro_native = n end
end
-- Whether this worker has the policy with that version, or had it before its last feed.
local function lua_knows(gen)
    local g = gen and tostring(gen)
    return g ~= nil and ((_cache.by_gen and _cache.by_gen[g]) or (_cache.prev_by_gen and _cache.prev_by_gen[g])) ~= nil
end
-- set_sc_why: hand the Set-Cookie reason to micro_note (log phase) and the
-- debug stamp (observe, later in the same header filter) through ngx.ctx,
-- which survives from the header filter to the log phase of the request.
local function set_sc_why(why)
    local ctx = ngx.ctx
    if type(ctx) == "table" then ctx.cfm_micro_sc_why = why end
end
local function get_sc_why()
    local ctx = ngx.ctx
    return type(ctx) == "table" and ctx.cfm_micro_sc_why or nil
end

-- Which Set-Cookie lines of a micro response stay, and whether they keep it out of the cache. Returns
-- cfm-edge's word when that is what counted.
local function filter_setcookie(v)
    -- cfm-edge's word on the whole answer, taken before a line is taken out here
    local n
    local gen = policy_gen(v)
    if nat then
        n = nat.answer(gen, v.cfm_edge_sc, false) or nil
        -- The side that has the policy the request was let in by, also when the switch was turned in
        -- between: the other's list may be another one, and let a stored tracking line out.
        local theirs = n and n.gen == gen
        if theirs and (native_decides() or not lua_knows(gen)) or n and native_decides() and not lua_knows(gen) then
            n = nat.answer(gen, v.cfm_edge_sc, true)
            if not n then return nil end -- it is not stored
            if n.site > 0 then
                set_sc_why(n.why:sub(1, 9) == "setcookie" and n.why or "setcookie")
            else
                v.cfm_sc_unsafe = ""
            end
            return n
        end
        set_native_answer(n)
    end
    local sc, complete, incomplete_why = response_setcookie()
    if not complete then
        set_sc_why(incomplete_why)
        return
    end
    if sc == nil or (type(sc) == "table" and #sc == 0) then
        v.cfm_sc_unsafe = ""
        if nat then nat.compare_tracking(0, n, gen) end
        return
    end
    local lines = type(sc) == "table" and sc or { sc }
    local edge = edge_setcookie_lines(v)
    -- the vhost's own tracking_cookies count too (nil: the built-in list only)
    local pol = micro_policy_for_response(v)
    -- keep: every line but the tracking ones (stripped from every micro
    -- response); unsafe: the kept lines the edge did not set itself. The edge's
    -- own lines stay on the response but never make it unstorable. The first
    -- unsafe line's cookie NAME is why the response is not stored
    -- (micro_note's mark, mwhy=, the debug stamp); "?" for an unreadable one.
    local keep, unsafe, why = {}, 0, nil
    for _, l in ipairs(lines) do
        local name = setcookie_name(l)
        if not (name and setcookie_is_tracking(name, pol)) then
            keep[#keep + 1] = l
            if not (edge and edge[l]) then
                unsafe = unsafe + 1
                if not why then why = "setcookie:" .. (name or "?") end
            end
        end
    end
    if why then set_sc_why(why) end
    if nat then nat.compare_tracking(#lines - #keep, n, gen) end
    if #keep < #lines then
        if #keep == 0 then ngx.header["Set-Cookie"] = nil
        elseif #keep == 1 then ngx.header["Set-Cookie"] = keep[1]
        else ngx.header["Set-Cookie"] = keep end
    end
    if unsafe == 0 then v.cfm_sc_unsafe = "" end
end

local micro_settle -- below: how long the answer is kept, or that an old copy goes
function _M.micro_setcookie_filter()
    local v = ngx.var
    if v.cfm_upstream ~= "cfm_apache_micro" then return end
    -- An old copy given at once and the fetch behind it (a subrequest) share these variables, and this filter
    -- runs for both: what it said of the copy's cookies must not let the fetched page's own be stored.
    if v.cfm_sc_unsafe ~= nil then v.cfm_sc_unsafe = "1" end
    local n = filter_setcookie(v)
    if nat then micro_settle(v, n) end
end

-- Request paths never micro-cached even for an anonymous client. A plain
-- /.well-known/ fetch is routed to origin at cfm.lua Step 0a1; the rest of the
-- prefix (a query, a POST, a script) takes the normal pipeline since
-- 2026-10-09 and can reach the Step 4 allow, so it is listed here (webfinger,
-- an app routed under it). /acctxfer* (cPanel account transfer) does reach an
-- allow and must not be cached. The admin / login / *.php paths
-- go to the no-buffer passthrough location, which never routes to micro (only
-- `location /` sets $cfm_micro_conf to "1"); they are listed again so the rail
-- does not rest on the conf's location regex alone, and the rail also covers
-- what that regex misses (other script extensions, PATH_INFO URLs). Matched on
-- the decoded, lowercased path (nginx matches that location case-insensitively).
local MICRO_PATH_PREFIX = {
    "/.well-known/", "/acctxfer", "/wp-admin", "/administrator/", "/admin/", "/sysadmin/",
    "/___proxy_subdomain_",       -- cPanel's proxy-subdomain paths (panel services)
}
-- A path segment that names a PHP script: the script extensions the static-asset
-- location excludes (php, php<digit>, phtml, pht, phar), at the end of the path
-- or followed by "/" (PATH_INFO: /index.php/checkout/cart, /wp-login.php/).
local function script_ext(ext)
    return ext == "php" or ext == "phtml" or ext == "pht" or ext == "phar"
        or ext:match("^php%d$") ~= nil
end
local function micro_path_blocked(uri)
    if type(uri) ~= "string" then return false end
    local u = uri:lower()
    for _, pfx in ipairs(MICRO_PATH_PREFIX) do
        if u:sub(1, #pfx) == pfx then return true end
    end
    -- wp-login.php, xmlrpc.php, wp-cron.php and every other script
    for ext in u:gmatch("%.([a-z0-9]+)/") do
        if script_ext(ext) then return true end
    end
    local last = u:match("%.([a-z0-9]+)$")
    return last ~= nil and script_ext(last)
end

-- micro_args_blocked: a WordPress cron spawn (ALTERNATE_WP_CRON sends the
-- visitor through ?doing_wp_cron=<ts>) runs the cron in that request; the
-- WordPress REST ?_envelope moves the response headers into the body, so a
-- session token handed out in a header (Cart-Token) would reach a stored
-- body past the response-header rail.
local function micro_args_blocked(args)
    if type(args) ~= "string" then return false end
    local a = args:lower()
    return a:find("doing_wp_cron", 1, true) ~= nil or a:find("_envelope", 1, true) ~= nil
end

-- micro_decision: PURE. Given the vhost policy + request facets, return
-- (cacheable:bool, bucket:int|nil, reason:string). reason is a compact,
-- greppable token for the observe header and a future stat key.
--
-- r is a table of request facets: method, uri (the path), args, host, cookie,
-- auth (Authorization), range (Range), accept (Accept), fragment (truthy when
-- a partial-page request header is present), cred_header (truthy when a
-- credential-style request header is present). Besides the rails
-- below, it bypasses:
--   * a Range request — nginx strips Range upstream when caching and fetches
--     the whole page; micro is for plain page loads;
--   * Accept: text/event-stream — a micro location buffers the response, so a
--     Server-Sent-Events stream would be held back until it ends;
--   * a partial-page request (r.fragment: X-Requested-With, X-PJAX, HX-Request,
--     Turbo-Frame or X-Inertia present) — apps answer those with a fragment,
--     usually without Vary, and a stored fragment would be every visitor's
--     page for the bucket TTL;
--   * a credential in a request header other than Authorization (r.cred_header:
--     Cart-Token — the WooCommerce Store API's headless session, whose cart /
--     checkout GETs carry no Cache-Control before WooCommerce 10.6 —,
--     WooCommerce-Session (WooGraphQL), X-WP-Nonce, X-Api-Key, X-Auth-Token,
--     X-Access-Token): the answer belongs to that client (one customer's cart,
--     address and token would be everyone's);
--   * a panel / webmail / service host (panel_host).
--
-- auth_header is the request's Authorization value. Any non-empty value means
-- the origin may answer per-credential (HTTP basic auth — cPanel Directory
-- Privacy — or a bearer token), and nginx does NOT treat Authorization as a
-- cache bypass on its own: a stored 200 would be replayed to anonymous
-- visitors. So a credentialed request is never routed to micro-cache. The
-- cache locations also carry $cfm_req_auth (a map on $http_authorization:
-- any non-empty value, "0" included) on proxy_cache_bypass + proxy_no_cache
-- (the conf-side rail that covers Tier A too); this is the request-side half,
-- so a credentialed request does not even take the buffered micro path.
local function micro_decision(pol, r)
    if type(pol) ~= "table" or type(pol.micro) ~= "table" or not pol.micro.on then
        return false, nil, "unarmed"
    end
    if type(r) ~= "table" then r = {} end
    if r.method ~= "GET" and r.method ~= "HEAD" then
        return false, nil, "method"
    end
    if type(r.auth) == "string" and r.auth ~= "" then
        return false, nil, "authorization"
    end
    if type(r.range) == "string" and r.range ~= "" then
        return false, nil, "range"
    end
    if type(r.accept) == "string" and r.accept:lower():find("text/event-stream", 1, true) then
        return false, nil, "event-stream"
    end
    if r.fragment then
        return false, nil, "fragment"
    end
    if r.cred_header then
        return false, nil, "credential-header"
    end
    if micro_path_blocked(r.uri) or micro_args_blocked(r.args) then
        return false, nil, "path"
    end
    if panel_host(r.host) then
        return false, nil, "panel"
    end
    -- per-policy work is memoised on the policy table (rebuilt on every feed
    -- refresh), not redone per request
    local extra = policy_auth_set(pol)
    local anon, why = micro_cookie_verdict(r.cookie, pol.strict_cookies, extra, pol)
    if not anon then
        return false, nil, why
    end
    local bucket = pol._bucket
    if bucket == nil then
        bucket = micro_seconds(pol.micro.ttl)
        pol._bucket = bucket
    end
    return true, bucket, "ok"
end

-- ---------------------------------------------------------------------------
-- Tier B remember-uncacheable (nginx has no hit-for-pass).
--
-- A micro key whose response cannot be stored (non-200, Set-Cookie, Cache-
-- Control private/no-store/no-cache/s-maxage=0, X-Accel-Expires 0 or @…,
-- Vary: *) is never
-- cached, yet every request for it still takes the cache lock: concurrent
-- requests queue behind the one in flight (in 500ms steps, up to the 5s
-- lock_timeout), so arming micro on a vhost whose pages set a cookie for every
-- visitor would serialise its traffic. micro_note() (log phase, micro requests
-- only) remembers such a key for MICRO_UNCACHEABLE_TTL in the
-- cfm_cache_uncacheable dict, and micro_verdict() skips micro for it until the
-- mark expires — the request is served uncached, exactly as without micro.
-- When the mark expires the next request probes again. An edge conf without
-- the dict just does not remember (the queue returns, nothing else changes).
-- The mark key is the cache key without the purge generation (a purge does not
-- change what the origin sends); hashed, so the dict holds fixed-size keys. The
-- dict evicts least-recently-used marks when full, which only costs a re-probe.
--
-- Which answers mark (micro_mark_ttl):
--   * a 5xx or a request-level 4xx (400, 405, 406, 408, 411, 412, 413, 414,
--     415, 416, 417, 421, 429, 431) is origin trouble or about the request,
--     not the page. On an EXPIRED key it never marks: the stale copy absorbs
--     it (use_stale updating plus http_500..504 serve it, the fetching request
--     included; any other 5xx, e.g. CloudLinux's 508, reaches only the request
--     that refreshes), and a mark would send the whole load to the failing
--     origin — any client could also provoke one (an oversized header, an
--     origin rate limit or WAF rule answering 406) to switch micro off. On a
--     MISS (no copy) it marks for MICRO_UNCACHEABLE_SHORT_TTL, the lock
--     timeout: the lock does not spare the origin (every waiter reaches it,
--     as the next filler or when its wait times out), it only delays each
--     visitor up to 5s, so the key is served direct for a few seconds, then
--     probed again, and caches again as soon as the origin recovers. A 401 /
--     403 / 404 / 410 is the page (gone or protected now) and marks normally.
--     (An origin WAF that answers 403 to a request is the residual below.)
--   * a MISS that could not be stored: MICRO_UNCACHEABLE_TTL.
--   * an EXPIRED refresh that could not be stored — the page changed (sets a
--     cookie, went private, redirects, 404): MICRO_UNCACHEABLE_STALE_TTL,
--     longer than the largest micro zone's `inactive` (390s), so the stale copy
--     is evicted before the next probe (in a conf from before 2026-12-29; since then
--     cfm-edge takes the copy out at once, and the mark is the ordinary one). Otherwise every probe would serve it
--     to the requests arriving during its fetch, for as long as they kept it
--     warm. check_site_cache_config.sh pins inactive + 30s <= this value.
-- Residual (like Varnish hit-for-miss): one client's non-storable answer skips
-- micro for that URL for everyone until the mark expires — a client that can
-- make the origin answer differently (a UA/language redirect, a cookie, an
-- origin WAF 403) can keep micro off for one URL with a request per mark. That
-- URL is then served as it would be without micro; nothing wrong is stored.
local UNCACHEABLE_DICT            = "cfm_cache_uncacheable"
local MICRO_UNCACHEABLE_TTL       = 60
local MICRO_UNCACHEABLE_STALE_TTL = 420
local MICRO_UNCACHEABLE_SHORT_TTL = 5    -- the micro proxy_cache_lock_timeout
local NGX_CACHE_VARY_LEN          = 128  -- nginx does not store a longer Vary
local REQUEST_INDUCED_4XX = {
    [400] = true, [405] = true, [406] = true, [408] = true, [411] = true, [412] = true,
    [413] = true, [414] = true, [415] = true, [416] = true, [417] = true, [421] = true,
    [429] = true, [431] = true,
}

local function micro_mark_key()
    local v = ngx.var
    return ngx.md5((v.server_addr or "") .. "|" .. (v.scheme or "") .. "|" ..
        (v.cf_xfp or "") .. "://" .. (v.host or "") .. (v.request_uri or ""))
end

-- micro_storable: PURE. Would nginx store this fetched response in a micro
-- location? Mirrors the location's rails: proxy_no_cache $cfm_cache_non200
-- (only a 200), $cfm_cc_nostore and $cfm_xae_nocache (the maps on the origin's
-- Cache-Control / X-Accel-Expires), $cfm_sc_unsafe (Set-Cookie is ignored by
-- nginx there; micro_setcookie_filter leaves "1" unless every cookie is a
-- tracking one), nginx's own Vary rule (not ignored), and X-Accel-Buffering: no
-- (not ignored either:
-- nginx then streams the response and stores nothing). A "*" anywhere in Vary
-- counts, which is slightly broader than nginx (only a bare "*"): the cost is
-- a skipped micro, never a stored response. (A response carrying
-- X-Accel-Redirect is served by an internal redirect and never reaches
-- micro_note with a fetch status — it is neither stored nor remembered.)
-- NOT mirrored on purpose: $cfm_cache_no_ae (a request accepting neither br
-- nor gzip is never stored). It is about the request, not the page: marking
-- the key would let any client without Accept-Encoding switch micro off for
-- that URL for everyone, so such a fetch reads storable and is not marked.
--
-- micro_unstorable_reason is the same test, answering WHY not (nil when
-- storable): "status:<code>", "too-big", the Set-Cookie reason sc_why the
-- header filter recorded ("setcookie:<name>", "setcookie:too-many"; plain
-- "setcookie" when there is none, e.g. an older conf), "session-header",
-- "x-accel-buffering", "cache-control", "x-accel-expires", "vary". It is what
-- the remembered-uncacheable mark stores, so mwhy= and the debug stamp can say
-- "uncacheable:setcookie:PHPSESSID" instead of a bare "uncacheable". A cookie
-- NAME only, never its value.
local function micro_unstorable_reason(status, sc_unsafe, cc_nostore, xae_nocache, vary, x_accel_buffering, session_hdr, too_big, sc_why)
    if status ~= "200" then
        return "status:" .. (type(status) == "string" and status ~= "" and status or "?")
    end
    -- $cfm_micro_too_big on the micro locations' proxy_no_cache (5 MB+)
    if too_big == "1" then return "too-big" end
    -- "" only: nil (the filter never ran) or anything else counts as unsafe,
    -- as nginx reads the variable's fail-closed default
    if sc_unsafe ~= "" then
        return (type(sc_why) == "string" and sc_why ~= "") and sc_why or "setcookie"
    end
    -- $upstream_http_cart_token / $upstream_http_woocommerce_session on the
    -- micro locations' proxy_no_cache: a session token handed out in a header
    if type(session_hdr) == "string" and session_hdr ~= "" then return "session-header" end
    if type(x_accel_buffering) == "string" and x_accel_buffering:lower() == "no" then return "x-accel-buffering" end
    if cc_nostore == "1" then return "cache-control" end
    if xae_nocache == "1" then return "x-accel-expires" end
    if type(vary) == "string" and (vary:find("*", 1, true) or #vary > NGX_CACHE_VARY_LEN) then
        return "vary"
    end
    return nil
end
local function micro_storable(status, sc_unsafe, cc_nostore, xae_nocache, vary, x_accel_buffering, session_hdr, too_big)
    return micro_unstorable_reason(status, sc_unsafe, cc_nostore, xae_nocache, vary, x_accel_buffering, session_hdr, too_big) == nil
end

-- micro_mark_ttl: PURE. How long to remember this fetch's key as uncacheable,
-- or nil to not mark it (see the rules above). cache_status is
-- $upstream_cache_status; status is $upstream_status, whose LAST entry is the
-- answer (a retried fetch lists every attempt).
local function micro_mark_ttl(cache_status, status, sc_unsafe, cc_nostore, xae_nocache, vary, x_accel_buffering, session_hdr, too_big)
    if cache_status ~= "MISS" and cache_status ~= "EXPIRED" then return nil end
    local code = tonumber(type(status) == "string" and status:match("(%d%d%d)%s*$") or nil)
    if not code then return nil end
    if code >= 500 or REQUEST_INDUCED_4XX[code] then
        if cache_status == "MISS" then return MICRO_UNCACHEABLE_SHORT_TTL end
        return nil
    end
    if micro_storable(status, sc_unsafe, cc_nostore, xae_nocache, vary, x_accel_buffering, session_hdr, too_big) then return nil end
    if cache_status == "EXPIRED" then return MICRO_UNCACHEABLE_STALE_TTL end
    return MICRO_UNCACHEABLE_TTL
end

-- uncacheable_marked: nil when the key is not marked; else the reason the
-- mark stores (micro_unstorable_reason), or "" for a mark without one (an
-- older Lua stored `true`; a mark that lives across a reload keeps it).
local function uncacheable_marked()
    local dict = ngx.shared and ngx.shared[UNCACHEABLE_DICT]
    if not dict then return nil end
    local m = dict:get(micro_mark_key())
    if m == nil then return nil end
    return type(m) == "string" and m or ""
end

-- micro_note: log-phase hook (the conf's http-level log_by_lua_block, for a
-- request an @cfm_micro_<n>s location served). Marks the key uncacheable when
-- this request FETCHED from the origin (MISS / EXPIRED) and the answer was one
-- nginx could not store and micro_mark_ttl says to remember. A fetch that
-- looked storable but was not stored (a waiter whose lock wait timed out) is
-- never marked. Never raises into the caller (the conf pcall's it too).
-- session_token_header: the first NON-EMPTY of the session-token response
-- headers the micro proxy_no_cache reads (nginx treats "" as false there, and
-- a Lua `or` would stop at an empty first one).
local function session_token_header(v)
    local ct = v.upstream_http_cart_token
    if ct ~= nil and ct ~= "" then return ct end
    local ws = v.upstream_http_woocommerce_session
    if ws ~= nil and ws ~= "" then return ws end
    return nil
end

-- A fetched answer: one that may be stored is good for as long as its site says; a page that may not be any
-- more (EXPIRED: there is an old copy) takes that copy with it, and is not marked for long then
-- (micro_note). An origin in trouble changes nothing: the old copy is what helps.
micro_settle = function(v, n)
    local st = v.upstream_cache_status
    if st ~= "MISS" and st ~= "EXPIRED" then return end
    local a = { v.upstream_status, v.cfm_sc_unsafe, v.cfm_cc_nostore, v.cfm_xae_nocache, v.upstream_http_vary,
        v.upstream_http_x_accel_buffering, session_token_header(v), v.cfm_micro_too_big }
    if micro_storable(unpack(a, 1, 8)) then
        local secs, old = n and n.bucket, n and n.old
        if not secs then
            local p = micro_policy_for_response(v)
            secs = p and type(p.micro) == "table" and p.micro.on and micro_seconds(p.micro.ttl)
            old = secs and old_seconds(p.micro)
        end
        if secs and nat.keep(secs) and (old or 0) > 0 then nat.old(old) end
    elseif st == "EXPIRED" and micro_mark_ttl(st, unpack(a, 1, 8)) and nat.drop() then
        local ctx = ngx.ctx
        if type(ctx) == "table" then ctx.cfm_micro_dropped = true end
    end
end

function _M.micro_note()
    local v = ngx.var
    local st = v.upstream_cache_status
    if st ~= "MISS" and st ~= "EXPIRED" then return end
    if v.cfm_upstream ~= "cfm_apache_micro" then return end
    local dict = ngx.shared and ngx.shared[UNCACHEABLE_DICT]
    if not dict then return end
    -- An older conf has no $cfm_sc_unsafe: there nginx still refuses any
    -- Set-Cookie natively, so read the origin's header as before.
    local sc = v.cfm_sc_unsafe
    if sc == nil then
        local set_cookie = v.upstream_http_set_cookie
        sc = (type(set_cookie) == "string" and set_cookie ~= "") and "1" or ""
    end
    local ttl = micro_mark_ttl(st, v.upstream_status, sc,
                               v.cfm_cc_nostore, v.cfm_xae_nocache, v.upstream_http_vary,
                               v.upstream_http_x_accel_buffering, session_token_header(v),
                               v.cfm_micro_too_big)   -- nil on an older conf: not too big
    local n = nat and type(ngx.ctx) == "table" and ngx.ctx.cfm_micro_native
    local why = (ttl or n) and micro_unstorable_reason(v.upstream_status, sc,
                               v.cfm_cc_nostore, v.cfm_xae_nocache, v.upstream_http_vary,
                               v.upstream_http_x_accel_buffering, session_token_header(v),
                               v.cfm_micro_too_big, get_sc_why()) or nil
    if n then nat.compare_answer(why, n, policy_gen(v)) end
    if ttl == MICRO_UNCACHEABLE_STALE_TTL and type(ngx.ctx) == "table" and ngx.ctx.cfm_micro_dropped then
        ttl = MICRO_UNCACHEABLE_TTL
    end
    if ttl then
        -- a NAME, sanitized like mwhy= and capped at 24 bytes: a mark used to
        -- be a boolean and the dict's size is unchanged (a size change resets
        -- it on reload). Estimated, not measured: a short value keeps a node
        -- in the smaller slab, so the dict holds about as many marks as before
        why = tostring(why or "unknown"):gsub("[^%w_%.:%-]", "_"):sub(1, 24)
        dict:set(micro_mark_key(), why, ttl)
    end
end

-- micro_verdict: the request-side decision for THIS request (impure: reads
-- ngx.var): micro_decision over the request facets, then the remembered-
-- uncacheable skip. Shared by observe (would-cache) and micro_gate (routing).
-- The rules on this request under policy `p` (nil: none): { ok, gen, bucket, why }, or false for a host
-- without a policy. quiet: nothing is counted (the debug stamp).
local function micro_request(p, quiet)
    local n
    if nat and (native_decides() or not quiet and feed_fresh()) then n = nat.page() end
    if native_decides() and n ~= nil then return n end
    if not p then
        if n then nat.compare("page", false, n) end
        return false
    end
    local v = ngx.var
    local ok, bucket, why = micro_decision(p, {
        method = v.request_method, uri = v.uri, args = v.args, host = v.host,
        cookie = v.http_cookie, auth = v.http_authorization,
        range = v.http_range, accept = v.http_accept,
        -- present counts, empty or not (an empty header is still "set" to the
        -- app, and a Lua `or` chain would stop at "")
        fragment = v.http_x_requested_with ~= nil or v.http_x_pjax ~= nil
            or v.http_hx_request ~= nil or v.http_turbo_frame ~= nil
            or v.http_x_inertia ~= nil,
        cred_header = v.http_cart_token ~= nil or v.http_woocommerce_session ~= nil
            or v.http_x_wp_nonce ~= nil or v.http_x_api_key ~= nil
            or v.http_x_auth_token ~= nil or v.http_x_access_token ~= nil,
    })
    local d = { ok = ok, gen = gen_of(p, true), bucket = bucket, why = why, old = old_seconds(p.micro) }
    if not quiet and nat and (native_decides() or feed_fresh()) then nat.compare("page", d, n) end
    return d
end

-- Its answer, and whether the page is remembered as uncacheable: d, then as micro_decision's.
local function micro_verdict(p, quiet)
    local d = micro_request(p, quiet)
    if not d then return nil end
    if d.ok then
        local m = uncacheable_marked()
        if m then return d, false, nil, (m ~= "" and ("uncacheable:" .. m) or "uncacheable") end
    end
    return d, d.ok, d.bucket, d.why
end

-- label_for renders a compact, greppable summary of what WOULD apply.
local function label_for(p)
    local parts = {}
    if type(p.static) == "table" and p.static.on then
        local s = "static=" .. tostring(p.static.recipe or "on")
        if p.static.ttl then s = s .. "/" .. tostring(p.static.ttl) end
        parts[#parts + 1] = s
    end
    if type(p.micro) == "table" and p.micro.on then
        local m = "micro=" .. tostring(p.micro.recipe or "on")
        if p.micro.ttl then m = m .. "/" .. tostring(p.micro.ttl) end
        parts[#parts + 1] = m
    end
    parts[#parts + 1] = "gen=" .. tostring(p.gen or 0)
    return table.concat(parts, " ")
end

-- observe: header-filter hook. For a debug request (X-CFM-Cache-Debug), stamps
-- X-CFM-Cache on responses for a vhost that has a policy, so an operator can
-- watch (curl -I) what applies: the tiers, the generation, the cache verdict
-- ($upstream_cache_status) and the micro would-cache verdict — or "opt-out".
-- Observing only: the caching itself is done by static_gate / micro_gate and
-- the proxy_cache locations. Safe to call from any phase where ngx.header is
-- writable (header_filter is recommended).
function _M.observe()
    -- Master kill switch first: when SITE_CACHE is off, the module is a full
    -- no-op — no feed poll, no lookup, no header. (Default on; the per-vhost
    -- feed, empty by default, is what actually arms a vhost.)
    if not site_cache_enabled() then return end
    -- Keep the per-worker cache warm from ALL traffic (like cfm_h3_config's
    -- enabled_for), so a debug request reports CURRENT policy rather than the
    -- state as of the previous debug request. Cheap: a flag + one time compare
    -- when a refresh is not due; it never blocks the request.
    schedule_refresh_if_needed()
    -- (The stats push is triggered from the HTTP-level log_by_lua via
    -- maybe_flush_stats(), so it fires for both the :9080 and :9043 servers —
    -- observe() runs only in the HTTPS header_filter.)
    -- Stamp only for an operator's opt-in debug request from a trusted source
    -- (the header name alone is guessable), so ordinary clients see nothing.
    local dbg = ngx.var[OBSERVE_HEADER_VAR]
    if not dbg or dbg == "" then return end
    if not debug_source_trusted() then return end
    local p = _M.policy_for(ngx.var.host)
    if p then
        -- An opt-out row (no armed tier) is labelled as such, not left as a
        -- bare "gen=N" that reads like a malformed policy.
        local lbl = "observe " .. (policy_armed(p) and "" or "opt-out ") .. label_for(p)
        -- Now that Tier A caches, surface the actual verdict too (HIT / MISS /
        -- BYPASS / EXPIRED / …) — debug-gated, so ordinary clients never see it.
        local st = ngx.var.upstream_cache_status
        if st and st ~= "" then lbl = lbl .. " status=" .. st end
        -- A micro FETCH (MISS / EXPIRED): will nginx store this answer, and if
        -- not, why — the same reason the remembered-uncacheable mark keeps, so
        -- one debug request names the cookie (or header) that stops the cache.
        -- Runs after micro_setcookie_filter in the same header filter.
        local v = ngx.var
        if (st == "MISS" or st == "EXPIRED") and v.cfm_upstream == "cfm_apache_micro" then
            local sc = v.cfm_sc_unsafe
            if sc == nil then
                local set_cookie = v.upstream_http_set_cookie
                sc = (type(set_cookie) == "string" and set_cookie ~= "") and "1" or ""
            end
            local why = micro_unstorable_reason(v.upstream_status, sc,
                v.cfm_cc_nostore, v.cfm_xae_nocache, v.upstream_http_vary,
                v.upstream_http_x_accel_buffering, session_token_header(v),
                v.cfm_micro_too_big, get_sc_why())
            if why then
                lbl = lbl .. " store=no:" .. tostring(why):gsub("[^%w_%.:%-]", "_"):sub(1, 64)
            else
                lbl = lbl .. " store=yes"
            end
        end
        -- Tier B: for a micro-armed vhost, surface the would-cache verdict of
        -- the request-side rails (micro_verdict: armed / method / credentials /
        -- range / path / panel / cookie allowlist / remembered-uncacheable) —
        -- the DRY-RUN burn-in surface under MICRO_CACHE_ENFORCE=0. debug-gated
        -- like the rest of this stamp.
        if type(p.micro) == "table" and p.micro.on then
            local d, okc, bkt, why = micro_verdict(p, true)
            if not d then okc, why = false, "unarmed" end
            -- what micro_gate would also refuse here: a location other than
            -- `location /` (no sentinel), an internal redirect (a response a
            -- micro location served is itself internal: not that), an nginx
            -- core older than 1.23
            if okc then
                if ngx.var.cfm_micro_conf ~= "1"
                   or (ngx.var.cfm_upstream ~= "cfm_apache_micro" and ngx.req.is_internal()) then
                    okc, why = false, "location"
                elseif not NGX_JOINS_HEADERS then
                    okc, why = false, "nginx-version"
                end
            end
            if okc then
                -- how long the page would be good for (in an older conf: its bucket)
                if (tonumber(v.cfm_micro_max) or 0) <= 300 then bkt = micro_bucket(bkt) end
                lbl = lbl .. " microcache=would/" .. tostring(bkt) .. "s"
            else
                lbl = lbl .. " microcache=bypass:" .. tostring(why)
            end
        end
        ngx.header["X-CFM-Cache"] = lbl
    end
end

-- static_gate: ACCESS-phase hook for the static-asset location (the
-- ONLY Lua on that hot path). Bypass-by-default — it flips $cfm_cache_skip to
-- "0" (cache this asset) ONLY when the master switch is on AND this vhost has
-- its static tier armed, and carries the purge generation into $cfm_cache_gen.
-- Otherwise it leaves the pre-set vars untouched ($cfm_cache_skip = "1" → no
-- caching). Never raises (the conf pcall's it too); the fail-safe direction is
-- "do not cache".
--
-- SCOPE (Tier A): this gate deliberately does NOT consult the request-cookie
-- allowlist (design §4.1) — strict_cookies/auth_cookies are Tier B settings.
-- It reads only the static tier's `on`: the stored static recipe/TTL are labels
-- (the location's origin-headers + 1h fallback decide the TTL). Static assets
-- are public, and per-user safety here rests on
-- the response-side rails nginx already enforces (a Set-Cookie or a
-- Cache-Control: private/no-store/no-cache response is never stored). The full
-- request-cookie allowlist (built-in names + ignore-list + strict mode) is
-- Tier B's, where per-user HTML makes it essential. Residual:
-- a static-extension URL an origin renders per-user with NEITHER Set-Cookie NOR
-- a private Cache-Control would be cached — narrow, documented in
-- docs/site-cache-design.md §14. A panel / webmail host (panel_host) is never
-- cached, even under an armed wildcard.
local function asset_decision(p)
    local s = p.static
    local why = "ok"
    if type(s) ~= "table" or not s.on then why = "unarmed"
    elseif panel_host(ngx.var.host) then why = "panel" end
    return { ok = why == "ok", gen = gen_of(p), why = why }
end
function _M.static_gate()
    if not site_cache_enabled() then return end
    local compared = nat ~= nil and (native_decides() or feed_fresh())
    local n
    if compared then n = nat.asset() end -- (false is an answer: no policy)
    local d = n
    if not native_decides() or n == nil then
        local p = _M.policy_for(ngx.var.host)
        d = p and asset_decision(p) or false
        if compared then nat.compare("asset", d, n) end
    end
    if not d or not d.ok then return end
    ngx.var.cfm_cache_skip = "0"
    ngx.var.cfm_cache_gen  = tostring(d.gen)
end

-- note_micro_why: put why a micro-armed request was not micro-cached into
-- $cfm_micro_why, which the access log writes as mwhy= (an operator's "why was
-- this not cached?" for any visitor, not only a debug request). Only a conf
-- that declares the variable gets it: an older conf has none, and writing an
-- undeclared variable would raise, so a nil read skips it (version skew, as
-- $cfm_sc_unsafe below). A cookie NAME, never its value; anything outside
-- [A-Za-z0-9_.:-] becomes "_" (the log line stays one field), capped at 80.
local function note_micro_why(why)
    if ngx.var.cfm_micro_why == nil then return end
    local s = tostring(why or "unknown"):gsub("[^%w_%.:%-]", "_")
    ngx.var.cfm_micro_why = s:sub(1, 80)
end
_M._note_micro_why = note_micro_why

-- note_skip: cfm.lua allowed the request before any micro entry (Step 4,
-- Step 2b for a clearance holder, Step 0 for a bypass-list crawler): a WAF
-- logonly hit or an uninspected request, the self-IP / well-known bypasses,
-- a CDN of the bypass list, the clearance fast path on an older conf (no
-- $cfm_edge_sc). micro_gate never ran: record that as the
-- reason, for a micro-armed vhost only (on any other vhost mwhy stays "-",
-- as for every request micro has nothing to say about). One policy lookup;
-- never raises past the caller's pcall.
function _M.note_skip(why)
    if not site_cache_enabled() then return end
    local p = _M.policy_for(ngx.var.host)
    if not p or type(p.micro) ~= "table" or not p.micro.on then return end
    note_micro_why(why)
end

-- micro_gate: ACCESS-phase hook for Tier B (micro-cache of anonymous
-- HTML). Called from cfm.lua at the Step 4 plain-allow return, AFTER $cfm_pass is
-- set, at the Step 2b clearance fast path (design §5.5.1) and at the Step 0
-- crawler bypass (class "crawler").
-- RETURNS the internal location
-- to serve from ("@cfm_micro_<n>s") when this request should be micro-cached, or
-- nil to proceed normally. The caller ngx.exec()s the returned target OUTSIDE
-- its pcall (ngx.exec never returns, so it must not be swallowed).
--
-- Bypass-safe: returns nil (no caching) on every miss, and specifically —
--   * master SITE_CACHE off, or no micro-armed vhost (cheap fleet-wide early-out)
--   * MICRO_CACHE_ENFORCE off → DRY-RUN: never exec (the observe header still
--     shows the would-cache verdict via observe(), so burn-in is unaffected)
--   * scheme != https: the @cfm_micro_<n>s locations live only in the HTTPS
--     server. Executing to a missing named location would 500, so a
--     cleartext request is never routed — it just proceeds uncached.
--   * $cfm_micro_conf != "1": the conf sentinel, "1" only in the HTTPS
--     server's `location /` ("" by default at server level). It pins micro to
--     that location (never the no-buffer PHP/admin or streaming passthroughs,
--     whose unbuffered proxying a micro location would replace), and an older
--     live conf — one without the origin Cache-Control / X-Accel-Expires rails
--     and with background updates on — lacks it, so newer Lua never routes
--     into its locations.
--   * an internal redirect: the sentinel variable survives a redirect to a
--     named location (error_page … = @x, ngx.exec("@x")), a `rewrite … last`
--     and ngx.req.set_uri(…, true) into the target location, and all of them
--     make the request internal (verified), so this check refuses them. (A
--     redirect to a URI also re-runs the server-level "" default.)
--     check_site_cache_config.sh additionally keeps `location /` free of
--     rewrite / try_files / error_page and of rewrite_by_lua* (in it, at its
--     server and at http level).
--   * nginx core older than 1.23: it exposes only the FIRST of several
--     Cache-Control headers in $upstream_http_cache_control, so a `private` on
--     a second line would not reach $cfm_cc_nostore.
--   * the request-side rails (micro_verdict: armed micro tier, GET/HEAD, no
--     Authorization / Range / event-stream / partial-page / credential-style
--     header, not an admin / script / transfer path, not a panel host,
--     anonymous per the cookie allowlist, not remembered as uncacheable).
-- On a cache decision it sets the same two vars static_gate does ($cfm_cache_skip
-- =0 to open the bypass gate, $cfm_cache_gen for the purge-generation key) and
-- returns the bucket location; the only-200 rail + response-side rails (Set-Cookie,
-- Cache-Control private/no-store/no-cache/s-maxage=0, X-Accel-Expires 0 or @…
-- never stored) are enforced natively in that location.
-- class: nil for a visitor, "crawler" for a crawler of the bypass list (cfm.lua
-- Step 0). A crawler's entries get their own keyspace, through the purge
-- generation the cache key starts with ("g<gen>|…" vs "gc<gen>|…"): a purge
-- still drops both, and neither class is ever served the other's page.
function _M.micro_gate(class)
    if not site_cache_enabled() then return nil end
    if not NGX_JOINS_HEADERS then return nil end
    if not micro_enforce_enabled() then return nil end
    if ngx.var.scheme ~= "https" then return nil end
    local p = _M.policy_for(ngx.var.host)
    if not p and not native_decides() then
        micro_request(nil) -- to compare: cfm-edge has none either
        return nil
    end
    if ngx.var.cfm_micro_conf ~= "1" then return nil end
    if ngx.req.is_internal() then return nil end
    local d, ok, bucket, why = micro_verdict(p)
    if not d then return nil end
    if not ok then
        note_micro_why(why)
        return nil
    end
    -- Version skew: the package always installs this file, but the edge conf
    -- is deployed only when `-t` passes, so a node can run this Lua with an
    -- older conf, which lacks the larger buckets (an exec to a missing
    -- @cfm_micro_<n>s would 500 every anonymous visitor). A conf says its
    -- largest bucket in $cfm_micro_max; one without it stops at 120s if it
    -- declares $cfm_sc_unsafe, else at 60s.
    bucket = micro_bucket(bucket + (d.old or 0))
    ngx.var.cfm_cache_skip = "0"
    ngx.var.cfm_cache_gen  = ((class == "crawler") and "c" or "") .. MICRO_KEY_MARK .. tostring(d.gen)
    return "@cfm_micro_" .. bucket .. "s"
end

-- Exposed for unit tests (scripts/tests/cfm_cache_test.lua): drive the cache
-- without a live bridge/ngx, then assert lookups.
_M._rebuild_cache      = rebuild_cache
_M._label_for          = label_for
_M._normalize_host     = normalize_host
_M._has_any            = function() return _cache.has_any end
_M._micro_seconds      = micro_seconds
_M._micro_bucket       = micro_bucket
_M._micro_cookie       = micro_cookie_verdict
_M._cookie_key         = cookie_key
_M._micro_decision     = micro_decision
_M._micro_storable     = micro_storable
_M._micro_unstorable_reason = micro_unstorable_reason
_M._setcookie_tracking_only = setcookie_tracking_only
_M._micro_mark_ttl     = micro_mark_ttl
_M._panel_host         = panel_host
_M._set_fed_at         = function(t) _fed_at = t end
_M._has_micro          = function() return _cache.has_micro end
_M._stats_keys         = function() return _cache.stats_keys end
_M._micro_enforce      = micro_enforce_enabled

return _M
