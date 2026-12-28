local _M = {}

-- ngx is provided by the edge (lua-nginx-module) at runtime.
local ngx = ngx

local function lower(s) return string.lower(s or "") end

-- normalize_host mirrors the Go normalizeClearanceHost() (challenge_server.go)
-- and cfm-edge's cfm_clear, so a host is one name for all three.
-- The old `:%d+$` port strip corrupted IPv6-literal Hosts — it deleted the last
-- hextet of an UNBRACKETED literal (2001:db8::1 -> "2001:db8:") and never
-- unwrapped brackets, so distinct IPv6 hosts collapsed to one value and a
-- clearance for one was accepted on an adjacent one (audit F40). Match Go: strip
-- a trailing port ONLY for a bracketed literal or a single-colon host:port; an
-- unbracketed literal (>=2 colons) is left intact.
local function normalize_host(h)
  h = lower(h or "")
  h = h:gsub("^%s+", ""):gsub("%s+$", "")   -- TrimSpace
  h = h:gsub("%.$", "")                       -- TrimSuffix(".")  [Go step 2]
  if h:sub(1, 1) == "[" then
    -- Bracketed IPv6 literal ([ipv6] or [ipv6]:port): unwrap to the ipv6,
    -- dropping the brackets AND any :port.
    local rb = h:find("]", 1, true)
    if rb then h = h:sub(2, rb - 1) end
  else
    -- No brackets. Count colons: exactly one is a host:port → strip the port
    -- (mirrors net.SplitHostPort's single-colon case); zero is portless; two or
    -- more is an unbracketed IPv6 literal, left INTACT.
    local _, ncolon = h:gsub(":", "")
    if ncolon == 1 then h = h:match("^([^:]*)") end
  end
  h = h:gsub("%.$", "")                       -- TrimSuffix(".")  [Go step 6]
  return h
end

-- ── The cookie: cfm-edge checks it and makes it ──────────────────────────────
-- cfm_clear_check_v1 and cfm_clear_mint_v1 (ngx_cfm; its NATIVE-CLEARANCE.md).
-- The daemon makes the first one at a solve (issueClearanceToken, challenge_server.go)
-- and reads both. The Lua that did it here until 2026-12-28 is in
-- edge-native/0006-clearance-cookie. Nothing stands behind these: without them (a
-- cfm-edge older than the packages allow) no clearance is good, and edge_health's
-- native-clearance says so.
--
-- Counts, in cfm_metrics (one per node, zero after an edge restart):
--   clr:<verdict>            cookies read, by what cfm-edge said of them
--   clr:made                 new ones made
--   clr:not_made, …_at       asked for and not made, and the last time
--   clr:panel_ok, clr:panel_made   how many of ok and made were for a panel port
--   clr:setcookie_missed, …_at  a site's lines for these cookies that got past
--                            cfm-edge's guard, and this Lua took out
--                            (origin_setcookie_filter, below)
local VERDICT = { [0] = "ok", "missing", "missing_secret", "bad_sig", "expired",
                  "ip_mismatch", "host_mismatch", "scope_mismatch" }
local CPFX = "clr:"

local native -- { check =, mint = }; false when this cfm-edge has none

local function find_native()
  if native ~= nil then return native end
  native = false
  local ok_ffi, ffi = pcall(require, "ffi")
  if ok_ffi then
    -- declared twice in one worker is an error, and no harm
    pcall(ffi.cdef, [[
      int cfm_clear_check_v1(const unsigned char *token, size_t token_len,
        const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len,
        const unsigned char *scope, size_t scope_len, const unsigned char *secret, size_t secret_len, int64_t now);
      int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len,
        const unsigned char *scope, size_t scope_len, const unsigned char *secret, size_t secret_len, int64_t exp,
        unsigned char *out, size_t cap);
    ]])
    local found, C, check, mint = pcall(function() return ffi.C, ffi.C.cfm_clear_check_v1, ffi.C.cfm_clear_mint_v1 end)
    if found and check and mint then
      local CAP = 4096
      local buf = ffi.new("unsigned char[?]", CAP)
      native = {
        check = function(token, ip, host, scope, secret, now)
          return VERDICT[C.cfm_clear_check_v1(token, #token, ip, #ip, host, #host, scope, #scope, secret, #secret, now)]
        end,
        mint = function(ip, host, scope, secret, exp)
          local n = C.cfm_clear_mint_v1(ip, #ip, host, #host, scope, #scope, secret, #secret, exp, buf, CAP)
          return n > 0 and ffi.string(buf, n) or nil
        end,
      }
    end
  end
  if not native then
    ngx.log(ngx.ERR, "[cfm_clearance] this cfm-edge cannot check the clearance cookie (no cfm_clear_check_v1): ",
      "no visitor's clearance is good. Upgrade cfm-edge, or restart it if a newer one is installed")
  end
  return native
end

local function count(key, scope, panel_key)
  local d = ngx.shared and ngx.shared.cfm_metrics
  if not d then return end
  local shd = require "cfm_shdict" -- never dict:incr(key, n, init), see there
  d:add(CPFX .. "since", ngx.time())
  shd.incr(d, CPFX .. key, 1)
  if panel_key and scope:sub(1, 6) == "panel:" then shd.incr(d, CPFX .. panel_key, 1) end
end

local function s(v) return tostring(v or "") end

-- validate: is token good for this visitor? true, "ok"; or false and why.
function _M.validate(token, ip, host, scope, secret)
  token, secret, scope = s(token), s(secret), s(scope)
  if token == "" then return false, "missing" end -- most requests
  -- No secret, no cookie: an empty key is one anybody can sign with (audit F47;
  -- the secret is missing while the bridge token is). cfm-edge refuses it too.
  if secret == "" then return false, "missing_secret" end
  local n = find_native()
  -- the panel ports let the visitor on for this one (validator_degraded_reason)
  if not n then return false, "crypto_unavailable" end
  local said = n.check(token, s(ip), s(host), scope, secret, ngx.time()) or "bad_sig"
  count(said, scope, said == "ok" and "panel_ok" or nil)
  return said == "ok", said
end

-- mint: a new token for (ip, host, scope), good for ttl_sec. nil and why when
-- none was made: the caller keeps the visitor's own.
function _M.mint(ip, host, scope, secret, ttl_sec)
  secret, scope = s(secret), s(scope)
  if secret == "" then return nil, "missing_secret" end
  ttl_sec = tonumber(ttl_sec or 0) or 0
  if ttl_sec <= 0 then return nil, "bad_ttl" end
  local n = find_native()
  if not n then return nil, "crypto_unavailable" end
  local token = n.mint(s(ip), s(host), scope, secret, math.floor(ngx.time() + ttl_sec)) -- whole seconds
  if token then
    count("made", scope, "panel_made")
    return token, nil
  end
  count("not_made", scope)
  local d = ngx.shared and ngx.shared.cfm_metrics
  if d then d:set(CPFX .. "not_made_at", ngx.time()) end
  return nil, "not_made"
end

-- native_stats: the counts, for /cfm-admin/native-stats. available is false on a
-- cfm-edge without the functions.
function _M.native_stats()
  local d = ngx.shared and ngx.shared.cfm_metrics
  if not d then return nil end
  local out = { available = find_native() and true or false }
  for _, k in ipairs({ "since", "ok", "expired", "bad_sig", "ip_mismatch", "host_mismatch", "scope_mismatch",
    "made", "not_made", "not_made_at", "panel_ok", "panel_made", "setcookie_missed", "setcookie_missed_at" }) do
    out[k] = tonumber(d:get(CPFX .. k)) or 0
  end
  return out
end

-- _set_native puts another in its place (tests); nil: look again.
function _M._set_native(n) native = n end

function _M.normalize_host(host)
  return normalize_host(host)
end

local function normalize_forwarded_port(port)
  local p = tostring(port or ""):match("%d+")
  if not p or p == "" then return nil end
  return p
end

function _M.panel_scope(panel_port, forwarded_port, panel_origin, server_port)
  local port = normalize_forwarded_port(panel_port)
  if not port then
    port = normalize_forwarded_port(forwarded_port)
  end
  if not port then
    port = normalize_forwarded_port(tostring(panel_origin or ""):match(":(%d+)"))
  end
  if not port then
    port = normalize_forwarded_port(server_port)
  end
  if not port then port = "unknown" end
  return "panel:" .. port
end

function _M.derive_scope(mode, forwarded_port, panel_origin, server_port)
  if tostring(mode or "web") == "web" then return "web" end
  return _M.panel_scope(nil, forwarded_port, panel_origin, server_port)
end

function _M.normalize_forwarded_port(port)
  return normalize_forwarded_port(port)
end

-- ── Clearance revocation (internal/webdetector/clearance_revoke.go) ──────────
-- A malpath challenge (CHALLENGE_PATHS) on a client that holds a valid cookie
-- revokes that IP's clearance: the cookie is stateless, so the daemon lists
-- the IP on GET /nginx/clearance/revoked and the edge keeps a copy in its
-- decisions dict, "clrrv|<ip>" (TTL = what the daemon says is left). cfm.lua
-- Step 1 does not honour the cookie of a listed IP, so the request takes the
-- decision path and gets the challenge. The daemon ends a revocation on a
-- solve, an unblock, or with its challenge, and the next poll drops it here.
--
-- One worker at a time polls (a dict lock while the poll is in flight),
-- every RV_POLL_SEC, from a timer cfm.lua's cleared requests start: only a
-- cleared request reads the list, so only one starts a poll. The edge sends
-- the version it holds and gets {"same":true} or the whole (small) list.
-- FAIL-OPEN: no dict, a missing endpoint (an older daemon), a bad reply —
-- nothing is revoked that was not listed. A list write the dict refuses, or
-- a listed key the dict evicted since (checked on every "same"), forgets the
-- version, so the next poll writes the whole list again. A listed key that
-- simply ran out its TTL also reads as evicted: one full list, harmless.
--
-- Timer callbacks take everything as arguments (see waf_insp_flush_cb in
-- cfm.lua for why a per-request upvalue is unsafe there).
-- NATIVE: cfm-edge answers this from the daemon's file (cfm-edge NATIVE-TABLES.md, T2). `cfm edge
-- tables on`: shadow, the Lua here decides. `cfm edge tables native on`: cfm-edge decides, this
-- behind it. Off by default. cfm_tables.lua counts where the two differ (edge_health
-- `native-tables`).
local ok_tables, tables = pcall(require, "cfm_tables") -- cfm-edge's own answer, compared (shadow)
if not ok_tables or type(tables) ~= "table" then tables = nil end
local RV_PFX      = "clrrv|"
local RV_OVER     = "clrrv_over|"
local RV_LIST     = "clrrv:ips"    -- the listed IPs, comma-separated
local RV_VER      = "clrrv:ver"    -- the daemon's version of that list
local RV_POLLED   = "clrrv:polled"
local RV_LOCK     = "clrrv:lock"
local RV_POLL_SEC = 5
local RV_LOCK_TTL = 30             -- frees a lock only if its timer never ran
local RV_MAX      = 4096           -- the daemon's cap (clearanceRevokeMax)

-- revoked reports whether ip's clearance is revoked (d: the decisions dict).
function _M.revoked(d, ip)
  if not d or not ip or ip == "" then return false end
  local yes = d:get(RV_PFX .. ip) ~= nil
  if tables then
    local v = tables.seen("revoked", ip, yes and "enforce")
    if v ~= nil then -- cfm-edge decides, but for what the daemon has just said (revoke_over)
      yes = v ~= false and d:get(RV_OVER .. ip) == nil
    end
  end
  return yes
end

-- revoke_over: the daemon has just answered that ip's clearance is not revoked (any more: the
-- client solved). Both copies hear of it later; until then its cookie is good.
function _M.revoke_over(d, ip)
  d:delete(RV_PFX .. ip)
  if tables then d:set(RV_OVER .. ip, 1, RV_POLL_SEC) end
end

-- revoke_apply writes a decoded /nginx/clearance/revoked reply into d.
function _M.revoke_apply(d, r)
  if not d or type(r) ~= "table" or type(r.v) ~= "string" or r.v == "" then return false end
  if r.same then
    -- The busy decisions dict evicts least-recently-used keys under
    -- pressure: a listed IP whose key went (or the list itself) would stay
    -- unrevoked for as long as the daemon's version holds. Forget the
    -- version, so the next poll writes the whole list again.
    local cur = d:get(RV_LIST)
    if type(cur) ~= "string" then d:delete(RV_VER); return false end
    for ip in cur:gmatch("[^,]+") do
      if d:get(RV_PFX .. ip) == nil then d:delete(RV_VER); return false end
    end
    return true
  end
  if type(r.ips) ~= "table" then return false end
  local keep, list, n, ok_all = {}, {}, 0, true
  for ip, left in pairs(r.ips) do
    left = tonumber(left)
    if type(ip) == "string" and ip ~= "" and not ip:find("[,|%s]") and left and left > 0 then
      n = n + 1
      if n > RV_MAX then break end
      local ok = d:set(RV_PFX .. ip, 1, left)
      if not ok then ok_all = false end
      keep[ip] = true
      list[#list + 1] = ip
    end
  end
  local prev = d:get(RV_LIST)
  if type(prev) == "string" then
    for ip in prev:gmatch("[^,]+") do
      if not keep[ip] then d:delete(RV_PFX .. ip) end
    end
  end
  if not d:set(RV_LIST, table.concat(list, ",")) then ok_all = false end
  if ok_all then d:set(RV_VER, r.v) else d:delete(RV_VER) end
  return ok_all
end

local function revoke_poll(d, dec, decode)
  local path = "/nginx/clearance/revoked"
  local have = d:get(RV_VER)
  if type(have) == "string" and have ~= "" then path = path .. "?v=" .. ngx.escape_uri(have) end
  local body = dec:rpc("clrrevoke", "GET", path)
  if not body then return end
  _M.revoke_apply(d, decode(body))
end

local function revoke_poll_cb(premature, dname, dec, decode)
  local d = ngx.shared[dname]
  if not d then return end
  if not premature and dec and decode then
    pcall(revoke_poll, d, dec, decode)
  end
  d:delete(RV_LOCK)
end
_M._revoke_poll_cb = revoke_poll_cb

-- revoke_tick starts a poll when one is due. dname names the decisions dict;
-- dec is cfm.lua's bridge client, decode a JSON decoder. Never raises.
local rv_next = 0 -- per worker: no dict read before this
local function revoke_tick_impl(dname, dec, decode)
  local now = ngx.now()
  if now < rv_next then return end
  local d = ngx.shared[dname]
  if not d or not dec then return end
  local polled = d:get(RV_POLLED) or 0
  if now - polled < RV_POLL_SEC then
    rv_next = polled + RV_POLL_SEC
    return
  end
  rv_next = now + 1 -- another worker may be polling: look again in a second
  if not d:add(RV_LOCK, 1, RV_LOCK_TTL) then return end
  d:set(RV_POLLED, now)
  if not ngx.timer.at(0, revoke_poll_cb, dname, dec, decode) then d:delete(RV_LOCK) end
end

function _M.revoke_tick(dname, dec, decode)
  pcall(revoke_tick_impl, dname, dec, decode)
end

_M.RV_POLL_SEC = RV_POLL_SEC

-- _revoke_reset clears the per-worker state (tests).
function _M._revoke_reset() rv_next = 0 end

-- ---------------------------------------------------------------------------
-- origin_setcookie_filter: the origin may not set, nor delete, a cookie the
-- challenge owns.
--
-- NATIVE: cfm-edge does it (cfm_clear_guard, its NATIVE-CLEARANCE.md, C5), in front
-- of every Lua. Stage 3: it decides, and this one is behind it: a line that this
-- finds there is one cfm-edge missed (clr:setcookie_missed, edge_health
-- native-clearance). The names, the origins and the edge's own lines are the same
-- on both sides (scripts/tests/fixtures/clearance_setcookies.txt).
--
-- Why: a site's own cookie-consent plugin deletes, server-side, every cookie
-- the visitor sent that is not on its list until the visitor accepts (Joomla
-- Cookies CK: setcookie($name, '', time()-3600) for each one in $_COOKIE). The
-- edge passes cfm_clearance through to the origin, so the first page after a
-- solve answered "cfm_clearance=deleted; expires=1970", the browser dropped the
-- clearance and the next request was challenged again: a challenge loop for
-- every visitor of an armed vhost (earth, www.eydamth.gr, 2026-12-10). Any
-- plugin that "clears unknown cookies" does the same, so the fix is the edge's,
-- not a per-plugin allow-list.
--
-- The names are exactly the ones the challenge sets (challenge_server.go:
-- clearanceCookieName, cfm_ok, cfm_chal; cfm_panel.lua
-- scoped_clearance_cookie_name), in any letter case (see is_challenge_cookie),
-- never a "cfm_" prefix: a site's own cookie that happens to start with cfm_
-- is the site's business.
--
-- Acts only on a response the ORIGIN produced ($cfm_upstream cfm_apache /
-- cfm_apache_static / cfm_apache_micro). The challenge server's answers
-- (cfm_own, cfm_challenge, cfm_challenge_resume) set and revoke these cookies
-- themselves and are never touched; nor is a line the edge added to an origin
-- response (cfm.lua append_set_cookie, the Step 2b clearance refresh, recorded
-- exactly in $cfm_edge_sc; only a byte-identical line is exempt, and the
-- edge's own line is a fresh mint or the visitor's own valid value).
-- The /cfm-admin and other daemon locations keep the server's default
-- cfm_apache, but the daemon never sets these names there.
--
-- Runs in the server-level header_filter_by_lua_block of the HTTP and HTTPS
-- servers (a location-level one would replace it), BEFORE
-- cfm_cache.micro_setcookie_filter, so a removed line never counts toward
-- "may this micro response be stored". It also runs on a micro HIT: a stored
-- copy keeps the origin's headers. Returns the number of lines removed (0 also
-- when the header list could not be read whole and was left as sent).
local ORIGIN_UPSTREAMS = {
  cfm_apache = true, cfm_apache_static = true, cfm_apache_micro = true,
}

-- Matched case-INSENSITIVELY, like the edge reads the cookie: nginx's
-- $cookie_<name> (cfm.lua Step 1) compares names ignoring case and takes the
-- first match, so an origin's CFM_CLEARANCE=x stored next to the real one
-- could shadow it and loop the visitor all the same.
local function is_challenge_cookie(name)
  name = string.lower(name)
  return name == "cfm_clearance" or name == "cfm_ok" or name == "cfm_chal"
      or name:match("^cfm_clearance_p%d+$") ~= nil
end
_M.is_challenge_cookie = is_challenge_cookie

-- setcookie_name: the cookie name of one Set-Cookie value (RFC 6265 §5.2:
-- before the first ';', before the first '=', whitespace trimmed as the
-- browser trims it). nil when the pair has no '='. Looser on purpose than
-- cfm_cache's setcookie_name (which refuses a ',' or an odd character so a
-- line is never STORED on a guess): here a line is only ever REMOVED, and a
-- browser reads "cfm_clearance=deleted, x=y" as cfm_clearance.
local function setcookie_name(line)
  if type(line) ~= "string" then return nil end
  local semi = line:find(";", 1, true)
  local pair = semi and line:sub(1, semi - 1) or line
  local eq = pair:find("=", 1, true)
  if not eq then return nil end
  return (pair:sub(1, eq - 1):gsub("^%s+", ""):gsub("%s+$", ""))
end
_M.setcookie_name = setcookie_name

-- One warning per host per worker per WARN_EVERY seconds (a site that deletes
-- the clearance does it on every page a cleared visitor opens), and at most
-- WARN_MAX per worker per window whatever the hosts: the host is the client's
-- Host header, so random ones must not turn this into a line per request.
local WARN_EVERY = 600
local WARN_MAX = 50
local warned, warn_win, warn_n = {}, nil, 0

local function warn_once(N, host, name)
  local now = N.now and N.now() or 0
  if not warn_win or now - warn_win >= WARN_EVERY then
    warned, warn_win, warn_n = {}, now, 0
  end
  -- the client's Host header: keep it one readable token in the log
  host = tostring(host or "-"):gsub("[^%w%.%-:%[%]_]", "?"):sub(1, 128)
  if warned[host] or warn_n >= WARN_MAX then return end
  warned[host] = true
  warn_n = warn_n + 1
  if N.log then
    N.log(N.WARN, "[cfm_clearance] origin Set-Cookie for ", tostring(name),
      " removed (the site may not set or delete the challenge's cookies; a",
      " cookie-consent plugin that clears unknown cookies does) host=", host)
  end
end

-- suspect: a Set-Cookie value that may name a challenge cookie and is not a
-- line the edge added itself (e = $cfm_edge_sc, "\n"-joined exact lines).
local function suspect(l, e)
  if type(l) ~= "string" or not l:find("[Cc][Ff][Mm]_") then return false end
  if type(e) == "string" and e ~= "" then
    for el in e:gmatch("[^\n]+") do
      if el == l then return false end
    end
  end
  return true
end

-- does cfm-edge's cfm_clear_guard run in this worker? Asked only when a line was
-- taken out: without the guard that is this Lua's own work, no miss.
local function behind_guard()
  local ok, st = pcall(function() return require("cfm_native").status() end)
  return ok and type(st) == "table" and type(st.clear) == "table" and st.clear.guard == true
end

function _M.origin_setcookie_filter()
  local N = _G.ngx
  if not N then return 0 end
  local v = N.var
  if not ORIGIN_UPSTREAMS[v.cfm_upstream or ""] then return 0 end
  -- Most responses carry no Set-Cookie, or none naming cfm_: a cheap read
  -- first, the full one only when a line may match. (A list of 100+ values
  -- from this read may be truncated: then the full read decides.)
  -- A line the edge added itself (the cleared visitor's refreshed clearance,
  -- on nearly every response to one) does not count either.
  local pre = N.header["Set-Cookie"]
  if pre == nil then return 0 end
  local e = v.cfm_edge_sc
  if type(pre) == "string" then
    if not suspect(pre, e) then return 0 end
  elseif type(pre) == "table" and #pre < 100 then
    local any = false
    for _, l in ipairs(pre) do
      if suspect(l, e) then any = true; break end
    end
    if not any then return 0 end
  end
  -- ngx.resp.get_headers(0) reads every line; an ngx.header read stops at 100
  -- values (lua-resty-core MAX_HEADER_VALUES) and assigning a truncated list
  -- back would drop the rest, so such a list is left alone.
  local sc, complete
  if N.resp and N.resp.get_headers then
    local h = N.resp.get_headers(0)
    if type(h) ~= "table" then return 0 end
    sc, complete = h["set-cookie"], true
  else
    sc = N.header["Set-Cookie"]
    complete = not (type(sc) == "table" and #sc >= 100)
  end
  if sc == nil then return 0 end
  local lines = type(sc) == "table" and sc or { sc }
  local edge
  if type(e) == "string" and e ~= "" then
    edge = {}
    for l in e:gmatch("[^\n]+") do edge[l] = true end
  end
  local keep, removed, first = {}, 0, nil
  for _, l in ipairs(lines) do
    local name = setcookie_name(l)
    if name and is_challenge_cookie(name) and not (edge and edge[l]) then
      removed = removed + 1
      first = first or name
    else
      keep[#keep + 1] = l
    end
  end
  if removed == 0 or not complete then return 0 end
  if #keep == 0 then N.header["Set-Cookie"] = nil
  elseif #keep == 1 then N.header["Set-Cookie"] = keep[1]
  else N.header["Set-Cookie"] = keep end
  warn_once(N, v.host, first)
  if behind_guard() then
    local d = N.shared and N.shared.cfm_metrics
    if d then
      local shd = require "cfm_shdict"
      shd.incr(d, CPFX .. "setcookie_missed", removed)
      d:set(CPFX .. "setcookie_missed_at", N.time())
    end
  end
  return removed
end

-- _warn_reset clears the per-worker warning throttle (tests).
function _M._warn_reset() warned, warn_win, warn_n = {}, nil, 0 end

return _M
