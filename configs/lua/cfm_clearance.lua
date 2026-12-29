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
    "made", "not_made", "not_made_at", "panel_ok", "panel_made" }) do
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

return _M
