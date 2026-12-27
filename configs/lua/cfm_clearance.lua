local _M = {}

local bit = require "bit"
local ok, cjson = pcall(require, "cjson.safe")
if not ok then
  cjson = require "cjson"
end

-- ngx is provided by the edge (lua-nginx-module) at runtime.
local ngx = ngx

local function lower(s) return string.lower(s or "") end

-- normalize_host mirrors the Go normalizeClearanceHost() (challenge_server.go)
-- so a clearance minted server-side and validated in Lua bind to the same host.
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

local function b64url_decode(seg)
  if not seg or seg == "" then return nil end
  seg = seg:gsub("-", "+"):gsub("_", "/")
  local m = #seg % 4
  if m == 2 then seg = seg .. "==" elseif m == 3 then seg = seg .. "=" elseif m == 1 then return nil end
  return ngx.decode_base64(seg)
end

local function hex_from_bin(s)
  return (s:gsub('.', function(c) return string.format('%02x', string.byte(c)) end))
end

-- Lazy-cached HMAC backend resolution. Tried in order:
--   1) ngx.hmac_sha256        (lua-resty-core, OpenResty 1.21+ default)
--   2) resty.openssl.hmac     (lua-resty-openssl, optional package)
--   3) resty.sha256 + manual  (lua-resty-string, ALWAYS bundled with OpenResty)
-- Falling back to (3) is critical for environments where (1) and (2) are
-- absent — without it, every clearance cookie verifies as
-- "crypto_unavailable" and the panel goes into an endless challenge loop.
local hmac_backend          -- "ngx" | "openssl" | "sha256" | false
local hmac_backend_sha256   -- cached resty.sha256 module (when backend == "sha256")

local function resolve_hmac_backend()
  if hmac_backend ~= nil then return hmac_backend end
  if ngx and type(ngx.hmac_sha256) == "function" then
    hmac_backend = "ngx"
    return hmac_backend
  end
  do
    local ok, mod = pcall(require, "resty.openssl.hmac")
    if ok and mod then
      hmac_backend = "openssl"
      return hmac_backend
    end
  end
  do
    local ok, mod = pcall(require, "resty.sha256")
    if ok and mod then
      hmac_backend = "sha256"
      hmac_backend_sha256 = mod
      return hmac_backend
    end
  end
  hmac_backend = false
  if ngx and type(ngx.log) == "function" then
    ngx.log(ngx.WARN,
      "[cfm_clearance] no HMAC-SHA256 backend available: ",
      "tried ngx.hmac_sha256 (lua-resty-core), resty.openssl.hmac (lua-resty-openssl), ",
      "and resty.sha256 (lua-resty-string) — clearance cookies will all fail validation")
  end
  return hmac_backend
end

local function hmac_sha256_via_resty_sha256(key, msg)
  local sha = hmac_backend_sha256
  if not sha then return nil, "crypto_unavailable" end
  local block_size = 64  -- SHA-256 block size in bytes

  -- Shorten an over-long key by hashing it.
  if #key > block_size then
    local h = sha:new()
    if not h then return nil, "crypto_unavailable" end
    h:update(key)
    local short = h:final()
    if not short then return nil, "crypto_unavailable" end
    key = short
  end
  if #key < block_size then
    key = key .. string.rep("\0", block_size - #key)
  end

  -- Inner / outer pads
  local ipad = {}
  local opad = {}
  for i = 1, block_size do
    local b = string.byte(key, i)
    ipad[i] = string.char(bit.bxor(b, 0x36))
    opad[i] = string.char(bit.bxor(b, 0x5c))
  end
  local ipad_s = table.concat(ipad)
  local opad_s = table.concat(opad)

  local h = sha:new()
  if not h then return nil, "crypto_unavailable" end
  h:update(ipad_s)
  h:update(msg)
  local inner = h:final()
  if not inner then return nil, "crypto_unavailable" end

  h = sha:new()
  if not h then return nil, "crypto_unavailable" end
  h:update(opad_s)
  h:update(inner)
  local final = h:final()
  if not final then return nil, "crypto_unavailable" end
  return final, nil
end

local function hmac_sha256_hex(secret, payload)
  local key = tostring(secret or "")
  local msg = tostring(payload or "")

  local backend = resolve_hmac_backend()
  if backend == "ngx" then
    local ok, bin = pcall(ngx.hmac_sha256, key, msg)
    if ok and type(bin) == "string" then
      return hex_from_bin(bin), nil
    end
    -- ngx.hmac_sha256 is a function but failed at runtime: fall through
    -- to the next backend rather than wedging.
  end

  if backend == "openssl" or backend == "ngx" then
    local ok_hmac, hmac_mod = pcall(require, "resty.openssl.hmac")
    if ok_hmac and hmac_mod then
      local ctx = hmac_mod.new(key, "sha256")
      if ctx then
        local ok_update = pcall(ctx.update, ctx, msg)
        if ok_update then
          local ok_final, bin = pcall(ctx.final, ctx)
          if ok_final and type(bin) == "string" then
            return hex_from_bin(bin), nil
          end
        end
      end
    end
  end

  -- Always reachable in stock OpenResty (lua-resty-string ships resty.sha256).
  if backend == "sha256" or hmac_backend_sha256 == nil then
    if hmac_backend_sha256 == nil then
      local ok, mod = pcall(require, "resty.sha256")
      if ok and mod then hmac_backend_sha256 = mod end
    end
    if hmac_backend_sha256 then
      local bin, err = hmac_sha256_via_resty_sha256(key, msg)
      if bin then return hex_from_bin(bin), nil end
      return nil, err or "crypto_unavailable"
    end
  end

  return nil, "crypto_unavailable"
end

local function ct_eq_hex(a, b)
  if not a or not b or #a ~= #b then return false end
  local acc = 0
  for i = 1, #a do acc = bit.bor(acc, bit.bxor(string.byte(a, i), string.byte(b, i))) end
  return acc == 0
end

-- NATIVE: checking and making the token moves to cfm-edge (its NATIVE-CLEARANCE.md,
-- ngx_cfm's cfm_clear). Stage 1, shadow, since 2026-12-28; stage 3 where
-- [webdetector] EDGE_CLEARANCE_NATIVE = 1 (off by default): there the native ones
-- decide, with the two functions below behind them ("The native twin", under
-- mint).
local function lua_validate(token, ip, host, scope, secret)
  if not token or token == "" then return false, "missing" end
  -- Fail CLOSED on a nil/empty secret, mirroring _M.mint's `missing_secret`
  -- guard. Without this, hmac_sha256_hex coerces a nil secret to key="" and
  -- computes a real HMAC with an EMPTY key — which is publicly computable, so an
  -- attacker could forge a valid clearance. That state became reachable at
  -- runtime with audit F47 (a missing bridge token no longer 500s; it fails open,
  -- and the token is also the clearance HMAC secret, so validate now runs with
  -- secret=nil during the token-missing window). A forged clearance would
  -- short-circuit forced-challenge gates and downgrade challenge-tier WAF verdicts
  -- (block-tier still blocks). No legitimate caller passes an empty secret.
  if not secret or secret == "" then return false, "missing_secret" end
  local raw = b64url_decode(token)
  if not raw then return false, "bad_sig" end
  local obj = cjson.decode(raw)
  if obj == nil or type(obj) ~= "table" then return false, "bad_sig" end
  -- the types the daemon reads too: every token either side makes has them
  if obj.v ~= "1" then return false, "bad_sig" end
  local exp = obj.exp or 0
  if type(exp) ~= "number" or exp % 1 ~= 0 then return false, "bad_sig" end
  if exp <= 0 or exp <= ngx.time() then return false, "expired" end
  if tostring(obj.ip or "") ~= tostring(ip or "") then return false, "ip_mismatch" end
  if type(obj.host) ~= "string" or normalize_host(obj.host) ~= normalize_host(host) then return false, "host_mismatch" end
  if tostring(obj.scope or "") ~= tostring(scope or "") then return false, "scope_mismatch" end
  if type(obj.nonce) ~= "string" or obj.nonce == "" then return false, "bad_sig" end
  -- "|" parts the fields in what is signed: no field may hold one
  if (obj.nonce .. obj.host .. tostring(ip or "") .. tostring(scope or "")):find("|", 1, true) then return false, "bad_sig" end
  local mac = tostring(obj.hmac or "")
  if not mac:match("^[0-9a-fA-F]+$") then return false, "bad_sig" end
  local payload = table.concat({ tostring(obj.v), tostring(exp), tostring(obj.ip), normalize_host(obj.host), tostring(obj.scope), tostring(obj.nonce) }, "|")
  local want, hmac_err = hmac_sha256_hex(secret, payload)
  if not want then return false, hmac_err or "validator_error" end
  if not ct_eq_hex(lower(mac), lower(want)) then return false, "bad_sig" end
  return true, "ok"
end

-- mint() builds a fresh cfm_clearance token bound to (ip, host, scope)
-- with exp = now + ttl_sec. Layout (payload + JSON keys + base64url-of-JSON)
-- mirrors issueClearanceToken() in internal/webdetector/challenge_server.go
-- so tokens minted here validate identically on the Go side.
--
-- Returns (token_string, nil) on success, (nil, err) otherwise.
local function b64url_encode(s)
  -- ngx.encode_base64 returns standard base64; convert to RawURLEncoding
  -- (no padding, '+'→'-', '/'→'_') to match Go's base64.RawURLEncoding.
  local b = ngx.encode_base64(s)
  if not b then return nil end
  b = b:gsub("=+$", ""):gsub("%+", "-"):gsub("/", "_")
  return b
end

local _nonce_counter = 0

local function random_nonce()
  -- Try resty.random first (cryptographically random when available).
  local ok_rnd, rnd = pcall(require, "resty.random")
  if ok_rnd and rnd and type(rnd.bytes) == "function" then
    local b = rnd.bytes(16, true) or rnd.bytes(16)
    if b and #b > 0 then
      local enc = b64url_encode(b)
      if enc and enc ~= "" then return enc end
    end
  end
  -- Fallback: time + worker pid + monotonic counter, hashed through whichever
  -- HMAC backend is available so the result is opaque even if inputs are
  -- guessable. Validator only requires nonce != "" and binds it via HMAC, so a
  -- non-cryptographic nonce is still safe against forgery — the secret is.
  _nonce_counter = _nonce_counter + 1
  local seed = tostring(ngx.now()) .. "|" .. tostring(ngx.worker.pid())
            .. "|" .. tostring(_nonce_counter) .. "|" .. tostring(math.random())
  local hex = hmac_sha256_hex(seed, seed) -- routes via ngx/openssl/resty.sha256
  if hex and hex ~= "" then return hex end
  -- Last-resort: hex of the seed itself (still non-empty, validator passes).
  return (seed:gsub('.', function(c) return string.format('%02x', string.byte(c)) end))
end

local function lua_mint(ip, host, scope, secret, ttl_sec)
  if not secret or secret == "" then return nil, "missing_secret" end
  ttl_sec = tonumber(ttl_sec or 0) or 0
  if ttl_sec <= 0 then return nil, "bad_ttl" end
  local exp = math.floor(ngx.time() + ttl_sec) -- whole seconds: the daemon reads no other
  local nhost = normalize_host(host)
  if (tostring(ip or "") .. nhost .. tostring(scope or "")):find("|", 1, true) then return nil, "bad_field" end
  local nonce = random_nonce()
  local payload = table.concat({ "1", tostring(exp), tostring(ip or ""), nhost, tostring(scope or ""), nonce }, "|")
  local mac, err = hmac_sha256_hex(secret, payload)
  if not mac then return nil, err or "hmac_failed" end
  local obj = {
    v     = "1",
    exp   = exp,
    ip    = tostring(ip or ""),
    host  = nhost,
    scope = tostring(scope or ""),
    nonce = nonce,
    hmac  = mac,
  }
  local json = cjson.encode(obj)
  if not json then return nil, "encode_failed" end
  local tok = b64url_encode(json)
  if not tok or tok == "" then return nil, "b64_failed" end
  return tok, nil
end

-- ── The native twin ──────────────────────────────────────────────────────────
-- cfm-edge's cfm_clear_check_v1 and cfm_clear_mint_v1 on every token this
-- module is asked about, and each side's new token read by the other. Whose
-- answer is returned: native_decides, below. An older cfm-edge has no such
-- function: nothing is compared, and the Lua decides.
--
-- Counts, in cfm_metrics (one per node, zero after an edge restart):
--   nclr:same    both took it, or both refused it for the same reason
--   nclr:reason  both refused it, for different reasons: a hostile token the
--                native reader is stricter about, no decision changes
--   nclr:odd     the Lua took a token written as neither side writes one, and
--                the native reader refused it: what is signed is the values, so
--                a visitor can write their own token anew. Also a new token for a
--                host with two forms ("[a:1]"), which both refuse
--   nclr:differ  one took what the other refused; nclr:differ_at the last time
--   nclr:mint    new tokens each side took from the other
--   nclr:mint_bad, nclr:mint_bad_at   one of the two was refused, or not made
--   nclr:error, nclr:error_at         the comparison itself failed
--   nclr:panel_same, nclr:panel_mint  how many of same and mint were for a panel port
local VERDICT = { [0] = "ok", "missing", "missing_secret", "bad_sig", "expired",
                  "ip_mismatch", "host_mismatch", "scope_mismatch" }
local NPFX = "nclr:"

local native -- { check =, mint = }; false when this cfm-edge has none

local function native_twin()
  if native ~= nil then return native end
  native = false
  local ok_ffi, ffi = pcall(require, "ffi")
  if not ok_ffi then return false end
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
  if not found or not check or not mint then return false end
  local CAP = 4096
  local buf = ffi.new("unsigned char[?]", CAP)
  native = {
    check = function(token, ip, host, scope, secret, now)
      return VERDICT[C.cfm_clear_check_v1(token, #token, ip, #ip, host, #host, scope, #scope, secret, #secret, now)] or "unknown"
    end,
    mint = function(ip, host, scope, secret, exp)
      local n = C.cfm_clear_mint_v1(ip, #ip, host, #host, scope, #scope, secret, #secret, exp, buf, CAP)
      return n > 0 and ffi.string(buf, n) or nil
    end,
  }
  return native
end

local function count(key, at, line)
  local d = ngx.shared and ngx.shared.cfm_metrics
  if not d then return end
  local shd = require "cfm_shdict" -- never dict:incr(key, n, init), see there
  d:add(NPFX .. "since", ngx.time())
  shd.incr(d, NPFX .. key, 1)
  if not at then return end
  d:set(NPFX .. key .. "_at", ngx.time())
  -- one line a minute for the node: the verdicts, never the token (nginx adds
  -- the request and its client, as to every line)
  if d:add(NPFX .. "log", 1, 60) then ngx.log(ngx.WARN, "[cfm_clearance] native twin: ", line) end
end

local function s(v) return tostring(v or "") end

-- one more alike; the panel ports' own share of it too
local function alike(key, scope)
  count(key)
  if s(scope):sub(1, 6) == "panel:" then count("panel_" .. key) end
end

-- Is the token written as this module or the daemon writes one? Else a visitor
-- (or nobody) did: no secret is needed to write the same values another way.
local function as_made(token)
  if #token > 4096 or not token:find("^[%w_-]+$") then return false end
  local raw = b64url_decode(token)
  if not raw then return false end
  raw = raw:gsub('"(%l+)":"[^"\\%c]*"', function(k)
    if k == "v" or k == "ip" or k == "host" or k == "scope" or k == "nonce" or k == "hmac" then return "" end
  end)
  raw = raw:gsub('"exp":[1-9]%d*', "")
  return raw == "{,,,,,,}" -- the seven, and nothing else
end

local function compare_check(said, ok_lua, reason, token, scope)
  if ok_lua and said == "bad_sig" and not as_made(token) then
    count("odd")
  elseif (said == "ok") ~= (ok_lua == true) then
    count("differ", true, "a token: Lua " .. s(reason) .. ", native " .. s(said))
  elseif said == reason then
    alike("same", scope)
  else
    count("reason")
  end
end

-- the native side's new token, when the Lua takes it
local function compare_mint(n, token, ip, host, scope, secret, ttl_sec)
  local now = ngx.time()
  ip, host, scope, secret = s(ip), s(host), s(scope), s(secret)
  local theirs = n.mint(ip, host, scope, secret, math.floor(now + ttl_sec))
  local we_say = "none made"
  if theirs then
    local _, why = lua_validate(theirs, ip, host, scope, secret)
    we_say = s(why)
  end
  local they_say = n.check(token, ip, host, scope, secret, now)
  if we_say == "ok" and they_say == "ok" then
    alike("mint", scope)
  elseif we_say == "host_mismatch" and they_say == we_say then
    count("odd")
  else
    count("mint_bad", true, "a new token: Lua says of the native one " .. we_say .. ", native of the Lua's " .. s(they_say))
  end
  return we_say == "ok" and theirs or nil
end

-- f's answer; a fault in it is counted, and costs the request nothing: nil
local function guarded(f, ...)
  local ok, res = pcall(f, ...)
  if ok then return res end
  pcall(count, "error", true, "the native side or the comparison failed: " .. tostring(res))
  return nil
end

-- [webdetector] EDGE_CLEARANCE_NATIVE, through the bridge config (10 s): does the
-- native side decide? Anything but an explicit true: the Lua.
local function native_decides()
  local ok, on = pcall(function() return require("cfm_bridge_cfg").get().clearance_native end)
  return ok and on == true
end

-- Both read the token. The Lua's answer is returned, or the native one where it
-- decides: then a token passes only when both take it (or the Lua has no HMAC to
-- read it with), and the native side's refusal stands whatever the Lua says. Where
-- the native side has no answer the Lua's stands.
function _M.validate(token, ip, host, scope, secret)
  local ok_lua, reason = lua_validate(token, ip, host, scope, secret)
  if reason == "missing" then return ok_lua, reason end -- most requests
  local n = native_twin()
  local said = n and guarded(n.check, s(token), s(ip), s(host), s(scope), s(secret), ngx.time())
  if said == "unknown" then guarded(error, "an answer that is none of its own", 0) end
  if not said or said == "unknown" then return ok_lua, reason end
  local no_hmac = reason == "crypto_unavailable" -- the Lua refuses everyone then
  if not no_hmac then guarded(compare_check, said, ok_lua, reason, s(token), scope) end
  if not native_decides() or (said == "ok" and not ok_lua and not no_hmac) then return ok_lua, reason end
  return said == "ok", said
end

function _M.mint(ip, host, scope, secret, ttl_sec)
  local tok, err = lua_mint(ip, host, scope, secret, ttl_sec)
  local n = (tok or err == "hmac_failed" or err == "crypto_unavailable") and native_twin()
  if not n then return tok, err end
  local theirs
  if tok then
    theirs = guarded(compare_mint, n, tok, ip, host, scope, secret, tonumber(ttl_sec))
  elseif native_decides() then
    theirs = guarded(n.mint, s(ip), s(host), s(scope), s(secret), math.floor(ngx.time() + tonumber(ttl_sec)))
  end
  if theirs and native_decides() then return theirs, nil end
  return tok, err
end

-- native_stats: the counts, for /cfm-admin/native-stats. nil: this cfm-edge
-- has no twin.
function _M.native_stats()
  local d = ngx.shared and ngx.shared.cfm_metrics
  if not d or not native_twin() then return nil end
  local out = {}
  for _, k in ipairs({ "since", "same", "reason", "odd", "differ", "differ_at", "mint", "mint_bad", "mint_bad_at", "error", "error_at",
    "panel_same", "panel_mint" }) do
    out[k] = tonumber(d:get(NPFX .. k)) or 0
  end
  out.decides = native_decides() and "native" or "lua"
  return out
end

-- _set_native puts another twin in its place (tests).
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
local RV_PFX      = "clrrv|"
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
  return d:get(RV_PFX .. ip) ~= nil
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
  return removed
end

-- _warn_reset clears the per-worker warning throttle (tests).
function _M._warn_reset() warned, warn_win, warn_n = {}, nil, 0 end

return _M
