-- /var/lib/cfm/lua/cfm_tables.lua (CFM-managed canonical location)
--
-- The daemon's lists, as cfm-edge answers from the file the daemon writes
-- (/var/lib/cfm/edge-tables.bin; cfm-edge NATIVE-TABLES.md; internal/edgetables):
-- edge bans, client denies, vhost lockdowns, clearances taken back, fingerprint
-- policies, user-agent emergency rules. What the Lua did for them before is in
-- edge-native/0007-edge-lists.
--
--   ban(ip)                  "enforce", "log" (would block) or false; then true when it is
--                            by the client's IPv6 /64
--   lockdown(host)           true: the vhost is in lockdown (host: without port, any case)
--   deny(ip, country, asn)   true: an armed deny covers this client. nil: ask the daemon,
--                            in any doubt too (a country or an ASN that is not known).
--                            country: "" unknown; asn: digits, "0" no record, nil not known,
--                            or a function(ip) that answers so.
--   revoked(d, ip)           the clearance of ip was taken back (d: the decisions dict)
--   revoke_over(d, ip)       the daemon has just said that it no longer is
--   fp(tuple)                the policy armed for a tls_fp tuple ("" none), its fingerprint's id
--   ua(user_agent)           { ua = its one form, action = "block" / "throttle" } or nil
--   addr(ip)                 is this client left alone (the node's own address, loopback, IGNORE_IPS /
--                            IGNORE_NETS), is it a trusted proxy's own address: true, false or nil each,
--                            nil: not known here
--   client(ip, count)        what the address is counted as (count) or banned as: an IPv6 client's /64,
--                            else ip itself; nil: not known here
--   count_key(ip)            client(ip, true), and what is known of it where that is not
--   throttle(what, who, limit, window)
--                            one more request of `who` ("": one budget for all) for `what`, of
--                            which `limit` may come in `window` seconds: false, it may pass; the seconds to
--                            wait; nil, not counted
--
-- FAIL-OPEN, as nft's own absence would be: a cfm-edge without these functions, no file yet or
-- no such list answers "nothing" and never raises; cfm-edge counts it, and edge_health `native-tables`
-- reports it. A daemon that stopped leaves the last file: its bans go on until each one's end.

local hm = require "cfm_hostmatch"

local _M = {}

local MODE   = { [0] = false, "log", "enforce" }
local FP     = { [0] = "", "challenge", "challenge_v2", "deny" }
local UA     = { "throttle", "block" }
local OVER, OVER_SEC = "clrrv_over|", 5

local _ffi, _C, _id, _out, _len
local _A, _T, _key -- cfm-edge from 2026-12-30 on: the addresses, the throttles

local function native()
  if _C ~= nil then return _C end
  _C = false
  local ok, ffi = pcall(require, "ffi")
  if not ok then return _C end
  pcall(ffi.cdef, [[
    int cfm_tables_ban_v1(const unsigned char *ip, size_t len, int64_t now);
    int cfm_tables_revoked_v1(const unsigned char *ip, size_t len, int64_t now);
    int cfm_tables_lockdown_v1(const unsigned char *host, size_t len, int64_t now);
    int cfm_tables_deny_v1(const unsigned char *ip, size_t len,
      const unsigned char *country, size_t country_len, int64_t asn, int64_t now);
    int cfm_tables_fp_v1(const unsigned char *tuple, size_t tuple_len, int64_t now, unsigned char *id);
    int cfm_tables_ua_v1(const unsigned char *ua, size_t ua_len, int64_t now,
      unsigned char *out, size_t cap, size_t *out_len);
  ]])
  local found = pcall(function()
    return ffi.C.cfm_tables_ban_v1, ffi.C.cfm_tables_revoked_v1, ffi.C.cfm_tables_lockdown_v1,
      ffi.C.cfm_tables_deny_v1, ffi.C.cfm_tables_fp_v1, ffi.C.cfm_tables_ua_v1
  end)
  if found then
    _C, _ffi = ffi.C, ffi
    _id, _out, _len = ffi.new("unsigned char[8]"), ffi.new("unsigned char[1024]"), ffi.new("size_t[1]")
  end
  if not found then
    ngx.log(ngx.ERR, "[cfm] native_missing what=tables: cfm-edge's functions are not found, and the Lua goes without its lists")
    return _C
  end
  pcall(ffi.cdef, [[
    int cfm_tables_addr_v1(const unsigned char *ip, size_t len);
    int cfm_tables_client_v1(const unsigned char *ip, size_t len, int count, unsigned char *out);
    int cfm_throttle_v1(const unsigned char *what, size_t what_len, const unsigned char *who, size_t who_len,
      uint32_t limit, uint32_t window_ms);
  ]])
  _A = pcall(function() return ffi.C.cfm_tables_addr_v1, ffi.C.cfm_tables_client_v1 end)
  _T = pcall(function() return ffi.C.cfm_throttle_v1 end)
  _key = ffi.new("unsigned char[48]")
  return _C
end

-- One question: the answer's word (false, "log", "enforce"), then whether it is by the /64.
-- nil: none.
local function ask(f, key, ...)
  local C = native()
  if not C or type(key) ~= "string" or key == "" then return nil end
  local v = f(C, key, ...)
  local word = MODE[v % 8]
  if v < 0 or word == nil then return nil end -- (4: a deny that needs a country or an ASN that is not known)
  return word, v >= 8
end

local function get(f, ...)
  local ok, word, wide = pcall(ask, f, ...)
  if ok then return word, wide end
end

local function c_ban(C, ip) return C.cfm_tables_ban_v1(ip, #ip, ngx.time()) end
local function c_lockdown(C, host) return C.cfm_tables_lockdown_v1(host, #host, ngx.time()) end
local function c_revoked(C, ip) return C.cfm_tables_revoked_v1(ip, #ip, ngx.time()) end
local function c_deny(C, ip, country, asn)
  if type(asn) == "function" then asn = asn(ip) end
  country = type(country) == "string" and country or ""
  return C.cfm_tables_deny_v1(ip, #ip, country, #country, tonumber(asn) or -1, ngx.time())
end

function _M.ban(ip)
  local word, wide = get(c_ban, ip)
  return word or false, wide
end

function _M.lockdown(host)
  local ok, h = pcall(hm.normalize_host, host)
  return ok and get(c_lockdown, h) == "enforce"
end

function _M.deny(ip, country, asn)
  return get(c_deny, ip, country, asn) == "enforce" or nil
end

function _M.revoked(d, ip)
  if get(c_revoked, ip) ~= "enforce" then return false end
  -- the daemon's file says so a second or two longer than the daemon (revoke_over)
  return not (d and d:get(OVER .. ip))
end

function _M.revoke_over(d, ip) d:set(OVER .. ip, 1, OVER_SEC) end

local function fp(tuple)
  local C = native()
  if not C or type(tuple) ~= "string" or tuple == "" then return "" end
  local act = FP[C.cfm_tables_fp_v1(tuple, #tuple, ngx.time(), _id)] or ""
  return act, _id[0] ~= 0 and _ffi.string(_id, 8) or nil
end

function _M.fp(tuple)
  local ok, act, id = pcall(fp, tuple)
  if ok then return act, id end
  return ""
end

local function ua(raw)
  local C = native()
  if not C or type(raw) ~= "string" then return nil end
  local v = C.cfm_tables_ua_v1(raw, #raw, ngx.time(), _out, 1024, _len)
  if not UA[v] then return nil end
  return { ua = _ffi.string(_out, _len[0]), action = UA[v] }
end

function _M.ua(raw)
  local ok, rule = pcall(ua, raw)
  return ok and rule or nil
end

local bit = require "bit"

local function addr(ip)
  local C = native()
  if not C or not _A or type(ip) ~= "string" then return nil end
  local v = C.cfm_tables_addr_v1(ip, #ip)
  local alone, proxy = bit.band(v, 1) ~= 0, bit.band(v, 4) ~= 0
  if bit.band(v, 2) ~= 0 and not alone then alone = nil end
  if bit.band(v, 8) ~= 0 then proxy = nil end
  return alone, proxy
end

function _M.addr(ip)
  local ok, alone, proxy = pcall(addr, ip)
  if ok then return alone, proxy end
end

local function client(ip, count_it)
  local C = native()
  if not C or not _A or type(ip) ~= "string" then return nil end
  local n = C.cfm_tables_client_v1(ip, #ip, count_it and 1 or 0, _key)
  if n < 0 then return nil end
  return n > 0 and _ffi.string(_key, n) or ip
end

function _M.client(ip, count_it)
  local ok, key = pcall(client, ip, count_it)
  return ok and key or nil
end

-- The key of every counter and rate limit of a client. Its /64, unless that has an address in it which
-- is left alone (no ban would take it). Never an allow, an exact match, a clearance's binding
-- or a log line: those take the address.
function _M.count_key(ip) return _M.client(ip, true) or _M.client(ip) or ip end

local function throttle(what, who, limit, window)
  local C = native()
  if not C or not _T then return nil end
  local v = C.cfm_throttle_v1(what, #what, who, #who, limit, window * 1000)
  if v < 0 then return nil end
  return v > 0 and v
end

function _M.throttle(...)
  local ok, v = pcall(throttle, ...)
  if ok then return v end
end

function _M._reset(C, ffi) -- tests
  _C, _ffi = C, ffi
  _A, _T = C and true, C and true
  if ffi then _key = ffi.new("unsigned char[48]") end
  if ffi then _id, _out, _len = ffi.new("unsigned char[8]"), ffi.new("unsigned char[1024]"), ffi.new("size_t[1]") end
end

return _M
