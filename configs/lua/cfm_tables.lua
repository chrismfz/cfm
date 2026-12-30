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
--   stats()                  for cfm_native.stats() (edge_health `native-tables`)
--
-- FAIL-OPEN, as nft's own absence would be: a cfm-edge without these functions, no file yet or
-- no such list answers "nothing", never raises, and is counted ("none"), which edge_health
-- reports. A daemon that stopped leaves the last file: its bans go on until each one's end.

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)
local hm  = require "cfm_hostmatch"

local _M = {}

local PREFIX = "ntab:"
local KINDS  = { "ban", "deny", "lockdown", "revoked", "fp", "ua", "throttle" }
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
  if not found then return _C end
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

local _none = {} -- kind -> the second it was last counted: a list that is off costs no more than that

local function count(kind, what)
  local d = ngx.shared.cfm_metrics
  if not d then return end
  if what == "none" then
    if _none[kind] == ngx.time() then return end
    _none[kind] = ngx.time()
  end
  d:add(PREFIX .. "since", ngx.time())
  shd.incr(d, PREFIX .. kind .. ":" .. what, 1)
  if what == "none" then
    d:set(PREFIX .. "none_at", ngx.time())
    d:set(PREFIX .. kind .. ":none_at", ngx.time())
  end
end

-- One question: the answer's word (false, "log", "enforce"), then whether it is by the /64.
-- nil: none.
local function ask(kind, f, key, ...)
  local C = native()
  if not C or type(key) ~= "string" or key == "" then return nil end
  local v = f(C, key, ...)
  if v == 4 then count(kind, "unsure"); return nil end
  local word = MODE[v % 8]
  if v < 0 or word == nil then count(kind, "none"); return nil end
  if word then count(kind, "yes") end
  return word, v >= 8
end

local function get(kind, f, ...)
  local ok, word, wide = pcall(ask, kind, f, ...)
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
  local word, wide = get("ban", c_ban, ip)
  return word or false, wide
end

function _M.lockdown(host)
  local ok, h = pcall(hm.normalize_host, host)
  return ok and get("lockdown", c_lockdown, h) == "enforce"
end

function _M.deny(ip, country, asn)
  return get("deny", c_deny, ip, country, asn) == "enforce" or nil
end

function _M.revoked(d, ip)
  if get("revoked", c_revoked, ip) ~= "enforce" then return false end
  -- the daemon's file says so a second or two longer than the daemon (revoke_over)
  return not (d and d:get(OVER .. ip))
end

function _M.revoke_over(d, ip) d:set(OVER .. ip, 1, OVER_SEC) end

local function fp(tuple)
  local C = native()
  if not C or type(tuple) ~= "string" or tuple == "" then return "" end
  local act = FP[C.cfm_tables_fp_v1(tuple, #tuple, ngx.time(), _id)]
  if act == nil then count("fp", "none"); act = "" end
  if act ~= "" then count("fp", "yes") end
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
  if v == 0 then return nil end
  if not UA[v] then return count("ua", "none") end
  count("ua", "yes")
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
  if v < 0 then count("throttle", "none") return nil end
  if v == 0 then return false end
  count("throttle", "yes")
  return v
end

function _M.throttle(...)
  local ok, v = pcall(throttle, ...)
  if ok then return v end
end

-- native: this cfm-edge has the functions. yes: an entry applied; none: cfm-edge had no such
-- list, counted once a second by each worker; unsure: a deny that needs a country or an ASN that was not known.
function _M.stats()
  local d = ngx.shared.cfm_metrics
  local out = { native = native() and true or false }
  out.addr = _A and true or false
  if not d then return out end
  out.since, out.none_at = tonumber(d:get(PREFIX .. "since")), tonumber(d:get(PREFIX .. "none_at"))
  for _, k in ipairs(KINDS) do
    out[k] = {}
    for _, what in ipairs({ "yes", "none", "unsure" }) do
      out[k][what] = tonumber(d:get(PREFIX .. k .. ":" .. what)) or 0
    end
    out[k].none_at = tonumber(d:get(PREFIX .. k .. ":none_at"))
  end
  return out
end

function _M._reset(C, ffi) -- tests
  _C, _ffi, _none = C, ffi, {}
  _A, _T = C and true, C and true
  if ffi then _key = ffi.new("unsigned char[48]") end
  if ffi then _id, _out, _len = ffi.new("unsigned char[8]"), ffi.new("unsigned char[1024]"), ffi.new("size_t[1]") end
end

return _M
