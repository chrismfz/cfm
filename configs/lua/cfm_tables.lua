-- /var/lib/cfm/lua/cfm_tables.lua (CFM-managed canonical location)
--
-- cfm-edge's own answers from the edge tables (/var/lib/cfm/edge-tables.bin, internal/edgetables;
-- cfm-edge NATIVE-TABLES.md), next to the Lua's.
--
-- NATIVE: stage 2, off by default. `cfm edge tables on`: shadow, the Lua decides and this compares
-- and counts. `cfm edge tables native on`: cfm-edge's answer decides, the Lua's is behind it where it
-- has none ("not reported", or a deny it cannot tell), and the two are still compared.
--
--   seen(kind, ip, mine [, country, asn])
--       kind "ban", "revoked", "lockdown" (ip is the host there) or "deny"; mine is the Lua's own
--       answer: false, "log" or "enforce", or nil: the Lua has none (nothing to compare). Returns
--       cfm-edge's answer where it decides (false, "log", "enforce"; then true when it is by the
--       client's IPv6 /64), else nil. Never raises.
--   fp(raw)          the fingerprint policy of a `tls_fp` tuple where cfm-edge decides: the action
--                    ("" none) and the fingerprint's id, as cfm_fppolicy.lookup. nil: ask as before.
--   fp_seen(raw, action, id)   in shadow, next to the Lua's answer.
--   ua(raw)          a user agent's emergency rule where cfm-edge decides: { ua =, action = }, or
--                    false for none. nil: ask as before.
--   ua_seen(raw, action)       in shadow, next to the Lua's answer (nil: no rule).
--   stats()          the counts, for cfm_native.stats() (edge_health `native-tables`).
--
-- The two copies are not taken at the same moment (the Lua asks every 5 s, and only while there
-- are requests; cfm-edge looks at the file every second), so a difference counts only when the
-- same client still differs in the same way HOLD seconds after it was first seen, and the two did
-- not agree on it in between; the first time is "once". What is pending is the worker's own: two of
-- the Lua's lists (lockdown, deny) are each worker's too.

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local _M = {}

local PREFIX = "ntab:"
local HOLD   = 15    -- seconds a difference has to last
local HOLD_FP = 45   -- the Lua keeps a fingerprint's answer for 30 s
local FORGET = 60    -- after that long more, a first difference is forgotten
local PENDING = 256  -- of them at most, per worker: past it they are all forgotten
local SAY    = 30    -- between two log lines of a node
local BATCH  = 64    -- "neither", the common answer, is written once in so many
local KINDS  = { "ban", "revoked", "lockdown", "deny", "fp", "ua" }
local COUNTS = { "yes", "neither", "once", "differ", "none", "unsure" }

-- the functions; false when this cfm-edge has none, or the directive is not there. For the
-- worker's whole life: a changed drop-in comes with a reload, which makes new workers.
local _C
local _ffi
local _first -- does cfm-edge's answer decide? $cfm_tables_native, a constant of the drop-in
local _neither = {}
local _pending, _npending = {}, 0 -- "kind|key" -> { at =, theirs =, mine = }

local function native()
  if _C ~= nil then return _C end
  local ok, nat = pcall(require, "cfm_native")
  local st, why
  if ok and type(nat) == "table" and nat.status then st, why = nat.status() end
  if not st and why == "nothing to report yet" then return false end -- ask again
  _C = false
  if type(st) ~= "table" or type(st.tables) ~= "table" or st.tables.state ~= "on" then return false end
  local fok, ffi = pcall(require, "ffi")
  if not fok then return false end
  -- declared twice in one worker is an error, and no harm
  pcall(ffi.cdef, [[
    int cfm_tables_ban_v1(const unsigned char *ip, size_t ip_len, int64_t now);
    int cfm_tables_revoked_v1(const unsigned char *ip, size_t ip_len, int64_t now);
    int cfm_tables_lockdown_v1(const unsigned char *host, size_t host_len, int64_t now);
    int cfm_tables_deny_v1(const unsigned char *ip, size_t ip_len,
      const unsigned char *country, size_t country_len, int64_t asn, int64_t now);
    int cfm_tables_fp_v1(const unsigned char *tuple, size_t tuple_len, int64_t now, unsigned char *id);
    int cfm_tables_ua_v1(const unsigned char *ua, size_t ua_len, int64_t now,
      unsigned char *out, size_t cap, size_t *out_len);
  ]])
  local found = pcall(function()
    return ffi.C.cfm_tables_ban_v1, ffi.C.cfm_tables_revoked_v1, ffi.C.cfm_tables_lockdown_v1, ffi.C.cfm_tables_deny_v1,
      ffi.C.cfm_tables_fp_v1, ffi.C.cfm_tables_ua_v1
  end)
  if found then _C, _ffi = ffi.C, ffi end
  return _C
end

local function first()
  if _first == nil then
    local ok, v = pcall(function() return ngx.var.cfm_tables_native end)
    if not ok then return false end -- a phase without variables: ask again
    _first = v == "on"
  end
  return _first
end

local function count(d, kind, what)
  shd.incr(d, PREFIX .. kind .. ":" .. what, 1)
  d:add(PREFIX .. "since", ngx.time())
end

local MODE = { [0] = false, [1] = "log", [2] = "enforce", [9] = "log", [10] = "enforce" }

-- Counts one answer of cfm-edge's next to the Lua's (both false, or a word). of: what a log line
-- names, when it is not the key.
local function compare(d, kind, key, mine, theirs, now, hold, of)
  local pk = _npending > 0 and kind .. "|" .. key
  local was = pk and _pending[pk]
  if theirs == mine then
    if was then _pending[pk], _npending = nil, _npending - 1 end
    if mine then return count(d, kind, "yes") end
    local n = (_neither[kind] or 0) + 1
    if n >= BATCH then
      shd.incr(d, PREFIX .. kind .. ":neither", n)
      d:add(PREFIX .. "since", now)
      n = 0
    end
    _neither[kind] = n
    return
  end
  if not was or was.theirs ~= theirs or was.mine ~= mine or now - was.at > hold + FORGET - HOLD or now < was.at then
    if not was then
      if _npending >= PENDING then _pending, _npending = {}, 0 end
      _npending = _npending + 1
    end
    _pending[kind .. "|" .. key] = { at = now, theirs = theirs, mine = mine }
    return count(d, kind, "once")
  end
  if now - was.at < hold then return end
  count(d, kind, "differ")
  d:set(PREFIX .. "differ_at", now)
  if d:add(PREFIX .. "said", 1, SAY) then
    ngx.log(ngx.WARN, "[cfm_tables] kind=native_tables differs list=", kind, " of=", of or key,
      " lua=", mine or "no", " native=", theirs or "no", " (one line per ", SAY, "s; ",
      first() and "cfm-edge" or "the Lua", " decides)")
  end
end

local function seen(kind, key, mine, country, asn)
  local C = native()
  if not C then return end
  local d = ngx.shared.cfm_metrics
  if not d or type(key) ~= "string" or key == "" then return end
  local now, v = ngx.time(), nil
  if kind == "ban" then
    v = C.cfm_tables_ban_v1(key, #key, now)
  elseif kind == "revoked" then
    v = C.cfm_tables_revoked_v1(key, #key, now)
  elseif kind == "lockdown" then
    v = C.cfm_tables_lockdown_v1(key, #key, now)
  else
    if type(asn) == "function" then asn = asn(key) end
    local cc = type(country) == "string" and country or ""
    v = C.cfm_tables_deny_v1(key, #key, cc, #cc, tonumber(asn) or -1, now)
  end
  if v == -1 then return count(d, kind, "none") end
  if v == 4 then return count(d, kind, "unsure") end
  local theirs = MODE[v]
  if theirs == nil then return count(d, kind, "none") end -- a later cfm-edge's word
  if mine ~= nil then compare(d, kind, key, mine, theirs, now, HOLD) end
  if first() then return theirs, v >= 8 end
end

function _M.seen(...)
  local ok, theirs, wide = pcall(seen, ...)
  if ok then return theirs, wide end
end

-- ── the fingerprints and the user agents ─────────────────────────────────────

local FP = { [0] = "", "challenge", "challenge_v2", "deny" }
local UA = { "throttle", "block" }
local _id, _out, _len

-- cfm-edge's own policy and id for a tuple; nil: not reported.
local function fp_of(raw)
  local C = native()
  if not C or type(raw) ~= "string" or raw == "" then return nil end
  _id = _id or _ffi.new("unsigned char[8]")
  local act = FP[C.cfm_tables_fp_v1(raw, #raw, ngx.time(), _id)]
  if act and _id[0] ~= 0 then return act, _ffi.string(_id, 8) end
  return act, nil
end

function _M.fp(raw)
  if not native() or not first() then return nil end
  local ok, act, id = pcall(fp_of, raw)
  if not ok then return nil end
  local d = ngx.shared.cfm_metrics
  if act == nil then
    if d then pcall(count, d, "fp", "none") end
    return nil
  end
  if d and act ~= "" then pcall(count, d, "fp", "yes") end
  return act, id
end

local function fp_seen(raw, action, id)
  if not native() or first() then return end
  local d = ngx.shared.cfm_metrics
  -- (without an id the Lua has no answer: the daemon did not give one)
  if not d or type(id) ~= "string" or id == "" then return end
  local act, mine = fp_of(raw)
  if act == nil then return count(d, "fp", "none") end
  -- the id is part of the answer: another one would disarm every policy
  if act == "" and action == "" and mine == id then
    return compare(d, "fp", id, false, false, ngx.time(), HOLD_FP)
  end
  compare(d, "fp", id, (action == "" and "no" or action) .. ":" .. id,
    (act == "" and "no" or act) .. ":" .. (mine or "-"), ngx.time(), HOLD_FP)
end
function _M.fp_seen(...) pcall(fp_seen, ...) end

-- cfm-edge's own rule for a user agent: action, its one form; false: none; nil: not reported.
local function ua_of(raw)
  local C = native()
  if not C then return nil end
  if type(raw) ~= "string" then raw = "" end
  if not _out then _out, _len = _ffi.new("unsigned char[1024]"), _ffi.new("size_t[1]") end
  local v = C.cfm_tables_ua_v1(raw, #raw, ngx.time(), _out, 1024, _len)
  if v == 0 then return false end
  if not UA[v] then return nil end
  return UA[v], _ffi.string(_out, _len[0])
end

function _M.ua(raw)
  if not native() or not first() then return nil end
  local ok, act, ua = pcall(ua_of, raw)
  if not ok then return nil end
  local d = ngx.shared.cfm_metrics
  if act == nil then
    if d then pcall(count, d, "ua", "none") end
    return nil
  end
  if not act then return false end
  if d then pcall(count, d, "ua", "yes") end
  return { ua = ua, action = act }
end

local function ua_seen(raw, action)
  if not native() or first() then return end
  local d = ngx.shared.cfm_metrics
  if not d then return end
  local act, ua = ua_of(raw)
  if act == nil then return count(d, "ua", "none") end
  compare(d, "ua", tostring(raw):sub(1, 200), action or false, act, ngx.time(), HOLD, ua)
end
function _M.ua_seen(...) pcall(ua_seen, ...) end

-- nil: this cfm-edge does not answer from the tables, or is not told to.
function _M.stats()
  local d = ngx.shared.cfm_metrics
  if not d or not native() then return nil end
  local out = { by = first() and "native" or "lua", since = tonumber(d:get(PREFIX .. "since")), differ_at = tonumber(d:get(PREFIX .. "differ_at")) }
  for _, k in ipairs(KINDS) do
    out[k] = {}
    for _, w in ipairs(COUNTS) do out[k][w] = tonumber(d:get(PREFIX .. k .. ":" .. w)) or 0 end
  end
  return out
end

_M._BATCH, _M._HOLD, _M._HOLD_FP = BATCH, HOLD, HOLD_FP
function _M._reset(C, ffi) _C, _ffi, _first, _neither, _pending, _npending = C, ffi, nil, {}, {}, 0 end -- tests

return _M
