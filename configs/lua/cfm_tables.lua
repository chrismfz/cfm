-- /var/lib/cfm/lua/cfm_tables.lua (CFM-managed canonical location)
--
-- cfm-edge's own answers from the edge tables (/var/lib/cfm/edge-tables.bin, internal/edgetables;
-- cfm-edge NATIVE-TABLES.md), next to the Lua's.
--
-- NATIVE: stage 1 (T1), shadow. The Lua decides; this compares and counts, and nothing reads an
-- answer from here. Off unless `cfm edge tables on` wrote cfm-edge's directive.
--
--   seen(kind, ip, mine [, country, asn])
--       kind "ban", "revoked", "lockdown" (ip is the host there) or "deny"; mine is the Lua's own
--       answer: false, "log" or "enforce". Never raises, returns nothing.
--   stats()   the counts, for cfm_native.stats() (edge_health `native-tables`).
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
local FORGET = 60    -- a first difference is forgotten
local PENDING = 256  -- of them at most, per worker: past it they are all forgotten
local SAY    = 30    -- between two log lines of a node
local BATCH  = 64    -- "neither", the common answer, is written once in so many
local KINDS  = { "ban", "revoked", "lockdown", "deny" }
local COUNTS = { "yes", "neither", "once", "differ", "none", "unsure" }

-- the functions; false when this cfm-edge has none, or the directive is not there. For the
-- worker's whole life: a changed drop-in comes with a reload, which makes new workers.
local _C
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
  ]])
  local found = pcall(function()
    return ffi.C.cfm_tables_ban_v1, ffi.C.cfm_tables_revoked_v1, ffi.C.cfm_tables_lockdown_v1, ffi.C.cfm_tables_deny_v1
  end)
  if found then _C = ffi.C end
  return _C
end

local function count(d, kind, what)
  shd.incr(d, PREFIX .. kind .. ":" .. what, 1)
  d:add(PREFIX .. "since", ngx.time())
end

local MODE = { [0] = false, [1] = "log", [2] = "enforce", [9] = "log", [10] = "enforce" }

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
  if not was or was.theirs ~= theirs or was.mine ~= mine or now - was.at > FORGET or now < was.at then
    if not was then
      if _npending >= PENDING then _pending, _npending = {}, 0 end
      _npending = _npending + 1
    end
    _pending[kind .. "|" .. key] = { at = now, theirs = theirs, mine = mine }
    return count(d, kind, "once")
  end
  if now - was.at < HOLD then return end
  count(d, kind, "differ")
  d:set(PREFIX .. "differ_at", now)
  if d:add(PREFIX .. "said", 1, SAY) then
    ngx.log(ngx.WARN, "[cfm_tables] kind=native_tables differs list=", kind, " of=", key,
      " lua=", mine or "no", " native=", theirs or "no", " (one line per ", SAY, "s; the Lua decides)")
  end
end

function _M.seen(...) pcall(seen, ...) end

-- nil: this cfm-edge does not answer from the tables, or is not told to.
function _M.stats()
  local d = ngx.shared.cfm_metrics
  if not d or not native() then return nil end
  local out = { since = tonumber(d:get(PREFIX .. "since")), differ_at = tonumber(d:get(PREFIX .. "differ_at")) }
  for _, k in ipairs(KINDS) do
    out[k] = {}
    for _, w in ipairs(COUNTS) do out[k][w] = tonumber(d:get(PREFIX .. k .. ":" .. w)) or 0 end
  end
  return out
end

_M._BATCH, _M._HOLD = BATCH, HOLD
function _M._reset(C) _C, _neither, _pending, _npending = C, {}, {}, 0 end -- tests

return _M
