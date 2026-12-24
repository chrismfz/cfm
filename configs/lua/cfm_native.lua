-- /var/lib/cfm/lua/cfm_native.lua (CFM-managed canonical location)
--
-- cfm-edge's native module as this Lua sees it, and the comparison of its
-- country with ours (cfm-edge NATIVE-GEO.md, phase G2: shadow).
--
--   status()       what cfm_native_status_v1 says (decoded), or nil and why.
--   geo_compare()  after each real country lookup: the native $cfm_geo_cc for
--                  the same client next to it, counted. It decides nothing.
--   asn_arg()      the native $cfm_asn and its database's build, for the
--                  decision RPC: the daemon compares it with its own read.
--   stats()        both, for /cfm-admin/lua-stats and /cfm-admin/native-stats.
--
-- "Not reported" stays apart from "looked up, no record" everywhere: an older
-- cfm-edge has no function, one without the drop-in says "off", and an empty
-- variable is not an answer.
--
-- The two sides may hold databases of different dates: this Lua opens the
-- file once per worker and keeps it until a reload, the native table follows
-- the daemon's within seconds. So a comparison counts as agree / differ only
-- when both say the same build; the rest is other_version.
--
-- State lives here (package.loaded), one per worker; the counters in the
-- shared dict cfm_metrics, one per node, zero after an edge restart.

local _M = {}

local cjson = require "cjson.safe"
local shd   = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local BUF     = 8192   -- the status is about 700 bytes
local LOOK    = 1      -- seconds a worker keeps what the status said
local SAY     = 30     -- seconds between two "differs" lines of a node
local PREFIX  = "ngeo:"
local COUNTS  = { "agree", "agree_none", "differ", "other_version", "not_reported", "lua_failed" }

-- ── the native status ────────────────────────────────────────────────────────

local _fn          -- the function; false when this cfm-edge has none
local _buf, _ffi

local function native_fn()
  if _fn ~= nil then return _fn end
  _fn = false
  local ok, ffi = pcall(require, "ffi")
  if not ok then return false end
  -- declared twice in one worker is an error, and no harm
  pcall(ffi.cdef, "int cfm_native_status_v1(unsigned char *out, size_t cap);")
  local found, fn = pcall(function() return ffi.C.cfm_native_status_v1 end)
  if found and fn then
    _ffi, _buf, _fn = ffi, ffi.new("unsigned char[?]", BUF), fn
  end
  return _fn
end

function _M.status()
  local fn = native_fn()
  if not fn then return nil, "this cfm-edge has no cfm_native_status_v1" end
  local n = fn(_buf, BUF)
  if n <= 0 then return nil, "nothing to report yet" end
  if n > BUF then return nil, "the status needs " .. tostring(n) .. " bytes" end
  local st, err = cjson.decode(_ffi.string(_buf, n))
  if type(st) ~= "table" then return nil, "unreadable: " .. tostring(err) end
  return st
end

-- What the table in use is, at most LOOK seconds old:
--   { gen =, at =, country =, asn = } (when it was loaded; a build's Unix
--         time, 0: that database absent)
--   nil   the directive is on and nothing is loaded
--   false off, or no such cfm-edge: for this worker's whole life
local _seen, _seen_at = nil, nil

local function table_now(fresh)
  if _seen == false then return false end
  local now = ngx.now()
  if not fresh and _seen_at and now >= _seen_at and now - _seen_at < LOOK then return _seen end
  if not native_fn() then
    _seen = false
    return false
  end
  local st = _M.status()
  local g = st and st.geo
  _seen, _seen_at = nil, now
  if type(g) == "table" then
    if g.state == "off" then
      _seen = false
    elseif type(g.table) == "table" then
      local t = g.table
      _seen = {
        gen     = t.gen,
        at      = tonumber(t.loaded_at),
        country = type(t.country) == "table" and tonumber(t.country.build) or 0,
        asn     = type(t.asn) == "table" and tonumber(t.asn.build) or 0,
      }
    end
  end
  return _seen
end

-- The table that answered this request, wherever in it the lookup was made:
-- the one in use now, when it was in use before the request began (2 s: the
-- clocks are nginx's cached one and the system's, in whole seconds). Read
-- after the variable. nil when a table was swapped in since: its answer may
-- be the other one's.
local function table_that_answered()
  local t = table_now(true)
  if t and t.at and t.at + 2 <= ngx.req.start_time() then return t end
  return nil
end

-- The variable, for this request's own client only: nil when it is not
-- reported (absent on an older cfm-edge, or empty).
local function native_var(name, ip)
  if ip ~= ngx.var.remote_addr then return nil end
  local ok, v = pcall(function() return ngx.var[name] end)
  if not ok or v == nil or v == "" then return nil end
  return v
end

-- ── the comparison ───────────────────────────────────────────────────────────

local function count(fam, what)
  local d = ngx.shared.cfm_metrics
  if not d then return end
  d:add(PREFIX .. "since", ngx.time())
  shd.incr(d, PREFIX .. fam .. ":" .. what, 1)
end

local function say_differs(ip, cc, native, t)
  local d = ngx.shared.cfm_metrics
  if not d or not d:add(PREFIX .. "said", 1, SAY) then return end
  ngx.log(ngx.WARN, "[cfm_geo] kind=native_geo differs ip=", ip, " lua=", cc == "" and "--" or cc,
    " native=", native, " build=", t.country, " gen=", t.gen, " (one line per ", SAY, "s; the Lua decides)")
end

-- cc, resolved: what cfm_geo.country said; build: its database's.
function _M.geo_compare(ip, cc, resolved, build)
  local before = table_now()
  if before == false or type(ip) ~= "string" or ip ~= ngx.var.remote_addr then return end
  if ip:sub(1, 5) == "unix:" then return end
  local fam = ip:find(":", 1, true) and "v6" or "v4"
  if not resolved then return count(fam, "lua_failed") end
  local native = native_var("cfm_geo_cc", ip)
  if not native then return count(fam, "not_reported") end
  local same = native == (cc == "" and "--" or cc)
  if not before or not build or build ~= before.country then
    return count(fam, "other_version")
  end
  if same then
    count(fam, "agree")
    if cc == "" then count(fam, "agree_none") end
    return
  end
  -- A table swapped in since `before` was read is no disagreement.
  local t = table_that_answered()
  if not t or t.country ~= build then return count(fam, "other_version") end
  count(fam, "differ")
  say_differs(ip, cc, native, t)
end

-- "&asn=6799&asnb=1766620800" for the decision RPC; asn=0 is "looked up, no
-- record"; asnb=0 next to an asn, "of a table just swapped in or out", which
-- the daemon counts as another version; asnb=0 alone, "on, and not reported".
-- "" when it is off, or an older cfm-edge.
function _M.asn_arg(ip)
  if table_now() == false then return "" end
  local asn = native_var("cfm_asn", ip)
  if not asn or not asn:find("^%d+$") then return "&asnb=0" end
  local t = table_that_answered()
  return "&asn=" .. asn .. "&asnb=" .. string.format("%d", t and t.asn or 0)
end

local function compared()
  local d = ngx.shared.cfm_metrics
  if not d then return nil end
  local out = { since = tonumber(d:get(PREFIX .. "since")) }
  for _, fam in ipairs({ "v4", "v6" }) do
    local f = {}
    for _, what in ipairs(COUNTS) do
      f[what] = tonumber(d:get(PREFIX .. fam .. ":" .. what)) or 0
    end
    out[fam] = f
  end
  return out
end

-- native: the status, or not_reported and why. lua_geo: which file this
-- worker's cfm_geo opened, its date and its last error. geo_compare: the
-- node's counters.
function _M.stats()
  local out = { ts = ngx.time(), geo_compare = compared() }
  local st, why = _M.status()
  if st then out.native = st else out.not_reported = why end
  local ok, geo = pcall(require, "cfm_geo")
  if ok and type(geo) == "table" and geo.info then out.lua_geo = geo.info() end
  return out
end

return _M
