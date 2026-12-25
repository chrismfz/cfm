-- /var/lib/cfm/lua/cfm_geo.lua
--
-- Per-worker singleton MaxMind GeoIP lookup.
--
-- WHY THIS IS A MODULE
--
-- See the long-form pitfall block at the top of cfm.lua under
-- "PITFALL: access_by_lua_file top-level locals". Short version:
-- cfm.lua's chunk re-executes on every request, so a top-level
-- `local _geo_init_done = false` reset to false on every request and
-- `mmdb.init(path)` was called repeatedly. lua-resty-maxminddb's init
-- opens a fresh ~60 MB FFI mmap of the .mmdb file each call, and Lua's
-- GC doesn't release it (no `__gc` metamethod calls MMDB_close).
-- Mappings accumulated ~1/min until each worker had 200+ duplicate
-- maps of the same file (~13 GB virtual / ~0.5 GB resident per
-- worker). Confirmed on virgo via /proc/<pid>/maps captured by
-- `cfm debug` on 2026-05-09; bundle filed under
-- /var/lib/cfm/debug/20260509T143131Z/.
--
-- By living in `package.loaded["cfm_geo"]`, this module is initialised
-- exactly once per worker. The init flag and any mmdb handle are
-- module-scope locals — they survive across requests.
--
-- Sister-fix: cfm_waf_excl.lua holds the WAF-excludes cache state for
-- the same reason. Both modules document the rule "state that must
-- persist across requests goes in a `require`d module, never in a
-- top-level local of an access_by_lua_file body".
--
-- API: `local geo = require "cfm_geo"; local cc = geo.country(ip_str)`.

local _M = {}

local mmdb_ok, mmdb = pcall(require, "resty.maxminddb")

local _geo_db          = nil
local _geo_api_mode    = "disabled"
local _geo_init_done   = false
local _geo_warned      = false
local _geo_init_retry_at = 0   -- ngx.now() before which we skip re-opening the DB (F46)
local _geo_build       = nil   -- the open database's build (Unix time), nil when unknown
local _geo_opened_at   = nil
local _geo_error       = nil   -- the last failure, and when
local _geo_error_at    = nil

local GEO_DB_PATH = os.getenv("CFM_GEO_DB") or "/var/lib/cfm/maxmind/GeoLite2-City.mmdb"

-- After a transient DB open/init failure we retry — but not on every request:
-- re-opening the .mmdb is a ~60 MB FFI mmap on SUCCESS, and hammering it would
-- be wasteful. Wait this long between attempts. (A failed open creates no
-- mapping, and once init succeeds we never re-init, so the retry can't
-- reintroduce the mmap accumulation this module exists to prevent.)
local GEO_INIT_RETRY_SEC = 30

if mmdb_ok and type(mmdb) == "table" then
  if type(mmdb.init) == "function" and type(mmdb.lookup) == "function" then
    _geo_api_mode = "init_lookup"
  elseif type(mmdb.new) == "function" then
    _geo_api_mode = "new_object"
  else
    _geo_api_mode = "disabled"
  end
end

-- iso_of extracts the ISO-2 country from a lookup record in either schema CFM
-- installs at GEO_DB_PATH: MaxMind's nested {country = {iso_code = "GR"}}, or
-- IPLocate's FLAT {country_code = "GR", country_name = "Greece"} — the MaxMind
-- updater installs IPLocate's free ip-to-country database under the
-- GeoLite2-City.mmdb name when no MaxMind account is configured. Reading only
-- the nested field returned "" (as a RESOLVED answer) for every IP on such a
-- node. The daemon's Go enricher reads both schemas the same way
-- (internal/enrich/geodb.go).
local function iso_of(res)
  local c = res.country
  if type(c) == "table" and type(c.iso_code) == "string" then
    return c.iso_code
  end
  if type(res.country_code) == "string" then
    return string.upper(res.country_code)
  end
  return ""
end

local function geo_warn_once(...)
  _geo_error, _geo_error_at = table.concat({ ... }), ngx.now()
  if _geo_warned then return end
  _geo_warned = true
  ngx.log(ngx.WARN, _geo_error)
end

-- db_build reads a .mmdb's build_epoch from its metadata, which ends the file
-- (at most 128 KB, after the last marker). nil when it cannot tell. Read once
-- per open: lua-resty-maxminddb does not say it.
local function db_build(path)
  local f = io.open(path, "rb")
  if not f then return nil end
  local size = f:seek("end")
  f:seek("set", math.max(0, (size or 0) - 131072))
  local tail = f:read("*a") or ""
  f:close()
  local marker, at = "\171\205\239MaxMind.com", nil
  local from = 1
  while true do
    local s, e = tail:find(marker, from, true)
    if not s then break end
    at, from = e + 1, e + 1
  end
  if not at then return nil end
  -- the key (a string of 11 bytes: 0x40 + 11), then an unsigned integer: a
  -- control byte with its size, and for a uint64 (an extended type) one more
  local _, e = tail:find("\75build_epoch", at, true)
  if not e then return nil end
  local c, ext = tail:byte(e + 1, e + 2)
  if not c or not ext then return nil end
  local kind, n, p = math.floor(c / 32), c % 32, e + 2
  if kind == 0 and ext == 2 then
    p = p + 1
  elseif kind ~= 5 and kind ~= 6 then
    return nil
  end
  if n < 1 or n > 6 or #tail < p + n - 1 then return nil end
  local v = 0
  for i = p, p + n - 1 do v = v * 256 + tail:byte(i) end
  return v
end

-- opened notes which database was just opened. The daemon renames a new one
-- into place: `before` is the build read before the open, and only the same
-- one after it is surely the one opened.
local function opened(before)
  _geo_opened_at = ngx.now()
  _geo_build = before ~= nil and before == db_build(GEO_DB_PATH) and before or nil
end

-- not_found: the lookup ran and the database has no record of the address
-- (lua-resty-maxminddb says it as an error).
local function not_found(res, err) return res == nil and err == "not found" end

-- NATIVE: this lookup is moving into cfm-edge (its NATIVE-GEO.md), which can
-- answer from the daemon's table (/var/lib/cfm/edge-geo.bin, internal/edgegeo)
-- in $cfm_geo_cc and $cfm_asn. Off by default, three steps per node:
--   `cfm edge geo on` (G2, shadow): this Lua decides, cfm_native.lua counts how
--     often the two agree;
--   `cfm edge geo native on` (G3): the native answer decides, and this Lua
--     answers where there is none, and one request in 16 to be compared;
--   `cfm edge geo alone on` (the first step of G5): this file is not loaded.
-- edge-native/README.md "In flight" has the row.
--
-- country returns (iso_code, resolved) for ip_str.
--
-- `resolved` is true ONLY when an mmdb lookup actually completed — the code is a
-- real ISO country, or "" meaning this IP definitively has no country (a record
-- without one, or no record at all). It is
-- false when the lookup could not be performed: geo disabled, DB open/init
-- failed, within the post-failure retry cooldown, or a per-lookup error. In
-- every not-resolved case the code is "" as a fail-open fallback. Callers cache
-- only resolved answers (F25): a transient DB hiccup (e.g. the .mmdb caught mid
-- atomic-rename during a MaxMind update) must NOT be cached as a sticky "".
-- Legacy single-value callers (`local cc = geo.country(ip)`) still work — they
-- just drop the second value. Safe to call concurrently — the underlying mmdb
-- handle is read-only after init.
function _M.country(ip_str)
  if _geo_api_mode == "disabled" then
    if not mmdb_ok then
      geo_warn_once("[cfm_geo] lua-resty-maxminddb unavailable: ", tostring(mmdb), " — geo disabled")
    else
      geo_warn_once("[cfm_geo] lua-resty-maxminddb loaded but unsupported API — geo disabled")
    end
    return "", false
  end

  if _geo_api_mode == "init_lookup" then
    if not _geo_init_done then
      -- Within the post-failure cooldown: don't re-attempt the open yet.
      if _geo_init_retry_at ~= 0 and ngx.now() < _geo_init_retry_at then
        return "", false
      end
      -- pcall guards against FFI/library load errors (e.g. libmaxminddb.so missing).
      local build = db_build(GEO_DB_PATH)
      local call_ok, ok, err = pcall(mmdb.init, GEO_DB_PATH)
      if not call_ok or not ok then
        -- Open/init failed. Do NOT permanently disable the mode (that conflates
        -- a TRANSIENT failure — e.g. the .mmdb caught mid atomic-rename during a
        -- MaxMind DB update — with an unsupported library, and left geo off for
        -- the worker's whole life with no self-recovery; "" is fail-OPEN for
        -- country blocklists but fail-CLOSED for allowlists). Keep the mode and
        -- retry after a cooldown so a later good DB is picked up without a proxy
        -- reload (F46). We can't tell a broken library from a transient open
        -- error here, so both are retried — a genuinely broken lib just fails
        -- fast every GEO_INIT_RETRY_SEC.
        geo_warn_once("[cfm_geo] mmdb init failed: ", tostring(call_ok and err or ok),
                      " path=", GEO_DB_PATH, " — retrying every ", GEO_INIT_RETRY_SEC, "s")
        _geo_init_retry_at = ngx.now() + GEO_INIT_RETRY_SEC
        return "", false
      end
      _geo_init_done = true
      _geo_init_retry_at = 0
      opened(build)
    end
    local call_ok, res, err = pcall(mmdb.lookup, ip_str)
    if call_ok and not_found(res, err) then return "", true end
    if not call_ok or not res then
      if not call_ok and res then
        geo_warn_once("[cfm_geo] mmdb lookup error: ", tostring(res))
      elseif err then
        geo_warn_once("[cfm_geo] mmdb lookup failed: ", tostring(err))
      end
      return "", false
    end
    return iso_of(res), true
  end

  if _geo_api_mode == "new_object" then
    if not _geo_db then
      -- Within the post-failure cooldown: don't re-attempt the open yet.
      if _geo_init_retry_at ~= 0 and ngx.now() < _geo_init_retry_at then
        return "", false
      end
      -- pcall guards against FFI/library load errors.
      local build = db_build(GEO_DB_PATH)
      local call_ok, db, err = pcall(mmdb.new, GEO_DB_PATH)
      if not call_ok or not db then
        -- Open failed — retry after a cooldown rather than permanently disabling
        -- (same transient-vs-permanent conflation as the init_lookup path; F46).
        geo_warn_once("[cfm_geo] mmdb open failed: ", tostring(call_ok and err or db),
                      " path=", GEO_DB_PATH, " — retrying every ", GEO_INIT_RETRY_SEC, "s")
        _geo_init_retry_at = ngx.now() + GEO_INIT_RETRY_SEC
        return "", false
      end
      _geo_db = db
      _geo_init_retry_at = 0
      opened(build)
    end
    local call_ok, res, err = pcall(_geo_db.lookup, _geo_db, ip_str)
    if call_ok and not_found(res, err) then return "", true end
    if not call_ok or not res then
      if not call_ok and res then
        geo_warn_once("[cfm_geo] mmdb lookup error: ", tostring(res))
      elseif err then
        geo_warn_once("[cfm_geo] mmdb lookup failed: ", tostring(err))
      end
      return "", false
    end
    return iso_of(res), true
  end

  return "", false
end

-- build is the open database's build (Unix time), or nil: nothing is open, or
-- it could not be told. cfm_native.lua compares only databases of one build.
function _M.build() return _geo_build end

-- info is what this worker has, for lua-stats.
function _M.info()
  return {
    mode      = _geo_api_mode,
    path      = GEO_DB_PATH,
    open      = _M.initialised(),
    opened_at = _geo_opened_at,
    build     = _geo_build,
    error     = _geo_error,
    error_at  = _geo_error_at,
  }
end

-- mode returns the active backend ("init_lookup", "new_object",
-- "disabled"). Diagnostic only; not on the hot path.
function _M.mode() return _geo_api_mode end

-- initialised reports whether the backend has actually opened the DB.
-- Useful for tests and the diagnostics bundle.
function _M.initialised()
  return (_geo_api_mode == "init_lookup" and _geo_init_done) or
         (_geo_api_mode == "new_object"  and _geo_db ~= nil)
end

return _M
