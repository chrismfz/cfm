-- /var/lib/cfm/lua/cfm_native.lua (CFM-managed canonical location)
--
-- cfm-edge's native module as this Lua sees it: its country and ASN, which
-- decide where `cfm edge geo native on` (the default; cfm-edge NATIVE-GEO.md).
-- The edge's own MaxMind lookup that stood behind it is in
-- edge-native/0003-country-lookup.
--
--   status()       what cfm_native_status_v1 says (decoded), or nil and why.
--   country()      the native country, where it decides. nil: not known at the
--                  edge, the daemon looks it up.
--   asn_arg()      the native $cfm_asn and its database's build, for the
--                  decision RPC: the daemon compares it with its own read, and
--                  uses it where the native one decides.
--   asn_first()    asn_arg, only where it decides, for the clearance path's
--                  policy question (cfm_fppolicy.lookup_ip).
--   asn()          the ASN itself, only where it decides (cfm_tables.lua deny).
--   fp_count()     how many connections have cfm-edge's fingerprints of the
--                  ClientHello (NATIVE-FP.md; read in cfm_tlsfp.ja4).
--   tuple_count()  whether a TLS request had cfm-edge's `tls_fp` tuple (the same).
--   stats()        all of it, for /cfm-admin/lua-stats and native-stats.
--
-- Whether the native ones decide is $cfm_geo_native, a constant of the drop-in
-- (a map: "on"): absent, as in the shadow's drop-in, it is the daemon.
--
-- "Not reported" stays apart from "looked up, no record" everywhere: an older
-- cfm-edge has no function, one without the drop-in says "off", and an empty
-- variable is not an answer.
--
-- State lives here (package.loaded), one per worker; the counters in the
-- shared dict cfm_metrics, one per node, zero after an edge restart.

local _M = {}

local cjson = require "cjson.safe"
local shd   = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local BUF     = 8192   -- the status is about 700 bytes
local LOOK    = 1      -- seconds a worker keeps what the status said
local BATCH   = 16     -- native answers of a worker per count
local PREFIX  = "ngeo:"
local FP      = "nfps:"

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
--   { at =, asn = } (when it was loaded; the ASN database's build, Unix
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
        at  = tonumber(t.loaded_at),
        asn = type(t.asn) == "table" and tonumber(t.asn.build) or 0,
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

-- ── who decides ──────────────────────────────────────────────────────────────

-- Set for a worker's life: a changed drop-in comes with a reload, which makes
-- new workers.
local _first

local function first()
  if _first == nil then
    local ok, v = pcall(function() return ngx.var.cfm_geo_native end)
    if not ok then return false end -- a phase without variables: ask again
    _first = v == "on"
  end
  return _first
end

local _answered = 0

-- The country of this request's client as cfm-edge has it, "" for "looked up,
-- no record" (its "--" never leaves this module: every reader's unknown is
-- ""). nil: the table does not decide, or said nothing, which is counted.
function _M.country(ip)
  if not first() then return nil end
  if type(ip) ~= "string" or ip ~= ngx.var.remote_addr or ip:sub(1, 5) == "unix:" then return nil end
  local d = ngx.shared.cfm_metrics
  local v = native_var("cfm_geo_cc", ip)
  if v ~= "--" and not (v and v:find("^%a%a$")) then
    if d then
      shd.incr(d, PREFIX .. "by:none", 1)
      d:set(PREFIX .. "by:none_at", ngx.time())
    end
    return nil
  end
  _answered = _answered + 1
  if _answered >= BATCH then
    if d then shd.incr(d, PREFIX .. "by:native", _answered) end
    _answered = 0
  end
  return v == "--" and "" or v
end

-- ── the ASN, and what is reported ────────────────────────────────────────────

-- "&asn=6799&asnb=1766620800" for the decision RPC; asn=0 is "looked up, no
-- record"; asnb=0 next to an asn, "of a table just swapped in or out", which
-- the daemon counts as another version; asnb=0 alone, "on, and not reported".
-- "" when it is off, or an older cfm-edge. "&asnd=1" next to an asn: it is the
-- answer, not only something to compare (an older daemon ignores it).
function _M.asn_arg(ip)
  if table_now() == false then return "" end
  local asn = native_var("cfm_asn", ip)
  if not asn or not asn:find("^%d+$") then return "&asnb=0" end
  local t = table_that_answered()
  return "&asn=" .. asn .. "&asnb=" .. string.format("%d", t and t.asn or 0) .. (first() and "&asnd=1" or "")
end

-- asn_arg where the native ASN decides, else "": the clearance path asks for
-- a policy without a comparison in shadow, as before.
function _M.asn_first(ip)
  return first() and _M.asn_arg(ip) or ""
end

-- The ASN itself where the native one decides, as digits; "0": looked up, no
-- record. nil: not known here (cfm_tables.lua deny: the daemon is asked then).
function _M.asn(ip)
  if not first() then return nil end
  local asn = native_var("cfm_asn", ip)
  return asn and asn:match("^%d+$")
end

-- who decides in this worker, and for the node: the native answers (in whole
-- BATCHes of each worker) and the times the table said nothing.
local function decides()
  local d = ngx.shared.cfm_metrics
  local function get(k) return d and tonumber(d:get(PREFIX .. k)) or 0 end
  return {
    by = first() and "native" or "daemon",
    native = get("by:native"),
    none = get("by:none"), none_at = get("by:none_at"),
  }
end

-- ── the fingerprints ─────────────────────────────────────────────────────────

-- Whether a TLS connection has cfm-edge's fingerprints, by its first request
-- (log-cfm.lua, never behind a trusted proxy):
--   seen, none               the web listeners
--   panel, panel_none        the panel ports
--   q_seen, q_none           qtp, over HTTP/3 only
--   *_run                    how many in a row had none (since the last batch
--                            seen): a loss shows at once, however many came before

local _fp            -- does this worker's cfm-edge compute them?
local _fp_tuple      -- and the tls_fp tuple?
local _seen = 0

local function fp_on()
  if _fp == nil then
    local st, why = _M.status()
    if not st and why == "nothing to report yet" then return false end
    _fp = type(st) == "table" and type(st.fp) == "table" and st.fp.state == "on"
    _fp_tuple = _fp and st.fp.tuple == true
  end
  return _fp
end

local function fp_one(d, k, none, has)
  if has then
    shd.incr(d, FP .. k, 1)
    d:set(FP .. none .. "_run", 0)
  else
    shd.incr(d, FP .. none, 1)
    shd.incr(d, FP .. none .. "_run", 1)
  end
end

function _M.fp_count(var, ja4, qtp)
  local d = ngx.shared.cfm_metrics
  if not d or not fp_on() then return end
  d:add(FP .. "since", ngx.time())
  if var.is_panel_listener_port == "1" then
    fp_one(d, "panel", "panel_none", ja4)
    return
  end
  if ja4 then
    _seen = _seen + 1
    if _seen >= BATCH then
      shd.incr(d, FP .. "seen", _seen)
      d:set(FP .. "none_run", 0)
      _seen = 0
    end
  else
    fp_one(d, "seen", "none", false)
  end
  if var.server_protocol == "HTTP/3.0" then fp_one(d, "q_seen", "q_none", qtp) end
end

-- The `tls_fp` tuple (NATIVE-FP.md, F6): did a TLS request that needed one have
-- it? By every reading (cfm_tlsfp.value), never behind a trusted proxy:
--   tuple_seen         yes (counted by 16 per worker)
--   tuple_none         no; tuple_none_at, the last time
--   panel_tuple_*      the panel ports
-- Not on a cfm-edge that builds none: its status says so.
local _tuple = {}      -- seen, not yet written, by key

function _M.tuple_count(var, has)
  local d = ngx.shared.cfm_metrics
  if not d or not fp_on() or not _fp_tuple then return end
  local kind = has and "tuple_seen" or "tuple_none"
  if var.is_panel_listener_port == "1" then kind = "panel_" .. kind end
  if has then
    local n = (_tuple[kind] or 0) + 1
    if n < BATCH then
      _tuple[kind] = n
      return
    end
    _tuple[kind] = 0
    shd.incr(d, FP .. kind, n)
  else
    shd.incr(d, FP .. kind, 1)
    d:set(FP .. "tuple_none_at", ngx.time())
  end
  d:add(FP .. "since", ngx.time())
end

local function fp_stats()
  local d = ngx.shared.cfm_metrics
  if not d or not fp_on() then return nil end
  local out = {}
  for _, k in ipairs({ "since", "seen", "none", "panel", "panel_none", "q_seen", "q_none",
    "none_run", "panel_none_run", "q_none_run" }) do
    out[k] = tonumber(d:get(FP .. k)) or 0
  end
  if _fp_tuple then
    out.tuple = {}
    for _, k in ipairs({ "tuple_seen", "tuple_none", "tuple_none_at", "panel_tuple_seen", "panel_tuple_none" }) do
      out.tuple[k:gsub("tuple_", "")] = tonumber(d:get(FP .. k)) or 0
    end
  end
  return out
end

-- native: the status, or not_reported and why. fp_seen: absent when this
-- cfm-edge computes no fingerprints.
function _M.stats()
  local out = { ts = ngx.time(), geo_decides = decides(), fp_seen = fp_stats() }
  local st, why = _M.status()
  if st then out.native = st else out.not_reported = why end
  local cok, clr = pcall(require, "cfm_clearance")
  if cok and type(clr) == "table" and clr.native_stats then out.clearance = clr.native_stats() end
  local tok, tab = pcall(require, "cfm_tables")
  if tok and type(tab) == "table" and tab.stats then out.tables_seen = tab.stats() end
  local aok, sip = pcall(require, "cfm_selfip")
  if aok and type(sip) == "table" and sip.native_stats then out.addr_seen = sip.native_stats() end
  local lok, lg = pcall(require, "log-cfm")
  if lok and type(lg) == "table" and lg.native_stats then out.log_seen = lg.native_stats() end
  local jok, jd = pcall(require, "cfm_waf_judge")
  if jok and type(jd) == "table" and jd.native_stats then out.judge_seen = jd.native_stats() end
  local sok, sc = pcall(require, "cfm_cache")
  if sok and type(sc) == "table" and sc.stats then out.cache_seen = sc.stats() end
  return out
end

return _M
