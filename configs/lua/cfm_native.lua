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
--   flow_compared()  whether the Lua's word on a request's first steps is cfm-edge's ($cfm_flow, its NATIVE-FLOW.md).
--
-- Whether the native ones decide is $cfm_geo_native, a constant of the drop-in
-- (a map: "on"): absent, as in the shadow's drop-in, it is the daemon.
--
-- "Not reported" stays apart from "looked up, no record" everywhere: an older
-- cfm-edge has no function, one without the drop-in says "off", and an empty
-- variable is not an answer.
--
-- State lives here (package.loaded), one per worker. What was asked and how often there was no answer, cfm-edge counts:
-- /cfm-admin/native-stats is its own page (edge-native/0028-native-stats has the Lua that was behind it).

local _M = {}

local cjson = require "cjson.safe"

local BUF     = 32768  -- the status is some 5 KB, and grows with what cfm-edge does
local LOOK    = 1      -- seconds a worker keeps what the status said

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

-- The WAF looked at a request of this host: cfm-edge counts it (cfm_waf_seen_v1), and tells the daemon now and then. false: it has no such count.
-- One declaration a worker, here in a module: in cfm.lua, which is loaded anew for each request, it would fill LuaJIT's table of C types.
local _seen

function _M.waf_seen(host)
  if _seen == nil then
    _seen = false
    local ok, ffi = pcall(require, "ffi")
    if ok then
      pcall(ffi.cdef, "int cfm_waf_seen_v1(const char *host, size_t len);")
      local found, fn = pcall(function() return ffi.C.cfm_waf_seen_v1 end)
      _seen = found and fn or false
    end
  end
  return _seen and _seen(host, #host) == 1
end
-- (it may open a connection to the daemon, and close another, whose request's Lua runs then: never from compiled code, as in cfm_ask.lua)
if jit and jit.off then jit.off(_M.waf_seen, true) end

-- cfm-edge counts them (its status, `flow`); a difference is logged, a line a second and worker, without what the client sent.
local _compared, _differ_at

function _M.flow_compared(edge, lua)
  if _compared == nil then
    _compared = false
    local ok, ffi = pcall(require, "ffi")
    if not ok then return end
    pcall(ffi.cdef, "void cfm_flow_compared_v1(int same);")
    local found, fn = pcall(function() return ffi.C.cfm_flow_compared_v1 end)
    _compared = found and fn or false
  end
  if not _compared then return end
  _compared(edge == lua and 1 or 0)
  if edge ~= lua and _differ_at ~= ngx.time() then
    _differ_at = ngx.time()
    ngx.log(ngx.WARN, "[cfm] flow_differ edge=", edge, " lua=", lua)
  end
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

-- The country of this request's client as cfm-edge has it, "" for "looked up,
-- no record" (its "--" never leaves this module: every reader's unknown is
-- ""). nil: the table does not decide, or said nothing.
function _M.country(ip)
  if not first() then return nil end
  if type(ip) ~= "string" or ip ~= ngx.var.remote_addr or ip:sub(1, 5) == "unix:" then return nil end
  local v = native_var("cfm_geo_cc", ip)
  if v ~= "--" and not (v and v:find("^%a%a$")) then return nil end
  return v == "--" and "" or v
end

-- ── the ASN ──────────────────────────────────────────────────────────────────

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

-- Does cfm-edge's table decide for this address: is it this request's client, and is the table on?
function _M.ours(ip)
  return first() and type(ip) == "string" and ip == ngx.var.remote_addr and ip:sub(1, 5) ~= "unix:"
end

-- The ASN itself where the native one decides, as digits; "0": looked up, no
-- record. nil: not known here (cfm_tables.lua deny: the daemon is asked then).
function _M.asn(ip)
  if not first() then return nil end
  local asn = native_var("cfm_asn", ip)
  return asn and asn:match("^%d+$")
end

-- /cfm-admin/native-stats is cfm-edge's own page. Only an edge config from before that asks here: the package puts the Lua in its
-- place always, its config only where that passes the edge's test. So edge_health says what is the matter, and no Lua stops.
function _M.stats()
  return { ts = ngx.time(), not_reported = "the edge's config is older than its Lua: see why the package did not deploy it, then reload the edge" }
end

return _M
