-- cfm_waf_excluded: what cfm-edge says CFM excludes from its WAF for a request (cfm_waf_excluded_v1; its
-- NATIVE-WAF-EXCLUDES.md), by the file the daemon writes.
--
-- X1: cfm_waf_excl.lua still decides. Here its answer and cfm-edge's are compared on each request the WAF runs
-- for, and counted (edge_health `native-waf-excludes`). The Lua's list is up to 10 seconds behind the file, so a
-- difference counts only if the same request still has it 25 seconds later.
--
-- Counters in cfm_metrics, zero after an edge restart: neither (none excludes anything; by BATCH a worker), all,
-- critical, rules (the same, by what it was), once (a difference seen the first time), differ, none (cfm-edge
-- said nothing).

local _M = {}

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init)

local PREFIX = "nwxn:"
local BATCH = 64
local HOLD, FORGET = 25, 300 -- seconds: a difference that stands this long counts; one older than that begins anew
local PENDING = 200          -- of them a worker keeps
local SAY = 300              -- seconds between two lines in the log

local C, ffi, get_request -- C: false where this cfm-edge has no such function
local inp, out

local function start()
  C = false
  local ok, f = pcall(require, "ffi")
  local ok_b, base = pcall(require, "resty.core.base")
  if not ok or not ok_b or type(base) ~= "table" or not base.get_request then return end
  ffi, get_request = f, base.get_request
  require("cfm_waf_native_request").cdef(ffi) -- cfm_waf_str_t
  pcall(ffi.cdef, [[
    typedef struct { uint32_t size, flags; cfm_waf_str_t host, uri; } cfm_waf_excluded_in_t;
    typedef struct { uint32_t size, critical, n, ids[2048]; } cfm_waf_excluded_t;
    int cfm_waf_excluded_v1(void *r, const cfm_waf_excluded_in_t *in, cfm_waf_excluded_t *out);
  ]])
  local found, fn = pcall(function() return (_M._functions or ffi.C).cfm_waf_excluded_v1 end)
  if not found or not fn then return end
  inp, out = ffi.new("cfm_waf_excluded_in_t"), ffi.new("cfm_waf_excluded_t")
  inp.size, out.size = ffi.sizeof(inp), ffi.sizeof(out)
  C = fn
end

-- What is excluded for a request: skip_all, skip_ids ({ [<id>] = true }, nil: none), critical_only, as
-- cfm_waf_excl.skip_for has them. nil: cfm-edge did not say. ours: ip is the request's own client, and
-- cfm-edge's country and network decide here. Nothing of the answer is cfm-edge's memory.
function _M.ask(host, uri, ours)
  if C == nil then start() end
  if not C or type(host) ~= "string" or type(uri) ~= "string" then return nil end
  inp.flags = ours and 1 or 0
  inp.host.data, inp.host.len, inp.uri.data, inp.uri.len = host, #host, uri, #uri
  local rc = C(get_request(), inp, out)
  if rc == 1 then return true, nil, false end
  if rc ~= 0 then return nil end
  local ids
  for i = 0, out.n - 1 do
    ids = ids or {}
    ids[out.ids[i]] = true
  end
  return false, ids, out.critical ~= 0
end

-- An answer as a word: "neither", "all", or "critical" and the rules, sorted.
local function word(all, ids, critical)
  if all then return "all" end
  local l = {}
  for id in pairs(ids or {}) do l[#l + 1] = id end
  if not l[1] then return critical and "critical" or "neither" end
  table.sort(l)
  return (critical and "critical " or "") .. table.concat(l, ",")
end

local neither = 0
local pending, npending = {}, 0

local function clean(v, max)
  return (tostring(v or "-"):sub(1, max):gsub("[%z\1-\32\92\127-\255]", function(c) return ("\\x%02X"):format(c:byte()) end))
end

-- all, ids, critical: the Lua's answer for this request.
function _M.compare(host, uri, ours, all, ids, critical)
  if C == nil then start() end
  local d = ngx.shared.cfm_metrics
  if not C or not d then return end
  local now = ngx.time()
  local n_all, n_ids, n_critical = _M.ask(host, uri, ours)
  if n_all == nil then
    shd.incr(d, PREFIX .. "none", 1)
    d:set(PREFIX .. "none_at", now)
    return
  end
  local mine, theirs = word(all, ids, critical), word(n_all, n_ids, n_critical)
  local key = npending > 0 and host .. uri
  local was = key and pending[key]
  if mine == theirs then
    if was then pending[key], npending = nil, npending - 1 end
    if mine ~= "neither" then
      shd.incr(d, PREFIX .. (all and "all" or critical and "critical" or "rules"), 1)
    else
      neither = neither + 1
      if neither >= BATCH then
        shd.incr(d, PREFIX .. "neither", neither)
        neither = 0
      end
    end
    d:add(PREFIX .. "since", now)
    return
  end
  if not was or was.mine ~= mine or was.theirs ~= theirs or now - was.at > FORGET or now < was.at then
    if not was then
      if npending >= PENDING then pending, npending = {}, 0 end
      npending = npending + 1
    end
    pending[host .. uri] = { at = now, mine = mine, theirs = theirs }
    shd.incr(d, PREFIX .. "once", 1)
    return
  end
  if now - was.at < HOLD then return end
  shd.incr(d, PREFIX .. "differ", 1)
  d:set(PREFIX .. "differ_at", now)
  if d:add(PREFIX .. "said", 1, SAY) then
    ngx.log(ngx.WARN, "[cfm_waf] kind=waf_excludes_differ lua=", mine:sub(1, 200):gsub(" ", "+"), " native=", theirs:sub(1, 200):gsub(" ", "+"),
      " host=", clean(host, 128), " uri=", clean(uri, 256), " (one line per ", SAY, " s; the Lua decides)")
  end
end

-- For /cfm-admin/native-stats. nil: this cfm-edge has no such function.
function _M.stats()
  if C == nil then start() end
  local d = ngx.shared.cfm_metrics
  if not C or not d then return nil end
  local o = {}
  for _, k in ipairs { "since", "neither", "all", "critical", "rules", "once", "differ", "differ_at", "none", "none_at" } do
    o[k] = tonumber(d:get(PREFIX .. k)) or 0
  end
  return o
end

-- tests only: starts anew; functions: in place of cfm-edge's.
function _M._restart(functions)
  C, _M._functions, neither, pending, npending = nil, functions, 0, {}, 0
end

return _M
