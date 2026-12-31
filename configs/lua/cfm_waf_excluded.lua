-- cfm_waf_excluded: what CFM excludes from its WAF for a request. cfm-edge says it (cfm_waf_excluded_v1; its
-- NATIVE-WAF-EXCLUDES.md), by the file that the daemon writes; this asks, once a request, and counts. How a value,
-- a scope, an expiry or a client is read stands there and in the daemon (waf_exclude_match.go), and never here: the
-- Lua that did it is in edge-native/0023-waf-excludes.
--
-- No answer (no file yet, a cfm-edge without the function) is not "nothing is excluded": it is not known, and every
-- rule runs. That is counted, logged, and critical in edge_health (`native-waf-excludes`).
--
-- Counters in cfm_metrics, zero after an edge restart: neither (nothing excluded; by BATCH a worker), all, critical,
-- rules (what was excluded), none (no answer), failed (this file raised: no answer either).

local _M = {}

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init)

local PREFIX = "nwxn:"
local BATCH = 64
local SAY = 300 -- seconds between two lines in the log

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
    typedef struct { uint32_t size, critical, n, reserved; uint64_t seq; uint32_t ids[2048]; } cfm_waf_excluded_t;
    int cfm_waf_excluded_v1(void *r, const cfm_waf_excluded_in_t *in, cfm_waf_excluded_t *out);
  ]])
  local found, fn = pcall(function() return (_M._functions or ffi.C).cfm_waf_excluded_v1 end)
  if not found or not fn then return end
  inp, out = ffi.new("cfm_waf_excluded_in_t"), ffi.new("cfm_waf_excluded_t")
  inp.size, out.size = ffi.sizeof(inp), ffi.sizeof(out)
  C = fn
end

-- nil: no answer. Nothing of the answer is cfm-edge's memory.
local function ask(host, uri, ours)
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

local neither = 0
local function count(what)
  local d = ngx.shared.cfm_metrics
  if not d then return end
  if what == "neither" then
    neither = neither + 1
    if neither < BATCH then return end
    shd.incr(d, PREFIX .. what, neither)
    neither = 0
    return
  end
  shd.incr(d, PREFIX .. what, 1)
  if what == "none" or what == "failed" then
    d:set(PREFIX .. "none_at", ngx.time())
    if d:add(PREFIX .. "said", 1, SAY) then
      ngx.log(ngx.WARN, "[cfm_waf] kind=waf_excludes_unknown cfm-edge does not say what is excluded from the WAF: every rule runs ",
        "(one line per ", SAY, " s; `cfm edge check`)")
    end
  end
end

-- skip_all: the whole WAF is off for this host and path; skip_ids: { [<number>] = true }, the rules that do not count or do
-- another thing here, nil: none. The number is a rule's id, and above its 16 bits what it does (0: nothing); it goes back to
-- cfm-edge as it is (cfm_waf_native_request.lua). critical_only: only the CVE and webshell families do. ours: ip is the request's own client, and cfm-edge's
-- country and network decide here. Never raises.
function _M.skip_for(host, uri, ours)
  local ok, all, ids, critical = pcall(ask, host, uri, ours)
  if not ok or all == nil then
    pcall(count, ok and "none" or "failed")
    return false, nil, false
  end
  pcall(count, all and "all" or critical and "critical" or ids and "rules" or "neither")
  return all, ids, critical
end

-- For /cfm-admin/native-stats. by: who decides ("native"; a Lua from before it has no such field).
function _M.stats()
  local d = ngx.shared.cfm_metrics
  if not d then return nil end
  local o = { by = "native" }
  for _, k in ipairs { "neither", "all", "critical", "rules", "none", "none_at", "failed" } do
    o[k] = tonumber(d:get(PREFIX .. k)) or 0
  end
  return o
end

-- tests only: starts anew; functions: in place of cfm-edge's.
function _M._restart(functions)
  C, _M._functions, neither = nil, functions, 0
end

return _M
