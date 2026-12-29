-- cfm_cache_native.lua: the Site Cache's rules as cfm-edge itself has them (its `cfm_cache_policy` and the
-- cfm_cache_*_v1 functions; cfm-edge NATIVE-CACHE.md, steps S1 and S2), asked for cfm_cache.lua.
--
-- NATIVE: [webdetector] SITE_CACHE_NATIVE = 0 (default): cfm_cache.lua decides, each answer of cfm-edge is
-- compared with its own and the differences are counted. 1: cfm-edge decides, and cfm_cache.lua only where
-- it says nothing (an older cfm-edge, no policy file yet).
--
-- The two get the policies on their own ways (cfm-edge from the daemon's file, in seconds; the Lua from the
-- bridge, in up to a minute), so after a change or a purge they have another policy for a moment: that is
-- counted apart (`policy`), and is a fault only when it lasts (edge_health `native-cache`).

local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local _M = {}

local PREFIX = "ncache:"
local KINDS  = { "page", "asset", "answer" }
local WHATS  = { "same", "differ", "policy", "none" }
local LOG_SEC = 60

local _ffi, _C, _out, _request
local _has_old -- cfm-edge has `old` in its answers (S4); an older one leaves whatever stood there
local function has_old(C) return (pcall(function() return C.cfm_cache_old_v1 end)) end
local _said = -math.huge

local function native()
  if _C ~= nil then return _C end
  _C = false
  local ok, ffi = pcall(require, "ffi")
  local bok, base = pcall(require, "resty.core.base")
  if not ok or not bok or type(base) ~= "table" or not base.get_request then return _C end
  pcall(ffi.cdef, [[
    typedef struct { int64_t version; int64_t ttl; uint32_t tracking; uint32_t site; uint32_t why_len; unsigned char why[144]; uint32_t old; } cfm_cache_v1_t;
    int cfm_cache_page_v1(void *r, cfm_cache_v1_t *out);
    int cfm_cache_asset_v1(void *r, cfm_cache_v1_t *out);
    int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len, int strip, cfm_cache_v1_t *out);
    int cfm_cache_keep_v1(void *r, int64_t secs);
    int cfm_cache_old_v1(void *r, int64_t secs);
    int cfm_cache_drop_v1(void *r);
  ]])
  local found = pcall(function()
    return ffi.C.cfm_cache_page_v1, ffi.C.cfm_cache_asset_v1, ffi.C.cfm_cache_answer_v1
  end)
  if found then _C, _ffi, _out, _request = ffi.C, ffi, ffi.new("cfm_cache_v1_t"), base.get_request; _has_old = has_old(_C) end
  return _C
end

local function count(kind, what)
  local d = ngx.shared.cfm_metrics
  if not d then return end
  d:add(PREFIX .. "since", ngx.time())
  shd.incr(d, PREFIX .. kind .. ":" .. what, 1)
  if what ~= "same" then d:set(PREFIX .. what .. "_at", ngx.time()) end
end

-- An answer as a table, false for "the host has no policy", nil for "not reported".
local function read(v)
  if v == 2 then return false end
  if v ~= 0 and v ~= 1 then return nil end
  return { ok = v == 1, gen = tonumber(_out.version), bucket = tonumber(_out.ttl), old = _has_old and tonumber(_out.old) or nil, tracking = tonumber(_out.tracking), site = tonumber(_out.site),
    why = v == 1 and "ok" or _ffi.string(_out.why, _out.why_len) }
end

local function ask(f, ...)
  local C = native()
  if not C then return nil end
  local ok, v = pcall(f, C, ...)
  if ok then return read(v) end
end

local function c_page(C) return C.cfm_cache_page_v1(_request(), _out) end
local function c_asset(C) return C.cfm_cache_asset_v1(_request(), _out) end
local function c_answer(C, gen, edge, strip)
  return C.cfm_cache_answer_v1(_request(), gen, edge, #edge, strip and 1 or 0, _out)
end

function _M.page() return ask(c_page) end
function _M.asset() return ask(c_asset) end
-- gen: the policy the request was let in by; edge: $cfm_edge_sc; strip: take the tracking lines out
function _M.answer(gen, edge, strip)
  return ask(c_answer, tonumber(gen) or 0, type(edge) == "string" and edge or "", strip)
end

-- What nginx is about to store, or to replace (S3): keep, it is good for that long; old, and may be given for
-- so long after that while a new one is fetched (S4); drop, the old copy goes.
-- True when done. An older cfm-edge, or a conf without cfm_cache_keep, does neither.
local function act(name, ...)
  local C = native()
  if not C then return false end
  local ok, v = pcall(function(...) return C[name](_request(), ...) end, ...)
  return ok and v == 1
end
function _M.keep(secs) return act("cfm_cache_keep_v1", secs) end
function _M.old(secs) return act("cfm_cache_old_v1", secs) end
function _M.drop() return act("cfm_cache_drop_v1") end

-- as the log has a reason (cfm_cache.lua note_micro_why), without a limit cfm-edge does not have
local function token(why) return (tostring(why):gsub("[^%w_%.:%-]", "_")) end

local function differs(kind, lua, n)
  count(kind, "differ")
  local now = ngx.now()
  if now - _said < LOG_SEC then return end
  _said = now
  ngx.log(ngx.WARN, "[cfm_cache] native differs: ", kind, ": the Lua says ", lua, ", cfm-edge ", n, " host=", ngx.var.host)
end

-- lua, n: { ok, gen, bucket, why }, or false for no policy. n nil: not reported.
local function compare(kind, lua, n)
  if not lua and not n then return end -- nothing is said of a host without a policy: most requests
  if n == nil then return native() and count(kind, "none") end
  if not lua or not n or lua.gen ~= n.gen then return count(kind, "policy") end
  local a, b = token(lua.why), n.why
  if lua.ok ~= n.ok or a ~= b or (lua.ok and kind == "page" and (lua.bucket ~= n.bucket or n.old and lua.old ~= n.old)) then
    return differs(kind, a .. "/" .. tostring(lua.bucket) .. "/" .. tostring(lua.old), b .. "/" .. tostring(n.bucket) .. "/" .. tostring(n.old))
  end
  count(kind, "same")
end

function _M.compare(kind, lua, n) pcall(compare, kind, lua, n) end

-- why: the Lua's word on the answer once it is fetched, n: cfm-edge's, gen: the policy the request was let in
-- by (cfm-edge may have it no more). A list of tries has no one status.
local function compare_answer(why, n, gen)
  if n.gen ~= gen then return count("answer", "policy") end
  local a = token(why or "ok")
  if a == n.why or n.why == "status:_" and a:sub(1, 7) == "status:" then return count("answer", "same") end
  differs("answer", a, n.why)
end

function _M.compare_answer(why, n, gen) if n then pcall(compare_answer, why, n, gen) end end

-- the Lua took `taken` tracking lines out of the answer
function _M.compare_tracking(taken, n, gen)
  if n and n.gen == gen and n.tracking ~= taken then pcall(differs, "answer", "tracking:" .. taken, "tracking:" .. n.tracking) end
end

function _M.stats()
  local d = ngx.shared.cfm_metrics
  local ok, b = pcall(require, "cfm_bridge_cfg")
  local out = { native = native() and true or false, decides = ok and b.get().site_cache_native == true }
  if not d then return out end
  out.since = tonumber(d:get(PREFIX .. "since"))
  for _, w in ipairs({ "differ", "policy", "none" }) do out[w .. "_at"] = tonumber(d:get(PREFIX .. w .. "_at")) end
  for _, k in ipairs(KINDS) do
    out[k] = {}
    for _, w in ipairs(WHATS) do out[k][w] = tonumber(d:get(PREFIX .. k .. ":" .. w)) or 0 end
  end
  return out
end

function _M._reset(C, ffi, request) -- tests
  _C, _ffi, _request, _said = C, ffi, request, -math.huge
  _has_old = C and C.cfm_cache_old_v1 ~= nil
  if ffi and C then _out = ffi.new("cfm_cache_v1_t") end
end

return _M
