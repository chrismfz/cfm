-- The Site Cache's rules, asked of cfm_cache.lua: reads the cases (fixtures/site_cache_cases.txt), a
-- line each, and gives them back with the Lua's answers. cfm-edge's cfm_cache crate runs the same
-- file (modules/cfm_cache/tests/cases.txt there), so the two cannot differ on any of them.
--
-- A line: fields with a TAB between, %XX for a byte that is not printable or is a %, the last one the answer.
--   page    policy method path args host cookie authorization range accept flags   ok | why
--   set     policy edge line                                                        tracking | edge | site:<name or ?>
--   store   status length cache-control x-accel-expires x-accel-buffering vary session cookie-why    ok | why
--   key     name                                                                    the name as cfm_cache.cookie_key has it
--   lifetime  ttl in s                                                               how long a page is good for, in s
-- policy: letters s (strict), and a=name / t=name, with a comma between; flags: f (a fragment header), c (a credential one).
local _M = {}
package.loaded["cjson.safe"] = package.loaded["cjson.safe"] or { decode = function() end }
package.loaded["cfm_bridge_cfg"] = { get = function() return { site_cache = true, micro_cache_enforce = true } end }
package.loaded["cfm_selfip"] = { is_self_origin = function() return false end }
_G.ngx = _G.ngx or { config = { nginx_version = 1031011 }, req = {}, now = function() return 0 end, log = function() end,
  WARN = 1, ERR = 2, shared = {}, var = {}, header = {}, ctx = {} }
local cache = require "cfm_cache"

local function dec(s) return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)) end
local function enc(s) return (s:gsub("[^\32-\36\38-\126]", function(c) return ("%%%02X"):format(c:byte()) end)) end
_M.dec, _M.enc = dec, enc
-- as the log has it (note_micro_why)
local function token(s) return (s:gsub("[^%w_%.:%-]", "_")) end

local function policy(s)
  local p = { micro = { on = true, ttl = "30s" }, gen = 7, strict_cookies = false }
  for w in s:gmatch("[^,]+") do
    local k, v = w:match("^([at])=(.*)$")
    if w == "s" then p.strict_cookies = true
    elseif k == "a" then p.auth_cookies = p.auth_cookies or {}; table.insert(p.auth_cookies, v)
    elseif k == "t" then p.tracking_cookies = p.tracking_cookies or {}; table.insert(p.tracking_cookies, v)
    else error("policy " .. s) end
  end
  return p
end

local ask = {}
function ask.page(p, method, path, args, host, cookie, auth, range, accept, flags)
  local ok, _, why = cache._micro_decision(policy(p), { method = method, uri = path, args = args, host = host, cookie = cookie,
    auth = auth, range = range, accept = accept, fragment = flags:find("f") and true, cred_header = flags:find("c") and true })
  return ok and "ok" or token(why)
end
-- the filter itself, on an answer with this one line
function ask.set(p, edge, line)
  local pol = policy(p)
  cache._rebuild_cache({ { host = "a.test", gen = 7, micro = { on = true }, auth_cookies = pol.auth_cookies, tracking_cookies = pol.tracking_cookies } })
  local h = { ["Set-Cookie"] = line }
  ngx.var = { cfm_upstream = "cfm_apache_micro", cfm_sc_unsafe = "1", cfm_edge_sc = edge, host = "a.test", cfm_cache_gen = "t27" }
  ngx.header, ngx.ctx = h, {}
  cache.micro_setcookie_filter()
  if h["Set-Cookie"] == nil then return "tracking" end
  if ngx.var.cfm_sc_unsafe == "" then return "edge" end
  return (ngx.ctx.cfm_micro_sc_why:gsub("^setcookie", "site"))
end
-- status, the three maps of the conf (cfm-conf.sh runs those), and the rest
function ask.store(status, length, cc, xae, xab, vary, session, sc)
  local l = cc:lower()
  local shared = false
  for z in l:gmatch("s%-maxage=(0*%d?)") do shared = shared or not z:find("[1-9]") end
  local private = l:find("private", 1, true) or l:find("no-store", 1, true) or l:find("no-cache", 1, true) or shared
  local big = length:find("^[5-9]%d%d%d%d%d%d$") or length:find("^[1-9]%d%d%d%d%d%d%d+$")
  return token(cache._micro_unstorable_reason(status, sc == "" and "" or "1", private and "1" or "", (xae:find("^0+$") or xae:find("^@")) and "1" or "",
    vary, xab, session, big and "1" or "", sc) or "ok")
end
function ask.key(name) return cache._cookie_key(name) end
function ask.lifetime(ttl) return tostring(cache._micro_seconds(tonumber(ttl))) end

function _M.fields(line)
  local f = {}
  for x in (line .. "\t"):gmatch("([^\t]*)\t") do f[#f + 1] = dec(x) end
  return f
end
-- the answer of a case, whatever its last field says
function _M.answer(line)
  local f = _M.fields(line)
  local kind = table.remove(f, 1)
  f[#f] = nil
  return enc(ask[kind](unpack(f)))
end
return _M
