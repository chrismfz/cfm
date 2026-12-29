-- Not a test: cfm-edge's WAF engine, for the tests of what check() does with a hit of a rule
-- whose Lua is gone (cfm_waf_native_request.lua ALONE). What the engine finds in a request is
-- tested there (cfm-edge modules/cfm_waf/tests, fixtures/request_cfm.tsv among them).
--   local engine = dofile("scripts/tests/waf_engine_stub.lua")
--   engine.says({ { 104, "ENV" } })            every request is a hit of 104 from now on
--   engine.says({ { 410, "PATH", "shell.php" } })   with the bytes it matched
--   engine.says(function(q) … end)             by q.uri, q.query, q.method, q.host, q.body, q.headers;
--                                              q.budget: how much of the body it was told to read;
--                                              q.unread / q.unmeasured: there was more of it / no length
--   engine.finds({ { "union select", 301, "SQLI" } })   where the text stands in the path, the query or as
--                                              much of the body as it may read (%XX and + decoded, lowercase)
--   engine.raises(true)                        rule 10026's site raises, on every request: late in check()
--   engine.gone()                              this cfm-edge has no engine
local ffi = require("ffi")
local req = require("cfm_waf_native_request")
local M = {}
local said, keep, hit = {}, nil, nil
-- the engine reads the headers from the request itself; there is none here, so what check() was given
local headers
local real_ask = req.ask
req.ask = function(ctx)
  headers = ctx.headers or {}
  local a, spare, found = real_ask(ctx)
  if not M.raising then return a, spare, found end
  return a, spare, setmetatable({}, { __index = function(_, id)
    if id == 10026 then error("boom") end
    return found[id]
  end })
end

local function str(s) return s.data ~= nil and ffi.string(s.data, s.len) or "" end
local function ask(_, q, out)
  local list = said
  if type(list) == "function" then
    list = list({ uri = str(q.uri), query = str(q.query), method = str(q.method), host = str(q.host),
                  body = str(q.body), budget = tonumber(q.body_budget), headers = headers,
                  unread = math.floor(q.body_flags / 2) % 2 == 1, unmeasured = math.floor(q.body_flags / 4) % 2 == 1 }) or {}
  end
  keep = {} -- the strings live as long as the answer
  hit = hit or ffi.new("cfm_waf_hit_t[16]")
  for n, h in ipairs(list) do
    local c, tag, value = hit[n - 1], h[2], h[3] or ""
    c.id, c.number = h[1], h[4] or 0
    c.tag.data, c.tag.len, c.value.data, c.value.len = tag, #tag, value, #value
    keep[n] = { tag, value }
  end
  out.hits, out.unread, out.hit, out.unread_id = #list, 0, hit, nil
  return #list
end
-- It has only these rules: every other one is still its Lua's.
local function loaded(_, _, id) return req.ALONE[id] and 1 or 0 end

function M.says(list)
  said = list
  if not M.on then
    req._set(ask, loaded, function() return nil end)
    M.on = true
  end
end
function M.finds(list)
  local normalize = require("cfm_waf_util").normalize
  M.says(function(q)
    local text = normalize(q.uri .. "?" .. q.query .. "&" .. q.body:sub(1, q.budget)):gsub("%+", " ")
    local out = {}
    for _, f in ipairs(list) do
      if text:find(f[1], 1, true) then out[#out + 1] = { unpack(f, 2, 5) } end
    end
    return out
  end)
end
function M.raises(on) M.raising = on end
function M.gone()
  M.on = false
  req._set(function() return -1 end, function() return 0 end, function() return nil end)
end
return M
