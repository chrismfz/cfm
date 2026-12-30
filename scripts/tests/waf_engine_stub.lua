-- Not a test: cfm-edge's WAF engine, for the tests of what check() does with a hit of a rule.
-- What the engine finds in a request is
-- tested there (cfm-edge modules/cfm_waf/tests, fixtures/request_cfm.tsv among them).
--   local engine = dofile("scripts/tests/waf_engine_stub.lua")
--   engine.says({ { 104, "ENV" } })            every request is a hit of 104 from now on
--   engine.says({ { 410, "PATH", "shell.php" } })   with the bytes it matched
--   engine.says(function(q) … end)             by q.uri, q.query, q.method, q.host, q.body, q.headers;
--                                              q.budget: how much of the body it was told to read;
--                                              q.unread / q.unmeasured: there was more of it / no length
--                                              a longer body is asked about twice (body_scan_wide)
--   engine.finds({ { "union select", 301, "SQLI" } })   where the text stands in the path, the query or as
--                                              much of the body as it may read (%XX and + decoded, lowercase)
--   engine.raises(true)                        rule 10026's site raises, on every request: late in check()
--   engine.says({ { 402, "UPLOAD_PHP_TAG", o = 118, k = "f", past = true } })   a rule on a body's bytes:
--                                              it stands in $cfm_waf_hits, all but the tag as it is there
--   engine.forget(), engine.counted()          its counts of logins start anew; how many it has
--   engine.file(function(id, at) return "a.php", false end)   the name of a hit's file (nil: not found), and
--                                              whether it is WordPress's own media upload; none is, unless said
--   engine.judges(function(how, out, q) … return 0 end)   cfm_waf_judge_v1, by the structs; nil: an older engine
--   engine.decides(function(how, out, q) … return 0 end)  cfm_waf_decide_v1, the same way
--   engine.gone()                              this cfm-edge has no engine
local ffi = require("ffi")
local req = require("cfm_waf_native_request")
local M = {}
local said, keep, hit = {}, nil, nil
-- the engine reads the headers from the request itself; there is none here, so what check() was given
local headers
local real_ask = req.ask
require("cfm_waf")
-- the rules whose answer is in $cfm_waf_hits: no call asks for them
local in_line = {}
local MODES = require("cfm_waf_modes")
for id in pairs(MODES) do in_line[id] = not req.RULES[id] or nil end
local line, mine, told
local again -- the second question about one request; $cfm_waf_hits has its hits from the first
local SET = "0123456789ab"
req.ask = function(ctx)
  headers, line, again = ctx.headers or {}, {}, false
  if M.on and package.loaded["cfm_waf"] ~= told then -- loaded anew, with another config
    told = package.loaded["cfm_waf"]
    told._native_set_loaded(function(_, _, id) return MODES[id] and 1 or 0 end, function() return 18 end)
  end
  local a, found = real_ask(ctx)
  ngx.var = ngx.var or {}
  if M.on and (line[1] or ngx.var.cfm_waf_hits == mine) then -- not one that the test wrote
    mine = "v=1 set=" .. SET .. " done=1" .. (line[1] and " " or "") .. table.concat(line, " ")
    ngx.var.cfm_waf_hits = mine
  end
  if not M.raising then return a, found end
  return a, setmetatable({}, { __index = function(_, id)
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
  local n = 0
  for _, h in ipairs(list) do
    if in_line[h[1]] and again then
      -- it is there
    elseif in_line[h[1]] then
      line[#line + 1] = ("%d:%s;t=raw;%so=%d;past=%d"):format(h[1], h[2], h.k and "k=" .. h.k .. ";" or "", h.o or 0, h.past and 1 or 0)
    else
      local c, tag, value = hit[n], h[2], h[3] or ""
      c.id, c.number = h[1], h[4] or 0
      c.tag.data, c.tag.len, c.value.data, c.value.len = tag, #tag, value, #value
      n = n + 1
      keep[n] = { tag, value }
    end
  end
  again = true
  out.hits, out.unread, out.hit, out.unread_id = n, 0, hit, nil
  return n
end
local function loaded(_, _, id) return MODES[id] and 1 or 0 end
-- The rules that count: by rule, kind, client and window, as ngx.now() goes.
local counts = {}
local function rate(rule, kind, kind_len, client, client_len, window)
  local key = rule .. "|" .. kind:sub(1, kind_len) .. "|" .. client:sub(1, client_len)
  local now, c = ngx.now and ngx.now() or 0, counts[key]
  if not c or now >= c.till then c = { n = 0, till = now + window / 1000 }; counts[key] = c end
  c.n = c.n + 1
  return c.n
end
-- cfm_waf_upload_v1
local file, name = nil, nil
local judge, decide
function M.judges(f, g)
  judge, decide = f, g or decide
  if M.on then M.on = false end
  M.says(said)
end
function M.decides(f)
  decide = f or false
  M.judges(judge)
end
function M.file(f)
  file = f
  if not M.on then M.says({}) end
end
local function upload(_, _, id, at, out)
  local leave
  if file then name, leave = file(id, tonumber(at)) else name, leave = nil, false end
  out.leave = leave and 1 or 0
  out.name.data, out.name.len = name, name and #name or 0
  return 0
end
function M.forget() counts = {} end
function M.counted() local n = 0; for _, c in pairs(counts) do n = n + c.n end return n end

function M.says(list)
  said = list
  if not M.on then
    req._set(ask, loaded, function() return nil end, rate, upload,
      judge and function(_, q, how, out) return judge(how, out, q) end,
      decide and function(_, q, how, out) return decide(how, out, q) end)
    M.on, told = true, nil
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
  if told then told._native_set_loaded(nil) end
  mine = nil
  if ngx.var then ngx.var.cfm_waf_hits = nil end
end
return M
