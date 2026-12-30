-- The Lua functions cfm-edge's native WAF engine has twins of, against the
-- engine's own answers (fixtures/waf_native_twins.tsv says where they are from).
-- cfm-edge's `make test-rust` compares the functions the engine has a check of
-- its own for on hundreds of thousands of values;
-- this is the same question in CFM's CI, so that a change to a twinned function
-- fails with the change, not when the edge's shadow disagrees later.
-- ngx.decode_base64: padding or none, nothing else than the alphabet
local digit = {}
for i = 1, 64 do
  digit[("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"):byte(i)] = i - 1
end
local function decode_base64(s)
  s = s:match("^[^=]*")
  if #s % 4 == 1 then return nil end
  local out, bits, n = {}, 0, 0
  for i = 1, #s do
    local d = digit[s:byte(i)]
    if not d then return nil end
    bits, n = bits * 64 + d, n + 6
    if n >= 8 then
      n = n - 8
      local low = 2 ^ n
      out[#out + 1] = string.char(math.floor(bits / low))
      bits = bits % low
    end
  end
  return table.concat(out)
end
_G.ngx = {
  now = function() return 1000 end, log = function() end, decode_base64 = decode_base64,
  ERR = 0, WARN = 1, INFO = 2, ctx = {}, var = {},
}
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf") -- gives the detectors their config
local util = require("cfm_waf_util")
local det = require("cfm_waf_detectors")

local function hex(v)
  return v and (v:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) or "nil"
end
-- a request without its body: method, path, host (or, with `n` 4, method, path, path as
-- sent and query), then each header's name and value, each behind its length and a `:`
local function asked(f, n)
  n = n or 3
  return function(s, want)
    local v, at = {}, 1
    while at <= #s do
      local len, e = s:match("^(%d+):()", at)
      v[#v + 1], at = s:sub(e, e + len - 1), e + len
    end
    local h = {}
    for i = n + 1, #v, 2 do
      local k = v[i]:lower()
      local old = h[k]
      if old == nil then h[k] = v[i + 1]
      elseif type(old) == "table" then old[#old + 1] = v[i + 1]
      else h[k] = { old, v[i + 1] } end
    end
    h = util.waf_request_headers({ get_headers = function() return h end })
    if n == 4 then return f(h, v[1], v[2], v[3], v[4], want) or "nil" end
    return f(v[1], v[2], v[3], h) or "nil"
  end
end
local function headed(f) return asked(f, 4) end

local ask = {
  lua_normalize = function(s) return hex(util.normalize(s)) end,
  json_unescape_ascii = function(s) return hex(util.json_unescape_ascii(s)) end,
  remove_sql_comments = function(s) return hex(util.strip_sql_comments(s)) end,
}

local function unhex(h)
  return (h:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end
-- `<hex>.<n>.<hex>`: n dots between the halves
local function value(v)
  local a, n, b = v:match("^(%x*)%.(%d+)%.(%x*)$")
  if a then return unhex(a) .. ("."):rep(tonumber(n)) .. unhex(b) end
  return unhex(v)
end

-- engine 8's: how many lines (few where one is tens of KB) and how many answers
local HEADS = {
  rule_102 = { 4, 3 }, rule_103 = { 50, 2 }, rule_201 = { 200, 60 }, rule_202 = { 50, 2 }, rule_308 = { 50, 6 },
  rule_321 = { 80, 5 }, rule_411 = { 50, 2 }, rule_603 = { 50, 3 }, rule_604 = { 80, 17 }, rule_607 = { 50, 4 },
  rule_608 = { 80, 5 }, rule_609 = { 4, 3 }, rule_613 = { 50, 2 }, rule_10012 = { 50, 2 },
  rule_10023 = { 50, 3 }, rule_10032 = { 6, 5 },
}
-- engine 9's, the same (their hits are the twins' tags as they are)
local QUERY = {
  rule_101 = { 60, 2 }, rule_302 = { 60, 2 }, rule_306 = { 110, 5 }, rule_310 = { 170, 9 }, rule_312 = { 140,
  7 }, rule_320 = { 60, 2 }, rule_332 = { 210, 11 }, rule_335 = { 110, 5 }, rule_801 = { 130, 6 }, rule_339 = { 80, 3 },
}
local req = require("cfm_waf_native_request")
local RULES = req.RULES
for i = 1, 20 do
  local n, cfg = debug.getupvalue(req.init, i)
  if n == "CFG" then
    cfg.bad_ua_min_score = 1 -- every score of 201's
    for id in pairs(cfg.native_source) do cfg.native_source[id] = "shadow" end -- compared
  end
end
local fails, seen = 0, {}
local f = assert(io.open("scripts/tests/fixtures/waf_native_twins.tsv", "rb"))
for l in f:lines() do
  if l:sub(1, 1) ~= "#" then
    local name, h, want, hit = l:match("^(%S+)\t([%x.]*)\t(%S*)\t?(%S*)$")
    -- of a rule without a Lua only how its hit is put into words is left to ask
    local alone = name and req.ALONE[tonumber(name:match("^rule_(%d+)$"))]
    assert(name and (ask[name] or alone), "a line this test cannot read: " .. l:sub(1, 80))
    local got = alone and want or ask[name](value(h), want)
    seen[name] = seen[name] or { n = 0, answers = {}, kinds = 0 }
    local s = seen[name]
    s.n = s.n + 1
    if not s.answers[want] then s.answers[want] = true; s.kinds = s.kinds + 1 end
    -- the engine's hit, as the shadow's comparison puts it in the twin's words
    if HEADS[name] then
      local tag, val, num = hit:match("^([^:]+):(%x*):(%d+)$")
      assert(tag or hit == "-", "a line without the engine's hit: " .. l:sub(1, 80))
      local said = tag and RULES[tonumber(name:sub(6))](tag, unhex(val), {}, tonumber(num)) or "nil"
      if said ~= want then
        fails = fails + 1
        io.stderr:write(("FAIL: %s: the hit %s reads as %s, the twin says %s\n"):format(name, hit:sub(1, 200), said, want))
      end
    end
    if got ~= want then
      fails = fails + 1
      if fails <= 20 then
        io.stderr:write(("FAIL: %s(%s): the Lua says %s, the engine %s\n"):format(name, h:sub(1, 200), got, want))
      end
    end
  end
end
f:close()
-- What check() said, all of it; and the same with these rules at "native".
local function verdict(hit, reason, ttl, action, hits)
  local out = { tostring(hit), tostring(reason), tostring(ttl), tostring(action) }
  for _, x in ipairs(hits or {}) do
    out[#out + 1] = table.concat({ tostring(x.waf_rule_id), x.reason, tostring(x.ttl), tostring(x.action) }, " ")
  end
  return table.concat(out, "|")
end
local function at_native(ids, engine, check)
  local cfg
  for i = 1, 20 do
    local n, v = debug.getupvalue(req.init, i)
    if n == "CFG" then cfg = v end
  end
  local was = cfg.native_source
  cfg.native_source = {}
  for _, id in ipairs(ids) do cfg.native_source[id] = "native" end
  req._set(engine, function() return 1 end, function() return "the request" end, function() return 1 end)
  local v = check()
  cfg.native_source = was
  return v
end

-- What the count of a hit is called: of a rule without a Lua nothing is compared.
local function outcome(id) return req.ALONE[id] and "decided" or "agree" end

-- Who the client is, what cfm_body says, logins and XML-RPC, a wishlist (engine 14), the way
-- the edge runs them: check() with these alone in shadow, an engine that answers what cfm-edge's
-- answered of this request (waf_native_clients.tsv), and the comparison itself has to find each
-- of its hits said by the twin in the same words, and nothing else. A line: a request as above,
-- then `<id>=<tag>`, `/1` the number. In front of the body: `unread` or nothing, the client's
-- address, the connection's, `1` where the client is a trusted proxy, cfm_body's line.
do
  local ffi = require("ffi")
  for k in pairs(waf.get_config()) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  local IDS = { 337, 418, 419, 420, 501, 502, 510, 511, 512, 531 }
  for _, id in ipairs(IDS) do waf.set_rule(req.MODE[id], "logonly") end
  req._set(function() return 0 end, function() return 0 end, function() end) -- declares the structs
  local said, hit, given, proxy = nil, ffi.new("cfm_waf_hit_t[?]", #IDS), nil, nil
  local function str(s) return s.data ~= nil and ffi.string(s.data, s.len) or "" end
  local function engine(_, i, o)
    given = table.concat({ str(i.client), str(i.peer), i.client_flags, str(i.facts), i.body_flags }, " ")
    for n, h in ipairs(said) do
      local c = hit[n - 1]
      c.id, c.number, c.tag.data, c.tag.len, c.value.data, c.value.len = h.id, h.number, h.tag, #h.tag, nil, 0
    end
    o.hits, o.unread, o.hit, o.unread_id = #said, 0, hit, nil
    return #said
  end
  local sip = require("cfm_selfip")
  local was = sip.is_trusted_proxy
  sip.is_trusted_proxy = function(ip) return ip:lower() == proxy end
  local hits, n, counted = {}, 0, 0
  for l in io.lines("scripts/tests/fixtures/waf_native_clients.tsv") do
    if l:sub(1, 1) ~= "#" then
      local h, want = l:match("^(%x+)\t(.*)$")
      assert(h, "a line this test cannot read: " .. l:sub(1, 80))
      said = {}
      for id, tag, num in want:gmatch("(%d+)=([A-Z0-9_]+)/?(%d*)") do
        id = tonumber(id)
        said[#said + 1] = { id = id, tag = tag, number = tonumber(num) or 0 }
        hits[id] = (hits[id] or 0) + 1
      end
      local s, at, part = unhex(h), 1, {}
      for i = 1, 6 do
        local len, e = s:match("^(%d+):()", at)
        at = e + len
        part[i] = s:sub(e, at - 1)
      end
      local is, ip, peer, body = part[1], part[2], part[3], part[6]
      if ip == "" then ip = "203.0.113.9" end -- the edge always has one
      proxy = part[4] == "1" and ip:lower() or nil
      local line = part[5] ~= "" and part[5] or nil
      local rated
      req._set(engine, function() return 1 end, function() return "the request" end, function() rated = true return 1 end)
      local answer
      local check = function() headed(function(hdr, method, uri, raw, query)
        -- a counter of its own for each request: its first hit
        answer = verdict(waf.check({ method = method, uri = uri, raw_uri = raw, args = query, body = body, headers = hdr, host = "example.gr",
          ip = ip, peer = peer, cookie = util.header_string(hdr.cookie), body_unread = is == "unread",
          body_facts_line = line,
          shdict = { incr = function() return nil, "not found" end, add = function() return true end } }))
      end)(s:sub(at)) return answer end
      local shadow = check()
      n = n + 1
      if rated then counted = counted + 1 end
      local sum, bad = req._sum, {}
      if given ~= table.concat({ ip, peer, proxy and 1 or 0, line or "", is == "unread" and 2 or 0 }, " ") then
        bad[1] = "what the engine was given"
      end
      for _, id in ipairs(IDS) do
        for k, v in pairs(sum[id] or {}) do
          if k ~= outcome(id) then bad[#bad + 1] = id .. " " .. k .. "=" .. v end
        end
      end
      if at_native(IDS, engine, check) ~= shadow then bad[#bad + 1] = "another verdict at native" end
      if (req._sum.spared or 0) ~= (#said == 0 and 1 or 0) then bad[#bad + 1] = "spared=" .. tostring(req._sum.spared) end
      if #bad > 0 then
        fails = fails + 1
        if fails <= 20 then
          io.stderr:write(("FAIL: request %s, the engine %q: %s\n"):format(h:sub(1, 200), want, table.concat(bad, ", ")))
        end
      end
    end
  end
  sip.is_trusted_proxy = was
  if n < 600 or counted < 50 then
    fails = fails + 1
    io.stderr:write(("FAIL: %d requests of clients, %d of them counted\n"):format(n, counted))
  end
  for _, id in ipairs(IDS) do
    if (hits[id] or 0) < 10 then
      fails = fails + 1
      io.stderr:write(("FAIL: rule %d: %d hits in the fixture\n"):format(id, hits[id] or 0))
    end
  end
end
-- positive evidence: every twin was asked, with every kind of answer
for name in pairs(ask) do
  local s = seen[name] or { n = 0, kinds = 0 }
  local kinds = name == "rule_104" and 23 or (name == "rule_336" or name == "rule_612") and 4
    or name == "rule_410" and 15 or name == "rule_413" and 18 or 2
  local least = 80
  local own = HEADS[name] or QUERY[name]
  if own then least, kinds = own[1], own[2] end
  if s.n < least or s.kinds < kinds then
    fails = fails + 1
    io.stderr:write(("FAIL: %s: %d lines, %d answers in the fixture\n"):format(name, s.n, s.kinds))
  end
end
if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_twins_test: ok")
