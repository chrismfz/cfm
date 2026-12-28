-- Tests for cfm_fppolicy.lua — the client deny question of Step 2b. Pure luajit: ngx is mocked (md5 as an identity tag,
-- escape_uri passthrough), the shared dict is a TTL-less table (TTL behaviour
-- is the dict's, not this module's), and the RPC is a scripted stub.

package.path = "configs/lua/?.lua;" .. package.path

-- Stub cjson.safe (house pattern, cfm_decision_test.lua): a tiny decoder for
-- the flat {"action":..,"id":..,"ttl":..} objects this module consumes; any
-- other body decodes to nil, exactly like cjson.safe on invalid JSON.
package.loaded["cjson.safe"] = {
  decode = function(s)
    if type(s) ~= "string" or s:sub(1, 1) ~= "{" then return nil end
    local out = {}
    for k, v in s:gmatch('"(%w+)"%s*:%s*"([^"]*)"') do out[k] = v end
    for k, v in s:gmatch('"(%w+)"%s*:%s*(%d+)') do out[k] = tonumber(v) end
    for k, v in s:gmatch('"(%w+)"%s*:%s*(%a+)') do
      if v == "true" then out[k] = true elseif v == "false" then out[k] = false end
    end
    return out
  end,
}

_G.ngx = {
  md5 = function(s) return "md5(" .. tostring(s) .. ")" end,
  escape_uri = function(s) return (tostring(s or ""):gsub("|", "%%7C")) end,
}

local fpp = require("cfm_fppolicy")

local fails = 0
local function check(c, m)
  if c then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. m .. "\n")
end

local function new_dict()
  local store = {}
  return {
    get = function(_, k) local e = store[k]; return e and e.v or nil end,
    set = function(_, k, v, ttl) store[k] = { v = v, ttl = ttl } end,
    -- OpenResty semantics: incr without init on a missing key is "not
    -- found" (cfm_shdict then adds it), add refuses an existing key.
    incr = function(_, k, by, init, ttl)
      local e = store[k]
      if not e then
        if init == nil then return nil, "not found" end
        store[k] = { v = init + by, ttl = ttl }; return store[k].v
      end
      e.v = e.v + by
      return e.v
    end,
    add = function(_, k, v, ttl)
      if store[k] then return false, "exists" end
      store[k] = { v = v, ttl = ttl }; return true
    end,
    delete = function(_, k) store[k] = nil end,
    _store = store,
  }
end

-- ── lookup_ip: the client deny at the clearance fast path ────────────────────
-- Nothing armed node-wide: one RPC, then nothing per client for the ttl.
do
  local sh, calls = new_dict(), 0
  local deps = { sh = sh, rpc = function(path)
    calls = calls + 1
    check(path == "/nginx/ippolicy?ip=203.0.113.5", "lookup_ip rpc path: " .. path)
    return '{"action":"","armed":false,"ttl":30}', nil
  end }
  deps.ip = "203.0.113.5"
  check(fpp.lookup_ip(deps) == "", "nothing armed → no action")
  deps.ip = "203.0.113.6"
  deps.rpc = function() calls = calls + 1; return nil, "should not be called" end
  check(fpp.lookup_ip(deps) == "", "nothing armed, another client → no action")
  check(calls == 1, "nothing armed: one RPC node-wide, got " .. calls)
end

-- A deny armed: the denied client is answered deny (and cached); another
-- client is cached as no action.
do
  local sh, calls = new_dict(), 0
  local rpc = function(path)
    calls = calls + 1
    if path:find("198.51.100.1", 1, true) then
      return '{"action":"deny","armed":true,"ttl":30}', nil
    end
    return '{"action":"","armed":true,"ttl":30}', nil
  end
  check(fpp.lookup_ip({ ip = "198.51.100.1", sh = sh, rpc = rpc }) == "deny", "armed deny answered")
  check(fpp.lookup_ip({ ip = "198.51.100.1", sh = sh, rpc = rpc }) == "deny", "cached deny answered")
  check(fpp.lookup_ip({ ip = "198.51.100.2", sh = sh, rpc = rpc }) == "", "other client: no action")
  check(fpp.lookup_ip({ ip = "198.51.100.2", sh = sh, rpc = rpc }) == "", "other client cached")
  check(calls == 2, "one RPC per client, got " .. calls)
  check(sh._store["ipp|198.51.100.1|"].ttl == 120, "a deny is kept longer than the answer's ttl")
  check(sh._store["ipp|198.51.100.2|"].ttl == 30, "a no-action answer keeps the answer's ttl")
end

-- host and country ride the path; the cache is per (ip, host).
do
  local sh, paths = new_dict(), {}
  local rpc = function(path) paths[#paths + 1] = path; return '{"action":"","armed":true,"ttl":30}', nil end
  fpp.lookup_ip({ ip = "192.0.2.9", host = "webmail.example.com", country = "GR", sh = sh, rpc = rpc })
  check(paths[1] == "/nginx/ippolicy?ip=192.0.2.9&host=webmail.example.com&country=GR", "path: " .. tostring(paths[1]))
  fpp.lookup_ip({ ip = "192.0.2.9", host = "shop.example.com", sh = sh, rpc = rpc })
  check(#paths == 2, "another host is asked on its own")
  -- the edge's own ASN, where it decides (cfm_native.asn_first)
  fpp.lookup_ip({ ip = "192.0.2.10", country = "GR", asn_arg = function(ip) return ip == "192.0.2.10" and "&asn=6799&asnd=1" or "" end, sh = sh, rpc = rpc })
  check(paths[3] == "/nginx/ippolicy?ip=192.0.2.10&country=GR&asn=6799&asnd=1", "path with an ASN: " .. tostring(paths[3]))
  fpp.lookup_ip({ ip = "192.0.2.11", asn_arg = function() error("x") end, sh = sh, rpc = rpc })
  check(paths[4] == "/nginx/ippolicy?ip=192.0.2.11", "a failing asn_arg costs only the parameter: " .. tostring(paths[4]))
end

-- Fail-open: an RPC error, a garbage body, no ip.
do
  local sh = new_dict()
  check(fpp.lookup_ip({ ip = "192.0.2.1", sh = sh, rpc = function() return nil, "down" end }) == "",
        "rpc error fails open")
  check(fpp.lookup_ip({ ip = "192.0.2.2", sh = sh, rpc = function() return "garbage", nil end }) == "",
        "garbage body fails open")
  check(fpp.lookup_ip({ ip = "", sh = sh, rpc = function() error("no rpc without ip") end }) == "",
        "no ip → no action")
  check(fpp.lookup_ip(nil) == "", "nil deps → no action")
end

-- An older daemon (no /nginx/ippolicy, http 404): nothing armed node-wide,
-- one RPC, not one per cleared client.
do
  local sh, calls = new_dict(), 0
  local rpc = function() calls = calls + 1; return nil, "http 404 body=404 page not found" end
  check(fpp.lookup_ip({ ip = "192.0.2.40", sh = sh, rpc = rpc }) == "", "404 fails open")
  check(fpp.lookup_ip({ ip = "192.0.2.41", sh = sh, rpc = rpc }) == "", "404: another client")
  check(calls == 1, "404 caches nothing-armed node-wide, got " .. calls)
end

-- Over the per-second budget: fail open without an RPC.
do
  local sh, calls = new_dict(), 0
  local rpc = function() calls = calls + 1; return '{"action":"deny","armed":true,"ttl":30}', nil end
  for i = 1, 200 do fpp.lookup_ip({ ip = "10.0.0." .. i, sh = sh, rpc = rpc }) end
  check(fpp.lookup_ip({ ip = "10.0.1.1", sh = sh, rpc = rpc }) == "", "over budget fails open")
  check(calls == 200, "over budget makes no RPC, got " .. calls)
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("OK cfm_fppolicy_test")
