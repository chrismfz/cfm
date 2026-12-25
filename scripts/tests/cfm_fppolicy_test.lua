-- Tests for cfm_fppolicy.lua — edge-local fingerprint-policy lookup (master
-- plan E3 node slice). Pure luajit: ngx is mocked (md5 as an identity tag,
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

-- ── strip_grease: mirrors internal/tlsfp.isGREASE ────────────────────────────
check(fpp.strip_grease("") == "", "empty list unchanged")
check(fpp.strip_grease("TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256")
      == "TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256", "no grease → unchanged")
check(fpp.strip_grease("0x1a1a:TLS_AES_128_GCM_SHA256") == "TLS_AES_128_GCM_SHA256",
      "leading grease stripped")
check(fpp.strip_grease("X25519:0xfafa:prime256v1") == "X25519:prime256v1",
      "middle grease stripped")
check(fpp.strip_grease("0xAaAa:X25519") == "X25519", "mixed-case grease stripped")
check(fpp.strip_grease("0x1a2a:X25519") == "0x1a2a:X25519",
      "unequal hex bytes are NOT grease (Go parity)")
check(fpp.strip_grease("0x1b1b:X25519") == "0x1b1b:X25519",
      "low nibble must be 'a' (Go parity)")
check(fpp.strip_grease("0x1a1a7:X25519") == "0x1a1a7:X25519",
      "length must be exactly 6 (Go parity)")

-- ── key_input: the daemon's id input, positional fields preserved ────────────
local raw = "1|TLSv1.3|0x2a2a:TLS_AES_128_GCM_SHA256|0x3a3a:X25519|h2|HTTP/2.0|r"
check(fpp.key_input(raw) == "1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519|h2",
      "key_input strips grease and drops per-request fields (http ver, resumed)")
check(fpp.key_input("1|TLSv1.3||||HTTP/1.1|") == "1|TLSv1.3|||",
      "empty positional fields preserved, not collapsed (5 fields, 4 separators)")
check(fpp.key_input(nil) == nil, "nil tuple → nil")
check(fpp.key_input("") == nil, "empty tuple → nil")
check(fpp.key_input("2|TLSv1.3|a|b|c") == nil, "unknown version → nil")
check(fpp.key_input("1||a|b|c") == nil, "missing protocol → nil")

-- ── lookup: cache + RPC interplay ────────────────────────────────────────────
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

-- Armed answer is cached: second lookup makes NO rpc call.
do
  local sh, calls = new_dict(), 0
  local deps = {
    raw = raw, sh = sh,
    rpc = function(path)
      calls = calls + 1
      check(path:find("/nginx/fppolicy?fp=", 1, true) == 1, "rpc path shape")
      return '{"action":"deny","id":"c28caa00","ttl":30}', nil
    end,
  }
  local a1, id1 = fpp.lookup(deps)
  check(a1 == "deny" and id1 == "c28caa00", "armed lookup returns action+id")
  local a2, id2 = fpp.lookup(deps)
  check(a2 == "deny" and id2 == "c28caa00", "cached lookup same answer")
  check(calls == 1, "second lookup served from cache (calls=" .. calls .. ")")
  local b = sh._store["fpp|rpc_budget"]
  check(b and b.v == 1 and b.ttl == 1, "the rpc budget counter is created with a 1 s ttl")
end

-- GREASE rotation hits the SAME cache entry (the whole point of the key).
do
  local sh, calls = new_dict(), 0
  local deps = {
    sh = sh,
    rpc = function() calls = calls + 1; return '{"action":"challenge_v2","id":"aabbccdd","ttl":30}', nil end,
  }
  deps.raw = "1|TLSv1.3|0x1a1a:C1|0x2a2a:X25519|h2|HTTP/2.0|"
  local a1 = fpp.lookup(deps)
  deps.raw = "1|TLSv1.3|0xfafa:C1|0xbaba:X25519|h2|HTTP/2.0|r"
  local a2 = fpp.lookup(deps)
  check(a1 == "challenge_v2" and a2 == "challenge_v2", "v2 floor answer")
  check(calls == 1, "grease-rotated tuple reuses the cache entry (calls=" .. calls .. ")")
end

-- No-policy answers are cached too (the common case).
do
  local sh, calls = new_dict(), 0
  local deps = { raw = raw, sh = sh,
    rpc = function() calls = calls + 1; return '{"action":"","id":"11223344","ttl":30}', nil end }
  local a1 = fpp.lookup(deps)
  local a2 = fpp.lookup(deps)
  check(a1 == "" and a2 == "", "no-policy answer is empty")
  check(calls == 1, "negative answer cached")
end

-- RPC failure: fail-open + short negative cache (bounded retry pressure).
do
  local sh, calls = new_dict(), 0
  local deps = { raw = raw, sh = sh,
    rpc = function() calls = calls + 1; return nil, "timeout" end }
  local a1 = fpp.lookup(deps)
  local a2 = fpp.lookup(deps)
  check(a1 == "" and a2 == "", "rpc failure fails open")
  check(calls == 1, "failure negative-cached (no per-request retry)")
end

-- Garbage body: fail-open.
do
  local sh = new_dict()
  local a = fpp.lookup({ raw = raw, sh = sh, rpc = function() return "not json", nil end })
  check(a == "", "non-JSON body fails open")
end

-- Plain HTTP (no tuple): no rpc at all.
do
  local calls = 0
  local a = fpp.lookup({ raw = nil, sh = new_dict(),
    rpc = function() calls = calls + 1; return nil, nil end })
  check(a == "" and calls == 0, "no tuple → no rpc, no action")
end

-- RPC budget: over-budget uncached lookups fail open WITHOUT caching (a
-- key-minting client must not churn the dict) and without an RPC.
do
  local sh, calls = new_dict(), 0
  sh:set("fpp|rpc_budget", 1000, 1) -- budget already exhausted this second
  local a = fpp.lookup({ raw = raw, sh = sh,
    rpc = function() calls = calls + 1; return '{"action":"deny","id":"ff","ttl":30}', nil end })
  local nkeys = 0
  for _ in pairs(sh._store) do nkeys = nkeys + 1 end
  check(a == "" and calls == 0, "over-budget lookup fails open without an rpc")
  check(nkeys == 1, -- only the budget counter itself exists
        "over-budget lookup writes no cache entry (keys=" .. nkeys .. ")")
end

-- A junk-fingerprint flood spends the node-wide budget. A fingerprint that
-- was ARMED when last asked is asked anyway from the armed reserve (a flood
-- cannot spend it: only armed answers write fpps| keys), which refreshes its
-- answer; when the reserve is spent too it keeps its last answer. One never
-- asked still fails open; a disarm drops the stale answer; an RPC error
-- fails open and keeps it.
do
  local sh, calls, answer = new_dict(), 0, '{"action":"deny","id":"c28caa00","ttl":30}'
  local deps = { raw = raw, sh = sh, rpc = function() calls = calls + 1; return answer, nil end }
  local ck = "fpp|" .. ngx.md5(fpp.key_input(raw))
  local sk = "fpps|" .. ngx.md5(fpp.key_input(raw))
  check(fpp.lookup(deps) == "deny", "armed answer fetched")
  check(sh._store[sk] and sh._store[sk].ttl == 600, "the armed answer is kept 600 s under fpps|")
  sh._store[ck] = nil                                            -- the 30 s cache lapses
  for i = 1, 60 do                                               -- the flood
    fpp.lookup({ raw = "1|TLSv1.3|0x" .. i .. ":X|x25519|h2", sh = sh,
                 rpc = function() return '{"action":"","id":"","ttl":30}', nil end })
  end
  local before = calls
  local a, id = fpp.lookup(deps)
  check(a == "deny" and id == "c28caa00" and calls == before + 1,
        "over budget: an armed fingerprint is asked from the reserve (" .. tostring(a) .. ")")
  -- The reserve spent too: the stale answer, no RPC, nothing written.
  sh._store[ck] = nil
  sh:set("fpp|stale_budget", 1000, 1)
  before = calls
  a, id = fpp.lookup(deps)
  check(a == "deny" and id == "c28caa00" and calls == before and sh._store[ck] == nil,
        "reserve spent: the stale armed answer, no rpc, no cache write")
  local other = "1|TLSv1.3|TLS_CHACHA20_POLY1305_SHA256|X25519|h2"
  check(fpp.lookup({ raw = other, sh = sh, rpc = deps.rpc }) == "",
        "over budget: a fingerprint never asked still fails open")
  -- An RPC error (reserve available) fails open and keeps the stale answer.
  sh._store["fpp|stale_budget"] = nil
  sh._store[ck] = nil
  check(fpp.lookup({ raw = raw, sh = sh, rpc = function() return nil, "timeout" end }) == "",
        "an rpc error fails open")
  check(sh._store[sk] ~= nil, "…and keeps the stale answer")
  -- A disarm (asked while the budget allows) drops the stale answer.
  local sh2 = new_dict()
  local d2 = { raw = raw, sh = sh2, rpc = function() return answer, nil end }
  fpp.lookup(d2)
  answer = '{"action":"","id":"","ttl":30}'
  sh2._store[ck] = nil
  fpp.lookup(d2)
  check(sh2._store[sk] == nil, "a disarmed fingerprint has no stale answer to fall back on")
end

-- ttl<=0 from the daemon must not pin the entry forever (exptime 0 =
-- never-expire in ngx.shared): the module substitutes its default.
do
  local sh = new_dict()
  local a = fpp.lookup({ raw = raw, sh = sh,
    rpc = function() return '{"action":"deny","id":"aa11bb22","ttl":0}', nil end })
  check(a == "deny", "ttl=0 answer still enforced")
  local pinned = false
  for k, e in pairs(sh._store) do
    if k:find("fpp|md5", 1, true) and (not e.ttl or e.ttl <= 0) then pinned = true end
  end
  check(not pinned, "ttl=0 must be replaced by a positive default, never stored")
end

-- No dict: still answers (per-request RPC degradation).
do
  local a, id = fpp.lookup({ raw = raw, sh = nil,
    rpc = function() return '{"action":"challenge","id":"ee001122","ttl":30}', nil end })
  check(a == "challenge" and id == "ee001122", "dictless lookup still answers")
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
