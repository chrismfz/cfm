-- The XML-RPC rules 510-512 (and the auth burst 501) had three gaps (edge Lua
-- sweep 2026-10-09, PR 7):
--   * The Jetpack carve-out keyed on markers the client sends (`?for=jetpack`,
--     a Jetpack / WordPress.com UA, the word "jetpack" in the body): any client
--     could add one and run system.multicall / pingback.ping past the block
--     rules and every burst limit. A marker now counts only from a Jetpack
--     network (jetpack.com/ips-v4.txt).
--   * 510 / 511 looked for the method name in the first 2 KB of the body:
--     a comment or blanks before <methodName> hid it, and WordPress's IXR
--     decodes `system&#46;multicall`, CDATA and comments in the name. The
--     method names are read as IXR reads them, from the whole body.
--   * The burst counters were a get-then-set pair (lost increments between
--     workers, a window restarted by a race); one atomic cfm_shdict.incr each.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- A shared dict with TTLs on a settable clock.
local clock = 1000
local function newdict()
  local store, exp = {}, {}
  local d = {}
  local function live(k) if exp[k] and exp[k] <= clock then store[k] = nil; exp[k] = nil end return store[k] end
  function d:get(k) return live(k) end
  function d:set(k, v, ttl) store[k] = v; exp[k] = (ttl and ttl > 0) and clock + ttl or nil; return true end
  function d:add(k, v, ttl) if live(k) ~= nil then return false, "exists" end return d:set(k, v, ttl) end
  function d:incr(k, n, init)
    assert(init == nil, "dict:incr with an init (use cfm_shdict.incr)")
    if live(k) == nil then return nil, "not found" end
    store[k] = store[k] + n; return store[k]
  end
  return d
end

local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
-- The pad goes inside <methodCall>: WordPress rejects anything else before
-- its root tag.
local function call(name, pad)
  return '<?xml version="1.0"?><methodCall>' .. (pad or "") .. "<methodName>" .. name ..
         "</methodName><params><param><value><string>admin</string></value></param></params></methodCall>"
end
local function run(body, t)
  t = t or {}
  local hit, reason, _, action, hits = waf.check({
    uri = "/xmlrpc.php", args = t.args or "", method = "POST", ip = t.ip or "203.0.113.7", body = body,
    headers = { ["user-agent"] = t.ua or CHROME, ["content-type"] = "text/xml", accept = "*/*" },
    shdict = t.dict or newdict(),
  })
  local ids = {}
  for _, h in ipairs(hits or {}) do ids[#ids + 1] = tostring(h.waf_rule_id) end
  return { hit = hit, reason = tostring(reason), action = action, ids = "," .. table.concat(ids, ",") .. "," }
end
local function show(r) return r.reason .. "/" .. tostring(r.action) .. " ids=" .. r.ids end

-- ── Jetpack's own calls are let go only from its network ───────────────────
-- 510 and 511 have no Lua (edge-native/0011-waf-query-body-rules): cfm-edge says what is
-- called, and by a 2 in the hit's number that the request says it is Jetpack's. Which
-- addresses are Jetpack's is known here.
do
  local engine = dofile("scripts/tests/waf_engine_stub.lua")
  for _, t in ipairs({ { 510, "AUTH_WP_XMLRPC_MULTICALL" }, { 511, "AUTH_WP_XMLRPC_PINGBACK" } }) do
    local want = "," .. t[1] .. ","
    for number = 0, 3 do
      engine.says({ { t[1], t[2], nil, number } })
      local r = run(call("x"))
      check(r.ids:find(want, 1, true) and r.action == "block", t[1] .. "/" .. number .. " from 203.0.113.7: block (" .. show(r) .. ")")
      r = run(call("x"), { ip = "192.0.84.10" })
      check((r.ids:find(want, 1, true) == nil) == (number >= 2),
            t[1] .. "/" .. number .. " from a Jetpack network (" .. show(r) .. ")")
    end
  end
  -- A name the edge cannot see (padded past the 32 KB it reads): reported
  -- under 510 at logonly (burn-in), never blocked.
  engine.says({ { 510, "AUTH_WP_XMLRPC_HIDDEN_METHOD" } })
  local r = run(call("x"))
  check(r.ids:find(",510,", 1, true) and r.action == "logonly" and r.reason:find("HIDDEN_METHOD", 1, true),
        "a call with no method name in the first 32 KB: 510 logonly (" .. show(r) .. ")")
  engine.says({})
end

-- ── 512: an atomic per-IP window ────────────────────────────────────────────
do
  local dict = newdict()
  local one = call("wp.getUsersBlogs")
  local fired
  for i = 1, 6 do
    local r = run(one, { dict = dict, ip = "198.51.100.5" })
    if r.ids:find(",512,", 1, true) then fired = fired or i end
  end
  check(fired == 6, "512 fires on the 6th POST in its window (fired on " .. tostring(fired) .. ")")
  clock = clock + 61
  local r = run(one, { dict = dict, ip = "198.51.100.5" })
  check(not r.ids:find(",512,", 1, true), "a new window after 60 s starts over (" .. show(r) .. ")")
  -- And a Jetpack network's bursts are not counted.
  local jd = newdict()
  for _ = 1, 10 do r = run(one, { dict = jd, ip = "192.0.84.10", args = "for=jetpack" }) end
  check(not r.ids:find(",512,", 1, true), "a Jetpack network's POSTs: no 512 (" .. show(r) .. ")")
end

if fails > 0 then
  io.stderr:write(("xmlrpc hardening tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: xmlrpc 510-512 (Jetpack network, atomic burst window)")
