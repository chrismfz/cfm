-- The XML-RPC rules 510 to 512: Jetpack's own calls are let go only from its networks
-- (jetpack.com/ips-v4.txt), for its marks are the client's to send (edge Lua sweep
-- 2026-10-09), and 512 counts in a window. cfm-edge says what is called, and by a 2 in the
-- hit's number that the request says it is Jetpack's. Which addresses are Jetpack's is known here.

local clock = 1000
_G.ngx = {
  now           = function() return clock end,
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
  })
  local ids = {}
  for _, h in ipairs(hits or {}) do ids[#ids + 1] = tostring(h.waf_rule_id) end
  return { hit = hit, reason = tostring(reason), action = action, ids = "," .. table.concat(ids, ",") .. "," }
end
local function show(r) return r.reason .. "/" .. tostring(r.action) .. " ids=" .. r.ids end

-- ── Jetpack's own calls are let go only from its network ───────────────────
local engine = dofile("scripts/tests/waf_engine_stub.lua")
do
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
  local function burst(number) engine.says({ { 512, "AUTH_WP_XMLRPC_POST_BURST", nil, number } }) end
  burst(0)
  local one = call("wp.getUsersBlogs")
  local fired
  for i = 1, 6 do
    local r = run(one, { ip = "198.51.100.5" })
    if r.ids:find(",512,", 1, true) then fired = fired or i end
  end
  check(fired == 6, "512 fires on the 6th POST in its window (fired on " .. tostring(fired) .. ")")
  clock = clock + 61
  local r = run(one, { ip = "198.51.100.5" })
  check(not r.ids:find(",512,", 1, true), "a new window after 60 s starts over (" .. show(r) .. ")")
  -- And a Jetpack network's bursts are not counted.
  burst(2)
  for _ = 1, 10 do r = run(one, { ip = "192.0.84.10", args = "for=jetpack" }) end
  local other
  for _ = 1, 6 do other = run(one, { ip = "198.51.100.6", args = "for=jetpack" }) end
  check(other.ids:find(",512,", 1, true), "its marks from another address: 512 (" .. show(other) .. ")")
  check(not r.ids:find(",512,", 1, true), "a Jetpack network's POSTs: no 512 (" .. show(r) .. ")")
end

if fails > 0 then
  io.stderr:write(("xmlrpc hardening tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: xmlrpc 510-512 (Jetpack network, atomic burst window)")
