-- Behaviour test for the /__ssl_debug loopback gate (audit F56).
--
-- The two /__ssl_debug blocks (cfm-edge.conf, one per server block)
-- gained a Lua loopback gate that mirrors /cfm-admin/purge-ip: it calls
-- cfm_purge.check_loopback() on the un-forgeable $realip_remote_addr and 403s a
-- request whose real peer is not loopback (closing the CF-Connecting-IP forge of
-- the coarse `allow 127.0.0.1`). Two properties matter and are locked here:
--   1. security   — a real_ip-spoofed "loopback" request is rejected (403).
--   2. DNAT-safety — the endpoint is the canonical edge health probe
--      (internal/dnat/state.go GETs it and treats non-200 as "edge down"), so a
--      genuine loopback probe must still get 200, AND a broken/absent cfm_purge
--      must FAIL OPEN (still 200) rather than turn the probe into a false down.
--
-- `gate` is the content_by_lua_block itself, read out of configs/cfm-edge.conf:
-- every check runs over both blocks.
--   3. phase 4c — 503 for one thing only: cfm_certs.native_state says, with a
--      true second value, that cfm-edge's certificate store cannot serve this
--      node. Everything else stays 200.
-- The real matcher (check_loopback semantics) is separately locked by
-- cfm_purge_test.lua — here we mock cfm_purge to drive the gate's control flow.

local out = {}
_G.ngx = {
  status = 200,
  say = function(...)
    local parts = {}
    for _, v in ipairs({ ... }) do parts[#parts + 1] = tostring(v) end
    out[#out + 1] = table.concat(parts)
  end,
  shared = {},  -- no sslcache dict any more: indexing it must not be needed
}

-- The blocks of `location = /__ssl_debug`, compiled.
local gates = {}
do
  local f = assert(io.open("configs/cfm-edge.conf"))
  local conf = f:read("*a")
  f:close()
  local at = 1
  while true do
    local _, e = conf:find("location = /__ssl_debug {", at, true)
    if not e then break end
    local _, b = conf:find("content_by_lua_block {\n", e, true)
    local z = conf:find("\n            }\n", b, true)
    gates[#gates + 1] = assert((loadstring or load)(conf:sub(b + 1, z), "=/__ssl_debug " .. #gates + 1))
    at = z
  end
  assert(#gates == 2, "expected 2 /__ssl_debug blocks, found " .. #gates)
end
ngx.var = {}
local gate

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- Helper: install a cfm_purge stub whose check_loopback returns `verdict`.
local function set_purge(verdict)
  package.loaded["cfm_purge"] = { check_loopback = function() return verdict end }
end
local function run()
  out = {}; ngx.status = 200
  gate()
end

for _, g in ipairs(gates) do
gate = g
package.loaded["cfm_certs"] = { native_state = function() return "native=ok", false, "42" end }

-- ── 1. Genuine loopback → served 200 with the debug body ─────────────────────
set_purge(true)
run()
check(ngx.status == 200, "loopback: status stays 200 (got " .. tostring(ngx.status) .. ")")
check(out[1] == "ready=1" and out[2] == "version=42",
      "loopback: debug body served")

-- ── 2. Spoofed (real peer non-loopback) → 403, no debug body ─────────────────
set_purge(false)
run()
check(ngx.status == 403, "F56: spoofed loopback rejected with 403 (got " .. tostring(ngx.status) .. ")")
check(out[1] == "forbidden" and out[2] == nil,
      "F56: spoofed request gets 'forbidden', not the ready/version body")

-- ── 3. cfm_purge require FAILS → fail OPEN (200), health probe unbroken ───────
package.loaded["cfm_purge"] = nil
package.preload["cfm_purge"] = function() error("simulated broken cfm_purge") end
run()
package.preload["cfm_purge"] = nil
check(ngx.status == 200,
      "F56/DNAT: require failure fails OPEN — health probe still 200 (got " .. tostring(ngx.status) .. ")")
check(out[1] == "ready=1" and out[2] == "version=42",
      "F56/DNAT: fail-open still serves the debug body")

-- ── 4. cfm_purge loaded but check_loopback missing (partial module) → 200 ────
package.loaded["cfm_purge"] = { some_other_fn = true }
run()
check(ngx.status == 200,
      "F56/DNAT: partial module (no check_loopback) fails OPEN — still 200")
check(out[1] == "ready=1",
      "F56/DNAT: partial module still serves the debug body")

-- ── 5. check_loopback RAISES → fail OPEN (200), not 500 (N1 bulletproofing) ───
package.loaded["cfm_purge"] = {
  check_loopback = function() error("simulated check_loopback runtime error") end,
}
run()
check(ngx.status == 200,
      "F56/DNAT: a raising check_loopback fails OPEN — still 200 (not 500)")
check(out[1] == "ready=1" and out[2] == "version=42",
      "F56/DNAT: raising check_loopback still serves the debug body")

-- ── 6. own=on and the store cannot serve → 503, with the body ────────────────
set_purge(true)
local function native(...)
  local r = { n = select("#", ...), ... }
  package.loaded["cfm_certs"] = { native_state = function() return unpack(r, 1, r.n) end }
end
-- the status must be set before the first ngx.say, which sends the headers
local say, first = ngx.say, nil
ngx.say = function(...) first = first or ngx.status; say(...) end
local function run4c() first = nil; run() end
native("native=empty\nnative_own=empty", true, nil)
run4c()
check(ngx.status == 503 and first == 503, "own=on, store empty: 503, set before the body (got " .. tostring(first) .. ")")
check(out[1] == "ready=0" and out[2] == "version=-" and out[3] == "probe_503=1" and out[4] == "native=empty\nnative_own=empty",
      "503 keeps the body")
for name, r in pairs({ no = { "native=empty", false }, older = { "native=empty" }, notbool = { "native=empty", 1 }, noline = { nil, true } }) do
  native(r[1], r[2])
  run4c()
  check(ngx.status == 200, name .. ": 200 (got " .. tostring(ngx.status) .. ")")
end
package.loaded["cfm_certs"] = { native_state = function() error("boom") end }
run4c()
check(ngx.status == 200 and out[1] == "ready=0", "a raising native_state: 200")
package.loaded["cfm_certs"] = {}
run4c()
check(ngx.status == 200, "a cfm_certs without native_state: 200")
package.loaded["cfm_certs"] = nil
package.preload["cfm_certs"] = function() error("simulated broken cfm_certs") end
run4c()
package.preload["cfm_certs"] = nil
check(ngx.status == 200 and out[1] == "ready=0", "a cfm_certs that does not load: 200")
set_purge(false)
native("native=empty", true)
run4c()
check(ngx.status == 403 and out[2] == nil, "a spoofed request gets 403, not the store's state")
ngx.say = say
end

if fails > 0 then
  io.stderr:write("\n" .. fails .. " test(s) failed in cfm_ssl_debug_gate_test.lua\n")
  os.exit(1)
end
io.stdout:write("ok: /__ssl_debug loopback gate — spoof 403, loopback+fail-open 200 (F56), 503 only for own=on\n")
