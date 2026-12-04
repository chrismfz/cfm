-- Standalone test for cfm_ja4 (the edge's real JA4, SHADOW). Run with:
--   luajit scripts/tests/cfm_ja4_test.lua
--
-- The expected values were computed by tshark 4.4 (its ja4 field) from the
-- same ClientHellos sent to a cfm-edge on ngm-debian, 2026-12-04/05. sha256 is
-- the system's sha256sum here: resty.sha256 needs nginx's OpenSSL.
--
-- It also pins THE BRIDGE: an entry is written on every hello, and a request
-- never reads a value whose client address differs from its own.

package.path = package.path .. ";configs/lua/?.lua;./?.lua"

local failures = 0
local function check(cond, msg)
  if cond then
    print("ok   - " .. msg)
  else
    failures = failures + 1
    print("FAIL - " .. msg)
  end
end

-- resty.sha256 / resty.string stand-ins: final() returns hex, to_hex keeps it.
package.loaded["resty.sha256"] = {
  new = function()
    local buf = {}
    return {
      update = function(_, s) buf[#buf + 1] = s end,
      final = function()
        local tmp = os.tmpname()
        local f = assert(io.open(tmp, "wb"))
        f:write(table.concat(buf))
        f:close()
        local p = assert(io.popen("sha256sum " .. tmp))
        local out = p:read("*l")
        p:close()
        os.remove(tmp)
        return out:match("^(%x+)")
      end,
    }
  end,
}
package.loaded["resty.string"] = { to_hex = function(s) return s end }

-- resty.lrucache stand-in (no eviction needed here).
package.loaded["resty.lrucache"] = {
  new = function()
    local t = {}
    return {
      set = function(_, k, v) t[k] = v end,
      get = function(_, k) return t[k] end,
    }
  end,
}

-- ngx.ssl: one connection pointer, one client address, both settable.
local ffi = require "ffi"
local conn_ptr = ffi.cast("void *", 0x1000)
local client_addr = "\203\0\113\7"
local hello_port = 9043
package.loaded["ngx.ssl"] = {
  get_req_ssl_pointer = function() return conn_ptr end,
  raw_client_addr = function() return client_addr end,
  server_port = function() return hello_port end,
}

-- ngx.ssl.clienthello stand-in, fed from a hello table.
local cur = {}
local api = {
  get_client_hello_ciphers = function() return cur.ciphers end,
  get_client_hello_ext_present = function() return cur.exts end,
  get_client_hello_ext = function(n) return cur.ext and cur.ext[n] end,
  get_client_hello_server_name = function() return cur.sni end,
}
package.loaded["ngx.ssl.clienthello"] = api

local req_addr = client_addr
local req_port = "9043"
_G.ngx = { var = setmetatable({}, {
  __index = function(_, k)
    if k == "binary_remote_addr" then return req_addr end
    if k == "server_port" then return req_port end
  end,
}) }

local ja4 = require "cfm_ja4"

local function u16s(list)
  local out = {}
  for _, v in ipairs(list) do out[#out + 1] = string.char(math.floor(v / 256), v % 256) end
  return table.concat(out)
end

-- V1: a Chrome-shaped hello, GREASE included (ciphers, exts, versions, sigalgs).
local function v1(extra_exts)
  local exts = { 0x1a1a, 0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 0xfafa }
  for _, e in ipairs(extra_exts or {}) do exts[#exts + 1] = e end
  return {
    ciphers = { 0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
                0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
    exts = exts,
    sni = "spike.local",
    ext = {
      [43] = "\6" .. u16s({ 0x5a5a, 0x0304, 0x0303 }),
      [16] = "\0\12\2h2\8http/1.1",
      [13] = "\0\16" .. u16s({ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 }),
    },
  }
end

local FRESH = "t13d1514h2_8daaf6152771_bc9a4605e104"
local RESUMED = "t13d1515h2_8daaf6152771_0ece2fe8a3fb"

-- 1. the standard value, as tshark computes it
cur = v1()
local a, n = ja4.compute(api)
check(a == FRESH, "V1 ja4 = tshark's, got " .. tostring(a))
check(n == FRESH, "V1 ja4n = ja4 when nothing session-bound is offered")

-- 2. resumption: 41 (pre_shared_key) changes ja4, not ja4n
cur = v1({ 41 })
a, n = ja4.compute(api)
check(a == RESUMED, "resumed ja4 = tshark's, got " .. tostring(a))
check(n == FRESH, "resumed ja4n = the fresh value, got " .. tostring(n))
cur = v1({ 42, 41 })
a, n = ja4.compute(api)
check(n == FRESH, "early_data (42) is left out of ja4n too")

-- 3. the extension order does not matter (Chrome shuffles it)
cur = v1()
local e = cur.exts
for i = 2, #e - 1 do e[i], e[#e - i + 1] = e[#e - i + 1], e[i] end
check(ja4.compute(api) == FRESH, "shuffled extensions: same ja4")

-- 4. QUIC (57 = quic_transport_parameters) is "q"; no SNI is "i"
cur = v1({ 57 })
cur.sni = nil
a = ja4.compute(api)
check(a:sub(1, 4) == "q13i", "QUIC without SNI starts q13i, got " .. a)

-- 5. no ALPN is "00"; a non-alphanumeric ALPN is first/last hex digit
cur = v1()
cur.ext[16] = nil
check(ja4.compute(api):sub(9, 10) == "00", "no ALPN: 00")
cur.ext[16] = "\0\4\3\1ab"
check(ja4.compute(api):sub(9, 10) == "02", "ALPN \\1ab: first hex digit of 0x01, last of 0x62")

-- 6. no supported_versions and no legacy_version readable: "00", never a raise
cur = v1()
cur.ext[43] = nil
check(ja4.compute(api):sub(2, 3) == "00", "no version source: 00")

-- 7. no ciphers readable: an error, not a value
cur = {}
local ok, r = pcall(ja4.compute, api)
check(ok and r == nil, "no cipher list: nil, never a raise")

-- 8. THE BRIDGE
cur = v1()
ja4.hello()
local la, ln = ja4.lookup()
check(la == FRESH and ln == FRESH, "hello() then lookup() on the same connection")

req_addr = "\198\51\100\9"
check(ja4.lookup() == nil, "another client on a reused SSL* address reads nothing")
req_addr = client_addr

-- a connection on another listener (a panel port, no hook) reusing the
-- address reads nothing, even from the same client
req_port = "2083"
check(ja4.lookup() == nil, "another port on a reused SSL* address reads nothing")
req_port = "9043"

-- an edge that cannot say the port at the hello (an older lua-resty-core)
-- writes an empty entry: never a value a panel port could read
local sp = package.loaded["ngx.ssl"].server_port
package.loaded["ngx.ssl"].server_port = nil
cur = v1()
ja4.hello()
check(ja4.lookup() == nil, "no server port at the hello: no value")
package.loaded["ngx.ssl"].server_port = sp
cur = v1()
ja4.hello()
check(ja4.lookup() == FRESH, "the port back: the value back")

-- a hello that cannot be computed overwrites the old entry with an empty one
cur = {}
ja4.hello()
check(ja4.lookup() == nil, "a failed hello leaves no stale value behind")

-- a request whose address cannot be read reads nothing
cur = v1()
ja4.hello()
_G.ngx.var = setmetatable({}, { __index = function() error("no var") end })
check(ja4.lookup() == nil, "unreadable $binary_remote_addr: nothing")

if failures > 0 then
  print(failures .. " check(s) failed")
  os.exit(1)
end
print("all cfm_ja4 checks passed")
