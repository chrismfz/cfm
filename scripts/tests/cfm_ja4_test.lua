-- Standalone test for cfm_ja4 (the edge's real JA4, SHADOW). Run with:
--   luajit scripts/tests/cfm_ja4_test.lua
--
-- compute() is fed the raw bytes cfm-edge's OpenSSL patch hands the hook (the
-- cipher list and the extensions block as sent). The expected values were
-- computed by tshark 4.4 (its ja4 field) from the same ClientHellos sent to a
-- cfm-edge on ngm-debian, 2026-12-04/05. sha256 is the system's sha256sum
-- here: resty.sha256 needs nginx's OpenSSL.
--
-- It also pins THE BRIDGE: an entry is written on every hello, and a request
-- never reads a value from another client address or another listener.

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

-- ngx.ssl: one connection pointer, one client address, one port.
local ffi = require "ffi"
local conn_ptr = ffi.cast("void *", 0x1000)
local client_addr = "\203\0\113\7"
local hello_port = 9043
package.loaded["ngx.ssl"] = {
  get_req_ssl_pointer = function() return conn_ptr end,
  raw_client_addr = function() return client_addr end,
  server_port = function() return hello_port end,
}

local req_addr = client_addr
local req_port = "9043"
local req_proto = "HTTP/2.0"
_G.ngx = { var = setmetatable({}, {
  __index = function(_, k)
    if k == "binary_remote_addr" then return req_addr end
    if k == "server_port" then return req_port end
    if k == "server_protocol" then return req_proto end
  end,
}) }

local ja4 = require "cfm_ja4"

local function u16s(list)
  local out = {}
  for _, v in ipairs(list) do out[#out + 1] = string.char(math.floor(v / 256), v % 256) end
  return table.concat(out)
end

local function ext(t, data)
  return u16s({ t, #data }) .. data
end

-- V1: a Chrome-shaped hello, GREASE included (ciphers, exts, versions,
-- sigalgs). extra: more extensions appended, as {type, data}.
local CIPHERS = u16s({ 0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
                       0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 })
local function v1_exts(extra, order)
  local name = "spike.local"
  local list = {
    { 0x1a1a, "" },
    { 0x0000, u16s({ #name + 3 }) .. "\0" .. u16s({ #name }) .. name },
    { 0x0017, "" },
    { 0xff01, "\0" },
    { 0x000a, u16s({ 8, 0x4a4a, 0x001d, 0x0017, 0x0018 }) },
    { 0x000b, "\1\0" },
    { 0x0023, "" },
    { 0x0010, "\0\12\2h2\8http/1.1" },
    { 0x0005, "\1\0\0\0\0" },
    { 0x000d, u16s({ 16, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 }) },
    { 0x0012, "" },
    { 0x0033, u16s({ 36, 0x001d, 32 }) .. string.rep("\17", 32) },
    { 0x002d, "\1\1" },
    { 0x002b, "\6" .. u16s({ 0x5a5a, 0x0304, 0x0303 }) },
    { 0x001b, "\2\0\2" },
    { 0xfafa, "\0" },
  }
  for _, e in ipairs(extra or {}) do list[#list + 1] = e end
  if order == "reversed" then
    local r = {}
    for i = #list, 1, -1 do r[#r + 1] = list[i] end
    list = r
  end
  local out = {}
  for _, e in ipairs(list) do out[#out + 1] = ext(e[1], e[2]) end
  return table.concat(out)
end

local FRESH = "t13d1514h2_8daaf6152771_bc9a4605e104"
local RESUMED = "t13d1515h2_8daaf6152771_0ece2fe8a3fb"

-- 1. the standard value, as tshark computes it
local a, n = ja4.compute(CIPHERS, v1_exts(), 0x0303)
check(a == FRESH, "V1 ja4 = tshark's, got " .. tostring(a))
check(n == FRESH, "V1 ja4n = ja4 when nothing session-bound is offered")

-- 2. resumption: 41 (pre_shared_key) changes ja4, not ja4n
a, n = ja4.compute(CIPHERS, v1_exts({ { 0x0029, "\0\0\0\0\0\0" } }), 0x0303)
check(a == RESUMED, "resumed ja4 = tshark's, got " .. tostring(a))
check(n == FRESH, "resumed ja4n = the fresh value, got " .. tostring(n))
a, n = ja4.compute(CIPHERS, v1_exts({ { 0x002a, "" }, { 0x0029, "\0\0" } }), 0x0303)
check(n == FRESH, "early_data (42) is left out of ja4n too")

-- 3. the extension order does not matter (Chrome shuffles it)
check(ja4.compute(CIPHERS, v1_exts(nil, "reversed"), 0x0303) == FRESH, "reversed extensions: same ja4")

-- 4. THE POINT OF THE PATCH: extensions OpenSSL does not know are counted and
--    hashed. record_size_limit (28) and ALPS (17613) make it t13d1516; the
--    edge without the patch read this hello as t13d1514 (2026-12-05).
a = ja4.compute(CIPHERS, v1_exts({ { 0x001c, "\64\1" }, { 0x44cd, "\0\3\2h2" } }), 0x0303)
check(a:sub(1, 10) == "t13d1516h2", "unknown extensions are counted, got " .. a)
check(a:sub(-12) ~= FRESH:sub(-12), "and they change part c")

-- 5. QUIC (57 = quic_transport_parameters) is "q"; no SNI is "i"
a = ja4.compute(CIPHERS, (function()
  local name = "spike.local"
  local sni = ext(0x0000, u16s({ #name + 3 }) .. "\0" .. u16s({ #name }) .. name)
  local s = v1_exts({ { 0x0039, "\1\2" } })
  local i, j = s:find(sni, 1, true)
  return s:sub(1, i - 1) .. s:sub(j + 1)
end)(), 0x0303)
check(a:sub(1, 4) == "q13i", "QUIC without SNI starts q13i, got " .. a)

-- 6. ALPN: none is "00"; a non-alphanumeric one is first/last hex digit
local function without(t)
  local out, s, i = {}, v1_exts(), 1
  while i <= #s do
    local tt = s:byte(i) * 256 + s:byte(i + 1)
    local l = s:byte(i + 2) * 256 + s:byte(i + 3)
    if tt ~= t then out[#out + 1] = s:sub(i, i + 3 + l) end
    i = i + 4 + l
  end
  return table.concat(out)
end
check(ja4.compute(CIPHERS, without(0x0010), 0x0303):sub(9, 10) == "00", "no ALPN: 00")
check(ja4.compute(CIPHERS, without(0x0010) .. ext(0x0010, "\0\4\3\1ab"), 0x0303):sub(9, 10) == "02",
  "ALPN \\1ab: first hex digit of 0x01, last of 0x62")

-- 7. no supported_versions: the record's legacy_version decides
check(ja4.compute(CIPHERS, without(0x002b), 0x0303):sub(2, 3) == "12", "no supported_versions, legacy 0x0303: 12")
check(ja4.compute(CIPHERS, without(0x002b), nil):sub(2, 3) == "00", "no version source: 00")

-- 8. no signature_algorithms: part c without the "_sigalgs" suffix, not zeros
a = ja4.compute(CIPHERS, without(0x000d), 0x0303)
check(a:sub(-12) ~= "000000000000" and a:sub(7, 8) == "13", "no sigalgs: still hashed, one extension fewer: " .. a)

-- 9. malformed input: nil, never a raise, never a value
check(ja4.compute("", v1_exts(), 0x0303) == nil, "no cipher bytes: nil")
check(ja4.compute("\19\1\19", v1_exts(), 0x0303) == nil, "an odd cipher length: nil")
check(ja4.compute(CIPHERS, v1_exts() .. "\0", 0x0303) == nil, "a truncated extension header: nil")
check(ja4.compute(CIPHERS, v1_exts() .. u16s({ 0x0017, 9 }) .. "ab", 0x0303) == nil, "an extension longer than the block: nil")
check(ja4.compute(nil, nil, nil) == nil, "nothing to read: nil")
a = ja4.compute(CIPHERS, "", 0x0303)
check(a ~= nil and a:sub(-12) == "000000000000" and a:sub(1, 10) == "t12i150000",
  "no extensions: legacy version, i, 15 ciphers, 0 extensions, ALPN 00, part c zeros: " .. tostring(a))

-- 10. THE BRIDGE
local cur_ciphers, cur_exts = CIPHERS, v1_exts()
ja4._reader = function() return cur_ciphers, cur_exts, 0x0303 end
ja4.hello()
local la, ln = ja4.lookup()
check(la == FRESH and ln == FRESH, "hello() then lookup() on the same connection")

req_addr = "\198\51\100\9"
check(ja4.lookup() == nil, "another client on a reused SSL* address reads nothing")
req_addr = client_addr

-- the protocol letter is the TRANSPORT's, never the hello's: ext 57 is an
-- extension any TCP client can send
cur_exts = v1_exts({ { 0x0039, "\1\2" } })
ja4.hello()
la, ln = ja4.lookup()
check(la:sub(1, 1) == "t" and ln:sub(1, 1) == "t", "ext 57 over TCP: still t, got " .. la)
req_proto = "HTTP/3.0"
la, ln = ja4.lookup()
check(la:sub(1, 1) == "q" and ln:sub(1, 1) == "q", "over HTTP/3: q, got " .. la)
cur_exts = v1_exts()
ja4.hello()
la = ja4.lookup()
check(la == "q" .. FRESH:sub(2), "HTTP/3 without ext 57: q too, got " .. la)
req_proto = "HTTP/2.0"
ja4.hello()

-- a connection on another listener (a panel port, no hook) reusing the
-- address reads nothing, even from the same client
req_port = "2083"
check(ja4.lookup() == nil, "another port on a reused SSL* address reads nothing")
req_port = "9043"

-- an edge that cannot say the port at the hello (an older lua-resty-core)
-- writes an empty entry: never a value a panel port could read
local ssl = package.loaded["ngx.ssl"]
local sp = ssl.server_port
ssl.server_port = nil
ja4.hello()
check(ja4.lookup() == nil, "no server port at the hello: no value")
ssl.server_port = sp
ja4.hello()
check(ja4.lookup() == FRESH, "the port back: the value back")

-- a hello that cannot be computed overwrites the old entry with an empty one
cur_exts = v1_exts() .. "\0"
ja4.hello()
check(ja4.lookup() == nil, "a failed hello leaves no stale value behind")

-- an SSLv2-format hello: the reader gives nothing, an empty entry
cur_exts = v1_exts()
ja4.hello()
local saved = ja4._reader
ja4._reader = function() return nil end
ja4.hello()
check(ja4.lookup() == nil, "an SSLv2 hello (reader nil) leaves no stale value behind")
ja4._reader = saved

-- a reader that raises: an empty entry, no raise out of the hook
cur_exts = v1_exts()
ja4.hello()
ja4._reader = function() error("boom") end
check(pcall(ja4.hello), "a raising reader never raises out of the hook")
check(ja4.lookup() == nil, "a raising reader leaves no stale value behind")

-- an edge without the patch (no reader): the hook writes nothing at all
ja4._reader = nil
check(pcall(ja4.hello), "no patched OpenSSL: the hook is a no-op")

-- a request whose address cannot be read reads nothing
ja4._reader = function() return CIPHERS, v1_exts(), 0x0303 end
ja4.hello()
_G.ngx.var = setmetatable({}, { __index = function() error("no var") end })
check(ja4.lookup() == nil, "unreadable request variables: nothing")

if failures > 0 then
  print(failures .. " check(s) failed")
  os.exit(1)
end
print("all cfm_ja4 checks passed")
