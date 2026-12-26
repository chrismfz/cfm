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
-- never reads a value from another client address or another listener; and
-- qtp, the QUIC transport parameters' fingerprint (section 11).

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
local edge = {} -- cfm-edge's own ($cfm_ja4, ...): empty as on an older one
_G.ngx = { var = setmetatable({}, {
  __index = function(_, k)
    if k == "binary_remote_addr" then return req_addr end
    if k == "server_port" then return req_port end
    if k == "server_protocol" then return req_proto end
    if edge[k] ~= nil then return edge[k] end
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
do -- 8192 bytes of ciphers and extensions are read, 8193 are not
  local room = 8192 - #CIPHERS - #v1_exts() - 4
  local fits = v1_exts({ { 0x0015, string.rep("\0", room) } })
  check(#CIPHERS + #fits == 8192 and ja4.compute(CIPHERS, fits, 0x0303) ~= nil, "a hello of 8192 bytes: read")
  check(ja4.compute(CIPHERS, v1_exts({ { 0x0015, string.rep("\0", room + 1) } }), 0x0303) == nil,
    "a hello of 8193 bytes: nil")
  check(ja4.compute(string.rep(CIPHERS, 512), "", 0x0303) == nil, "too many ciphers: nil")
end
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

-- cfm-edge's own values are the answer, all three from one side; the Lua's
-- where the edge has none
do
  local function got(f) local x, y, z = f() return tostring(x) .. " " .. tostring(y) .. " " .. tostring(z) end
  local own = FRESH .. " " .. FRESH .. " nil"
  check(got(ja4.lookup) == own, "an older cfm-edge: the Lua's")
  edge = { cfm_ja4 = "EJ", cfm_ja4n = "EN" }
  check(got(ja4.lookup) == "EJ EN nil", "the edge's: " .. got(ja4.lookup))
  check(got(ja4.lua_lookup) == own, "lua_lookup() stays the Lua's: " .. got(ja4.lua_lookup))
  edge.cfm_qtp = "EQ"
  check(got(ja4.lookup) == "EJ EN EQ", "the edge's qtp")
  edge.cfm_qtp = ""
  check(got(ja4.lookup) == "EJ EN nil", "an empty qtp is none")
  req_port = "2083"
  check(got(ja4.lookup) == "EJ EN nil" and ja4.lua_lookup() == nil, "a panel port: the edge's alone")
  req_port = "9043"
  for _, e in ipairs({ { cfm_ja4 = "", cfm_ja4n = "" }, { cfm_ja4 = "EJ" }, { cfm_ja4n = "EN", cfm_qtp = "EQ" } }) do
    edge = e
    check(got(ja4.lookup) == own, "not the edge's whole answer: the Lua's, nothing mixed")
  end
  edge = {}
end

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

-- 11. qtp: the QUIC transport parameters (57). The parameter sets and values
--     are those of the browser handshakes captured on orion, 2026-12-15
--     (Chromium and Firefox); the expected strings were computed apart from
--     this module (a Python reading of the same rules over the same bytes).
local function qvar(n)
  -- the shortest QUIC varint; n up to 2^53 (a test value)
  if n < 64 then return string.char(n) end
  if n < 16384 then return string.char(64 + math.floor(n / 256), n % 256) end
  if n < 1073741824 then
    local b = {}
    for k = 3, 0, -1 do b[#b + 1] = string.char(math.floor(n / 256 ^ k) % 256) end
    b[1] = string.char(128 + b[1]:byte())
    return table.concat(b)
  end
  local b = {}
  for k = 7, 0, -1 do b[#b + 1] = string.char(math.floor(n / 256 ^ k) % 256) end
  b[1] = string.char(192 + b[1]:byte())
  return table.concat(b)
end
local function qp(id, v) return qvar(id) .. qvar(#v) .. v end
local function qi(id, n) return qp(id, qvar(n)) end
local function swap(s, old, new) -- a plain replace (the bytes hold \0)
  local i, j = s:find(old, 1, true)
  return s:sub(1, i - 1) .. new .. s:sub(j + 1)
end
local function qbody(list)
  local out = {}
  for _, e in ipairs(list) do out[#out + 1] = e end
  return table.concat(out)
end

-- Chromium: the same twelve parameters on every connection, in a new order
-- each time, a GREASE parameter of a new id and length, sometimes 0x3127.
local function chromium(order, opts)
  opts = opts or {}
  local list = {
    qi(0x01, 30000), qi(0x03, 1472), qi(0x04, 15728640), qi(0x05, 6291456),
    qi(0x06, 6291456), qi(0x07, 6291456), qi(0x08, 100), qi(0x09, 103),
    qp(0x0f, opts.scid or ""),
    qp(0x11, "\0\0\0\1" .. (opts.gv or "\138\154\26\170") .. "\0\0\0\1"),
    qi(0x20, 65536),
    qp(0x3128, opts.ua or "ORIG"),
    qp(opts.grease or (31 * 5 + 27), opts.gval or "\1\2"),
  }
  if opts.conn_opts then list[#list + 1] = qp(0x3127, opts.conn_opts) end
  local r = {}
  for _, k in ipairs(order) do r[#r + 1] = list[k] end
  return qbody(r)
end
local IN_ORDER = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 }
local SHUFFLED = { 13, 9, 3, 12, 1, 11, 6, 10, 2, 8, 5, 7, 4 }

local QTP_CHROMIUM = "12_2334d4173f3b_0d9afe9b2f6b"
local QTP_FIREFOX = "13_d8f8b118fe32_45d9b12ef9fb"

local q1 = ja4.qtp(chromium(IN_ORDER))
check(q1 == QTP_CHROMIUM, "qtp: the Chromium value, got " .. tostring(q1))
check(ja4.qtp(chromium(SHUFFLED)) == q1, "qtp: Chromium's shuffled order reads the same")
check(ja4.qtp(chromium(SHUFFLED, { grease = 31 * 9 + 27, gval = string.rep("\7", 10) })) == q1,
  "qtp: another GREASE id and length read the same")
check(ja4.qtp(chromium(IN_ORDER, { grease = 31 * 2 ^ 40 + 27 })) == q1,
  "qtp: an 8-byte GREASE id (beyond a Lua number's exact range) is GREASE too")
check(ja4.qtp(chromium(IN_ORDER, { conn_opts = "\0\0\0\168" })) == q1,
  "qtp: google connection options on some connections only: left out")
check(ja4.qtp(chromium(IN_ORDER, { scid = "\1\2\3" })) == q1,
  "qtp: the connection ID counts by its id, never its value")
check(ja4.qtp(chromium(IN_ORDER, { ua = "5AFFORIG" })) == q1,
  "qtp: user_agent_id counts by its id, never its text")
check(ja4.qtp(chromium(IN_ORDER, { gv = "\42\58\74\90" })) == q1,
  "qtp: another GREASE version in version_information reads the same")

-- Firefox: another stack, other values, its own fixed order
local FIREFOX = qbody({
  qi(0x01, 30000), qi(0x04, 25165824), qi(0x05, 12582912), qi(0x06, 1048576),
  qi(0x07, 1048576), qi(0x08, 100), qi(0x09, 100), qi(0x0b, 20), qi(0x0e, 8),
  qp(0x0f, "\9\8\7"), qp(0x11, "\0\0\0\1\90\186\234\234\107\51\67\207\0\0\0\1"),
  qp(0x1d, ""), qp(31 + 27, "\0\0"), qi(0x20, 65535),
})
local qf = ja4.qtp(FIREFOX)
check(qf == QTP_FIREFOX, "qtp: the Firefox value, got " .. tostring(qf))
check(qf ~= q1, "qtp: Firefox and Chromium differ")

-- a changed value changes the values part only; a new id both parts
local q2 = ja4.qtp(swap(chromium(IN_ORDER), qi(0x04, 15728640), qi(0x04, 15728641)))
check(q2 and q2:sub(1, 16) == q1:sub(1, 16) and q2 ~= q1,
  "qtp: another initial_max_data changes the values hash only, got " .. tostring(q2))
local q3 = ja4.qtp(chromium(IN_ORDER) .. qi(0x0e, 4))
check(q3 and q3:sub(1, 3) == "13_" and q3:sub(4, 15) ~= q1:sub(4, 15),
  "qtp: one more parameter changes the count and the ids hash, got " .. tostring(q3))
-- the value is its encoding as sent: 30000 in 8 bytes is another stack
local q4 = ja4.qtp(swap(chromium(IN_ORDER), qi(0x01, 30000), qp(0x01, "\192\0\0\0\0\0\117\48")))
check(q4 and q4 ~= q1 and q4:sub(1, 16) == q1:sub(1, 16),
  "qtp: a value's encoding is part of it")

-- malformed: nil, never a raise, never a partial value
for _, bad in ipairs({
  { "", "empty" },
  { "\1\2", "a value shorter than its length" },
  { "\1", "an id without a length" },
  { "\192\0\0", "a truncated 8-byte id" },
  { qi(0x01, 30000) .. qi(0x01, 30000), "a repeated parameter" },
  { qp(0x11, "\0\0\0\1\0"), "version_information not in 4-byte versions" },
  { qp(31 * 3 + 27, ""), "GREASE alone: no parameters" },
  { qvar(1) .. "\192\0\0\1\0\0\0\0" .. "ab", "a length past 2^32" },
}) do
  local ok, v = pcall(ja4.qtp, bad[1])
  check(ok and v == nil, "qtp: " .. bad[2] .. " gives nil")
end
check(ja4.qtp(nil) == nil, "qtp: no body gives nil")

-- compute(): qtp third when the hello carries 57; a malformed 57 still gives
-- the JA4; none without 57
local ca, cn, cq = ja4.compute(CIPHERS, v1_exts({ { 0x0039, chromium(SHUFFLED) } }), 0x0303)
check(ca and cn and cq == QTP_CHROMIUM, "compute: qtp third, got " .. tostring(cq))
ca, cn, cq = ja4.compute(CIPHERS, v1_exts({ { 0x0039, "\1\2" } }), 0x0303)
check(ca and cn and cq == nil, "compute: a malformed 57 keeps the JA4, no qtp")
ca, cn, cq = ja4.compute(CIPHERS, v1_exts(), 0x0303)
check(ca == FRESH and cq == nil, "compute: no 57, no qtp")

-- lookup(): qtp on an HTTP/3 request only (any TCP client can send 57)
ja4._reader = function() return CIPHERS, v1_exts({ { 0x0039, chromium(IN_ORDER) } }), 0x0303 end
_G.ngx.var = setmetatable({}, {
  __index = function(_, k)
    if k == "binary_remote_addr" then return client_addr end
    if k == "server_port" then return "9043" end
    if k == "server_protocol" then return req_proto end
    return edge[k]
  end,
})
hello_port = 9043
ja4.hello()
req_proto = "HTTP/2.0"
local _, _, lq = ja4.lookup()
check(lq == nil, "lookup: no qtp over TCP, even with 57 in the hello")
req_proto = "HTTP/3.0"
local la3, _, lq3 = ja4.lookup()
check(la3 and la3:sub(1, 1) == "q" and lq3 == QTP_CHROMIUM, "lookup: qtp over HTTP/3, got " .. tostring(lq3))
-- the edge's JA4 without a qtp: the Lua's qtp is not mixed in
edge = { cfm_ja4 = "EJ", cfm_ja4n = "EN" }
local ej, en, eq = ja4.lookup()
check(ej == "EJ" and en == "EN" and eq == nil, "HTTP/3, the edge has no qtp: none, got " .. tostring(eq))
check(select(3, ja4.lua_lookup()) == QTP_CHROMIUM, "lua_lookup() still has its own qtp")
edge = {}
ja4._reader = function() return CIPHERS, v1_exts(), 0x0303 end
ja4.hello()
_, _, lq3 = ja4.lookup()
check(lq3 == nil, "lookup: the next hello without 57 leaves no stale qtp")
req_proto = "HTTP/2.0"

if failures > 0 then
  print(failures .. " check(s) failed")
  os.exit(1)
end
print("all cfm_ja4 checks passed")
