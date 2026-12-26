-- cfm_ja4.lua — a real JA4 (FoxIO) from the client's TLS ClientHello, read in
-- ssl_client_hello_by_lua and handed to the request phase. SHADOW: it is
-- recorded beside cfm_tlsfp's coarse fingerprint and decides nothing
-- (docs/challenge.md §10, the ja4 row; decided as N6).
--
-- NATIVE: moving to cfm-edge (its NATIVE-FP.md, `ngx_cfm`'s cfm_fp: $cfm_ja4,
-- $cfm_ja4n, $cfm_qtp). F3, the edge's decides: lookup() answers with them, and
-- with this file's own where the edge has none (an older cfm-edge, `cfm_fp
-- off`). hello() still computes for every handshake, for log-cfm.lua to compare
-- the two on a connection's first request (lua_lookup, cfm_native.fp_compare,
-- edge_health's `native-fp`); F4 deletes it. A change to what compute() answers
-- goes to cfm-edge's modules/cfm_fp in the same step.
--
-- WHY
--
-- cfm_tlsfp sees what nginx exposes after the handshake: the offered ciphers
-- and curves, ALPN, the protocol. Not the extension list, which is what tells
-- TLS stacks apart: over TCP Firefox 161 and Chrome offer the same cipher set
-- (JA4 part b `8daaf6152771`), and over QUIC every browser does
-- (`55b375c5d22e`). The extensions differ (NSS's record_size_limit 28 and
-- delegated_credentials 34, Chrome's ALPS 17613 and ECH GREASE 65037).
--
-- HOW: THE RAW HELLO, FROM CFM-EDGE'S OPENSSL PATCH
--
-- OpenSSL's own ClientHello accessors (what lua-resty-core's
-- ngx.ssl.clienthello wraps) return only the extensions OpenSSL knows: the
-- four above are dropped, so a JA4 built from them miscounts every real
-- browser (measured 2026-12-05: a 16-extension hello read as t13d1514, tshark
-- t13d1516). cfm-edge's patches/openssl/0001 adds
-- cfm_SSL_client_hello_get0_extensions_raw (cfm-prefixed: no future OpenSSL
-- name can collide with it), the extensions block as sent. This
-- module parses that block and the raw cipher list itself (both over the FFI:
-- cfm-edge links OpenSSL statically and exports its symbols, -Wl,-E). On an
-- edge without the patch (an older cfm-edge) it writes NO JA4 at
-- all, never a partial one under the same name.
--
-- THE BRIDGE
--
-- The hello phase has no request. The value is kept in a worker-local LRU
-- keyed on the connection's SSL* address and read back by lua_lookup() in the
-- request phase (one connection is one worker, QUIC included). That address is
-- REUSED: by the next connection after this one closes, by a connection on
-- another listener of the same worker (the panel ports, which have no hook),
-- and it is the same in every worker (they are forks). Three rules keep a
-- request from reading another connection's value:
--   * hello() writes an entry on EVERY handshake, an empty one when the JA4
--     cannot be computed, so a stale value is always overwritten on a
--     listener that has the hook;
--   * the entry carries the server port seen at the hello, and lua_lookup()
--     returns nothing on another port: a panel-port connection never reads
--     what a 443 connection left under the same address;
--   * the entry carries the client address seen at the hello, and lua_lookup()
--     returns nothing when the request's address differs.
--
-- TWO VALUES
--
--   ja4   the standard JA4, comparable with any other JA4 tool;
--   ja4n  the same with pre_shared_key (41) and early_data (42) left out. A
--         resumed connection adds 41, so ONE browser has two JA4s (measured:
--         `t13d1514…` fresh, `t13d1515…` resumed). ja4n is the value for "the
--         same stack" comparisons; ja4 is the value to share and look up.
--
-- Both are a POPULATION, never one client: a browser version, or a TLS
-- interceptor (AdGuard's HTTPS filtering, antivirus scanning, corporate TLS
-- inspection) speaking for every person behind it.
--
-- THE QUIC TRANSPORT PARAMETERS (qtp, 2026-12-15, SHADOW)
--
-- Over QUIC the hello also carries quic_transport_parameters (57): the
-- stack's flow-control windows, stream limits and timers, which JA4 counts
-- as one extension and never reads. Measured on orion (2026-12-15, 13
-- browser handshakes): every Chromium sends the same values
-- (init_max_data 15728640, three 6291456 stream windows, 100 / 103
-- streams, max_udp 1472) and Firefox other ones (25165824, 12582912 /
-- 1048576 / 1048576, 100 / 100, cid_limit 8, max_ack_delay 20, QUIC v2 in
-- version_information); the local OpenSSL client others again. qtp is
--   NN_<ids>_<values>
-- NN the parameters counted (at most 99), <ids> the first 12 hex of the
-- sha256 of their ids, <values> the same of the values listed below. Built
-- to hold still for one stack:
--   * the ids are SORTED: Chromium shuffles their order on every connection;
--   * GREASE parameters (31 * N + 27) are left out, and so is google
--     connection options (0x3127): one Chrome sends it on some connections
--     and not on others;
--   * values are read for the numeric parameters and version_information
--     only (GREASE versions dropped). A connection ID, a reset token or a
--     preferred address is a per-connection value; user_agent_id (0x3128)
--     is text the client writes. Those, and any parameter not listed,
--     count by their id alone;
--   * a value is its encoding as sent (hex), never decoded: a varint can
--     exceed a Lua number, and a stack's encoding is part of the stack.
-- Like JA4 a POPULATION. Any TCP client can send 57 too: lua_lookup() returns qtp
-- for an HTTP/3 request only.

local M = {}

local ok_ssl, ssl = pcall(require, "ngx.ssl")
local ok_sha, sha256 = pcall(require, "resty.sha256")
local ok_str, rstr = pcall(require, "resty.string")

-- The TTL only ends an entry no connection overwrote; a live connection's
-- entry must outlive it (an h2/h3 connection can stay open for hours), so it
-- is a day: staleness is handled by the rules of THE BRIDGE, not by expiry.
local STORE_SIZE = 20000
local STORE_TTL = 86400
local store
do
  local ok, lru = pcall(require, "resty.lrucache")
  if ok and lru then store = lru.new(STORE_SIZE) end
end

-- Extensions that carry session state, not the stack: left out of ja4n.
local SESSION_EXT = { [0x0029] = true, [0x002a] = true }

local function is_grease(v)
  -- 0x0a0a, 0x1a1a, ... 0xfafa (RFC 8701)
  return (v % 256) == math.floor(v / 256) and (v % 16) == 0x0a
end

local function hex4(v) return string.format("%04x", v) end

local function u16(s, i) return s:byte(i) * 256 + s:byte(i + 1) end

local function h12(s)
  local h = sha256:new()
  h:update(s)
  return rstr.to_hex(h:final()):sub(1, 12)
end

local VER = { [0x0304] = "13", [0x0303] = "12", [0x0302] = "11",
              [0x0301] = "10", [0x0300] = "s3", [0x0002] = "s2" }

-- The most bytes of ciphers and extensions together that are read. A browser's
-- hello is about 2 KB; a client may send one of 128 KB, and this runs before
-- the handshake is done. A larger one has no JA4 (not reported), and its
-- handshake goes on. cfm-edge's cfm_fp has the same bound.
local MAX_HELLO = 8192

-- read_hello returns the raw cipher list, the raw extensions block and the
-- legacy_version of the hello being processed, or nil when this edge cannot
-- give them (no patched OpenSSL: the symbol is missing) or it is past MAX_HELLO.
local read_hello
do
  local ok_ffi, ffi = pcall(require, "ffi")
  if ok_ffi and ok_ssl and ssl and ssl.get_req_ssl_pointer then
    pcall(ffi.cdef, [[
      size_t cfm_SSL_client_hello_get0_extensions_raw(void *s, const unsigned char **out);
      size_t SSL_client_hello_get0_ciphers(void *s, const unsigned char **out);
      int SSL_client_hello_isv2(void *s);
      unsigned int SSL_client_hello_get0_legacy_version(void *s);
    ]])
    -- Resolving a symbol the binary does not export raises: no patch, no JA4.
    local have = pcall(function()
      return ffi.C.cfm_SSL_client_hello_get0_extensions_raw ~= nil
         and ffi.C.SSL_client_hello_get0_ciphers ~= nil
         and ffi.C.SSL_client_hello_isv2 ~= nil
         and ffi.C.SSL_client_hello_get0_legacy_version ~= nil
    end)
    if have then
      read_hello = function()
        local p = ssl.get_req_ssl_pointer()
        if not p then return nil end
        -- An SSLv2-format hello carries 3-byte cipher specs and no
        -- extensions: there is no JA4 to compute, so none is written.
        if ffi.C.SSL_client_hello_isv2(p) ~= 0 then return nil end
        local out = ffi.new("const unsigned char *[1]")
        local n = tonumber(ffi.C.SSL_client_hello_get0_ciphers(p, out))
        if n > MAX_HELLO then return nil end
        local ciphers = (n > 0 and out[0] ~= nil) and ffi.string(out[0], n) or ""
        n = tonumber(ffi.C.cfm_SSL_client_hello_get0_extensions_raw(p, out))
        if #ciphers + n > MAX_HELLO then return nil end
        local exts = (n > 0 and out[0] ~= nil) and ffi.string(out[0], n) or ""
        return ciphers, exts, tonumber(ffi.C.SSL_client_hello_get0_legacy_version(p))
      end
    end
  end
end

local function version(sv, legacy)
  -- supported_versions: len(1) + u16*
  if sv and #sv >= 3 then
    local best = 0
    for i = 2, #sv - 1, 2 do
      local v = u16(sv, i)
      if not is_grease(v) and v > best then best = v end
    end
    if best > 0 then return VER[best] or "00" end
  end
  return (legacy and VER[legacy]) or "00"
end

local function alnum(c) return c:match("^[%w]$") ~= nil end

-- alpn: the first and last character of the FIRST offered protocol; the first
-- and last hex digit of it when either is not alphanumeric; "00" for none.
local function alpn(a)
  -- list len(2) + (len(1) + name)*
  if not a or #a < 4 then return "00" end
  local n = a:byte(3)
  if n == 0 or #a < 3 + n then return "00" end
  local first = a:sub(4, 3 + n)
  local f, l = first:sub(1, 1), first:sub(-1)
  if alnum(f) and alnum(l) then return f .. l end
  return string.format("%02x", first:byte(1)):sub(1, 1)
      .. string.format("%02x", first:byte(-1)):sub(2, 2)
end

-- sigalgs: signature_algorithms in the client's ORDER (JA4 does not sort them).
local function sigalgs(s)
  -- list len(2) + u16*
  if not s or #s < 4 then return nil end
  local out = {}
  for i = 3, #s - 1, 2 do
    local v = u16(s, i)
    if not is_grease(v) then out[#out + 1] = hex4(v) end
  end
  if #out == 0 then return nil end
  return table.concat(out, ",")
end

-- build turns the hello's parts into a JA4. skip: extension types to leave
-- out entirely (ja4n's session extensions), or nil.
local function build(proto, ver, sni, ciphers, exts, al, sa, skip)
  local ne, ex_hex = 0, {}
  for _, e in ipairs(exts) do
    if not is_grease(e) and not (skip and skip[e]) then
      ne = ne + 1
      if e ~= 0x0000 and e ~= 0x0010 then ex_hex[#ex_hex + 1] = hex4(e) end
    end
  end
  local ch_hex = {}
  for _, c in ipairs(ciphers) do
    if not is_grease(c) then ch_hex[#ch_hex + 1] = hex4(c) end
  end
  table.sort(ch_hex)
  table.sort(ex_hex)
  local a = string.format("%s%s%s%02d%02d%s", proto, ver, sni,
    math.min(#ch_hex, 99), math.min(ne, 99), al)
  local b = #ch_hex > 0 and h12(table.concat(ch_hex, ",")) or "000000000000"
  local c = "000000000000"
  if #ex_hex > 0 then
    local c_raw = table.concat(ex_hex, ",")
    if sa then c_raw = c_raw .. "_" .. sa end
    c = h12(c_raw)
  end
  return a .. "_" .. b .. "_" .. c
end

-- compute returns ja4, ja4n from the raw parts of a hello: the cipher list
-- (u16s), the extensions block (type u16, length u16, data)* exactly as sent,
-- and the record's legacy_version, and third the qtp of its 57 (nil without
-- one, or when it is malformed: the JA4 stands without it). nil, err on a
-- malformed block, or one past MAX_HELLO. Pure: the tests feed it bytes.
function M.compute(cipher_bytes, ext_block, legacy)
  if type(cipher_bytes) ~= "string" or type(ext_block) ~= "string" then
    return nil, "no hello"
  end
  if #cipher_bytes + #ext_block > MAX_HELLO then return nil, "too large" end
  if #cipher_bytes == 0 or #cipher_bytes % 2 ~= 0 then return nil, "ciphers" end
  local ciphers = {}
  for i = 1, #cipher_bytes - 1, 2 do ciphers[#ciphers + 1] = u16(cipher_bytes, i) end

  local exts, data, i = {}, {}, 1
  while i <= #ext_block do
    if i + 3 > #ext_block then return nil, "extension header" end
    local t, l = u16(ext_block, i), u16(ext_block, i + 2)
    if i + 3 + l > #ext_block then return nil, "extension length" end
    exts[#exts + 1] = t
    if data[t] == nil then data[t] = ext_block:sub(i + 4, i + 3 + l) end
    i = i + 4 + l
  end

  -- From the hello for compute()'s own callers (the tests). lua_lookup() replaces
  -- it with the transport's letter: ext 57 is something any TCP client can send.
  local proto = data[0x0039] and "q" or "t" -- quic_transport_parameters
  local ver = version(data[0x002b], legacy)
  local sni = data[0x0000] and "d" or "i"
  local al = alpn(data[0x0010])
  local sa = sigalgs(data[0x000d])
  local qtp
  if data[0x0039] then
    local ok_q, q = pcall(M.qtp, data[0x0039])
    if ok_q then qtp = q end
  end
  return build(proto, ver, sni, ciphers, exts, al, sa, nil),
         build(proto, ver, sni, ciphers, exts, al, sa, SESSION_EXT),
         qtp
end

-- QUIC parameters whose value is part of qtp (RFC 9000 §18.2 and the
-- extensions browsers send), by hex id: max_idle_timeout, max_udp_payload,
-- initial_max_data, the three stream data windows, the two stream limits,
-- ack_delay_exponent, max_ack_delay, disable_active_migration,
-- active_connection_id_limit, version_information (RFC 9368),
-- max_datagram_frame_size (RFC 9221), min_ack_delay.
local QTP_VALUE = {
  ["1"] = true, ["3"] = true, ["4"] = true, ["5"] = true, ["6"] = true,
  ["7"] = true, ["8"] = true, ["9"] = true, ["a"] = true, ["b"] = true,
  ["c"] = true, ["e"] = true, ["11"] = true, ["20"] = true,
  ["ff04de1b"] = true,
}
local QTP_SKIP = { ["3127"] = true } -- google connection options

-- varint reads the QUIC variable-length integer at i of s. Returns its value
-- as lower-case hex without leading zeros ("0" for zero), its value modulo
-- 31 (exact: a 62-bit value is no Lua number), and the index after it; nil
-- when s ends first.
local function varint(s, i)
  local b = s:byte(i)
  if not b then return nil end
  local n = 2 ^ math.floor(b / 64)
  if i + n - 1 > #s then return nil end
  local hex, mod = {}, 0
  for j = 0, n - 1 do
    local c = s:byte(i + j)
    if j == 0 then c = c % 64 end
    hex[#hex + 1] = string.format("%02x", c)
    mod = (mod * 256 + c) % 31
  end
  local h = table.concat(hex):gsub("^0+", "")
  if h == "" then h = "0" end
  return h, mod, i + n
end

-- quic GREASE version: 0x?a?a?a?a (RFC 9000 §15)
local function grease_version(h8)
  return #h8 == 8 and h8:sub(2, 2) == "a" and h8:sub(4, 4) == "a"
     and h8:sub(6, 6) == "a" and h8:sub(8, 8) == "a"
end

local function hex_of(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function id_less(a, b)
  if #a ~= #b then return #a < #b end
  return a < b
end

-- qtp returns the fingerprint of a quic_transport_parameters (57) body, or
-- nil, err when it is empty or malformed. Pure: the tests feed it bytes.
function M.qtp(body)
  if type(body) ~= "string" or #body == 0 then return nil, "no parameters" end
  local ids, vals, seen, i = {}, {}, {}, 1
  while i <= #body do
    local id, mod, j = varint(body, i)
    if not id then return nil, "parameter id" end
    local lh, _, k = varint(body, j)
    if not lh then return nil, "parameter length" end
    local len = #lh <= 4 and tonumber(lh, 16) or nil -- a 57 is never 64 KiB
    if not len or k + len - 1 > #body then return nil, "parameter length" end
    local v = body:sub(k, k + len - 1)
    i = k + len
    local grease = mod == 27 and (#id > 2 or tonumber(id, 16) >= 27)
    if not grease and not QTP_SKIP[id] then
      if seen[id] then return nil, "repeated parameter" end
      seen[id] = true
      ids[#ids + 1] = id
      if QTP_VALUE[id] then
        if id == "11" then
          if #v % 4 ~= 0 then return nil, "version_information" end
          local vs = {}
          for p = 1, #v - 3, 4 do
            local h8 = hex_of(v:sub(p, p + 3))
            if not grease_version(h8) then vs[#vs + 1] = h8 end
          end
          vals[id] = table.concat(vs, ".")
        else
          vals[id] = hex_of(v)
        end
      end
    end
  end
  if #ids == 0 then return nil, "no parameters" end
  table.sort(ids, id_less)
  local vl = {}
  for _, id in ipairs(ids) do
    if vals[id] then vl[#vl + 1] = id .. "=" .. vals[id] end
  end
  return string.format("%02d", math.min(#ids, 99)) .. "_" .. h12(table.concat(ids, ","))
      .. "_" .. (#vl > 0 and h12(table.concat(vl, ",")) or "000000000000")
end

local function conn_key()
  local p = ssl.get_req_ssl_pointer()
  if not p then return nil end
  return tostring(require("ffi").cast("uintptr_t", p))
end

-- hello is the ssl_client_hello_by_lua hook. It never fails the handshake:
-- every error is swallowed, and the entry is written in every case (see THE
-- BRIDGE above). On an edge without the OpenSSL patch it does nothing.
-- M._reader replaces read_hello under test (scripts/tests/cfm_ja4_test.lua:
-- a plain luajit has no OpenSSL to read from).
function M.hello()
  local reader = M._reader or read_hello
  if not (store and reader and ok_sha and ok_str) then return end
  local ok, key = pcall(conn_key)
  if not ok or not key then return end
  -- The client's address in nginx's binary form (4 or 16 bytes), the same
  -- form as $binary_remote_addr. nil when this edge cannot say: the entry
  -- then relies on being overwritten at every hello alone.
  local addr
  if ssl.raw_client_addr then
    local ok_a, a = pcall(ssl.raw_client_addr)
    if ok_a then addr = a end
  end
  local port
  if ssl.server_port then
    local ok_p, p = pcall(ssl.server_port)
    if ok_p then port = tonumber(p) end
  end
  local ok2, ja4, ja4n, qtp = false, nil, nil, nil
  -- Without the port the entry could be read from another listener (THE
  -- BRIDGE): an empty entry then.
  if port then
    ok2, ja4, ja4n, qtp = pcall(function() return M.compute(reader()) end)
  end
  if not ok2 or not ja4 then ja4, ja4n, qtp = false, false, nil end
  store:set(key, { ja4 = ja4, ja4n = ja4n, qtp = qtp or false, addr = addr, port = port }, STORE_TTL)
end

-- transport sets the first character (JA4 part a's protocol) from the
-- connection the request came on, not from the hello: quic_transport_parameters
-- (57) is an extension any TCP client can send, so a "q" read from it would let
-- a client pick its own protocol letter.
local function transport(v, quic)
  return (quic and "q" or "t") .. v:sub(2)
end

-- lua_lookup returns what hello() kept for the request's connection: ja4 and
-- ja4n, or nil, and on an HTTP/3 request the connection's qtp third (nil when
-- the hello had none). Never raises. For the comparison; readers use lookup().
function M.lua_lookup()
  if not (store and ok_ssl) then return nil end
  local ok, key = pcall(conn_key)
  if not ok or not key then return nil end
  local e = store:get(key)
  if not e or not e.ja4 then return nil end
  local ok_p, cur = pcall(function() return tonumber(ngx.var.server_port) end)
  if not ok_p or cur ~= e.port then return nil end
  if e.addr then
    local ok_a, cur_a = pcall(function() return ngx.var.binary_remote_addr end)
    if not ok_a or cur_a ~= e.addr then return nil end
  end
  local ok_h, h = pcall(function() return ngx.var.server_protocol end)
  local quic = ok_h and h == "HTTP/3.0"
  return transport(e.ja4, quic), transport(e.ja4n, quic), (quic and e.qtp) or nil
end

-- the edge's own; on a cfm-edge without them the variables read nil
local function native()
  local var = ngx.var
  local j = var.cfm_ja4
  if j == nil or j == "" then return nil end
  local n, q = var.cfm_ja4n, var.cfm_qtp
  if n == nil or n == "" then return nil end
  return j, n, q ~= "" and q or nil
end

-- lookup is what every reader calls: ja4, ja4n, qtp of the request's
-- connection, or nil. All three from one side, never mixed. Never raises.
function M.lookup()
  local ok, j, n, q = pcall(native)
  if ok and j then return j, n, q end
  return M.lua_lookup()
end

return M
