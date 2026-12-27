-- Standalone test for cfm_tlsfp (the edge half of the TLS fingerprint
-- signal). Run with:
--   luajit scripts/tests/cfm_tlsfp_test.lua
--
-- The two properties that matter here are safety properties, not feature ones:
--
--  1. the value can never carry CR/LF or a stray "|" into the daemon's parser
--     (it ends up in a log line, so header splitting is the risk), and
--  2. a client-supplied X-CFM-TLS is always cleared, even when there is no
--     handshake to describe — otherwise a client picks its own fingerprint.
--
-- It also pins graceful degradation on an older edge: $ssl_curves needs
-- OpenSSL 1.0.2+ and $ssl_alpn_protocol needs nginx 1.21.4+, and reading a
-- variable the edge does not define must produce an empty field rather than
-- raise on the verify path.

package.path = package.path .. ";configs/lua/?.lua;./?.lua"

local vars = {}
local headers = {}
local raise_on = {}
local edge = {} -- $cfm_ja4 and $cfm_ja4n, kept over a reset()

_G.ngx = {
  req = {
    clear_header = function(name) headers[name] = nil end,
    set_header = function(name, value) headers[name] = value end,
  },
}
-- ngx.var behaves like OpenResty's: a table lookup, which may raise for names
-- the edge does not know about.
setmetatable(ngx, { __index = function(_, k) return nil end })
ngx.var = setmetatable({}, {
  __index = function(_, name)
    if raise_on[name] then error("unknown variable \"" .. name .. "\"") end
    if vars[name] == nil then return edge[name] end
    return vars[name]
  end,
})

local fp = require "cfm_tlsfp"

local failures = 0
local function check(cond, msg)
  if cond then
    print("ok   - " .. msg)
  else
    failures = failures + 1
    print("FAIL - " .. msg)
  end
end

local function reset()
  vars = {}
  headers = {}
  raise_on = {}
end

-- 1. the happy path: a Chrome-shaped handshake
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = "TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256"
vars.ssl_curves = "X25519:prime256v1"
vars.ssl_alpn_protocol = "h2"
vars.server_protocol = "HTTP/2.0"
vars.ssl_session_reused = "."
fp.stamp()
-- "." is nginx's not-reused marker for $ssl_session_reused ("r" means reused);
-- it is kept verbatim so the field always says which of the two it saw.
check(headers["X-CFM-TLS"] ==
  "1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1|h2|HTTP/2.0|.",
  "stamps the versioned tuple in field order")

-- 2. a resumed session is marked, because a resumed handshake can carry thinner
--    cipher/curve lists and a reader must be able to tell that apart from a
--    strange client
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_session_reused = "r"
fp.stamp()
check(headers["X-CFM-TLS"] == "1|TLSv1.3|||||r", "carries the resumption flag")

-- 3. plain HTTP: nothing to describe, and no stale header left behind
reset()
headers["X-CFM-TLS"] = "1|attacker|chosen|value|h2|HTTP/2.0|"
fp.stamp()
check(headers["X-CFM-TLS"] == nil,
  "clears a client-supplied header even when there is no handshake to stamp")

-- 4. a client-supplied header is replaced, never appended to
reset()
headers["X-CFM-TLS"] = "1|attacker|chosen|value|h2|HTTP/2.0|"
vars.ssl_protocol = "TLSv1.2"
fp.stamp()
check(headers["X-CFM-TLS"] == "1|TLSv1.2||||" .. "|",
  "replaces a client-supplied header with the edge value")

-- 5. header splitting and separator smuggling. nginx will not produce these,
--    but the value reaches a log line, so the sanitiser is the guarantee.
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = "AES\r\nX-Injected: 1"
vars.ssl_curves = "X25519|1|spoofed"
vars.ssl_alpn_protocol = "h2\n"
fp.stamp()
local v = headers["X-CFM-TLS"]
check(v ~= nil and not v:find("[\r\n]"), "strips CR/LF from every field")
check(v == "1|TLSv1.3|AESX-Injected:1|X255191spoofed|h2||",
  "strips the field separator out of field contents")

-- 6. graceful degradation: reading a variable the edge does not define must not
--    raise, and must not lose the fields that DO exist
reset()
vars.ssl_protocol = "TLSv1.2"
vars.ssl_ciphers = "ECDHE-RSA-AES128-GCM-SHA256"
raise_on.ssl_curves = true
raise_on.ssl_alpn_protocol = true
local ok = pcall(fp.stamp)
check(ok, "does not raise when an nginx variable is undefined")
check(headers["X-CFM-TLS"] == "1|TLSv1.2|ECDHE-RSA-AES128-GCM-SHA256|||HTTP/1.1|" or
  headers["X-CFM-TLS"] == "1|TLSv1.2|ECDHE-RSA-AES128-GCM-SHA256||||",
  "keeps the fields the edge does provide")

-- 7. bounds: one weird client must not write an unbounded log line
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = string.rep("A", 5000)
vars.ssl_curves = string.rep("B", 5000)
fp.stamp()
check(#headers["X-CFM-TLS"] <= 2048, "bounds the total value")

-- 7b. truncation must land on a ":" boundary and say so.
--
-- Production found this: on 2026-07-28 Meta's crawler offered a cipher list
-- longer than the old 512-byte bound and the value was cut mid-name, ending
-- "...:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-S". A partial cipher name is
-- worse than a dropped one — it reads as a cipher, and it fabricates a token
-- that exists in no ClientHello.
reset()
vars.ssl_protocol = "TLSv1.3"
local suites = {}
for i = 1, 80 do suites[i] = "ECDHE-ECDSA-AES256-GCM-SHA384" end
vars.ssl_ciphers = table.concat(suites, ":")
fp.stamp()
local cut = headers["X-CFM-TLS"]:match("^1|TLSv1%.3|([^|]*)|")
check(cut ~= nil and #cut <= 1024, "bounds a single field")
check(cut:sub(-6) == ":TRUNC", "marks a truncated field with a TRUNC token")
for tok in cut:gmatch("[^:]+") do
  check(tok == "ECDHE-ECDSA-AES256-GCM-SHA384" or tok == "TRUNC",
    "every token survives whole: got " .. tok)
end

-- 7d. the tuple must never lose a FIELD, however long the lists are.
--
-- MAX_FIELD bounds each list but not their sum, and the client picks both: it
-- may offer as many unknown suites and groups as it likes and nginx renders
-- every unknown one as hex. Cutting the joined tuple instead of the fields was
-- measured to produce a 2048-byte value with three separators instead of six —
-- ALPN, the HTTP version and the resumption flag gone, so the value read as
-- "a client that offered no ALPN" (the shape the roadmap treats as suspicious),
-- with the TRUNC marker itself cut to "TR" so nothing said it was incomplete.
-- A client could manufacture that on purpose. Every field must survive.
reset()
local many_c, many_g = {}, {}
for i = 1, 200 do many_c[i] = string.format("0x%04x", 0x1300 + i) end
for i = 1, 200 do many_g[i] = string.format("0x%04x", 0x2300 + i) end
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = table.concat(many_c, ":")
vars.ssl_curves = table.concat(many_g, ":")
vars.ssl_alpn_protocol = "h2"
vars.server_protocol = "HTTP/2.0"
vars.ssl_session_reused = "r"
fp.stamp()
local big = headers["X-CFM-TLS"]
check(big ~= nil, "an oversized ClientHello still yields a value")
local seps = select(2, big:gsub("|", ""))
check(seps == 6, "keeps all seven fields, got " .. seps .. " separators")
check(#big <= 2048, "still within the total bound: " .. #big)
local bf = {}
for field in (big .. "|"):gmatch("([^|]*)|") do bf[#bf + 1] = field end
check(bf[5] == "h2", "ALPN survives an oversized cipher/curve pair, got " .. tostring(bf[5]))
check(bf[6] == "HTTP/2.0", "HTTP version survives, got " .. tostring(bf[6]))
check(bf[7] == "r", "resumption flag survives, got " .. tostring(bf[7]))
-- The marker must be whole. A cut "TR" is worse than no marker: the daemon
-- reads TRUNC as a token, so a mangled one silently reports trunc=false.
check(big:find(":TRUNC|") ~= nil, "the TRUNC marker itself is not cut")
check(big:find(":TR|") == nil, "no half-written marker")

-- 7c. a field that fits is untouched — no TRUNC on a normal browser.
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = "TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256"
fp.stamp()
check(headers["X-CFM-TLS"]:find("TRUNC") == nil, "does not mark a field that fits")

-- 8. "-" is nginx's empty marker, not a value
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_alpn_protocol = "-"
fp.stamp()
check(headers["X-CFM-TLS"] == "1|TLSv1.3||||" .. "|" or
  headers["X-CFM-TLS"]:find("|%-|") == nil, "treats \"-\" as an empty field")

-- 9. a request relayed by a trusted proxy (Cloudflare) carries the PROXY's
--    handshake: no fingerprint, and a client-supplied header is still cleared.
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = "TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"
vars.remote_addr = "203.0.113.7"          -- realip-rewritten client
vars.realip_remote_addr = "172.70.1.1"    -- the proxy that connected
headers["X-CFM-TLS"] = "1|TLSv1.3|spoofed|||||"
fp.stamp()
check(fp.value() == nil, "no fingerprint when a trusted proxy terminated TLS")
check(headers["X-CFM-TLS"] == nil, "proxied: the client-supplied header is still cleared")

-- 9b. a direct client: realip left the address alone, so both are equal
reset()
vars.ssl_protocol = "TLSv1.3"
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "203.0.113.7"
check(fp.value() == "1|TLSv1.3|||||", "direct client (equal addresses) keeps its fingerprint")

-- 9c. fail-open: no realip module / unreadable variable = today's behaviour
reset()
vars.ssl_protocol = "TLSv1.3"
vars.remote_addr = "203.0.113.7"
raise_on.realip_remote_addr = true
check(fp.value() == "1|TLSv1.3|||||", "unreadable $realip_remote_addr keeps the fingerprint (fail-open)")
reset()
vars.ssl_protocol = "TLSv1.3"
vars.realip_remote_addr = "172.70.1.1"
vars.remote_addr = ""
check(fp.value() == "1|TLSv1.3|||||", "an empty address is never read as proxied")

-- 9d. IPv6 peer and client
reset()
vars.ssl_protocol = "TLSv1.3"
vars.remote_addr = "2001:db8::7"
vars.realip_remote_addr = "2a06:98c0::1"
check(fp.value() == nil, "IPv6 trusted proxy: no fingerprint")

-- 10. JA4 (cfm-edge's $cfm_ja4 and $cfm_ja4n, SHADOW) rides as fields 8 and 9, and only when known.
local J4 = "t13d1514h2_8daaf6152771_bc9a4605e104"
local J4R = "t13d1515h2_8daaf6152771_0ece2fe8a3fb"
local PAIR = { cfm_ja4 = J4R, cfm_ja4n = J4 }
edge = PAIR
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_alpn_protocol = "h2"
vars.ssl_session_reused = "r"
check(fp.value() == "1|TLSv1.3|||h2||r|" .. J4R .. "|" .. J4,
  "appends ja4 and ja4n as fields 8 and 9")

-- 10b. the oversized hello of 7d still keeps every field, the JA4 pair included
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = table.concat(many_c, ":")
vars.ssl_curves = table.concat(many_g, ":")
vars.ssl_alpn_protocol = "h2"
vars.server_protocol = "HTTP/2.0"
vars.ssl_session_reused = "r"
local big4 = fp.value()
check(#big4 <= 2048, "oversized with JA4: within the total bound: " .. #big4)
-- fields 1-7 (and so the id and the fppolicy key) are the same with or
-- without a JA4: the JA4 is never budgeted against them
edge = {}
local big0 = fp.value()
edge = PAIR
check(big4 == big0 or big4:sub(1, #big0 + 1) == big0 .. "|",
  "oversized: fields 1-7 do not move when a JA4 is present")
package.loaded["cjson.safe"] = package.loaded["cjson.safe"] or { encode = tostring, decode = function() return nil end }
local fpp = require "cfm_fppolicy"
check(fpp.key_input(big4) == fpp.key_input(big0), "oversized: the fppolicy key is the same with and without a JA4")
check(big4 == big0, "oversized: a JA4 that does not fit is dropped, not squeezed in")

-- 10b'. a normal hello keeps its JA4 and the same fields 1-7
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_ciphers = "TLS_AES_128_GCM_SHA256"
local with = fp.value()
edge = {}
local without = fp.value()
edge = PAIR
check(with == without .. "|" .. J4R .. "|" .. J4, "normal: the pair is appended to the unchanged tuple")

-- 10c. a variable that raises (an older cfm-edge), or half a pair, leaves the
--      tuple as before JA4
reset()
vars.ssl_protocol = "TLSv1.3"
raise_on.cfm_ja4, raise_on.cfm_ja4n = true, true
check(fp.value() == "1|TLSv1.3|||||" and fp.ja4() == nil, "variables this edge does not have: the seven-field tuple")
raise_on = {}
for _, half in ipairs({ {}, { cfm_ja4 = J4R }, { cfm_ja4n = J4 }, { cfm_ja4 = J4R, cfm_ja4n = "" }, { cfm_ja4 = "", cfm_ja4n = J4, cfm_qtp = "Q" } }) do
  edge = half
  check(fp.value() == "1|TLSv1.3|||||" and select("#", fp.ja4()) == 1 and fp.ja4() == nil, "no pair: the seven-field tuple, byte for byte")
end

-- 10c'. ja4(): the three as the edge gives them, qtp nil when empty or unknown
edge = { cfm_ja4 = J4R, cfm_ja4n = J4, cfm_qtp = "Q" }
local a, b, q = fp.ja4()
check(a == J4R and b == J4 and q == "Q", "ja4(): the edge's three")
edge = { cfm_ja4 = J4R, cfm_ja4n = J4, cfm_qtp = "" }
check(select(3, fp.ja4()) == nil, "an empty qtp is none")
edge = PAIR
raise_on.cfm_qtp = true
check(fp.ja4() == J4R and select(3, fp.ja4()) == nil, "a qtp that raises takes nothing off the pair")
raise_on = {}

-- 10d. a value with a separator or a line break can never split the tuple
edge = { cfm_ja4 = "a|b\r\nc", cfm_ja4n = "d" }
local v4 = fp.value()
check(v4 ~= nil and v4:find("[\r\n]") == nil, "no CR/LF from a JA4 value")
check(select(2, v4:gsub("|", "")) == 8, "no extra separator from a JA4 value: " .. v4)

-- 10e. a trusted proxy's connection never gets a JA4 either
edge = PAIR
reset()
vars.ssl_protocol = "TLSv1.3"
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "172.70.1.1"
check(fp.value() == nil, "proxied: no fingerprint, no JA4")
edge = {}

-- 11. the HTTP/2 fingerprint ($cfm_h2fp, cfm-edge only, SHADOW) is field 10,
--     re-encoded into clean()'s characters, and only when it has its shape.
local CHROME_H2 = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p|1:0:256"
local CHROME_F10 = "1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256"
reset()
vars.ssl_protocol = "TLSv1.3"
vars.ssl_alpn_protocol = "h2"
vars.cfm_h2fp = CHROME_H2
check(fp.value(true) == "1|TLSv1.3|||h2|||||" .. CHROME_F10,
  "no JA4: fields 8 and 9 are written empty so the h2fp stays field 10")
edge = PAIR
check(fp.value(true) == "1|TLSv1.3|||h2||" .. "|" .. J4R .. "|" .. J4 .. "|" .. CHROME_F10,
  "with a JA4: the h2fp follows it as field 10")
edge = {}

-- 11b. truncation and unknown pseudo-header marks survive as "_" and "x"
reset()
vars.ssl_protocol = "TLSv1.3"
vars.cfm_h2fp = "3:100;4:65536;~|1|0|m,?,s,p,~|0"
local t = fp.value(true)
check(t == "1|TLSv1.3||||||||3:100,4:65536,_/1/0/mxsp_/0", "~ -> _ and ? -> x: " .. tostring(t))

-- 11c. anything not of the five-part shape is dropped, never guessed
for _, bad in ipairs({ "1:2|3|0|masp", "a|b|c|d|e|f", "1:2|3|0|m,a|0\r\nX: y",
                       "1:2|3|0|m a|0", "1:2|3|0|m\"|0", "-", "" }) do
  reset()
  vars.ssl_protocol = "TLSv1.3"
  vars.cfm_h2fp = bad
  check(fp.value(true) == "1|TLSv1.3|||||", "malformed h2fp dropped: " .. (bad:gsub("%c", "?")))
end
reset()
vars.ssl_protocol = "TLSv1.3"
vars.cfm_h2fp = string.rep("1:2;", 400) .. "|3|0|masp|0"
check(fp.value(true) == "1|TLSv1.3|||||", "an oversized h2fp is dropped, not cut")

-- 11d. an edge without the variable (OpenResty) raises on the read:
--      the tuple is the one it was before field 10
reset()
vars.ssl_protocol = "TLSv1.3"
raise_on.cfm_h2fp = true
check(fp.value(true) == "1|TLSv1.3|||||", "unknown $cfm_h2fp: the seven-field tuple")

-- 11e. a trusted proxy's connection carries the proxy's h2 too: nothing
reset()
vars.ssl_protocol = "TLSv1.3"
vars.cfm_h2fp = CHROME_H2
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "172.70.1.1"
check(fp.value(true) == nil, "proxied: no fingerprint, no h2fp")

-- 11f. only stamp() (value(true)) carries field 10; the per-request readers'
--      value() never reads the variable
reset()
vars.ssl_protocol = "TLSv1.3"
vars.cfm_h2fp = CHROME_H2
check(fp.value() == "1|TLSv1.3|||||", "value(): no field 10")
fp.stamp()
check(headers["X-CFM-TLS"] == "1|TLSv1.3||||||||" .. CHROME_F10, "stamp(): field 10 in the header")
reset()
vars.ssl_protocol = "TLSv1.3"
raise_on.cfm_h2fp = true
check(fp.value() == "1|TLSv1.3|||||", "value(): the variable is not even read")

-- 11g. at the bound: the h2fp is appended when the whole value is exactly
--      MAX_TOTAL (2048) and dropped one byte over it, never cutting 1-9 and
--      never losing the whole value; with and without a JA4 pair
for _, with_ja4 in ipairs({ false, true }) do
  edge = with_ja4 and PAIR or {}
  local extra = 1 + #CHROME_F10 + (with_ja4 and 0 or 2) -- base0 carries the JA4 pair
  local function at_len(over)
    reset()
    vars.ssl_protocol = "TLSv1.3"
    vars.ssl_ciphers = string.rep("x", 1000)
    vars.cfm_h2fp = CHROME_H2
    local base0 = #fp.value()                -- curves empty (a JA4 included)
    vars.ssl_curves = string.rep("y", 2048 - extra - base0 + over)
    return fp.value(), fp.value(true)
  end
  local tag = with_ja4 and " (JA4)" or " (no JA4)"
  local base, full = at_len(0)
  check(#full == 2048 and full == base .. (with_ja4 and "" or "||") .. "|" .. CHROME_F10,
    "exactly 2048: the h2fp is appended" .. tag .. ": " .. #full)
  check(with_ja4 == (base:find(J4, 1, true) ~= nil), "the JA4 pair is where expected" .. tag)
  local base1, over = at_len(1)
  check(over ~= nil and over == base1, "2049: the h2fp is dropped, fields 1-9 kept" .. tag)
end
edge = {}

-- 11h. the shared fixture (internal/tlsfp reads the same file): every raw
--      $cfm_h2fp nginx can render maps to the field-10 value on its line
do
  local here = (arg and arg[0] or ""):match("^(.*)/[^/]*$") or "."
  local f = assert(io.open(here .. "/fixtures/h2fp_field.txt"))
  local n = 0
  for line in f:lines() do
    if line ~= "" and line:sub(1, 1) ~= "#" then
      local raw, want = line:match("^([^\t]*)\t(.*)$")
      reset()
      vars.ssl_protocol = "TLSv1.3"
      vars.cfm_h2fp = raw
      local got = fp.value(true)
      local exp = "1|TLSv1.3|||||" .. (want ~= "" and ("|||" .. want) or "")
      check(got == exp, "fixture: " .. raw .. " -> " .. tostring(got))
      n = n + 1
    end
  end
  f:close()
  check(n >= 10, "fixture lines read: " .. n)
end

-- 12. fields 11 (tls_rtt) and 12 (tcpfp), cfm-edge's $cfm_tls_rtt and
--     $cfm_tcpfp (SHADOW): only in stamp()'s value, only of the patches'
--     shapes, the optional fields before them written empty to keep places.
local RTT = "4842/3953/1142/0"
local TCP_RAW, TCP = "64240_2-1-3-1-1-4_1452_8|123|d", "64240_2-1-3-1-1-4_1452_8/123/d"
reset()
vars.ssl_protocol = "TLSv1.3"
vars.cfm_tls_rtt = RTT
vars.cfm_tcpfp = TCP_RAW
check(fp.value(true) == "1|TLSv1.3|||||" .. "|||" .. "|" .. RTT .. "|" .. TCP,
  "no JA4, no h2fp: fields 8-10 empty, then 11 and 12")
check(fp.value() == "1|TLSv1.3|||||", "value(): no field 11 or 12")
vars.cfm_tcpfp = nil
check(fp.value(true) == "1|TLSv1.3|||||" .. "|||" .. "|" .. RTT, "rtt alone: field 11, no 12")
vars.cfm_tls_rtt = nil
vars.cfm_tcpfp = TCP_RAW
check(fp.value(true) == "1|TLSv1.3|||||" .. "|||" .. "||" .. TCP, "tcpfp alone: field 11 empty, 12")
vars.cfm_tls_rtt = RTT
vars.cfm_h2fp = CHROME_H2
edge = PAIR
check(fp.value(true) == "1|TLSv1.3|||||" .. "|" .. J4R .. "|" .. J4 .. "|" .. CHROME_F10 .. "|" .. RTT .. "|" .. TCP,
  "with a JA4 and an h2fp: 11 and 12 follow field 10")
edge = {}
vars.cfm_h2fp = nil
reset()
vars.ssl_protocol = "TLSv1.3"
raise_on.cfm_tls_rtt = true
raise_on.cfm_tcpfp = true
check(fp.value(true) == "1|TLSv1.3|||||", "unknown variables (no patch): the seven-field tuple")
reset()
vars.ssl_protocol = "TLSv1.3"
vars.cfm_tls_rtt = RTT
vars.cfm_tcpfp = TCP_RAW
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "172.70.1.1"
check(fp.value(true) == nil, "proxied: no fingerprint, no rtt, no tcpfp")
-- at the bound: when 11 and 12 do not fit together, 11 alone is kept;
-- neither cuts fields 1-7
do
  reset()
  vars.ssl_protocol = "TLSv1.3"
  vars.ssl_ciphers = string.rep("x", 1000)
  local base0 = #fp.value()
  local rtt_tail = 4 + #RTT                  -- "|||" .. "|" .. RTT
  vars.ssl_curves = string.rep("y", 2048 - base0 - rtt_tail)
  vars.cfm_tls_rtt = RTT
  vars.cfm_tcpfp = TCP_RAW
  local got = fp.value(true)
  check(got ~= nil and #got == 2048 and got == fp.value() .. "|||" .. "|" .. RTT,
    "no room for 12: field 11 alone, fields 1-7 kept (" .. tostring(got and #got) .. ")")
end
-- the shared fixture (internal/tlsfp reads the same file)
do
  local here = (arg and arg[0] or ""):match("^(.*)/[^/]*$") or "."
  local f = assert(io.open(here .. "/fixtures/tls_rtt_tcpfp_field.txt"))
  local n = 0
  for line in f:lines() do
    if line ~= "" and line:sub(1, 1) ~= "#" then
      local kind, raw, want = line:match("^([^\t]*)\t([^\t]*)\t(.*)$")
      reset()
      vars.ssl_protocol = "TLSv1.3"
      local exp
      if kind == "rtt" then
        vars.cfm_tls_rtt = raw
        exp = "1|TLSv1.3|||||" .. (want ~= "" and ("|||" .. "|" .. want) or "")
      else
        vars.cfm_tcpfp = raw
        exp = "1|TLSv1.3|||||" .. (want ~= "" and ("|||" .. "||" .. want) or "")
      end
      local got = fp.value(true)
      check(got == exp, "fixture " .. kind .. ": " .. raw .. " -> " .. tostring(got))
      n = n + 1
    end
  end
  f:close()
  check(n >= 20, "fixture lines read: " .. n)
end

-- cfm-edge's own tuple (F5, shadow): every reading is compared, never one
-- behind a trusted proxy, and whatever the comparison does the Lua's is used
do
  local got = {}
  package.loaded["cfm_native"] = { tuple_count = function(var, v) got[#got + 1] = { var, v } error("a fault") end }
  package.loaded["cfm_tlsfp"] = nil
  local f = require "cfm_tlsfp"
  reset()
  vars.ssl_protocol, vars.ssl_ciphers, vars.server_protocol = "TLSv1.3", "A:B", "HTTP/2.0"
  vars.cfm_tls_tuple = "1|another"
  vars.cfm_ja4, vars.cfm_ja4n = "t13d1516h2_8daaf6152771_02713d6af862", "t13d1516h2_8daaf6152771_02713d6af862"
  local v = f.value(true)
  check(v == "1|TLSv1.3|A:B||" .. "|HTTP/2.0||" .. vars.cfm_ja4 .. "|" .. vars.cfm_ja4n, "the Lua's is used: " .. tostring(v))
  check(#got == 1 and got[1][1] == ngx.var and got[1][2] == "1|TLSv1.3|A:B|||HTTP/2.0|", "compared: fields 1-7 alone")
  vars.realip_remote_addr, vars.remote_addr = "172.70.1.1", "203.0.113.7"
  check(f.value() == nil and #got == 1, "behind a trusted proxy: not compared")
  reset()
  check(f.value() == nil and #got == 2 and got[2][2] == nil, "no TLS: compared with nothing")
end

if failures > 0 then
  print(failures .. " check(s) failed")
  os.exit(1)
end
print("all cfm_tlsfp checks passed")
