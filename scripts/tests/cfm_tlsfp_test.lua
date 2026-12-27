-- Standalone test for cfm_tlsfp (the edge half of the TLS fingerprint
-- signal). Run with:
--   luajit scripts/tests/cfm_tlsfp_test.lua
--
-- The two properties that matter here are safety properties, not feature ones:
--
--  1. what is no tuple of cfm-edge's never reaches the header (it ends up in a
--     log line, so header splitting is the risk), and
--  2. a client-supplied X-CFM-TLS is always cleared, even when there is no
--     handshake to describe — otherwise a client picks its own fingerprint.
--
-- Fields 1-7 are cfm-edge's ($cfm_tls_tuple): how it cleans and cuts them is
-- tested there (modules/cfm_fp/tests/tls.rs, tests/t/cfm_tls_tuple.t).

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

local BARE = "1|TLSv1.3|||||"

-- 1. the edge's tuple is the value, as it is
reset()
local CHROME = "1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1|h2|HTTP/2.0|."
vars.ssl_protocol, vars.ssl_ciphers = "TLSv1.2", "ANOTHER" -- not read
vars.cfm_tls_tuple = CHROME
fp.stamp()
check(headers["X-CFM-TLS"] == CHROME and fp.value() == CHROME, "stamps the edge's tuple")

-- 3. plain HTTP: nothing to describe, and no stale header left behind
reset()
headers["X-CFM-TLS"] = "1|attacker|chosen|value|h2|HTTP/2.0|"
fp.stamp()
check(headers["X-CFM-TLS"] == nil,
  "clears a client-supplied header even when there is no handshake to stamp")

-- 4. a client-supplied header is replaced, never appended to
reset()
headers["X-CFM-TLS"] = "1|attacker|chosen|value|h2|HTTP/2.0|"
vars.cfm_tls_tuple = BARE
fp.stamp()
check(headers["X-CFM-TLS"] == BARE, "replaces a client-supplied header with the edge value")

-- 5. a control character is never sent, whatever the edge says
for _, bad in ipairs({ "1|TLSv1.3|AES\r\nX-Injected: 1||||", "1|TLSv1.3|||||\n", "1|\0||||" }) do
  reset()
  headers["X-CFM-TLS"] = "1|attacker"
  vars.cfm_tls_tuple = bad
  fp.stamp()
  check(headers["X-CFM-TLS"] == nil, "no header with a control character")
end

-- 6. TLS on an edge without the variable, or with `cfm_fp off;`: no fingerprint,
--    and nothing raised
for _, how in ipairs({ "unknown", "not found", "empty" }) do
  reset()
  vars.ssl_protocol = "TLSv1.3"
  raise_on.cfm_tls_tuple = how == "unknown"
  if how == "empty" then vars.cfm_tls_tuple = "" end
  headers["X-CFM-TLS"] = "1|attacker"
  check(pcall(fp.stamp) and fp.value() == nil and headers["X-CFM-TLS"] == nil, "no tuple (" .. how .. "): no fingerprint")
end

-- 7. an oversized tuple is no fingerprint, never a cut one
reset()
vars.cfm_tls_tuple = "1|TLSv1.3|" .. ("A"):rep(2100) .. "||||"
check(fp.value() == nil, "past 2048: none")

-- 9. a request relayed by a trusted proxy (Cloudflare) carries the PROXY's
--    handshake: no fingerprint, and a client-supplied header is still cleared.
reset()
vars.cfm_tls_tuple = CHROME
vars.remote_addr = "203.0.113.7"          -- realip-rewritten client
vars.realip_remote_addr = "172.70.1.1"    -- the proxy that connected
headers["X-CFM-TLS"] = "1|TLSv1.3|spoofed|||||"
fp.stamp()
check(fp.value() == nil, "no fingerprint when a trusted proxy terminated TLS")
check(headers["X-CFM-TLS"] == nil, "proxied: the client-supplied header is still cleared")

-- 9b. a direct client: realip left the address alone, so both are equal
reset()
vars.cfm_tls_tuple = BARE
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "203.0.113.7"
check(fp.value() == "1|TLSv1.3|||||", "direct client (equal addresses) keeps its fingerprint")

-- 9c. fail-open: no realip module / unreadable variable = today's behaviour
reset()
vars.cfm_tls_tuple = BARE
vars.remote_addr = "203.0.113.7"
raise_on.realip_remote_addr = true
check(fp.value() == "1|TLSv1.3|||||", "unreadable $realip_remote_addr keeps the fingerprint (fail-open)")
reset()
vars.cfm_tls_tuple = BARE
vars.realip_remote_addr = "172.70.1.1"
vars.remote_addr = ""
check(fp.value() == "1|TLSv1.3|||||", "an empty address is never read as proxied")

-- 9d. IPv6 peer and client
reset()
vars.cfm_tls_tuple = BARE
vars.remote_addr = "2001:db8::7"
vars.realip_remote_addr = "2a06:98c0::1"
check(fp.value() == nil, "IPv6 trusted proxy: no fingerprint")

-- 10. JA4 (cfm-edge's $cfm_ja4 and $cfm_ja4n, SHADOW) rides as fields 8 and 9, and only when known.
local J4 = "t13d1514h2_8daaf6152771_bc9a4605e104"
local J4R = "t13d1515h2_8daaf6152771_0ece2fe8a3fb"
local PAIR = { cfm_ja4 = J4R, cfm_ja4n = J4 }
edge = PAIR
reset()
vars.cfm_tls_tuple = "1|TLSv1.3|||h2||r"
check(fp.value() == "1|TLSv1.3|||h2||r|" .. J4R .. "|" .. J4,
  "appends ja4 and ja4n as fields 8 and 9")

-- 10b. a tuple too long for the pair loses the pair, never a field of 1-7
reset()
local big = "1|TLSv1.3|" .. ("0x1301:"):rep(145) .. "TRUNC|" .. ("0x2301:"):rep(140) .. "TRUNC|h2|HTTP/2.0|r"
vars.cfm_tls_tuple = big
check(#big < 2048 and #big + 2 + #J4 + #J4R > 2048 and fp.value() == big, "a JA4 that does not fit is dropped, not squeezed in")

-- 10b'. a normal hello keeps its JA4 and the same fields 1-7
reset()
vars.cfm_tls_tuple = CHROME
local with = fp.value()
edge = {}
local without = fp.value()
edge = PAIR
check(with == without .. "|" .. J4R .. "|" .. J4, "normal: the pair is appended to the unchanged tuple")
package.loaded["cjson.safe"] = package.loaded["cjson.safe"] or { encode = tostring, decode = function() return nil end }
local fpp = require "cfm_fppolicy"
check(fpp.key_input(with) == fpp.key_input(without), "the fppolicy key is the same with and without a JA4")

-- 10c. a variable that raises (an older cfm-edge), or half a pair, leaves the
--      tuple as before JA4
reset()
vars.cfm_tls_tuple = BARE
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

-- 10e. a trusted proxy's connection never gets a JA4 either
edge = PAIR
reset()
vars.cfm_tls_tuple = BARE
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "172.70.1.1"
check(fp.value() == nil, "proxied: no fingerprint, no JA4")
edge = {}

-- 11. the HTTP/2 fingerprint ($cfm_h2fp, cfm-edge only, SHADOW) is field 10,
--     re-encoded into clean()'s characters, and only when it has its shape.
local CHROME_H2 = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p|1:0:256"
local CHROME_F10 = "1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256"
reset()
vars.cfm_tls_tuple = "1|TLSv1.3|||h2||"
vars.cfm_h2fp = CHROME_H2
check(fp.value(true) == "1|TLSv1.3|||h2|||||" .. CHROME_F10,
  "no JA4: fields 8 and 9 are written empty so the h2fp stays field 10")
edge = PAIR
check(fp.value(true) == "1|TLSv1.3|||h2||" .. "|" .. J4R .. "|" .. J4 .. "|" .. CHROME_F10,
  "with a JA4: the h2fp follows it as field 10")
edge = {}

-- 11b. truncation and unknown pseudo-header marks survive as "_" and "x"
reset()
vars.cfm_tls_tuple = BARE
vars.cfm_h2fp = "3:100;4:65536;~|1|0|m,?,s,p,~|0"
local t = fp.value(true)
check(t == "1|TLSv1.3||||||||3:100,4:65536,_/1/0/mxsp_/0", "~ -> _ and ? -> x: " .. tostring(t))

-- 11c. anything not of the five-part shape is dropped, never guessed
for _, bad in ipairs({ "1:2|3|0|masp", "a|b|c|d|e|f", "1:2|3|0|m,a|0\r\nX: y",
                       "1:2|3|0|m a|0", "1:2|3|0|m\"|0", "-", "" }) do
  reset()
  vars.cfm_tls_tuple = BARE
  vars.cfm_h2fp = bad
  check(fp.value(true) == "1|TLSv1.3|||||", "malformed h2fp dropped: " .. (bad:gsub("%c", "?")))
end
reset()
vars.cfm_tls_tuple = BARE
vars.cfm_h2fp = string.rep("1:2;", 400) .. "|3|0|masp|0"
check(fp.value(true) == "1|TLSv1.3|||||", "an oversized h2fp is dropped, not cut")

-- 11d. an edge without the variable (OpenResty) raises on the read:
--      the tuple is the one it was before field 10
reset()
vars.cfm_tls_tuple = BARE
raise_on.cfm_h2fp = true
check(fp.value(true) == "1|TLSv1.3|||||", "unknown $cfm_h2fp: the seven-field tuple")

-- 11e. a trusted proxy's connection carries the proxy's h2 too: nothing
reset()
vars.cfm_tls_tuple = BARE
vars.cfm_h2fp = CHROME_H2
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "172.70.1.1"
check(fp.value(true) == nil, "proxied: no fingerprint, no h2fp")

-- 11f. only stamp() (value(true)) carries field 10; the per-request readers'
--      value() never reads the variable
reset()
vars.cfm_tls_tuple = BARE
vars.cfm_h2fp = CHROME_H2
check(fp.value() == "1|TLSv1.3|||||", "value(): no field 10")
fp.stamp()
check(headers["X-CFM-TLS"] == "1|TLSv1.3||||||||" .. CHROME_F10, "stamp(): field 10 in the header")
reset()
vars.cfm_tls_tuple = BARE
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
    local function tuple(curves) vars.cfm_tls_tuple = "1|TLSv1.3|" .. ("x"):rep(1000) .. "|" .. curves .. "|||" end
    tuple("")
    vars.cfm_h2fp = CHROME_H2
    local base0 = #fp.value()                -- curves empty (a JA4 included)
    tuple(("y"):rep(2048 - extra - base0 + over))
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
      vars.cfm_tls_tuple = BARE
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
vars.cfm_tls_tuple = BARE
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
vars.cfm_tls_tuple = BARE
raise_on.cfm_tls_rtt = true
raise_on.cfm_tcpfp = true
check(fp.value(true) == "1|TLSv1.3|||||", "unknown variables (no patch): the seven-field tuple")
reset()
vars.cfm_tls_tuple = BARE
vars.cfm_tls_rtt = RTT
vars.cfm_tcpfp = TCP_RAW
vars.remote_addr = "203.0.113.7"
vars.realip_remote_addr = "172.70.1.1"
check(fp.value(true) == nil, "proxied: no fingerprint, no rtt, no tcpfp")
-- at the bound: when 11 and 12 do not fit together, 11 alone is kept;
-- neither cuts fields 1-7
do
  reset()
  local function tuple(curves) vars.cfm_tls_tuple = "1|TLSv1.3|" .. ("x"):rep(1000) .. "|" .. curves .. "|||" end
  tuple("")
  local base0 = #fp.value()
  local rtt_tail = 4 + #RTT                  -- "|||" .. "|" .. RTT
  tuple(("y"):rep(2048 - base0 - rtt_tail))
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
      vars.cfm_tls_tuple = BARE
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

-- $cfm_syn, sent as it is beside field 12's value (internal/tlsfp reads the
-- same file: both are one SYN)
do
  local here = (arg and arg[0] or ""):match("^(.*)/[^/]*$") or "."
  local f = assert(io.open(here .. "/fixtures/syn_layouts.txt"))
  local n = 0
  for line in f:lines() do
    local older, syn = line:match("^([^#\t][^\t]*)\t(.*)$")
    if older then
      reset()
      vars.cfm_tcpfp, vars.cfm_syn = older, syn
      check(fp.tcp_field() == (syn ~= "" and older:gsub("|", "/") or ""), "layouts, the older: " .. older)
      check(fp.syn_field() == syn, "layouts, CFM's: " .. syn)
      n = n + 1
    end
  end
  f:close()
  check(n >= 15, "layout lines read: " .. n)
  reset()
  check(fp.syn_field() == "", "no $cfm_syn (an older cfm-edge)")
  for _, bad in ipairs({ 'm/1/1/1/1/d"', "m,1", "a|b", "m 1", ("m"):rep(257), "" }) do
    vars.cfm_syn = bad
    check(fp.syn_field() == "", "not sent: " .. bad:sub(1, 20))
  end
end

-- every TLS reading is counted, with a tuple or without, never one behind a
-- trusted proxy, and whatever the count does the value stands
do
  local got = {}
  package.loaded["cfm_native"] = { tuple_count = function(var, has) got[#got + 1] = tostring(var == ngx.var) .. tostring(has) error("a fault") end }
  package.loaded["cfm_tlsfp"] = nil
  local f = require "cfm_tlsfp"
  reset()
  vars.ssl_protocol, vars.cfm_tls_tuple = "TLSv1.3", BARE
  check(f.value() == BARE and #got == 1 and got[1] == "truetrue", "counted: a tuple")
  vars.cfm_tls_tuple = nil
  check(f.value() == nil and #got == 2 and got[2] == "truefalse", "counted: TLS without one")
  vars.realip_remote_addr, vars.remote_addr = "172.70.1.1", "203.0.113.7"
  check(f.value() == nil and #got == 2, "behind a trusted proxy: not counted")
  reset()
  check(f.value() == nil and #got == 2, "plain HTTP: not counted")
end

if failures > 0 then
  print(failures .. " check(s) failed")
  os.exit(1)
end
print("all cfm_tlsfp checks passed")
