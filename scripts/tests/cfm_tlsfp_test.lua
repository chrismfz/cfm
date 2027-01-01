-- Standalone test for cfm_tlsfp (the edge half of the TLS fingerprint
-- signal). Run with:
--   luajit scripts/tests/cfm_tlsfp_test.lua
--
-- What goes with a solved challenge is cfm-edge's $cfm_tls_stamp (its
-- modules/cfm_flow/tests/stamp.rs, tests/t/cfm_tls_stamp.t). stamp() is there for a
-- live configuration from before it: it hands that on, and never a client's own.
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
check(fp.value() == CHROME, "the edge's tuple")

-- 2. stamp(): cfm-edge's text in the place of a client's own; on an edge that
--    does not have the variable what value() says, and without TLS no header
for _, t in ipairs({ { CHROME .. "|a|b", CHROME .. "|a|b", CHROME }, { "raise", CHROME, CHROME }, { nil, CHROME, CHROME }, { "", nil, nil },
  { "raise", nil, "1|\r\nX: y|||||" } }) do
  reset()
  headers["X-CFM-TLS"] = "1|attacker|chosen|value|h2|HTTP/2.0|"
  vars.cfm_tls_tuple = t[3]
  if t[1] == "raise" then raise_on.cfm_tls_stamp = true else vars.cfm_tls_stamp = t[1] end
  check(pcall(fp.stamp) and headers["X-CFM-TLS"] == t[2], "stamp(): " .. tostring(t[1]))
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

-- 11. what the decision RPC sends of the connection ($cfm_tls_rtt, $cfm_syn):
--     only of the patches' shapes, and nothing on an edge without them
reset()
raise_on.cfm_tls_rtt, raise_on.cfm_syn = true, true
check(fp.rtt_field() == "" and fp.tcp_field() == "", "unknown variables: nothing")
-- the shared fixture (internal/tlsfp reads the same file)
do
  local here = (arg and arg[0] or ""):match("^(.*)/[^/]*$") or "."
  local f = assert(io.open(here .. "/fixtures/tls_rtt_tcpfp_field.txt"))
  local n = 0
  for line in f:lines() do
    if line ~= "" and line:sub(1, 1) ~= "#" then
      local kind, raw, want = line:match("^([^\t]*)\t([^\t]*)\t(.*)$")
      reset()
      if kind == "rtt" then vars.cfm_tls_rtt = raw else vars.cfm_syn = raw end
      local got = fp[kind .. "_field"]()
      check(got == want, "fixture " .. kind .. ": " .. raw .. " -> " .. tostring(got))
      n = n + 1
    end
  end
  f:close()
  check(n >= 20, "fixture lines read: " .. n)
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
