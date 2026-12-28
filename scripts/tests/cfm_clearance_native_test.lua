-- cfm_clearance.lua: the tokens CFM's Go, this Lua and cfm-edge's cfm_clear all
-- read (fixtures/clearance_tokens.txt), and the native twin's comparison: it
-- counts, and the Lua's answer is the one returned whatever the twin says.
local bit = require "bit"

-- SHA-256 (FIPS 180-4), for ngx.hmac_sha256
local band, bxor, bnot, ror, rsh, tobit = bit.band, bit.bxor, bit.bnot, bit.ror, bit.rshift, bit.tobit
local K, H0 = {}, {}
do
  local n, p = 0, 2
  local function frac(x) return tobit(math.floor((x % 1) * 2 ^ 32)) end
  while n < 64 do
    local prime = true
    for d = 2, math.floor(p ^ 0.5) do if p % d == 0 then prime = false; break end end
    if prime then
      n = n + 1
      K[n] = frac(p ^ (1 / 3))
      if n <= 8 then H0[n] = frac(p ^ 0.5) end
    end
    p = p + 1
  end
end
local function be(v) return string.char(rsh(v, 24), band(rsh(v, 16), 255), band(rsh(v, 8), 255), band(v, 255)) end
local function sha256(m)
  local len = #m
  m = m .. "\128" .. ("\0"):rep((55 - len) % 64) .. "\0\0\0\0" .. be(len * 8)
  local h = { unpack(H0) }
  for o = 1, #m, 64 do
    local w = {}
    for i = 1, 16 do
      local a, b, c, d = m:byte(o + i * 4 - 4, o + i * 4 - 1)
      w[i] = tobit(a * 2 ^ 24 + b * 65536 + c * 256 + d)
    end
    for i = 17, 64 do
      local x, y = w[i - 15], w[i - 2]
      w[i] = tobit(w[i - 16] + bxor(ror(x, 7), ror(x, 18), rsh(x, 3)) + w[i - 7] + bxor(ror(y, 17), ror(y, 19), rsh(y, 10)))
    end
    local a, b, c, d, e, f, g, i8 = unpack(h)
    for i = 1, 64 do
      local t1 = tobit(i8 + bxor(ror(e, 6), ror(e, 11), ror(e, 25)) + bxor(band(e, f), band(bnot(e), g)) + K[i] + w[i])
      local t2 = tobit(bxor(ror(a, 2), ror(a, 13), ror(a, 22)) + bxor(band(a, b), band(a, c), band(b, c)))
      i8, g, f, e, d, c, b, a = g, f, e, tobit(d + t1), c, b, a, tobit(t1 + t2)
    end
    for i, v in ipairs({ a, b, c, d, e, f, g, i8 }) do h[i] = tobit(h[i] + v) end
  end
  for i = 1, 8 do h[i] = be(h[i]) end
  return table.concat(h)
end
local function hex(s) return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) end
assert(hex(sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "the test's own SHA-256")
local function pad(k, x) return ((k .. ("\0"):rep(64 - #k)):gsub(".", function(c) return string.char(bxor(c:byte(), x)) end)) end
local function hmac(k, m)
  if #k > 64 then k = sha256(k) end
  return sha256(pad(k, 0x5c) .. sha256(pad(k, 0x36) .. m))
end

local A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local function decode_base64(s)
  s = s:gsub("=", "")
  if s:find("[^%w+/]") then return nil end
  local out, n, bits = {}, 0, 0
  for c in s:gmatch(".") do
    n, bits = (n * 64 + A:find(c, 1, true) - 1) % 65536, bits + 6
    if bits >= 8 then
      bits = bits - 8
      out[#out + 1] = string.char(math.floor(n / 2 ^ bits) % 256)
    end
  end
  return table.concat(out)
end
local function encode_base64(s)
  local out = {}
  for i = 1, #s, 3 do
    local a, b, c = s:byte(i, i + 2)
    local v = a * 65536 + (b or 0) * 256 + (c or 0)
    for j = 0, 3 do
      local d = math.floor(v / 64 ^ (3 - j)) % 64 + 1
      out[#out + 1] = (j == 2 and not b or j == 3 and not c) and "=" or A:sub(d, d)
    end
  end
  return table.concat(out)
end

-- one flat object, which is all a token is
local NULL = setmetatable({}, { __tostring = function() return "null" end })
local function json_decode(s)
  s = s:match("^%s*(%b{})%s*$")
  if not s then return nil end
  local o = {}
  for k, v in s:gmatch('"(%w+)"%s*:%s*("?[^",}]*"?)') do
    local str = v:match('^"(.*)"$')
    if str then
      o[k] = str:gsub("\\u00(%x%x)", function(h) return string.char(tonumber(h, 16)) end):gsub("\\/", "/")
    else
      o[k] = v == "null" and NULL or tonumber(v)
    end
  end
  return o
end
package.loaded["cjson.safe"] = {
  decode = json_decode,
  encode = function(o)
    return ('{"v":"%s","exp":%d,"ip":"%s","host":"%s","scope":"%s","nonce":"%s","hmac":"%s"}'):format(
      o.v, o.exp, o.ip, o.host, o.scope, o.nonce, o.hmac)
  end,
}

local store, logged = {}, {}
local dict = {
  get = function(_, k) return store[k] end,
  set = function(_, k, v) store[k] = v; return true end,
  add = function(_, k, v) if store[k] ~= nil then return false end store[k] = v; return true end,
  incr = function(_, k, n) if store[k] == nil then return nil, "not found" end store[k] = store[k] + n; return store[k] end,
}
local NOW = 1000
_G.ngx = {
  time = function() return NOW end, now = function() return NOW end, worker = { pid = function() return 1 end },
  log = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end, ERR = 1, WARN = 2, INFO = 3,
  hmac_sha256 = hmac, decode_base64 = decode_base64, encode_base64 = encode_base64,
  shared = { cfm_metrics = dict },
}
package.path = "configs/lua/?.lua;" .. package.path
local cl = require("cfm_clearance")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- no twin in this process: as on an older cfm-edge
check(cl.native_stats() == nil, "without the twin there are no counts")

-- the shared tokens. The twin here says what the fixture says.
local want
cl._set_native({ check = function() return want end })
local n, compared = 0, 0
for l in io.lines("scripts/tests/fixtures/clearance_tokens.txt") do
  if l:sub(1, 1) ~= "#" then
    local f = {}
    for x in l:gmatch("[^\t]+") do f[#f + 1] = x == "-" and "" or x end
    NOW, want = tonumber(f[3]), f[1]
    local ok, why = cl.validate(f[8], f[4], f[5], f[6], f[7])
    check(ok == (f[1] == "ok") and why == f[1], f[2] .. ": " .. tostring(why) .. ", want " .. f[1])
    n = n + 1
    if f[1] ~= "missing" then compared = compared + 1 end
  end
end
check(n >= 35, n .. " tokens")
local st = cl.native_stats()
check(st.same == compared and st.differ == 0 and st.reason == 0, "all alike: " .. st.same .. " of " .. compared)

-- the Lua's answer stands
local I, H, S = "203.0.113.7", "www.example.tests", "secret"
NOW = 1000
cl._set_native(false)
local tok = assert(cl.mint(I, H, "web", S, 60))
check(cl.native_stats() == nil, "off")
local function with(verdict) cl._set_native({ check = function() return verdict end, mint = function() return nil end }) end
with("bad_sig")
check(cl.validate(tok, I, H, "web", S) == true, "valid, whatever the twin says")
with("ok")
check(cl.validate(tok, "203.0.113.8", H, "web", S) == false, "refused, whatever the twin says")
st = cl.native_stats()
check(st.differ == 2 and st.differ_at == 1000, "two differ: " .. st.differ)
local raw = decode_base64((tok:gsub("-", "+"):gsub("_", "/")))
with("bad_sig")
for _, change in ipairs({ function(s) return (s:gsub('^{', '{ ')) end, function(s) return (s:gsub('}$', ',"x":"y"}')) end,
  function(s) return (s:gsub('"scope":"web"', '"scope":"\\u0077eb"')) end }) do
  local t = encode_base64(change(raw)):gsub("=", ""):gsub("%+", "-"):gsub("/", "_")
  check(t ~= tok and cl.validate(t, I, H, "web", S) == true, "the Lua takes its own token rewritten")
end
assert(#tok % 4 ~= 0, "a token that padding can be added to")
for _, t in ipairs({ tok .. ("="):rep(-#tok % 4),
  encode_base64((raw:gsub('"exp":', '"exp":0'))):gsub("=", ""):gsub("%+", "-"):gsub("/", "_"),
  encode_base64((raw:gsub('}$', ',"more":"' .. ("y"):rep(5000) .. '"}'))):gsub("=", ""):gsub("%+", "-"):gsub("/", "_"),
  (encode_base64((raw:gsub('^{', '{"v":"1",'))):gsub("=", ""):gsub("%+", "-"):gsub("/", "_")) }) do
  local before = cl.native_stats()
  check(cl.validate(t, I, H, "web", S) == true, "the Lua takes it: " .. t:sub(-12))
  check(cl.native_stats().odd == before.odd + 1 and cl.native_stats().differ == before.differ, "written another way: " .. t:sub(-12))
end
-- values of another type: refused, and nothing raised (a raise is an error line per request)
for _, change in ipairs({ { '"host":"[^"]*"', '"host":7' }, { '"nonce":"[^"]*"', '"nonce":7' }, { '"scope":"web"', '"scope":7' },
  { '"ip":"[^"]*"', '"ip":7' }, { '"hmac":"[^"]*"', '"hmac":7' }, { '"host":"[^"]*"', '"host":null' }, { '"nonce":"[^"]*"', '"nonce":null' }, { '"exp":%d+', '"exp":null' }, { '"host":"[^"]*",', "" }, { '"nonce":"[^"]*",', "" } }) do
  local t = encode_base64((raw:gsub(change[1], change[2]))):gsub("=", ""):gsub("%+", "-"):gsub("/", "_")
  cl._set_native(false)
  local fine, took = pcall(cl.validate, t, I, H, "web", S)
  check(fine and took == false, change[1] .. " as " .. change[2] .. ": " .. tostring(took))
end
cl._set_native({ check = function() return "bad_sig" end })
st = cl.native_stats()
local long = ("h"):rep(3300)
cl._set_native(false)
local lt = assert(cl.mint(I, long, "web", S, 60))
cl._set_native({ check = function() return "bad_sig" end })
check(cl.validate(lt, I, long, "web", S) == true, "longer than any token of ours")
st = cl.native_stats()
check(st.odd == 8 and st.differ == 2, "which is no difference: " .. st.odd .. " " .. st.differ)
check(#logged == 1 and logged[1]:find("Lua ok, native bad_sig", 1, true), "one line a minute: " .. tostring(logged[1]))
check(not (logged[1] or ""):find(tok, 1, true) and not (logged[1] or ""):find(I, 1, true), "no token and no address in it")
with("expired")
local _, why = cl.validate(tok, "203.0.113.8", H, "web", S)
check(why == "ip_mismatch" and cl.native_stats().reason == 1 and cl.native_stats().differ == 2, "another reason is no difference")
cl._set_native({ check = function() error("x") end, mint = function() error("x") end })
check(cl.validate(tok, I, H, "web", S) == true and cl.mint(I, H, "web", S, 60) ~= nil, "a twin that raises costs nothing")
st = cl.native_stats()
check(st.error == 2 and st.error_at == 1000, "and is counted: " .. st.error)

-- new tokens
with("ok")
check(cl.mint(I, H, "web", S, 60) ~= nil and cl.native_stats().mint_bad == 1, "the twin made none")
cl._set_native({ check = function() return "ok" end, mint = function() return tok end })
check(cl.mint(I, H, "web", S, 60) ~= nil and cl.native_stats().mint == 1, "each took the other's")
do
  local before = cl.native_stats()
  cl._set_native(false)
  local pt = assert(cl.mint(I, H, "panel:2083", S, 60))
  cl._set_native({ check = function() return "ok" end, mint = function() return pt end })
  check(cl.validate(pt, I, H, "panel:2083", S) and cl.mint(I, H, "panel:2083", S, 60), "a panel token")
  check(cl.validate(tok, I, H, "web", S), "a site's")
  local now = cl.native_stats()
  check(now.same == before.same + 2 and now.panel_same == before.panel_same + 1, "the panel ports' share of same")
  check(now.mint == before.mint + 1 and now.panel_mint == before.panel_mint + 1, "and of mint")
end
cl._set_native({ check = function() return "ok" end, mint = function() return "x" end })
check(cl.mint(I, H, "web", S, 60) ~= nil and cl.native_stats().mint_bad == 2, "the Lua refuses the twin's")
cl._set_native({ check = function() return "bad_sig" end, mint = function() return "x" end })
check(cl.mint(I, H, "web", S, 60) ~= nil and cl.native_stats().mint_bad == 3, "refused by both as no token of ours: a fault")
local odd = cl.native_stats().odd
cl._set_native(false)
local lua_only = assert(cl.mint(I, "[a:1]", "web", S, 60))
cl._set_native({ check = function() return "host_mismatch" end, mint = function() return lua_only end })
check(cl.mint(I, "[a:1]", "web", S, 60) ~= nil and cl.native_stats().odd == odd + 1 and cl.native_stats().mint_bad == 3, "a host with two forms")
cl._set_native(false)
local half = assert(cl.mint(I, H, "web", S, 1.5))
check(json_decode(decode_base64((half:gsub("-", "+"):gsub("_", "/")))).exp == 1001, "whole seconds")
check(cl.mint(I, "a|b", "web", S, 60) == nil, "no field with a bar")
cl._set_native({ check = function() error("never asked") end, mint = function() error("never asked") end })
check(cl.mint(I, H, "web", "", 60) == nil and cl.validate("", I, H, "web", S) == false, "nothing to compare")
check(cl.native_stats().mint_bad == 3, "and nothing counted")

-- ── who decides ([webdetector] EDGE_CLEARANCE_NATIVE) ──────────────────────
local on
package.loaded["cfm_bridge_cfg"] = { get = function() return { clearance_native = on } end }
local lua_says_no = tok:sub(1, -3)
for _, c in ipairs({
  -- on, the native side, the Lua's own answer is of: token; passes?, why
  { nil,    "bad_sig", tok, true,  "ok" },
  { false,  "bad_sig", tok, true,  "ok" },
  { "1",    "bad_sig", tok, true,  "ok" },
  { true,   "bad_sig", tok, false, "bad_sig" },
  { true,   "expired", tok, false, "expired" },
  { true,   "ok",      tok, true,  "ok" },
  { true,   "ok",      lua_says_no, false, "bad_sig" },
  { true,   "unknown", tok, true,  "ok" },
  { true,   "unknown", lua_says_no, false, "bad_sig" },
}) do
  on = c[1]
  cl._set_native({ check = function() return c[2] end })
  local ok, why = cl.validate(c[3], I, H, "web", S)
  check(ok == c[4] and why == c[5], ("on=%s native=%s: %s %s"):format(tostring(c[1]), c[2], tostring(ok), tostring(why)))
end
on = true
cl._set_native({ check = function() error("x") end, mint = function() error("x") end })
check(cl.validate(tok, I, H, "web", S) == true, "a native side that fails: the Lua's answer")
check(cl.validate(lua_says_no, I, H, "web", S) == false, "and its refusal")
check(cl.mint(I, H, "web", S, 60) ~= nil, "and its token")
cl._set_native(false)
check(cl.validate(tok, I, H, "web", S) == true and cl.mint(I, H, "web", S, 60) ~= nil, "an older cfm-edge: the Lua")
local other = assert(cl.mint(I, H, "web", S, 90))
local twin = { check = function() return "ok" end, mint = function() return other end }
cl._set_native(twin)
check(cl.native_stats().decides == "native", "it says who decides")
check(cl.mint(I, H, "web", S, 60) == other, "the native token")
twin.mint = function() return "x" end
local got = cl.mint(I, H, "web", S, 60)
check(got ~= "x" and got ~= nil, "not one the Lua refuses")
twin.mint = function() return nil end
check(cl.mint(I, H, "web", S, 60) ~= nil, "none made: the Lua's")
on = false
twin.mint = function() return other end
check(cl.mint(I, H, "web", S, 60) ~= other and cl.native_stats().decides == "lua", "off: the Lua's own")
package.loaded["cfm_bridge_cfg"] = { get = function() error("x") end }
check(cl.mint(I, H, "web", S, 60) ~= other, "no config: the Lua's own")

-- a Lua without any HMAC refuses everyone: the native side answers alone where it
-- decides, and what the Lua could not read is no difference
do
  local hmac_now, loaded = ngx.hmac_sha256, package.loaded["cfm_clearance"]
  ngx.hmac_sha256, package.loaded["cfm_clearance"] = nil, nil
  package.loaded["cfm_bridge_cfg"] = { get = function() return { clearance_native = on } end }
  local bare = require("cfm_clearance")
  local answer = "ok"
  local made = {}
  bare._set_native({ check = function() return answer end, mint = function(_, _, _, _, exp) made[#made + 1] = exp; return other end })
  local before = bare.native_stats()
  on = false
  local ok, why = bare.validate(tok, I, H, "web", S)
  check(ok == false and why == "crypto_unavailable", "off: refused, and why: " .. tostring(why))
  local t, err = bare.mint(I, H, "web", S, 60)
  check(t == nil and err == "crypto_unavailable" and #made == 0, "off: no token: " .. tostring(err))
  on = true
  check(bare.validate(tok, I, H, "web", S) == true, "on: the native side takes it")
  answer = "bad_sig"
  ok, why = bare.validate(tok, I, H, "web", S)
  check(ok == false and why == "bad_sig", "on: and refuses it")
  check(bare.mint(I, H, "web", S, 60) == other and made[1] == NOW + 60, "on: and makes one")
  check(bare.mint(I, H, "web", "", 60) == nil, "never without a secret")
  local after = bare.native_stats()
  check(after.differ == before.differ and after.same == before.same and after.error == before.error, "nothing compared")
  ngx.hmac_sha256, package.loaded["cfm_clearance"] = hmac_now, loaded
end
do
  local before = cl.native_stats().error
  cl._set_native({ check = function() return "unknown" end })
  check(cl.validate(tok, I, H, "web", S) == true and cl.native_stats().error == before + 1, "an answer that is none is counted")
end
cl._set_native({ check = function() error("never asked") end, mint = function() error("never asked") end })

-- the names the daemon reads (edgenative.go, Clearance)
local go = assert(io.open("internal/edgenative/edgenative.go")):read("*a"):match("type Clearance struct {(.-)\n}")
local names, count = cl.native_stats(), 0
for k in go:gmatch('json:"([%w_]+)"') do
  count = count + 1
  check(names[k] ~= nil, "the daemon reads " .. k)
end
for _ in pairs(names) do count = count - 1 end
check(count == 0, "as many names on both sides")

if fails > 0 then os.exit(1) end
print("cfm_clearance_native_test.lua: OK")
