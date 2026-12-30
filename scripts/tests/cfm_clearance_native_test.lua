-- cfm_clearance.lua over cfm-edge's cfm_clear_check_v1 and cfm_clear_mint_v1: what it
-- hands them, what it makes of their answers, the counts, and a cfm-edge without them.
-- What they say of a token: cfm-edge's modules/cfm_clear (fixtures/clearance_tokens.txt
-- there, and the daemon's twin), its tests/t/cfm_clear.t and tests/cfm-conf.sh.
local store, logged = {}, {}
local dict = {
  get = function(_, k) return store[k] end,
  set = function(_, k, v) store[k] = v; return true end,
  add = function(_, k, v) if store[k] ~= nil then return false end store[k] = v; return true end,
  incr = function(_, k, n) if store[k] == nil then return nil, "not found" end store[k] = store[k] + n; return store[k] end,
}
local NOW = 1000
_G.ngx = {
  time = function() return NOW end, now = function() return NOW end,
  log = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end, ERR = 1, WARN = 2, INFO = 3,
  shared = { cfm_metrics = dict },
}
package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- the FFI: C holds the functions this "cfm-edge" has
local C, declared, asked, verdict, made = {}, "", nil, 0, "a-new-token"
package.loaded["ffi"] = {
  C = setmetatable({}, { __index = function(_, k) return C[k] or error("missing declaration for symbol '" .. k .. "'") end }),
  cdef = function(d) declared = declared .. d end,
  new = function() return {} end,
  string = function(buf, n) return buf.text:sub(1, n) end,
}
local cl = require("cfm_clearance")
local I, H, W, S = "203.0.113.7", "www.example.test", "web", "secret"

-- ── a cfm-edge without them ─────────────────────────────────────────────────
local ok, why = cl.validate("tok", I, H, W, S)
check(ok == false and why == "crypto_unavailable", "refused, and why: " .. tostring(why))
local t, err = cl.mint(I, H, W, S, 60)
check(t == nil and err == "crypto_unavailable", "none made: " .. tostring(err))
cl.validate("tok", I, H, W, S)
check(#logged == 1 and logged[1]:find("Upgrade cfm-edge", 1, true), "said once a worker: " .. #logged)
check(not logged[1]:find("tok", 1, true) or not logged[1]:find(I, 1, true), "no visitor in it")
local st = cl.native_stats()
check(st.available == false and st.since == 0, "and in the stats")

-- one of the two is not both
C.cfm_clear_check_v1 = function() return 0 end
cl._set_native(nil)
check(cl.validate("tok", I, H, W, S) == false, "a check without a mint is none")

-- ── what is handed over ─────────────────────────────────────────────────────
C.cfm_clear_check_v1 = function(...) asked = { ... } return verdict end
C.cfm_clear_mint_v1 = function(...)
  asked = { ... }
  if not made then return -1 end
  asked[10].text = made
  return #made
end
cl._set_native(nil)
ok, why = cl.validate("tok", I, H, W, S)
check(ok == true and why == "ok", "0 is good")
check(table.concat(asked, ",") == ("tok,3,%s,%d,%s,%d,web,3,secret,6,1000"):format(I, #I, H, #H), "check: " .. table.concat(asked, ","))
t = cl.mint(I, H, "panel:2083", S, 60.7)
check(t == "a-new-token", "the token: " .. tostring(t))
check(asked[1] == I and asked[2] == #I and asked[3] == H and asked[4] == #H and asked[5] == "panel:2083" and asked[6] == 10
  and asked[7] == S and asked[8] == 6 and asked[9] == 1060 and asked[11] == 4096, "mint: whole seconds, and the buffer's size")
check(declared:find("int64_t now", 1, true) and declared:find("size_t cap", 1, true), "declared")

-- ── the answers ─────────────────────────────────────────────────────────────
for n, w in pairs({ "missing", "missing_secret", "bad_sig", "expired", "ip_mismatch", "host_mismatch", "scope_mismatch" }) do
  verdict = n
  ok, why = cl.validate("tok", I, H, W, S)
  check(ok == false and why == w, n .. ": " .. tostring(why))
end
for _, n in ipairs({ -1, 8, 99 }) do
  verdict = n
  ok, why = cl.validate("tok", I, H, W, S)
  check(ok == false and why == "bad_sig", "an answer it does not know refuses: " .. n)
end
verdict = 0
asked = nil
for _, x in ipairs({ { nil, S, "missing" }, { "", S, "missing" }, { "tok", nil, "missing_secret" }, { "tok", "", "missing_secret" } }) do
  ok, why = cl.validate(x[1], I, H, W, x[2])
  check(ok == false and why == x[3], x[3] .. ": " .. tostring(why))
end
check(cl.mint(I, H, W, nil, 60) == nil and cl.mint(I, H, W, "", 60) == nil, "no token without a secret")
check(cl.mint(I, H, W, S, 0) == nil and cl.mint(I, H, W, S, nil) == nil and cl.mint(I, H, W, S, "x") == nil, "nor without a time")
check(asked == nil, "none of these reaches cfm-edge")
check(cl.validate("tok", nil, nil, nil, S) == true and asked[4] == 0 and asked[6] == 0 and asked[8] == 0, "nil fields are empty")

-- ── the counts ──────────────────────────────────────────────────────────────
for k in pairs(store) do store[k] = nil end
check(cl.validate("tok", I, H, W, S) and cl.validate("tok", I, H, "panel:2083", S), "two good ones")
verdict = 4
cl.validate("tok", I, H, W, S)
cl.validate("tok", I, H, "panel:2083", S)
cl.validate("", I, H, W, S)
cl.mint(I, H, W, S, 60)
cl.mint(I, H, "panel:2083", S, 60)
st = cl.native_stats()
check(st.available and st.since == 1000 and st.ok == 2 and st.panel_ok == 1 and st.expired == 2, "read")
check(st.made == 2 and st.panel_made == 1 and st.not_made == 0 and st.not_made_at == 0, "made")
made, NOW = nil, 1007
t, err = cl.mint(I, H, W, S, 60)
st = cl.native_stats()
check(t == nil and err == "not_made" and st.not_made == 1 and st.not_made_at == 1007 and st.made == 2, "not made")

-- the names the daemon reads (edgenative.go, Clearance)
local go = assert(io.open("internal/edgenative/edgenative.go")):read("*a"):match("type Clearance struct {(.-)\n}")
local count = 0
for k in go:gmatch('json:"([%w_]+)"') do
  count = count + 1
  check(st[k] ~= nil, "the daemon reads " .. k)
end
for _ in pairs(st) do count = count - 1 end
check(count == 0, "as many names on both sides")
ngx.shared = {}
verdict = 0
check(cl.validate("tok", I, H, W, S) == true and cl.native_stats() == nil, "without the dict: no counts, the same answer")

if fails > 0 then os.exit(1) end
print("cfm_clearance_native_test.lua: OK")
