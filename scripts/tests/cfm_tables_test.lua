-- cfm_tables.lua: cfm-edge's answers from the edge tables, compared with the Lua's own (shadow).
-- Run from the repo root: luajit scripts/tests/cfm_tables_test.lua
package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function check(cond, msg)
  if not cond then fails = fails + 1; io.stderr:write("FAIL: " .. msg .. "\n") end
end

local now, logs, data = 1000, {}, {}
local dict = {}
function dict:get(k) local e = data[k]; if e and (not e.t or e.t > now) then return e.v end return nil end
function dict:set(k, v, t) data[k] = { v = v, t = t and t > 0 and now + t or nil }; return true end
function dict:add(k, v, t) if self:get(k) ~= nil then return nil, "exists" end return self:set(k, v, t) end
function dict:incr(k, n) local v = self:get(k); if v == nil then return nil, "not found" end data[k].v = v + n; return v + n end
ngx = { shared = { cfm_metrics = dict }, WARN = "warn", time = function() return now end,
  log = function(_, ...) local t = { ... }; for i = 1, #t do t[i] = tostring(t[i]) end logs[#logs + 1] = table.concat(t) end }

-- what the native status says, and what the functions answer
local status, why, asked = { tables = { state = "on" } }, nil, 0
package.loaded.cfm_native = { status = function() asked = asked + 1; return status, why end }
local T = require "cfm_tables"
local say = { ban = 0, revoked = 0, lockdown = 0, deny = 0 }
local got
local C = {
  cfm_tables_ban_v1 = function(ip, n, t) got = { ip, n, t }; return say.ban end,
  cfm_tables_revoked_v1 = function() return say.revoked end,
  cfm_tables_lockdown_v1 = function() return say.lockdown end,
  cfm_tables_deny_v1 = function(ip, n, cc, ccn, asn, t) got = { ip, n, cc, ccn, asn, t }; return say.deny end,
}
local function n(kind, what) return T.stats()[kind][what] end

-- off, or an older cfm-edge: nothing is asked, nothing counted, and the status is read once
for _, st in ipairs({ { tables = { state = "off" } }, {} }) do
  T._reset(nil); status, asked = st, 0
  for _ = 1, 5 do T.seen("ban", "192.0.2.1", false) end
  check(T.stats() == nil and asked == 1 and next(data) == nil, "off: quiet, asked " .. asked)
end
-- a worker that has nothing to report yet is asked again
T._reset(nil); status, why, asked = nil, "nothing to report yet", 0
T.seen("ban", "192.0.2.1", false); T.seen("ban", "192.0.2.1", false)
check(asked == 2, "not ready: asked again")
-- on, but this binary has no such function (plain luajit): no answer, no error
T._reset(nil); status, why = { tables = { state = "on" } }, nil
T.seen("ban", "192.0.2.1", false)
check(T.stats() == nil, "no functions: nothing")

T._reset(C)
say.ban = 2; T.seen("ban", "192.0.2.1", "enforce")
check(got[1] == "192.0.2.1" and got[2] == 9 and got[3] == now, "the address, its length and the time")
say.ban = 10; T.seen("ban", "2001:db8::1", "enforce") -- by its /64
say.ban = 1; T.seen("ban", "192.0.2.1", "log")
say.ban = 9; T.seen("ban", "2001:db8::1", "log")
check(n("ban", "yes") == 4 and n("ban", "once") == 0, "both have it, in both modes")
say.ban = 0
for _ = 1, T._BATCH - 1 do T.seen("ban", "192.0.2.2", false) end
check(n("ban", "neither") == 0, "neither: not written yet")
T.seen("ban", "192.0.2.2", false)
check(n("ban", "neither") == T._BATCH, "neither: written by the batch")
say.ban = -1; T.seen("ban", "192.0.2.2", false)
say.deny = 4; T.seen("deny", "192.0.2.2", false)
check(n("ban", "none") == 1 and n("deny", "unsure") == 1, "not reported and unsure are no difference")

-- a difference counts only when it lasts
say.ban = 2; T.seen("ban", "192.0.2.3", false)
now = now + T._HOLD - 1; T.seen("ban", "192.0.2.3", false)
check(n("ban", "once") == 1 and n("ban", "differ") == 0 and #logs == 0, "a short one is once")
now = now + 1; T.seen("ban", "192.0.2.3", false)
check(n("ban", "differ") == 1 and T.stats().differ_at == now and #logs == 1, "a lasting one counts, and is logged")
check(logs[1]:find("kind=native_tables differs list=ban of=192.0.2.3 lua=no native=enforce", 1, true), "the line: " .. logs[1])
T.seen("ban", "192.0.2.3", false)
check(n("ban", "differ") == 2 and #logs == 1, "one line in 30 s")
now = now + 61; T.seen("ban", "192.0.2.3", false)
check(n("ban", "once") == 2 and n("ban", "differ") == 2, "a minute later it is a new one")
say.ban = 1; T.seen("ban", "192.0.2.4", "enforce")
check(n("ban", "once") == 3, "another mode is a difference")

-- two short ones are not a lasting one: they agreed in between, or differed the other way
local d0, o0 = n("ban", "differ"), n("ban", "once")
say.ban = 2; T.seen("ban", "192.0.2.7", false)
now = now + 5; T.seen("ban", "192.0.2.7", "enforce")
now = now + 20; say.ban = 0; T.seen("ban", "192.0.2.7", "enforce")
check(n("ban", "differ") == d0 and n("ban", "once") == o0 + 2, "agreed in between")
now = now + 20; say.ban = 2; T.seen("ban", "192.0.2.7", false)
check(n("ban", "differ") == d0 and n("ban", "once") == o0 + 3, "the other way round")
now = now + 20; T.seen("ban", "192.0.2.7", false)
check(n("ban", "differ") == d0 + 1, "and then it lasts")
-- what is pending is bounded
for i = 1, 2000 do T.seen("ban", "198.51.100." .. i, false) end
now = now + 20; T.seen("ban", "198.51.100.2000", false); T.seen("ban", "198.51.100.1", false)
check(n("ban", "differ") == d0 + 2, "the last ones are remembered, the first forgotten")

-- the deny's own arguments
say.deny = 2
T.seen("deny", "192.0.2.5", "enforce", "GR", function(ip) return ip == "192.0.2.5" and "6799" or nil end)
check(got[3] == "GR" and got[4] == 2 and got[5] == 6799, "country and ASN, the ASN from a function")
T.seen("deny", "192.0.2.5", "enforce", nil, nil)
check(got[3] == "" and got[4] == 0 and got[5] == -1, "both unknown")
check(n("deny", "yes") == 2, "denies counted")
say.lockdown, say.revoked = 2, 0
T.seen("lockdown", "example.com", "enforce"); T.seen("revoked", "192.0.2.6", "enforce")
check(n("lockdown", "yes") == 1 and n("revoked", "once") == 1, "the other two lists")

-- ── the fingerprints and the user agents, with the FFI of this luajit ────────
local ffi = require "ffi"
local fpv, fpid, uav, uaname = 0, "0a0b0c0d", 0, "badbot"
C.cfm_tables_fp_v1 = function(_, _, _, id) ffi.copy(id, fpid and fpid or ("\0"):rep(8), 8); return fpv end
C.cfm_tables_ua_v1 = function(_, _, _, out, _, len) ffi.copy(out, uaname, #uaname); len[0] = #uaname; return uav end
ngx.var = {}
T._reset(C, ffi)
data = {}
check(T.fp("t") == nil and T.ua("x") == nil, "shadow: the Lua is asked")
for _ = 1, T._BATCH do T.fp_seen("t", "", "0a0b0c0d") end
check(n("fp", "neither") == T._BATCH, "the same id, no policy")
T.fp_seen("t", "", nil); T.fp_seen("t", "", "")
check(n("fp", "once") == 0, "a Lua without an answer is not compared")
fpv = 3; T.fp_seen("t", "deny", "0a0b0c0d")
check(n("fp", "yes") == 1, "both deny")
T.fp_seen("t", "", "0a0b0c0d"); now = now + T._HOLD_FP - 1; T.fp_seen("t", "", "0a0b0c0d")
check(n("fp", "once") == 1 and n("fp", "differ") == 0, "the Lua keeps an answer for 30 s")
now = now + 1; T.fp_seen("t", "", "0a0b0c0d")
check(n("fp", "differ") == 1, "and past it, it differs")
fpv, fpid = 0, "ffffffff"; T.fp_seen("t", "", "0a0b0c0e"); now = now + T._HOLD_FP; T.fp_seen("t", "", "0a0b0c0e")
check(n("fp", "differ") == 2, "another id is a difference though neither has a policy")
fpv = -1; T.fp_seen("t", "", "0a0b0c0d")
check(n("fp", "none") == 1, "not reported")
T.ua_seen("BadBot/1", nil); uav = 2; T.ua_seen("BadBot/1", "block"); T.ua_seen("BadBot/1", nil)
check(n("ua", "yes") == 1 and n("ua", "once") == 1, "user agents")

-- ── cfm-edge decides ─────────────────────────────────────────────────────────
T._reset(C, ffi); ngx.var = { cfm_tables_native = "on" }; data = {}
C.cfm_tables_ban_v1 = function() return say.ban end
C.cfm_tables_deny_v1 = function() return say.deny end
check(T.stats().by == "native", "who decides")
for v, want in pairs({ [0] = false, [1] = "log", [2] = "enforce", [9] = "log", [10] = "enforce" }) do
  say.ban = v
  local a, wide = T.seen("ban", "2001:db8::1", false)
  check(a == want and wide == (v >= 8), "native answer " .. v)
end
say.ban, say.deny = -1, 4
check(T.seen("ban", "192.0.2.1", "enforce") == nil and T.seen("deny", "192.0.2.1", nil) == nil, "without one, the Lua's")
say.ban = 2
local y, o = n("ban", "yes"), n("ban", "once")
check(T.seen("ban", "192.0.2.1", nil) == "enforce" and n("ban", "yes") == y and n("ban", "once") == o, "nothing to compare with")
fpv, fpid = 3, "0a0b0c0d"
local act, id = T.fp("t")
check(act == "deny" and id == "0a0b0c0d", "a policy")
fpv = 0; act, id = T.fp("t"); check(act == "" and id == "0a0b0c0d", "none")
fpid = nil; act, id = T.fp("t"); check(act == "" and id == nil, "no such tuple")
fpv = -1; check(T.fp("t") == nil, "not reported: the Lua's")
uav = 1; local u = T.ua("x"); check(u.action == "throttle" and u.ua == "badbot", "a throttle")
uav = 0; check(T.ua("x") == false, "no rule")
uav = -1; check(T.ua("x") == nil, "not reported: the Lua's")

-- each module takes it: the Lua's own list says the other thing
do
  local answer, wide
  package.loaded.cfm_tables = { seen = function() return answer, wide end }
  local bans = { ["eb:cur"] = "a|e:1", ["eb:mode"] = "enforce", ["eb|a|192.0.2.1"] = "e:1" }
  local bd = { get = function(_, k) return bans[k] end, incr = function(_, k) bans[k] = (bans[k] or 0) + 1; return bans[k] end,
    add = function(_, k, v) if bans[k] then return nil, "exists" end bans[k] = v; return true end, set = function(_, k, v) bans[k] = v; return true end,
    delete = function(_, k) bans[k] = nil end }
  ngx.shared.cfm_edgeban = bd
  ngx.now = function() return now end
  ngx.var = { remote_addr = "192.0.2.1", realip_remote_addr = "198.51.100.1" }
  package.loaded.cfm_edgeban = nil
  local eb = require "cfm_edgeban"
  check(eb.verdict("192.0.2.1") == "block", "the Lua's ban")
  answer = false; check(eb.verdict("192.0.2.1") == nil, "cfm-edge: unbanned")
  answer = "log"; check(eb.verdict("192.0.2.9") == "log", "cfm-edge: only logged")
  logs = {}; answer, wide = "enforce", true
  check(eb.verdict("2001:db8:1:2::9") == "block", "cfm-edge: banned")
  check(#logs == 1 and logs[1]:find("ip=2001:db8:1:2::9 ban=2001:db8:1:2::/64", 1, true), "by its /64: " .. tostring(logs[1]))
  ngx.var.realip_remote_addr = "192.0.2.1"
  check(eb.verdict("192.0.2.1") == nil, "a direct client is not asked about")

  answer, wide = false, nil
  local cl = dofile("configs/lua/cfm_clearance.lua")
  bans["clrrv|192.0.2.1"] = 1
  check(cl.revoked(bd, "192.0.2.1") == false, "clearance: cfm-edge says it is good")
  answer = "enforce"; check(cl.revoked(bd, "192.0.2.2") == true, "clearance: taken back")
  cl.revoke_over(bd, "192.0.2.2"); check(cl.revoked(bd, "192.0.2.2") == false, "the client solved: at once")
  answer = nil; check(cl.revoked(bd, "192.0.2.1") == true, "no answer: the Lua's")

  local asked = 0
  package.loaded.cfm_tables = { fp = function() return answer, "id" end, fp_seen = function() asked = asked + 1 end,
    ua = function() return answer end, ua_seen = function() asked = asked + 10 end }
  package.loaded.cfm_fppolicy = nil
  package.loaded["cjson.safe"] = package.loaded["cjson.safe"] or { decode = function() end }
  local fp = require "cfm_fppolicy"
  ngx.md5, ngx.escape_uri = tostring, tostring
  local rpcs = 0
  local deps = { raw = "1|TLSv1.3|a|b|h2", rpc = function() rpcs = rpcs + 1; return nil end }
  answer = "deny"; check(fp.lookup(deps) == "deny" and rpcs == 0 and asked == 0, "a policy without a question")
  answer = nil; check(fp.lookup(deps) == "" and rpcs == 1 and asked == 1, "no answer: asked, and compared")
end

-- never raises
ngx.var, package.loaded.cfm_tables = {}, T; T._reset(C, ffi)
C.cfm_tables_ban_v1 = function() error("x") end
check(pcall(T.seen, "ban", "192.0.2.1", false), "a raise stays inside")
T.seen("ban", nil, false); T.seen("ban", "", false)

if fails > 0 then os.exit(1) end
print("cfm_tables_test: OK")
