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

-- never raises
C.cfm_tables_ban_v1 = function() error("x") end
check(pcall(T.seen, "ban", "192.0.2.1", false), "a raise stays inside")
T.seen("ban", nil, false); T.seen("ban", "", false)

if fails > 0 then os.exit(1) end
print("cfm_tables_test: OK")
