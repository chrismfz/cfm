-- cfm_tables.lua: the daemon's lists as cfm-edge answers them, what each answer
-- becomes, fail-open and the counts; cfm_edgeban.lua and cfm.lua on top of it.
-- (What cfm-edge answers is cfm-edge's own: modules/cfm_tables, tests/t.)
package.path = "configs/lua/?.lua;" .. package.path
local ffi = require "ffi"

local fails = 0
local function check(ok, msg)
  if not ok then
    fails = fails + 1
    io.stderr:write("FAIL: " .. msg .. "\n")
  end
end

local now, logs = 1800000000, {}
local function new_dict()
  local v, e = {}, {}
  local d = { v = v }
  local function live(k)
    if e[k] and e[k] <= now then v[k], e[k] = nil, nil end
    return v[k]
  end
  function d:get(k) return live(k) end
  function d:set(k, x, ttl) v[k], e[k] = x, ttl and ttl > 0 and now + ttl or nil; return true end
  function d:add(k, x, ttl) if live(k) ~= nil then return nil, "exists" end return self:set(k, x, ttl) end
  function d:incr(k, n) if live(k) == nil then return nil, "not found" end v[k] = v[k] + n; return v[k] end
  function d:delete(k) v[k], e[k] = nil, nil end
  return d
end
local exited
_G.ngx = { shared = { cfm_metrics = new_dict() }, WARN = 5, var = {}, header = {},
  time = function() return now end, now = function() return now end,
  exit = function(c) exited = c end,
  log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end }

local T = require "cfm_tables"

-- without the functions (this luajit has none): nothing is on any list
check(T.ban("192.0.2.1") == false and T.lockdown("a.gr") == false and T.deny("192.0.2.1", "GR", "1") == nil
  and T.revoked(nil, "192.0.2.1") == false and T.fp("1|TLSv1.3|a|b|h2") == "" and T.ua("curl/8") == nil, "an older cfm-edge: fail open")
check(T.stats().native == false, "and it says so")

local ans, args = {}, {}
local function f(name)
  return function(...) args[name] = { ... }; if ans[name] == "raise" then error("boom") end return ans[name] end
end
local C = {
  cfm_tables_ban_v1 = f("ban"), cfm_tables_revoked_v1 = f("revoked"), cfm_tables_lockdown_v1 = f("lockdown"), cfm_tables_deny_v1 = f("deny"),
  cfm_tables_fp_v1 = function(_, _, _, id) ffi.copy(id, ans.id or ("\0"):rep(8), 8); return ans.fp end,
  cfm_tables_ua_v1 = function(_, _, _, out, cap, len) check(cap == 1024, "cap"); ffi.copy(out, "badbot", 6); len[0] = 6; return ans.ua end,
  cfm_tables_addr_v1 = f("addr"), cfm_throttle_v1 = f("throttle"),
  cfm_tables_client_v1 = function(_, _, count, out) args.count = count; ffi.copy(out, "2001:db8::/64", 13); return ans.client end,
}
T._reset(C, ffi)
local function n(kind, what) return T.stats()[kind][what] end

-- ban: 0 no, 1 log, 2 enforce, +8 by the /64, -1 no such list
for v, w in pairs({ [0] = { false, false }, [1] = { "log", false }, [2] = { "enforce", false }, [9] = { "log", true }, [10] = { "enforce", true }, [-1] = { false }, [3] = { false }, raise = { false } }) do
  ans.ban = v
  local word, wide = T.ban("2001:db8::1")
  check(word == w[1] and wide == w[2], "ban " .. tostring(v) .. ": " .. tostring(word) .. " " .. tostring(wide))
end
check(n("ban", "yes") == 4 and n("ban", "none") == 1, "counted, a missing list once a second")
now = now + 1; ans.ban = -1; T.ban("192.0.2.1"); check(n("ban", "none") == 2, "and again in the next")
check(T.stats().none_at == now, "when a list was missing")
check(T.ban(nil) == false and T.ban("") == false, "no address")

ans.lockdown = 2
check(T.lockdown("Shop.GR.") == true and args.lockdown[1] == "shop.gr", "the host as the daemon lists it: " .. tostring(args.lockdown[1]))
ans.lockdown = 0; check(T.lockdown("shop.gr") == false, "not locked")
ans.lockdown = -1; check(T.lockdown("shop.gr") == false and T.lockdown(nil) == false, "not known: not locked")

-- addr: 1 alone, 2 that list is not reported, 4 a proxy, 8 that one is not
for v, w in pairs({ [0] = "false false", [1] = "true false", [2] = "nil false", [3] = "true false", [4] = "false true", [8] = "false nil", [10] = "nil nil", [11] = "true nil", raise = "nil nil" }) do
  ans.addr = v
  local a, p = T.addr("192.0.2.1")
  check(tostring(a) .. " " .. tostring(p) == w, "addr " .. tostring(v) .. ": " .. tostring(a) .. " " .. tostring(p))
end
ans.client = 13; check(T.client("2001:db8::7", true) == "2001:db8::/64" and args.count == 1, "a client's key")
ans.client = 0; check(T.client("192.0.2.1") == "192.0.2.1" and args.count == 0 and T.client(nil) == nil, "else the address")
ans.client = -1; check(T.client("2001:db8::7", true) == nil, "not reported")
check(T.count_key("2001:db8::7") == "2001:db8::7", "nothing is known: the address")
C.cfm_tables_client_v1 = function(_, _, count, out) if count == 1 then return -1 end ffi.copy(out, "2001:db8::/64", 13) return 13 end
check(T.count_key("2001:db8::7") == "2001:db8::/64", "not which are left alone: its /64")
ans.throttle = 0; check(T.throttle("r", "", 5, 10) == false and args.throttle[5] == 5 and args.throttle[6] == 10000, "within its budget")
ans.throttle = 7; check(T.throttle("r", "x", 5, 10) == 7 and n("throttle", "yes") == 1, "the wait")
ans.throttle = -1; check(T.throttle("r", "x", 5, 10) == nil and n("throttle", "none") == 1, "not counted")
ans.throttle = "raise"; check(T.throttle("r", "x", 5, 10) == nil, "nor when it fails")

-- deny: only a sure "enforce" refuses
for v, want in pairs({ [0] = false, [1] = false, [2] = true, [4] = false, [-1] = false, raise = false }) do
  ans.deny = v
  check(T.deny("192.0.2.1", "GR", "64500") == (want or nil), "deny " .. tostring(v))
end
check(n("deny", "unsure") == 1, "one it could not tell")
ans.deny = 0
T.deny("192.0.2.1", nil, function(ip) check(ip == "192.0.2.1", "asked about it"); return "0" end)
check(args.deny[3] == "" and args.deny[5] == 0, "no country; an ASN that has no record")
T.deny("192.0.2.1", "GR", function() return nil end)
check(args.deny[3] == "GR" and args.deny[5] == -1, "an ASN that is not known")

-- clearances taken back
local d = new_dict()
ans.revoked = 2
check(T.revoked(d, "192.0.2.1") == true and T.revoked(nil, "192.0.2.1") == true, "taken back")
T.revoke_over(d, "192.0.2.1")
check(T.revoked(d, "192.0.2.1") == false and T.revoked(d, "192.0.2.2") == true, "the client solved: good at once, only its own")
now = now + 5
check(T.revoked(d, "192.0.2.1") == true, "for 5 seconds: the file has it by then")
ans.revoked = 0; check(T.revoked(d, "192.0.2.1") == false, "not listed")

-- fingerprints
ans.id = "0a0b0c0d"
for v, want in pairs({ [0] = "", "challenge", "challenge_v2", "deny" }) do
  ans.fp = v
  local act, id = T.fp("t")
  check(act == want and id == "0a0b0c0d", "fp " .. v)
end
ans.fp = -1; check(T.fp("t") == "", "no list: no policy")
ans.fp, ans.id = 0, nil
local act, id = T.fp("t"); check(act == "" and id == nil, "not a tuple")
check(T.fp(nil) == "" and T.fp("") == "", "plain HTTP")
check(n("fp", "yes") == 3 and n("fp", "none") == 1, "counted")

-- user agents
ans.ua = 2; local u = T.ua("BadBot/1"); check(u.ua == "badbot" and u.action == "block", "block")
ans.ua = 1; check(T.ua("BadBot/1").action == "throttle", "throttle")
ans.ua = 0; check(T.ua("BadBot/1") == nil and T.ua(nil) == nil, "none")
ans.ua = -1; check(T.ua("BadBot/1") == nil, "no list")

-- ── cfm_edgeban.lua ──────────────────────────────────────────────────────────
local eb = require "cfm_edgeban"
ngx.var.realip_remote_addr = "198.51.100.1"
ans.ban = 2
check(eb.verdict("203.0.113.5") == "block", "a proxied client: block")
check(#logs == 1 and logs[1]:find("[cfm] block edge_ban ip=203.0.113.5 (one line", 1, true), "its line: " .. tostring(logs[1]))
eb.verdict("203.0.113.5"); check(#logs == 1, "one a minute")
now = now + 60; eb.verdict("203.0.113.5"); check(#logs == 2, "a minute later: again")
ans.ban = 10; logs = {}
C.cfm_tables_client_v1 = function(_, _, _, out) ffi.copy(out, "2001:db8:1:2::/64", 17) return 17 end
eb.verdict("2001:db8:1:2::9"); eb.verdict("2001:db8:1:2::a")
check(#logs == 1 and logs[1]:find("ip=2001:db8:1:2::9 ban=2001:db8:1:2::/64", 1, true), "one line for its /64: " .. tostring(logs[1]))
ans.ban = 1; logs = {}
check(eb.verdict("203.0.113.6") == "log" and logs[1]:find("would_block edge_ban", 1, true), "EDGE_BAN_MODE = log")
ngx.var.remote_addr = "203.0.113.6"
eb.static_gate(); check(exited == nil, "log refuses nobody")
ans.ban = 2
eb.static_gate()
check(exited == 403 and ngx.header["Cache-Control"] == "private, no-store" and ngx.var.cfm_upstream == "cfm_block", "the static gate refuses")
ngx.var.realip_remote_addr = "203.0.113.6"; exited = nil
check(eb.verdict("203.0.113.6") == nil, "a direct client is nft's")
eb.static_gate(); check(exited == nil, "there too")
ngx.var.realip_remote_addr = nil; check(eb.verdict("203.0.113.6") == nil, "no realip variable")
ngx.var.realip_remote_addr = "198.51.100.1"; ans.ban = "raise"; check(eb.verdict("203.0.113.6") == nil, "never raises")

-- ── cfm.lua ──────────────────────────────────────────────────────────────────
local H = dofile("scripts/tests/cfm_lua_harness.lua")
local OK = { ip_action = "allow", vhost_action = "allow" }
local good = { cookie_cfm_clearance = "good" }
local r = H.run{ verdict = OK, ua_rule = { ua = "badbot", action = "block" } }
check(r.exited == 444, "a blocked user agent: " .. tostring(r.exited))
r = H.run{ verdict = OK, ua_rule = { ua = "badbot", action = "throttle" } }
check(r.ok and r.upstream == "cfm_apache", "a throttle without its counter lets it through")
r = H.run{ verdict = OK, fp_action = "deny", clearance = true, vars = good }
check(r.exited == 403 and r.upstream == "cfm_block", "a denied fingerprint, cleared too: " .. tostring(r.exited))
r = H.run{ verdict = OK, client_deny = function() return true end }
check(r.exited == 403 and r.upstream == "cfm_block_policy" and not r.rpcs:find("decision", 1, true), "an armed deny, the daemon not asked: " .. tostring(r.upstream) .. " " .. r.rpcs)
local asked
local function deny(a) return function(ip, cc) asked = ip if a == "raise" then error("boom") end return a end end
for _, a in ipairs({ "none", "raise" }) do
  r = H.run{ verdict = OK, client_deny = deny(a == "raise" and a or nil) }
  check(r.ok and r.exited == nil and r.upstream == "cfm_apache" and r.rpcs:find("decision", 1, true), a .. ": the daemon decides: " .. tostring(r.err))
end
r = H.run{ verdict = OK, clearance = true, vars = good, client_deny = deny(true) }
check(r.exited == 403 and r.upstream == "cfm_block_policy" and r.action == "policy_deny", "a cleared client is refused too: " .. tostring(r.action))
r = H.run{ verdict = OK, clearance = true, vars = good, client_deny = deny(nil) }
check(r.exited == nil and r.action == "allow_cookie", "else its cookie counts: " .. tostring(r.action))
local tested = asked
asked = nil; r = H.run{ verdict = OK, client_deny = deny(true), fp_policy = false }
check(r.exited == nil and asked == nil, "FP_POLICY = 0: not asked")
r = H.run{ verdict = OK, client_deny = deny(true), waf_test_ips = { [tested] = true } }
check(r.exited == nil and asked == nil, "a WAF test address is never refused")
r = H.run{ verdict = OK, clearance = true, vars = good }
check(not r.rpcs:find("decision", 1, true), "a clearance passes without a decision: " .. r.rpcs)
local req = { verdict = { ip_action = "allow", vhost_action = "allow", clrrv = 0 }, clearance = true, vars = good, revoked = function() return true end }
r = H.run(req)
check(r.rpcs:find("decision", 1, true) and req.revoke_over ~= nil, "one taken back takes the decision, whose clrrv=0 ends it: " .. r.rpcs)
req.verdict, req.revoke_over = OK, nil
H.run(req); check(req.revoke_over == nil, "no word of the daemon's: it stays")
r = H.run{ verdict = OK, tables = false }
check(r.ok and r.upstream == "cfm_apache", "without the module: the daemon's decision as ever: " .. tostring(r.err))

-- Step 0e: a banned client is refused before every exemption but the static
-- IP/CIDR bypass, or it walks through that one.
do
  local fh = assert(io.open("configs/lua/cfm.lua"))
  local src = fh:read("*a"); fh:close()
  local function at(what) return src:find(what, 1, true) end
  local step = at("-- ── Step 0e: Edge ban")
  check(step and at("-- ── Step 0: Static IP/CIDR bypass") < step, "after the static IP/CIDR bypass")
  for _, later in ipairs({ "-- ── Step 0: cPanel / webmail targeted bypass", "-- ── Step 0a: Local-origin hard bypass",
                           "-- ── Step 0a1: /.well-known/ carve-out", "-- ── Step 0d: cPanel proxy-subdomain",
                           "-- ── Step 2b: Honour clearance allow", "-- ── Step 3: Bridge Decision" }) do
    local pos = at(later)
    check(step and pos and step < pos, "before: " .. later)
  end
  check(step and src:find('eb.verdict(ip) == "block"', step, true), "and on a block only")
  fh = assert(io.open("configs/cfm-edge.conf"))
  local conf = fh:read("*a"); fh:close()
  local gates = 0
  for a in conf:gmatch('()pcall%(require, "cfm_edgeban"%)') do
    gates = gates + 1
    local g, cache = conf:find("eb.static_gate()", a, true), conf:find('pcall(require, "cfm_cache")', a, true)
    check(g and cache and g < cache, "the static gate comes before the Site Cache's")
  end
  check(gates == 2, "both static locations have it: " .. gates)
end

if fails > 0 then os.exit(1) end
print("cfm_tables_test: OK")
