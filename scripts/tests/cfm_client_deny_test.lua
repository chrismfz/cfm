-- cfm_client_deny.lua: an armed country / ASN / ip deny matched at the edge
-- (EDGE_CLIENT_DENY), and cfm.lua's two uses of it. Who a deny covers is the
-- fixture client_deny.txt, shared with internal/webdetector/client_deny_feed_test.go.

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local NOW = 1766620800
local now, dict, logs, timers, replies, asked

local function new_dict()
  local d = { s = {} }
  function d:get(k) return self.s[k] end
  function d:add(k, v) if self.s[k] ~= nil then return false, "exists" end self.s[k] = v return true end
  function d:set(k, v) self.s[k] = v return true end
  function d:incr(k, n)
    if self.s[k] == nil then return nil, "not found" end
    self.s[k] = self.s[k] + n
    return self.s[k]
  end
  function d:expire() return true end
  return d
end

-- decoded[body] is what cjson makes of it
local decoded = {}
package.loaded["cjson.safe"] = { decode = function(b) return decoded[b] end }
package.loaded["cfm_bridge_cfg"] = { token = function() return "tok" end }

-- a bridge: replies is a queue of { status, body } or "down"
local function socket()
  local r = table.remove(replies, 1) or "down"
  local lines, body = {}, nil
  return {
    settimeouts = function() end,
    close = function() end,
    connect = function() if r == "down" then return nil, "refused" end return true end,
    send = function(_, req)
      asked[#asked + 1] = req:match("^GET (%S+)")
      check(req:find("X-CFM-Token: tok", 1, true), "the token is sent")
      lines = { "HTTP/1.1 " .. r[1] .. " X", "Content-Type: application/json", "Content-Length: " .. (r[3] or #r[2]), "" }
      body = r[2]
      return #req
    end,
    receive = function(_, what)
      if what == "*l" then return table.remove(lines, 1) end
      if #body < what then return nil, "closed", body end
      return body:sub(1, what)
    end,
  }
end

local function world()
  now, dict, logs, timers, replies, asked = NOW, new_dict(), {}, {}, {}, {}
  _G.ngx = {
    now = function() return now end, time = function() return math.floor(now) end,
    WARN = 1, ERR = 2,
    log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
    escape_uri = function(s) return s end,
    shared = { cfm_metrics = dict },
    timer = { at = function(delay, f, run) timers[#timers + 1] = { at = now + delay, f = f, run = run } return true end },
    socket = { tcp = function() return socket() end },
  }
  package.loaded["cfm_client_deny"], package.preload["cfm_client_deny"] = nil, nil
  package.loaded["cfm_shdict"] = nil
  return require("cfm_client_deny")
end
local function due()
  local c = 0
  for i = 1, #timers do if timers[i].at <= now then c = c + 1 end end
  return c
end
local function run_timers()
  local t, ran = timers, 0
  timers = {}
  for i = 1, #t do
    if t[i].at <= now then t[i].f(false, t[i].run) ran = ran + 1 else timers[#timers + 1] = t[i] end
  end
  return ran
end
local function n(what) return dict.s["ndeny:" .. what] or 0 end

-- ── the fixture ──────────────────────────────────────────────────────────────
do
  local m = world()
  local feed, checked, sets = { mode = "enforce", set = "x", country = {}, asn = {}, net = {} }, 0, 1
  for line in io.lines("scripts/tests/fixtures/client_deny.txt") do
    local x = {}
    for w in line:gmatch("%S+") do x[#x + 1] = w end
    if x[1] == "R" then
      feed = { mode = "enforce", set = "x", country = {}, asn = {}, net = {} }
      sets = sets + 1
    elseif x[1] == "F" then
      local exp = tonumber(x[4])
      feed[x[2]][x[3]] = exp == 0 and 0 or NOW + exp
    elseif x[1] == "C" then
      local v = m._match(m._build(feed), x[2], x[3] ~= "-" and x[3] or "", x[4] ~= "-" and x[4] or nil, NOW)
      local got = v == true and "deny" or v == false and "no" or "ask"
      -- a client whose country or ASN is unknown may be asked about anyway
      check(got == x[5], ("set %d: %s: the edge says %s"):format(sets, line, got))
      checked = checked + 1
    end
  end
  check(checked >= 30 and sets >= 4, "the fixture was read: " .. checked .. " in " .. sets)
end

-- ── what is no entry, and expiry ─────────────────────────────────────────────
do
  local m = world()
  local l = m._build({ mode = "enforce", set = "x", country = { gr = 0, RUS = 0, [1] = 0, DE = "0" }, asn = { ["0"] = 0, x = 0 },
    net = { ["0.0.0.0/0"] = 0, ["10.0.0.0/7"] = 0, ["::/0"] = 0, ["1.2.3.4"] = 0, ["1.2.3.4/33"] = 0, ["2001:db8::/129"] = 0, ["x/24"] = 0 } })
  check(l.n == 0 and m._match(l, "1.2.3.4", "GR", "1", NOW) == false, "nothing readable: nothing matches: " .. l.n)
  check(m._build({ mode = "block" }).mode == "off", "an unknown mode is off")

  l = m._build({ mode = "enforce", set = "x", net = { ["192.0.2.0/24"] = NOW + 10 } })
  for _, c in ipairs({ { 0, true }, { 7, true }, { 8, nil }, { 11, nil }, { 12, false }, { 99, false } }) do
    check(m._match(l, "192.0.2.1", "GR", "1", NOW + c[1]) == c[2], "expiry at +" .. c[1])
  end
  check(m._match(l, "unix:", "GR", "1", NOW) == nil, "no address: asked")
end

-- ── enforce: the list's life ─────────────────────────────────────────────────
local RU = { mode = "enforce", set = "s1", country = { RU = 0 }, asn = { ["64500"] = 0 } }
decoded.ru, decoded.same, decoded.log = RU, { same = true }, { mode = "log", set = "s1", country = { RU = 0 } }
decoded.none = { mode = "enforce", set = "" }
decoded.odd = { hello = 1 }
local function asn(v) return function() return v end end
do
  local m = world()
  local calls = 0
  local function a() calls = calls + 1 return "64500" end
  check(m.deny("192.0.2.1", "RU", a) == nil and due() == 1, "no list yet: asked, and a refresh starts")
  check(m.deny("192.0.2.1", "RU", a) == nil and due() == 1, "one refresh at a time")
  replies = { { 200, "ru" } }
  run_timers()
  check(asked[1] == "/nginx/clientdeny", "the first question names no set: " .. tostring(asked[1]))
  check(m.deny("192.0.2.1", "RU", a) == true and calls == 0, "refused by country, or the ASN was asked for nothing")
  check(m.deny("192.0.2.1", "GR", a) == true and calls == 1, "refused by ASN")
  check(m.deny("192.0.2.1", "GR", asn("1")) == nil and m.deny("192.0.2.1", "GR", nil) == nil, "not covered, or not known: asked")
  check(n("denied") == 2, "refusals counted: " .. n("denied"))

  now = NOW + 5
  m.deny("192.0.2.1", "GR", a)
  replies = { { 200, "same" } }
  check(run_timers() == 1 and asked[2] == "/nginx/clientdeny?set=s1&mode=enforce", "refreshed after 5s: " .. tostring(asked[2]))
  now = NOW + 19
  check(m.deny("192.0.2.1", "RU", a) == true, "'same' keeps the list")

  -- a quiet worker refreshes on its own, and hears of a disarm
  m = world()
  replies = { { 200, "ru" }, { 200, "same" }, { 200, "none" } }
  m.deny("x"); run_timers()
  now = NOW + 5
  check(run_timers() == 1 and m.stats().ok_at == now, "refreshed without a request")
  now = NOW + 10
  check(run_timers() == 1 and #timers == 0 and m.stats().entries == 0, "disarmed, and no timer of its own any more")
  check(m.deny("192.0.2.1", "RU", a) == nil and #timers == 0, "nobody is refused, nothing asked before it is due")
  now = NOW + 15
  m.deny("x")
  check(due() == 1, "asked again when a request comes")

  -- nginx may drop a due timer: the refresh is given up for lost
  m = world()
  replies = { { 200, "ru" }, { 200, "ru" } }
  m.deny("x"); run_timers()
  local lost = timers[1]
  timers = {}
  now = NOW + 14
  check(m.deny("192.0.2.1", "RU", a) == true and #timers == 0, "not given up yet")
  now = NOW + 16
  check(m.deny("192.0.2.1", "RU", a) == nil and due() == 1, "a list nobody refreshed is not used: it may be disarmed")
  run_timers()
  check(m.deny("192.0.2.1", "RU", a) == true and #timers == 1, "and is refreshed")
  lost.f(false, lost.run)
  check(#timers == 1 and #asked == 2, "the lost one, come late, does nothing")
  -- the clock goes back
  now = NOW - 5000
  m.deny("x")
  check(due() == 1, "a clock that went back")

  -- a daemon that restarted and has not read the policies yet
  decoded.wait = { wait = true }
  m = world()
  replies = { { 200, "wait" }, { 200, "ru" }, { 200, "wait" }, { 200, "none" } }
  m.deny("x"); run_timers()
  check(#logs == 0 and not m.stats().failed and m.stats().waiting and #timers == 0, "no policies yet and no list: nothing is wrong")
  now = NOW + 5
  m.deny("x"); run_timers()
  now = NOW + 10
  run_timers()
  check(m.deny("192.0.2.1", "RU", a) == true and m.stats().failed and #logs == 1, "with a list: it stays")
  now = NOW + 15
  run_timers()
  check(m.deny("192.0.2.1", "RU", a) == nil and not m.stats().failed, "until the daemon knows: disarmed")
end

-- ── a daemon that does not answer ────────────────────────────────────────────
do
  local m = world()
  replies = { { 200, "ru" } }
  m.deny("x"); run_timers()
  for t = 5, 600, 5 do
    now = NOW + t
    m.deny("x"); run_timers()
    check(m.deny("192.0.2.1", "RU") == true, "the last list stands at +" .. t)
  end
  check(#logs == 1, "one line for one outage: " .. #logs)
  now = NOW + 605
  m.deny("x"); run_timers()
  check(m.deny("192.0.2.1", "RU") == nil, "for 10 minutes")
  check(m.stats().failed and m.stats().entries == 0 and due() == 0 and #timers == 0, "then the list is gone, and its timer")
  -- a clock that goes back makes no list young
  m = world()
  replies = { { 200, "ru" } }
  m.deny("x"); run_timers()
  now = NOW - 7200
  check(m.deny("192.0.2.1", "RU") == nil, "a list from the future is not used")
  run_timers()
  check(m.stats().entries == 0, "nor kept when the daemon does not answer")
  -- what is not a list changes nothing
  m = world()
  replies = { { 200, "ru" }, { 200, "odd" }, { 200, "ru", 99 }, { 500, "ru" }, { 404, "gone" } }
  m.deny("x"); run_timers()
  for t = 5, 15, 5 do
    now = NOW + t
    m.deny("x"); run_timers()
    check(m.deny("192.0.2.1", "RU") == true and m.stats().failed, "an answer that is no list at +" .. t)
  end
  now = NOW + 20
  m.deny("x"); run_timers()
  check(m.deny("192.0.2.1", "RU") == nil and not m.stats().failed, "404, an older daemon: it decides")
  now = NOW + 30
  m.deny("x")
  check(due() == 0, "and is asked again only after a minute")
  now = NOW + 81
  m.deny("x")
  check(due() == 1, "a minute later")
  -- 'same' to a worker that holds nothing
  m = world()
  replies = { { 200, "same" } }
  m.deny("x"); run_timers()
  check(m.stats().failed and m.deny("192.0.2.1", "RU") == nil, "'same' without a list")
end

-- ── log: compared, never refused ─────────────────────────────────────────────
do
  local m = world()
  replies = { { 200, "log" } }
  m.compare("x"); run_timers()
  check(m.deny("192.0.2.1", "RU") == nil, "log refuses nobody")
  local yes, no = { policy_set = "s1", policy_deny = true }, { policy_set = "s1" }
  m.compare("192.0.2.1", "RU", nil, yes)
  m.compare("192.0.2.1", "GR", nil, no)
  check(n("agree_deny") == 1 and n("agree_none") == 1 and #logs == 0, "agree")
  m.compare("192.0.2.1", "RU", nil, no)
  m.compare("192.0.2.1", "GR", nil, yes)
  check(n("edge_only") == 1 and n("daemon_only") == 1 and #logs == 1, "differ: counted, one line: " .. #logs)
  check(logs[1] and logs[1]:find("kind=client_deny differs ip=192.0.2.1 country=RU edge=deny daemon=-", 1, true), tostring(logs[1]))
  m.compare("192.0.2.1", "", nil, yes)
  check(n("unsure") == 1, "an unknown country is no answer")
  check(m.stats().country_entries == true, "stats: a country is among them")
  for _, d in ipairs({ { policy_set = "s2" }, {}, { policy_set = "s1", _cache = true }, { err = "timeout" } }) do
    m.compare("192.0.2.1", "RU", nil, d)
  end
  m.compare("192.0.2.1", "RU", nil, nil)
  check(n("edge_only") == 1 and n("unsure") == 1, "another list, a cached answer or none is not compared")
  local st = m.stats()
  check(st.mode == "log" and st.entries == 1 and st.agree_deny == 1 and st.since == NOW, "stats")
end

-- ── cfm.lua ──────────────────────────────────────────────────────────────────
do
  local H = dofile("scripts/tests/cfm_lua_harness.lua")
  local seen
  local function fake(answer)
    seen = { compared = 0 }
    return { deny = function(ip, cc, f) seen.ip, seen.cc = ip, cc if answer == "raise" then error("boom") end return answer end,
      compare = function(_, _, _, d) seen.compared = seen.compared + 1 seen.d = d end }
  end
  local function run(answer, more)
    local req = { fp_action = "", client_deny = answer ~= "absent" and fake(answer) or nil }
    for k, v in pairs(more or {}) do req[k] = v end
    return H.run(req)
  end
  local r = run(true)
  check(r.ok and r.exited == 403 and r.upstream == "cfm_block_policy" and r.action == "block" and not r.rpcs:find("decision", 1, true),
    "Step 3: refused without a question: " .. r.rpcs .. " " .. tostring(r.err))
  for _, a in ipairs({ "none", "raise", "absent" }) do
    r = run(a == "none" and nil or a, a == "none" and { client_deny = fake(nil) } or nil)
    check(r.ok and r.exited == nil and r.upstream == "cfm_apache" and r.rpcs:find("decision", 1, true), a .. ": the daemon decides: " .. tostring(r.err))
    if a ~= "absent" then check(seen.compared == 1 and type(seen.d) == "table", a .. ": compared once") end
  end
  -- a cleared client
  local cleared = { clearance = true, cookie = "cfm_clearance=good", vars = { cookie_cfm_clearance = "good" } }
  r = run(true, cleared)
  check(r.ok and r.exited == 403 and r.upstream == "cfm_block_policy" and r.action == "policy_deny" and not r.rpcs:find("fppolicy", 1, true),
    "Step 2b: a cleared client is refused too: " .. tostring(r.action) .. " " .. r.rpcs .. " " .. tostring(r.err))
  cleared.client_deny = fake(nil)
  r = run(nil, cleared)
  check(r.ok and r.exited == nil and r.upstream == "cfm_apache" and r.action == "allow_cookie", "Step 2b: else as before: " .. tostring(r.action))
  -- FP_POLICY = 0
  r = H.run({ client_deny = fake(true) })
  check(r.ok and r.exited == nil and seen.ip == nil and seen.compared == 0, "FP_POLICY = 0: not asked")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_client_deny_test: OK")
