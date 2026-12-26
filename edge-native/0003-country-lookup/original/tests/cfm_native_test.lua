-- cfm_native.lua: what cfm-edge's native module says, and the comparison of
-- its country with the Lua's (NATIVE-GEO.md, G2: shadow; G3: it decides). The FFI is a fake
-- here; the function itself is tested in cfm-edge (tests/t/cfm_geo.t).

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local V4, V6 = "192.0.2.1", "2001:db8::1"
local COUNTRY, ASN = 1766620800, 1766534400

-- the world: status is what the native function reports (nil: this cfm-edge
-- has none), var the request's variables, now the clock
local status, var, now, calls, logs, dict
local began -- when the request began; nil: now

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

package.loaded["ffi"] = {
  cdef = function() end,
  new = function() return {} end,
  string = function(b, n) return b.text:sub(1, n) end,
  C = setmetatable({}, { __index = function(_, k)
    if k ~= "cfm_native_status_v1" or status == nil then error("undefined symbol: " .. k) end
    return function(buf, cap)
      calls = calls + 1
      local text = status
      if #text > cap then return #text end
      buf.text = text
      return #text
    end
  end }),
}

-- a decoder for this test's statuses: the "text" is a key of `decoded`
local decoded = {}
package.loaded["cjson.safe"] = { decode = function(t) return decoded[t], decoded[t] == nil and "bad" or nil end }

local null = setmetatable({}, { __tostring = function() return "null" end })
local function geo(name, g)
  decoded[name] = { v = 1, geo = g }
  return name
end
local function loaded(gen, country, asn, at)
  return { state = "shadow", table = { gen = gen, loaded_at = at or 900, country = { build = country }, asn = { build = asn } } }
end

local function world(st, vars)
  status, var, now, calls, logs, dict = st, vars or {}, 1000, 0, {}, new_dict()
  began = nil
  _G.ngx = {
    req = { start_time = function() return began or now end },
    now = function() return now end, time = function() return math.floor(now) end,
    WARN = 1, ERR = 2,
    log = function(_, ...) logs[#logs + 1] = table.concat({ ... }) end,
    shared = { cfm_metrics = dict },
    var = setmetatable({}, { __index = function(_, k)
      if var[k] == false then error("unknown variable") end
      return var[k]
    end }),
  }
  package.loaded["cfm_native"] = nil
  package.loaded["cfm_shdict"] = nil
  return require("cfm_native")
end
local function n(fam, what) return dict.s["ngeo:" .. fam .. ":" .. what] or 0 end
local function total()
  local t = 0
  for k, v in pairs(dict.s) do if k:find("^ngeo:v[46]:") and not k:find("agree_none") then t = t + v end end
  return t
end

-- ── off, and an older cfm-edge: nothing is counted, nothing sent ─────────────
do
  local m = world(nil, { remote_addr = V4 })
  for _ = 1, 3 do m.geo_compare(V4, "GR", true, COUNTRY) end
  check(total() == 0 and m.asn_arg(V4) == "", "no such function: counted or sent")
  local st, why = m.status()
  check(st == nil and why:find("no cfm_native_status_v1", 1, true), "no such function: said so")
  check(m.stats().native == nil and m.stats().not_reported ~= nil, "stats: not reported, never off")

  m = world(geo("off", { state = "off", table = null }), { remote_addr = V4, cfm_geo_cc = "", cfm_asn = "" })
  for _ = 1, 5 do m.geo_compare(V4, "GR", true, COUNTRY); now = now + 10 end
  check(total() == 0 and m.asn_arg(V4) == "", "off: counted or sent")
  check(calls == 1, "off is asked once in a worker's life, not " .. calls)
end

-- ── loaded, both of one build ────────────────────────────────────────────────
do
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799" })
  for _ = 1, 3 do m.geo_compare(V4, "GR", true, COUNTRY) end
  check(calls == 1, "the status is read once a second, not at each lookup: " .. calls)
  check(n("v4", "agree") == 3 and n("v4", "agree_none") == 0 and total() == 3, "GR both: agree")
  check(m.asn_arg(V4) == "&asn=6799&asnb=" .. ASN, "asn_arg: " .. m.asn_arg(V4))
  check(dict.s["ngeo:since"] == 1000, "since: when the first was counted")

  -- no record: "--" there, "" here
  var.cfm_geo_cc = "--"
  m.geo_compare(V4, "", true, COUNTRY)
  check(n("v4", "agree") == 4 and n("v4", "agree_none") == 1, "no record on both sides: agree, and agree_none")

  -- IPv6 apart
  var.remote_addr, var.cfm_geo_cc = V6, "DE"
  m.geo_compare(V6, "DE", true, COUNTRY)
  check(n("v6", "agree") == 1 and n("v4", "agree") == 4, "IPv6 is counted apart")

  -- not this request's client: its variables are another address's
  m.geo_compare(V4, "GR", true, COUNTRY)
  check(total() == 5, "another address than the request's client: not compared")
  check(m.asn_arg(V4) == "&asnb=0", "asn_arg of another address: not reported")
  var.remote_addr = "unix:"
  m.geo_compare("unix:", "", true, COUNTRY)
  check(total() == 5, "unix socket: not compared")
end

-- ── what is no comparison ────────────────────────────────────────────────────
do
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "0" })
  m.geo_compare(V4, "", false, nil)
  check(n("v4", "lua_failed") == 1 and total() == 1, "the Lua's lookup failed: lua_failed")
  m.geo_compare(V4, "GR", true, COUNTRY - 86400)
  m.geo_compare(V4, "DE", true, COUNTRY - 86400)
  m.geo_compare(V4, "GR", true, nil)
  check(n("v4", "other_version") == 3 and total() == 4, "databases of two dates, or an unknown one: never agree, never differ")
  check(m.asn_arg(V4) == "&asn=0&asnb=" .. ASN, "asn 0 is an answer: no record")
  for _, v in ipairs({ "", false }) do
    var.cfm_geo_cc, var.cfm_asn = v, v
    m.geo_compare(V4, "GR", true, COUNTRY)
    check(m.asn_arg(V4) == "&asnb=0", "an empty or unknown variable: on and not reported")
  end
  check(n("v4", "not_reported") == 2, "an empty or unknown variable: not_reported")
  check(#logs == 0, "none of these is a difference to log")

  m = world(geo("none", { state = "shadow", table = null }), { remote_addr = V4, cfm_geo_cc = "" })
  m.geo_compare(V4, "GR", true, COUNTRY)
  check(n("v4", "not_reported") == 1, "nothing loaded: not_reported")
  m = world("junk", { remote_addr = V4, cfm_geo_cc = "" })
  m.geo_compare(V4, "GR", true, COUNTRY)
  check(n("v4", "not_reported") == 1, "an unreadable status: not_reported, no error")
end

-- ── a difference ─────────────────────────────────────────────────────────────
do
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "DE" })
  m.geo_compare(V4, "GR", true, COUNTRY)
  m.geo_compare(V4, "GR", true, COUNTRY)
  check(n("v4", "differ") == 2 and total() == 2, "GR here, DE there, one build: differ")
  check(#logs == 1 and logs[1]:find("lua=GR native=DE", 1, true), "one line for a burst: " .. tostring(logs[1]))
  var.cfm_geo_cc = "GR"
  m.geo_compare(V4, "", true, COUNTRY)
  check(n("v4", "differ") == 3, "no record here, a country there: differ")

  -- the table was swapped between the status and the lookup
  m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR" })
  m.geo_compare(V4, "GR", true, COUNTRY)
  status = geo("two", loaded(8, COUNTRY + 86400, ASN))
  var.cfm_geo_cc = "DE"
  m.geo_compare(V4, "GR", true, COUNTRY)
  check(n("v4", "differ") == 0 and n("v4", "other_version") == 1, "a table swapped in meanwhile: other_version")

  -- the same build in another table, loaded after the request began: the
  -- variable may be the old table's
  m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR" })
  m.geo_compare(V4, "GR", true, COUNTRY)
  now, began, status = 1010, 1003, geo("two", loaded(8, COUNTRY, ASN, 1005))
  m.geo_compare(V4, "DE", true, COUNTRY)
  check(n("v4", "differ") == 0 and n("v4", "other_version") == 1, "a table loaded within the request: other_version")
  now, began = 1020, 1019
  m.geo_compare(V4, "DE", true, COUNTRY)
  check(n("v4", "differ") == 1, "the next request on the same table: differ")
end

-- ── the ASN and the build of a table just swapped in ─────────────────────────
do
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_asn = "111" })
  check(m.asn_arg(V4) == "&asn=111&asnb=" .. ASN, "settled: its build")
  now, status, var.cfm_asn = 1000.5, geo("two", loaded(8, COUNTRY, ASN + 86400, 1000)), "222"
  check(m.asn_arg(V4) == "&asn=222&asnb=0", "swapped in since the last look: never under the old build, " .. m.asn_arg(V4))
  now, began = 1030, 1001 -- a slow request that looked up before or after the swap
  check(m.asn_arg(V4) == "&asn=222&asnb=0", "a request that began around the swap: no build")
  began = 1029
  check(m.asn_arg(V4) == "&asn=222&asnb=" .. (ASN + 86400), "the next request: the new build")
end

-- ── who decides (G3) ─────────────────────────────────────────────────────────
do
  -- shadow, in every form the variable can take
  for _, v in ipairs({ "nil", false, "", "off" }) do
    local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799" })
    if v ~= "nil" then var.cfm_geo_native = v end
    check(m.country(V4) == nil and m.asn_first(V4) == "", "shadow (" .. tostring(v) .. "): the Lua decides")
    check(not m.asn_arg(V4):find("asnd", 1, true), "shadow: the ASN is only to compare")
    check(m.stats().geo_decides.by == "lua" and m.stats().geo_decides.lua == 0, "shadow: not counted as an answer missing")
  end

  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799", cfm_geo_native = "on" })
  local checks = 0
  for _ = 1, 32 do
    local cc, chk = m.country(V4)
    check(cc == "GR", "native: its country")
    if chk then checks = checks + 1 end
  end
  check(checks == 2, "one answer in 16 is to be compared: " .. checks)
  check(m.asn_arg(V4) == "&asn=6799&asnb=" .. ASN .. "&asnd=1", "asn_arg says it decides: " .. m.asn_arg(V4))
  check(m.asn_first(V4) == m.asn_arg(V4), "asn_first: " .. m.asn_first(V4))
  local d = m.stats().geo_decides
  check(d.by == "native" and d.native == 32 and d.lua == 0, "the answers are counted")

  var.cfm_geo_cc, var.cfm_asn = "--", "0"
  check(m.country(V4) == "", "no record is an answer, and never leaves as --")
  check(m.asn_first(V4) == "&asn=0&asnb=" .. ASN .. "&asnd=1", "no ASN record is an answer")

  for _, v in ipairs({ "", false, "G", "GRC", "g1", "-" }) do
    var.cfm_geo_cc, var.cfm_asn = v, v
    check(m.country(V4) == nil, "no country in " .. tostring(v) .. ": the Lua is asked")
    check(m.asn_first(V4) == "&asnb=0" and m.asn_arg(V4) == "&asnb=0", "no ASN in " .. tostring(v) .. ": the daemon's own")
  end
  d = m.stats().geo_decides
  check(d.lua == 6 and d.lua_at == 1000, "the times the Lua was asked are counted: " .. d.lua)

  var.cfm_geo_cc, var.cfm_asn = "GR", "6799"
  for _, ip in ipairs({ V6, "", "-" }) do
    check(m.country(ip) == nil and m.asn_first(ip) == "&asnb=0", "another address than the client's: the Lua")
  end
  check(m.country(nil) == nil, "no address")
  var.remote_addr = "unix:"
  check(m.country("unix:") == nil and m.stats().geo_decides.lua == 6, "none of these is an answer missing")

  -- a difference says who decides; nothing needs the dict
  var.remote_addr = V4
  m.geo_compare(V4, "DE", true, COUNTRY)
  check(#logs == 1 and logs[1]:find("the native one decides", 1, true), "the line says who decides: " .. tostring(logs[1]))
  ngx.shared.cfm_metrics = nil
  local ok = true
  for _ = 1, 17 do ok = ok and m.country(V4) == "GR" end
  var.cfm_geo_cc = ""
  check(ok and m.country(V4) == nil and m.stats().geo_decides.native == 0, "without the dict: the same answers")
end

-- ── alone (G5's first step): the Lua's lookup is not loaded, nor compared ────
do
  package.loaded["cfm_geo"] = nil
  package.preload["cfm_geo"] = function() error("cfm_geo was loaded") end
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799", cfm_geo_alone = "on" })
  check(m.alone() == false and m.stats().geo_decides.alone == false, "alone without native: the Lua still decides, so it is there")

  for _, v in ipairs({ "nil", false, "", "off" }) do
    m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "", cfm_geo_native = "on" })
    if v ~= "nil" then var.cfm_geo_alone = v end
    check(m.alone() == false and m.country(V4) == nil, "native only (" .. tostring(v) .. ")")
    check(m.stats().geo_decides.lua == 1 and m.stats().geo_decides.none == 0, "native only: the Lua was asked")
  end

  m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799", cfm_geo_native = "on", cfm_geo_alone = "on" })
  check(m.alone() == true, "alone")
  for _ = 1, 32 do
    local cc, chk = m.country(V4)
    check(cc == "GR" and not chk, "alone: its country, and none to compare")
  end
  check(m.asn_arg(V4) == "&asn=6799&asnb=" .. ASN .. "&asnd=1", "alone: the ASN goes to the daemon to compare")
  var.cfm_geo_cc = ""
  check(m.country(V4) == nil, "alone, no answer")
  local s = m.stats()
  check(s.geo_decides.native == 32 and s.geo_decides.lua == 0 and s.geo_decides.none == 1 and s.geo_decides.none_at == 1000, "alone: counted apart")
  check(s.geo_decides.alone == true and s.lua_geo == nil, "alone: said, and no Lua database")
  package.preload["cfm_geo"] = nil
end

-- ── stats, and no shared dict ────────────────────────────────────────────────
do
  package.loaded["cfm_geo"] = { info = function() return { mode = "init_lookup", build = COUNTRY } end }
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR" })
  m.geo_compare(V4, "GR", true, COUNTRY)
  local s = m.stats()
  check(s.native.geo.table.gen == 7 and s.lua_geo.build == COUNTRY, "stats: the status and the Lua's database")
  check(s.geo_compare.v4.agree == 1 and s.geo_compare.v6.agree == 0 and s.geo_compare.since == 1000, "stats: the counts")
  ngx.shared.cfm_metrics = nil
  m.geo_compare(V4, "DE", true, COUNTRY)
  check(m.stats().geo_compare == nil, "without the dict: nothing, and no error")
end

if fails > 0 then
  io.stderr:write(fails .. " cfm_native test(s) failed\n")
  os.exit(1)
end
print("ok: cfm_native counts only what can be compared")
