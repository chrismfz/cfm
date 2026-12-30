-- cfm_native.lua: what cfm-edge's native module says, and who decides the
-- country and the ASN (NATIVE-GEO.md). The FFI is a fake here; the function itself is tested in cfm-edge (tests/t/cfm_geo.t).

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
-- ── off, and an older cfm-edge: nothing sent ─────────────────────────────────
do
  local m = world(nil, { remote_addr = V4 })
  check(m.asn_arg(V4) == "", "no such function: sent")
  local st, why = m.status()
  check(st == nil and why:find("no cfm_native_status_v1", 1, true), "no such function: said so")
  check(m.stats().native == nil and m.stats().not_reported ~= nil, "stats: not reported, never off")

  m = world(geo("off", { state = "off", table = null }), { remote_addr = V4, cfm_geo_cc = "", cfm_asn = "" })
  for _ = 1, 5 do check(m.asn_arg(V4) == "", "off: sent"); now = now + 10 end
  check(calls == 1, "off is asked once in a worker's life, not " .. calls)
end

-- ── the ASN of a loaded table ────────────────────────────────────────────────
do
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_asn = "6799" })
  check(m.asn_arg(V4) == "&asn=6799&asnb=" .. ASN, "asn_arg: " .. m.asn_arg(V4))
  check(m.asn_arg(V6) == "&asnb=0", "asn_arg of another address: not reported")
  var.cfm_asn = "0"
  check(m.asn_arg(V4) == "&asn=0&asnb=" .. ASN, "asn 0 is an answer: no record")
  for _, v in ipairs({ "", false }) do
    var.cfm_asn = v
    check(m.asn_arg(V4) == "&asnb=0", "an empty or unknown variable: on and not reported")
  end
  for _, st in ipairs({ geo("none", { state = "shadow", table = null }), "junk" }) do
    m = world(st, { remote_addr = V4, cfm_asn = "" })
    check(m.asn_arg(V4) == "&asnb=0", "nothing loaded, or an unreadable status: not reported, no error")
  end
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

-- ── who decides ──────────────────────────────────────────────────────────────
do
  -- shadow, in every form the variable can take
  for _, v in ipairs({ "nil", false, "", "off" }) do
    local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799" })
    if v ~= "nil" then var.cfm_geo_native = v end
    check(m.country(V4) == nil and m.asn_first(V4) == "" and m.asn(V4) == nil, "shadow (" .. tostring(v) .. "): the daemon decides")
    check(not m.asn_arg(V4):find("asnd", 1, true), "shadow: the ASN is only to compare")
    check(m.stats().geo_decides.by == "daemon" and m.stats().geo_decides.none == 0, "shadow: not counted as an answer missing")
  end

  -- $cfm_geo_alone, from an older drop-in, changes nothing
  local m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_cc = "GR", cfm_asn = "6799", cfm_geo_native = "on", cfm_geo_alone = "on" })
  package.preload["cfm_geo"] = function() error("cfm_geo was loaded") end
  for _ = 1, 32 do check(m.country(V4) == "GR", "native: its country") end
  check(m.asn(V4) == "6799" and m.asn_arg(V4) == "&asn=6799&asnb=" .. ASN .. "&asnd=1", "asn_arg says it decides: " .. m.asn_arg(V4))
  check(m.asn_first(V4) == m.asn_arg(V4), "asn_first: " .. m.asn_first(V4))
  local d = m.stats().geo_decides
  check(d.by == "native" and d.native == 32 and d.none == 0, "the answers are counted")

  var.cfm_geo_cc, var.cfm_asn = "--", "0"
  check(m.country(V4) == "", "no record is an answer, and never leaves as --")
  check(m.asn_first(V4) == "&asn=0&asnb=" .. ASN .. "&asnd=1", "no ASN record is an answer")

  for _, v in ipairs({ "", false, "G", "GRC", "g1", "-" }) do
    var.cfm_geo_cc, var.cfm_asn = v, v
    check(m.country(V4) == nil, "no country in " .. tostring(v) .. ": not known here")
    check(m.asn_first(V4) == "&asnb=0" and m.asn_arg(V4) == "&asnb=0", "no ASN in " .. tostring(v) .. ": the daemon's own")
  end
  d = m.stats().geo_decides
  check(d.none == 6 and d.none_at == 1000, "the times without an answer are counted: " .. d.none)

  -- ours (cfm_waf_excluded.lua): only of the request's own client, and only where the table decides
  check(m.ours(V4) == true and not m.ours(V6) and not m.ours(nil) and not m.ours(""), "ours: the request's client")
  check(not world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4 }).ours(V4), "ours: not where the daemon decides")
  m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = "unix:", cfm_geo_native = "on" })
  check(not m.ours("unix:"), "ours: no address")
  m = world(geo("one", loaded(7, COUNTRY, ASN)), { remote_addr = V4, cfm_geo_native = "on" })
  m.asn_arg(V4)
  for _ = 1, 6 do m.country(V4) end

  var.cfm_geo_cc, var.cfm_asn = "GR", "6799"
  for _, ip in ipairs({ V6, "", "-" }) do
    check(m.country(ip) == nil and m.asn_first(ip) == "&asnb=0", "another address than the client's")
  end
  check(m.country(nil) == nil, "no address")
  var.remote_addr = "unix:"
  check(m.country("unix:") == nil and m.stats().geo_decides.none == 6, "none of these is an answer missing")

  -- nothing needs the dict
  var.remote_addr = V4
  ngx.shared.cfm_metrics = nil
  local ok = true
  for _ = 1, 17 do ok = ok and m.country(V4) == "GR" end
  var.cfm_geo_cc = ""
  local s = m.stats()
  check(ok and m.country(V4) == nil and s.geo_decides.native == 0, "without the dict: the same answers")
  check(s.native.geo.table.gen == 7 and #logs == 0, "stats: the status")
  package.preload["cfm_geo"] = nil
end

-- the fingerprints (NATIVE-FP.md)
do
  local function fp(state) decoded["fp-" .. state] = { v = 1, fp = { state = state } } return "fp-" .. state end
  -- cfm-edge's own counts, by each connection's first request; one without them, or without a tuple: nothing
  local log = { state = "on", since = 77, fp = { seen = 16, none = 2, none_run = 1, panel = 1, q_seen = 3 } }
  decoded.counts = { v = 1, fp = { state = "on", tuple = true }, log = log }
  decoded.nolog = { v = 1, fp = { state = "on", tuple = true } }
  local s = world("counts").stats().fp_seen
  check(s.since == 77 and s.seen == 16 and s.none == 2 and s.none_run == 1 and s.panel == 1 and s.q_seen == 3, "cfm-edge's counts")
  check(s.tuple.seen == 0 and log.fp.tuple == nil, "the tuple's next to them")
  for _, st in ipairs({ "nolog", fp("on"), fp("off"), fp("failed"), false }) do
    check(world(st or nil).stats().fp_seen == nil, "nothing counted: " .. tostring(st))
  end

  -- the tls_fp tuple
  local function tuples(m)
    local out = {}
    for k, v in pairs((m.stats().fp_seen or {}).tuple or {}) do if v ~= 0 then out[#out + 1] = k .. "=" .. v end end
    table.sort(out)
    return table.concat(out, " ")
  end
  local function tup(m, port, has)
    var.is_panel_listener_port = port
    m.tuple_count(ngx.var, has)
  end
  m = world(fp("on")) -- an edge with the JA4 and no tuple
  tup(m, "0", false)
  check(next(dict.s) == nil, "no tuple in this cfm-edge: nothing counted")
  decoded["fp-tuple"] = decoded.counts
  m = world("fp-tuple")
  for _ = 1, 15 do tup(m, "0", true) end
  check(tuples(m) == "", "counted by 16: " .. tuples(m))
  tup(m, "0", true)
  check(tuples(m) == "seen=16", "seen: " .. tuples(m))
  tup(m, "0", false)
  check(tuples(m) == "none=1 none_at=1000 seen=16", "none, at once: " .. tuples(m))
  for _ = 1, 32 do tup(m, "1", true) end
  tup(m, "1", false)
  check(tuples(m) == "none=1 none_at=1000 panel_none=1 panel_seen=32 seen=16", "the panel's: " .. tuples(m))
  ngx.shared.cfm_metrics = nil
  tup(m, "0", true)
  check(m.stats().fp_seen == nil and #logs == 0, "without the dict: nothing, and no error")
end

if fails > 0 then
  io.stderr:write(fails .. " cfm_native test(s) failed\n")
  os.exit(1)
end
print("ok: cfm_native says only what the table says")
