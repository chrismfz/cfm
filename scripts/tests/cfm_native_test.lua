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
  local J, Q = "t13d1517h2_8daaf6152771_bc9a4605e104", "09_0123456789ab_0123456789ab"
  local function fp(state) decoded["fp-" .. state] = { v = 1, fp = { state = state } } return "fp-" .. state end
  local function counts(m)
    local out = {}
    for k, v in pairs(m.stats().fp_seen or {}) do if v ~= 0 and k ~= "since" and not k:find("_run$") then out[#out + 1] = k .. "=" .. v end end
    table.sort(out)
    return table.concat(out, " ")
  end
  local function see(m, over, j, q)
    var.server_protocol, var.is_panel_listener_port = "HTTP/2.0", "0"
    for k, v in pairs(over) do var[k] = v end
    m.fp_count(ngx.var, j, q)
  end
  -- a cfm-edge without them, off, failed, or no function at all: nothing
  decoded.old = { v = 1, geo = { state = "off" } }
  for _, st in ipairs({ "old", fp("off"), fp("failed"), false }) do
    local m = world(st or nil)
    see(m, {}, nil)
    check(m.stats().fp_seen == nil and next(dict.s) == nil, "nothing counted: " .. tostring(st))
  end
  local m = world(fp("on"))
  for _ = 1, 15 do see(m, {}, J) end
  check(counts(m) == "", "counted by 16: " .. counts(m))
  see(m, {}, J)
  check(counts(m) == "seen=16" and m.stats().fp_seen.since == 1000, "seen: " .. counts(m))
  see(m, {}, nil)
  check(counts(m) == "none=1 seen=16", "none: " .. counts(m))
  -- qtp, over HTTP/3 only
  see(m, { server_protocol = "HTTP/3.0" }, J)
  check(m.stats().fp_seen.q_none_run == 1, "a run of qtp none")
  see(m, { server_protocol = "HTTP/3.0" }, J, Q)
  see(m, { server_protocol = "HTTP/3.0" }, J, Q)
  check(m.stats().fp_seen.q_none_run == 0, "a qtp ends the run")
  see(m, { server_protocol = "" }, J, Q) -- cut off before its protocol was known
  check(counts(m) == "none=1 q_none=1 q_seen=2 seen=16", "qtp: " .. counts(m))
  -- the run: counted from the last batch seen
  see(m, {}, nil)
  check(m.stats().fp_seen.none_run == 2, "two in a row")
  for _ = 1, 16 do see(m, {}, J) end
  check(m.stats().fp_seen.none_run == 0 and m.stats().fp_seen.none == 2, "a batch seen ends the run")
  m = world(fp("on"))
  see(m, { is_panel_listener_port = "1" }, J)
  see(m, { is_panel_listener_port = "1" }, J)
  see(m, { is_panel_listener_port = "1" }, nil)
  check(counts(m) == "panel=2 panel_none=1" and m.stats().fp_seen.panel_none_run == 1, "the panel: " .. counts(m))

  -- the tls_fp tuple (F5)
  local T = "1|TLSv1.3|A:B|X25519|h2|HTTP/2.0|."
  local function tuples(m)
    local out = {}
    for k, v in pairs((m.stats().fp_seen or {}).tuple or {}) do if v ~= 0 then out[#out + 1] = k .. "=" .. v end end
    table.sort(out)
    return table.concat(out, " ")
  end
  local function tup(m, port, v, e)
    var.is_panel_listener_port, var.cfm_tls_tuple = port, e
    m.tuple_count(ngx.var, v)
  end
  m = world(fp("on")) -- an edge with the JA4 and no tuple
  tup(m, "0", T, nil)
  check(m.stats().fp_seen.tuple == nil and counts(m) == "", "no tuple in this cfm-edge: nothing counted")
  decoded["fp-tuple"] = { v = 1, fp = { state = "on", tuple = true } }
  m = world("fp-tuple")
  for _ = 1, 15 do tup(m, "0", T, T) end
  check(tuples(m) == "", "counted by 16: " .. tuples(m))
  tup(m, "0", T, T)
  tup(m, "0", nil, nil) -- plain HTTP
  tup(m, "0", nil, "")
  check(tuples(m) == "same=16" and #logs == 0, "the same: " .. tuples(m))
  tup(m, "0", T, (T:gsub("X25519", "x25519")))
  check(tuples(m) == "bad_at=1000 differ=1 same=16", "a byte apart: " .. tuples(m))
  check(#logs == 1 and logs[1]:find("(tuple_differ", 1, true) and logs[1]:find("byte 15, field 4: lua=34 bytes, ", 1, true)
    and logs[1]:find("|x25519|", 1, true), "it is told: " .. tostring(logs[1]))
  tup(m, "0", T, T .. "|x")
  check(#logs == 1 and tuples(m) == "bad_at=1000 differ=2 same=16", "once per worker")
  tup(m, "0", T, nil)
  check(#logs == 2 and logs[2]:find("(tuple_lua", 1, true) and logs[2]:find("edge=none", 1, true), "the Lua alone: " .. tostring(logs[2]))
  tup(m, "0", nil, T)
  check(#logs == 3 and logs[3]:find("(tuple_edge", 1, true) and logs[3]:find("lua=none edge=34 bytes", 1, true), "the edge alone: " .. tostring(logs[3]))
  for _ = 1, 16 do tup(m, "1", T, T) end
  tup(m, "1", T, "1|")
  tup(m, "1", T, "")
  tup(m, "1", nil, T)
  check(tuples(m) == "bad_at=1000 differ=2 edge=1 lua=1 panel_differ=1 panel_edge=1 panel_lua=1 panel_same=16 same=16", "all: " .. tuples(m))
  check(#logs == 6, "the panel's are told too: " .. #logs)
  -- two long lists that part at their end: the line still says how
  m = world("fp-tuple")
  local L = "1|TLSv1.3|" .. ("ABCDEF:"):rep(140)
  tup(m, "0", L .. "GH:TRUNC|X|h2|HTTP/2.0|.", L .. "TRUNC|X|h2|HTTP/2.0|.")
  check(#logs[1] < 700 and logs[1]:find("GH:TRUNC", 1, true) and logs[1]:find("ABCDEF:TRUNC", 1, true) and logs[1]:find("field 3", 1, true), "long: " .. logs[1])
  m = world("fp-tuple")
  tup(m, "0", T, T .. "|x")
  check(logs[1]:find("lua=34 bytes", 1, true) and logs[1]:find("edge=36 bytes", 1, true), "a field too many: " .. logs[1])
  for i = #logs, 1, -1 do logs[i] = nil end
  ngx.shared.cfm_metrics = nil
  tup(m, "0", T, T)
  see(m, {}, J)
  check(m.stats().fp_seen == nil and #logs == 0, "without the dict: nothing, and no error")
end

if fails > 0 then
  io.stderr:write(fails .. " cfm_native test(s) failed\n")
  os.exit(1)
end
print("ok: cfm_native says only what the table says")
