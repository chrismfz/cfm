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

-- the fingerprints (NATIVE-FP.md, F2)
do
  local J, N = "t13d1517h2_8daaf6152771_bc9a4605e104", "t13d1516h2_8daaf6152771_bc9a4605e104"
  local Q = "09_0123456789ab_0123456789ab"
  local function fp(state) decoded["fp-" .. state] = { v = 1, fp = { state = state } } return "fp-" .. state end
  local function counts(m)
    local out = {}
    for k, v in pairs(m.stats().fp_compared or {}) do if v ~= 0 and k ~= "since" and k ~= "bad_at" then out[#out + 1] = k .. "=" .. v end end
    table.sort(out)
    return table.concat(out, " ")
  end
  local function see(m, over, j, n, q)
    var.server_protocol, var.is_panel_listener_port = "HTTP/2.0", "0"
    var.cfm_ja4, var.cfm_ja4n, var.cfm_qtp = nil, nil, nil
    for k, v in pairs(over) do var[k] = v or nil end
    m.fp_compare(ngx.var, j, n, q)
  end
  -- a cfm-edge without them, off, failed, or no function at all: nothing
  decoded.old = { v = 1, geo = { state = "off" } }
  for _, st in ipairs({ "old", fp("off"), fp("failed"), false }) do
    local m = world(st or nil)
    see(m, {}, J, N)
    check(m.stats().fp_compared == nil and next(dict.s) == nil, "nothing compared: " .. tostring(st))
  end
  local m = world(fp("on"))
  for _ = 1, 15 do see(m, { cfm_ja4 = J, cfm_ja4n = N }, J, N) end
  check(counts(m) == "", "the same is counted by 16: " .. counts(m))
  see(m, { cfm_ja4 = J, cfm_ja4n = N }, J, N)
  check(counts(m) == "agree=16", "agree: " .. counts(m))
  see(m, { cfm_ja4 = "", cfm_ja4n = "" }, nil, nil)
  see(m, { cfm_ja4 = J, cfm_ja4n = N }, nil, nil)
  check(counts(m) == "agree=16 native_only=1 neither=1" and #logs == 0, "one side or none: " .. counts(m))
  check(m.stats().fp_compared.bad_at == 0 and m.stats().fp_compared.since == 1000, "no trouble yet")
  -- a false of cfm_ja4's store ("not computable") is not a value
  see(m, {}, false, false, false)
  check(counts(m) == "agree=16 native_only=1 neither=2", "false: " .. counts(m))
  see(m, {}, J, N)
  check(counts(m):find("lua_only=1", 1, true) and #logs == 1, "only the Lua")
  check(logs[1]:find("kind=native_fp lua=" .. J .. "," .. N .. ",- native=-,-,-", 1, true), "the line: " .. tostring(logs[1]))
  -- ja4 the same and ja4n not; the line at most once in 30 s (the dict's ttl)
  see(m, { cfm_ja4 = J, cfm_ja4n = J }, J, N)
  check(counts(m):find("differ=1", 1, true) and #logs == 1, "ja4n alone differs")
  check(m.stats().fp_compared.bad_at == 1000, "when")
  -- HTTP/3: qtp apart, and its fault is one too
  dict.s["nfp:said"] = nil
  local h3 = { server_protocol = "HTTP/3.0", cfm_ja4 = J, cfm_ja4n = N, cfm_qtp = Q }
  see(m, h3, J, N, Q)
  see(m, { server_protocol = "HTTP/3.0", cfm_ja4 = J, cfm_ja4n = N }, J, N)
  check(counts(m):find("q_agree=1 q_neither=1", 1, true) and #logs == 1, "qtp: " .. counts(m))
  see(m, { server_protocol = "HTTP/3.0", cfm_ja4 = J, cfm_ja4n = N }, J, N, Q)
  check(counts(m):find("q_lua_only=1", 1, true) and #logs == 2, "qtp only the Lua's")
  -- a native qtp over TCP is a fault to be seen, not one to be missed
  see(m, { cfm_ja4 = J, cfm_ja4n = N, cfm_qtp = Q }, J, N)
  check(counts(m):find("q_differ=1", 1, true), "a qtp over TCP: " .. counts(m))
  -- cut off before its protocol was known: over QUIC the Lua says t, without qtp
  local was, lines = counts(m), #logs
  for _, p in ipairs({ "", false }) do
    see(m, { cfm_ja4 = "q" .. J:sub(2), cfm_ja4n = "q" .. N:sub(2), cfm_qtp = Q, server_protocol = p }, J, N)
  end
  check(counts(m) == was .. " unfinished=2" and #logs == lines, "an unfinished request: " .. counts(m))
  -- the panel ports: the Lua has no hook
  m = world(fp("on"))
  see(m, { is_panel_listener_port = "1", cfm_ja4 = J, cfm_ja4n = N }, nil, nil)
  see(m, { is_panel_listener_port = "1" }, nil, nil)
  check(counts(m) == "panel=1 panel_none=1" and #logs == 0, "the panel: " .. counts(m))
  ngx.shared.cfm_metrics = nil
  see(m, { cfm_ja4 = J, cfm_ja4n = N }, J, N)
  check(m.stats().fp_compared == nil, "without the dict: nothing, and no error")
end

if fails > 0 then
  io.stderr:write(fails .. " cfm_native test(s) failed\n")
  os.exit(1)
end
print("ok: cfm_native says only what the table says")
