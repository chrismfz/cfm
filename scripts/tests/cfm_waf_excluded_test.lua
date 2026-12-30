-- cfm_waf_excluded: cfm-edge's answer to what is excluded from the WAF, as ask() hands it on, and the comparison
-- with the Lua's (cfm_waf_excl), which decides: what is counted, and that a difference counts only when it stands.
package.path = "configs/lua/?.lua;" .. package.path
local fails = 0
local function eq(name, got, want)
  if got ~= want then
    fails = fails + 1
    io.stderr:write(("FAIL %s: got %s, want %s\n"):format(name, tostring(got), tostring(want)))
  end
end

local clock, store, logged = 1000, {}, {}
local dict = {
  get = function(_, k) return store[k] end, set = function(_, k, v) store[k] = v return true end,
  add = function(_, k, v) if store[k] ~= nil then return false, "exists" end store[k] = v return true end,
  incr = function(_, k, n) if store[k] == nil then return nil, "not found" end store[k] = store[k] + n return store[k] end,
}
_G.ngx = { time = function() return clock end, now = function() return clock end, WARN = 1, ERR = 0,
  log = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end, shared = { cfm_metrics = dict }, var = {}, ctx = {} }
package.loaded["resty.core.base"] = { get_request = function() return nil end }
local ffi = require("ffi")
local x = require("cfm_waf_excluded")

local say, told, asks = nil, nil, 0
local fake = { cfm_waf_excluded_v1 = function(_, inp, out)
  asks = asks + 1
  told = { flags = inp.flags, host = ffi.string(inp.host.data, inp.host.len), uri = ffi.string(inp.uri.data, inp.uri.len), sizes = inp.size == ffi.sizeof(inp) and out.size == ffi.sizeof(out) }
  if type(say) == "number" then return say end
  out.critical, out.n = say.critical and 1 or 0, #say
  for i, id in ipairs(say) do out.ids[i - 1] = id end
  return 0
end }

-- an older cfm-edge: nothing is asked, nothing counted
x._restart({})
x.compare("a.gr", "/", false, false, nil, false)
eq("an older cfm-edge", x.stats(), nil)
eq("and no answer", x.ask("a.gr", "/"), nil)

x._restart(fake)
local function ids(t) local l = {} for id in pairs(t or {}) do l[#l + 1] = id end table.sort(l) return table.concat(l, ",") end
say = { 402, 415, critical = true }
local all, skip, critical = x.ask("a.gr", "/x", true)
eq("rules and critical", tostring(all) .. " " .. ids(skip) .. " " .. tostring(critical), "false 402,415 true")
eq("what it is asked", told.host .. told.uri .. told.flags .. tostring(told.sizes), "a.gr/x1true")
local before = skip
say = { 404 }
x.ask("b.gr", "/")
eq("an answer outlives the next question", ids(before), "402,415")
say = {}
all, skip, critical = x.ask("a.gr", "/")
eq("nothing", tostring(all) .. tostring(skip) .. tostring(critical), "falsenilfalse")
say = 1
eq("the whole WAF", x.ask("a.gr", "/"), true)
say = -1
eq("not reported", x.ask("a.gr", "/"), nil)

-- the same: counted by what it was
local function compare(a, s, c, uri) x.compare("a.gr", uri or "/x", false, a, s, c) end
say = 1; compare(true)
say = { 402 }; compare(false, { [402] = true }, false)
say = { 402, critical = true }; compare(false, { [402] = true }, true)
say = { critical = true }; compare(false, nil, true)
say = {}
for _ = 1, 130 do compare(false, nil, false) end
local s = x.stats()
eq("the same", ("%d %d %d %d %d %d"):format(s.all, s.rules, s.critical, s.neither, s.once, s.differ), "1 1 2 128 0 0")
say = -1; compare(false, nil, false)
eq("no answer", x.stats().none, 1)

-- a difference: the Lua is behind for some seconds
say = { 402 }
compare(false, nil, false)
clock = clock + 10
compare(false, nil, false)
eq("seen once, and not yet a difference", x.stats().once .. "/" .. x.stats().differ, "1/0")
compare(false, { [402] = true }, false) -- it caught up
clock = clock + 20
compare(false, nil, false)
eq("begun anew", x.stats().once .. "/" .. x.stats().differ, "2/0")
clock = clock + 25
compare(false, nil, false)
eq("it stands", x.stats().differ .. "/" .. x.stats().differ_at, "1/1055")
eq("a line in the log", logged[1], "[cfm_waf] kind=waf_excludes_differ lua=neither native=402 host=a.gr uri=/x (one line per 300 s; the Lua decides)")
compare(false, nil, false)
eq("one line", #logged, 1)
clock = clock + 400
compare(false, nil, false)
eq("one long gone begins anew", x.stats().once, 3)
-- another path meanwhile is its own
compare(false, nil, false, "/y")
eq("by request", x.stats().once, 4)
-- a sender with ever new paths does not grow it
for i = 1, 1000 do compare(false, nil, false, "/" .. i) end
eq("no end", x.stats().once, 1004)

if fails > 0 then os.exit(1) end
print("ok: cfm-edge's answer to what is excluded, and its comparison with the Lua's")
