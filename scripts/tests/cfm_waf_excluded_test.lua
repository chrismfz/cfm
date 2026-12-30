-- cfm_waf_excluded: cfm-edge's answer to what is excluded from the WAF, as ask() hands it on, and the comparison
-- with the Lua's (cfm_waf_excl), which decides: what is counted, and that only answers from the same list are compared.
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

local say, told, seq = nil, nil, 7
local fake = { cfm_waf_excluded_v1 = function(_, inp, out)
  told = { flags = inp.flags, host = ffi.string(inp.host.data, inp.host.len), uri = ffi.string(inp.uri.data, inp.uri.len), sizes = inp.size == ffi.sizeof(inp) and out.size == ffi.sizeof(out) }
  out.seq = seq
  if say == "raise" then error("on purpose") end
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
eq("the whole WAF, and of which list", tostring(x.ask("a.gr", "/")) .. select(4, x.ask("a.gr", "/")), "true7")
say = -1
eq("not reported", x.ask("a.gr", "/"), nil)

-- a new worker, before it has read the file: no fault
say = -1
for _ = 1, 64 do x.compare("a.gr", "/", false, false, nil, false, 7) end
eq("not yet", x.stats().none .. "/" .. x.stats().behind, "0/64")
x._restart(fake)
for k in pairs(store) do store[k] = nil end

-- the same: counted by what it was
local function compare(a, s, c, of) x.compare("a.gr", "/x", false, a, s, c, of == nil and 7 or of or nil) end
say = 1; compare(true)
say = { 402 }; compare(false, { [402] = true }, false)
say = { 402, critical = true }; compare(false, { [402] = true }, true)
say = { critical = true }; compare(false, nil, true)
say = {}
for _ = 1, 130 do compare(false, nil, false) end
local s = x.stats()
eq("the same", ("%d %d %d %d %d %d"):format(s.all, s.rules, s.critical, s.neither, s.behind, s.differ), "1 1 2 128 0 0")
say = -1; compare(false, nil, false)
eq("no answer", x.stats().none, 1)

-- not the same list: the Lua is behind for some seconds, or has none
say = { 402 }
for _ = 1, 32 do
  compare(false, nil, false, 6)
  compare(false, nil, false, false)
end
eq("nothing to compare", x.stats().behind .. "/" .. x.stats().differ, "64/0")
compare(false, nil, false, 0)
eq("nor with a list that the daemon has not written yet", x.stats().differ, 0)

-- the same list, and another answer: a difference at once, on any request, as many as there are
compare(false, nil, false)
eq("it counts", x.stats().differ .. "/" .. x.stats().differ_at, "1/1000")
eq("a line in the log", logged[1], "[cfm_waf] kind=waf_excludes_differ lua=neither native=402 host=a.gr uri=/x (one line per 300 s; the Lua decides)")
for i = 1, 1000 do x.compare("a.gr", "/" .. i, false, false, nil, false, 7) end
eq("each of them", x.stats().differ, 1001)
eq("one line", #logged, 1)

-- it never raises, and says that it did
say = "raise"
eq("no error comes out", pcall(x.compare, "a.gr", "/", false, false, nil, false, 7), true)
eq("and it is counted", x.stats().failed, 1)

if fails > 0 then os.exit(1) end
print("ok: cfm-edge's answer to what is excluded, and its comparison with the Lua's")
