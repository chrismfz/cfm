-- cfm_waf_excluded: cfm-edge's answer to what is excluded from the WAF, as skip_for() hands it on; that no answer
-- excludes nothing, and is counted and said; and what cfm.lua does with each.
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

local say, told = nil, nil
local fake = { cfm_waf_excluded_v1 = function(_, inp, out)
  told = { flags = inp.flags, host = ffi.string(inp.host.data, inp.host.len), uri = ffi.string(inp.uri.data, inp.uri.len), sizes = inp.size == ffi.sizeof(inp) and out.size == ffi.sizeof(out) }
  if say == "raise" then error("on purpose") end
  if type(say) == "number" then return say end
  out.critical, out.n = say.critical and 1 or 0, #say
  for i, id in ipairs(say) do out.ids[i - 1] = id end
  return 0
end }

local function ids(t) local l = {} for id in pairs(t or {}) do l[#l + 1] = id end table.sort(l) return table.concat(l, ",") end
local function got(all, skip, critical) return tostring(all) .. " " .. (skip and ids(skip) or "-") .. " " .. tostring(critical) end

-- an older cfm-edge: nothing is known, so every rule runs, and it is said
x._restart({})
eq("an older cfm-edge", got(x.skip_for("a.gr", "/")), "false - false")
eq("it is counted", x.stats().none .. "/" .. x.stats().none_at, "1/1000")
eq("and logged", logged[1], "[cfm_waf] kind=waf_excludes_unknown cfm-edge does not say what is excluded from the WAF: every rule runs (one line per 300 s; `cfm edge check`)")

x._restart(fake)
say = -1
eq("no file", got(x.skip_for("a.gr", "/")), "false - false")
say = "raise"
eq("one that raises", got(x.skip_for("a.gr", "/")), "false - false")
eq("a call that is none", got(x.skip_for(nil, "/")), "false - false")
eq("all of them", x.stats().none .. "/" .. x.stats().failed .. "/" .. #logged, "3/1/1")

say = { 402, 415, critical = true }
local all, skip, critical = x.skip_for("a.gr", "/x", true)
eq("rules and critical", got(all, skip, critical), "false 402,415 true")
eq("what it is asked", told.host .. told.uri .. told.flags .. tostring(told.sizes), "a.gr/x1true")
say = { 1 * 65536, 402 + 5 * 65536 }
eq("what a rule does here stays above its number", got(x.skip_for("a.gr", "/")), "false 65536,328082 false")
say = { 404 }
x.skip_for("b.gr", "/", false)
eq("an answer outlives the next question", ids(skip), "402,415")
eq("another's client", told.flags, 0)
say = { critical = true }
eq("the owner's switch", got(x.skip_for("a.gr", "/")), "false - true")
say = 1
eq("the whole WAF", got(x.skip_for("a.gr", "/")), "true - false")
say = {}
eq("nothing", got(x.skip_for("a.gr", "/")), "false - false")
for _ = 1, 129 do x.skip_for("a.gr", "/") end
local s = x.stats()
eq("the counts", ("%s %d %d %d %d"):format(s.by, s.all, s.critical, s.rules, s.neither), "native 1 2 2 128")

-- ── the real cfm.lua ─────────────────────────────────────────────────────────
do
  local H = dofile("scripts/tests/cfm_lua_harness.lua")
  local function run(answer, vars)
    local seen = { calls = 0 }
    local real = package.loaded.cfm_waf_excluded
    package.loaded.cfm_waf_excluded = { skip_for = function(...)
      seen.asked = { n = select("#", ...), ... }
      return answer[1], answer[2], answer[3]
    end }
    local r = H.run{ host = "shop.gr", uri = "/api/x", vars = vars, waf_fake = {
      enabled = function() return true end,
      check = function(ctx) seen.calls, seen.ctx = seen.calls + 1, ctx return false end,
      should_push = function() return false end, also_rule_ids = function() return {} end } }
    package.loaded.cfm_waf_excluded = real
    eq("cfm.lua runs: " .. tostring(r.err), r.ok, true)
    eq("the daemon is not asked for a list", r.rpcs:find("waf_excludes", 1, true), nil)
    return seen
  end
  local seen = run({ false, nil, false })
  eq("cfm.lua: nothing excluded", seen.calls .. tostring(seen.ctx.skip_rule_ids) .. tostring(seen.ctx.critical_only), "1nilnil")
  eq("cfm.lua: asked with", seen.asked.n .. seen.asked[1] .. seen.asked[2], "3shop.gr/api/x")
  eq("cfm.lua: the whole WAF off", run({ true, nil, false }).calls, 0)
  seen = run({ false, { [402] = true }, true })
  eq("cfm.lua: a rule and the owner's switch", seen.calls .. ids(seen.ctx.skip_rule_ids) .. tostring(seen.ctx.critical_only), "1402true")

  -- without the module (a half-installed package): the WAF runs, whole
  package.preload.cfm_waf_excluded = function() error("not there") end
  local real, calls = package.loaded.cfm_waf_excluded, 0
  package.loaded.cfm_waf_excluded = nil
  local r = H.run{ host = "shop.gr", uri = "/", waf_fake = { enabled = function() return true end,
    check = function(ctx) calls = calls + (ctx.skip_rule_ids == nil and 1 or 100) return false end,
    should_push = function() return false end, also_rule_ids = function() return {} end } }
  package.loaded.cfm_waf_excluded, package.preload.cfm_waf_excluded = real, nil
  eq("cfm.lua without it", tostring(r.ok) .. calls, "true1")
end

if fails > 0 then os.exit(1) end
print("ok: what is excluded from the WAF, as cfm-edge says it")
