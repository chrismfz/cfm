-- What cfm-edge needs of a worker's Lua to do a request with a body itself (its NATIVE-FLOW.md, step 5.6): how far the WAF reads one of each type, told once
-- (cfm_waf_budgets_v1), and one count for both of the login that passes after its challenge (cfm_waf_spare_v1).

_G.ngx = { now = function() return 1000 end, decode_base64 = function() end, log = function() end, ERR = 0, WARN = 1, INFO = 2 }
package.path = "configs/lua/?.lua;" .. package.path
package.loaded["resty.core.base"] = { get_request = function() end }

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local told, order, says, asked
local warned
local function none() return 0 end
local engine = setmetatable({
  cfm_waf_decide_v1 = none, cfm_waf_loaded_v1 = function() return 1 end, cfm_waf_v1 = function() return 25 end, cfm_waf_node_v1 = function() return 1 end,
  cfm_waf_told_v1 = function() order = order .. "t" end,
  cfm_waf_budgets_v1 = function(of, n)
    order, told = order .. "b", {}
    for i = 0, n - 1 do told[i + 1] = tonumber(of[i]) end
  end,
  cfm_hit_told_v1 = function() order = order .. "h" end, cfm_hit_hold_v1 = none, cfm_hit_said_v1 = none,
  cfm_waf_spare_v1 = function(c, n, secs) check(#c == n, "the length is the text's") asked[#asked + 1] = c .. " " .. secs return says end,
}, { __index = function(_, k) error("missing declaration for symbol '" .. k .. "'") end })

local function load_waf(own, functions)
  for _, m in ipairs({ "cfm_waf", "cfm_waf_native_request", "cfm_waf_config", "cfm_waf_util" }) do package.loaded[m] = nil end
  package.preload["cfm_waf_config"] = own and function() return own end or nil
  local waf, native = require("cfm_waf"), require("cfm_waf_native_request")
  native._restart(functions or engine)
  told, order, asked = nil, "", {}
  native.begin()
  return waf
end
local function list() return told and table.concat(told, ",") or "nothing" end

load_waf()
check(list() == "2048,8192,32768,16384,16384,32768", "any other, a form, JSON, XML, multipart, the second look: " .. list())
check(order == "tbh", "once, and before it may do a hit: " .. order)
load_waf({ body_scan_budget = { urlencoded = 9, other = 7 }, body_scan_wide = 0 })
check(list() == "7,9,7,7,7,0", "a type the node does not name has the one of any other, and no second look: " .. list())
load_waf({ body_scan_budget = { urlencoded = 1e12 }, body_scan_wide = 1e12 })
check(list() == "2048,1000000000,2048,2048,2048,32768", "what fits a number there, and no more than is read: " .. list())
local old = setmetatable({}, { __index = function(_, k) if k == "cfm_waf_budgets_v1" or k == "cfm_waf_spare_v1" then error("no symbol") end return engine[k] end })
load_waf(nil, old)
check(told == nil and order == "th", "an older cfm-edge: the rest is told all the same: " .. order)

local waf = load_waf()
says = 1
check(waf.spare("2001:db8::/64", 20) == true and asked[1] == "2001:db8::/64 20", "the first passes")
says = 0
check(waf.spare("192.0.2.1", 20) == false, "the next does not")
says = -3
check(waf.spare("192.0.2.1", 20) == nil, "not counted: not known, and the dict has it")
check(waf.spare("192.0.2.1", 1.5) == nil and #asked == 3, "a window that cfm-edge does not take is not asked about")
check(load_waf(nil, old).spare("192.0.2.1", 20) == nil, "an older cfm-edge: not known")

-- cfm.lua goes by it, and by the dict only where it does not know
local src = assert(io.open("configs/lua/cfm.lua")):read("*a")
local cut = assert(src:match("\n(      local spared = false\n.-\n      end\n)      if abh and ngx%.ctx%.cfm_resumed_post then note"), "the login that came back, in cfm.lua")
local f = assert(loadstring("local abh, waf, SH, ngx, count_key, ip = ...\n" .. cut .. "\nreturn spared"))
for _, x in ipairs({ { true, true, 0 }, { false, false, 0 }, { nil, "dict", 1 }, { "older", "dict", 1 } }) do
  local adds = 0
  local w = { auth_window_sec = function() return 20 end, spare = x[1] ~= "older" and function(c, s) check(c == "key" and s == 20, "whom it asks about") return x[1] end or nil }
  local got = f(true, w, { add = function(_, k, _, s) adds = adds + 1 check(k == "abrs|key" and s == 20, "the dict's key") return "dict" end }, { ctx = { cfm_resumed_post = true } }, function() return "key" end, "192.0.2.1")
  check(got == x[2] and adds == x[3], "cfm.lua: " .. tostring(x[1]) .. " gave " .. tostring(got) .. ", " .. adds)
end
check(f(true, waf, nil, { ctx = {} }, nil, "") == false and f(nil, waf, nil, { ctx = { cfm_resumed_post = true } }, nil, "") == false, "one that did not come back, or is none too many, is not counted")

-- what the node sets for a challenged form (cfm_post_told_v1), told once in a worker
local said
local real = require("ffi")
local function post(functions, cfg)
  local C = setmetatable(functions, { __index = function(_, k) error("missing declaration for symbol '" .. k .. "'") end })
  package.loaded.ffi = setmetatable({ C = C, cdef = function() end, new = real.new }, { __index = real })
  package.loaded.cfm_post = nil
  said, warned = {}, 0
  ngx.log = function() warned = warned + 1 end
  local m = require("cfm_post")
  m.tell(cfg) m.tell(cfg)
  package.loaded.ffi = real
  return table.concat(said, "; ")
end
pcall(real.cdef, "typedef struct { const unsigned char *data; size_t len; } cfm_post_str_t;")
local function all() return { cfm_post_keep_v1 = none, cfm_post_back_v1 = none, cfm_post_same_v1 = none, cfm_post_told_v1 = function(...) said[#said + 1] = table.concat({ ... }, " ") end } end
local function set(on, longest, secs) return { post_resume_enable = on, post_resume_max_len = longest, post_resume_ttl_sec = secs } end
for _, x in ipairs({ { set(true, 524288, 90), "1 524288 90", 0 }, { set(false, 65536, 30), "0 65536 30", 0 }, { set(true, 2000000, 7200), "1 2000000 3600", 1 }, { set(true, -1, 0), "1 0 1", 0 },
  { set(true, nil, 90), "", 0 } }) do
  local got = post(all(), x[1])
  check(got == x[2] and warned == x[3], "the forms: " .. x[2] .. ", not " .. got .. " (" .. warned .. " warned)")
end
local older = all() older.cfm_post_told_v1 = nil
check(post(older, set(true, 524288, 90)) == "", "an older cfm-edge: nothing is told, and nothing breaks")
check(src:find("if post_ok and post_native.tell then pcall(post_native.tell, CFG) end", 1, true), "cfm.lua tells it")

if fails > 0 then
  io.stderr:write("cfm_native_bodies tests: " .. fails .. " FAILED\n")
  os.exit(1)
end
print("ok: what cfm-edge is told of bodies, and the login that passes after its challenge")
