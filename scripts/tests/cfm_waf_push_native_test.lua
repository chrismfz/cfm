-- What the daemon is told of a client's WAF hits is counted by cfm-edge, for this Lua and for the requests that it does itself (cfm_waf_push_v1; its
-- NATIVE-FLOW.md, step 5.5). should_push goes by its word, and by the dict where there is none: an older cfm-edge, no store, no room, a window that it does not take.

_G.ngx = {
  now = function() return 1000 end, decode_base64 = function() end, log = function() end, ERR = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local asked, says, added = {}, 1, {}
local engine = {
  cfm_waf_push_v1 = function(key, n, ip, ip_n, secs)
    check(#key == n and #ip == ip_n, "the lengths are the texts'")
    asked[#asked + 1] = key .. " " .. ip .. " " .. secs
    return says
  end,
  cfm_waf_push_forget_v1 = function(ip, n) check(#ip == n, "its length") asked[#asked + 1] = "forget " .. ip return says end,
  cfm_waf_pushed_v1 = function() return says end,
}
-- cfm_waf anew, with these settings of the node
local function load_waf(own, functions)
  for _, m in ipairs({ "cfm_waf", "cfm_waf_native_request", "cfm_waf_config" }) do package.loaded[m] = nil end
  package.preload["cfm_waf_config"] = own and function() return own end or nil
  local waf = require("cfm_waf")
  local native = require("cfm_waf_native_request")
  native._restart(functions)
  asked, added = {}, {}
  return waf, native
end
-- a dict that has nothing yet
local dict = { add = function(_, k, _, win) if added[k] then return false, "exists" end added[k] = win return true end }
local IP, KEY = "2001:db8::1", "wafpush|WAF_RCE#320|block|2001:db8::1"
local function push(waf) return waf.should_push(dict, IP, "WAF_RCE:X", "block", 320) end

local waf, native = load_waf(nil, engine)
says = 1
local ok, key, win = push(waf)
check(ok == true and key == KEY and win == 60, "1: it is told (" .. tostring(ok) .. " " .. tostring(key) .. " " .. tostring(win) .. ")")
says = 0
ok, key, win = push(waf)
check(ok == false and key == KEY and win == 60, "0: it is not, and the key and window are there for the comparison")
check(table.concat(asked, "; ") == KEY .. " " .. IP .. " 60; " .. KEY .. " " .. IP .. " 60", "what it is asked: " .. table.concat(asked, "; "))
check(next(added) == nil, "the dict is not asked as well, or one client has two windows")
ok = waf.should_push(dict, IP, "WAF_CART_CRAWL:CRAWLER", "logonly", 530)
check(asked[3] == "wafpush|WAF_CART_CRAWL:CRAWLER|logonly|" .. IP .. " " .. IP .. " 3600", "an hour for those families: " .. tostring(asked[3]))

for _, n in ipairs({ -1, -2, -3 }) do
  waf = load_waf(nil, engine)
  says = n
  local a, b = push(waf), push(waf)
  check(a == true and b == false and added[KEY] == 60 and #asked == 2, n .. ": the dict has it (" .. tostring(a) .. " " .. tostring(b) .. ")")
end
says = 0 -- so that going by it would show
for _, secs in ipairs({ 0.5, 1.5, 86401 }) do
  waf = load_waf({ push_cooldown_sec = secs }, engine)
  check(push(waf) == true and push(waf) == false and added[KEY] == secs and #asked == 0, "a window of " .. secs .. " is the dict's, and cfm-edge is not asked")
end
-- an older cfm-edge: no such symbol, which throws
waf, native = load_waf(nil, setmetatable({}, { __index = function(_, k) error("missing declaration for symbol '" .. k .. "'") end }))
check(push(waf) == true and push(waf) == false and added[KEY] == 60, "no symbol: the dict has it")
check(native.push_forget(IP) == nil and native.pushed() == nil, "and nothing is said of it")

waf, native = load_waf(nil, engine)
says = 1
check(native.push_forget(IP) == true and asked[1] == "forget " .. IP, "forgiven, and it had been told of lately")
says = 0
check(native.push_forget(IP) == false and native.pushed() == 0, "it had not been, and there is nobody")
says = -1
check(native.push_forget(IP) == nil and native.pushed() == nil, "no store: not known")

if fails > 0 then
  io.stderr:write("cfm_waf_push_native tests: " .. fails .. " FAILED\n")
  os.exit(1)
end
print("ok: cfm_waf should_push by cfm-edge's count, and by the dict where there is none")
