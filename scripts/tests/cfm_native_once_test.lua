-- What cfm-edge's functions are declared by is declared once a worker. cfm.lua and cfm_panel.lua are loaded anew for each request: a declaration in
-- there adds to LuaJIT's table of C types each time, and once that is full nothing can be declared, or asked of the WAF, until a reload.
-- Run: luajit scripts/tests/cfm_native_once_test.lua   (from the repo root)
local fails = 0
local function check(ok, what)
  if not ok then fails = fails + 1; io.stderr:write("FAIL: " .. what .. "\n") end
end

for _, f in ipairs { "cfm.lua", "cfm_panel.lua" } do
  local h = assert(io.open("configs/lua/" .. f))
  for l in h:lines() do
    check(not l:gsub("%-%-.*", ""):find("cdef", 1, true), f .. " declares by itself: " .. l)
  end
  h:close()
end

-- a stand-in for the edge: how often is something declared, and what is asked
local declared, asked = 0, {}
local real = require "ffi"
package.loaded.ffi = setmetatable({
  cdef = function() declared = declared + 1 end,
  C = setmetatable({}, { __index = function(_, k)
    if k == "cfm_waf_seen_v1" then return function(host, n) asked[#asked + 1] = host .. n return host == "none.gr" and 0 or 1 end end
    error("missing symbol " .. k)
  end }),
}, { __index = real })
_G.ngx = { var = {}, time = os.time, log = function() end, WARN = 5 }
package.loaded["cjson.safe"] = { decode = function() end, encode = function() end }
package.path = "configs/lua/?.lua;" .. package.path
local native = require "cfm_native"
local before = declared
for _ = 1, 100000 do native.waf_seen("a.gr") end
check(declared == before + 1, "declared " .. declared - before .. " times for 100,000 requests")
check(#asked == 100000 and asked[1] == "a.gr4", "each is counted")
check(native.waf_seen("a.gr") == true and native.waf_seen("none.gr") == false, "what cfm-edge does not count, the Lua does")

package.loaded.cfm_native = nil
package.loaded.ffi.C = setmetatable({}, { __index = function() error("missing symbol") end })
native = require "cfm_native"
before = declared
for _ = 1, 1000 do check(native.waf_seen("a.gr") == false, "an older cfm-edge counts nothing") end
check(declared == before + 1, "an older cfm-edge: declared once")

if fails > 0 then io.stderr:write(fails .. " failure(s)\n") os.exit(1) end
print("ok cfm_native_once_test")
