-- cfm.lua's geo_country(): the country from cfm_native, and "" for everything
-- else. A nil, an error text or a raise here would reach the decision request
-- (country=) or end the access phase.
local f = assert(io.open("configs/lua/cfm.lua", "r"))
local src = f:read("*a"); f:close()
local start = assert(src:find("local function geo_country%("), "geo_country() not found (renamed/moved?)")
local body = src:sub(start)
local stop = assert(body:find("\nend\n"), "could not delimit geo_country()")
local chunk = body:sub(1, stop + 4) .. "\nreturn geo_country"

local fails = 0
local function want(name, ok, native, expect)
  _G.native_ok, _G.native = ok, native
  local fine, got = pcall(assert(load(chunk))(), "192.0.2.1")
  if not fine or got ~= expect then
    fails = fails + 1
    io.stderr:write(("FAIL: %s: %s\n"):format(name, tostring(got)))
  end
end
local asked
want("a country", true, { country = function(ip) asked = ip; return "GR" end }, "GR")
if asked ~= "192.0.2.1" then fails = fails + 1; io.stderr:write("FAIL: the address is not passed on\n") end
want("no record", true, { country = function() return "" end }, "")
want("not known", true, { country = function() return nil end }, "")
want("it raises", true, { country = function() error("boom") end }, "")
want("an older module without it", true, {}, "")
want("no module", false, "module 'cfm_native' not found", "")
if fails > 0 then os.exit(1) end
print("ok: cfm.lua's geo_country answers a country or \"\"")
