-- Tests for cfm_geo reading both GeoLite2-City.mmdb schemas CFM installs.
--
-- The MaxMind updater installs IPLocate's free ip-to-country database under the
-- GeoLite2-City.mmdb name when no MaxMind account is configured. Its records are
-- FLAT ({country_code = "GR", country_name = "Greece"}), not MaxMind's nested
-- {country = {iso_code = "GR"}}. cfm_geo read only the nested field, so on such
-- a node every lookup returned "" — as a RESOLVED answer, cached like a real
-- "no country". Both schemas must read, on both lua-resty-maxminddb backends.

_G.ngx = {
  now  = function() return 1000 end,
  log  = function() end,
  WARN = 1, ERR = 2, INFO = 3,
}

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

package.path = "configs/lua/?.lua;" .. package.path

-- Records as the two databases return them (IPLocate's as measured on the real
-- 2026-09-22 ip-to-country file).
local records = {
  ["94.68.42.127"] = { country = { iso_code = "GR", names = { en = "Greece" } } },    -- MaxMind
  ["1.1.1.1"]      = { continent_code = "OC", country_code = "AU", country_name = "Australia" }, -- IPLocate
  ["5.5.5.5"]      = { country_code = "de" },                                          -- lower-case flat
  ["9.9.9.9"]      = { country = { names = { en = "?" } } },                          -- nested, no iso_code
  ["0.0.0.0"]      = {},                                                               -- no country at all
}

local function run(backend_name, backend)
  package.loaded["resty.maxminddb"] = backend
  package.loaded["cfm_geo"] = nil
  local geo = require("cfm_geo")
  check(geo.mode() == backend_name, backend_name .. ": backend detected")

  local cc, ok = geo.country("94.68.42.127")
  check(cc == "GR" and ok == true, backend_name .. ": MaxMind nested schema reads GR, resolved")
  cc, ok = geo.country("1.1.1.1")
  check(cc == "AU" and ok == true, backend_name .. ": IPLocate flat schema reads AU, resolved (got '" .. tostring(cc) .. "')")
  cc = geo.country("5.5.5.5")
  check(cc == "DE", backend_name .. ": flat country_code is upper-cased")
  cc, ok = geo.country("9.9.9.9")
  check(cc == "" and ok == true, backend_name .. ": nested record without iso_code is a resolved ''")
  cc, ok = geo.country("0.0.0.0")
  check(cc == "" and ok == true, backend_name .. ": record with no country is a resolved ''")
end

run("init_lookup", {
  init   = function(_) return true end,
  lookup = function(ip) return records[ip] or {} end,
})

run("new_object", {
  new = function(_)
    return { lookup = function(_, ip) return records[ip] or {} end }
  end,
})

-- "not found" is how lua-resty-maxminddb says "no record": an answer, cached,
-- and no failure. Any other error is one.
local function no_record(backend_name, backend)
  package.loaded["resty.maxminddb"] = backend
  package.loaded["cfm_geo"] = nil
  local warned = 0
  ngx.log = function() warned = warned + 1 end
  local geo = require("cfm_geo")
  local cc, ok = geo.country("192.0.2.1")
  check(cc == "" and ok == true and warned == 0 and geo.info().error == nil, backend_name .. ": no record is a resolved '', no warning")
  cc, ok = geo.country("bad")
  check(cc == "" and not ok and warned == 1, backend_name .. ": a failed lookup is not resolved, and warned of")
  check(tostring(geo.info().error):find("lookup failed", 1, true), backend_name .. ": info keeps the error")
  ngx.log = function() end
end
local function miss(ip)
  if ip == "bad" then return nil, "lookup failed: corrupt" end
  return nil, "not found"
end
no_record("init_lookup", { init = function() return true end, lookup = miss })
no_record("new_object", { new = function() return { lookup = function(_, ip) return miss(ip) end } end })

-- build(): the open database's build_epoch, from its metadata.
local function db(bytes) return ("x"):rep(200000) .. "\171\205\239MaxMind.comOLD\171\205\239MaxMind.com\233\75" .. "build_epoch" .. bytes .. "\77database_type" end
local real_open, content = io.open, {}
io.open = function(path, mode)
  if not path:find("%.mmdb$") then return real_open(path, mode) end
  local c = table.remove(content, 1)
  if not c then return nil end
  local f = real_open(os.tmpname(), "w+b")
  f:write(c)
  return f
end
local function build_of(before, after)
  content = { before, after }
  package.loaded["resty.maxminddb"] = { init = function() return true end, lookup = function() return {} end }
  package.loaded["cfm_geo"] = nil
  local geo = require("cfm_geo")
  geo.country("192.0.2.1")
  return geo.build()
end
local A = db("\4\2\105\76\128\0")                       -- uint64 in 4 bytes, as MaxMind writes it
local B = db("\8\2\0\0\0\0\105\76\128\0")               -- in 8: more than a date needs, not read
local C = db("\196\105\76\128\1")                         -- uint32
local T = 105 * 16777216 + 76 * 65536 + 128 * 256
check(build_of(A, A) == T, "build: uint64 (got " .. tostring(build_of(A, A)) .. ")")
check(build_of(C, C) == T + 1, "build: uint32")
check(build_of(A, C) == nil, "build: the file changed while it was opened, so unknown")
check(build_of(B, B) == nil and build_of("junk", "junk") == nil and build_of(db("\4"), db("\4")) == nil, "build: unreadable is unknown")
check(build_of(nil, nil) == nil, "build: no file")
io.open = real_open

if fails > 0 then
  io.stderr:write(fails .. " cfm_geo schema test(s) failed\n")
  os.exit(1)
end
print("cfm_geo schema tests: OK")
