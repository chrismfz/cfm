-- cfm-edge keeps a site from setting or deleting the challenge's cookies
-- (cfm_clear_guard; its NATIVE-CLEARANCE.md, C5). What is ours of it: the directive is
-- on in both web servers and nothing turns it off, no location replaces the HTTPS
-- server's Lua header filter, and every cookie the challenge sets is one that
-- cfm-edge takes out (the lines both repositories test).

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function read(path)
  local fh = assert(io.open(path, "r"), path)
  local s = fh:read("*a"); fh:close()
  return s
end

local conf = read("configs/cfm-edge.conf")
for listen, filters in pairs({ ["listen 9080;"] = 0, ["listen 9043 ssl;"] = 1 }) do
  local i = conf:find(listen, 1, true)
  check(i ~= nil, listen .. " server found")
  if i then
    local body = conf:sub(i, conf:find("\n    server {", i, true) or #conf)
    check(body:find("\n        cfm_clear_guard on;\n", 1, true) ~= nil, listen .. " cfm_clear_guard on, at server level")
    check(select(2, body:gsub("\n%s*cfm_clear_guard%s", "")) == 1, listen .. " and nothing that turns it off")
    -- a location-level header_filter_by_lua* replaces the server's for that location
    local server, other = 0, 0
    for line in body:gmatch("[^\n]+") do
      local ind, rest = line:match("^(%s*)(header_filter_by_lua[%w_]*)")
      if rest then
        if ind == "        " and rest == "header_filter_by_lua_block" then server = server + 1 else other = other + 1 end
      end
    end
    check(server == filters and other == 0, listen .. " header filters in Lua: " .. server .. " of the server, " .. other .. " others")
  end
end

-- the names: every one Go and the panel set is in the lines cfm-edge removes
local removed = {}
for line in read("scripts/tests/fixtures/clearance_setcookies.txt"):gmatch("[^\n]+") do
  local name = line:match("^remove\t%-\t([%w_]+)=")
  if name then removed[name] = true end
end
local go, seen = read("internal/webdetector/challenge_server.go"), 0
for name in go:gmatch('Name:%s+"(cfm_[%w_]+)"') do
  seen = seen + 1
  check(removed[name], "Go sets " .. name .. ": cfm-edge must take it out")
end
check(seen >= 2, "found Go's literal cookie names (cfm_ok, cfm_chal): " .. seen)
check(go:find('return "cfm_clearance"', 1, true) and go:find('return "cfm_clearance_p" + port', 1, true),
  "clearanceCookieName still returns cfm_clearance / cfm_clearance_p<port>")
check(read("configs/lua/cfm_panel.lua"):find('return "cfm_clearance_p" .. port', 1, true), "cfm_panel.lua's scoped name")
check(removed.cfm_clearance and removed.cfm_clearance_p2083, "both are taken out")

if fails > 0 then os.exit(1) end
print("cfm_clear_guard_conf_test: ok")
