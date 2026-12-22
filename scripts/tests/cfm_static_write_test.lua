-- The static-asset locations of cfm-edge.conf (css, js, fonts, images, maps)
-- skip cfm.lua. Only a read may stay there: a site that rewrites unknown files
-- to index.php runs PHP for `POST /x.js`, so its body used to reach the
-- application without meeting the WAF (found 2026-12-22 on a vBulletin forum).
-- This runs the locations' real access block with a stub ngx, and pins the
-- @cfm_static_write location it leaves for: `location /`'s proxying, cfm.lua
-- inherited from the server.

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local f = assert(io.open("configs/cfm-edge.conf", "r"))
local conf = f:read("*a")
f:close()

-- A location's text, from its opening line to the closing brace at the same
-- indent.
local function block_at(s)
  local e = assert(conf:find("\n        }\n", s, true), "unclosed location")
  return conf:sub(s, e + 10)
end
local function find_all(plain)
  local out, pos = {}, 1
  while true do
    local a, b = conf:find(plain, pos, true)
    if not a then return out end
    out[#out + 1] = a
    pos = b + 1
  end
end
-- Its directives, comments and layout aside.
local function directives(block)
  local d = {}
  for line in block:gmatch("[^\n]+") do
    line = line:gsub("%s+#.*$", ""):gsub("^%s*#.*$", ""):gsub("^%s+", ""):gsub("%s+", " "):gsub(" $", "")
    if line ~= "" and line ~= "}" and not line:find("^location ") then d[line] = true end
  end
  return d
end

-- ── The gate: which requests leave the static path ──────────────────────────
local gates = {}
for _, a in ipairs(find_all("\n        location ~* \"^(?!.*\\.(?:phtml")) do
  local b = block_at(a + 1)
  local src = b:match("access_by_lua_block {\n(.-)\n            }\n")
  check(src ~= nil, "a static-asset location has an access block")
  gates[#gates + 1] = { src = src or "", at = a }
end
check(#gates == 2, "2 static-asset locations (got " .. #gates .. ")")

local order
package.loaded["cfm_edgeban"] = { static_gate = function() order[#order + 1] = "ban" end }
package.loaded["cfm_cache"]   = { static_gate = function() order[#order + 1] = "cache" end }
local function run(src, method, args)
  order = {}
  local target
  _G.ngx = {
    var = args or {},
    req = { get_method = function() return method end },
    exec = function(t) target = t; order[#order + 1] = "exec" end,
  }
  assert(loadstring(src))()
  return target, table.concat(order, ",")
end
for i, g in ipairs(gates) do
  for _, m in ipairs({ "GET", "HEAD", "OPTIONS" }) do
    local t, o = run(g.src, m)
    check(t == nil and o == "ban,cache", "location " .. i .. ": " .. m .. " stays static (got " .. tostring(t) .. " " .. o .. ")")
  end
  for _, m in ipairs({ "POST", "post", "PUT", "PATCH", "DELETE", "PROPFIND", "FOO" }) do
    local t, o = run(g.src, m)
    check(t == "@cfm_static_write" and o == "ban,exec",
          "location " .. i .. ": " .. m .. " goes through cfm.lua (got " .. tostring(t) .. " " .. o .. ")")
  end
  -- The GET that replays a challenged POST is cfm.lua's to turn back into one.
  check(run(g.src, "GET", { arg_cfm_rt = "abc" }) == "@cfm_static_write", "location " .. i .. ": a cfm_rt GET goes through cfm.lua")
  check(run(g.src, "GET", { arg_cfm_rt = "" }) == nil, "location " .. i .. ": an empty cfm_rt stays static")
end

-- ── The location it leaves for ──────────────────────────────────────────────
local writes = find_all("\n        location @cfm_static_write {")
local roots  = find_all("\n        location / {")
check(#writes == 2 and #roots == 2, "one @cfm_static_write and one `location /` per server")
for i = 1, math.min(#writes, #roots) do
  local w, r = directives(block_at(writes[i] + 1)), directives(block_at(roots[i] + 1))
  for d in pairs(r) do
    if d ~= 'set $cfm_micro_conf "1";' then
      check(w[d], "server " .. i .. ": @cfm_static_write has `location /`'s: " .. d)
    end
  end
  check(not w['set $cfm_micro_conf "1";'], "server " .. i .. ": @cfm_static_write is no micro-cache entry")
  check(w['set $cfm_upstream "cfm_apache";'], "server " .. i .. ": $cfm_upstream is back to the default")
  check(w["proxy_request_buffering on;"], "server " .. i .. ": the body is buffered, as $cfm_body_buffered says")
  for d in pairs(w) do
    check(not d:find("access_by_lua", 1, true), "server " .. i .. ": cfm.lua is inherited, not replaced")
    check(not d:find("proxy_cache", 1, true), "server " .. i .. ": nothing is cached from here")
  end
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_static_write_test: OK")
