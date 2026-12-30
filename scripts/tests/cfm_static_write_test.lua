-- The static-asset locations of cfm-edge.conf (css, js, fonts, images, maps)
-- skip cfm.lua. Only a read may stay there: a site that rewrites unknown files
-- to index.php runs PHP for `POST /x.js`, so its body used to reach the
-- application without meeting the WAF (found 2026-12-22 on a vBulletin forum).
-- cfm-edge decides which requests leave it (cfm_flow; its tests/t/cfm_flow.t). This
-- pins that both locations have it, and the @cfm_static_write location it leaves for:
-- `location /`'s proxying, cfm.lua inherited from the server.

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

-- ── cfm-edge has the static path (cfm_flow) ─────────────────────────────────
local statics = find_all("\n        location ~* \"^(?!.*\\.(?:phtml")
check(#statics == 2, "2 static-asset locations (got " .. #statics .. ")")
for i, a in ipairs(statics) do
  local d = directives(block_at(a + 1))
  check(d["cfm_flow static @cfm_static_write;"], "location " .. i .. ": cfm_flow, and where what is no read goes")
  for l in pairs(d) do check(not l:find("_by_lua", 1, true), "location " .. i .. ": no Lua of its own") end
end
check(#find_all("cfm_flow static") == 2, "and nowhere else")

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
