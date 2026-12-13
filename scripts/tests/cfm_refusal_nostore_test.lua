-- Structural test: every refusal of one client the edge answers with a 403
-- carries Cache-Control: private, no-store. A shared cache in front (a CDN:
-- the edge ban answers only proxied clients; Cloudflare also proxies the panel
-- ports) that kept such a 403 would serve it to every other visitor of the URL.
--   cfm.lua         every 403 goes through exit_refused, which sets the header;
--   cfm_edgeban.lua static_gate sets it before its ngx.exit(403);
--   cfm_panel.lua   deny sets it before its ngx.exit(ngx.HTTP_FORBIDDEN).
-- Static reading with "--" line comments dropped (a comment can neither satisfy
-- nor trip a check). It pins the plain spellings, not a computed status.

local fails = 0
local function check(c, m)
  if c then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. m .. "\n")
end

local function lines_of(path)
  local f = assert(io.open(path, "rb"))
  local out = {}
  for l in f:lines() do
    -- drop a "--" comment (not inside a string on the lines checked here)
    out[#out + 1] = (l:gsub("%-%-.*$", ""))
  end
  f:close()
  return out
end

local HDR = 'ngx.header["Cache-Control"] = "private, no-store"'
local REFUSE = { "ngx.exit(CFG.block_code)", "ngx.exit(403)", "ngx.exit(ngx.HTTP_FORBIDDEN)",
  "ngx.exit(ngx.HTTP_FORBIDDEN )" }

-- cfm.lua: no bare refusal exit; the one ngx.exit(code) is exit_refused's.
do
  local L = lines_of("configs/lua/cfm.lua")
  local helper_at, helper_hdr, exit_code = nil, false, 0
  for i, l in ipairs(L) do
    for _, r in ipairs(REFUSE) do
      check(not l:find(r, 1, true), "cfm.lua:" .. i .. " refuses without exit_refused: " .. r)
    end
    if l:find("local function exit_refused(code)", 1, true) then helper_at = i end
    if l:find("ngx.exit(code)", 1, true) then
      exit_code = exit_code + 1
      check(helper_at and i - helper_at <= 3, "cfm.lua:" .. i .. " ngx.exit(code) outside exit_refused")
    end
    if helper_at and i > helper_at and i <= helper_at + 3 and l:find(HDR, 1, true) then
      helper_hdr = true
    end
  end
  check(helper_at ~= nil, "cfm.lua: exit_refused not found")
  check(helper_hdr, "cfm.lua: exit_refused does not set " .. HDR)
  check(exit_code == 1, "cfm.lua: expected one ngx.exit(code), found " .. exit_code)
  local uses = 0
  for _, l in ipairs(L) do
    if l:find("exit_refused(CFG.block_code)", 1, true) then uses = uses + 1 end
  end
  check(uses >= 10, "cfm.lua: expected >= 10 exit_refused(CFG.block_code), found " .. uses)
end

-- cfm_edgeban.lua / cfm_panel.lua: the header within the 6 lines before each 403.
for _, f in ipairs({ "configs/lua/cfm_edgeban.lua", "configs/lua/cfm_panel.lua" }) do
  local L = lines_of(f)
  local seen = 0
  for i, l in ipairs(L) do
    for _, r in ipairs(REFUSE) do
      if l:find(r, 1, true) then
        seen = seen + 1
        local ok = false
        for j = math.max(1, i - 6), i - 1 do
          if L[j]:find(HDR, 1, true) then ok = true end
        end
        check(ok, f .. ":" .. i .. " 403 without " .. HDR)
      end
    end
  end
  check(seen >= 1, f .. ": no 403 exit found (the test no longer reads it)")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_refusal_nostore_test: ok")
