-- Rule 10043 (vBulletin runMaths, CVE-2026-61511) through cfm.lua: the exploit
-- is a POST to the forum's index.php, sent with a length or chunked, and is
-- refused either way (a .php path is always read and enforced); a normal page
-- change is not. The burn-in list is pinned in cfm_waf_chunked_body_test.lua.

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function desc(r)
  return ("ok=%s action=%s up=%s exit=%s err=%s"):format(tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.exited), tostring(r.err))
end
local CT = "application/x-www-form-urlencoded"
local PF = string.rep("((9).(1).(3))%5E((2).(0).(4)).", 300) .. "(1)"
local function post(value, chunked, pad)
  local body = pad and ("routestring=ajax/render/pagenav&x=" .. string.rep("a", pad) .. "&pagenum=" .. value) or "routestring=ajax%2Frender%2Fpagenav&pagenav%5Bpagenumber%5D=" .. value
  return H.run{ method = "POST", uri = "/forum/index.php", args = "", body = body,
    headers = { ["content-type"] = CT, ["user-agent"] = "Mozilla/5.0", host = "forum.example" },
    vars = { http_content_type = CT, http_content_length = (not chunked) and tostring(#body) or nil,
             cfm_body_buffered = chunked and "1" or "" } }
end
for _, chunked in ipairs({ false, true }) do
  local how = chunked and "chunked" or "with a length"
  local r = post(PF, chunked)
  check(r.ok and r.exited == 403 and r.action == "block", "the exploit, " .. how .. ": blocked (" .. desc(r) .. ")")
  for _, pad in ipairs({ 30000, 60000, 1100000 }) do
    r = post(PF, chunked, pad)
    check(r.ok and r.exited == 403 and r.action == "block", pad .. " bytes of padding, " .. how .. ": blocked (" .. desc(r) .. ")")
  end
  r = post("3", chunked)
  check(r.ok and r.exited ~= 403 and r.action ~= "block", "a page change, " .. how .. ": served (" .. desc(r) .. ")")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_vbulletin_runmaths_e2e_test: ok")
