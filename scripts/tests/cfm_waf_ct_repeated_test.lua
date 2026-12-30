-- Rule 613 (WAF_CT_ANOMALY:CT_REPEATED): more than one Content-Type line is a 403 through cfm.lua, which
-- hands the engine a header that Lua has as a table. What else such a request hits, and who has the
-- headline, is cfm-edge's.
local H = dofile("scripts/tests/cfm_lua_harness.lua")
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

H.real_waf()
H.engine.says(function(q)
  local ct = q.headers["content-type"]
  return { type(ct) == "table" and #ct > 1 and { 613, "CT_REPEATED" } or nil }
end)
local FORM = "application/x-www-form-urlencoded"
local MP = "multipart/form-data; boundary=x"

local function edge(ct, joined)
  return H.run{ method = "POST", uri = "/contact", args = "", body = "a=1",
    headers = { ["content-type"] = ct, ["user-agent"] = "Mozilla/5.0", host = "shop.example" },
    vars = { http_content_type = joined, http_content_length = "3" } }
end
do
  local r = edge({ FORM, MP }, FORM .. ", " .. MP)
  check(r.ok and r.exited == 403 and r.action == "block",
    "cfm.lua: refused (ok=" .. tostring(r.ok) .. " exit=" .. tostring(r.exited) .. " err=" .. tostring(r.err) .. ")")
  r = edge(FORM, FORM)
  check(r.ok and r.exited ~= 403, "cfm.lua: one line is served (exit=" .. tostring(r.exited) .. ")")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_ct_repeated_test: ok")
