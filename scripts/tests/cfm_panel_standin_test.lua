-- configs/lua/cfm_panel.lua, what is left of it: with the listeners of any CFM before, the request has cPanel's address and goes there.
-- Run: luajit scripts/tests/cfm_panel_standin_test.lua   (from the repo root)
local function run(var)
  _G.ngx = { var = var }
  dofile("configs/lua/cfm_panel.lua")
  return var
end
-- until 2027-01-01: `set $cfm_pass "";` and `proxy_pass $cfm_pass;`, where an empty one is a 500
local v = run({ cfm_upstream = "cfm_panel_2083", cfm_panel_origin = "https://127.0.0.1:2083", cfm_pass = "" })
assert(v.cfm_pass == "https://127.0.0.1:2083" and v.cfm_upstream == "cfm_panel_origin", "the address")
-- whatever it says already stays
assert(run({ cfm_panel_origin = "a", cfm_pass = "b" }).cfm_pass == "b")
print("cfm_panel_standin_test: ok")
