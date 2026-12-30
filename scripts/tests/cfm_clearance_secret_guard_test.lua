-- cfm_clearance's validate and mint fail CLOSED on a nil or empty HMAC secret (audit F47).
--
-- The bridge token is the clearance secret, and a missing one lets requests on (F47), so
-- both run with secret=nil while it is missing. An empty key is one anybody can sign with:
-- a cookie taken under it would pass the forced-challenge gates. cfm-edge refuses it too
-- (cfm_clear, its fixture's missing_secret lines); this pins that the Lua never asks.
_G.ngx = { time = function() return 1000 end, log = function() end, ERR = 1, WARN = 2 }
package.path = "configs/lua/?.lua;" .. package.path
local cl = require("cfm_clearance")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local asked = 0
cl._set_native({
  check = function() asked = asked + 1; return "ok" end,
  mint = function() asked = asked + 1; return "made" end,
})
for _, secret in ipairs({ "", false }) do
  local sec = secret or nil
  local ok, why = cl.validate("forged", "1.2.3.4", "h.example.com", "web", sec)
  check(ok == false and why == "missing_secret", "a cookie is refused: " .. tostring(why))
  local t, err = cl.mint("1.2.3.4", "h.example.com", "web", sec, 3600)
  check(t == nil and err == "missing_secret", "none is made: " .. tostring(err))
end
check(asked == 0, "cfm-edge is not asked")
check(cl.validate("good", "1.2.3.4", "h.example.com", "web", "s") == true and asked == 1, "with a secret it is")

if fails > 0 then os.exit(1) end
io.stdout:write("ok: clearance validate/mint fail closed on a nil/empty secret (F47)\n")
