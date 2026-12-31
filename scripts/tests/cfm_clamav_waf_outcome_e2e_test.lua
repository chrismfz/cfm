-- cfm.lua tells the ClamAV scan what the WAF did with the same request
-- (docs/clamav.md "What the WAF did"); a blocked upload is never scanned.

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local real = H.real_waf()
local function run(verdict)
  local calls = {}
  local fake = setmetatable({}, { __index = real })
  fake.check = function()
    if verdict == "raise" then error("boom") end
    if not verdict then return false, nil, nil, nil end
    return true, "WAF_T:X", 60, verdict, { { waf_rule_id = 402, action = verdict, reason = "WAF_T:X" } }, 402
  end
  if verdict == "disabled" then fake.enabled = function() return false end end
  local r = H.run{ method = "POST", uri = "/wp-admin/async-upload.php", args = "", body = "x",
    headers = { ["content-type"] = "multipart/form-data; boundary=b", ["user-agent"] = "Mozilla/5.0", host = "h.example" },
    vars = { http_content_type = "multipart/form-data; boundary=b", http_content_length = "1" },
    waf_fake = fake, fail_open = true,
    clamav = { init = function() end, notify = function(...) calls[#calls + 1] = { select(2, ...) } end } }
  return calls, r
end
local function want(verdict, reason, action, rule)
  local c, r = run(verdict)
  check(r.ok, tostring(verdict) .. ": " .. tostring(r.err))
  check(#c == 1 and c[1][1] == reason and c[1][2] == action and c[1][3] == rule,
        tostring(verdict) .. ": " .. #c .. " call(s), got " .. tostring(c[1] and c[1][1]) .. " / " ..
        tostring(c[1] and c[1][2]) .. " / " .. tostring(c[1] and c[1][3]))
end
want(nil, nil, "none", nil)
want("logonly", "WAF_T:X", "logonly", 402)
want("challenge", "WAF_T:X", "challenge", 402)
want("challenge_v2", "WAF_T:X", "challenge_v2", 402)
want("challenge_click", "WAF_T:X", "challenge_click", 402)
want("raise", nil, "off", nil)
-- some of the WAF's rules are off for the site: "no rule matched" would mislead
local wx = require("cfm_waf_excluded")
local skip_for = wx.skip_for
wx.skip_for = function() return false, nil, true end -- the owner's WAF switch
want(nil, nil, "partial", nil)
wx.skip_for = function() return false, { [401] = true }, false end -- a rule exclude
want(nil, nil, "partial", nil)
want("logonly", "WAF_T:X", "logonly", 402)
want("raise", nil, "off", nil)
wx.skip_for = skip_for
check(#(run("block")) == 0, "a blocked upload is not scanned")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_clamav_waf_outcome_e2e_test: ok")
