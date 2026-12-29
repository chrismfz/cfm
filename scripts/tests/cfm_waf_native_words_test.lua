-- What the log calls a hit: the tag, the value and the number that cfm-edge's engine hands
-- over (fixtures/waf_native_words.tsv, from its own tests), through RULES of
-- cfm_waf_native_request.lua.
_G.ngx = { now = function() return 1000 end, log = function() end, ERR = 0, WARN = 1, INFO = 2, ctx = {}, var = {} }
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
waf.get_config()
for i = 1, 20 do
  local n, cfg = debug.getupvalue(require("cfm_waf_native_request").init, i)
  if n == "CFG" then cfg.bad_ua_min_score = 1 end -- every score of 201's
end
local RULES = require("cfm_waf_native_request").RULES
-- how many different hits of each the fixture has
local LEAST = { [102] = 1, [103] = 1, [201] = 50, [202] = 1, [308] = 4, [321] = 4, [411] = 1, [603] = 2, [604] = 15, [607] = 3,
                [608] = 4, [609] = 2, [613] = 1, [10012] = 1, [10023] = 1, [10032] = 4 }
local fails, seen = 0, {}
local function fail(...) fails = fails + 1; io.stderr:write("FAIL: ", ..., "\n") end
for l in io.lines("scripts/tests/fixtures/waf_native_words.tsv") do
  if l:sub(1, 1) ~= "#" then
    local id, tag, value, number, want = l:match("^(%d+)\t([^:\t]+):(%x*):(%d+)\t(%S+)$")
    assert(id, "a line this test cannot read: " .. l:sub(1, 80))
    id = tonumber(id)
    value = value:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end)
    local got = RULES[id](tag, value, { ip = "192.0.2.1" }, tonumber(number)) or "nil"
    if got ~= want then fail(("%d: the hit %s %q %s reads as %s, not %s"):format(id, tag, value, number, got, want)) end
    seen[id] = (seen[id] or 0) + 1
  end
end
for id, n in pairs(LEAST) do if (seen[id] or 0) < n then fail(("rule %d: %d hits in the fixture"):format(id, seen[id] or 0)) end end
if fails > 0 then os.exit(1) end
print("cfm_waf_native_words_test: ok")
