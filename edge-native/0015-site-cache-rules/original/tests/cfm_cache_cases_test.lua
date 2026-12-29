-- cfm_cache.lua gives the answers of fixtures/site_cache_cases.txt, the file cfm-edge's cfm_cache crate is
-- held to (cache_cases.lua). A rule that changes: change both, then the file's answers.
package.path = "configs/lua/?.lua;scripts/tests/?.lua;" .. package.path
local c = require "cache_cases"
local n, bad = 0, 0
for line in io.lines("scripts/tests/fixtures/site_cache_cases.txt") do
  if line ~= "" and line:sub(1, 1) ~= "#" then
    n = n + 1
    local ask, want = line:match("^(.*\t)([^\t]*)$")
    local got = c.answer(ask)
    if got ~= want then bad = bad + 1; io.stderr:write("FAIL: " .. line .. "\n   now: " .. got .. "\n") end
  end
end
assert(n > 300, "only " .. n .. " cases")
if bad > 0 then os.exit(1) end
print("cfm_cache_cases_test: ok (" .. n .. ")")
