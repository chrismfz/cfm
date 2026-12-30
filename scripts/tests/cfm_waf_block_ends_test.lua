-- What a block does, for every rule: how long its ban's ttl is, and
-- that it ends the check, so that a rule behind it has no part in the answer. (Its reason and its
-- gates are cfm_waf_engine_alone_test.lua's and cfm_waf_native_test.lua's.) The rules that go on after
-- their block are named here: a `goto done` lost, or put in, shows.
_G.ngx = { now = function() return 1000 end, decode_base64 = function() return nil end, log = function() end,
           ERR = 0, WARN = 1, INFO = 2, ctx = {}, var = {} }
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local engine = dofile("scripts/tests/waf_engine_stub.lua")
local cfg = waf.get_config()
local fails = 0
local function check(c, m) if c then return end; fails = fails + 1; io.stderr:write("FAIL: " .. m .. "\n") end

local name = {}
for l in io.lines("internal/webdetector/waf_rule_ids.go") do
  local id, n = l:match("{ID: (%d+), Name: \"([%w_]+)\"")
  if id then name[tonumber(id)] = n end
end
-- what the engine says of a rule whose site reads its tag, its value or its number
local SAYS = {
  [201] = { "UA_TOOL", "", 99 }, [337] = { "NOCLIENT", "", 1 }, [418] = { "PAST_PHP_TAG_FILE" }, [511] = { "AUTH_WP_XMLRPC_PINGBACK", "", 1 },
  [510] = { "AUTH_WP_XMLRPC_MULTICALL" }, [10045] = { "CALL" }, [10042] = { "OVERSIZE" }, [403] = { "OBFUSCATED_0001" }, [405] = { "OBFUSCATED_0001" },
  [312] = { "PAY_SEMI_CMD" }, [313] = { "PAY_PIPE_WGET" }, [314] = { "PAY_PIPE_CURL" }, [315] = { "PAY_PIPE_BASH" }, [316] = { "PAY_PIPE_SH" },
  [317] = { "PAY_BACKTICK" },
}
local WHERE = { [414] = { "/index.php", "option=com_x&task=asset.upload" } }
local WITH = { [613] = 604, [333] = 329 } -- the rule that has to be on for it, and as high
local LAST = 104 -- a rule at the end of check()
local function run(id, second)
  for k in pairs(cfg) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  waf.set_rule(name[id], "block")
  if WITH[id] then waf.set_rule(name[WITH[id]], "block") end
  local s = SAYS[id] or { "X" }
  engine.says({ { id, s[1], s[2], s[3] }, second and { LAST, "ENV" } or nil })
  if second then waf.set_rule(name[LAST], "block") end
  local at = WHERE[id] or { "/x", "" }
  local hit, reason, ttl, action, hits, rid = waf.check({ uri = at[1], raw_uri = at[1], args = at[2], method = "POST", ip = "203.0.113.7", peer = "203.0.113.7",
    host = "shop.example", cookie = id == 333 and "wordpress_logged_in_a=1" or "", body = "a=1", headers = { ["user-agent"] = "Mozilla/5.0", ["content-type"] = "multipart/form-data; boundary=b" } })
  local ids = {}
  for _, h in ipairs(hits or {}) do ids[h.waf_rule_id] = h end
  return hit, reason, ttl, action, ids, rid
end

local GONE = {}
-- 502, 501 and 512 have cases of their own (cfm_waf_native_request_test.lua), the others are no
-- match of one request or one part of it
local APART = { [LAST] = true, [501] = true, [502] = true, [512] = true, [427] = true, [428] = true, [441] = true,
                [442] = true, [443] = true, [444] = true, [614] = true }
for id in pairs(require("cfm_waf_modes")) do if not APART[id] then GONE[#GONE + 1] = id end end
table.sort(GONE)
local on, other_ttl, silent = {}, {}, {}
for _, id in ipairs(GONE) do
  local hit, _, ttl, action, ids = run(id)
  if not (hit and ids[id] and action == "block") then silent[#silent + 1] = id .. ":" .. tostring(action)
  elseif ttl ~= cfg.block_ttl_sec then other_ttl[#other_ttl + 1] = id .. ":" .. tostring(ttl) end
  local _, _, _, _, both = run(id, true)
  if both[LAST] then on[#on + 1] = id end
end
local function is(got, want, what) got = table.concat(got, " "); check(got == want, what .. ": " .. got .. ", not " .. want) end
check(#GONE == 131, "the rules: " .. #GONE)
is(silent, "", "rules that did not block here")
is(other_ttl, "306:600 337:600 510:1800 801:600", "blocks with a ttl of their own (id:seconds)")
-- 334 to 336, 420, 530, 531, 612 and 613 stand behind 104, 337, 439 and 445 to 447 are recorded last
is(on, "334 335 336 337 420 439 445 446 447 530 531 612 613", "blocks that 104 is still recorded after")

if fails > 0 then io.stderr:write(fails .. " failure(s)\n"); os.exit(1) end
print("cfm_waf_block_ends_test: ok")
