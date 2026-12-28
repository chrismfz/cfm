-- The modes of cfm_waf_modes.lua (written from configs/cfm-waf.rules): a rule's as shipped,
-- a tag's own, what an operator's override does to both, a held block's place, and a rule
-- that ships disabled.
package.path = "configs/lua/?.lua;" .. package.path

local fails, n = 0, 0
local function check(ok, what)
  n = n + 1
  if not ok then fails = fails + 1; print("FAIL: " .. what) end
end

_G.ngx = _G.ngx or { log = function() end, WARN = 1, ERR = 2, INFO = 3, now = os.time, time = os.time,
  var = {}, ctx = {}, re = { find = function() end, match = function() end }, null = {} }

-- cfm_waf loaded anew with these modes and overrides
local function load(modes, override)
  for _, m in ipairs({ "cfm_waf", "cfm_waf_modes", "cfm_waf_config", "cfm_waf_native_request" }) do package.loaded[m] = nil end
  if modes then package.loaded.cfm_waf_modes = modes end
  if override then package.loaded.cfm_waf_config = override end
  local ok, waf = pcall(require, "cfm_waf")
  assert(ok, waf)
  return waf
end

local shipped = dofile("configs/lua/cfm_waf_modes.lua")
local waf = load()
for id, r in pairs(shipped) do
  check(waf.CFG == nil or waf.CFG[r.name] == r.mode, id .. ": the CFG has its mode")
end

-- tag_mode
local modes = {}
for id, r in pairs(shipped) do modes[id] = r end
modes[702] = { name = "rule_c2_tunnel", mode = "challenge_v2",
  modes = { UP = "block", CAP = "logonly", ["MID+IN_APP"] = "logonly", SAME = "challenge_v2" } }
local tm = load(modes)._tag_mode
local want = {
  -- tag, the rule's mode here, the mode of the hit
  { "UP", "challenge_v2", "block" }, { "CAP", "challenge_v2", "logonly" }, { "OTHER", "challenge_v2", "challenge_v2" },
  { "UP:x-a", "challenge_v2", "block" }, { "UP+IN_APP", "challenge_v2", "block" }, { "UP+IN_APP:x", "challenge_v2", "block" },
  { "MID+IN_APP", "challenge_v2", "logonly" }, { "MID+IN_APP:x", "challenge_v2", "logonly" }, { "MID", "challenge_v2", "challenge_v2" },
  { "UPPER", "challenge_v2", "challenge_v2" },
  -- the operator raised it: the caps stay
  { "UP", "block", "block" }, { "CAP", "block", "logonly" }, { "SAME", "block", "challenge_v2" }, { "OTHER", "block", "block" },
  -- and lowered it: nothing stays above
  { "UP", "logonly", "logonly" }, { "CAP", "logonly", "logonly" }, { "SAME", "logonly", "logonly" }, { "UP", "challenge", "challenge" },
  { "UP", "disabled", "disabled" }, { "CAP", "disabled", "disabled" },
}
for _, w in ipairs(want) do
  local got = tm(702, w[1], w[2])
  check(got == w[3], w[1] .. " at " .. w[2] .. ": " .. tostring(got) .. ", want " .. w[3])
end
check(tm(101, "ANY", "block") == "block" and tm(999, "ANY", "block") == "block", "a rule without modes of tags")

-- a held block waits for an armed one: 310 (held) and a later armed rule on one request
local function run(w, args)
  local hit, reason, _, action = w.check({ uri = "/x", raw_uri = "/x", args = args, method = "GET", host = "t.example",
    ip = "192.0.2.1", headers = { ["user-agent"] = "Mozilla/5.0", accept = "*/*", ["accept-language"] = "el", referer = "https://t.example/" },
    cookie = "" })
  return hit, reason, action
end
local cmd, later = "cmd=cat%20/etc/passwd", 'b=O:8:"stdClass":0:{}'
local _, reason, action = run(load(), cmd)
check(tostring(reason):find("^WAF_CMD_PARAM") and action == "block", "310 alone blocks: " .. tostring(reason))
_, reason = run(load(), cmd .. "&" .. later)
check(not tostring(reason):find("^WAF_CMD_PARAM"), "310 is held, so the armed rule has the headline: " .. tostring(reason))
local armed = {}
for id, r in pairs(shipped) do armed[id] = r end
armed[310] = { name = "rule_cmd_params", mode = "block" }
_, reason = run(load(armed), cmd .. "&" .. later)
check(tostring(reason):find("^WAF_CMD_PARAM"), "not held, it is the first block: " .. tostring(reason))

-- a rule that ships disabled: not run, and the operator's switch asks the Lua
local off = {}
for id, r in pairs(shipped) do off[id] = r end
off[310] = { name = "rule_cmd_params", mode = "disabled" }
_, reason = run(load(off), cmd)
check(not tostring(reason):find("^WAF_CMD_PARAM"), "disabled: " .. tostring(reason))
_, reason = run(load(off, { rule_cmd_params = "block" }), cmd)
check(tostring(reason):find("^WAF_CMD_PARAM"), "switched on here: " .. tostring(reason))

print(fails == 0 and ("ok: cfm_waf modes (" .. n .. ")") or (fails .. " failed"))
os.exit(fails == 0 and 0 or 1)
