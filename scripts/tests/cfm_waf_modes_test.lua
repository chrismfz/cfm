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
-- the parts of a reason, but never the name of a header, which is the client's
check(tm(702, "TUNNEL:UP", "challenge_v2", "WAF_C2:TUNNEL:UP") == "block", "a part of the reason")
check(tm(702, nil, "challenge_v2", "WAF_C2:TUNNEL:CAP:x=1") == "logonly", "without a tag, the reason")
check(tm(328, "JNDI:HDR:DATE", "block", "WAF_CVE:LOG4SHELL:JNDI:HDR:DATE") == "block", "328: a header named DATE")
check(tm(328, "DATE", "block", "WAF_CVE:LOG4SHELL:DATE") == "logonly", "328: the tag DATE")
check(tm(101, "ANY", "block") == "block" and tm(999, "ANY", "block") == "block", "a rule without modes of tags")

-- 310, 329 and 702 are cfm-edge's engine's alone
local finds = { { "cmd=", 310, "CMD_CMD" }, { 'b=o:8:"', 329, "PLAIN" }, { "rentry.co/", 702, "RENTRY" },
                { "pastebin.com/raw/", 702, "PASTEBIN_RAW" } }
-- a held block waits for an armed one: 310 (held) and a later armed rule on one request
local function run(w, args)
  dofile("scripts/tests/waf_engine_stub.lua").finds(finds)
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

-- one tag of a rule that has no code of its own for it (docs/waf.md's example), its ban held;
-- the same without it
local part = {}
for id, r in pairs(shipped) do part[id] = r end
part[702] = { name = "rule_c2_tunnel", mode = "challenge_v2", hold = true, modes = { RENTRY = "block" } }
local plain = {}
for id, r in pairs(shipped) do plain[id] = r end
plain[702] = { name = "rule_c2_tunnel", mode = "challenge_v2" }
local link, other = "u=https://rentry.co/abc/raw", "u=https://pastebin.com/raw/abc"
_, reason, action = run(load(), link)
check(tostring(reason):find("RENTRY") and action == "block", "702 as shipped: " .. tostring(action))
_, reason, action = run(load(plain), link)
check(tostring(reason):find("RENTRY") and action == "challenge_v2", "702 without it: " .. tostring(reason) .. " " .. tostring(action))
_, reason, action = run(load(part), link)
check(tostring(reason):find("RENTRY") and action == "block", "its tag blocks: " .. tostring(reason) .. " " .. tostring(action))
_, reason, action = run(load(part), other)
check(tostring(reason):find("PASTEBIN_RAW") and action == "challenge_v2", "another tag does not: " .. tostring(reason) .. " " .. tostring(action))
_, reason, action = run(load(part, { rule_c2_tunnel = "logonly" }), link)
check(action == "logonly", "lowered here, the tag with it: " .. tostring(action))
_, reason = run(load(part), link .. "&b=O:8:\"stdClass\":0:{}")
check(tostring(reason):find("^WAF_RCE"), "and held, it is behind an armed block: " .. tostring(reason))

-- 10038, which is held, stands behind 10030, which bans
local w = load()
dofile("scripts/tests/waf_engine_stub.lua").says({ { 10030, "POST_RENDER" }, { 10038, "SOURCE_DATA" } })
local json = '{"address":{"totalsReader":{"sourceData":{"data":"x"}}},"a":{"#post_render":["x"]}}'
local got = { w.check({ uri = "/rest/V1/guest-carts/abc/estimate-shipping-methods", raw_uri = "/rest/V1/guest-carts/abc/estimate-shipping-methods",
  args = "", method = "POST", host = "t.example", ip = "192.0.2.1", cookie = "", body = json,
  headers = { ["user-agent"] = "Mozilla/5.0", accept = "*/*", ["accept-language"] = "el", ["content-type"] = "application/json",
    ["content-length"] = tostring(#json) } }) }
local order = {}
for _, v in ipairs(got) do
  if type(v) == "table" then for _, h in ipairs(v) do if type(h) == "table" and h.waf_rule_id then order[#order + 1] = h.waf_rule_id end end end
end
local at = {}
for i, id in ipairs(order) do at[id] = at[id] or i end
check(at[10030] and at[10038] and at[10030] < at[10038], "10030 in front of 10038: " .. table.concat(order, ","))

-- of two held ones, that of the late group (10028) stands where it is found, in front of one that
-- waited for the group's end (10038)
dofile("scripts/tests/waf_engine_stub.lua").says({ { 10038, "XML_ENTITY" }, { 10028, "XML_ENTITY" } })
local xml = '<!doctype r [<!ENTITY a "b">]><custom_options><extension_attributes><file_info>x</file_info></extension_attributes></custom_options>'
local _, first, _, _, both = w.check({ uri = "/rest/V1/guest-carts/a/items", raw_uri = "/rest/V1/guest-carts/a/items",
  args = "", method = "POST", host = "t.example", ip = "192.0.2.1", cookie = "", body = xml,
  headers = { ["user-agent"] = "Mozilla/5.0", accept = "*/*", ["accept-language"] = "el", ["content-type"] = "text/xml",
    ["content-length"] = tostring(#xml) } })
order = {}
for _, h in ipairs(both or {}) do order[#order + 1] = h.waf_rule_id end
check(table.concat(order, ",") == "10028,10038", "10028 in front of 10038: " .. table.concat(order, ",") .. " " .. tostring(first))

-- a rule that ships disabled does nothing here, whatever the engine finds, and what the operator
-- switches on does (the engine itself runs none that is disabled in its file)
local off = {}
for id, r in pairs(shipped) do off[id] = r end
off[702] = { name = "rule_c2_tunnel", mode = "disabled" }
_, reason = run(load(off), other)
check(not tostring(reason):find("^WAF_C2"), "disabled: " .. tostring(reason))
_, reason = run(load(off, { rule_c2_tunnel = "block" }), other)
check(tostring(reason):find("^WAF_C2"), "switched on here: " .. tostring(reason))

print(fails == 0 and ("ok: cfm_waf modes (" .. n .. ")") or (fails .. " failed"))
os.exit(fails == 0 and 0 or 1)
