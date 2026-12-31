-- [webdetector] WAF_TEST_IPS at the edge (docs/waf.md "Testing the WAF from
-- your own address"): cfm_bridge_cfg reads the published set, cfm_waf formats
-- the verdict a test address is told (X-CFM-WAF), and cfm.lua skips the push
-- cooldown and sets the header only for a test address. Run with:
--   luajit scripts/tests/cfm_waf_test_ips_test.lua

package.path = "configs/lua/?.lua;" .. package.path
local fake_now = 1000
_G.ngx = {
  now           = function() return fake_now end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR = 0, WARN = 1, INFO = 2, NOTICE = 3,
}

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- ── cfm_bridge_cfg: the set, as Go writes it ────────────────────────────────
local PATH = "/var/lib/cfm/lua/cfm_bridge_config.lua"
local fixture
local real_loadfile = loadfile
_G.loadfile = function(path)
  if path == PATH then
    if fixture == nil then return nil, "no such file" end
    return assert((loadstring or load)(fixture))
  end
  return real_loadfile(path)
end
local fc = require "cfm_filecache"
local bc = require "cfm_bridge_cfg"
local function load_cfg(src)
  fake_now = fake_now + 60
  fc.entries[PATH] = nil
  fixture = src
  return bc.get()
end

local cfg = load_cfg(nil)
check(type(cfg.waf_test_ips) == "table" and next(cfg.waf_test_ips) == nil, "missing file: an empty set")
cfg = load_cfg('return { clearance_refresh = true }')
check(type(cfg.waf_test_ips) == "table" and next(cfg.waf_test_ips) == nil, "older daemon (no field): an empty set")
cfg = load_cfg('return { clearance_refresh = true, waf_test_ips = { ["203.0.113.7"] = true, ["2001:db8::1"] = true, }, }')
check(cfg.waf_test_ips["203.0.113.7"] == true and cfg.waf_test_ips["2001:db8::1"] == true, "the published addresses")
check(cfg.waf_test_ips["203.0.113.8"] == nil, "nobody else")
cfg = load_cfg('return { waf_test_ips = { "203.0.113.7", ["x"] = 1, [5] = true, ["198.51.100.1"] = true } }')
check(cfg.waf_test_ips["198.51.100.1"] == true, "a well-formed entry kept")
check(cfg.waf_test_ips["203.0.113.7"] == nil and cfg.waf_test_ips["x"] == nil and cfg.waf_test_ips[5] == nil,
      "anything not `[\"addr\"] = true` dropped")
cfg = load_cfg('return { waf_test_ips = "203.0.113.7" }')
check(type(cfg.waf_test_ips) == "table" and next(cfg.waf_test_ips) == nil, "a non-table field: an empty set")

-- ── cfm_waf.test_verdict ────────────────────────────────────────────────────
local waf = require "cfm_waf"
check(waf.test_verdict(false, nil, nil, nil) == "none", "no hit: none")
check(waf.test_verdict(true, 401, "block", { { waf_rule_id = 401, action = "block" } }) == "401:block",
      "the headline alone")
local v = waf.test_verdict(true, 401, "block", {
  { waf_rule_id = 402, action = "block" }, { waf_rule_id = 401, action = "block" },
  { waf_rule_id = 418, action = "logonly" }, { waf_rule_id = 402, action = "block" },
  { waf_rule_id = 0 }, { waf_rule_id = nil },
})
check(v == "401:block,402:block,418:logonly", "headline first, then the others once each (got " .. v .. ")")
check(waf.test_verdict(true, 418, nil, nil) == "418:challenge", "no action: the cfm.lua default, challenge")
v = waf.test_verdict(true, 401, 'block\r\nSet-Cookie: x', { { waf_rule_id = 402, action = "lo g\n" } })
check(not v:find("[^%w_:,]"), "only word characters reach the header (got " .. v .. ")")
local many = {}
for i = 1, 40 do many[i] = { waf_rule_id = 100 + i, action = "logonly" } end
v = waf.test_verdict(true, 1, "block", many)
local n = select(2, v:gsub(",", ",")) + 1
check(n <= 17, "bounded: the headline and at most 16 others (got " .. n .. ")")

-- ── cfm.lua (structural: it needs nginx to run) ─────────────────────────────
do
  local f = assert(io.open("configs/lua/cfm.lua", "r"))
  local src = f:read("*a"); f:close()
  check(src:find("((_bridge_cfg.waf_test_ips or {})[ip]\n                                or waf.should_push(SH, ip, reason, waf_action, waf_rule_id,\n                                                       waf.site_own and waf.site_own(waf_action, waf_rule_id, waf_hits)))", 1, true) ~= nil,
        "cfm.lua: a test address skips the push cooldown, nobody else does")
  check(src:find('if waf_ran and waf.test_verdict and (_bridge_cfg.waf_test_ips or {})[ip] then\n      ngx.header["X-CFM-WAF"] = waf.test_verdict(hit, waf_rule_id, waf_action, waf_hits)', 1, true) ~= nil,
        "cfm.lua: X-CFM-WAF only for a test address, after the WAF ran")
  local _, n_hdr = src:gsub('X%-CFM%-WAF"%]', "")
  check(n_hdr == 1, "cfm.lua sets X-CFM-WAF in one place only (got " .. n_hdr .. ")")
end

if fails > 0 then
  io.stderr:write(("cfm_waf_test_ips tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: WAF_TEST_IPS at the edge (bridge set, verdict header, push cooldown)")
