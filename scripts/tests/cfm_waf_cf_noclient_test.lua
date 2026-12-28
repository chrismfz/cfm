-- Rule 337 (rule_cf_noclient, logonly): a request from a Cloudflare address
-- that names no real client (no CF-Connecting-IP, the Workers placeholder
-- 2a06:98c0:3600::103, or another Cloudflare address), plus the trusted-proxy
-- reader it uses (cfm_selfip.is_trusted_proxy, which parses the edge's own
-- trusted_proxies.conf). Driven through the REAL engine (waf.check), so the
-- placement at ::done:: (behind a block, headline only alone) shows here.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local selfip = require("cfm_selfip")
local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- ── The trusted-proxy reader ────────────────────────────────────────────────
local conf = [[
# Cloudflare ranges trusted to name the client (realip, CF-Connecting-IP).
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 104.16.0.0/13;
  set_real_ip_from   162.158.0.0/15 ;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2606:4700::/32;
# set_real_ip_from 8.8.8.0/24;
set_real_ip_from unix:;
set_real_ip_from 10.0.0.0/33;
set_real_ip_from 192.0.2.7;
set_real_ip_from 2001:db8::/129;
real_ip_header CF-Connecting-IP;
]]
local tmp = os.tmpname()
local f = assert(io.open(tmp, "w")); f:write(conf); f:close()
selfip.set_trusted_proxies_file_for_test(tmp)

local v4, v6 = selfip.parse_trusted_proxies(conf)
check(#v4 == 5, "parse: 5 IPv4 ranges (a commented, unix: and /33 line skipped), got " .. #v4)
check(#v6 == 3, "parse: 3 IPv6 ranges (a /129 skipped), got " .. #v6)

for _, ip in ipairs({ "104.16.0.1", "104.23.255.254", "162.159.1.2", "103.21.247.255",
                      "172.71.1.1", "192.0.2.7", "2a06:98c0:3600::103", "2A06:98C7:FFFF::1",
                      "2400:cb00:1::5", "[2606:4700::1]" }) do
  check(selfip.is_trusted_proxy(ip) == true, "trusted: " .. ip)
end
for _, ip in ipairs({ "104.24.0.1", "103.21.248.0", "8.8.8.8", "192.0.2.8", "10.0.0.1",
                      "2a06:98c8::1", "2400:cb01::1", "::ffff:104.16.0.1", "", "not-an-ip" }) do
  check(selfip.is_trusted_proxy(ip) == false, "not trusted: " .. ip)
end

-- ── The detector ────────────────────────────────────────────────────────────
local function tp(ip) return selfip.is_trusted_proxy(ip) end
local PH = "2a06:98c0:3600::103"
local dcases = {
  -- ip, peer, cf_ip, cf-worker header, want
  { "104.23.1.2", "104.23.1.2", "", nil, "NOCLIENT" },
  { "104.23.1.2", "104.23.1.2", "", "zone.example", "NOCLIENT:CFW" },
  { "2a06:98c0:3600::5", "2a06:98c0:3600::5", "", nil, "NOCLIENT" },
  { PH, "172.70.1.1", PH, nil, "WORKER" },
  { PH, "172.70.1.1", PH, "zone.example", "WORKER:CFW" },
  { "2a06:98c0:3600::7", "172.70.1.1", "2a06:98c0:3600::7", nil, "CF_CLIENT" },
  -- a real visitor behind Cloudflare: no hit
  { "94.67.11.1", "172.70.1.1", "94.67.11.1", nil, nil },
  -- a direct client: no hit, with or without its own CF headers
  { "94.67.11.1", "94.67.11.1", "", "zone.example", nil },
  { "94.67.11.1", "94.67.11.1", PH, "zone.example", nil },
  { "94.67.11.1", "94.67.11.1", "104.16.0.1", nil, nil },
  -- a Cloudflare peer whose header realip would not take (not an address)
  { "104.23.1.2", "104.23.1.2", "garbage", nil, "NOCLIENT" },
  -- unknown peer / client: no hit
  { "", "104.23.1.2", "", nil, nil },
  { "104.23.1.2", "", "", nil, nil },
}
for i, c in ipairs(dcases) do
  local hdr = { ["User-Agent"] = "x" }
  if c[4] then hdr["cf-worker"] = c[4] end
  local got = det.detect_cf_noclient(c[1], c[2], c[3], hdr, tp)
  check(got == c[5], ("detector case %d: got %s, want %s"):format(i, tostring(got), tostring(c[5])))
end
-- Unknown trust (no list) is never a hit; nor is a missing function.
check(det.detect_cf_noclient("104.23.1.2", "104.23.1.2", "", {}, function() return nil end) == nil,
  "unknown trust is no hit")
check(det.detect_cf_noclient("104.23.1.2", "104.23.1.2", "", {}, nil) == nil, "no trust function is no hit")

-- ── Through the engine ──────────────────────────────────────────────────────
local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"
local function run(uri, ip, peer, cf_ip, cfw, extra)
  local headers = {
    ["User-Agent"] = CHROME, ["Accept"] = "text/html", ["Accept-Language"] = "el-GR",
    ["Referer"] = "https://example.gr/",
  }
  if cfw then headers["cf-worker"] = cfw end
  local ctx = {
    uri = uri, args = "", method = "GET", ip = ip, peer = peer, cf_ip = cf_ip,
    headers = headers, body = "", raw_uri = uri, host = "example.gr",
  }
  for k, v in pairs(extra or {}) do ctx[k] = v end
  return waf.check(ctx)
end
local function find(hits, id)
  for _, x in ipairs(hits or {}) do if x.waf_rule_id == id then return x end end
  return nil
end

-- Alone: the headline, logonly.
do
  local hit, reason, _, action, hits, rid = run("/", "104.23.1.2", "104.23.1.2", "", "zone.example")
  check(hit == true and rid == 337 and action == "logonly" and reason == "WAF_CF_NOCLIENT:NOCLIENT:CFW",
    "alone: headline 337 logonly, got " .. tostring(rid) .. " " .. tostring(action) .. " " .. tostring(reason))
  check(#hits == 1, "alone: one hit")
end
-- Behind a block (rule 104 on /.git/HEAD): the block keeps the headline, 337 rides along.
do
  dofile("scripts/tests/waf_engine_stub.lua").says(function(e) return e.uri == "/.git/HEAD" and { { 104, "GIT" } } end)
  local hit, _, _, action, hits, rid = run("/.git/HEAD", PH, "172.70.1.1", PH, nil)
  check(hit == true and rid == 104 and action == "block", "behind 104: headline 104 block, got " .. tostring(rid))
  local x = find(hits, 337)
  check(x and x.reason == "WAF_CF_NOCLIENT:WORKER" and x.action == "logonly", "behind 104: 337 recorded")
  local also = waf.also_rule_ids(hits, rid)
  local seen = false
  for _, id in ipairs(also) do if id == 337 then seen = true end end
  check(seen, "behind 104: 337 in also_rule_ids")
end
-- A real visitor behind Cloudflare and a direct client: nothing.
do
  local hit = run("/", "94.67.11.1", "172.70.1.1", "94.67.11.1", nil)
  check(not hit, "real Cloudflare visitor: no hit")
  hit = run("/", "94.67.11.1", "94.67.11.1", "", "zone.example")
  check(not hit, "direct client: no hit")
end
-- Excluded for the vhost, or under critical_only: nothing.
do
  local hit = run("/", "104.23.1.2", "104.23.1.2", "", nil, { skip_rule_ids = { [337] = true } })
  check(not hit, "skip_rule_ids 337: no hit")
  hit = run("/", "104.23.1.2", "104.23.1.2", "", nil, { critical_only = true })
  check(not hit, "critical_only: no hit")
end
-- No trusted-proxy list on disk: unknown, no hit.
do
  selfip.set_trusted_proxies_file_for_test(tmp .. ".missing")
  check(selfip.is_trusted_proxy("104.23.1.2") == nil, "missing list: unknown")
  local hit = run("/", "104.23.1.2", "104.23.1.2", "", nil)
  check(not hit, "missing list: no hit")
  selfip.set_trusted_proxies_file_for_test(tmp)
end
os.remove(tmp)

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cf_noclient_test: ok")
