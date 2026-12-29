-- Rules 308, 310, 321, 328, 10007 and 10038 block with their ban held in code
-- (WAFRule.HoldAutoblock). cfm.lua pushes only the headline, and the first block
-- owns it, so a held block must never take it from an armed one on the same
-- request: cfm_waf.lua's record() keeps them for after every armed block family.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local SHIPPED = waf.get_config()
local shipped = {}
for k, v in pairs(SHIPPED) do shipped[k] = v end
local function set_only(map)
  for k in pairs(shipped) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, map[k] or "disabled") end
  end
end

local function req(o)
  return { uri = o.uri or "/x", raw_uri = o.uri or "/x", args = o.args or "", method = o.method or "GET",
           ip = "203.0.113.40", cookie = "", headers = o.headers or {}, body = o.body or "",
           skip_rule_ids = o.skip, critical_only = o.critical_only, host = "www.example.test" }
end
local COSMIC = '{"address":{"totalsReader":{"collectorList":{"totalCollector":{"sourceData":{"data":"x"}}}}}}'
-- 308, 310, 321, 328 and 329 are cfm-edge's engine's alone
dofile("scripts/tests/waf_engine_stub.lua").says(function(q)
  local list, h = {}, q.headers
  if (h["user-agent"] or ""):find("() {", 1, true) then list[#list + 1] = { 308, "SHELLSHOCK_HDR", "user-agent" } end
  if q.query:find("cmd=", 1, true) then list[#list + 1] = { 310, "CMD_CMD" } end
  if (h["x-api-version"] or ""):find("${jndi:", 1, true) then list[#list + 1] = { 328, "JNDI:HDR:x-api-version" } end
  if q.query:find("${env:", 1, true) then list[#list + 1] = { 328, "ENV" } end
  if q.query:find("O:4:%22Evil", 1, true) then list[#list + 1] = { 329, "PLAIN" } end
  if h["x-forwarded-for"] then list[#list + 1] = { 321, "PROXY_HDR_SQLI_X_FORWARDED_FOR" } end
  return list
end)
local HELD = {
  { 308, "rule_shellshock", "WAF_SHELLSHOCK:", { headers = { ["user-agent"] = "() { :;}; /bin/id" } } },
  { 310, "rule_cmd_params", "WAF_CMD_PARAM:", { args = "cmd=cat%20/etc/passwd" } },
  { 321, "rule_proxy_header_sqli", "WAF_PROXY_HDR:", { headers = { ["x-forwarded-for"] = "1' or sleep(5)-- " } } },
  { 328, "rule_log4shell", "WAF_CVE:LOG4SHELL:", { headers = { ["x-api-version"] = "${jndi:ldap://x.test/a}" } }, true },
  { 10007, "rule_cve_post_smtp", "WAF_CVE:CVE_2025_11833:", { uri = "/wp-json/post-smtp/v1/get-logs" }, true },
  { 10038, "rule_cve_magento_cosmicsting", "WAF_CVE:CVE_2024_34102:",
    { uri = "/rest/all/V1/guest-carts/a/estimate-shipping-methods", method = "POST", body = COSMIC,
      headers = { ["content-type"] = "application/json", ["content-length"] = tostring(#COSMIC) } }, true },
}

local function with(o, more)
  local c = {}
  for k, v in pairs(o) do c[k] = v end
  for k, v in pairs(more) do c[k] = v end
  return c
end
local function has_hit(hits, id, action)
  for _, h in ipairs(hits or {}) do
    if tonumber(h.waf_rule_id) == id and (not action or h.action == action) then return true end
  end
  return false
end

for _, r in ipairs(HELD) do
  local id, name, family, sample, kept = r[1], r[2], r[3], r[4], r[5]
  local L = tostring(id) .. ": "
  check(shipped[name] == "block", L .. "ships at block (got " .. tostring(shipped[name]) .. ")")

  -- alone, it blocks
  set_only({ [name] = "block" })
  local hit, reason, ttl, action, hits, rid = waf.check(req(sample))
  check(hit == true and action == "block" and tonumber(rid) == id and tostring(reason):sub(1, #family) == family,
    L .. "blocks alone (got " .. tostring(reason) .. " " .. tostring(action) .. " " .. tostring(rid) .. ")")
  check(ttl == shipped.block_ttl_sec and #(hits or {}) == 1, L .. "one hit, the block's ttl")

  -- an armed block that comes after its step in check() keeps the headline,
  -- and the held hit stays in the list
  set_only({ [name] = "block", rule_php_object_injection = "block" })
  local object = "d=O:4:%22Evil%22:0:{}"  -- rule 329 (armed), after every one of the six
  hit, reason, _, action, hits, rid = waf.check(req(with(sample,
    { args = (sample.args and sample.args .. "&" or "") .. object })))
  check(reason == "WAF_RCE:PHP_OBJECT_INJECTION:PLAIN" and action == "block" and tonumber(rid) == 329,
    L .. "an armed block keeps the headline (got " .. tostring(reason) .. " " .. tostring(rid) .. ")")
  check(has_hit(hits, id, "block"), L .. "the held hit is still listed behind it")

  -- another mode is recorded as any hit
  set_only({ [name] = "logonly" })
  hit, reason, _, action, _, rid = waf.check(req(sample))
  check(hit == true and action == "logonly" and tonumber(rid) == id, L .. "logonly records logonly (got "
    .. tostring(reason) .. " " .. tostring(action) .. ")")
  set_only({ [name] = "challenge_v2" })
  hit, _, _, action = waf.check(req(sample))
  check(hit == true and action == "challenge_v2", L .. "challenge_v2 challenges (got " .. tostring(action) .. ")")

  -- a vhost's exclude, and a site owner's switch, which keeps WAF_CVE
  set_only({ [name] = "block" })
  hit = waf.check(req(with(sample, { skip = { [id] = true } })))
  check(hit ~= true, L .. "a vhost exclude drops it")
  hit, _, _, action = waf.check(req(with(sample, { critical_only = true })))
  check((hit == true and action == "block") == (kept == true), L .. "critical_only keeps it only in WAF_CVE")

  -- a later rule that raises: the request still blocks
  set_only({ [name] = "block",
             rule_xss = "challenge_v2", rule_cve_pixelyoursite_session_xss = "block" })
  local orig = det.detect_cve_pixelyoursite_session_xss
  det.detect_cve_pixelyoursite_session_xss = function() error("boom") end
  local ok
  ok, hit, reason, _, action, _, rid = pcall(waf.check, req(sample))
  check(ok and hit == true and action == "block" and tonumber(rid) == id,
    L .. "a raise behind it still blocks (got " .. tostring(ok) .. " " .. tostring(reason) .. " " .. tostring(rid) .. ")")
  check(not pcall(waf.check, req(with(sample, { skip = { [id] = true } }))), L .. "a raise with it excluded goes up")
  ok = pcall(waf.check, req(with(sample, { critical_only = true })))
  check(ok == (kept == true), L .. "a raise under critical_only blocks only for WAF_CVE")
  det.detect_cve_pixelyoursite_session_xss = orig
end

-- Two held blocks on one request: both are listed, the first is the headline.
set_only({ rule_shellshock = "block", rule_cmd_params = "block" })
do
  local _, _, _, action, hits = waf.check(req({ args = "cmd=cat%20/etc/passwd",
    headers = { ["user-agent"] = "() { :;}; /bin/id" } }))
  check(action == "block" and has_hit(hits, 308) and has_hit(hits, 310), "two held blocks are both listed")
end

-- 328's template-shaped tags stay logonly at block.
set_only({ rule_log4shell = "block" })
do
  local hit, reason, _, action = waf.check(req({ args = "x=${env:HOME}" }))
  check(hit == true and action == "logonly", "328 ENV stays logonly (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("OK: cfm_waf held blocks tests passed")
