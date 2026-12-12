-- A challenged POST that cfm.lua stores for replay (store_post_resume, the 303
-- to /__cfm_challenge?next=…cfm_rt=…) never reaches the origin, so its log
-- line must not read as one that did. Both challenge_resume returns (Step 2,
-- a WAF challenge; Step 3, an IP / vhost / rule challenge) label it
-- $cfm_upstream = "cfm_challenge_resume". Before, they
-- kept the server's default "cfm_apache" (form-abuse.md §1.1).
--
-- Runs the real configs/lua/cfm.lua under a mocked ngx (cfm_lua_harness.lua).

package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local H = dofile("scripts/tests/cfm_lua_harness.lua")

local function desc(r)
  return ("ok=%s action=%s up=%s pass=%s redirect=%s err=%s"):format(tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.pass), tostring(r.redirected), tostring(r.err))
end

local BODY = "email=a%40b.c&register=1"
-- A browser's headers, so the real WAF lets the POST through (an empty UA
-- with no Accept and no Referer is rule 201's challenge, which would answer
-- at Step 2 and never reach Step 3's decision).
local function post(extra, vars)
  local v = { content_type = "application/x-www-form-urlencoded", content_length = tostring(#BODY),
              http_content_type = "application/x-www-form-urlencoded", http_content_length = tostring(#BODY),
              server_port = "443", cfm_body_buffered = "1",
              http_accept = "text/html,application/xhtml+xml", http_referer = "https://example.com/my-account/",
              -- the server's default, as the confs set it before cfm.lua runs
              cfm_upstream = "cfm_apache" }
  for k, x in pairs(vars or {}) do v[k] = x end
  local req = {
    method = "POST", uri = "/my-account/", request_uri = "/my-account/?action=register",
    args = "action=register", body = BODY, vars = v,
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    headers = { ["user-agent"] = "Mozilla/5.0", accept = "text/html", referer = "https://example.com/my-account/" },
  }
  for k, x in pairs(extra or {}) do req[k] = x end
  return H.run(req)
end
local function step3(r) return (r.rpcs or ""):find("decision", 1, true) ~= nil end

local function is_resume(r)
  return r.ok and r.action == "challenge_resume" and type(r.redirected) == "string"
    and r.redirected:find("/__cfm_challenge?next=", 1, true) == 1
    and r.redirected:find("cfm_rt", 1, true) ~= nil
end

-- Step 3: a traffic rule's challenge (the #1998 recipe's path).
local r = post{ verdict = { ip_action = "allow", vhost_action = "allow", rule_action = "challenge", rule_id = "r1" } }
check(step3(r), "the rule case reaches Step 3's decision (rpcs=" .. tostring(r.rpcs) .. ")")
check(is_resume(r), "rule challenge on a form POST stores it for replay (" .. desc(r) .. ")")
check(r.upstream == "cfm_challenge_resume",
      "rule challenge_resume: up=cfm_challenge_resume (" .. desc(r) .. ")")

-- Step 3: a vhost challenge.
r = post{ verdict = { ip_action = "allow", vhost_action = "challenge" } }
check(step3(r), "the vhost case reaches Step 3's decision (rpcs=" .. tostring(r.rpcs) .. ")")
check(is_resume(r), "vhost challenge on a form POST stores it for replay (" .. desc(r) .. ")")
check(r.upstream == "cfm_challenge_resume", "vhost challenge_resume: up=cfm_challenge_resume (" .. desc(r) .. ")")

-- Step 3: an IP challenge.
r = post{ verdict = { ip_action = "challenge", vhost_action = "allow" } }
check(step3(r) and is_resume(r) and r.upstream == "cfm_challenge_resume",
      "IP challenge_resume at Step 3: up=cfm_challenge_resume (" .. desc(r) .. " rpcs=" .. tostring(r.rpcs) .. ")")

-- Step 2: a WAF challenge-tier hit.
local waf_chal = {
  enabled = function() return true end,
  check = function() return true, "challenge", "WAF_TEST:x", 999 end,
}
r = post{ waf_fake = waf_chal }
check(is_resume(r), "a WAF challenge on a form POST stores it for replay (" .. desc(r) .. ")")
check(r.upstream == "cfm_challenge_resume",
      "WAF challenge_resume: up=cfm_challenge_resume (" .. desc(r) .. ")")

-- A POST that cannot be stored (a content type outside the replay list) is a
-- plain challenge, never the resume label.
r = post({ verdict = { ip_action = "allow", vhost_action = "challenge" } },
         { content_type = "image/png", content_length = "10", http_content_type = "image/png", http_content_length = "10" })
check(step3(r) and r.ok and r.action == "challenge" and r.upstream == "cfm_challenge",
      "an unstorable POST is a plain challenge (" .. desc(r) .. ")")

-- Source pin: both challenge_resume returns call set_resume_upstream before
-- their redirect, and nothing else sets the label.
local f = assert(io.open("configs/lua/cfm.lua", "r"))
local src = f:read("*a"); f:close()
local n = 0
for block in src:gmatch('"challenge_resume"(.-)ngx%.redirect%(') do
  if block:find("set_resume_upstream()", 1, true) then n = n + 1 end
end
check(n == 2, "both challenge_resume returns call set_resume_upstream() before the redirect, found " .. n)
local labels = 0
for _ in src:gmatch('cfm_upstream = "cfm_challenge_resume"') do labels = labels + 1 end
check(labels == 1, "cfm_challenge_resume is set in one place (set_resume_upstream), found " .. labels)

-- The access-log map that routes challenges to the focused log names it.
for _, conf in ipairs({ "configs/openresty.conf", "configs/angie.conf", "configs/cfm-edge.conf" }) do
  local cf = assert(io.open(conf, "r"))
  local s = cf:read("*a"); cf:close()
  check(s:find('"~^cfm_challenge(_resume)?\\|"', 1, true) ~= nil,
        conf .. ": $log_cfm map must match cfm_challenge_resume as well as cfm_challenge")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_challenge_resume_upstream_test: OK")
