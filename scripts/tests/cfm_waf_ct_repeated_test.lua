-- Rule 613 (WAF_CT_ANOMALY:CT_REPEATED): more than one Content-Type line is a
-- 403, in cfm_waf and through cfm.lua; its ban is held, so an armed rule on the
-- same request keeps the headline; 604 stays the challenge behind it.

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local waf = H.real_waf()
local FORM = "application/x-www-form-urlencoded"
local MP = "multipart/form-data; boundary=x"
local function req(ct, t)
  t = t or {}
  local c = { uri = t.uri or "/contact", args = t.args or "", method = t.method or "POST", body = t.body or "a=1",
              ip = "198.51.100.7", host = "shop.example", cookie = "",
              headers = { ["User-Agent"] = "Mozilla/5.0", ["Accept"] = "*/*", ["content-type"] = ct } }
  for k, v in pairs(t.ctx or {}) do c[k] = v end
  return c
end
local function run(c)
  local hit, reason, _, action, hits, rid = waf.check(c)
  local ids = {}
  for _, h in ipairs(hits or {}) do ids[tonumber(h.waf_rule_id) or 0] = h.action end
  return { hit = hit, reason = reason, action = action, rid = tonumber(rid), ids = ids }
end
local function d(r) return tostring(r.reason) .. " " .. tostring(r.action) .. " " .. tostring(r.rid) end

-- Every repeated form: different, equal, an empty line, three lines, any method.
for _, ct in ipairs({ { FORM, MP }, { MP, FORM }, { FORM, FORM }, { "", MP }, { MP, "" }, { FORM, MP, "text/plain" } }) do
  for _, m in ipairs({ "POST", "GET", "PUT" }) do
    local r = run(req(ct, { method = m }))
    check(r.action == "block" and r.rid == 613 and r.reason == "WAF_CT_ANOMALY:CT_REPEATED",
      m .. " {" .. table.concat(ct, " | ") .. "}: 613 blocks (got " .. d(r) .. ")")
    check(r.ids[604] == "challenge_v2", "604 rides along as the challenge")
  end
end
-- One line, none, or an empty one.
for _, ct in ipairs({ FORM, MP, "application/json; charset=utf-8", "", false }) do
  local r = run(req(ct or nil))
  check(r.ids[613] == nil and r.action ~= "block", "one Content-Type (" .. tostring(ct) .. "): not 613 (got " .. d(r) .. ")")
end

-- Held: an armed block on the same request owns the headline.
do
  local r = run(req({ FORM, FORM }, { args = "q=1'+UNION+SELECT+user,password+FROM+wp_users--+-" }))
  check(r.action == "block" and r.rid ~= 613 and r.rid ~= nil, "an armed block keeps the headline (got " .. d(r) .. ")")
end
-- Switched off or excluded: 604's challenge, as before the rule.
do
  local r = run(req({ FORM, MP }, { ctx = { skip_rule_ids = { [613] = true } } }))
  check(r.rid == 604 and r.action == "challenge_v2", "613 excluded: 604 challenges (got " .. d(r) .. ")")
  waf.set_rule("rule_content_type_repeated", "disabled")
  r = run(req({ FORM, MP }))
  check(r.rid == 604 and r.action == "challenge_v2", "613 disabled: 604 challenges (got " .. d(r) .. ")")
  waf.set_rule("rule_content_type_repeated", "block")
  -- A site owner's WAF switch keeps WAF_CVE / WAF_WEBSHELL only.
  r = run(req({ FORM, MP }, { ctx = { critical_only = true } }))
  check(r.ids[613] == nil, "critical_only: not a kept family (got " .. d(r) .. ")")
end

-- Through cfm.lua.
local function edge(ct, joined)
  return H.run{ method = "POST", uri = "/contact", args = "", body = "a=1",
    headers = { ["content-type"] = ct, ["user-agent"] = "Mozilla/5.0", host = "shop.example" },
    vars = { http_content_type = joined, http_content_length = "3" } }
end
do
  local r = edge({ FORM, MP }, FORM .. ", " .. MP)
  check(r.ok and r.exited == 403 and r.action == "block",
    "cfm.lua: refused (ok=" .. tostring(r.ok) .. " exit=" .. tostring(r.exited) .. " err=" .. tostring(r.err) .. ")")
  r = edge(FORM, FORM)
  check(r.ok and r.exited ~= 403, "cfm.lua: one line is served (exit=" .. tostring(r.exited) .. ")")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_ct_repeated_test: ok")
