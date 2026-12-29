-- Tests for the Joomla! API access-check bypass detector (CVE-2023-23752;
-- Joomla! 4.0.0-4.2.7, fixed in 4.2.8):
--
--   rule 10037  rule_cve_joomla_api_public  (WAF_CVE, block, autoblock held; SEF logonly)
--     a `public` query key on a request to the API front controller:
--     /api/index.php/ anywhere in the path (INDEX), or a root /api/v1/config/
--     or /api/v1/users path, the .htaccess rewrite (SEF, logonly in code).
--
-- Sources: the 4.2.7 -> 4.2.8 ApiRouter.php diff (the fix drops `public`
-- from the query), 4.2.7's ApiApplication (`=== false`, so any value
-- passes), the Metasploit / Vulhub PoCs, and earth (2026-12): 32 x
-- GET /api/index.php/v1/config/application?public=true.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local cfg = waf.get_config()
check(cfg.rule_cve_joomla_api_public == "block",
      "rule_cve_joomla_api_public ships at block (got " .. tostring(cfg.rule_cve_joomla_api_public) .. ")")

local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local function req(method, path, args)
  return { uri = path, raw_uri = path .. (args ~= "" and ("?" .. args) or ""), args = args,
           method = method, ip = "203.0.113.95", headers = { ["Accept"] = "application/vnd.api+json" },
           body = "" }
end
local function get(path, args) return req("GET", path, args) end

local function fires(c, label, want, mode)
  mode = mode or "block"
  local hit, reason, _, action, _, id = waf.check(c)
  check(hit == true and action == mode, label .. " — " .. mode .. " (got hit=" .. tostring(hit) .. " action=" .. tostring(action) .. ")")
  check(reason == want, label .. " — reason=" .. want .. " (got " .. tostring(reason) .. ")")
  check(id == 10037, label .. " — rule id 10037 (got " .. tostring(id) .. ")")
end
local function clean(c, label)
  local hit, reason = waf.check(c)
  check(hit ~= true, label .. " — must NOT fire (got " .. tostring(reason) .. ")")
end

local INDEX = "WAF_CVE:CVE_2023_23752:JOOMLA:INDEX"
local SEF = "WAF_CVE:CVE_2023_23752:JOOMLA:SEF"

-- ═══ Positives (rule at block so the action is unambiguous) ═════════════════
set_only({ rule_cve_joomla_api_public = "block" })

fires(get("/api/index.php/v1/config/application", "public=true"), "the earth / PoC config GET", INDEX)
fires(get("/api/index.php/v1/users", "public=true"), "the PoC users GET", INDEX)
fires(get("/api/index.php/v1/content/articles", "public=1"), "any API route", INDEX)
fires(get("/api/index.php/v1/config/application", "public=0"), "public=0 (=== false is the whole check)", INDEX)
fires(get("/api/index.php/v1/config/application", "public="), "empty value", INDEX)
fires(get("/api/index.php/v1/config/application", "public"), "bare key", INDEX)
fires(get("/api/index.php/v1/config/application", "public%5B%5D=x"), "array value", INDEX)
fires(get("/api/index.php/v1/config/application", "pu%62lic=true"), "percent-encoded key", INDEX)
fires(get("/api/index.php/v1/config/application", "page%5Boffset%5D=0&public=true"), "after another param", INDEX)
fires(get("/joomla/api/index.php/v1/config/application", "public=true"), "subdirectory install", INDEX)
fires(get("/API/Index.php/v1/users", "public=true"), "case (over-match, harmless)", INDEX)
fires(req("POST", "/api/index.php/v1/users", "public=true"), "any method", INDEX)

fires(get("/api/index.php/v1/config/application", "x=1&amp;public=true"),
      "`&amp;` before public (joomla/uri 2.0.4 replaces it before parse_str)", INDEX)
fires(get("/api/index.php/v1/config/application", "&amp;public=true"), "leading `&amp;`", INDEX)

-- SEF leg: logonly in code even with the rule at block.
fires(get("/api/v1/config/application", "public=true"), "SEF config route, logonly at block", SEF, "logonly")
fires(get("/api/v1/users", "public=true"), "SEF users route, logonly at block", SEF, "logonly")

-- ...and under every challenge tier too (other apps' JSON clients).
for _, m in ipairs({ "challenge", "challenge_v2" }) do
  set_only({ rule_cve_joomla_api_public = m })
  fires(get("/api/v1/users", "public=true"), "SEF stays logonly at " .. m, SEF, "logonly")
end
set_only({ rule_cve_joomla_api_public = "block" })

-- ═══ Negatives ══════════════════════════════════════════════════════════════
clean(get("/api/index.php/v1/config/application", ""), "no query (a 401 from Joomla)")
clean(get("/api/index.php/v1/config/application", "page%5Blimit%5D=20"), "a legitimate API query")
clean(get("/api/index.php/v1/users", "ispublic=true"), "a key that only contains the word")
clean(get("/api/index.php/v1/users", "x=public"), "the word as a value")
clean(get("/api/index.php/v1/users", "x=1&AMP;public=true"), "`&AMP;` (Joomla's replace is case-sensitive)")
clean(get("/index.php", "option=com_content&public=true"), "the site front controller")
clean(get("/api/v2/users", "public=true"), "another app's /api/v2 route")
clean(get("/api/v1/posts", "public=true"), "a root /api/v1 route Joomla does not leak")
clean(get("/shop/api/v1/users", "public=true"), "SEF form below the root (the rewrite is root-only)")

-- ═══ Held rule runs late: an armed block rule on the same request keeps the
-- headline (and the ban). 10037's ban is held (HoldAutoblock).
do
  -- 10019 (TranslatePress id lookup, armed) is the last armed block rule
  -- before the held group: evaluated after it, 10037 cannot take its ban.
  set_only({ rule_cve_joomla_api_public = "block", rule_cve_translatepress_id_lookup = "block" })
  local hit, reason, _, action, _, id = waf.check(get("/api/index.php/v1/config/application",
    "public=true&action=trp_get_translations_regular&string_ids=1"))
  check(hit == true and action == "block" and id == 10019,
        "armed 10019 on the same request owns the headline (got id=" .. tostring(id) .. " reason=" .. tostring(reason) .. ")")
end

-- ═══ Logonly / disabled ═════════════════════════════════════════════════════
set_only({ rule_cve_joomla_api_public = "logonly" })
fires(get("/api/index.php/v1/config/application", "public=true"), "at logonly it logs only", INDEX, "logonly")
set_only({ rule_cve_joomla_api_public = "disabled" })
clean(get("/api/index.php/v1/config/application", "public=true"), "disabled")

if fails > 0 then
  io.stderr:write(("cfm_waf CVE-2023-23752 tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf Joomla API access-check bypass (rule 10037, CVE-2023-23752)")
