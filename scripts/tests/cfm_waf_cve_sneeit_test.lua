-- Tests for the Sneeit Framework unauthenticated RCE detector (bundled with
-- ThemeForest themes): CVE-2025-6389 (sneeit_articles_pagination_callback,
-- <= 8.3) and CVE-2026-106125 (sneeit_compact_menu_mega_content_callback,
-- <= 8.7, Wordfence CNA):
--
--   rule 10036  rule_cve_sneeit_callback  (WAF_CVE, block, autoblock held; _HOOK logonly)
--     action=sneeit_articles_pagination (PAGINATION) or
--     sneeit_compact_menu_mega_content (MEGA_MENU) with a `callback` naming a
--     dangerous PHP/WordPress function: the handler passes it to
--     call_user_func() with `args`.
--
-- The request shapes follow the CVE record (NVD: sneeit_articles_pagination_callback()
-- -> call_user_func()) and the requests captured on mars (2026-11/12):
-- GET or POST /wp-admin/admin-ajax.php, action + callback + args.

local logged = {}
_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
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
check(cfg.rule_cve_sneeit_callback == "block",
      "rule_cve_sneeit_callback ships at block (got " .. tostring(cfg.rule_cve_sneeit_callback) .. ")")

local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local AJAX = "/wp-admin/admin-ajax.php"
local UE = "application/x-www-form-urlencoded"
local function get(path, args)
  return { uri = path, raw_uri = path .. (args ~= "" and ("?" .. args) or ""), args = args,
           method = "GET", ip = "203.0.113.93", headers = {}, body = "" }
end
local function post(path, args, body, ct)
  return { uri = path, raw_uri = path .. (args ~= "" and ("?" .. args) or ""), args = args,
           method = "POST", ip = "203.0.113.94",
           headers = { ["Content-Type"] = ct or UE, ["X-Requested-With"] = "XMLHttpRequest" },
           body = body }
end
local function multipart(fields)
  local b = {}
  for _, f in ipairs(fields) do
    b[#b + 1] = "------WebKitFormBoundaryS\r\nContent-Disposition: form-data; name=\"" .. f[1] .. "\"\r\n\r\n" .. f[2] .. "\r\n"
  end
  b[#b + 1] = "------WebKitFormBoundaryS--\r\n"
  return table.concat(b), "multipart/form-data; boundary=----WebKitFormBoundaryS"
end

local function fires(c, label, want, mode)
  mode = mode or "block"
  local hit, reason, _, action, _, id = waf.check(c)
  check(hit == true and action == mode, label .. " — " .. mode .. " (got hit=" .. tostring(hit) .. " action=" .. tostring(action) .. ")")
  check(reason == want, label .. " — reason=" .. want .. " (got " .. tostring(reason) .. ")")
  check(id == 10036, label .. " — rule id 10036 (got " .. tostring(id) .. ")")
end
local function clean(c, label)
  local hit, reason = waf.check(c)
  check(hit ~= true, label .. " — must NOT fire (got " .. tostring(reason) .. ")")
end

local PAG = "WAF_CVE:CVE_2025_6389:SNEEIT:PAGINATION"
local MEGA = "WAF_CVE:CVE_2026_106125:SNEEIT:MEGA_MENU"
local ARGS = "args=%5B%7B%22ID%22%3A1%2C%22user_pass%22%3A%22x%22%7D%5D"

-- ═══ Positives (rule at block so the action is unambiguous) ═════════════════
set_only({ rule_cve_sneeit_callback = "block" })

fires(get(AJAX, "action=sneeit_compact_menu_mega_content&callback=wp_update_user&" .. ARGS),
      "the mars GET (mega menu, wp_update_user)", MEGA)
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=system&args=id"),
      "POST pagination, callback=system", PAG)
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=file_put_contents&args%5B%5D=x.php&args%5B%5D=%3C%3Fphp"),
      "POST pagination, file_put_contents with array args", PAG)
fires(post(AJAX, "action=sneeit_articles_pagination", "callback=call_user_func&args=x"),
      "action in the query, callback in the body ($_REQUEST)", PAG)
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=SyStEm&args=id"),
      "function name in mixed case (PHP resolves it case-insensitively)", PAG)
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=%5Csystem&args=id"),
      "leading backslash (global namespace)", PAG)
do
  local b, ct = multipart({ { "action", "sneeit_compact_menu_mega_content" }, { "callback", "update_option" }, { "args", "x" } })
  fires(post(AJAX, "", b, ct), "multipart body", MEGA)
end
fires(post("/renamed-ajax.php", "", "action=sneeit_articles_pagination&callback=exec&args=id"),
      "keyed on the fields, not the path", PAG)
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=the_theme_renderer&callback=shell_exec"),
      "a dangerous duplicate after a benign one (every value is read)", PAG)
fires(post(AJAX, "", "action%00x=sneeit_articles_pagination&callback=passthru"),
      "NUL-cut action name", PAG)

-- Review finds (bypasses of the first list): file write, option/meta writes, callback runners.
for _, fn in ipairs({ "insert_with_markers", "error_log", "map_deep", "update_user_option",
                      "load_template", "get_defined_constants" }) do
  fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=" .. fn .. "&args=x"),
        "callback=" .. fn, PAG)
end

-- Generic hook / render / dump callbacks a theme might pass itself: a `_HOOK`
-- tag, held at logonly in code even with the rule at block.
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=do_shortcode&args=x"),
      "do_shortcode is a _HOOK, logonly at block", PAG .. "_HOOK", "logonly")
fires(post(AJAX, "", "action=sneeit_compact_menu_mega_content&callback=Apply_Filters&args=x"),
      "apply_filters (mixed case) on the mega menu is a _HOOK", MEGA .. "_HOOK", "logonly")
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=do_action_ref_array&args=x"),
      "do_action_ref_array is a _HOOK", PAG .. "_HOOK", "logonly")
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=do_shortcode&callback=system"),
      "a dangerous callback next to a generic one blocks", PAG)

for _, m in ipairs({ "challenge", "challenge_v2" }) do
  set_only({ rule_cve_sneeit_callback = m })
  fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=do_shortcode&args=x"),
        "_HOOK stays logonly at " .. m, PAG .. "_HOOK", "logonly")
end
set_only({ rule_cve_sneeit_callback = "block" })

-- Held (HoldAutoblock), so it runs late: an armed block rule on the same
-- request keeps the headline (and its ban). 10019 (TranslatePress id lookup,
-- armed) is the last armed block rule before the held group.
do
  set_only({ rule_cve_sneeit_callback = "block", rule_cve_translatepress_id_lookup = "block" })
  local hit, reason, _, action, _, id = waf.check(get(AJAX,
    "action=trp_get_translations_regular&string_ids=1&callback=system&args=id&action=sneeit_articles_pagination"))
  check(hit == true and action == "block" and id == 10019,
        "armed 10019 on the same request owns the headline (got id=" .. tostring(id) .. " reason=" .. tostring(reason) .. ")")
  set_only({ rule_cve_sneeit_callback = "block" })
end

-- Every hit writes the callable it named as an evidence line (the body is
-- logged nowhere else), the _HOOK ones too; the name is the resolved one.
do
  local function last_evidence()
    for i = #logged, 1, -1 do
      if logged[i]:find("[cfm_waf] evidence rule=10036", 1, true) then return logged[i] end
    end
  end
  logged = {}
  local c = post(AJAX, "", "action=sneeit_compact_menu_mega_content&callback=%5CWP_Update_User&" .. ARGS)
  c.ip = "203.0.113.201"
  waf.check(c)
  local ev = last_evidence()
  check(ev and ev:find('value="callback=wp_update_user"', 1, true) ~= nil,
        "evidence line carries the resolved callable (got " .. tostring(ev) .. ")")
  logged = {}
  c = post(AJAX, "", "action=sneeit_articles_pagination&callback=do_shortcode&args=x")
  c.ip = "203.0.113.202"
  waf.check(c)
  ev = last_evidence()
  check(ev and ev:find('value="callback=do_shortcode"', 1, true) ~= nil,
        "a _HOOK hit logs its callable too (got " .. tostring(ev) .. ")")
  logged = {}
  waf.check(c)  -- the same IP again inside the minute
  check(last_evidence() == nil, "one line per rule and IP a minute")
  logged = {}
  waf.check(post(AJAX, "", "action=sneeit_articles_pagination&callback=the_theme_renderer&args=x"))
  check(last_evidence() == nil, "no hit, no evidence line")
end

-- ═══ Negatives ══════════════════════════════════════════════════════════════
clean(post(AJAX, "", "action=sneeit_articles_pagination&callback=flatnews_articles_pagination_html&args=%7B%7D"),
      "the theme's own renderer as callback")
clean(post(AJAX, "", "action=sneeit_articles_pagination&paged=2"),
      "pagination without a callback")
clean(post(AJAX, "", "action=some_other_action&callback=system&args=id"),
      "another action with a dangerous callback")
clean(get(AJAX, "action=heartbeat&callback=jQuery123"),
      "JSONP-style callback on another action")
clean(post(AJAX, "", "action=sneeit_articles_pagination&callback=%20system"),
      "leading space: not callable in PHP")
clean(post(AJAX, "", "action=sneeit_articles_pagination&callback=Foo%3A%3Asystem"),
      "Class::method string (not matched by design)")
clean(post(AJAX, "", "action=sneeit_articles_pagination&call%2Eback=system&args=id"),
      "`call.back`: PHP registers it as call_back, not callback")
clean(post(AJAX, "", "action=sneeit_articles_paginationx&callback=system"),
      "action name with a suffix")

-- ═══ Logonly / disabled ═════════════════════════════════════════════════════
set_only({ rule_cve_sneeit_callback = "logonly" })
fires(post(AJAX, "", "action=sneeit_articles_pagination&callback=system&args=id"),
      "at logonly it logs only", PAG, "logonly")
set_only({ rule_cve_sneeit_callback = "disabled" })
clean(post(AJAX, "", "action=sneeit_articles_pagination&callback=system&args=id"), "disabled")

if fails > 0 then
  io.stderr:write(("cfm_waf Sneeit (10036) tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: cfm_waf Sneeit Framework callback RCE (rule 10036, CVE-2025-6389 / CVE-2026-106125)")
