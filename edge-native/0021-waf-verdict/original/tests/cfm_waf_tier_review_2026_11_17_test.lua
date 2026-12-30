-- The 2026-11-17 tier review (7 days of cfm.waf.log and edge access.log on the
-- 8 edge nodes):
--   * shipped modes: 332 / 416 logonly→block, 303 / 307 / 438
--     challenge_v2→block, 10029 (Fabrik list-filter eval) new and logonly;
--   * 303 has its ban held (WAFRule.HoldAutoblock), and a held block rule
--     shadows armed ones (CLAUDE.md §6), so it runs late: an armed block hit
--     on the same request keeps the headline (the one cfm.lua pushes to
--     waf_security). 307 and 416 were held the same way until their bans
--     were armed on 2026-11-24; armed, they run at their old steps (22 and
--     60e) again, ahead of every held rule;
--   * (rule 10029, rule 701's numbers and rule 601's beacon: cfm-edge's now.)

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

-- ── Shipped modes ─────────────────────────────────────────────────────────────
local SHIPPED = waf.get_config()
do
  local want = {
    rule_php_code_args = "block", rule_php_file_body = "block", rule_js_proto = "block",
    rule_xxe = "block", rule_php_encoded_opener_b64 = "block",
    rule_cve_fabrik_listfilter_eval = "block", rule_cve_translatepress_id_lookup = "block",
    rule_ssrf = "challenge_v2", rule_ctrl_chars = "block",
  }
  for k, m in pairs(want) do
    check(SHIPPED[k] == m, k .. " ships " .. m .. " (got " .. tostring(SHIPPED[k]) .. ")")
  end
end

local function restore()
  for k, m in pairs(SHIPPED) do
    if k:sub(1, 5) == "rule_" and type(m) == "string" then waf.set_rule(k, m) end
  end
end

local UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
local function run(o)
  local hit, reason, _, action, hits, rule_id = waf.check({
    uri = o.uri or "/", args = o.args or "", method = o.method or "GET",
    raw_uri = (o.uri or "/") .. ((o.args and o.args ~= "") and ("?" .. o.args) or ""),
    host = "www.example.gr", ip = "198.51.100.9", body = o.body or "", cookie = "",
    headers = { host = "www.example.gr", ["user-agent"] = UA, accept = "*/*",
                ["content-type"] = o.ct },
  })
  local ids = {}
  for _, h in ipairs(hits or {}) do ids[tostring(h.waf_rule_id)] = h.action end
  return { hit = hit, reason = tostring(reason), action = action, rule_id = rule_id, ids = ids }
end
local function show(r) return r.reason .. "/" .. tostring(r.action) .. " id=" .. tostring(r.rule_id) end

-- What cfm-edge's engine finds: 301, 303, 307, 416 and 438 have no Lua (what they match:
-- edge-native/0011-waf-query-body-rules and 0012-waf-body-rules).
dofile("scripts/tests/waf_engine_stub.lua").says(function(q)
  local list, text = {}, q.query .. "&" .. q.body
  if q.query:find("union%20select", 1, true) then list[#list + 1] = { 301, "SQLI" } end
  if text:find("__proto__", 1, true) then list[#list + 1] = { 303, "JS_PROTO_PROTO" }
  elseif text:find("constructor", 1, true) then list[#list + 1] = { 303, "JS_PROTO_CONSTRUCTOR" } end
  if q.body:find("<!DOCTYPE svg", 1, true) then list[#list + 1] = { 307, "XXE_PUBLIC" }
  elseif q.body:find("<!DOCTYPE", 1, true) then list[#list + 1] = { 307, "XXE_SYSTEM", nil, 1 } end
  if q.body:find("^<%?php") then list[#list + 1] = { 416, "PHP_FILE" } end
  if q.body:find("PD9waHA", 1, true) then list[#list + 1] = { 438, "B64_PHP_OPENER" } end
  return list
end)

-- ── Held block rules run late: the armed rule keeps the headline ─────────────
-- Shipped modes throughout. Rule 301 (WAF_SQLI, armed) on the query, a held
-- rule's marker in the body: before 2026-11-17 303 (step 14) ran before 301
-- (step 21) and would now take the headline as a block and drop the ban.
restore()
do
  local SQLI = "id=1%20union%20select%201,2,3--"
  local alone = run{ args = SQLI }
  check(alone.hit and alone.action == "block" and alone.rule_id == 301,
        "premise: the query alone is a 301 block (" .. show(alone) .. ")")

  local r = run{ method = "POST", args = SQLI, ct = "application/json",
                 body = '{"__proto__":{"then":"$1:__proto__:then"}}' }
  check(r.rule_id == 301 and r.action == "block", "303 + 301: the armed 301 keeps the headline (" .. show(r) .. ")")

  r = run{ method = "POST", args = SQLI, ct = "application/xml",
           body = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' }
  check(r.rule_id == 301 and r.action == "block", "307 + 301: the armed 301 keeps the headline (" .. show(r) .. ")")

  r = run{ method = "POST", uri = "/up.php", args = SQLI, ct = "application/octet-stream",
           body = "<?php echo 1;" }
  check(r.rule_id == 301 and r.action == "block", "416 + 301: the armed 301 keeps the headline (" .. show(r) .. ")")
end

-- 307 and 416 armed (2026-11-24): back at steps 22 / 60e, so the held 303
-- (late) no longer takes the headline, and the ban, from them. Before the
-- move a `__proto__` query on either request headlined 303.
do
  local PROTO = "__proto__[polluted]=1"
  local r = run{ method = "POST", args = PROTO }
  check(r.rule_id == 303, "premise: the query alone is a 303 block (" .. show(r) .. ")")

  r = run{ method = "POST", args = PROTO, ct = "application/xml",
           body = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' }
  check(r.rule_id == 307 and r.action == "block", "307 + held 303: the armed 307 keeps the headline (" .. show(r) .. ")")

  r = run{ method = "POST", uri = "/up.php", args = PROTO, ct = "application/octet-stream",
           body = "<?php echo 1;" }
  check(r.rule_id == 416 and r.action == "block", "416 + held 303: the armed 416 keeps the headline (" .. show(r) .. ")")
end

-- 416 at 60e runs before the TranslatePress CVE section again: a
-- `<?php`-prefixed lost-password POST carrying trp-edit-translation is
-- 416's. Both are armed, so the ban stands either way.
do
  local r = run{ method = "POST", uri = "/wp-login.php", args = "action=lostpassword",
                 ct = "application/x-www-form-urlencoded",
                 body = "<?php=1&user_login=admin&trp-edit-translation=preview&redirect_to=" }
  check(r.rule_id == 416 and r.action == "block", "416 + 10018: the armed 416 runs first (" .. show(r) .. ")")
end

-- Each rule alone still blocks.
do
  local r = run{ method = "POST", ct = "text/plain;charset=UTF-8",
                 body = '{"then":"$1:__proto__:then","status":"resolved_model"}' }
  check(r.rule_id == 303 and r.action == "block", "303 alone blocks (" .. show(r) .. ")")
  r = run{ method = "POST", ct = "application/xml",
           body = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' }
  check(r.rule_id == 307 and r.action == "block", "307 alone blocks (" .. show(r) .. ")")
  r = run{ method = "POST", ct = "application/xml",
           body = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY % p PUBLIC "x" "http://203.0.113.5/e.dtd">%p;]><r/>' }
  check(r.rule_id == 307 and r.action == "block", "307: a PUBLIC parameter entity blocks (" .. show(r) .. ")")
  -- An Illustrator SVG: DOCTYPE PUBLIC, internal entities only. Not a block.
  r = run{ method = "POST", uri = "/wp-json/wp/v2/media", ct = "image/svg+xml",
           body = '<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd" [<!ENTITY ns_extend "http://ns.adobe.com/Extensibility/1.0/">]><svg systemLanguage="en"/>' }
  check(r.ids["307"] == "challenge_v2", "307 on an Illustrator SVG stays challenge_v2 (" .. tostring(r.ids["307"]) .. ")")
  -- 303's constructor + .prototype leg stays challenge_v2.
  r = run{ method = "POST", uri = "/wp-json/custom/v1/save", ct = "application/json",
           body = '{"js":"function F(){}; F.prototype.x = 1; var c = o.constructor;"}' }
  check(r.ids["303"] == "challenge_v2", "303 JS_PROTO_CONSTRUCTOR stays challenge_v2 (" .. tostring(r.ids["303"]) .. ")")
  -- An external DTD in the DOCTYPE (no ENTITY) blocks.
  r = run{ method = "POST", ct = "application/xml",
           body = '<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://oob.example/x.dtd"><r/>' }
  check(r.rule_id == 307 and r.action == "block", "307: DOCTYPE SYSTEM external DTD blocks (" .. show(r) .. ")")
  -- 416: a cPanel Web Disk PUT of a .php file is the customer's own upload,
  -- under Step 0d's gates (proxysubdomains=1, override=0, a registrable name).
  local ph = require("cfm_panel_hosts")
  local cfgf = os.tmpname()
  local function panel_cfg(text)
    local f = assert(io.open(cfgf, "w")); f:write(text); f:close()
    ph.CPANEL_CONFIG = cfgf; ph._reset_proxy_cfg()
  end
  local function webdisk_put(host)
    local _, _, _, _, hits = waf.check({ uri = "/public_html/index.php", args = "", method = "PUT",
      raw_uri = "/public_html/index.php", host = host, ip = "198.51.100.9",
      body = "<?php echo 1;", cookie = "",
      headers = { host = host, ["content-type"] = "application/octet-stream" } })
    for _, h in ipairs(hits or {}) do if h.waf_rule_id == 416 then return true end end
    return false
  end
  panel_cfg("proxysubdomains=1\nproxysubdomainsoverride=0\n")
  check(not webdisk_put("webdisk.example.gr"), "416 skips a Web Disk PUT (proxy subdomains on)")
  check(webdisk_put("webdisk.com.gr"), "416 reads a PUT to webdisk.<public suffix> (a tenant's own domain)")
  panel_cfg("proxysubdomains=1\nproxysubdomainsoverride=1\n")
  check(webdisk_put("webdisk.example.gr"), "416 reads a webdisk. PUT when tenants can override")
  panel_cfg("")
  check(webdisk_put("webdisk.example.gr"), "416 reads a webdisk. PUT off cPanel (no config)")
  os.remove(cfgf); ph._reset_proxy_cfg()
  do
    local hit, _, _, _, hits = waf.check({ uri = "/public_html/index.php", args = "", method = "PUT",
      raw_uri = "/public_html/index.php", host = "webdisk.example.gr", ip = "198.51.100.9",
      body = "<?php echo 1;", cookie = "",
      headers = { host = "webdisk.example.gr", ["user-agent"] = "Microsoft-WebDAV-MiniRedir/10.0.19045",
                  ["content-type"] = "application/octet-stream" } })
    local saw416 = false
    hit, _, _, _, hits = waf.check({ uri = "/public_html/index.php", args = "", method = "POST",
      raw_uri = "/public_html/index.php", host = "webdisk.example.gr", ip = "198.51.100.9",
      body = "<?php echo 1;", cookie = "",
      headers = { host = "webdisk.example.gr", ["content-type"] = "application/octet-stream" } })
    saw416 = false
    for _, h in ipairs(hits or {}) do if h.waf_rule_id == 416 then saw416 = true end end
    check(saw416, "416 still reads a POST on a Web Disk host")
  end
  r = run{ method = "POST", uri = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
           ct = "application/x-www-form-urlencoded", body = "<?php echo(md5(\"Hello PHPUnit\"));" }
  check(r.rule_id == 416 and r.action == "block", "416 alone blocks: the PHPUnit sweep (" .. show(r) .. ")")
end

-- 438 is armed: it blocks where it is.
do
  local r = run{ method = "POST", uri = "/wp-json/bricks/v1/render_element", ct = "application/json",
           body = '{"postId":"1","nonce":"x","element":{"name":"code","settings":{"code":"PD9waHAgc3lzdGVtKCRfR0VUWyJjIl0pOyA/Pg=="}}}' }
  check(r.rule_id == 438 and r.action == "block", "438 blocks a Bricks render_element base64 opener (" .. show(r) .. ")")
  r = run{ method = "POST", uri = "/wp-admin/admin-ajax.php", ct = "application/x-www-form-urlencoded",
           body = "action=wpcode_save&code=PD9waHAgZWNobyAxOyA/Pg==" }
  check(not (r.ids["438"] == "block"), "438 on pre-auth admin-ajax stays logonly (got " .. tostring(r.ids["438"]) .. ")")
end

if fails > 0 then
  io.stderr:write(("cfm_waf tier review 2026-11-17 tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: tier review 2026-11-17 (332/416/303/307/438 block, 307/416 armed in place, 303 late)")
