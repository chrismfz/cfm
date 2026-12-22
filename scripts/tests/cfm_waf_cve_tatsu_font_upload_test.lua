-- Rule 10044 (rule_cve_tatsu_font_upload, CVE-2021-25094): Tatsu / Typehub's
-- nopriv add_custom_font unzips an upload under wp-content. Driven through the
-- REAL engine (waf.check) with the shipped modes. The bodies have the shape
-- captured on orion (2026-12-03); the zip entries hold no code.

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

local B = "f6e03fe4ded2a98ee5487fd29e9d1132"
local MP = "multipart/form-data; boundary=" .. B
local function le(n, w) local s = "" for _ = 1, w do s = s .. string.char(n % 256); n = math.floor(n / 256) end return s end
local function zip(names, pad)
  local data, loc, cen = string.rep("x", pad or 40), "", ""
  for _, n in ipairs(names) do
    cen = cen .. "PK\1\2" .. string.rep("\0", 24) .. le(#n, 2) .. string.rep("\0", 16) .. n
    loc = loc .. "PK\3\4" .. string.rep("\0", 14) .. le(#data, 4) .. le(#data, 4) .. le(#n, 2) .. "\0\0" .. n .. data
  end
  return loc .. cen .. "PK\5\6" .. string.rep("\0", 18)
end
local function part(name, value, fname)
  return "--" .. B .. "\r\nContent-Disposition: form-data; name=\"" .. name .. "\"" ..
    (fname and ("; filename=\"" .. fname .. "\"") or "") .. "\r\n\r\n" .. value .. "\r\n"
end
local function font(names, o)
  o = o or {}
  return (o.no_action and "" or part("action", o.action or "add_custom_font")) .. part("file", zip(names, o.pad), "nzg.zip") .. "--" .. B .. "--\r\n"
end
local LOGIN = "wordpress_logged_in_0a1b=editor%7C1800000000%7Cx"

local n = 0
local function run(t)
  n = n + 1
  local uri, args, body = t.uri or "/wp-admin/admin-ajax.php", t.args or "", t.body or ""
  local _, _, _, action, hits, id = waf.check({
    uri = uri, args = args, raw_uri = uri .. (args ~= "" and ("?" .. args) or ""),
    method = t.method or "POST", ip = "203.0.113." .. (n % 250 + 1), host = "shop.example.gr", body = body,
    cookie = t.cookie or "",
    headers = {
      ["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0 Safari/537.36",
      ["Accept"] = "*/*", ["Accept-Language"] = "el", ["Referer"] = "https://shop.example.gr/",
      ["Content-Type"] = t.ct or MP, ["Content-Length"] = tostring(#body), ["Cookie"] = t.cookie,
    },
    burnin_pass = t.burnin,
  })
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id == 10044 then return h.reason, h.action, id, action end
  end
  return nil, nil, id, action
end
local function fires(t, tag, label)
  local r, a, id = run(t)
  check(r == "WAF_CVE:CVE_2021_25094:TATSU:" .. tag and a == "block" and id == 10044,
        label .. ": want " .. tag .. " (got " .. tostring(r) .. " " .. tostring(a) .. " headline " .. tostring(id) .. ")")
end
local function clean(t, label)
  local r = run(t)
  check(r == nil, label .. ": must not fire (got " .. tostring(r) .. ")")
end

-- ── The exploit ─────────────────────────────────────────────────────────────
for _, e in ipairs({ "cjcht.php", ".cjcht.php", "fvrbb.php.inc", ".x.phtml", ".htaccess", "a/.user.ini" }) do
  fires({ body = font({ e }) }, "PHP_IN_ZIP", "zip entry " .. e)
  fires({ body = font({ "font.woff", e }), cookie = LOGIN }, "PHP_IN_ZIP", "with a login cookie, " .. e)
end
fires({ body = font({ ".abcde.png" }) }, "ANON", "no PHP name, no login")
fires({ body = font({ "cjcht.php" }, { no_action = true }), args = "action=add_custom_font" }, "PHP_IN_ZIP", "action in the query")
fires({ body = font({ "x.woff" }, { no_action = true }), args = "action=add%5Fcustom_font" }, "ANON", "action percent-encoded")
fires({ body = "action=add_custom_font", ct = "application/x-www-form-urlencoded" }, "ANON", "a probe with no file")
fires({ uri = "/blog//wp-admin/admin-ajax.php", body = font({ ".a.php" }) }, "PHP_IN_ZIP", "a WordPress in a folder")
fires({ body = font({ ".a.png" }, { pad = 60000 }):sub(1, 32768) }, "ANON", "a body the edge holds in part")
-- the zip first: its action lies past what the edge reads
local function file_first(entry, action) return part("file", zip({ entry }, 60000), "nzg.zip") .. part("action", action) end
fires({ body = file_first(".a.php", "add_custom_font"):sub(1, 32768) }, "CUT_PHP_IN_ZIP", "the zip before the action, cut")
fires({ body = file_first(".a.php", "add_custom_font") }, "PHP_IN_ZIP", "the zip before the action, whole")
fires({ body = font({ ".a.php" }), burnin = true }, "PHP_IN_ZIP", "the burn-in second pass")

-- ── Legitimate traffic ──────────────────────────────────────────────────────
clean({ body = font({ "icons/styles.css", "icons/demo.html", "icons/font.woff2" }), cookie = LOGIN }, "an editor's font pack")
clean({ body = font({ "icons/a.woff" }, { pad = 60000 }):sub(1, 32768), cookie = LOGIN }, "an editor's large font pack")
clean({ body = font({ "plugin/main.php" }, { action = "wpbackitup_upload" }), cookie = LOGIN }, "another action's zip")
clean({ body = font({ "a.woff" }, { action = "Add_Custom_Font" }) }, "WordPress hook names are case-sensitive")
clean({ body = "action=save&note=add_custom_font", ct = "application/x-www-form-urlencoded" }, "the word in another field")
clean({ body = file_first("photos/a.jpg", "contact_upload"):sub(1, 32768) }, "a visitor's large zip sent first")
clean({ body = file_first("plugin/main.php", "x"):sub(1, 32768), cookie = LOGIN }, "a logged-in user's large zip sent first")
clean({ body = part("action", "support_upload") .. file_first("plugin/main.php", "x"):sub(1, 40000) }, "another action, then a large zip")
clean({ uri = "/upload.php", body = font({ "a.woff" }) }, "not admin-ajax.php")
clean({ method = "GET", args = "action=add_custom_font" }, "a GET uploads nothing")

-- ── Next to an armed block, the held rule does not take the headline ────────
do
  local _, _, id, action = run({ args = "id=1%27%20union%20select%201,2,3--%20-", body = font({ ".a.php" }) })
  check(action == "block" and id ~= 10044, "an armed SQLi block keeps the headline (got " .. tostring(id) .. ")")
end
check(det.detect_cve_tatsu_font_upload(nil, "post", nil, nil, nil, nil, nil, nil) == nil, "nil inputs are clean")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_tatsu_font_upload_test: ok")
