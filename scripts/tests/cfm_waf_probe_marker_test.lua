-- Rules 335 (rule_probe_marker) and 336 (rule_scanner_ua), challenge_v2 but
-- for 335's OAST and SSTI_ARITH, which stay logonly at any mode:
-- scanner probe markers and scanner User-Agents nothing else caught. Every
-- positive below is a request taken from the fleet's access logs (2026-12-21
-- sweep, hosts and random markers shortened); the negatives are app traffic
-- and prose the markers must leave alone. Driven through the REAL engine
-- (waf.check), so a change in the scan strings or the step order shows here.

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

local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"
local function h(ua)
  return {
    ["User-Agent"]      = ua or CHROME,
    ["Accept"]          = "text/html,application/xhtml+xml",
    ["Accept-Language"] = "el-GR,el;q=0.9",
    ["Referer"]         = "https://example.gr/",
  }
end

-- The hit of one rule for one request, whatever the headline: (reason, action).
local n = 0
local function hit(rule_id, uri, args, ua)
  n = n + 1
  local _, _, _, _, hits = waf.check({
    uri = uri, args = args, method = "GET", ip = "203.0.113." .. (n % 250 + 1),
    headers = h(ua), body = "", raw_uri = uri .. (args ~= "" and ("?" .. args) or ""),
    host = "example.gr",
  })
  for _, x in ipairs(hits or {}) do
    if x.waf_rule_id == rule_id then return x.reason, x.action end
  end
  return nil
end

-- ── 335 positives: each tag, from the fleet ─────────────────────────────────
local pos = {
  -- Acunetix out-of-band canaries, interactsh, oast.*
  { "OAST", "/rologia/rologia-xeiros/page-12/",
    "934654%40=%26nslookup%2Bhitllwsxrqkptdc1bf.bxss.me%26%27%5C%22%600&items_per_page=48" },
  { "OAST", "/rologia/page-62/", "962068%40=%2F%5Cxfs.bxss.me%3Fe-kotsis.gr&sort_by=popularity" },
  { "OAST", "//bitrix/redirect.php", "event1=demo_out&event2=sm_demo&goto=https://interact.sh" },
  { "OAST", "//bitrix/tools/track_mail_click.php", "url=http://site%252F@interactsh.com/" },
  { "OAST", "/", "phonepe_action=curltestPhonePe&url=http://dciqm80ouc47hfimql20u9bbja8negxo1.oast.site" },
  { "OAST", "/wp1/home-18/", "qtproxycall=https://oast.me" },
  -- template / shell arithmetic read back by the scanner
  { "SSTI_ARITH", "/store4/index.php",
    "dispatch=products.quick_view&prev_url=index.php%3Fgad_campaignid%3D%257B%257B27084%252A27084%257D%257D%26gad_source%3D1" },
  { "SSTI_ARITH", "/brands/", "cfsPreFill=1&first_name=%7B%7B41540*41887%7D%7D" },
  { "SSTI_ARITH", "/shop/", "filter_brand=malala{{1.3591409142295225*2.0}}" },
  { "SSTI_ARITH", "/", "wp_registered_sidebars%5Bsidebar-1%5D%5Bzz%5D=echo+%3D%3D%3DOUT%3D%3D%3D%3B+echo+CALC42_%24%28%286%2A7%29%29%3B" },
  { "SSTI_ARITH", "/s", "q=%24%7B7*7%7D" },
  { "SSTI_ARITH", "/s", "q=%3C%25%3D+7*7+%25%3E" },
  { "SSTI_ARITH", "/s", "q=%7B%7B7*%277%27%7D%7D" },
  -- Vite dev-server paths
  { "VITE_FS", "/@fs/etc/passwd", "" },
  { "VITE_FS", "/@fsC:/Windows/win.ini", "" },
  { "VITE_FS", "/@fs/.env.local", "import" },
  { "VITE_FS", "/app/@fs/proc/self/environ", "raw??" },
  { "VITE_FS", "/@id/__vite-browser-external:NxTest", "import" },
  -- an absolute sensitive file as a query value, no ../
  { "LFI_ABS", "/Handlers/DownloadFileHandler.ashx", "file=C:\\Windows\\win.ini" },
  { "LFI_ABS", "/Handlers/DownloadFileHandler.ashx", "file=C:%5CWindows%5Cwin.ini" },
  { "LFI_ABS", "/", "page_id=10&template=/etc/passwd" },
  { "LFI_ABS", "/index.php", "language=%2Fetc%2Fpasswd" },
  { "LFI_ABS", "/api/geojson", "url=file:///etc/passwd" },
  { "LFI_ABS", "/cgi-bin/cgiServer.exx", "download=/etc/shadow" },
  { "LFI_ABS", "/x.php", "f=/proc/self/environ" },
}
local LOGONLY = { OAST = true, SSTI_ARITH = true }
for _, c in ipairs(pos) do
  local want = LOGONLY[c[1]] and "logonly" or "challenge_v2"
  local reason, action = hit(335, c[2], c[3])
  check(reason == "WAF_PROBE:" .. c[1],
        "335 should tag " .. c[1] .. " on " .. c[2] .. "?" .. c[3] .. " (got " .. tostring(reason) .. ")")
  check(reason == nil or action == want,
        "335 " .. c[1] .. " ships " .. want .. ", got action " .. tostring(action) .. " for " .. c[2] .. "?" .. c[3])
end

-- ── 335 negatives ───────────────────────────────────────────────────────────
local neg = {
  -- Facebook / newsletter macros left unexpanded: a tag, no arithmetic
  { "/", "utm_source=%7B%7Bsite_source_name%7D%7D&utm_campaign=%7B%7Bcampaign.name%7D%7D" },
  { "/", "utm_content=%7B%7Bad.id%7D%7D&fbclid=IwAR0" },
  { "/s", "q=7*7" },                                         -- arithmetic, no template
  { "/s", "price=%7B%7Bqty*2%7D%7D" },                        -- not two numbers
  { "/s", "size=10*20cm&color=red" },
  -- hosts that only contain a canary suffix
  { "/s", "q=interact.shop" },
  { "/s", "ref=https://notbxss.me/x" },
  { "/s", "q=myoast.pro" },
  -- paths that look like a handle, not Vite
  { "/@fsociety", "" },
  { "/@john/posts", "" },
  { "/blog/vite-fs-explained", "" },
  -- files that are not a value of their own
  { "/s", "q=/etc/passwd-guide" },
  { "/s", "path=/var/www/etc/passwd" },
  { "/s", "q=how+to+read+the+etc+passwd+file" },
  { "/s", "file=windows-win.ini.txt" },
  { "/wp-content/themes/x/style.css", "ver=6.4.2" },
  { "/pegasus/h003/subscription00.php",
    "pcode=H003_SUBSCRIPTION&action=../products05/showlist00.php&pcode=WISHLIST&add=042378" },
}
for _, c in ipairs(neg) do
  local reason = hit(335, c[1], c[2])
  check(reason == nil, "335 must not tag " .. c[1] .. "?" .. c[2] .. " (got " .. tostring(reason) .. ")")
end

-- ── 336: scanner User-Agents ────────────────────────────────────────────────
local uas = {
  { "UA_MOZLILA", "Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Moblie Safari/537.36" },
  { "UA_NEMESIIS", "nemesiis-bulk/3.0 (CVE-2026-142748)" },
  { "UA_NEMESIIS", "bissa-nemesiis/1.0" },
  { "UA_NEMESIIS", "Mozilla/5.0 (compatible; nemesiis-go/1.0)" },
  { "UA_PHPREGEXSCANNER", "PhpRegexScanner/1.0" },
}
for _, c in ipairs(uas) do
  local reason, action = hit(336, "/", "", c[2])
  check(reason == "WAF_SCANNER_UA:" .. c[1], "336 should tag " .. c[2] .. " (got " .. tostring(reason) .. ")")
  check(reason == nil or action == "challenge_v2", "336 ships challenge_v2, got " .. tostring(action))
end
local clean_uas = {
  CHROME,
  -- a real Huawei browser: `Bulid/` alone is not the scanner
  "Mozilla/5.0 (Linux; Android 10; YAL-AL00 Bulid/HUAWEIYAL-AL00) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/99.0.4844.88 HuaweiBrowser/12.1.3.303 Mobile Safari/537.36",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
}
for _, ua in ipairs(clean_uas) do
  check(hit(336, "/", "", ua) == nil, "336 must not tag " .. ua)
end
check(det.detect_scanner_ua(nil) == nil, "no headers is clean")
check(det.detect_scanner_ua({}) == nil, "no User-Agent is clean")

-- ── Tiers and headline ──────────────────────────────────────────────────────
-- The whole verdict of one request: headline reason, action, id, every hit.
local function verdict(uri, args, ua)
  n = n + 1
  local _, reason, _, action, hits, id = waf.check({
    uri = uri, args = args, method = "GET", ip = "203.0.114." .. (n % 250 + 1),
    headers = h(ua), body = "", raw_uri = uri .. (args ~= "" and ("?" .. args) or ""),
    host = "example.gr",
  })
  local ids = {}
  for _, x in ipairs(hits or {}) do ids[x.waf_rule_id] = x.action end
  return reason, action, id, ids
end
do
  -- An OAST / SSTI marker next to a file read must not take its challenge away.
  local reason, action = hit(335, "/s", "u=x.bxss.me&f=/etc/passwd")
  check(reason == "WAF_PROBE:LFI_ABS" and action == "challenge_v2",
        "LFI_ABS wins over OAST (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
  reason = hit(335, "/s", "q=%7B%7B7*7%7D%7D&f=/etc/passwd")
  check(reason == "WAF_PROBE:LFI_ABS", "LFI_ABS wins over SSTI_ARITH (got " .. tostring(reason) .. ")")

  -- A high-risk challenge-tier rule keeps the headline: a cleared client is
  -- refused by it, and would only be logged by 334 / 335 / 336.
  local MOZLILA = uas[1][2]
  local r, a, id, ids = verdict("/shell.php", "", MOZLILA)
  check(waf.is_high_risk_reason(r) and id ~= 336,
        "the webshell path keeps the headline over 336 (got " .. tostring(r) .. " " .. tostring(id) .. ")")
  check(a == "challenge_v2" and ids[336] == "challenge_v2", "336 rides along behind it")
  r, _, id, ids = verdict("/shell.php", "f=/etc/passwd")
  check(waf.is_high_risk_reason(r) and id ~= 335 and ids[335] == "challenge_v2",
        "the webshell path keeps the headline over 335 (got " .. tostring(r) .. ")")
  r, _, id, ids = verdict("/shell.php", "a=viewCat%20UNION%20ALL%20SELECT%20NULL%2C%27xbsgralu%27--%20x")
  check(waf.is_high_risk_reason(r) and id ~= 334 and ids[334] == "challenge_v2",
        "the webshell path keeps the headline over 334 (got " .. tostring(r) .. ")")

  -- Behind a block that ended the check they are still recorded.
  _, a, id, ids = verdict("/.git/config", "", MOZLILA)
  check(a == "block" and id ~= 336 and ids[336] == "challenge_v2", "336 is recorded behind a block")

  -- A clean scanner UA is challenged by 336 itself; an OAST link alone is not.
  _, a, id = verdict("/images/images/cache.php", "", MOZLILA)
  check(a == "challenge_v2", "a Mozlila request is challenged (got " .. tostring(a) .. " by " .. tostring(id) .. ")")
  _, a = verdict("/s", "u=x.bxss.me")
  check(a == "logonly", "an OAST link is only logged (got " .. tostring(a) .. ")")
end

-- ── Detector edge cases ─────────────────────────────────────────────────────
check(det.detect_probe_marker(nil, nil, nil) == nil, "nil inputs are clean")
check(det.detect_probe_marker("", "", "") == nil, "empty inputs are clean")
check(det.detect_probe_marker("/", "/?u=x.bxss.me", "u=x.bxss.me") == "OAST", "a canary subdomain")
check(det.detect_probe_marker("/", "/?u=bxss.me", "u=bxss.me") == "OAST", "the bare canary host")
check(det.detect_probe_marker("/", "/?u=bxss.meh", "u=bxss.meh") == nil, "a longer label after the suffix")
check(det.detect_probe_marker("/", "/?f=c:\\windows\\win.ini", "f=c:\\windows\\win.ini") == "LFI_ABS",
      "c:\\windows\\win.ini after =")
check(det.detect_probe_marker("/", "/?f=\\windows\\win.ini", "f=\\windows\\win.ini") == "LFI_ABS",
      "\\windows\\win.ini without a drive")
check(det.detect_probe_marker("/", "/?f=xwindows/win.ini", "f=xwindows/win.ini") == nil,
      "win.ini under a directory that only ends in windows")

-- ── Cost: adversarial input stays cheap ─────────────────────────────────────
do
  local big = {
    string.rep("xbxss.me", 2000),                                -- every suffix hit runs into a label
    string.rep("{{1111111111", 1400),                            -- never closes
    string.rep("//etc/passwd", 1300),                            -- a slash before every file
    string.rep("=/etc/passwdx", 1200),                           -- a boundary, then a letter
    string.rep("\\windows\\win.inix", 900),
    string.rep("${9*", 4000),
  }
  local t0 = os.clock()
  for _ = 1, 5 do
    for _, b in ipairs(big) do
      det.detect_probe_marker("/" .. b:sub(1, 2000), "/?q=" .. b, "q=" .. b)
    end
  end
  local dt = os.clock() - t0
  check(dt < 1.0, string.format("adversarial inputs took %.3f s for 5 rounds (want < 1 s)", dt))
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_probe_marker_test: ok")
