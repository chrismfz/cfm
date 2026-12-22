-- Rule 10043 (rule_cve_vbulletin_runmaths, CVE-2026-61511): vBulletin's
-- ajax/render route handing a request field to runMaths()'s eval(). Driven
-- through the REAL engine (waf.check) with the shipped modes. The payloads
-- have the exploit's shape but spell nothing.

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
local function urlenc(s)
  return (s:gsub("[^%w%-_%.~]", function(c) return string.format("%%%02X", c:byte()) end))
end

local UE = "application/x-www-form-urlencoded; charset=UTF-8"
local n = 0
local function run(t)
  n = n + 1
  local uri, args, body = t.uri or "/forum/index.php", t.args or "", t.body or ""
  local _, reason, _, action, hits, id = waf.check({
    uri = uri, args = args, raw_uri = uri .. (args ~= "" and ("?" .. args) or ""),
    method = t.method or "POST", ip = "203.0.113." .. (n % 250 + 1), host = "forum.example.gr", body = body,
    headers = {
      ["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0 Safari/537.36",
      ["Accept"] = "*/*", ["Accept-Language"] = "el", ["Referer"] = "https://forum.example.gr/forum/",
      ["Content-Type"] = t.ct or UE, ["Content-Length"] = tostring(#body),
    },
    burnin_pass = t.burnin,
  })
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id == 10043 then return h.reason, h.action, id, action, reason end
  end
  return nil, nil, id, action, reason
end
local P = "WAF_CVE:CVE_2026_61511:VBULLETIN:"
local function fires(t, tag, label)
  local r, a, id = run(t)
  check(r == P .. tag and a == "block" and id == 10043,
        label .. ": want " .. tag .. " block by 10043 (got " .. tostring(r) .. " " .. tostring(a) .. " headline " .. tostring(id) .. ")")
end
local function clean(t, label)
  local r = run(t)
  check(r == nil, label .. ": must not fire (got " .. tostring(r) .. ")")
end

-- a phpfuck-shaped expression: joined digits XORed together, then a call
local unit = "((9).(1).(3))^((2).(0).(4))^((8).(6).(1))"
local PF = "(" .. string.rep(unit .. ".", 12):sub(1, -2) .. ")((7).(1))"
local ROUTE = "routestring=ajax%2Frender%2Fpagenav"

-- ── The exploit ─────────────────────────────────────────────────────────────
fires({ body = ROUTE .. "&pagenav%5Bpagenumber%5D=" .. urlenc(PF) }, "PAGE_FIELD", "index.php, routestring in the body")
fires({ body = "pagenav[pagenumber]=" .. PF .. "&" .. ROUTE }, "PAGE_FIELD", "payload before routestring, unencoded")
fires({ args = ROUTE, body = "pagenav[pagenumber]=" .. urlenc(PF) }, "PAGE_FIELD", "routestring in the query")
fires({ uri = "/forum/ajax/render/pagenav", body = "pagenav[currentpage]=" .. urlenc(PF) }, "PAGE_FIELD", "the pretty path")
fires({ uri = "/ajax/render/article_content_pagenav", body = "page[contentpagenum]=" .. urlenc(PF) }, "PAGE_FIELD", "article_content_pagenav")
fires({ uri = "/ajax/render/display_Comments", body = "pagenum=" .. urlenc(PF) }, "PAGE_FIELD", "pagenum")
fires({ uri = "/ajax/render/pagenav", body = "pagenav[pagenumber]=5%5E3" }, "PAGE_FIELD", "a harmless XOR probe")
fires({ uri = "/ajax/render/pagenav", body = "pagenav[pagenumber]=(9).(9)" }, "PAGE_FIELD", "a string join")
fires({ uri = "/ajax/render/pagenav", body = "pagenav[pagenumber]=(1)x(2)" }, "PAGE_FIELD", "a call hidden by a stripped letter")
fires({ uri = "/ajax/render/pagenav", args = "pagenav[pagenumber]=" .. urlenc(PF), method = "GET" }, "PAGE_FIELD", "in the query of a GET")
fires({ uri = "/ajax/render/pagenav", body = "pagenav[pagenumber]x[y]=5%5E3" }, "PAGE_FIELD", "a decoy sub-key PHP ignores")
fires({ uri = "/ajax/render/some_template", body = "unknown_field=" .. urlenc(PF) }, "PAYLOAD", "a field not in the list")
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc((PF:gsub("%)", " ) z"))) }, "PAYLOAD", "letters and spaces between")
-- few XORs, one per whole string (evaluates to pi() in PHP)
local COMPACT = "(((9**999).(9))^((9).(-9))^((0).(8))^((0).(2)))()"
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc(COMPACT) }, "PAYLOAD", "a compact payload")
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc((COMPACT:gsub("%)%(%)$", ")/*(9)*/()"))) }, "PAYLOAD", "a comment before the call")
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc((COMPACT:gsub("%)%.%(", ")./**/("))) }, "PAYLOAD", "comments in the joins")
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc("(((1).-1)^((2).-3))()") }, "PAYLOAD", "joined with a sign, no .(")
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc("(((1)..1)^((2)..3))()") }, "PAYLOAD", "joined with a leading-dot number")
-- a comment between the dot and a digit makes it a join (checked in PHP)
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc("(((1)./**/1)^((2)./**/3)^((9**999)./**/9))()") }, "PAYLOAD", "a comment after every dot")
fires({ uri = "/ajax/render/some_template", body = "unknown=" .. urlenc("(((1)./*9*//**/1)^((2)./*(*/3))/**/()") }, "PAYLOAD", "two comments, and one before the call")
fires({ uri = "/ajax/renderx/pagenav", body = "pagenum=5%5E3" }, "PAGE_FIELD", "the router matches a prefix")
fires({ body = "routestring=ajax/renderx/pagenav&pagenum=5%5E3" }, "PAGE_FIELD", "a prefix in routestring")
-- the route, the ways vBulletin's router and rewrite read it
fires({ body = "routestring=ajax/render/pagenav/" .. string.rep("a", 600) .. "&pagenum=5%5E3" }, "PAGE_FIELD", "a long routestring")
fires({ uri = "/forum/ajax/render/pagenav&pagenav[pagenumber]=5^3", body = "x=1" }, "PAGE_FIELD", "a field in the path (%26)")
fires({ uri = "/forum/ajax/render/x&unknown=" .. COMPACT, body = "x=1" }, "PAYLOAD", "a payload in the path")
fires({ uri = "/forum/ajax%2Frender/pagenav", body = "pagenum=5%5E3" }, "PAGE_FIELD", "a double-encoded slash")
fires({ uri = "/forum/x&routestring=ajax/render/pagenav", body = "pagenum=5%5E3" }, "PAGE_FIELD", "routestring in the path")
-- padding past what the edge holds (it hands over the first 32 KB)
fires({ body = (ROUTE .. "&x=" .. string.rep("a", 60000)):sub(1, 32768) }, "OVERSIZE", "padding, routestring in the body")
fires({ uri = "/ajax/render/pagenav", body = ("x=" .. string.rep("a", 60000)):sub(1, 32768) }, "OVERSIZE", "padding, the pretty path")
do
  local b = "----b1"
  local body = "--" .. b .. "\r\nContent-Disposition: form-data; name=\"routestring\"\r\n\r\najax/render/pagenav\r\n--" .. b ..
    "\r\nContent-Disposition: form-data; name=\"pagenav[pagenumber]\"\r\n\r\n" .. PF .. "\r\n--" .. b .. "--\r\n"
  fires({ body = body, ct = "multipart/form-data; boundary=" .. b }, "PAGE_FIELD", "multipart")
end
fires({ body = ROUTE .. "&pagenav%5Bpagenumber%5D=" .. urlenc(string.rep(PF .. "^", 12) .. "(1)") }, "PAGE_FIELD", "a ~30 KB body")
fires({ body = ROUTE .. "&pagenav%5Bpagenumber%5D=" .. urlenc(PF), burnin = true }, "PAGE_FIELD", "the burn-in second pass")

-- ── Forum traffic ───────────────────────────────────────────────────────────
local MATH = "(1.5)^2 + (2.5)^2 + (3.5)^2 + (4.5)^2 + (5.5)^2 + (6.5)^2 + (7.5)^2 + (8.5)^2 + (9.5)^2"
clean({ uri = "/forum/ajax/render/pagenav", body = "pagenav[pagenumber]=3&pagenav[totalpages]=9&pagenav[baseurl]=/forum/a(b)^c" }, "a real page change")
clean({ uri = "/ajax/render/display_Comments", body = "pagenum=2&count=+15&from=1.5&depth=-1" }, "plain numbers")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. MATH:gsub(" ", "+") }, "mathematics, spaces sent as +")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. urlenc(MATH) }, "mathematics, encoded")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. urlenc("(x+1)^(2). (x+2)^(3). (a)(b) = (c). Q & A (yes) | (no).") }, "a few powers in prose")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. urlenc("((x+1)^(2)). (a.b)(c) ^ (d). (e)(f)") }, "powers next to products")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. string.rep("a", 20000) }, "a long post the edge holds whole")
clean({ uri = "/forum/index.php", body = ("q=" .. string.rep("a", 60000)):sub(1, 32768) }, "a large body elsewhere")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. urlenc("$a = f(1).(2); if ($x & (1 << 3)) { return ($a ^ $b); }") }, "code")
clean({ uri = "/forum/index.php", body = "routestring=ajax/api/content_text&pagenum=" .. urlenc(PF) }, "another route")
clean({ uri = "/forum/index.php", body = "q=see+ajax/render/pagenav&pagenum=5%5E3" }, "the route named in another field")
-- another application's own ajax/render* endpoint
local PAD = ("x=" .. string.rep("a", 60000)):sub(1, 32768)
clean({ uri = "/module/shop/ajax/renderForm", body = PAD }, "a large form to /ajax/renderForm")
clean({ uri = "/module/shop/ajax/renderForm", body = "total=1%262" }, "a field of /ajax/renderForm")
clean({ uri = "/index.php/ajax/render", body = PAD }, "/ajax/render with no template")
clean({ uri = "/myajax/rendering/preview", body = PAD }, "/myajax/rendering/preview")
clean({ uri = "/forum/index.php", body = "routestring=x/ajax/render/pagenav&pagenum=5%5E3" }, "ajax/render inside another route")
clean({ uri = "/ajax/render/preview", body = "rawtext=" .. urlenc("(1.5/*a*/)^2 + (2./*b*/5)^2 (see) /* note */ (x)") }, "mathematics with comments")
clean({ uri = "/shop/", body = "count=(1)(2)&index=5%5E3" }, "another application")

-- ── Next to an armed block, the held rule does not take the headline ────────
do
  local _, _, id, action = run({ args = "id=1%27%20union%20select%201,2,3--%20-",
                                 body = ROUTE .. "&pagenav[pagenumber]=" .. urlenc(PF) })
  check(action == "block" and id ~= 10043, "an armed SQLi block keeps the headline (got " .. tostring(id) .. ")")
end

-- ── Edge cases and cost ─────────────────────────────────────────────────────
check(det.detect_cve_vbulletin_runmaths(nil, "post", nil, nil, nil, nil) == nil, "nil inputs are clean")
do
  local H = { ["content-type"] = "application/x-www-form-urlencoded" }
  local big = {
    "a=" .. string.rep(")^(", 80000),
    "a=" .. string.rep(").(", 80000),
    string.rep("pagenum=1(&", 20000),
    "routestring=" .. string.rep("ajax/render", 20000),
    "a=" .. string.rep("(", 80000) .. "^.(" .. string.rep(")", 80000) .. "(",
    "a=" .. string.rep("(9.(1)^", 30000) .. ")(",
    "a=^)(" .. string.rep("./**/", 25000),
    "a=^" .. string.rep("/*", 60000) .. ")(.(",
    string.rep("[", 100000) .. "=(",
    string.rep("a[", 50000) .. "]=(^",
  }
  local t0 = os.clock()
  for _, b in ipairs(big) do det.detect_cve_vbulletin_runmaths("/ajax/render/x", "post", "", b, H, nil) end
  do
    local u = "/ajax/render/x" .. string.rep("&pagenum=1(", 6000)
    det.detect_cve_vbulletin_runmaths(u, "post", "", "", H, nil)
  end
  local dt = os.clock() - t0
  print(string.format("adversarial: %.3f s", dt))
  check(dt < 1.0, string.format("adversarial inputs took %.3f s (want < 1 s)", dt))
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_cve_vbulletin_runmaths_test: ok")
