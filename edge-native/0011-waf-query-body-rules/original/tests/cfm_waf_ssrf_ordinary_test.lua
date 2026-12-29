-- Rule 701 (WAF_SSRF) on what ordinary content carries (docs/waf.md FP case 15): a
-- JavaScript stack frame in a page scanner's report, a post's link to a file
-- on its author's own PC, a `tel://` phone number. None is a hit, and none
-- hides an address that is one, wherever that stands in the same request.

local logged = {}
_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
  ERR           = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local det = require("cfm_waf_detectors")

local fails, n = 0, 0
local function check(cond, msg)
  n = n + 1
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

for k, m in pairs(waf.get_config()) do
  if k:sub(1, 5) == "rule_" and type(m) == "string" and k ~= "rule_ssrf" then waf.set_rule(k, "disabled") end
end

local JSON, FORM = "application/json", "application/x-www-form-urlencoded"
-- what 701 makes of a request, whole: nil, or its tag
local function tag(body, ct, args, uri)
  local hit, reason, _, action = waf.check({
    uri = uri or "/wp-json/x/v1/y", args = args or "", method = body and "POST" or "GET", raw_uri = uri or "/x",
    host = "www.example.gr", ip = "198.51.100.9", body = body or "", cookie = "",
    headers = { host = "www.example.gr", ["user-agent"] = "Mozilla/5.0", accept = "*/*", ["content-type"] = ct or JSON },
  })
  if not hit then return nil end
  check(action == "challenge_v2", "701 stays challenge_v2: " .. tostring(action))
  return (tostring(reason):gsub("^WAF_SSRF:", ""))
end
local function none(what, ...) local t = tag(...); check(t == nil, what .. ": " .. tostring(t)) end
local function is(want, what, ...) local t = tag(...); check(t == want, what .. ": want " .. want .. ", got " .. tostring(t)) end

-- ── A stack frame ────────────────────────────────────────────────────────────
local function report(frame, more)
  return '{"event":"scan.completed","data":{"result":{"trackers":[{"name":"_ga","initiator":["https://a.gr/x.js",'
    .. '"scan:run;Page.run (' .. frame .. ')"]}]' .. (more or "") .. "}}}"
end
none("a frame", report("file:///srv/app/x.js:10:5"))
none("a frame, its address encoded", report("file%3A///srv/app/x.js:10:5"))
none("a frame, encoded whole", report("file%3A%2F%2F%2Fsrv%2Fapp%2Fx.js%3A10%3A5"))
none("a frame, JSON's own slashes", report("file:\\/\\/\\/srv\\/app\\/x.js:10:5"))
none("a module's", report("file:///srv/node_modules/b-c_d/1.2/index.js:1:2"))
none("many", report("file:///a/b.js:1:2", ',"more":["at x (file:///a/c.js:3:4)","at y (file:///a/d.js:55:6)"]'))
-- a report as long as those seen: 11 frames in 15 KB, the first past 2 KB
none("a long one", report("https://a.gr/" .. ("x"):rep(2048), "," .. ('"i":["at (file:///srv/app/x.js:10:5)","'
  .. ("y"):rep(1200) .. '"],'):rep(11) .. '"n":1'))
is("SSRF_FILE", "a frame and a file", report("file:///a/b.js:1:2", ',"url":"file:///etc/passwd"'))
is("SSRF_FILE", "a file and a frame", '{"url":"file:///etc/passwd","at":"(file:///a/b.js:1:2)"}')
is("SSRF_GOPHER", "a frame and gopher://", report("file:///a/b.js:1:2", ',"url":"gopher://127.0.0.1:6379/_"'))
is("SSRF_DWORD_IP", "a frame and a number", report("file:///a/b.js:1:2", ',"url":"http://2130706433/"'))
for _, f in ipairs({ "file:///etc/passwd", "file:///etc/passwd:1:2", "file:///a/b.js", "file:///a/b.js:1",
                     "file:///etc/passwd#x.js:1:2", "file:///etc/passwd?x.js:1:2", "file:///etc/passwd%2523x.js:1:2",
                     "file:///etc/passwd%252523x.js:1:2", "file:///etc/passwd%00.js:1:2", "file:///etc/passwd;.js:1:2",
                     "file:///etc/passwd x.js:1:2", "file://localhost/a/b.js:1:2", "file:///a/b.php:1:2",
                     "file:///a/b.mjs:1:2", "file:///a/b.ts:1:2", "file:///a/@b/c.js:1:2", "file:///a/b+c.js:1:2",
                     "file:///srv/../etc/passwd.js:1:2", "file:///srv/..\\etc\\x.js:1:2" }) do
  is("SSRF_FILE", "no frame, " .. f, report(f))
end
is("SSRF_FILE", "a frame without its brackets", '{"url":"file:///a/b.js:1:2"}')
is("SSRF_FILE", "a style's", '{"html":"<p style=background:url(file:///etc/passwd)>"}')

-- each `file://` is judged by itself, then the other schemes, then the numbers
for _, more in ipairs({ { "file:///etc/passwd", "SSRF_FILE" }, { "(file:///etc/passwd)", "SSRF_FILE" },
                        { "gopher://127.0.0.1:6379/_", "SSRF_GOPHER" }, { "dict://127.0.0.1:11211/", "SSRF_DICT" },
                        { "ldap://a.gr/x", "SSRF_LDAP" }, { "ftp://a.gr/x", "SSRF_FTP" },
                        { "http://2130706433/", "SSRF_DWORD_IP" }, { "http://0x7f000001/", "SSRF_HEX_IP" },
                        { "https://0177.00.00.01/", "SSRF_OCTAL_IP" } }) do
  is(more[2], "two frames, then " .. more[1],
    report("file:///a/b.js:1:2", ',"b":"(file:///a/c.js:3:4)","u":"' .. more[1] .. '"'))
  is(more[2], more[1] .. ", then a frame", '{"u":"' .. more[1] .. '","b":"(file:///a/c.js:3:4)"}')
  is(more[2], "a link, then " .. more[1], '{"c":"<a href=\\"file:///C:/Users/x/a.pdf\\">x</a>","u":"' .. more[1] .. '"}')
end
-- `../` or `..\`, anywhere: nothing is let go
for _, up in ipairs({ "../", "..\\\\", "%2e%2e/", "%252e%252e%252f", "..\\/", "\\u002e\\u002e\\u002f" }) do
  is("SSRF_FILE", "a frame and " .. up, report("file:///a/b.js:1:2", ',"p":"a/' .. up .. 'b"'))
  is("SSRF_FILE", "a link and " .. up, '{"p":"' .. up .. 'x","c":"<a href=\\"file:///C:/Users/x/a.pdf\\">x</a>"}')
  is("SSRF_FILE", "in a link, " .. up, '{"c":"<a href=\\"file:///C:/Users/' .. up .. up .. 'etc/passwd\\">x</a>"}')
end
is("SSRF_FILE", "a frame, and ../ in the query", report("file:///a/b.js:1:2"), nil, "p=../x")

-- ── A post's own link ────────────────────────────────────────────────────────
local USER = "file:///C:/Users/x/Downloads/%CE%B1%CE%B2%20c.pdf"
none("a link", '{"content":"<p><a href=\\"' .. USER .. '\\">x</a></p>"}')
none("a link in a form", "content=%3Ca+href%3D%22file%3A%2F%2F%2FC%3A%2FUsers%2Fx%2Fa.pdf%22%3Ex", FORM)
none("a form that adds slashes", "content=%3Ca+href%3D%5C%22file%3A%2F%2F%2FC%3A%2FUsers%2Fx%2Fa.pdf%5C%22%3Ex", FORM)
none("a link with a class", '{"content":"<a class=\\"b\\" href=\\"' .. USER .. '\\">x</a>"}')
is("SSRF_FILE", "an image", '{"content":"<img src=\\"file:///C:/Users/x/a.png\\">"}')
none("a link cut by the budget", '{"content":"<a href=\\"file:///C:/Users/x/Down')
none("two", '{"content":"<a href=\\"' .. USER .. '\\">x</a><a href=\\"file:///D:/Users/x/b.doc\\">y</a>"}')
is("SSRF_FILE", "a link and a file", '{"content":"<a href=\\"' .. USER .. '\\">x</a>","url":"file:///etc/passwd"}')
is("SSRF_FILE", "a link and a frame that is a file",
  '{"content":"<a href=\\"' .. USER .. '\\">x</a>","css":"url(file:///proc/self/environ)"}')
for _, f in ipairs({ "file:///C:/Users/x/../../Windows/win.ini", "file:///C:/Windows/win.ini", "file:///C:/inetpub/web.config",
                     "file:///etc/passwd", "file:///C:/", "file://C:/Users/x/a", "file:///home/x/a.pdf" }) do
  is("SSRF_FILE", "no link of a user's, " .. f, '{"content":"<a href=\\"' .. f .. '\\">x</a>"}')
end
for _, f in ipairs({ "&#46;&#46;/&#46;&#46;/etc/passwd", ".%2509./.%2509./etc/passwd", ".\\t./.\\t./etc/passwd",
                     "%25252e%25252e/%25252e%25252e/etc/passwd" }) do
  is("SSRF_FILE", "a way up its reader still decodes, " .. f, '{"content":"<img src=\\"file:///C:/Users/' .. f .. '\\">"}')
end
-- the same behind a quote that is part of the path to the app, or beside another link
for _, up in ipairs({ "&#46;&#46;/", "..&#47;", "&period;&period;/", "..&sol;", "..&bsol;", "%25252e%25252e/", "\\\\u002e\\\\u002e/",
                      ".\\t./", ".%09./", ".&tab;./", "&#x2e;&#x2e;/" }) do
  for _, q in ipairs({ "", "%22/", "%2522/", "%22%3E/" }) do
    is("SSRF_FILE", "a way up, " .. q .. up,
      '{"html":"<a href=\\"file:///C:/Users/' .. q .. up:rep(3) .. 'etc/passwd\\">x</a>"}')
  end
end
-- the same for an app that works on the text once more: slashes, entities, tags, odd bytes
for _, up in ipairs({ ".\\\\./", ".\\\\.\\\\/", "&amp;#46;&amp;#46;/", "&amp;amp;#46;&amp;amp;#46;/", "&amp;period;&amp;period;/",
                      ". ./", ".é./", ".\255./", ".<b>./", "..<b>/", ".&lt;b&gt;./", ".&nbsp;./", ".&amp;zwnj;./",
                      "&percnt;2e&percnt;2e/", "&&num;46;&&num;46;/", "\\\\056\\\\056/", ".\\\\b./" }) do
  for _, tag in ipairs({ "<a ", '<link x=\\"<a \\" ', '<image x=\\"<a \\" ' }) do
    is("SSRF_FILE", "a way up, " .. tag .. up,
      '{"html":"' .. tag .. 'href=\\"file:///C:/Users/' .. up:rep(3) .. 'etc/passwd\\">x"}')
  end
end
none("a sentence that ends in dots", '{"content":"<p>Wait...</p><p>a &amp; b.. <a href=\\"' .. USER .. '\\">x</a>...<\\/p>\\r\\n<p>?a=1&amp;page=2</p>"}')
for _, h in ipairs({ '<base href=\\"file:///C:/Users/\\"><img src=\\"/etc/passwd\\">',
                     '<base x=<a href=\\"file:///C:/Users/\\"><img src=\\"/etc/passwd\\">',
                     '<svg xml:base=\\"file:///C:/Users/\\"><image href=\\"/etc/passwd\\"/></svg>' }) do
  is("SSRF_FILE", "a base, " .. h, '{"html":"' .. h .. '"}')
end
is("SSRF_FILE", "a field's whole value", '{"url":"' .. USER .. '"}')
is("SSRF_FILE", "a parameter's", nil, nil, "url=file:///C:/Users/x/a")

-- ── A number ─────────────────────────────────────────────────────────────────
none("tel://", '{"content":"<a href=\\"tel://2102345678\\">210 234 5678</a>"}')
none("tel:// in a query", nil, nil, "u=tel://2102345678")
none("a link to call", 'c=%3Ca+href%3D%22tel%3A%2F%2F2102345678%22%3E', FORM)
for _, u in ipairs({ "http://2130706433/", "https://2130706433/", "HTTP://2130706433", "jar:http://2130706433/!/",
                     "http%3A%2F%2F2130706433", "http:\\/\\/2130706433" }) do
  is("SSRF_DWORD_IP", u, '{"u":"' .. u .. '"}')
  is("SSRF_DWORD_IP", "a phone and " .. u, '{"c":"tel://2102345678","u":"' .. u .. '"}')
  is("SSRF_DWORD_IP", u .. " and a phone", '{"u":"' .. u .. '","c":"tel://2102345678"}')
end
-- behind any other scheme, and in any other form, it is an address
for _, scheme in ipairs({ "ftps", "telnet", "imap", "smtp", "rtsp", "x", "hotel", "fbapp", "htt\\\\u0070", "htt%2570", "htt&#112;" }) do
  is("SSRF_DWORD_IP", scheme .. " and a number", '{"u":"' .. scheme .. '://2130706433/"}')
  is("SSRF_DWORD_IP", "a phone, " .. scheme .. " and a number", '{"a":"tel://2102345678","u":"' .. scheme .. '://2130706433/"}')
end
is("SSRF_OCTAL_IP", "tel:// and octal", '{"b":"tel://0177.00.00.01/"}')
is("SSRF_HEX_IP", "tel:// and hex", '{"b":"tel://0x7f000001/"}')
is("SSRF_GOPHER", "gopher:// and a number", "{\"u\":\"gopher://2130706433/_x\"}")
is("SSRF_GOPHER", "a frame, gopher:// and a number", report("file:///a/b.js:1:2", ',"u":"gopher://2130706433/_"'))
is("SSRF_FILE", "file:// and a number", '{"u":"file://2130706433/x"}')
is("SSRF_OCTAL_IP", "octal", '{"c":"tel://2102345678","u":"http://0177.00.00.01/"}')
is("SSRF_HEX_IP", "hex", '{"c":"tel://2102345678","u":"http://0x7f000001/"}')

-- ── ftp:// under /wp-admin/, as before ───────────────────────────────────────
none("ftp:// among a plugin's settings", "u=ftp://a.gr/x", FORM, nil, "/wp-admin/admin.php")
none("with a frame", "u=ftp://a.gr/x&t=(file:///a/b.js:1:2)", FORM, nil, "/wp-admin/admin.php")
is("SSRF_DWORD_IP", "with a frame and a number", "u=ftp://a.gr/x&v=http://2130706433/&t=(file:///a/b.js:1:2)", FORM, nil, "/wp-admin/admin.php")
is("SSRF_SFTP", "with a frame and sftp://", "u=sftp://a.gr/x&t=(file:///a/b.js:1:2)", FORM, nil, "/wp-admin/admin.php")
is("SSRF_FTP", "elsewhere", "u=ftp://a.gr/x", FORM)

-- ── The first reading is the wide one ────────────────────────────────────────
check(det.detect_ssrf_proto("", "(file:///a/b.js:1:2)") == "SSRF_FILE", "detect_ssrf_proto: a frame")
check(det.detect_ssrf_proto("", "tel://2102345678") == "SSRF_DWORD_IP", "detect_ssrf_proto: a phone")

-- ── Its cost on a body made for it stays linear ──────────────────────────────
for what, unit in pairs({ frames = "(file:///", dots = "(file:///a.js.js.js.js.js.js.js.js", links = '<a href="file:///c:/users/', open = "<a ", href = "<a href=", href1 = " href=\\", back = "\\",
                          mixed = "='file:///c:/users/=\"file:///c:/users/", slashes = "=\\\\\\\\\\\\\\\\\\\\", eq = "=", tel = "tel://2102345678" }) do
  local function cost(len)
    local s = '<a href="file:///c:/users/' .. unit:rep(math.floor(len / #unit)) .. "x"
    local t = os.clock()
    for _ = 1, 20 do det.ssrf_proto_tag("SSRF_FILE", s) end
    return os.clock() - t
  end
  cost(32768)
  local big = cost(262144)
  if os.getenv("CFM_TEST_COST") then print(what, cost(65536), big) end
  check(big < 5, what .. ": " .. big .. " s for 20 readings of 256 KB")
end

if fails > 0 then io.stderr:write(fails .. " failed\n"); os.exit(1) end
print("cfm_waf_ssrf_ordinary_test: OK (" .. n .. " checks)")
