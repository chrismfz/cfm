-- What follows from a hit of the WAF, by cfm_waf.lua and cfm.lua, and by cfm-edge for the requests that it does itself
-- (its modules/cfm_waf/src/told.rs; NATIVE-FLOW.md, step 5.5): by what key and for how long the daemon is told of a client once, which
-- other rules and site modes are named, whether too many logins are among the hits, where a crawler is sent. Both make the same of
-- scripts/tests/fixtures/waf_told.tsv, which this writes anew with
--
--   luajit scripts/tests/cfm_waf_told_test.lua --write      (and then: cp it to cfm-edge's modules/cfm_waf/tests/told.tsv)
--
-- A line: `hit`, the client, the action, the rule that heads it, 1 where that was a challenge of a client who has solved one, the hits (<rule>:<action>:<was>:<reason>, a
-- comma between), `=`, the key, its window, the other rules, the modes, the 501 that it is capped for, 1 for a crawler's redirect, 1 for a hit of this site alone.
-- Or `go`, a target, `=`, the Location.

_G.ngx = {
  now = function() return 1000 end, decode_base64 = function() end, log = function() end, ERR = 0, WARN = 1, INFO = 2,
}
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local FILE = "scripts/tests/fixtures/waf_told.tsv"

-- cfm.lua's own lines
local src = assert(io.open("configs/lua/cfm.lua")):read("*a")
local from = assert(src:find("          local path, q = ruri:match", 1, true), "cfm.lua: the redirect's path")
local last = '          local to = path .. ((nq ~= "") and ("?" .. nq) or "")\n'
local _, upto = src:find(last, from, true)
local location = assert(loadstring("local ruri, waf = ...\n" .. src:sub(from, assert(upto, "cfm.lua: the redirect's end")) .. "return to"))

local seed = 20270101
local function pick(t)
  seed = (seed * 1103515245 + 12345) % 2147483648
  return t[math.floor(seed / 65536) % #t + 1]
end

local ACTIONS = { "logonly", "logonly", "challenge", "challenge_v2", "challenge_click", "block" }
local WAS = { "-", "-", "-", "-", "none", "logonly", "challenge", "challenge_v2", "challenge_click", "block" }
local REASONS = { "WAF_BAD_UA:emptyua:score=6", "WAF_RCE", "WAF_RCE:LOLBIN:foo", "WAF_CVE:CVE_2026_1:X:Y", "WAF_CART_CRAWL:CRAWLER", "WAF_CART_CRAWL:CRAWLER:X",
  "WAF_CART_CRAWL:XSITE", "WAF_CART_CRAWL", "WAF_CART_CRAWL:", "WAF_CART_CRAWL::X", "WAF_WISHLIST_CRAWL:NO_REFERER:IN_APP", "WAF_FETCH_METADATA:NO_FETCH_META_GFE", "WAF_PHP_DIR:UPLOADS",
  "WAF_TRAVERSAL_FIELD:A:B", "WAF_BODY_METHOD:GET", "WAF_OBJECT_FIELD:A", "WAF_SQLI_SUBQUERY:A", "WAF_COOKIE_COMMAND:A", "WAF_UPLOAD_PROGRAM:A", "WAF_SCRIPT_FIELD:A",
  "WAF_GUEST_ROLE:A", "WAF_GUEST_OPTION:A", "WAF_SQLI_FIELD:UNION", "WAF_AUTH_BURST:WP", "WAF_CF_NOCLIENT:X", "", ":X", "X" }
local IDS = { 501, 530, 530, 531, 337, 320, 404, 412, 413, 501, 10020, 10018 }

local function line_of(ip, action, id, turned, hits)
  local t, s = {}, {}
  for i, h in ipairs(hits) do
    t[i] = { waf_rule_id = h[1], action = h[2], was = h[3] ~= "-" and h[3] or nil, reason = h[4], ttl = 1 }
    s[i] = table.concat(h, ":")
  end
  local head
  for _, h in ipairs(t) do if h.waf_rule_id == id then head = h break end end
  local own = waf.site_own(action, id, t)
  local _, key, secs = waf.should_push({ add = function() return true end }, ip, head.reason, action, id, own)
  local also, modes = table.concat(waf.also_rule_ids(t, id), " "), table.concat(waf.site_modes(t, id) or {}, " ")
  -- as cfm.lua asks
  local burst = action == "logonly" and turned == 1 and waf.hits_auth_burst(t)
  return table.concat({ "hit", ip, action, id, turned, table.concat(s, ","), "=", key, secs, also, modes, burst and "501 " .. burst.reason or "",
    action == "logonly" and waf.cart_crawl_redirect(t) and 1 or 0, own and 1 or 0 }, "\t")
end

local lines = {}
local function hit(...) lines[#lines + 1] = line_of(...) end
for _, r in ipairs(REASONS) do
  for _, a in ipairs({ "logonly", "challenge_v2", "block" }) do hit("203.0.113.7", a, 404, 0, { { 404, a, "-", r } }) end
end
for _ = 1, 400 do
  local hits = {}
  for i = 1, pick { 1, 1, 2, 3, 5, 20, 30 } do
    hits[i] = { pick(IDS), pick(ACTIONS), pick(WAS), pick(REASONS) }
    if i > 12 then hits[i][1] = 600 - i end
  end
  local h = pick(hits)
  -- a rule is there once in a verdict, or its first hit stands for it
  for _, x in ipairs(hits) do if x[1] == h[1] then h = x break end end
  local turned = (h[2]:find("^challenge") and pick { true, false }) and 1 or 0
  hit(pick { "203.0.113.7", "2001:db8::1" }, turned == 1 and pick { "logonly", "logonly", "block" } or h[2], h[1], turned, hits)
end
local PATHS = { "/", "/shop/", "//evil.example/x", "/\\evil.example", "\\\\evil.example/", "///", "http://a.example/x/y", "http://a.example//b.example", "https://a.example", "HTTP://a.example/", "x",
  "*", "1http://a/b", "a+b-c.d://h/p", "a_b://h/p", "a.example:443", "/%2F%2Fb", "/a b", "/a//b", "://h/p", "http:/a/b" }
local QUERIES = { "", "?", "?add-to-cart=7", "?a=1&add-to-cart=7&b=2", "?add-to-cart", "?add-to-cart[]=7", "?add-to-cart[x=7", "?%61dd-to-cart=7", "?add%2Dto-cart=1&x", "?&&a=1&&", "?add.to.cart=1",
  "?+add-to-cart=7", "?%20add-to-cart=7&x=%zz", "?add-to-cart%00z=7", "?Add-To-Cart=7", "?a=?add-to-cart=7&b", "?add-to-cart+=1", "?=add-to-cart", "?[add-to-cart]=1", "?a[add-to-cart]=1",
  "?add-to-cart%5b0%5d=1", "?add-to-cart%=1", "?add-to-cart%2=1" }
for i, p in ipairs(PATHS) do
  for j, q in ipairs(QUERIES) do
    if i < 4 or j < 5 or (i + j) % 5 == 0 then lines[#lines + 1] = table.concat({ "go", p .. q, "=", location(p .. q, waf) }, "\t") end
  end
end
local now = table.concat(lines, "\n") .. "\n"

if arg and arg[1] == "--write" then
  local f = assert(io.open(FILE, "w"))
  f:write(now)
  f:close()
  print("written: " .. #lines .. " lines")
  return
end
local f = assert(io.open(FILE), FILE .. " is not there")
local was = f:read("*a")
f:close()
local n = 0
local old = was:gmatch("([^\n]*)\n")
for _, l in ipairs(lines) do
  local o = old()
  if o ~= l then
    n = n + 1
    if n < 6 then io.stderr:write("FAIL: the fixture has\n  ", tostring(o), "\nnow it is\n  ", l, "\n") end
  end
end
if old() then n = n + 1 io.stderr:write("FAIL: the fixture has more lines\n") end
if n > 0 then
  io.stderr:write("cfm_waf_told: ", n, " lines differ. If that is meant: cfm-edge's told.rs has to follow, and both files\n")
  os.exit(1)
end
print("cfm_waf_told: OK (" .. #lines .. ")")
