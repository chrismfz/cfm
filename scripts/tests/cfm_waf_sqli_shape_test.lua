-- Rule 334 (rule_sqli_shape, challenge_v2): sqlmap / scanner SQLi shapes that
-- reached the origin past 301 / 309 / 319's value-break guard. Every positive
-- below is a request taken from the fleet's access logs (2026-12-21 sweep,
-- hosts and random markers shortened); the negatives are prose and app
-- traffic the shapes must leave alone. Driven through the REAL engine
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

local function h()
  return {
    ["User-Agent"]      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36",
    ["Accept"]          = "text/html,application/xhtml+xml",
    ["Accept-Language"] = "el-GR,el;q=0.9",
    ["Referer"]         = "https://example.gr/",
  }
end

-- The rule-334 hit of one request, whatever the headline: (reason, action).
local n = 0
local function shape(uri, args)
  n = n + 1
  local _, _, _, _, hits = waf.check({
    uri = uri, args = args, method = "GET", ip = "203.0.113." .. n,
    headers = h(), body = "", raw_uri = uri .. (args ~= "" and ("?" .. args) or ""),
    host = "example.gr",
  })
  for _, x in ipairs(hits or {}) do
    if x.waf_rule_id == 334 then return x.reason, x.action end
  end
  return nil
end

-- ── Positives: each tag, from the fleet ─────────────────────────────────────
local pos = {
  -- a value ending in a letter, then UNION ALL SELECT (301 / 319 need a
  -- digit, quote or paren right before union)
  { "UNION_OPERAND", "/index.php",
    "route=product%2Fcategory%20UNION%20ALL%20SELECT%20%27okqzxbfx%27%2CNULL--%20eca0nr&path=5050" },
  { "UNION_OPERAND", "/index.php",
    "page=1&act=viewCat%20UNION%20ALL%20SELECT%20NULL%2C%27xbsgralu%27--%20faks91&catId=74" },
  { "UNION_OPERAND", "/index.php",
    "language=English&srsltid=AfmBOop0ZqRUU8XQ%20UNION%20ALL%20SELECT%20%27jthciiph%27%2CNULL--%20tzbvxj" },
  -- base64 value ending in `=` (319 blocks the same payload after a quote)
  { "UNION_OPERAND", "/downloadfile.php",
    "fn=NDMyMDNfcGVyaXN0cm9maWtvX3Bpc3RvbGV0by5wZGY%3D%20UNION%20ALL%20SELECT%20%27apaync%27%2CNULL--%20xeri5q" },
  -- PhpRegexScanner/1.0, '+' as the space
  { "UNION_OPERAND", "/product-tag/scott/",
    "filter_size=xxl+union+all+select+exp(1),exp(1),exp(1),exp(1)&filter_sex=for-men" },
  { "UNION_OPERAND", "/product-tag/scott/",
    "filter_size=xxl&filter_sex=for-men+union+all+select+exp(1)" },
  -- sqlmap PostgreSQL / Oracle (||) and MSSQL (+) marker concatenation
  { "CHR_CONCAT", "/pegasus/h007/rss00.php",
    "p00=3000002&lang=GR%29%20AND%206520%3DCAST%28%28CHR%28113%29%7C%7CCHR%28106%29%7C%7CCHR%28106%29%29%20AS%20NUMERIC%29" },
  { "CHR_CONCAT", "/gr/index.php",
    "id=archeio&post=for-irianna%29%20AND%208023%20IN%20%28SELECT%20%28CHAR%28113%29%2BCHAR%28118%29%2BCHAR%28118%29%29%29" },
  -- MySQL executable comments around extractvalue( (309 missed it)
  { "EXEC_COMMENT", "/shop//",
    "add-to-cart=8387'/**7**/AND/**7**//*!50000eXtracTvalUe/**4**/*/(1,+/*!50000cOnCat/**8**/*/(0x7e,/**7**/(/*!50000SelEct/**0**/*/+version/**7**/())))--+-" },
  -- the same 3+ digit number on both sides
  { "NUM_TAUTOLOGY", "/pegasus/products01/tab00.php",
    "code=45920&cd=%29%20AND%20%28261465987%3D261465987%27" },
  { "NUM_TAUTOLOGY", "/index.php",
    "limit=%29%20AND%20%28908581170%3D908581170AND%20x" },
  -- sqlmap's column count after a value ending in a letter
  { "ORDER_BY_DASH", "/index.php",
    "pcode_from_q=Y%20ORDER%20BY%201--%20-&dispatch=products.search" },
  { "ORDER_BY_DASH", "/pegasus/products01/tab00.php",
    "code=45920&cd=%20ORDER%20BY%201--%20-" },
  -- a time probe with a space before the paren, in a pretty-URL path and in
  -- the query (309's `sleep(` tokens never see `sleep (`)
  { "SLEEP_SPACE", "/search/test' AND SLEEP (3) -- ", "" },
  { "SLEEP_SPACE", "/goto/3135' AND SLEEP (3)#", "" },
  { "SLEEP_SPACE", "/search/test",
    "q=test%27%20AND%20(SELECT%201%20FROM%20(SELECT%20SLEEP%20(3))x)--%20" },
}
for _, c in ipairs(pos) do
  local reason, action = shape(c[2], c[3])
  check(reason == "WAF_SQLI_SHAPE:" .. c[1],
        "334 should tag " .. c[1] .. " on " .. c[2] .. "?" .. c[3] .. " (got " .. tostring(reason) .. ")")
  check(reason == nil or action == "challenge_v2",
        "334 ships challenge_v2, got action " .. tostring(action) .. " for " .. c[3])
end

-- ── Negatives: prose and app traffic ────────────────────────────────────────
local neg = {
  { "/search", "q=credit+union+all+selected+accounts" },   -- union as a noun
  { "/search", "q=union+select+board+meeting" },
  { "/search", "q=the+union+select+1st+team" },            -- no closer after the operand
  { "/blog/union-select-null-results", "" },                -- path words, no SQL
  { "/s", "q=year+2026+and+2025=2026" },                   -- different numbers
  { "/s", "q=and+100%3D100+percent" },                     -- N=N then prose
  { "/s", "sort=price&order=asc&orderby=1" },
  { "/s", "q=order+by+date+--+newest" },
  { "/p", "color=char(10)" },                               -- one char(), no concat
  { "/", "utm_source=%7B%7Bsite_source_name%7D%7D&utm_campaign=%7B%7Bcampaign.name%7D%7D" },
  { "/pegasus/h003/subscription00.php",
    "pcode=H003_SUBSCRIPTION&action=../products05/showlist00.php&pcode=WISHLIST&add=042378" },
  { "/rologia/rologia-xeiros/", "sort_by=product&sort_order=asc&layout=short_list" },
  { "/s", "q=work+and+sleep+(well)" },                     -- no number in the parens
  { "/s", "q=sleep+(3+hours)+and+eat" },                   -- no and/or/select before it
}
for _, c in ipairs(neg) do
  local reason = shape(c[1], c[2])
  check(reason == nil, "334 must not tag " .. c[1] .. "?" .. c[2] .. " (got " .. tostring(reason) .. ")")
end

-- ── Detector edge cases ─────────────────────────────────────────────────────
check(det.detect_sqli_shape(nil, nil) == nil, "nil scan strings are clean")
check(det.detect_sqli_shape("", "") == nil, "empty scan strings are clean")
-- the operand must close: a select list that runs into prose is not SQL
check(det.detect_sqli_shape("/s?q=x union select null products", "/s?q=x union select null products") == nil,
      "union select null followed by a word is not a closed operand")
check(det.detect_sqli_shape("/s?q=x union select null--", "/s?q=x union select null --") == "UNION_OPERAND",
      "union select null-- closes")
-- comment-collapsed union/**/select (strip leaves `unionselect`)
check(det.detect_sqli_shape("/s?q=x", "/s?q=abc unionselect 1,2") == "UNION_OPERAND",
      "comment-collapsed unionselect with an operand list")

-- ── Cost: adversarial input stays cheap ─────────────────────────────────────
-- thousands of unclosed `union select '`, long digit runs after `and`, long
-- runs of separators: each detector pass must stay well under a millisecond
-- budget per KB (a regression to count x length would take seconds here).
do
  local big1 = "/s?q=" .. string.rep("x union select 'aaaa", 800)            -- ~16 KB, never closes
  local big2 = "/s?q=" .. string.rep("and " .. string.rep("9", 60) .. "=8 ", 200)
  local big3 = "/s?q=order" .. string.rep(" ", 8000) .. "by 1"
  local big4 = "/s?q=" .. string.rep("chr(1)", 2000)
  local big5 = "/s?q=" .. string.rep("and ( sleep (", 1200)
  local t0 = os.clock()
  for _ = 1, 5 do
    det.detect_sqli_shape(big1, big1)
    det.detect_sqli_shape(big2, big2)
    det.detect_sqli_shape(big3, big3)
    det.detect_sqli_shape(big4, big4)
    det.detect_sqli_shape(big5, big5)
  end
  local dt = os.clock() - t0
  check(dt < 1.0, string.format("adversarial inputs took %.3f s for 5 rounds (want < 1 s)", dt))
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_sqli_shape_test: ok")
