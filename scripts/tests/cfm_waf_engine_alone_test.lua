-- What check() does with a hit of the rules on a request's path, headers and query that have no
-- Lua (cfm_waf_native_request.lua ALONE; edge-native/0010-waf-query-header-rules): each tag's
-- mode as shipped, the parts of a verdict that stay in Lua, and who has the headline. What is
-- a hit is cfm-edge's to say and is tested there; what every such rule does alike (excluded,
-- switched off, not reported) is in cfm_waf_native_request_test.lua.

_G.ngx = { now = function() return 1000 end, decode_base64 = function() end, log = function() end, ERR = 0, WARN = 1, INFO = 2 }
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")
local engine = dofile("scripts/tests/waf_engine_stub.lua")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local shipped = waf.get_config()
local function ship() for k, v in pairs(shipped) do if k:find("^rule_") then waf.set_rule(k, v) end end end
-- `<id> <action> <reason>` of the headline, then every hit's id and action
local function run(says, more)
  engine.says(says)
  local c = { uri = "/x", raw_uri = "/x", args = "", method = "GET", ip = "203.0.113.5", host = "shop.example", body = "", cookie = "",
              headers = { ["user-agent"] = "Mozilla/5.0", accept = "*/*" } }
  for k, v in pairs(more or {}) do c[k] = v end
  local _, reason, ttl, action, hits, id = waf.check(c)
  local all = {}
  for _, h in ipairs(hits or {}) do all[#all + 1] = h.waf_rule_id .. ":" .. h.action end
  return reason and id .. " " .. action .. " " .. reason or "-", table.concat(all, " "), ttl, hits
end
local function is(says, want, label, more, all)
  local got, hits = run(says, more)
  check(got == want and (not all or hits == all), (label or want) .. ": " .. got .. " [" .. hits .. "]")
end

-- ── As shipped: a hit of each, and of the tags with a mode of their own ─────
for _, t in ipairs({
  { { 101, "TRAVERSAL" }, "block WAF_TRAVERSAL" }, { { 102, "SEG", nil, 900 }, "challenge_v2 WAF_LONG_PATH:SEG_900" },
  { { 103, "RAW_PATH" }, "block WAF_TRAVERSAL:RAW_PATH" }, { { 202, "QUOTED" }, "block WAF_UA_QUOTED:QUOTED" },
  { { 302, "XSS" }, "challenge_v2 WAF_XSS" }, { { 306, "SER_O_PLAIN" }, "challenge_v2 WAF_SERIALIZE:SER_O_PLAIN" },
  { { 308, "SHELLSHOCK_HDR", "referer" }, "block WAF_SHELLSHOCK:SHELLSHOCK_HDR:referer" },
  { { 310, "CMD_EXEC" }, "block WAF_CMD_PARAM:CMD_EXEC" }, { { 312, "PAY_SEMI_CMD" }, "challenge_v2 WAF_CMD_PAYLOAD:PAY_SEMI_CMD" },
  { { 317, "PAY_BACKTICK" }, "challenge_v2 WAF_CMD_PAYLOAD:PAY_BACKTICK" }, { { 320, "RCE" }, "block WAF_RCE" },
  { { 321, "PROXY_HDR_SQLI_CLIENT_IP" }, "block WAF_PROXY_HDR:PROXY_HDR_SQLI:client-ip" },
  { { 332, "SUPERGLOBAL" }, "block WAF_RCE:PHP_ARGS_SUPERGLOBAL" }, { { 334, "CHR_CONCAT" }, "block WAF_SQLI_SHAPE:CHR_CONCAT" },
  { { 335, "VITE_FS" }, "block WAF_PROBE:VITE_FS" }, { { 335, "LFI_ABS" }, "block WAF_PROBE:LFI_ABS" },
  { { 335, "OAST" }, "logonly WAF_PROBE:OAST" }, { { 335, "SSTI_ARITH" }, "logonly WAF_PROBE:SSTI_ARITH" },
  { { 337, "WORKER", nil, 1 }, "logonly WAF_CF_NOCLIENT:WORKER:CFW" }, { { 337, "NOCLIENT" }, "logonly WAF_CF_NOCLIENT:NOCLIENT" },
  { { 339, "PAY_REDIR_NULL" }, "logonly WAF_CMD_PAYLOAD:PAY_REDIR_NULL" }, { { 411, "PING" }, "challenge_v2 WAF_WEBSHELL:PING" },
  { { 530, "CRAWLER" }, "logonly WAF_CART_CRAWL:CRAWLER" }, { { 530, "XSITE" }, "logonly WAF_CART_CRAWL:XSITE" },
  { { 530, "NO_REFERER" }, "challenge_v2 WAF_CART_CRAWL:NO_REFERER" }, { { 530, "NO_REFERER", nil, 1 }, "logonly WAF_CART_CRAWL:NO_REFERER" },
  { { 531, "CRAWLER" }, "logonly WAF_WISHLIST_CRAWL:CRAWLER" }, { { 531, "XSITE" }, "logonly WAF_WISHLIST_CRAWL:XSITE" },
  { { 531, "NO_REFERER" }, "challenge_v2 WAF_WISHLIST_CRAWL:NO_REFERER" }, { { 531, "NO_REFERER", nil, 1 }, "logonly WAF_WISHLIST_CRAWL:NO_REFERER" },
  { { 603, "HEADER_HTTPOXY" }, "challenge_v2 WAF_HEADER_VULN:HEADER_HTTPOXY" },
  { { 604, "CT_CHARSET_BYPASS", "ibm037" }, "challenge_v2 WAF_CT_ANOMALY:CT_CHARSET_BYPASS:ibm037" },
  { { 607, "TRACE" }, "block WAF_EXPLOIT_METHOD:TRACE" }, { { 608, "MULTI_CL" }, "challenge_v2 WAF_HTTP_SMUGGLING:MULTI_CL" },
  { { 609, "FLOOD", nil, 20000 }, "challenge_v2 WAF_HEADER_FLOOD:FLOOD:20000" },
  { { 613, "CT_REPEATED" }, "block WAF_CT_ANOMALY:CT_REPEATED" }, { { 801, "DBG_DEBUG" }, "challenge_v2 WAF_DEBUG_TOGGLE:DBG_DEBUG" },
}) do
  is({ t[1] }, t[1][1] .. " " .. t[2])
  local _, _, ttl = run({ t[1] })
  check(ttl == (t[2]:find("^block") and shipped.block_ttl_sec or shipped.default_ttl_sec), t[1][1] .. "'s ttl: " .. tostring(ttl))
end

-- ── 201: the score is the engine's, the threshold CFM's ─────────────────────
is({ { 201, "UA_EMPTY+HEAD", nil, 3 } }, "-", "a score below the threshold")
is({ { 201, "UA_EMPTY+NO_ACCEPT+NO_REFERER", nil, 4 } }, "201 challenge_v2 WAF_BAD_UA:UA_EMPTY+NO_ACCEPT+NO_REFERER:score=4")
is({ { 201, "UA_NIKTO" } }, "201 block WAF_BAD_UA:UA_NIKTO:score=99")
is({ { 201, "UA_EMPTY+URI_SQL_DUMP", nil, 5 } }, "201 block WAF_BAD_UA:UA_EMPTY+URI_SQL_DUMP:score=5", "a secret's path")
is({ { 201, "UA_EMPTY+URI_SQL_DUMP", nil, 5 } }, "201 challenge_v2 WAF_BAD_UA:UA_EMPTY+URI_SQL_DUMP:score=5", "but not a panel's own backup",
  { uri = "/cpsess123/getsqlbackup/a.sql.gz" })
waf.set_rule("rule_bad_ua", "logonly")
is({ { 201, "UA_NIKTO" } }, "201 logonly WAF_BAD_UA:UA_NIKTO:score=99", "a node's logonly is one for the scanners too")
waf.set_rule("rule_bad_ua", "challenge_v2")

-- ── 607 blocks at any mode that acts ────────────────────────────────────────
for mode, want in pairs({ challenge = "block", challenge_v2 = "block", block = "block", logonly = "logonly" }) do
  waf.set_rule("rule_exploit_methods", mode)
  is({ { 607, "CONNECT_NOT_PROXY" } }, "607 " .. want .. " WAF_EXPLOIT_METHOD:CONNECT_NOT_PROXY", "607 at " .. mode)
end
ship()

-- ── 312 to 317 say one thing of a request, the first ────────────────────────
is({ { 312, "PAY_SEMI_CMD" }, { 315, "PAY_PIPE_BASH" }, { 317, "PAY_BACKTICK" } }, "312 challenge_v2 WAF_CMD_PAYLOAD:PAY_SEMI_CMD",
  "the first of them", nil, "312:challenge_v2")
waf.set_rule("rule_cmd_payload_semi_cmd", "disabled")
is({ { 312, "PAY_SEMI_CMD" } }, "-", "312 switched off")
is({ { 313, "PAY_PIPE_WGET" } }, "313 challenge_v2 WAF_CMD_PAYLOAD:PAY_PIPE_WGET", "313 is not")
ship()

-- ── 604 and 613: with 604 off, or excluded on the vhost, 613 stands down ────
local TWO = { { 604, "CT_NON_STRING" }, { 613, "CT_REPEATED" } }
is(TWO, "613 block WAF_CT_ANOMALY:CT_REPEATED", nil, nil, "604:challenge_v2 613:block")
is(TWO, "-", "604 excluded", { skip_rule_ids = { [604] = true } })
is(TWO, "604 challenge_v2 WAF_CT_ANOMALY:CT_NON_STRING", "613 excluded", { skip_rule_ids = { [613] = true } })
waf.set_rule("rule_content_type_anomaly", "disabled")
is(TWO, "-", "604 off")
ship()

-- ── 530 and 531: a link with both fields is counted once ────────────────────
local BOTH = { { 530, "NO_REFERER" }, { 531, "NO_REFERER" } }
is(BOTH, "530 challenge_v2 WAF_CART_CRAWL:NO_REFERER", "both fields", nil, "530:challenge_v2")
is(BOTH, "531 challenge_v2 WAF_WISHLIST_CRAWL:NO_REFERER", "530 excluded: the link is 531's", { skip_rule_ids = { [530] = true } })
waf.set_rule("rule_wc_cart_get_crawl", "disabled")
is(BOTH, "531 challenge_v2 WAF_WISHLIST_CRAWL:NO_REFERER", "530 off: the link is 531's")
-- raised, the tags that are only measured stay so
waf.set_rule("rule_wc_cart_get_crawl", "block")
waf.set_rule("rule_wc_wishlist_get_crawl", "block")
for _, id in ipairs({ 530, 531 }) do
  local name = id == 530 and "WAF_CART_CRAWL:" or "WAF_WISHLIST_CRAWL:"
  is({ { id, "NO_REFERER" } }, id .. " block " .. name .. "NO_REFERER", id .. " raised")
  for _, t in ipairs({ { "CRAWLER" }, { "XSITE" }, { "NO_REFERER", 1 } }) do
    is({ { id, t[1], nil, t[2] } }, id .. " logonly " .. name .. t[1], id .. " raised, " .. t[1])
  end
end
ship()
do -- 530's redirect follows its own CRAWLER, never 531's
  local _, _, _, hits = run({ { 530, "CRAWLER" } })
  check(waf.cart_crawl_redirect(hits) == true, "a crawler on a cart link is redirected")
  _, _, _, hits = run({ { 531, "CRAWLER" } })
  check(waf.cart_crawl_redirect(hits) == false, "not on a wishlist's")
end

-- ── Who has the headline ────────────────────────────────────────────────────
-- An armed block ends the check; a block whose ban is held waits behind it.
is({ { 101, "TRAVERSAL" }, { 320, "RCE" } }, "320 block WAF_RCE", "RCE before traversal", nil, "320:block")
is({ { 332, "OPEN" }, { 202, "QUOTED" }, { 310, "CMD_CMD" } }, "332 block WAF_RCE:PHP_ARGS_OPEN", "332 before the held ones", nil,
  "332:block 202:block 310:block")
is({ { 202, "QUOTED" }, { 101, "TRAVERSAL" } }, "202 block WAF_UA_QUOTED:QUOTED", "202 is held: late, but before traversal", nil, "202:block")
is({ { 201, "UA_SQLMAP" }, { 101, "TRAVERSAL" } }, "201 block WAF_BAD_UA:UA_SQLMAP:score=99", "201 before traversal", nil, "201:block")
is({ { 101, "TRAVERSAL" }, { 103, "RAW_PATH" } }, "101 block WAF_TRAVERSAL", "101 before 103", nil, "101:block")
is({ { 613, "CT_REPEATED" }, { 104, "ENV" } }, "104 block WAF_SECRET_FILE:ENV", "104 before 613", nil, "104:block")
-- 334 to 336 come last, behind a block and behind a challenge that may ban a cleared client
is({ { 334, "UNION_OPERAND" }, { 335, "LFI_ABS" }, { 336, "UA_MOZLILA" }, { 410, "PATH", "shell.php" } },
  "410 block WAF_WEBSHELL:PATH:shell.php", "a webshell's name before 334 to 336", nil, "410:block 334:block 335:block 336:block")
for _, k in ipairs({ "sqli_shape", "scanner_ua" }) do waf.set_rule("rule_" .. k, "challenge_v2") end
is({ { 334, "UNION_OPERAND" }, { 336, "UA_MOZLILA" }, { 411, "PING" } }, "411 challenge_v2 WAF_WEBSHELL:PING",
  "at a challenge they are behind a high-risk one", nil, "411:challenge_v2 334:challenge_v2 336:challenge_v2")
ship()
-- 337 rides behind whatever else hit, a block too; 612 before 530
is({ { 104, "GIT" }, { 337, "WORKER" } }, "104 block WAF_SECRET_FILE:GIT", "337 behind 104", nil, "104:block 337:logonly")
is({ { 612, "NO_FETCH_META_NO_ACCEPT_LANG" }, { 531, "CRAWLER" } }, "612 logonly WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG",
  "612 before 531", nil, "612:logonly 531:logonly")

-- ── No engine: none of them, and the rest of the WAF as it was ──────────────
engine.gone()
for _, c in ipairs({ { uri = "/x", args = "f=../../../../etc/passwd" }, { uri = "/x", args = "q=<script>alert(1)</script>" } }) do
  c.method, c.ip, c.headers = "GET", "203.0.113.5", {}
  check(waf.check(c) == false, "without the engine: " .. c.args)
end
check(waf.check({ uri = "/x", args = "id=1%27%20UNION%20SELECT%201,2,3--%20-", method = "GET", ip = "203.0.113.5", headers = {} }) == true,
  "without the engine, a rule that has a Lua")

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_engine_alone_test: ok")
