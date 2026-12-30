-- What check() does with a hit of the rules on a request and its body that have no
-- Lua (edge-native/0010, 0011 and 0013): each tag's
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
  { { 301, "SQLI" }, "block WAF_SQLI" }, { { 303, "JS_PROTO_PROTO" }, "block WAF_JS_PROTO:JS_PROTO_PROTO" },
  { { 303, "JS_PROTO_CONSTRUCTOR" }, "challenge_v2 WAF_JS_PROTO:JS_PROTO_CONSTRUCTOR" },
  { { 304, "B64_EXEC" }, "challenge_v2 WAF_B64_INJECT:B64_EXEC" }, { { 304, "B64_OBJ_INJECT" }, "logonly WAF_B64_INJECT:B64_OBJ_INJECT" },
  { { 305, "WRAP_PHP" }, "block WAF_PHP_WRAPPER:WRAP_PHP" }, { { 307, "XXE_SYSTEM", nil, 1 }, "block WAF_XXE:XXE_SYSTEM" },
  { { 307, "XXE_SYSTEM" }, "challenge_v2 WAF_XXE:XXE_SYSTEM" }, { { 307, "XXE_PUBLIC", nil, 1 }, "block WAF_XXE:XXE_PUBLIC" },
  { { 307, "XXE_PUBLIC" }, "challenge_v2 WAF_XXE:XXE_PUBLIC" }, { { 309, "SQLI_LEXICAL" }, "block WAF_SQLI_LEXICAL" },
  { { 318, "globals" }, "challenge_v2 WAF_SUPERGLOBAL:globals" }, { { 319, "SQLI_UNION_VARIANT" }, "block WAF_SQLI_UNION_VARIANT" },
  { { 322, "BASH_TCP" }, "challenge_v2 WAF_RCE:REVERSE_SHELL:BASH_TCP" }, { { 323, "CRONTAB_EDIT" }, "challenge_v2 WAF_RCE:PERSISTENCE:CRONTAB_EDIT" },
  { { 324, "INSMOD_TMP" }, "challenge_v2 WAF_RCE:ROOTKIT:INSMOD_TMP" }, { { 325, "CERTUTIL_URLCACHE" }, "challenge_v2 WAF_RCE:LOLBIN:CERTUTIL_URLCACHE" },
  { { 326, "B64_PREFIX" }, "challenge_v2 WAF_RCE:JAVA_DESERIALIZE:B64_PREFIX" }, { { 327, "XMRIG_O" }, "challenge_v2 WAF_RCE:COINMINER:XMRIG_O" },
  { { 328, "JNDI" }, "block WAF_CVE:LOG4SHELL:JNDI" }, { { 328, "LOWER:HDR:x-a" }, "block WAF_CVE:LOG4SHELL:LOWER:HDR:x-a" },
  { { 328, "JNDI:HDR:DATE" }, "block WAF_CVE:LOG4SHELL:JNDI:HDR:DATE" }, { { 328, "ENV" }, "logonly WAF_CVE:LOG4SHELL:ENV" },
  { { 328, "SYS:HDR:x-a" }, "logonly WAF_CVE:LOG4SHELL:SYS:HDR:x-a" }, { { 329, "PLAIN" }, "block WAF_RCE:PHP_OBJECT_INJECTION:PLAIN" },
  { { 330, "SCRIPT_TAG" }, "challenge_v2 WAF_XSS_BODY:SCRIPT_TAG" }, { { 331, "FETCH_TO_EXEC" }, "block WAF_RCE:SHELL_FETCH_TO_EXEC" },
  { { 333, "PLAIN" }, "block WAF_RCE:PHP_OBJECT_INJECTION:PLAIN:WP_LOGGED_IN" },
  { { 338, "NESTED_SHELL_FETCH_TO_EXEC" }, "logonly WAF_B64_INJECT:NESTED_SHELL_FETCH_TO_EXEC" },
  { { 440, "DOWNLOAD" }, "block WAF_BACKDOOR:PLUGIN_CMD:DOWNLOAD" }, { { 601, "CTRL_CHARS" }, "block WAF_CTRL_CHARS" },
  { { 605, "CRLF_URL_ENCODED" }, "challenge_v2 WAF_CRLF:CRLF_URL_ENCODED" }, { { 605, "CRLF_PATH" }, "logonly WAF_CRLF:CRLF_PATH" },
  { { 445, "EXPR" }, "logonly WAF_SSTI:EXPR" }, { { 447, "UPLOADS" }, "logonly WAF_PHP_DIR:UPLOADS" }, { { 606, "SMUG_GET" }, "challenge_v2 WAF_HTTP_SMUGGLING:SMUG_GET" },
  { { 701, "SSRF_GOPHER" }, "challenge_v2 WAF_SSRF:SSRF_GOPHER" }, { { 702, "NGROK" }, "challenge_v2 WAF_C2:TUNNEL:NGROK" },
  { { 702, "RENTRY" }, "block WAF_C2:TUNNEL:RENTRY" }, { { 702, "RENTRY_BODY" }, "challenge_v2 WAF_C2:TUNNEL:RENTRY_BODY" },
  { { 607, "TRACE" }, "block WAF_EXPLOIT_METHOD:TRACE" }, { { 608, "MULTI_CL" }, "challenge_v2 WAF_HTTP_SMUGGLING:MULTI_CL" },
  { { 609, "FLOOD", nil, 20000 }, "challenge_v2 WAF_HEADER_FLOOD:FLOOD:20000" },
  { { 613, "CT_REPEATED" }, "block WAF_CT_ANOMALY:CT_REPEATED" }, { { 801, "DBG_DEBUG" }, "challenge_v2 WAF_DEBUG_TOGGLE:DBG_DEBUG" },
}) do
  is({ t[1] }, t[1][1] .. " " .. t[2])
  local _, _, ttl = run({ t[1] })
  check(ttl == (t[2]:find("^block") and shipped.block_ttl_sec or shipped.default_ttl_sec), t[1][1] .. "'s ttl: " .. tostring(ttl))
end

-- ── 510 and 511: ttls of their own ──────────────────────────────────────────
do
  local XMLRPC = { uri = "/xmlrpc.php", method = "POST" }
  local function of(says)
    local got, _, ttl = run(says, XMLRPC)
    return got .. " " .. tostring(ttl)
  end
  local function want(says, w) local got = of(says); check(got == w, w .. ": " .. got) end
  want({ { 510, "AUTH_WP_XMLRPC_MULTICALL" } }, "510 block WAF_AUTH_BURST:AUTH_WP_XMLRPC_MULTICALL " .. shipped.auth_xmlrpc_multicall_ttl_sec)
  -- a pingback WordPress would make stops this request only; the words alone are held for longer
  want({ { 511, "AUTH_WP_XMLRPC_PINGBACK", nil, 1 } }, "511 block WAF_AUTH_BURST:AUTH_WP_XMLRPC_PINGBACK " .. shipped.block_ttl_sec)
  want({ { 511, "AUTH_WP_XMLRPC_PINGBACK" } }, "511 block WAF_AUTH_BURST:AUTH_WP_XMLRPC_PINGBACK " .. shipped.auth_xmlrpc_pingback_ttl_sec)
  -- a method nobody could read is only logged, whatever 510 is set to
  for _, mode in ipairs({ "challenge_v2", "block" }) do
    waf.set_rule("rule_xmlrpc_multicall", mode)
    want({ { 510, "AUTH_WP_XMLRPC_HIDDEN_METHOD" } }, "510 logonly WAF_AUTH_BURST:AUTH_WP_XMLRPC_HIDDEN_METHOD " .. shipped.default_ttl_sec)
  end
  waf.set_rule("rule_xmlrpc_multicall", "disabled")
  want({ { 510, "AUTH_WP_XMLRPC_HIDDEN_METHOD" } }, "- nil")
  ship()
end

-- ── Tags that are only measured stay so when the rule is raised, and the weaker ones weaker ──
for _, t in ipairs({ { 304, "B64_OBJ_INJECT", "logonly", "b64_injection" }, { 304, "B64_EXEC", "block", "b64_injection" },
                     { 303, "JS_PROTO_CONSTRUCTOR", "challenge_v2", "js_proto" }, { 307, "XXE_PUBLIC", "challenge_v2", "xxe" },
                     { 328, "NESTED:HDR:x-a", "logonly", "log4shell" }, { 328, "BASE64", "logonly", "log4shell" } }) do
  waf.set_rule("rule_" .. t[4], "block")
  local got = run({ { t[1], t[2] } })
  check(got:match("^%d+ (%S+)") == t[3], t[1] .. " " .. t[2] .. " raised: " .. got)
end
for _, k in ipairs({ "js_proto", "xxe", "log4shell", "c2_tunnel" }) do waf.set_rule("rule_" .. k, "logonly") end
for _, h in ipairs({ { 303, "JS_PROTO_PROTO" }, { 303, "JS_PROTO_CONSTRUCTOR" }, { 307, "XXE_SYSTEM", nil, 1 }, { 328, "JNDI" }, { 702, "RENTRY" } }) do
  local got = run({ h })
  check(got:match("^%d+ (%S+)") == "logonly", h[1] .. " " .. h[2] .. " on a node that only logs it: " .. got)
end
ship()

-- ── 605 in the path and 445 take no other rule's headline, nor add to a block's ──
do
  local P, X = { 605, "CRLF_PATH" }, { 445, "EXPR" }
  local FORM = { method = "POST", body = "a=1", headers = { ["content-type"] = "application/x-www-form-urlencoded", ["user-agent"] = "Mozilla/5.0", accept = "*/*" } }
  is({ X, P, { 335, "OAST" } }, "335 logonly WAF_PROBE:OAST", "beside 335's", nil, "335:logonly 605:logonly 445:logonly")
  is({ X, P, { 339, "PAY_REDIR_NULL" } }, "339 logonly WAF_CMD_PAYLOAD:PAY_REDIR_NULL", "beside 339", nil, "339:logonly 605:logonly 445:logonly")
  is({ X, P, { 530, "CRAWLER" } }, "530 logonly WAF_CART_CRAWL:CRAWLER", "beside 530's", nil, "530:logonly 605:logonly 445:logonly")
  is({ X, P, { 444, "DECODE_CHAIN" } }, "444 logonly WAF_PHP_HIDDEN:DECODE_CHAIN", "beside 444", FORM, "444:logonly 605:logonly 445:logonly")
  is({ X, P, { 302, "XSS" } }, "302 challenge_v2 WAF_XSS", "beside a challenge", nil, "302:challenge_v2 605:logonly 445:logonly")
  is({ X, P, { 104, "GIT" } }, "104 block WAF_SECRET_FILE:GIT", "beside a block", nil, "104:block 605:logonly 445:logonly")
  is({ X, P }, "605 logonly WAF_CRLF:CRLF_PATH", "by themselves", nil, "605:logonly 445:logonly")
  -- 447, behind them all
  local F = { 447, "UPLOADS" }
  is({ F, X, { 104, "GIT" } }, "104 block WAF_SECRET_FILE:GIT", "447 beside a block", nil, "104:block 445:logonly 447:logonly")
  is({ F, { 413, "PATH" } }, "413 block WAF_WEBSHELL:PATH:", "447 beside a webshell's name", nil, "413:block 447:logonly")
  is({ F }, "-", "447 excluded", { skip_rule_ids = { [447] = true } })
  is({ F }, "-", "447: the site's owner switched the WAF off", { critical_only = true })
  is({ X, P }, "-", "excluded", { skip_rule_ids = { [445] = true, [605] = true } })
  is({ X, P }, "-", "the site's owner switched the WAF off", { critical_only = true })
  waf.set_rule("rule_crlf_injection", "block")
  is({ P }, "605 logonly WAF_CRLF:CRLF_PATH", "the path only logs at any mode")
  is({ { 605, "CRLF_SET_COOKIE" } }, "605 block WAF_CRLF:CRLF_SET_COOKIE", "the query does not")
  waf.set_rule("rule_crlf_injection", "disabled")
  is({ P }, "-", "605 switched off")
  ship()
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
-- of the query's and the body's: an armed block in front of the held ones, wherever they stand
for _, held in ipairs({ { 303, "JS_PROTO_PROTO" }, { 319, "SQLI_UNION_VARIANT" }, { 328, "JNDI" }, { 331, "FETCH_TO_EXEC" }, { 333, "PLAIN" },
                        { 440, "DOWNLOAD" }, { 601, "CTRL_CHARS" }, { 702, "RENTRY" }, { 511, "AUTH_WP_XMLRPC_PINGBACK" }, { 101, "TRAVERSAL" } }) do
  for _, armed in ipairs({ { 301, "SQLI" }, { 305, "WRAP_PHP" }, { 307, "XXE_SYSTEM", nil, 1 }, { 309, "SQLI_LEXICAL" }, { 329, "PLAIN" }, { 320, "RCE" } }) do
    if not (held[1] == 333 and armed[1] == 329) then -- one request is of one of the two
      local got = run({ held, armed })
      check(got:match("^%d+ %S+") == armed[1] .. " block", armed[1] .. " before " .. held[1] .. ": " .. got)
    end
  end
end
-- a measured tag does not stand in front of a challenge: that is what the client gets
is({ { 338, "NESTED_SHELL_FETCH_TO_EXEC" }, { 322, "BASH_TCP" } }, "322 challenge_v2 WAF_RCE:REVERSE_SHELL:BASH_TCP", "322 before 338")
-- 337 rides behind whatever else hit, a block too; 612 before 530
is({ { 104, "GIT" }, { 337, "WORKER" } }, "104 block WAF_SECRET_FILE:GIT", "337 behind 104", nil, "104:block 337:logonly")
is({ { 612, "NO_FETCH_META_NO_ACCEPT_LANG" }, { 531, "CRAWLER" } }, "612 logonly WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG",
  "612 before 531", nil, "612:logonly 531:logonly")

-- ── The CVE rules (10001 to 10045) ──────────────────────────────────────────
for _, t in ipairs({
  { 10001, "UPLOAD_PHP", "block CVE_2025_34085:SIMPLE_FILE_LIST" }, { 10001, "RENAME_TO_PHP", "block CVE_2025_34085:SIMPLE_FILE_LIST" },
  { 10002, "PROFILE_IMPORT", "block CVE_2026_48907:JOOMLA_JCE" }, { 10003, "TRAVERSAL", "block CVE_2026_0740:NINJA_FORMS" },
  { 10004, "HASH_COOKIE", "block CVE_2024_28000:LITESPEED_CACHE" }, { 10005, "LFI", "block CVE_2015_1579:REVSLIDER" },
  { 10006, "UA_TOKEN_LEAK", "block CVE_2026_5032:W3TC" }, { 10006, "MFUNC", "block CVE_2025_9501:W3TC" },
  { 10007, "REST", "block CVE_2025_11833:POST_SMTP" }, { 10008, "RCE", "block CVE_2026_6279:FUSION_BUILDER" },
  { 10008, "FILE_DELETE", "block CVE_2026_8713:FUSION_BUILDER" }, { 10009, "FORGOT_PASSWORD", "block CVE_2026_8206:KIRKI" },
  { 10010, "TRAVERSAL_PHTML", "block CVE_2025_23921:GF_MULTI_UPLOADER" }, { 10012, "PLATFORM_CHECKOUT_HDR", "block CVE_2023_28121:WOOCOMMERCE_PAYMENTS" },
  { 10013, "MOCK_DATA", "block CVE_2026_4020:GRAVITY_SMTP" }, { 10014, "PHP_IN_ZIP", "block CVE_2026_48908:SPPAGEBUILDER" },
  { 10016, "UPLOAD_PHP", "block CVE_2026_32475:ELEMENTOR_PRO" }, { 10017, "BODY", "block CVE_2026_87902:WORDPRESS" },
  { 10018, "WC_LOSTPASSWORD", "block CVE_2026_19632:TRANSLATEPRESS" }, { 10019, "STRING_IDS", "block CVE_2026_19632:TRANSLATEPRESS" },
  { 10020, "LOSTPASSWORD", "block CVE_2026_19632:TRANSLATEPRESS" }, { 10021, "EMPTY_FILES", "block CVE_2026_109618:PHP" },
  { 10022, "NO_CL", "block CVE_2026_109618:PHP" }, { 10023, "TOOL_UA", "block CVE_2026_109619:PHP" },
  { 10024, "XSITE", "block CVE_2026_109619:PHP" }, { 10024, "SAME_SITE", "logonly CVE_2026_109619:PHP" },
  { 10025, "COOKIE_MARKUP", "block CVE_2026_1844:PIXELYOURSITE" }, { 10026, "PATH_MARKUP", "block CVE_2026_1844:PIXELYOURSITE" },
  { 10027, "FILE_INFO", "block CVE_2026_48356:MAGENTO_POLYSHELL" }, { 10028, "OVERSIZE", "block CVE_2026_48356:MAGENTO_POLYSHELL" },
  { 10028, "FILE_INFO_ELSEWHERE", "logonly CVE_2026_48356:MAGENTO_POLYSHELL" },
  { 10029, "EVAL_ARG", "block CVE_2026_67282:FABRIK" }, { 10029, "EVAL_ZERO", "logonly CVE_2026_67282:FABRIK" },
  { 10030, "REGION_CALLBACK", "block CVE_2026_108097:DRUPAL" }, { 10030, "PRE_RENDER", "block CVE_2018_7600:DRUPAL" },
  { 10031, "FCGI_PARAMS", "block CVE_2026_129289:PHP" }, { 10033, "NO_BOUNDARY", "block CVE_2026_129289:PHP" },
  { 10034, "NON_ORIGIN", "block CVE_2026_125812:WP_ROCKET" }, { 10036, "PAGINATION", "block CVE_2025_6389:SNEEIT" },
  { 10036, "MEGA_MENU", "block CVE_2026_106125:SNEEIT" }, { 10036, "PAGINATION_HOOK", "logonly CVE_2025_6389:SNEEIT" },
  { 10037, "INDEX", "block CVE_2023_23752:JOOMLA" }, { 10037, "SEF", "logonly CVE_2023_23752:JOOMLA" },
  { 10038, "XML_DTD", "block CVE_2024_34102:MAGENTO_COSMICSTING" }, { 10039, "SESSION_FILE", "block CVE_2025_54236:MAGENTO_SESSIONREAPER" },
  { 10040, "OTHER_ROUTE", "block CVE_2025_54236:MAGENTO_SESSIONREAPER" }, { 10041, "SESSION_CONFIG", "block CVE_2025_54236:MAGENTO_SESSIONREAPER" },
  { 10043, "PAGE_FIELD", "block CVE_2026_61511:VBULLETIN" }, { 10044, "ANON", "block CVE_2021_25094:TATSU" },
  { 10045, "CALL", "block CVE_2026_154967:YOOTHEME" }, { 10045, "TOKEN", "challenge_v2 CVE_2026_154967:YOOTHEME" },
}) do
  local got = run({ { t[1], t[2], "x" } })
  check(got == t[1] .. " " .. t[3]:gsub(" ", " WAF_CVE:") .. ":" .. t[2], t[1] .. " " .. t[2] .. ": " .. got)
  -- a site owner's switch leaves all of them on; an exclude takes one
  check(run({ { t[1], t[2], "x" } }, { critical_only = true }) == got, t[1] .. " " .. t[2] .. " stays on under critical_only")
  is({ { t[1], t[2], "x" } }, "-", t[1] .. " " .. t[2] .. " excluded", { skip_rule_ids = { [t[1]] = true } })
end
-- the reasons that are not `<CVE>:<product>:<tag>`
is({ { 10005, "UPDATE_PLUGIN" } }, "10005 block WAF_CVE:REVSLIDER:PLUGIN_UPLOAD")
is({ { 10011, "SQLI" } }, "10011 block WAF_CVE:CVE_2026_60137:WP_CORE:BATCH_SQLI")
is({ { 10011, "DESYNC" } }, "10011 block WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_DESYNC")
is({ { 10042, "OVERSIZE" } }, "10042 block WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_OVERSIZE")
is({ { 10032, "BASIC_OVERSIZE", nil, 9006 } }, "10032 block WAF_CVE:CVE_2026_129496:PHP:BASIC_OVERSIZE:len=9006")
is({ { 10032, "OVERSIZE", nil, 9007 } }, "10032 logonly WAF_CVE:CVE_2026_129496:PHP:OVERSIZE:len=9007")
is({ { 10033, "GARBLED_STOP", nil, 6000 } }, "10033 block WAF_CVE:CVE_2026_129289:PHP:GARBLED_STOP:rest=6000")
is({ { 10033, "GARBLED_STOP_SMALL", nil, 55 } }, "10033 logonly WAF_CVE:CVE_2026_129289:PHP:GARBLED_STOP_SMALL:rest=55")
is({ { 10033, "GARBLED_STOP_TRUNC" } }, "10033 block WAF_CVE:CVE_2026_129289:PHP:GARBLED_STOP:rest=trunc")
-- a tag that is only logged stays so at every mode that acts, and off is off
for _, t in ipairs({ { "wp2shell", 10011, "PATH_CONFUSION" }, { "wp2shell", 10011, "NESTED" }, { "wp2shell_oversize", 10042, "OVERSIZE_WP_LOGGED_IN" },
                     { "sneeit_callback", 10036, "MEGA_MENU_HOOK" }, { "magento_polyshell_unseen", 10028, "FILE_INFO_ELSEWHERE" },
                     { "php_upload_progress", 10024, "SAME_SITE" }, { "fabrik_listfilter_eval", 10029, "EVAL_ZERO" } }) do
  for mode, want in pairs({ block = "logonly", challenge_v2 = "logonly", logonly = "logonly", disabled = "" }) do
    waf.set_rule("rule_cve_" .. t[1], mode)
    local got = run({ { t[2], t[3], "x" } })
    check((got:match("^%d+ (%S+)") or "") == want, t[2] .. " " .. t[3] .. " at " .. mode .. ": " .. got)
  end
end
ship()
-- 10045's TOKEN: a challenge at most
for mode, want in pairs({ block = "challenge_v2", challenge_v2 = "challenge_v2", challenge = "challenge", logonly = "logonly" }) do
  waf.set_rule("rule_cve_yootheme_customizer", mode)
  is({ { 10045, "TOKEN" } }, "10045 " .. want .. " WAF_CVE:CVE_2026_154967:YOOTHEME:TOKEN", "TOKEN at " .. mode)
end
ship()

-- Two rules of one route. 10042 (a batch that is not all here) stands where 10011 does not block
-- its mark, and it bans nobody: an armed block of the same request is the one that is told.
local BATCH = { { 10011, "SQLI" }, { 10042, "OVERSIZE" } }
is(BATCH, "10011 block WAF_CVE:CVE_2026_60137:WP_CORE:BATCH_SQLI", "10011 blocks: nothing of 10042", nil, "10011:block")
for mode, all in pairs({ logonly = "10011:logonly 10042:block", challenge_v2 = "10011:challenge_v2 10042:block", disabled = "10042:block" }) do
  waf.set_rule("rule_cve_wp2shell", mode)
  is(BATCH, "10042 block WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_OVERSIZE", "10011 at " .. mode, nil, all)
end
ship()
is({ { 10011, "NESTED" }, { 10042, "OVERSIZE" } }, "10011 logonly WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_NESTED",
  "a measured mark of a rule that blocks", nil, "10011:logonly")
is({ { 10042, "OVERSIZE" }, { 10005, "LFI" } }, "10005 block WAF_CVE:CVE_2015_1579:REVSLIDER:LFI", "10042 behind an armed block", nil, "10005:block 10042:block")
is({ { 10042, "OVERSIZE" }, { 10005, "LFI" } }, "10005 block WAF_CVE:CVE_2015_1579:REVSLIDER:LFI", "and excluded, not with it",
  { skip_rule_ids = { [10042] = true } }, "10005:block")
-- 10041 (Magento's session, a shape) the same way, and 10038, both behind an armed one
is({ { 10041, "SESSION_CONFIG" }, { 329, "PLAIN" } }, "329 block WAF_RCE:PHP_OBJECT_INJECTION:PLAIN", "10041 behind 329", nil, "329:block 10041:block")
is({ { 10038, "XML_DTD" }, { 10030, "POST_RENDER" } }, "10030 block WAF_CVE:CVE_2018_7600:DRUPAL:POST_RENDER", "10038 behind 10030", nil, "10030:block 10038:block")
is({ { 10039, "SESSION_FILE" }, { 329, "PLAIN" } }, "10039 block WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:SESSION_FILE", "10039 before 329", nil, "10039:block")
-- a rule that raises behind a deferred block: the request is still refused
engine.raises(true)
for _, t in ipairs({ { 10042, "OVERSIZE" }, { 10041, "SESSION_CONFIG" }, { 10038, "XML_DTD" } }) do
  local got = run({ t })
  check(got:match("^%d+ %S+") == t[1] .. " block", t[1] .. ", and another rule raises: " .. got)
  check(not pcall(run, { t }, { skip_rule_ids = { [t[1]] = true } }), t[1] .. " excluded, and another rule raises")
end
engine.raises(false)
-- 10020 is 10018 with a login's cookie: a mode and an exclude of its own
waf.set_rule("rule_cve_translatepress_reset_preview", "disabled")
is({ { 10020, "LOSTPASSWORD" } }, "10020 block WAF_CVE:CVE_2026_19632:TRANSLATEPRESS:LOSTPASSWORD", "10018 off")
ship()
-- TOKEN is recorded last: a high-risk hit of the same request is the headline, which a cleared
-- client is refused for
is({ { 10045, "TOKEN" }, { 322, "BASH_TCP" } }, "322 challenge_v2 WAF_RCE:REVERSE_SHELL:BASH_TCP", "TOKEN behind a reverse shell", nil,
  "322:challenge_v2 10045:challenge_v2")
is({ { 10045, "CALL" }, { 10005, "LFI" } }, "10045 block WAF_CVE:CVE_2026_154967:YOOTHEME:CALL", "a call before 10005", nil, "10045:block")
-- the held ones that stand late, behind every armed block
for _, held in ipairs({ { 10007, "REST" }, { 10020, "LOSTPASSWORD" }, { 10022, "NO_CL" }, { 10026, "PATH_MARKUP" }, { 10028, "OVERSIZE" }, { 10031, "FCGI_PARAMS" },
                        { 10032, "BASIC_OVERSIZE", nil, 9006 }, { 10033, "NO_BOUNDARY" }, { 10034, "NON_ORIGIN", "x" }, { 10036, "PAGINATION", "x" },
                        { 10037, "INDEX" }, { 10038, "XML_DTD" }, { 10040, "OTHER_ROUTE" }, { 10041, "SESSION_CONFIG" }, { 10042, "OVERSIZE" },
                        { 10043, "PAYLOAD" }, { 10044, "ANON" } }) do
  for _, armed in ipairs({ { 301, "SQLI" }, { 329, "PLAIN" }, { 320, "RCE" }, { 10017, "ARG" }, { 10030, "PRE_RENDER" } }) do
    local got = run({ held, armed })
    check(got:match("^%d+ %S+") == armed[1] .. " block", armed[1] .. " before " .. held[1] .. ": " .. got)
  end
end

-- ── No engine: no rule ───────────────────────────────────────────────────────
engine.gone()
for _, c in ipairs({ { uri = "/x", args = "f=../../../../etc/passwd" }, { uri = "/x", args = "q=<script>alert(1)</script>" } }) do
  c.method, c.ip, c.headers = "GET", "203.0.113.5", {}
  check(waf.check(c) == false, "without the engine: " .. c.args)
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_engine_alone_test: ok")
