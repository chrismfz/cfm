-- cfm_waf_native_request: cfm-edge's native WAF engine asked about a request and what
-- the Lua holds of its body (cfm-edge NATIVE-WAF-REQUEST.md). In shadow the Lua decides;
-- of a rule at "native" (none ships there yet) the engine's clean answer is enough.
--
-- NATIVE: rules 104, 336, 410, 413, 602 and 612 (engine 7) and 102, 103, 201, 202, 308,
-- 321, 411, 603, 604, 607 to 610, 613, 10012, 10023 and 10032 (engine 8), and 101, 302,
-- 306, 310, 312 to 317, 320, 332, 335 and 801 (engine 9: the query) are at stage 1
-- (shadow) since 2026-12-26, and 301, 303 to 305, 307, 309, 318, 319, 322 to 328, 330,
-- 331, 334, 601, 605, 606, 611, 701 (engine 15 since it was narrowed) and 702 (engine 10: the query and
-- the body), and 329,
-- 333, 440, 503, 530, 10004 to 10011, 10013, 10017 to 10020, 10025, 10026, 10029, 10030,
-- 10034 to 10037, 10042 and 10043 (engine 11: the request as a whole, its fields as PHP
-- registers them), and 10001 to 10003, 10014, 10016, 10021, 10022, 10024,
-- 10027, 10028, 10031, 10033, 10038 to 10041 and 10044 (engine 12: uploads, PHP's multipart
-- reader, Magento), and 338, 339 and 10045 (engine 13: base64 inside base64, a shell's
-- redirection in the query, YOOtheme's customizer), and 337, 418 to 420, 501, 502, 510 to
-- 512 and 531 (engine 14: who the client is, cfm-edge's body facts, logins and XML-RPC, a
-- wishlist's link) since 2026-12-27. RULES below holds them; cfm_waf.lua's
-- CFG.native_source switches each.
--
-- The body rules ($cfm_waf_hits, native_decide in cfm_waf.lua) are asked one by one.
-- These would be 119 on every GET, so they go another way:
--   ask()     one call where check() starts. 0 is "none of the rules this worker loaded
--             hit", the answer of nearly every request;
--   the twins run as ever, and each leaves its answer in check()'s `st`, by rule id:
--             a tag, false for no hit, 0 where it did not run (switched off, or a
--             block ended the check before it);
--   settle()  one comparison at check()'s end. Nothing on either side is one counter.
--
-- At "native" (CFG.native_source, stage 3) a clean answer spares the twins: ask() gives
-- check() the rules whose twin it need not run. All of them or none: only a request on which
-- nothing at all hit is clean, and one such in SAMPLE runs the twins as well and is compared.
-- Everything else is as in shadow: with a hit of any rule, a rule not reported, no answer, an
-- error, or in the body burn-in's second pass (which does not ask), every twin runs, and it is
-- the twin that decides. So the engine alone never blocks anybody; what it says and the twin
-- does not is a line in the log. A rule at "native" keeps its twin (kept=, below) where the
-- engine did not load it, reads to another limit, or shares its twin with a rule that is not
-- at "native" (TOGETHER).
--
-- A disagreement is one kind=waf_parity line, as of a body rule, with why= (what the
-- twin read). Each worker writes one line for each WINDOW seconds in which it asked, once
-- it asks again after them (so a worker's last window goes with it at a reload):
--   [cfm_waf] kind=waf_request_summary v=1 window= start= rules=<asked> not_loaded=<ids>
--     off=<ids> asked= clean= more_headers= no_answer= raised= error= spared=
--     r<id>=<agree>/<other_tag>/<lua_only>/<native_only>/<nr>/<not_run> ...
-- off: the twin is `disabled`, or (103 and the query's and the body's rules) reads to another limit than
-- the engine, so nothing is compared. clean: no hit of an asked rule on
-- either side; also where a twin did not run, so it is no count of comparisons of one rule.
-- spared: the engine's clean answers on which the twins of the rules at "native" did not run.
-- More than clean= where a twin in shadow then hit.
-- A worker with a rule at "native" says once which: kind=waf_request_native spared=<ids>
-- kept=<ids>.
-- nr: the engine did not report the rule. not_run: the engine hit and the twin did not run.
-- No line at all: this worker did not ask (an older cfm-edge, `cfm edge waf off`, the rules
-- left out), which edge_health's waf-native-rules says, or its engine cannot say which
-- rules it loaded, which start() logs.
--
-- 501, 512 and a HEAD of 502 count: the engine says that a request counts and as what, which
-- is compared as a hit is, and cfm_waf_rate_v1 counts it for the Lua. The Lua goes on
-- counting by itself, and decides. The two counts are compared apart, at the line's end:
--     n<id>=<the same>/<another>/<at the threshold here>/<at the threshold there>/<not counted there>
-- Another count is no fault by itself: the two windows end some milliseconds apart, and a
-- client that never pauses then keeps them apart. Over time the third and the fourth are
-- about the same.
--
-- An error here costs the comparison, never the request: both calls are caught, and after
-- MAX_ERRORS a worker asks no more. In shadow the same goes for a hit that the engine misses;
-- of a rule at "native" that hit is lost, but for the 1 in SAMPLE that says so in the log.

local _M = {}

local WINDOW = 300
local MAX_ERRORS = 3
local SAMPLE = 64

local CFG, det, util, parity, clean
-- as cfm_waf's rule_mode: anything else is `disabled`
local ON = { logonly = true, challenge = true, challenge_v2 = true, block = true, [true] = true }
local floor, type, pairs, ipairs = math.floor, type, pairs, ipairs

-- What the engine's hit (its tag, the bytes it matched, its number; last, every hit of the
-- request by rule) is as the twin's answer; nil: a gate that stays in Lua says no.
local function same(tag) return tag end
local function path(_, value) return "PATH:" .. value end
-- `<tag><sep><number>`, of a hit that has one
local function counted(sep)
  return function(tag, _, _, n) return n > 0 and tag .. sep .. n or tag end
end
-- 510 to 512: the request says it is Jetpack's (2), and it is: which addresses are, is known
-- here only
local function from_jetpack(ctx, n) return n >= 2 and det.is_jetpack_ip(ctx.ip) end
-- 503's tag is two words: the screen or the route, and what is wrong with how it was asked
local XSCREEN = { "CROSS_SITE", "FRAME", "FROM", "NO_ACTIVATION", "NO_REFERER", "SCRIPT" }
local RULES = {
  -- the engine knows /remote.php/ and /cpsess<N>/; the host that is cPanel's web disk
  -- is known here only
  [104] = function(tag, _, ctx)
    if det.is_webdav_target((ctx.uri or ""):lower(), ctx.host) then return nil end
    return tag
  end,
  [336] = same,
  [410] = path,
  [413] = path,
  [602] = same,
  [612] = same,
  [102] = counted("_"),
  [103] = same,
  -- no number: a name that decides by itself, the twin's 99. The threshold is CFM's.
  [201] = function(tag, _, _, n)
    if n == 0 then n = 99 end
    return n >= (tonumber(CFG.bad_ua_min_score) or 4) and tag .. ":score=" .. n or nil
  end,
  [202] = same,
  [308] = function(tag, value) return tag .. ":" .. value:sub(1, 32) end,
  [321] = function(tag)
    local name = tag:match("^PROXY_HDR_SQLI_(.+)$")
    return name and "PROXY_HDR_SQLI:" .. name:lower():gsub("_", "-") or tag
  end,
  [411] = same,
  [603] = same,
  [604] = function(tag, value)
    return tag == "CT_CHARSET_BYPASS" and tag .. ":" .. value:sub(1, 32) or tag
  end,
  [607] = same,
  [608] = same,
  [609] = counted(":"),
  [610] = counted(":"),
  [613] = same,
  [10012] = same,
  [10023] = same,
  [10032] = counted(":len="),
  -- the query's; 312 to 317 have one twin, which runs at any mode
  [101] = same,
  [302] = same,
  [306] = same,
  [310] = same,
  [312] = same,
  [313] = same,
  [314] = same,
  [315] = same,
  [316] = same,
  [317] = same,
  [320] = same,
  [332] = same,
  [335] = same,
  [801] = same,
  -- the query's and the body's
  [301] = same,
  [303] = same,
  [304] = same,
  [305] = same,
  -- 1: the entity is from elsewhere, without which a block is none
  [307] = function(tag, _, _, n) return n == 1 and tag .. "+EXTERNAL" or tag end,
  [309] = same,
  [318] = same,
  [319] = same,
  [322] = same,
  [323] = same,
  [324] = same,
  [325] = same,
  [326] = same,
  [327] = same,
  [328] = same,
  -- who is logged in, or in a CMS's admin pages, is known here only
  [330] = function(tag, _, ctx)
    if det.xss_body_admin_request(ctx.uri or "", ctx.cookie or "", ctx.headers or {}, ctx.host) then return nil end
    return tag
  end,
  [331] = same,
  [334] = same,
  [601] = same,
  [605] = same,
  [606] = same,
  [611] = same,
  -- an ftp:// address among a WordPress plugin's own settings
  [701] = function(tag, _, ctx)
    if tag == "SSRF_FTP" and (ctx.uri or ""):find("^/wp%-admin/") then return nil end
    return tag
  end,
  [702] = same,
  -- the request as a whole; 329 and 333, 10018 and 10020, 10034 and 10035 have one twin a
  -- pair, whose answer is one of the two's
  [329] = same,
  [333] = same,
  [440] = same,
  [503] = function(tag, value)
    if tag == "NONCE_SCRAPE" or tag == "NONCE_FRAME" then return tag .. ":" .. value end
    for _, how in ipairs(XSCREEN) do
      if #tag > #how and tag:sub(-#how - 1) == "_" .. how then
        return tag:sub(1, -#how - 2) .. ":" .. how .. (how == "FROM" and ":" .. value or "")
      end
    end
    return tag
  end,
  -- 1: a browser inside an app, never above logonly
  [530] = function(tag, _, _, n) return n == 1 and tag .. "+IN_APP" or tag end,
  [10004] = same,
  [10005] = same,
  [10006] = same,
  [10007] = same,
  [10008] = same,
  [10009] = same,
  [10010] = same,
  -- 1: a mark the twin looks for only once 10042 has said no
  [10011] = function(tag, _, _, n)
    if n == 1 and ON[CFG.rule_cve_wp2shell_oversize] then return nil end
    return tag
  end,
  [10013] = same,
  [10017] = same,
  [10018] = same,
  [10019] = same,
  [10020] = same,
  [10025] = same,
  [10026] = same,
  [10029] = same,
  [10030] = same,
  [10034] = same,
  [10035] = same,
  [10036] = same,
  [10037] = same,
  [10042] = function(tag) return tag == "OVERSIZE_WP_LOGGED_IN" and "OVERSIZE:WP_LOGGED_IN" or tag end,
  [10043] = same,
  -- uploads, a multipart body as PHP reads it, Magento
  [10001] = same,
  [10002] = same,
  [10003] = same,
  [10014] = same,
  [10016] = same,
  [10021] = same,
  [10022] = same,
  [10024] = same,
  [10027] = same,
  [10028] = same,
  [10031] = same,
  -- the number: how much of the body PHP leaves unread
  [10033] = function(tag, _, _, n)
    if tag == "GARBLED_STOP_TRUNC" then return "GARBLED_STOP:rest=trunc" end
    return n > 0 and tag .. ":rest=" .. n or tag
  end,
  [10038] = same,
  [10039] = same,
  [10040] = same,
  [10041] = same,
  [10044] = same,
  [338] = same,
  [339] = same,
  [10045] = same,
  -- who the client is; 1: the request says that it comes from a Worker
  [337] = function(tag, _, _, n) return n == 1 and tag .. ":CFW" or tag end,
  -- cfm-edge's body facts, from the line as cfm.lua read it
  [418] = same,
  [419] = same,
  [420] = same,
  -- these three and 502's HEAD say that the request counts (COUNTED)
  [501] = same,
  [512] = function(tag, _, ctx, n) return not from_jetpack(ctx, n) and tag or nil end,
  -- 1: a hit by itself
  [502] = function(tag, _, _, n) return n == 0 and tag .. ":COUNTS" or tag end,
  [510] = function(tag, _, ctx, n) return not from_jetpack(ctx, n) and tag or nil end,
  -- 1: the call WordPress makes
  [511] = function(tag, _, ctx, n)
    if from_jetpack(ctx, n) then return nil end
    return n % 2 == 1 and tag .. ":REAL" or tag
  end,
  -- 1: a browser inside an app
  [531] = function(tag, _, _, n) return n == 1 and tag .. "+IN_APP" or tag end,
}
_M.RULES = RULES
-- Their twins walk the headers in no fixed order: of two that match either may be named,
-- so that both sides hit is all there is to compare.
local ANY_NAME = { [308] = true, [321] = true }
-- 328 so for the headers alone: "<kind>:HDR:<name>", and two of them may differ in kind,
-- but not in whether it is one of those that never challenge: the Lua looks for the others
-- in all of them first.
local WEAK_328 = { NESTED = true, ENV = true, SYS = true, MAIN = true, DATE = true, BASE64 = true }
local function same_hit(id, a, b)
  if a == b or ANY_NAME[id] then return true end
  if id ~= 328 then return false end
  local ka, kb = a:match("^(.-):HDR:"), b:match("^(.-):HDR:")
  return ka ~= nil and kb ~= nil and WEAK_328[ka] == WEAK_328[kb]
end
-- How much the engine reads of a path or a query, and (some rules) of a query. Where the
-- twin reads another length (uri_scan_len, max_scan_len), a rule is not compared.
local LINE_READ, ARGS_READ = 8192, 2048
local BY_LINE = { [101] = true, [103] = true, [302] = true, [306] = true, [320] = true, [332] = true, [335] = true,
                  [339] = true }
local BY_ARGS = { [306] = true, [310] = true, [312] = true, [313] = true, [314] = true, [315] = true, [316] = true,
                  [317] = true, [335] = true, [339] = true, [801] = true }
-- The query's and the body's read texts made to both. (The body's own length, by its type,
-- is given with each request: util.body_budget.)
for _, id in ipairs({ 301, 303, 304, 305, 307, 309, 318, 319, 322, 323, 324, 325, 326, 327, 328, 330, 331, 334, 601, 605,
                      606, 611, 701, 702 }) do
  BY_LINE[id], BY_ARGS[id] = true, true
end
-- Most of those on the request as a whole read the text made of all of it, the query to
-- uri_scan_len; the others the first max_scan_len of the query and of the body.
for _, id in ipairs({ 329, 333, 503, 530, 10011, 10017, 10018, 10019, 10020, 10029, 10030, 10034, 10035, 10036, 10042,
                      10043, 10044, 10045, 531 }) do
  BY_LINE[id] = true
end
for _, id in ipairs({ 10001, 10002, 10003, 10005, 10006, 10008, 10009, 10014, 10016, 510, 511, 512 }) do BY_ARGS[id] = true end
-- 10030 reads a body that is JSON and does not say so to JSON's length (a number: the
-- twin's body_budget() takes nothing else).
local JSON_READ = 32768
local function other_limit(id)
  if id == 10030 and (type(CFG.body_scan_budget) ~= "table" or CFG.body_scan_budget.json ~= JSON_READ) then
    return true
  end
  return BY_LINE[id] and tonumber(CFG.uri_scan_len or CFG.max_scan_len) ~= LINE_READ
    or BY_ARGS[id] and tonumber(CFG.max_scan_len) ~= ARGS_READ
end

-- Rules with one twin between them (or one that looks only once the other has said no): it is
-- spared for all of them or for none.
local TOGETHER = { { 312, 313, 314, 315, 316, 317 }, { 329, 333 }, { 410, 413 }, { 510, 511 }, { 10011, 10042 },
                   { 10018, 10020 }, { 10034, 10035 }, { 10039, 10041 } }
_M.TOGETHER = TOGETHER

-- the twins' modes in CFG
local MODE = { [104] = "rule_secret_file_path", [336] = "rule_scanner_ua", [410] = "rule_webshell_path",
               [413] = "rule_webshell_path_known", [602] = "rule_ip_host", [612] = "rule_fetch_metadata_missing",
               [102] = "rule_long_path_segment", [103] = "rule_traversal_raw_path", [201] = "rule_bad_ua",
               [202] = "rule_ua_quoted", [308] = "rule_shellshock", [321] = "rule_proxy_header_sqli",
               [411] = "rule_webshell_ping", [603] = "rule_header_vulns", [604] = "rule_content_type_anomaly",
               [607] = "rule_exploit_methods", [608] = "rule_smuggling_cl", [609] = "rule_header_flood",
               [610] = "rule_range_abuse", [613] = "rule_content_type_repeated",
               [10012] = "rule_cve_woocommerce_payments", [10023] = "rule_cve_php2shell_tool",
               [10032] = "rule_cve_php_oversized_auth",
               [101] = "rule_traversal", [302] = "rule_xss", [306] = "rule_serialize", [310] = "rule_cmd_params",
               [312] = "rule_cmd_payload_semi_cmd", [313] = "rule_cmd_payload_pipe_wget",
               [314] = "rule_cmd_payload_pipe_curl", [315] = "rule_cmd_payload_pipe_bash",
               [316] = "rule_cmd_payload_pipe_sh", [317] = "rule_cmd_payload_backtick", [320] = "rule_rce",
               [332] = "rule_php_code_args", [335] = "rule_probe_marker", [801] = "rule_debug_toggles",
               [301] = "rule_sqli", [303] = "rule_js_proto", [304] = "rule_b64_injection",
               [305] = "rule_php_wrappers", [307] = "rule_xxe", [309] = "rule_sqli_blind_lexical",
               [318] = "rule_superglobal_override", [319] = "rule_sqli_union_variant",
               [322] = "rule_reverse_shell", [323] = "rule_persistence", [324] = "rule_rootkit_artifacts",
               [325] = "rule_lolbin", [326] = "rule_java_deserialize", [327] = "rule_coinminer",
               [328] = "rule_log4shell", [330] = "rule_xss_body", [331] = "rule_shell_write_exec",
               [334] = "rule_sqli_shape", [601] = "rule_ctrl_chars", [605] = "rule_crlf_injection",
               [606] = "rule_http_smuggling", [611] = "rule_bad_utf8", [701] = "rule_ssrf", [702] = "rule_c2_tunnel",
               [329] = "rule_php_object_injection", [333] = "rule_php_object_injection_wp_cookie",
               [440] = "rule_plugin_dropper_cmd", [503] = "rule_wp_admin_cross_screen",
               [530] = "rule_wc_cart_get_crawl", [10004] = "rule_cve_litespeed_hash_privesc",
               [10005] = "rule_cve_revslider", [10006] = "rule_cve_w3tc", [10007] = "rule_cve_post_smtp",
               [10008] = "rule_cve_fusion_builder", [10009] = "rule_cve_kirki_forgot_password",
               [10010] = "rule_cve_gf_multi_uploader", [10011] = "rule_cve_wp2shell",
               [10013] = "rule_cve_gravity_smtp", [10017] = "rule_cve_wp_pagename_traversal",
               [10018] = "rule_cve_translatepress_reset_preview", [10019] = "rule_cve_translatepress_id_lookup",
               [10020] = "rule_cve_translatepress_reset_preview_authed", [10025] = "rule_cve_pixelyoursite_xss",
               [10026] = "rule_cve_pixelyoursite_session_xss", [10029] = "rule_cve_fabrik_listfilter_eval",
               [10030] = "rule_cve_drupal_render_callback", [10034] = "rule_cve_wp_rocket_beacon",
               [10035] = "rule_cve_wp_rocket_beacon_unseen", [10036] = "rule_cve_sneeit_callback",
               [10037] = "rule_cve_joomla_api_public", [10042] = "rule_cve_wp2shell_oversize",
               [10043] = "rule_cve_vbulletin_runmaths",
               [10001] = "rule_cve_simple_file_list_upload", [10002] = "rule_cve_joomla_jce_profile_import",
               [10003] = "rule_cve_ninja_forms_fu_upload", [10014] = "rule_cve_sppagebuilder_upload",
               [10016] = "rule_cve_elementor_pro_form_upload", [10021] = "rule_cve_php_multipart_oom",
               [10022] = "rule_cve_php_multipart_no_length", [10024] = "rule_cve_php_upload_progress",
               [10027] = "rule_cve_magento_polyshell", [10028] = "rule_cve_magento_polyshell_unseen",
               [10031] = "rule_cve_php_fpm_smuggle", [10033] = "rule_cve_php_multipart_desync",
               [10038] = "rule_cve_magento_cosmicsting", [10039] = "rule_cve_magento_sessionreaper",
               [10040] = "rule_cve_magento_sessionreaper_elsewhere", [10041] = "rule_cve_magento_sessionreaper_held",
               [10044] = "rule_cve_tatsu_font_upload", [338] = "rule_b64_nested",
               [339] = "rule_cmd_payload_shell_redirect", [10045] = "rule_cve_yootheme_customizer",
               [337] = "rule_cf_noclient", [418] = "rule_body_facts_past", [419] = "rule_body_facts_disguise",
               [420] = "rule_body_facts_glued", [501] = "rule_auth_burst", [502] = "rule_auth_wp_checks",
               [510] = "rule_xmlrpc_multicall", [511] = "rule_xmlrpc_pingback", [512] = "rule_xmlrpc_post_burst",
               [531] = "rule_wc_wishlist_get_crawl" }
_M.MODE = MODE
-- why= of a rule: what it read, of the path as it was sent (without the query) and the
-- headers
local function header(headers, name) return util.header_string(headers[name]) end
local function ua(_, h) return header(h, "user-agent") end
local function ct(_, h) return "ct=" .. header(h, "content-type") end
local function raw_path(raw) return "raw=" .. (raw or ""):match("^[^?]*") end
local function sent(_, h)
  return "cl=" .. header(h, "content-length"):sub(1, 20) .. " te=" .. header(h, "transfer-encoding"):sub(1, 20)
    .. " ct=" .. header(h, "content-type")
end
local function fetched(_, h)
  return "site=" .. header(h, "sec-fetch-site"):sub(1, 20) .. " mode=" .. header(h, "sec-fetch-mode"):sub(1, 20)
    .. " dest=" .. header(h, "sec-fetch-dest"):sub(1, 20) .. " ref=" .. header(h, "referer"):match("^[^?#]*")
end
-- without the parts that have nothing to say: the line may be 4 KB, and 200 bytes are written
local function facts(_, _, ctx)
  local out = {}
  for t in (ctx.body_facts_line or ""):gmatch("%S+") do
    if not t:find("^[Ff]:") or t:find("!", 1, true) or t:find("~mm", 1, true) then out[#out + 1] = t end
  end
  return table.concat(out, " ")
end
-- never 308's, 10004's, 10025's or 10032's: the value is a cookie or a credential
local WHY = {
  [103] = raw_path, [10026] = raw_path,
  [503] = fetched,
  [530] = function(_, h) return "ref=" .. header(h, "referer"):match("^[^?#]*"):sub(1, 80) .. " ua=" .. header(h, "user-agent") end,
  [10011] = sent, [10030] = sent, [10034] = sent, [10035] = sent, [10042] = sent, [10043] = sent,
  [10021] = sent, [10022] = sent, [10028] = sent, [10033] = sent, [10038] = sent, [10039] = sent, [338] = sent,
  -- what its TOKEN stands on beside the query: of the cookies only whether they are there
  [10045] = function(_, h)
    local c = header(h, "cookie")
    return "accept=" .. header(h, "accept"):sub(1, 60)
      .. " session=" .. (c:find("%f[%x]" .. ("%x"):rep(32) .. "=") and 1 or 0)
      .. " login=" .. (c:find("joomla_user_state=logged_in", 1, true) and 1 or 0) .. " " .. sent(_, h)
  end,
  [336] = ua, [201] = ua, [202] = ua, [502] = ua,
  [337] = function(_, _, ctx) return "ip=" .. tostring(ctx.ip) .. " peer=" .. tostring(ctx.peer) end,
  [418] = facts, [419] = facts, [420] = facts,
  [501] = sent, [510] = sent, [511] = sent, [512] = sent,
  [411] = function(_, h) return "cl=" .. header(h, "content-length"):sub(1, 60) .. " ua=" .. header(h, "user-agent") end,
  [604] = ct, [613] = ct,
  [10023] = function(_, h) return "ua=" .. header(h, "user-agent"):sub(1, 60) .. " ct=" .. header(h, "content-type") end,
  [608] = function(_, h)
    return "cl=" .. header(h, "content-length"):sub(1, 60) .. " te=" .. header(h, "transfer-encoding")
  end,
  [610] = function(_, h) return "range=" .. header(h, "range") end,
  [602] = function(_, h) return header(h, "host") end,
  [612] = function(_, h) return "accept=" .. header(h, "accept"):sub(1, 60) .. " ua=" .. header(h, "user-agent") end,
}

-- cfm-edge modules/ngx_cfm/src/waf_request.rs
local CDEF = [[
typedef struct { const unsigned char *data; size_t len; } cfm_waf_str_t;
typedef struct {
  uint32_t size, max_headers;
  cfm_waf_str_t method, uri, raw_uri, query, host, cookie;
  cfm_waf_str_t body;
  size_t body_budget;
  uint32_t body_flags, reserved;
  size_t body_read;
  cfm_waf_str_t client, peer, facts;
  uint32_t client_flags, reserved2;
} cfm_waf_request_t;
typedef struct {
  uint32_t id, number, flags, offset;
  cfm_waf_str_t tag, value;
} cfm_waf_hit_t;
typedef struct {
  uint32_t size, hits, unread;
  const cfm_waf_hit_t *hit;
  const uint32_t *unread_id;
} cfm_waf_answer_t;
int cfm_waf_request_v1(void *r, const cfm_waf_request_t *in, cfm_waf_answer_t *out);
int cfm_waf_rate_v1(uint32_t rule, const unsigned char *kind, size_t kind_len,
                    const unsigned char *client, size_t client_len, uint32_t window_ms);
]]

local ids = {}          -- the rules compared in this worker
local missing = {}      -- in shadow here, and the engine did not load them
local apart = {}        -- loaded, and not compared: another limit here than there
local NONE = {}
_M.NONE = NONE          -- no twin is spared
local spare = NONE      -- [id] = true: at "native", and a clean answer spares its twin
local clean_seen = 0
local started, on = false, false
local errors = 0
local ffi, C_ask, C_loaded, C_rate, get_request, inp, out
local i_method, i_uri, i_raw_uri, i_query, i_host, i_cookie, i_body, i_client, i_peer, i_facts -- inp's strings
local is_trusted_proxy
local sum = { window = -1 }
_M._sum = sum -- for tests

local function log(...)
  if ngx and ngx.log then ngx.log(ngx.WARN, "[cfm_waf] ", ...) end
end

local COUNTS = { "asked", "clean", "more_headers", "no_answer", "raised", "error", "spared" }
-- The rules that count: how long a window is and how many are a hit, as their twins read it
local COUNTED = {
  [501] = { "auth_window_sec", 20, "auth_burst_threshold", 8 },
  [502] = { "auth_wp_login_head_window_sec", 20, "auth_wp_login_head_threshold", 3 },
  [512] = { "xmlrpc_post_window_sec", 60, "xmlrpc_post_threshold", 6 },
}
local RATE_SIDES = { "same", "other", "over", "native_over", "none" }
local SIDES = { "agree", "other_tag", "lua_only", "native_only", "nr", "not_run" }

local function flush(w)
  if sum.any then
    local parts = {}
    for _, k in ipairs(COUNTS) do parts[#parts + 1] = k .. "=" .. (sum[k] or 0) end
    for _, id in ipairs(ids) do
      local c = sum[id]
      if c then
        local n = {}
        for i, k in ipairs(SIDES) do n[i] = c[k] or 0 end
        parts[#parts + 1] = "r" .. id .. "=" .. table.concat(n, "/")
      end
    end
    for _, id in ipairs(ids) do
      local c = sum["n" .. id]
      if c then
        local n = {}
        for i, k in ipairs(RATE_SIDES) do n[i] = c[k] or 0 end
        parts[#parts + 1] = "n" .. id .. "=" .. table.concat(n, "/")
      end
    end
    local off = {}
    for _, id in ipairs(ids) do
      -- 604 switched off takes 613 with it, 329 takes 333 (cfm_waf.lua); 312 to 317 run at any mode
      if (id < 312 or id > 317) and not ON[CFG[MODE[id]]] or id == 613 and not ON[CFG[MODE[604]]]
        or id == 333 and not ON[CFG[MODE[329]]] then
        off[#off + 1] = id
      end
    end
    for _, id in ipairs(apart) do off[#off + 1] = id end
    log("kind=waf_request_summary v=1 window=", WINDOW, " start=", sum.window * WINDOW, " rules=", #ids,
      " not_loaded=", missing[1] and table.concat(missing, ",") or "-",
      " off=", off[1] and table.concat(off, ",") or "-", " ", table.concat(parts, " "))
  end
  for k in pairs(sum) do sum[k] = nil end
  sum.window = w
end

local function count(key)
  sum.any = true
  sum[key] = (sum[key] or 0) + 1
end
local function side(id, key)
  local c = sum[id]
  if not c then c = {}; sum[id] = c end
  c[key] = (c[key] or 0) + 1
end

-- Whose twins a clean answer spares: of the rules at "native", those compared here, each
-- with all it shares its twin with.
local function to_spare()
  local yes = {}
  for _, id in ipairs(ids) do
    if CFG.native_source[id] == "native" then yes[id] = true end
  end
  for _, group in ipairs(TOGETHER) do
    local all = true
    for _, id in ipairs(group) do all = all and yes[id] end
    if not all then for _, id in ipairs(group) do yes[id] = nil end end
  end
  local y, kept = {}, {}
  for id in pairs(RULES) do
    if CFG.native_source[id] == "native" then
      local to = yes[id] and y or kept
      to[#to + 1] = id
    end
  end
  if not (y[1] or kept[1]) then return NONE end
  table.sort(y)
  table.sort(kept)
  log("kind=waf_request_native spared=", y[1] and table.concat(y, ",") or "-", " kept=", kept[1] and table.concat(kept, ",") or "-")
  return y[1] and yes or NONE
end

-- The engine's calls. false: this cfm-edge has none to ask.
local function reach()
  local ok, base
  ok, ffi = pcall(require, "ffi")
  if not ok then return false end
  ok, base = pcall(require, "resty.core.base")
  if not ok or type(base) ~= "table" or not base.get_request then return false end
  get_request = base.get_request
  pcall(ffi.cdef, CDEF) -- a second cdef throws
  pcall(ffi.cdef, "int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);")
  -- an older cfm-edge has no such symbol: indexing ffi.C throws
  local ok_a, a = pcall(function() return ffi.C.cfm_waf_request_v1 end)
  local ok_l, l = pcall(function() return ffi.C.cfm_waf_loaded_v1 end)
  if not (ok_a and ok_l) then return false end
  C_ask, C_loaded = a, l
  local ok_r, r = pcall(function() return ffi.C.cfm_waf_rate_v1 end)
  C_rate = ok_r and r or nil -- engine 14
  return true
end

-- Once per worker, at its first request: a worker's set never changes.
local function start()
  started = true
  if type(CFG.native_source) ~= "table" then return end
  if not C_ask and not reach() then
    to_spare() -- no rule is compared, so all at "native" keep their twin: it says so
    return
  end
  for id in pairs(RULES) do
    if CFG.native_source[id] == "shadow" or CFG.native_source[id] == "native" then
      -- without a set: whichever this worker has. "None hit" is of the rules that
      -- loaded, so one the engine left out must never be compared.
      local to = C_loaded(nil, 0, id) == 1 and ids or missing
      if to == ids and other_limit(id) then to = apart end
      to[#to + 1] = id
    end
  end
  table.sort(ids)
  table.sort(missing)
  table.sort(apart)
  spare = to_spare()
  if not ids[1] and not missing[1] then return end
  inp, out = ffi.new("cfm_waf_request_t"), ffi.new("cfm_waf_answer_t")
  inp.size, out.size = ffi.sizeof(inp), ffi.sizeof(out)
  if not ids[1] then
    -- None loaded, and yet the engine has some to ask (not -1): the first build of
    -- engine 7, which cannot say which without a set. Nothing else would tell.
    inp.max_headers = util.header_lines()
    if C_ask(get_request(), inp, out) ~= -1 then
      log("kind=waf_request_off not_loaded=", table.concat(missing, ","), " this cfm-edge cannot say which rules it ",
        "loaded: nothing is compared")
    end
    return
  end
  i_method, i_uri, i_raw_uri, i_query, i_host, i_cookie, i_body =
    inp.method, inp.uri, inp.raw_uri, inp.query, inp.host, inp.cookie, inp.body
  i_client, i_peer, i_facts = inp.client, inp.peer, inp.facts
  local ok_s, sip = pcall(require, "cfm_selfip")
  is_trusted_proxy = ok_s and type(sip) == "table" and sip.is_trusted_proxy or nil
  on = true
end

-- A string the caller does not have is NULL: the engine's rules on it match nothing.
local function give(to, s)
  if type(s) == "string" then
    to.data, to.len = s, #s
  else
    to.data, to.len = nil, 0
  end
end

local function ask(ctx)
  local w = floor(ngx.now() / WINDOW)
  if w ~= sum.window then flush(w) end
  inp.max_headers = util.header_lines()
  give(i_method, ctx.method or "GET")
  give(i_uri, ctx.uri or "")
  give(i_raw_uri, ctx.raw_uri)
  give(i_query, ctx.args or "")
  give(i_host, ctx.host)
  give(i_cookie, ctx.cookie or "")
  -- an engine before 10 does not read these two
  give(i_body, ctx.body or "")
  inp.body_budget = math.min(util.body_budget(ctx.headers or {}), 1e9)
  -- nor one before 11 these: 1, the body burn-in asks about it in a second pass; 2, it was
  -- not read; 4 (since 12), nobody said its length and it was not read. And how much of a
  -- body cfm.lua reads.
  inp.body_flags = (ctx.body_deferred == true and 1 or 0) + (ctx.body_unread == true and 2 or 0)
    + (ctx.no_body_length == true and 4 or 0)
  inp.body_read = det.BODY_CUT
  -- nor one before 14 these. Without the ranges of the trusted proxies nobody is one, here
  -- as for 337's twin
  give(i_client, ctx.ip)
  give(i_peer, ctx.peer)
  give(i_facts, ctx.body_facts_line)
  inp.client_flags = is_trusted_proxy and is_trusted_proxy(ctx.ip) == true and 1 or 0
  local n = C_ask(get_request(), inp, out)
  if n < 0 then
    count(n == -3 and "more_headers" or "no_answer")
    return nil
  end
  count("asked")
  if n == 0 then return 0 end
  -- the engine's memory, good until the next call
  local a, any = { hits = {}, nr = {} }, out.unread > 0
  for i = 0, out.hits - 1 do
    local h = out.hit[i]
    local id, tag, number = h.id, ffi.string(h.tag.data, h.tag.len), h.number
    local said = RULES[id] and RULES[id](tag, ffi.string(h.value.data, h.value.len), ctx, number)
    -- a rule this file does not know (a newer rules file) is not clean either
    any = any or said ~= nil or not RULES[id]
    a.hits[id] = { tag, said, number }
  end
  for i = 0, out.unread - 1 do a.nr[out.unread_id[i]] = true end
  -- a gate that stays in Lua (201's threshold: a script's User-Agent is a score on every
  -- request) said no to all of them: nothing hit
  return any and a or 0
end

-- The engine's count of a request that both sides say counts, beside the Lua's.
local function count_too(id, of, kind, lua, ctx)
  local window, limit = tonumber(CFG[of[1]] or of[2]) or of[2], tonumber(CFG[of[3]] or of[4]) or of[4]
  if window < 1 then window = 1 end
  local client = det.client_key(ctx.ip)
  local n = C_rate(id, kind, #kind, client, #client, math.min(window * 1000, 86400000))
  local key = "n" .. id
  if n < 1 then return side(key, "none") end
  if n == 1 then n = 0 end -- as window_count: the first only opens the window
  side(key, n == lua and "same" or "other")
  if lua >= limit then side(key, "over") end
  if n >= limit then side(key, "native_over") end
end

local function settle(a, st, ctx)
  if a == 0 and not st.twin_hit then return count("clean") end
  local any
  for _, id in ipairs(ids) do
    local twin = st[id]
    local h = a ~= 0 and a.hits[id]
    local tag = h and h[2] or nil
    if a ~= 0 and a.nr[id] then
      side(id, "nr")
      any = true
    elseif twin == 0 then
      if tag then side(id, "not_run"); any = true end
    elseif tag or twin then
      any = true
      twin = twin or nil
      if tag and twin and same_hit(id, tag, twin) then tag = twin end
      side(id, tag == twin and "agree" or tag and twin and "other_tag" or twin and "lua_only" or "native_only")
      if tag ~= twin then
        local why = WHY[id]
        parity(id, twin, tag, ctx.host, ctx.uri, why and function(raw, h) return why(raw, h, ctx) end, ctx.raw_uri,
          ctx.headers or {}, CFG.native_source[id])
      end
      local of, lua = COUNTED[id], st.count and st.count[id]
      if of and lua and h and C_rate then count_too(id, of, h[1], lua, ctx) end
    end
  end
  if not any then count("clean") end
end

local function failed(what, err)
  errors = errors + 1
  count("error")
  if errors >= MAX_ERRORS and on then
    on = false
    pcall(flush, sum.window) -- no later request will write what was counted
  end
  log("kind=waf_request_error in=", what, on and "" or " off=1", " err=", clean(err, 300))
end

-- check()'s start: this request's answer, for settle() (nil: nothing to compare), and the
-- rules whose twin need not run.
function _M.ask(ctx)
  if not started then
    local ok, err = pcall(start)
    if not ok then on = false; failed("start", err) end
  end
  if not on then return nil, NONE end
  local ok, a = pcall(ask, ctx)
  if not ok then
    failed("ask", a)
    return nil, NONE
  end
  if a ~= 0 or spare == NONE then return a, NONE end
  clean_seen = clean_seen + 1
  if clean_seen % SAMPLE == 0 then return a, NONE end
  count("spared")
  return a, spare
end

-- check()'s end. `a`: ask()'s answer. `st`: st[<id>] is a twin's answer, st.twin_hit
-- is set when one is a tag.
function _M.settle(a, st, ctx)
  local ok, err = pcall(settle, a, st, ctx)
  if not ok then failed("settle", err) end
end

-- check() raised: which twins ran says nothing.
function _M.raised() count("raised") end

-- parity: cfm_waf's native_parity (one line, at most 30 a minute per rule and worker);
-- clean: its native_clean (client bytes for a log line).
function _M.init(cfg, detectors, utils, native_parity, native_clean)
  CFG, det, util, parity, clean = cfg, detectors, utils, native_parity, native_clean
end

-- tests only: stand in for the FFI. ask_fn(r, in, out) and loaded_fn(set, len, id) as the
-- C functions, request_fn() the request, rate_fn as cfm_waf_rate_v1. Starts the worker anew.
function _M._set(ask_fn, loaded_fn, request_fn, rate_fn)
  ffi = require("ffi")
  C_ask, C_loaded, get_request, C_rate = nil, nil, nil, rate_fn
  started, on, errors, ids, missing, apart = false, false, 0, {}, {}, {}
  spare, clean_seen = NONE, 0
  for k in pairs(sum) do sum[k] = nil end
  sum.window = -1
  if ask_fn then
    C_ask, C_loaded, get_request = ask_fn, loaded_fn, request_fn or function() return nil end
    pcall(ffi.cdef, CDEF)
  end
end

return _M
