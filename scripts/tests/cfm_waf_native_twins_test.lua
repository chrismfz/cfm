-- The Lua functions cfm-edge's native WAF engine has twins of, against the
-- engine's own answers (fixtures/waf_native_twins.tsv says where they are from).
-- cfm-edge's `make test-rust` compares the functions the engine has a check of
-- its own for on hundreds of thousands of values (not the detectors of 421 to
-- 425, 430, 432, 434, 437 and 438, whose rules are needles and patterns: here only);
-- this is the same question in CFM's CI, so that a change to a twinned function
-- fails with the change, not when the edge's shadow disagrees later.
-- ngx.decode_base64: padding or none, nothing else than the alphabet
local digit = {}
for i = 1, 64 do
  digit[("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"):byte(i)] = i - 1
end
local function decode_base64(s)
  s = s:match("^[^=]*")
  if #s % 4 == 1 then return nil end
  local out, bits, n = {}, 0, 0
  for i = 1, #s do
    local d = digit[s:byte(i)]
    if not d then return nil end
    bits, n = bits * 64 + d, n + 6
    if n >= 8 then
      n = n - 8
      local low = 2 ^ n
      out[#out + 1] = string.char(math.floor(bits / low))
      bits = bits % low
    end
  end
  return table.concat(out)
end
_G.ngx = {
  now = function() return 1000 end, log = function() end, decode_base64 = decode_base64,
  ERR = 0, WARN = 1, INFO = 2, ctx = {}, var = {},
}
package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf") -- gives the detectors their config
local util = require("cfm_waf_util")
local det = require("cfm_waf_detectors")

-- a local function `f` calls
local function inner(f, name)
  for i = 1, 60 do
    local n, v = debug.getupvalue(f, i)
    if n == name then return v end
  end
  error("no " .. name .. ": renamed? cfm-edge's tests/lua_twins.lua looks for it too")
end
local short_echo = inner(det.detect_upload_content, "has_php_short_echo")
local open_tag_loose = inner(det.detect_upload_content, "php_open_tag_loose")
local deep = det.detect_upload_content_deep
local binary, shell_like = inner(deep, "bf415_binary_magic"), inner(deep, "bf415_shell_like")

local FORM = { ["content-type"] = "multipart/form-data; boundary=b" }
-- Rule 415's answers against the engine's: on an ordinary endpoint, and as an
-- attachment in Roundcube, where the Lua lets a chance short tag go. (The second
-- value says that the tag was one: the engine names it apart.) Whether each hits
-- is the same everywhere. So is the tag of one file, but where a chance opener
-- stands in front of `<jsp:`: the Lua names the opener, the engine the JSP. With
-- more files the tag may be another one's.
-- Gives back the engine's answer when the two agree.
local function rule_415(one)
  return function(s, want)
    local tag, chanced = deep(s, FORM)
    local rtag, rwaived = deep(s, FORM, "/cpsess1/3rdparty/roundcube/", "_action=upload", "webmail.a.gr")
    local chance = want == "UPLOAD_PHP_TAG_CHANCE"
    local hit = want ~= "nil"
    tag, rtag = tag and tag:match("^[^:]+"), rtag and rtag:match("^[^:]+")
    local ok = (tag ~= nil) == hit
      and (rtag ~= nil) == (hit and not chance)
      and (rtag ~= nil or (rwaived == "UPLOAD_PHP_TAG_CHANCE") == chance)
    if ok and one and hit then
      ok = (chance or rtag == want)
        and (want == "UPLOAD_JSP_TAG_DEEP" and (tag == want or chanced ~= nil)
             or tag == "UPLOAD_PHP_TAG_DEEP" and (chanced ~= nil) == chance)
    end
    return ok and want
      or tostring(tag) .. "/" .. tostring(chanced) .. ", in Roundcube " .. tostring(rtag) .. "/" .. tostring(rwaived)
  end
end

local function hex(v)
  return v and (v:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) or "nil"
end
local function bit(v) return v and "1" or "0" end
-- rules 401, 403 to 405, 412, 414, 417 and 439 on a whole request: its Content-Type lines,
-- each with a \n behind it, a \0, the body
local function request(f)
  return function(s)
    local head, body = s:match("^(%Z*)%z(.*)$")
    local lines = {}
    for l in head:gmatch("([^\n]*)\n") do lines[#lines + 1] = l end
    -- as ngx.req.get_headers() has them: one is a string, several a table
    local ct = #lines < 2 and lines[1] or lines
    return f(body, { ["content-type"] = ct }) or "nil"
  end
end
-- a request without its body: method, path, host (or, with `n` 4, method, path, path as
-- sent and query), then each header's name and value, each behind its length and a `:`
local function asked(f, n)
  n = n or 3
  return function(s, want)
    local v, at = {}, 1
    while at <= #s do
      local len, e = s:match("^(%d+):()", at)
      v[#v + 1], at = s:sub(e, e + len - 1), e + len
    end
    local h = {}
    for i = n + 1, #v, 2 do
      local k = v[i]:lower()
      local old = h[k]
      if old == nil then h[k] = v[i + 1]
      elseif type(old) == "table" then old[#old + 1] = v[i + 1]
      else h[k] = { old, v[i + 1] } end
    end
    h = util.waf_request_headers({ get_headers = function() return h end })
    if n == 4 then return f(h, v[1], v[2], v[3], v[4], want) or "nil" end
    return f(v[1], v[2], v[3], h) or "nil"
  end
end
local function headed(f) return asked(f, 4) end
-- 308 and 321 walk the headers in no fixed order: of two that match, the Lua may name the
-- other one on the next run. Then the one the engine named must be a hit on its own.
local function any_of(f)
  return headed(function(h, _, uri, _, _, want)
    local tag = f(h, uri)
    if tag and tag ~= want then
      for k, v in pairs(h) do
        if f({ [k] = v }, uri) == want then return want end
      end
    end
    return tag
  end)
end
local function args(q) return util.normalize(util.cap(q, 2048)) end
local function shell(want)
  return asked(function(_, uri)
    local tag, known = det.detect_webshell_path(uri)
    return tag and (known or false) == want and tag
  end)
end

local ask = {
  rule_403 = request(det.detect_upload_obfuscation),
  rule_404 = request(det.detect_php_webshell_body),
  rule_405 = request(det.detect_script_obfuscation),
  rule_412 = request(det.detect_polyglot_upload),
  rule_417 = request(function(b, h) return det.detect_php_webshell_body(b, h, 32768) end),
  rule_439 = request(det.detect_php_numeric_xor_obfuscation),
  rule_401 = request(function(b, h) return det.upload_filename_kind(det.detect_upload_filename(b, h)) end),
  rule_414 = request(function(b, h) return det.upload_archive_kind(det.detect_upload_archive_php(b, h)) end),
  php_short_echo = function(s) return bit(short_echo(s)) end,
  -- detect_upload_content's own condition (rule_402 runs all of it)
  php_opener_loose = function(s)
    return bit(open_tag_loose(s) or s:find("<script%s+language%s*=%s*['\"]?php"))
  end,
  lua_normalize = function(s) return hex(util.normalize(s)) end,
  json_unescape_ascii = function(s) return hex(util.json_unescape_ascii(s)) end,
  remove_sql_comments = function(s) return hex(util.strip_sql_comments(s)) end,
  rule_402 = function(s) return det.detect_upload_content(s, FORM) or "nil" end,
  php_short_tag = function(s) return bit(short_echo(s, true)) end,
  -- detect_upload_content_deep's condition where chance does not count
  php_short_tag_code = function(s)
    return bit(short_echo(s, true) and not (binary(s) and not shell_like(s)))
  end,
  rule_415 = rule_415(true),
  rule_415_files = rule_415(false),
  rule_421 = function(s) return det.detect_php_split_string_canary(s, {}) or "nil" end,
  rule_422 = function(s) return det.detect_php_dropper_wget_curl(s, {}) or "nil" end,
  rule_432 = function(s) return det.detect_php_polyglot_full_body(s, {}) or "nil" end,
  rule_423 = function(s) return det.detect_php_dropper_markers(s, {}) or "nil" end,
  rule_424 = function(s) return det.detect_php_filesize_recon(s, {}) or "nil" end,
  rule_425 = function(s) return det.detect_php_touch_antiforensic(s, {}) or "nil" end,
  rule_430 = function(s) return det.detect_htaccess_poisoning(s, {}) or "nil" end,
  rule_431 = function(s) return det.detect_php_char_pool_obfuscation(s, {}) or "nil" end,
  rule_433 = function(s) return det.detect_php_eval_loader_b64(s, {}) or "nil" end,
  rule_435 = function(s) return det.detect_php_concat_funcname_eval(s, {}) or "nil" end,
  rule_436 = function(s) return det.detect_php_decode_chain(s, {}) or "nil" end,
  rule_434 = function(s) return det.detect_php_superglobal_callable(s, {}) or "nil" end,
  -- one detector, each rule its own answer
  rule_437 = function(s) return select(2, det.detect_php_encoded_opener(s, {})) or "nil" end,
  rule_438 = function(s)
    local tag = det.detect_php_encoded_opener(s, {})
    return tag == "B64_PHP_OPENER" and tag or "nil"
  end,
  rule_104 = asked(function(m, uri, host) return det.detect_secret_file_path(m:lower(), uri, host) end),
  rule_336 = asked(function(_, _, _, h) return det.detect_scanner_ua(h) end),
  rule_410 = shell(false),
  rule_413 = shell(true),
  rule_602 = asked(function(_, _, _, h) return det.detect_ip_host(util.header_string(h.host)) and "IP_HOST" end),
  rule_612 = asked(function(m, uri, _, h) return det.detect_fetch_metadata_missing(h, m, uri) end),
  rule_102 = headed(function(_, _, uri) return det.detect_long_path_segment(uri) end),
  rule_103 = headed(function(_, _, _, raw) return det.detect_raw_path_dotdot(raw) end),
  rule_201 = headed(function(h, m, uri, _, query)
    local score, tag = det.detect_bad_ua_scored(h, uri, m, query)
    return score > 0 and tag .. ":score=" .. score
  end),
  rule_202 = headed(det.detect_quoted_ua),
  rule_308 = any_of(det.detect_shellshock),
  rule_321 = any_of(det.detect_proxy_header_sqli),
  rule_411 = headed(function(h, m, uri) return det.detect_webshell_ping(m, h, uri) end),
  rule_603 = headed(function(h, m, uri) return det.detect_header_vulns(h, uri, m) end),
  rule_604 = headed(det.detect_content_type_anomaly),
  rule_607 = headed(function(_, m) return (select(2, det.detect_exploit_method(m))) end),
  rule_608 = headed(det.detect_smuggling_cl),
  rule_609 = headed(det.detect_header_flood),
  rule_610 = headed(det.detect_range_abuse),
  rule_613 = headed(function(h) return det.detect_content_type_repeated(h) and "CT_REPEATED" end),
  rule_10012 = headed(det.detect_cve_woocommerce_payments),
  rule_10023 = headed(det.detect_cve_php2shell_tool),
  rule_10032 = headed(det.detect_cve_php_oversized_auth),
  -- the query's, each called as cfm_waf.lua does; 312 is all of 312 to 317
  rule_101 = headed(function(_, _, uri, _, q) return det.detect_traversal(uri, q, util.scan_str(uri, q)) and "TRAVERSAL" end),
  rule_302 = headed(function(_, _, uri, _, q)
    return det.detect_xss(uri, q, util.scan_str(util.strip_data_uri(uri), q)) and "XSS"
  end),
  rule_306 = headed(function(_, _, _, _, q) return det.detect_php_serialize(q, util.normalize(util.cap(q, 8192))) end),
  rule_310 = headed(function(_, _, uri, _, q) return det.detect_cmd_param_key(q, args(q), uri) end),
  rule_312 = headed(function(_, _, _, _, q) return det.detect_cmd_payload(q, args(q)) end),
  rule_320 = headed(function(_, _, uri, _, q)
    local s = util.scan_str(uri, q)
    if q:find("+", 1, true) and s:find("[;|]") then s = util.scan_str(uri, (q:gsub("%+", " "))) end
    return det.detect_rce(uri, q, s) and "RCE"
  end),
  rule_332 = headed(function(_, _, _, _, q) return q ~= "" and det.detect_php_code_args(util.cap(q, 8192)) end),
  rule_335 = headed(function(_, _, uri, _, q) return det.detect_probe_marker(uri, util.scan_str(uri, q), args(q)) end),
  rule_339 = headed(function(_, _, _, _, q) return det.detect_query_shell_redirect(util.normalize(util.cap(q, 8192))) end),
  rule_801 = headed(function(_, _, _, _, q) return det.detect_debug_toggles(q, args(q)) end),
}

-- The query's and the body's (engine 10) on a whole request: the body behind its length,
-- then the request as above. All of check() with these rules alone, each at a mode that ends
-- nothing; its answer is every hit, "<id>=<reason>" (`/1`: 307's entity is from elsewhere).
local BODY = {}
for _, k in ipairs({ "sqli", "js_proto", "b64_injection", "php_wrappers", "xxe", "sqli_blind_lexical", "superglobal_override",
                     "sqli_union_variant", "reverse_shell", "persistence", "rootkit_artifacts", "lolbin",
                     "java_deserialize", "coinminer", "log4shell", "xss_body", "shell_write_exec", "sqli_shape",
                     "ctrl_chars", "crlf_injection", "http_smuggling", "bad_utf8", "ssrf", "c2_tunnel" }) do
  BODY[assert(waf.rule_id_for("rule_" .. k), k)] = "rule_" .. k
end
local function whole(s, want)
  local n, e = s:match("^(%d+):()")
  local body = s:sub(e, e + n - 1)
  return headed(function(h, method, uri, raw, query)
    local _, _, _, _, hits = waf.check({ method = method, uri = uri, raw_uri = raw, args = query, body = body, headers = h,
      host = "example.gr", ip = "192.0.2.1", cookie = util.header_string(h.cookie) })
    local out = {}
    for _, x in ipairs(hits or {}) do
      if BODY[x.waf_rule_id] then
        out[#out + 1] = x.waf_rule_id .. "=" .. x.reason
          .. (x.waf_rule_id == 307 and det.xxe_external_entity(body) and "/1" or "")
      end
    end
    table.sort(out)
    return table.concat(out, " ")
  end)(s:sub(e + n), want)
end

local function unhex(h)
  return (h:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end
-- `<hex>.<n>.<hex>`: n dots between the halves
local function value(v)
  local a, n, b = v:match("^(%x*)%.(%d+)%.(%x*)$")
  if a then return unhex(a) .. ("."):rep(tonumber(n)) .. unhex(b) end
  return unhex(v)
end

-- engine 8's: how many lines (few where one is tens of KB) and how many answers
local HEADS = {
  rule_102 = { 4, 3 }, rule_103 = { 50, 2 }, rule_201 = { 200, 60 }, rule_202 = { 50, 2 }, rule_308 = { 50, 6 },
  rule_321 = { 80, 5 }, rule_411 = { 50, 2 }, rule_603 = { 50, 3 }, rule_604 = { 80, 17 }, rule_607 = { 50, 4 },
  rule_608 = { 80, 5 }, rule_609 = { 4, 3 }, rule_610 = { 10, 7 }, rule_613 = { 50, 2 }, rule_10012 = { 50, 2 },
  rule_10023 = { 50, 3 }, rule_10032 = { 6, 5 },
}
-- engine 9's, the same (their hits are the twins' tags as they are)
local QUERY = {
  rule_101 = { 60, 2 }, rule_302 = { 60, 2 }, rule_306 = { 110, 5 }, rule_310 = { 170, 9 }, rule_312 = { 140,
  7 }, rule_320 = { 60, 2 }, rule_332 = { 210, 11 }, rule_335 = { 110, 5 }, rule_801 = { 130, 6 }, rule_339 = { 80, 3 },
}
local req = require("cfm_waf_native_request")
local RULES = req.RULES
for i = 1, 20 do
  local n, cfg = debug.getupvalue(req.init, i)
  if n == "CFG" then cfg.bad_ua_min_score = 1 end -- every score of 201's
end
local fails, seen = 0, {}
local f = assert(io.open("scripts/tests/fixtures/waf_native_twins.tsv", "rb"))
for l in f:lines() do
  if l:sub(1, 1) ~= "#" then
    local name, h, want, hit = l:match("^(%S+)\t([%x.]*)\t(%S*)\t?(%S*)$")
    assert(name and ask[name], "a line this test cannot read: " .. l:sub(1, 80))
    local got = ask[name](value(h), want)
    seen[name] = seen[name] or { n = 0, answers = {}, kinds = 0 }
    local s = seen[name]
    s.n = s.n + 1
    if not s.answers[want] then s.answers[want] = true; s.kinds = s.kinds + 1 end
    -- the engine's hit, as the shadow's comparison puts it in the twin's words
    if HEADS[name] then
      local tag, val, num = hit:match("^([^:]+):(%x*):(%d+)$")
      assert(tag or hit == "-", "a line without the engine's hit: " .. l:sub(1, 80))
      local said = tag and RULES[tonumber(name:sub(6))](tag, unhex(val), {}, tonumber(num)) or "nil"
      if said ~= want then
        fails = fails + 1
        io.stderr:write(("FAIL: %s: the hit %s reads as %s, the twin says %s\n"):format(name, hit:sub(1, 200), said, want))
      end
    end
    if got ~= want then
      fails = fails + 1
      if fails <= 20 then
        io.stderr:write(("FAIL: %s(%s): the Lua says %s, the engine %s\n"):format(name, h:sub(1, 200), got, want))
      end
    end
  end
end
f:close()
do
  for k in pairs(waf.get_config()) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  for _, k in pairs(BODY) do waf.set_rule(k, "challenge_v2") end
  local hits, n, clean = {}, 0, 0
  for l in io.lines("scripts/tests/fixtures/waf_native_body.tsv") do
    if l:sub(1, 1) ~= "#" then
      local h, want = l:match("^(%x+)\t(.*)$")
      assert(h, "a line this test cannot read: " .. l:sub(1, 80))
      local got = whole(unhex(h), want)
      n = n + 1
      if want == "" then clean = clean + 1 end
      -- two headers with a lookup: either one (as any_of above)
      if (got:gsub(":HDR:%S+", "")) ~= (want:gsub(":HDR:%S+", "")) then
        fails = fails + 1
        if fails <= 20 then
          io.stderr:write(("FAIL: request %s: the Lua says %q, the engine %q\n"):format(h:sub(1, 200), got, want))
        end
      end
      for id in (" " .. want):gmatch(" (%d+)=") do hits[tonumber(id)] = (hits[tonumber(id)] or 0) + 1 end
    end
  end
  if n < 1500 or clean < 200 then
    fails = fails + 1
    io.stderr:write(("FAIL: %d requests, %d of them clean\n"):format(n, clean))
  end
  for id in pairs(BODY) do
    if (hits[id] or 0) < 16 then
      fails = fails + 1
      io.stderr:write(("FAIL: rule %d: %d hits in the fixture\n"):format(id, hits[id] or 0))
    end
  end
end
-- What check() said, all of it; and the same with these rules at "native".
local function verdict(hit, reason, ttl, action, hits)
  local out = { tostring(hit), tostring(reason), tostring(ttl), tostring(action) }
  for _, x in ipairs(hits or {}) do
    out[#out + 1] = table.concat({ tostring(x.waf_rule_id), x.reason, tostring(x.ttl), tostring(x.action) }, " ")
  end
  return table.concat(out, "|")
end
local function at_native(ids, engine, check)
  local cfg
  for i = 1, 20 do
    local n, v = debug.getupvalue(req.init, i)
    if n == "CFG" then cfg = v end
  end
  local was = cfg.native_source
  cfg.native_source = {}
  for _, id in ipairs(ids) do cfg.native_source[id] = "native" end
  req._set(engine, function() return 1 end, function() return "the request" end, function() return 1 end)
  local v = check()
  cfg.native_source = was
  return v
end

-- The rules on a request as a whole (engines 11 to 13), the way the edge runs them: check() with
-- these alone in shadow, an engine that answers what cfm-edge's answered of this request
-- (waf_native_requests.tsv), and the comparison itself has to find each of its hits said by
-- the twin in the same words, and nothing else. A line: a request as above behind what is
-- said of its body ("later", "unread", "unmeasured"), its body; `<id>=<tag>`, `/1` the number, `!` and the
-- value in hex.
do
  local ffi = require("ffi")
  for k in pairs(waf.get_config()) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  local WHOLE = { 329, 333, 440, 503, 530, 10004, 10005, 10006, 10007, 10008, 10009, 10010, 10011, 10013, 10017, 10018, 10019,
                  10020, 10025, 10026, 10029, 10030, 10034, 10035, 10036, 10037, 10042, 10043,
                  10001, 10002, 10003, 10014, 10016, 10021, 10022, 10024, 10027, 10028, 10031, 10033, 10038, 10039, 10040,
                  10041, 10044, 338, 10045 }
  for _, id in ipairs(WHOLE) do waf.set_rule(req.MODE[id], "challenge_v2") end
  req._set(function() return 0 end, function() return 0 end, function() end) -- declares the structs
  local said, hit, texts, asked_of = nil, ffi.new("cfm_waf_hit_t[?]", #WHOLE), nil, nil
  local function engine(_, i, o)
    asked_of = { flags = i.body_flags, read = tonumber(i.body_read) }
    texts = {} -- the strings live as long as the answer
    for n, h in ipairs(said) do
      local c = hit[n - 1]
      c.id, c.number = h.id, h.number
      c.tag.data, c.tag.len, c.value.data, c.value.len = h.tag, #h.tag, h.value, #h.value
      texts[n] = h
    end
    o.hits, o.unread, o.hit, o.unread_id = #said, 0, hit, nil
    return #said
  end
  local hits, tags, n, clean = {}, {}, 0, 0
  for l in io.lines("scripts/tests/fixtures/waf_native_requests.tsv") do
    if l:sub(1, 1) ~= "#" then
      local h, want = l:match("^(%x+)\t(.*)$")
      assert(h, "a line this test cannot read: " .. l:sub(1, 80))
      said = {}
      for id, tag, num, val in want:gmatch("(%d+)=([A-Z0-9_]+)/?(%d*)!?(%x*)") do
        id = tonumber(id)
        said[#said + 1] = { id = id, tag = tag, number = tonumber(num) or 0, value = unhex(val) }
        hits[id] = (hits[id] or 0) + 1
        tags[id .. "=" .. tag] = true
      end
      local s, at, part = unhex(h), 1, {}
      for i = 1, 2 do
        local len, e = s:match("^(%d+):()", at)
        at = e + len
        part[i] = s:sub(e, at - 1)
      end
      req._set(engine, function() return 1 end, function() return "the request" end)
      asked_of = nil
      local function check()
        local answer
        headed(function(hdr, method, uri, raw, query)
          answer = verdict(waf.check({ method = method, uri = uri, raw_uri = raw, args = query, body = part[2], headers = hdr, host = "example.gr",
          ip = "192.0.2.1", cookie = util.header_string(hdr.cookie), body_deferred = part[1] == "later",
          body_unread = part[1] == "unread", no_body_length = part[1] == "unmeasured" }))
        end)(s:sub(at))
        return answer
      end
      local shadow = check()
      n = n + 1
      if #said == 0 then clean = clean + 1 end
      local sum, bad = req._sum, {}
      if not asked_of or asked_of.flags ~= (part[1] == "later" and 1 or part[1] == "unread" and 2 or part[1] == "unmeasured" and 4 or 0)
        or asked_of.read ~= det.BODY_CUT then bad[1] = "what the engine was given" end
      for _, id in ipairs(WHOLE) do
        for k, v in pairs(sum[id] or {}) do
          if k ~= "agree" then bad[#bad + 1] = id .. " " .. k .. "=" .. v end
        end
      end
      for _, x in ipairs(said) do
        if not (sum[x.id] and sum[x.id].agree == 1) then bad[#bad + 1] = x.id .. " is not agreed on" end
      end
      if at_native(WHOLE, engine, check) ~= shadow then bad[#bad + 1] = "another verdict at native" end
      if (sum.spared or 0) ~= (#said == 0 and 1 or 0) then bad[#bad + 1] = "spared=" .. tostring(sum.spared) end
      if #bad > 0 then
        fails = fails + 1
        if fails <= 20 then
          io.stderr:write(("FAIL: request %s, the engine %q: %s\n"):format(h:sub(1, 200), want, table.concat(bad, ", ")))
        end
      end
    end
  end
  local kinds = 0
  for _ in pairs(tags) do kinds = kinds + 1 end
  if n < 1400 or clean < 200 or kinds < 130 then
    fails = fails + 1
    io.stderr:write(("FAIL: %d requests as a whole, %d of them clean, %d kinds of answer\n"):format(n, clean, kinds))
  end
  for _, id in ipairs(WHOLE) do
    if (hits[id] or 0) < 10 then
      fails = fails + 1
      io.stderr:write(("FAIL: rule %d: %d hits in the fixture\n"):format(id, hits[id] or 0))
    end
  end
end
-- Who the client is, what cfm_body says, logins and XML-RPC, a wishlist (engine 14), the same
-- way (waf_native_clients.tsv). In front of the body: `unread` or nothing, the client's
-- address, the connection's, `1` where the client is a trusted proxy, cfm_body's line.
do
  local ffi = require("ffi")
  for k in pairs(waf.get_config()) do if k:find("^rule_") then waf.set_rule(k, "disabled") end end
  local IDS = { 337, 418, 419, 420, 501, 502, 510, 511, 512, 531 }
  for _, id in ipairs(IDS) do waf.set_rule(req.MODE[id], "logonly") end
  local said, hit, given, proxy = nil, ffi.new("cfm_waf_hit_t[?]", #IDS), nil, nil
  local function str(s) return s.data ~= nil and ffi.string(s.data, s.len) or "" end
  local function engine(_, i, o)
    given = table.concat({ str(i.client), str(i.peer), i.client_flags, str(i.facts), i.body_flags }, " ")
    for n, h in ipairs(said) do
      local c = hit[n - 1]
      c.id, c.number, c.tag.data, c.tag.len, c.value.data, c.value.len = h.id, h.number, h.tag, #h.tag, nil, 0
    end
    o.hits, o.unread, o.hit, o.unread_id = #said, 0, hit, nil
    return #said
  end
  local sip = require("cfm_selfip")
  local was = sip.is_trusted_proxy
  sip.is_trusted_proxy = function(ip) return ip:lower() == proxy end
  local hits, n, counted = {}, 0, 0
  for l in io.lines("scripts/tests/fixtures/waf_native_clients.tsv") do
    if l:sub(1, 1) ~= "#" then
      local h, want = l:match("^(%x+)\t(.*)$")
      assert(h, "a line this test cannot read: " .. l:sub(1, 80))
      said = {}
      for id, tag, num in want:gmatch("(%d+)=([A-Z0-9_]+)/?(%d*)") do
        id = tonumber(id)
        said[#said + 1] = { id = id, tag = tag, number = tonumber(num) or 0 }
        hits[id] = (hits[id] or 0) + 1
      end
      local s, at, part = unhex(h), 1, {}
      for i = 1, 6 do
        local len, e = s:match("^(%d+):()", at)
        at = e + len
        part[i] = s:sub(e, at - 1)
      end
      local is, ip, peer, body = part[1], part[2], part[3], part[6]
      if ip == "" then ip = "203.0.113.9" end -- the edge always has one
      proxy = part[4] == "1" and ip:lower() or nil
      local line = part[5] ~= "" and part[5] or nil
      local rated
      req._set(engine, function() return 1 end, function() return "the request" end, function() rated = true return 1 end)
      local answer
      local check = function() headed(function(hdr, method, uri, raw, query)
        -- a counter of its own for each request: its first hit
        answer = verdict(waf.check({ method = method, uri = uri, raw_uri = raw, args = query, body = body, headers = hdr, host = "example.gr",
          ip = ip, peer = peer, cookie = util.header_string(hdr.cookie), body_unread = is == "unread",
          body_facts_line = line, body_facts = det.parse_body_facts(line),
          shdict = { incr = function() return nil, "not found" end, add = function() return true end } }))
      end)(s:sub(at)) return answer end
      local shadow = check()
      n = n + 1
      if rated then counted = counted + 1 end
      local sum, bad = req._sum, {}
      if given ~= table.concat({ ip, peer, proxy and 1 or 0, line or "", is == "unread" and 2 or 0 }, " ") then
        bad[1] = "what the engine was given"
      end
      for _, id in ipairs(IDS) do
        for k, v in pairs(sum[id] or {}) do
          if k ~= "agree" then bad[#bad + 1] = id .. " " .. k .. "=" .. v end
        end
      end
      if at_native(IDS, engine, check) ~= shadow then bad[#bad + 1] = "another verdict at native" end
      if (req._sum.spared or 0) ~= (#said == 0 and 1 or 0) then bad[#bad + 1] = "spared=" .. tostring(req._sum.spared) end
      if #bad > 0 then
        fails = fails + 1
        if fails <= 20 then
          io.stderr:write(("FAIL: request %s, the engine %q: %s\n"):format(h:sub(1, 200), want, table.concat(bad, ", ")))
        end
      end
    end
  end
  sip.is_trusted_proxy = was
  if n < 600 or counted < 50 then
    fails = fails + 1
    io.stderr:write(("FAIL: %d requests of clients, %d of them counted\n"):format(n, counted))
  end
  for _, id in ipairs(IDS) do
    if (hits[id] or 0) < 10 then
      fails = fails + 1
      io.stderr:write(("FAIL: rule %d: %d hits in the fixture\n"):format(id, hits[id] or 0))
    end
  end
end
-- positive evidence: every twin was asked, with every kind of answer
for name in pairs(ask) do
  local s = seen[name] or { n = 0, kinds = 0 }
  local kinds = name == "rule_402" and 5 or name == "rule_434" and 6 or name == "rule_430" and 9
    or name == "rule_432" and 8 or name == "rule_421" and 4 or name == "rule_412" and 4
    or (name == "rule_404" or name == "rule_417") and 12 or (name == "rule_403" or name == "rule_405") and 20
    or name:sub(1, 8) == "rule_415" and 4 or name == "rule_401" and 24 or name == "rule_414" and 8
    or name == "rule_104" and 23 or (name == "rule_336" or name == "rule_612") and 4
    or name == "rule_410" and 15 or name == "rule_413" and 18 or 2
  local least = 80
  local own = HEADS[name] or QUERY[name]
  if own then least, kinds = own[1], own[2] end
  if s.n < least or s.kinds < kinds then
    fails = fails + 1
    io.stderr:write(("FAIL: %s: %d lines, %d answers in the fixture\n"):format(name, s.n, s.kinds))
  end
end
if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_twins_test: ok")
