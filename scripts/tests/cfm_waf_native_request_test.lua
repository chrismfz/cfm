-- Tests for cfm_waf_native_request.lua: the rules on a request without its body, one
-- call to cfm-edge's engine (cfm_waf_request_v1) at check()'s start and one comparison
-- with the Lua's own answers at its end. The engine here is a Lua function behind the
-- same C structs: what it is given, what each of its answers counts as, the lines, and
-- that the Lua's verdict is the same whatever it says. What the two answer on one
-- request is cfm_waf_native_twins_test.lua's.

local logged, now = {}, 1000
_G.ngx = {
  now           = function() return now end,
  decode_base64 = function(_) return nil end,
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
-- the live config: get_config() returns a copy
local cfg
for i = 1, 20 do
  local name, v = debug.getupvalue(req.init, i)
  if name == "CFG" then cfg = v end
end

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- ── Without the engine's symbols (an older cfm-edge, this LuaJIT) ────────────
do
  local c = { uri = "/.env", args = "", method = "GET", ip = "192.0.2.1", headers = {} }
  local _, r = waf.check(c)
  check(r and r:find("^WAF_SECRET_FILE") and #logged == 0 and next(req._sum, "window") == nil,
    "no symbol: the Lua's answer, nothing counted or logged")
end

local IDS = { 101, 102, 103, 104, 201, 202, 302, 306, 308, 310, 312, 313, 314, 315, 316, 317, 320, 321, 332, 335,
              336, 410, 411, 413, 602, 603, 604, 607, 608, 609, 610, 612, 613, 801, 10012, 10023, 10032 }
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
          raw = str(i.raw_uri), query = str(i.query), host = str(i.host), cookie = str(i.cookie) }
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
local function all_loaded(set, len) return (set == nil and len == 0) and 1 or 0 end
local function fresh(loaded)
  req._set(engine, loaded or all_loaded, function() return "the request" end)
  calls, now = 0, now + 60000 -- a window and a minute no other case used
end
local function ask(c, answer)
  say = answer or {}
  c.method, c.args, c.ip = c.method or "GET", c.args or "", "192.0.2.1"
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
  -- the body burn-in's second pass is the same request
  local n = calls
  ask({ uri = "/a", burnin_pass = true })
  check(calls == n, "the burn-in's second pass asks nothing")
end

-- ── Each rule's answer against its twin's ────────────────────────────────────
local BROWSER = "Mozilla/5.0 (X11) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
local VIEW = { accept = "text/html", ["user-agent"] = BROWSER }
local HIT = { -- a request the twin hits, the engine's tag, value and number, the twin's tag
  [104] = { { uri = "/.env" }, "ENV", ".env", "ENV" },
  [336] = { { uri = "/", headers = { ["user-agent"] = "nemesiis" } }, "UA_NEMESIIS", "nemesiis", "UA_NEMESIIS" },
  [410] = { { uri = "/x/Shell.php" }, "PATH", "shell.php", "PATH:shell.php" },
  [413] = { { uri = "/x/c99.php" }, "PATH", "c99.php", "PATH:c99.php" },
  [602] = { { uri = "/", headers = { host = "192.0.2.7" } }, "IP_HOST", "192.0.2.7", "IP_HOST" },
  [612] = { { uri = "/", headers = VIEW }, "NO_FETCH_META_NO_ACCEPT_LANG", "", "NO_FETCH_META_NO_ACCEPT_LANG" },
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
  [610] = { { uri = "/", headers = { ["request-range"] = "bytes=0-1" } }, "REQUEST_RANGE_HEADER", "", "REQUEST_RANGE_HEADER", 0 },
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
}) do HIT[id] = { { uri = "/x", args = t[1] }, t[2], "", t[2] } end
local function copy(t)
  local c = {}
  for k, v in pairs(t) do c[k] = v end
  return c
end
local function counts(id)
  local c, out = req._sum[id] or {}, {}
  for _, k in ipairs({ "agree", "other_tag", "lua_only", "native_only", "nr", "not_run" }) do
    if c[k] then out[#out + 1] = k .. c[k] end
  end
  return table.concat(out, " ")
end
for id, t in pairs(HIT) do
  local other = id == 410 and 413 or id == 413 and 410
  -- 613 is read only where 604 runs
  if id == 613 then other = 604 end
  -- the engine names the header here, and any will do
  local renamed = id == 308 or id == 321
  local clean = id == 602 and { host = "a.gr" } or {}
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
  check(c == "agree1" and n == 0 and r == "logonly" and req._sum.clean == nil and req._sum.asked == 1,
    s .. ", agree: " .. c .. ", " .. n .. " lines, " .. tostring(r))
  local line
  c, n, r, line = one(t[1], {})
  check(c == "lua_only1" and n == 1 and line:find("rule=" .. id .. " lua=" .. t[4] .. " native=- ", 1, true),
    s .. ", only the Lua: " .. c .. " " .. tostring(line))
  c, n, r, line = one({ uri = "/a", headers = clean }, { hits = { { id, t[2], t[3], t[5] } } })
  check(c == "native_only1" and n == 1 and r == nil and line:find("lua=- native=" .. t[4] .. " ", 1, true),
    s .. ", only the engine: " .. c .. " " .. tostring(line))
  c, n, r, line = one(t[1], { hits = { { id, "OTHER", "other" } } })
  if renamed then check(c == "agree1" and n == 0, s .. ", another header's name: " .. c)
  else check(c == "other_tag1" and n == 1, s .. ", another tag: " .. c) end
  c, n = one(t[1], { nr = { id } })
  check(c == "nr1" and n == 0, s .. ", not reported: " .. c)
  c, n = one({ uri = "/a", headers = clean }, {})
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
  set_only({ id, id == 613 and 604 or nil })
  local _, reason = ask(setmetatable({ skip_rule_ids = { [id] = true } }, { __index = copy(t[1]) }),
    { hits = { { id, t[2], t[3], t[5] } } })
  check((reason == nil or id == 613) and counts(id) == "agree1", s .. ", excluded: " .. counts(id))
end

-- ── The Lua's verdict is the Lua's ───────────────────────────────────────────
do
  set_only({})
  waf.set_rule(NAME[104], "block")
  waf.set_rule(NAME[413], "block")
  for _, a in ipairs({ {}, { hits = { { 104, "ENV", ".env" } } }, { nr = IDS }, { ret = -1 }, { ret = -2 }, { ret = -3 },
                       { raise = "boom" } }) do
    fresh()
    local hit, r, _, action = ask({ uri = "/.env" }, a)
    check(hit and r == "WAF_SECRET_FILE:ENV" and action == "block", "a block stays one: " .. tostring(r))
    hit, r = ask({ uri = "/a" }, a)
    check(not hit and r == nil, "a pass stays one: " .. tostring(r))
  end
  -- 104 blocks and the check ends: 413 and the query's rules have no answer on this request
  fresh()
  waf.set_rule(NAME[602], "block")
  ask({ uri = "/c99.php", headers = { host = "192.0.2.7" } },
    { hits = { { 413, "PATH", "c99.php" }, { 602, "IP_HOST", "192.0.2.7" } } })
  check(counts(602) == "agree1" and counts(413) == "not_run1", "after a block: " .. counts(602) .. ", " .. counts(413))
  for id = 312, 317 do
    fresh()
    ask({ uri = "/a", headers = { host = "192.0.2.7" } }, { hits = { { 602, "IP_HOST", "192.0.2.7" }, { id, "PAY_X", "" } } })
    check(counts(602) == "agree1" and counts(id) == "not_run1", id .. " after a block: " .. counts(id))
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
  set_only({ 101, 312, 602 })
  local BY_LINE, BY_ARGS = "101,103,302,306,320,332,335", "306,310,312,313,314,315,316,317,335,801"
  local BOTH = "101,103,302,306,310,312,313,314,315,316,317,320,332,335,801"
  for _, c in ipairs({ { 4096, max, 30, BY_LINE, "", "lua_only1" }, { len, 1024, 27, BY_ARGS, "lua_only1", "" },
                       { len, 4096, 27, BY_ARGS, "lua_only1", "" }, { 4096, 4096, 22, BOTH, "", "" } }) do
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

-- ── What stays in the Lua: cPanel's web disk by its host ─────────────────────
do
  fresh()
  set_only({ 104 })
  local host = "webdisk.a.gr"
  package.loaded["cfm_panel_hosts"] = { is_proxy_panel_host = function(h) return h == "cpanel.a.gr" end,
                                        proxy_hosts_reach_panel = function() return true end }
  check(det.is_webdav_target("/.env", host), "the host is a web disk")
  ask({ uri = "/.env", host = host }, { hits = { { 104, "ENV", ".env" } } })
  check(counts(104) == "" and req._sum.clean == 1, "the web disk's file: " .. counts(104))
  package.loaded["cfm_panel_hosts"] = nil
end

-- ── An answer that is none, and errors ───────────────────────────────────────
do
  set_only(IDS)
  fresh()
  ask({ uri = "/.env" }, { ret = -3 })
  ask({ uri = "/.env" }, { ret = -1 })
  ask({ uri = "/.env" }, { ret = -2 })
  check(req._sum.more_headers == 1 and req._sum.no_answer == 2 and req._sum.asked == nil and counts(104) == "",
    "no answer is not compared")

  -- the check raises: no comparison of a half-run check
  local real = det.detect_secret_file_path
  det.detect_secret_file_path = function() error("raised in a test") end
  local ok = pcall(ask, { uri = "/.env" }, { hits = { { 104, "ENV", ".env" } } })
  det.detect_secret_file_path = real
  check(not ok and req._sum.raised == 1 and counts(104) == "", "a check that raised")

  -- the engine's side raises: a line each, and after three no more questions
  fresh()
  local n = #logged
  for _ = 1, 5 do ask({ uri = "/.env" }, { raise = "boom\n\"x\"" }) end
  local l = lines("kind=waf_request_error", n)
  check(calls == 3 and #l == 3 and l[1]:find("in=ask err=", 1, true) and l[3]:find(" off=1 err=", 1, true)
    and not l[1]:find("\n", 1, true), "three errors: " .. calls .. " calls, " .. #l .. " lines, " .. tostring(l[3]))
  l = lines("kind=waf_request_summary", n)
  check(#l == 1 and l[1]:find(" error=3$"), "what was counted is written before it stops: " .. tostring(l[1]))
  -- in the comparison
  fresh()
  n = #logged
  local f = req.RULES[104]
  req.RULES[104] = function() error("boom") end
  local _, r = ask({ uri = "/a" }, { hits = { { 104, "ENV", ".env" } } })
  req.RULES[104] = f
  l = lines("kind=waf_request_error in=settle", n)
  check(r == nil and #l == 1, "an error in the comparison: " .. tostring(l[1]))
end

-- ── Which rules a worker compares ────────────────────────────────────────────
do
  set_only(IDS)
  -- the engine left 104 out: its silence is no answer
  fresh(function(_, _, id) return id ~= 104 and 1 or 0 end)
  ask({ uri = "/.env", headers = { ["user-agent"] = BROWSER } }, {})
  check(counts(104) == "" and req._sum.clean == 1, "not loaded: not compared")
  -- none loaded: one call to tell why. No rule to ask (`cfm edge waf off`, or all left
  -- out) is edge_health's to say; an engine that has some and cannot name them is ours.
  for ret, want in pairs({ [-1] = 0, [0] = 1 }) do
    fresh(function() return 0 end)
    local n = #logged
    for _ = 1, 3 do ask({ uri = "/.env" }, { ret = ret }) end
    check(calls == 1 and #logged - n == want and #lines("kind=waf_request_off not_loaded=" .. table.concat(IDS, ",") .. " ", n) == want,
      "no rule loaded, answer " .. ret .. ": " .. calls .. " calls, " .. (#logged - n) .. " lines")
  end
  -- none in shadow: no call
  local was = cfg.native_source
  for _, src in ipairs({ "lua", {}, { [416] = "shadow", [104] = "lua" } }) do
    cfg.native_source = src
    fresh()
    ask({ uri = "/.env" }, {})
    check(calls == 0, "no rule in shadow: " .. calls .. " calls")
  end
  cfg.native_source = { [104] = "shadow", [336] = "lua" }
  fresh()
  ask({ uri = "/x/.env", headers = { ["user-agent"] = "nemesiis" } }, {})
  check(counts(104) == "lua_only1" and counts(336) == "", "336 at lua: not compared")
  cfg.native_source = was
end

-- ── The window's line ────────────────────────────────────────────────────────
do
  set_only(IDS)
  fresh(function(_, _, id) return id ~= 612 and 1 or 0 end)
  now = 300 * 1000
  local n = #logged
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  ask({ uri = "/.env", headers = { ["user-agent"] = BROWSER } }, { hits = { { 104, "ENV", ".env" } } })
  ask({ uri = "/.env", headers = { ["user-agent"] = BROWSER } }, {})
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, { ret = -3 })
  now = now + 299
  ask({ uri = "/x.php", headers = { ["user-agent"] = BROWSER } }, { hits = { { 410, "PATH", "x.php" } } })
  check(#lines("waf_request_summary", n) == 0, "nothing before the window ends")
  now = now + 1
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  local l = lines("waf_request_summary", n)
  check(#l == 1 and l[1] == "[cfm_waf] kind=waf_request_summary v=1 window=300 start=300000 rules=36 not_loaded=612"
    .. " off=- asked=4 clean=1 more_headers=1 no_answer=0 raised=0 error=0 r104=1/0/1/0/0/0 r410=1/0/0/0/0/0",
    "the line: " .. tostring(l[1]))
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(#l == 2 and l[2]:find("start=300300 .* asked=1 clean=1 .* error=0$"), "the next one starts anew: " .. tostring(l[2]))
  waf.set_rule(NAME[104], "disabled")
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(l[3] and l[3]:find(" not_loaded=612 off=104 asked=1 ", 1, true), "a twin switched off is named: " .. tostring(l[3]))
  waf.set_rule(NAME[604], "disabled")
  now = now + 900
  ask({ uri = "/a", headers = { ["user-agent"] = BROWSER } }, {})
  l = lines("waf_request_summary", n)
  check(l[4] and l[4]:find(" off=104,604,613 asked=1 ", 1, true), "604 off takes 613 with it: " .. tostring(l[4]))
end

-- a parity line's why= is what the twin read, and at most 30 a minute are written
do
  fresh()
  set_only(IDS)
  local n = #logged
  ask({ uri = "/", headers = { ["user-agent"] = "Nemesiis/1" } }, {})
  ask({ uri = "/", headers = { host = "192.0.2.7" } }, {})
  ask({ uri = "/", headers = VIEW }, {})
  local l = lines("kind=waf_parity", n)
  check(#l == 3 and l[1]:find("Nemesiis/1", 1, true) and l[2]:find("192.0.2.7", 1, true) and l[3]:find("Chrome/120", 1, true),
    "why=: " .. table.concat(l, " | "))
  -- every rule's line: what its twin read, and never a cookie or a credential
  local WHY = {
    [103] = "raw=/a/../b", [201] = "sqlmap/1", [202] = "Mozilla", [336] = "nemesiis", [411] = "cl=0 ua=", [602] = "192.0.2.7",
    [604] = "ct=text/html; charset=utf-7", [608] = "cl=1 te=chunked", [610] = "range=", [612] = "accept=text/html ua=" .. BROWSER,
    [613] = "ct=a/b", [10023] = "ua=php2shell-1 ct=",
  }
  for _, id in ipairs(IDS) do
    fresh()
    set_only(id == 613 and { 604, 613 } or { id })
    local c = copy(HIT[id][1])
    c.headers = copy(c.headers or {})
    local carrier = id == 308 and "x-a" or "authorization"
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
  for _ = 1, 50 do ask({ uri = "/.env" }, {}) end
  check(#lines("rule=104", n) == 30 and counts(104) == "lua_only50", "the cap: " .. #lines("rule=104", n))
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_native_request_test: ok")
