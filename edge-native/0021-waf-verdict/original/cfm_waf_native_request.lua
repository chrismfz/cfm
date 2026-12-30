-- cfm_waf_native_request: cfm-edge's native WAF engine asked about a request and what
-- cfm.lua holds of its body (cfm-edge NATIVE-WAF-REQUEST.md). Its answer is the only one: no
-- WAF rule has a Lua any more (edge-native/0008 and 0010 to 0014).
--
-- The rules on a body's bytes say it in $cfm_waf_hits, which cfm_waf.lua reads. These, of phase
-- `request` in configs/cfm-waf.rules, would be 117 questions on every GET, so they are asked in
-- one call where check() starts: ask(). 0 is "none of the rules this worker loaded hit", the
-- answer of nearly every request. A hit comes as said[<rule id>], in the words of the log
-- (RULES), which the rule's site in check() reads. A gate that only the host can answer is in
-- RULES too; a mode, an exclude, the order of the rules and a held ban are check()'s.
--
-- 501, 512 and a HEAD of 502 count: the engine says that a request counts and as what, and
-- over() has it counted by cfm_waf_rate_v1, one memory for all workers of the node.
--
-- Where there is no answer (a rule it did not report or did not load, a call that failed, no
-- engine) the request passes without that rule. native_silent counts that of a worker with an
-- engine to ask (but not a request with more header lines than an engine before 18 reads), and
-- edge_health's waf-native-rules says when there is none. An error here
-- never costs the request: the calls are caught, and after MAX_ERRORS a worker asks no more.
-- A body longer than body_scan_budget lets the rules read is asked about once more where nothing
-- blocked, with as much of it as cfm.lua holds: look_wider(), a question of its own, which costs
-- the first one's answer nothing whatever becomes of it.
-- And what stands beside a hit on an uploaded file, or in the log's line of a form, which only a
-- reader of forms can say (engine 19; CFM has none of its own any more, edge-native/0017-php-field-reader):
-- upload_words(), upload_ext() and wordpress_media(). An older cfm-edge answers none of
-- them: the reason then names no file, a form's line says "unknown".
-- A worker says once which rules it does not have:
--   [cfm_waf] kind=waf_request_native rules=<how many it runs> not_run=<ids, or ->

local _M = {}

local MAX_ERRORS = 3

local CFG, det, util, clean, silent
-- as cfm_waf's rule_mode: anything else is `disabled`
local ON = { logonly = true, challenge = true, challenge_v2 = true, challenge_click = true, block = true, [true] = true }
_M.ON = ON -- for tests
local type, pairs = type, pairs

-- What the engine's hit (its tag, the bytes it matched, its number; last, every hit of the
-- request by rule) is in the words of the log; nil: a gate that stays in Lua says no.
local function same(tag) return tag end
local function path(tag, value) return tag .. ":" .. value end
-- `<tag><sep><number>`, of a hit that has one
local function counted(sep)
  return function(tag, _, _, n) return n > 0 and tag .. sep .. n or tag end
end
-- 510 to 512: the request says it is Jetpack's (2), and it is: which addresses are, is known
-- here only
local function from_jetpack(ctx, n) return n >= 2 and det.is_jetpack_ip(ctx.ip) end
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
  -- no number: a name that decides by itself, 99. The threshold is CFM's.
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
  [613] = same,
  [10012] = same,
  [10023] = same,
  [10032] = counted(":len="),
  -- the query's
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
  -- who is logged in, or in a CMS's admin pages, or on the site's own page, is known here only
  [330] = function(tag, _, ctx)
    if det.xss_body_admin_request(ctx.uri or "", ctx.cookie or "", ctx.headers or {}, ctx.host)
      or det.xss_body_own_client(ctx.uri or "", ctx.headers or {}, ctx.host) then return nil end
    return tag
  end,
  [331] = same,
  [334] = same,
  [601] = same,
  [605] = same,
  [445] = same,
  -- cPanel's web disk serves a site's files to their owner, who may save a .php there. By its host
  -- only: is_webdav_target also takes a /remote.php/ anywhere in the path, which stands behind a shell too
  [447] = function(tag, _, ctx)
    if det.is_webdav_target("", ctx.host) then return nil end
    return tag
  end,
  [606] = same,
  -- an ftp:// address among a WordPress plugin's own settings
  [701] = function(tag, _, ctx)
    if tag == "SSRF_FTP" and (ctx.uri or ""):find("^/wp%-admin/") then return nil end
    return tag
  end,
  [702] = same,
  -- the request as a whole
  [329] = same,
  [333] = same,
  [440] = same,
  -- 1: a browser inside an app, never above logonly
  [530] = function(tag, _, _, n) return n == 1 and tag .. "+IN_APP" or tag end,
  [10004] = same,
  [10005] = same,
  [10006] = same,
  [10007] = same,
  [10008] = same,
  [10009] = same,
  [10010] = same,
  -- 1: a mark that counts only where 10042 is not asked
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
  -- 501, 512 and 502's HEAD say that the request counts (COUNTED)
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

_M.RULES = RULES -- for tests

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
typedef struct { uint32_t size, leave; cfm_waf_str_t name; } cfm_waf_upload_t;
int cfm_waf_upload_v1(void *r, const cfm_waf_request_t *in, uint32_t id, size_t at, cfm_waf_upload_t *out);
typedef struct {
  uint32_t size, flags;
  cfm_waf_str_t line;
  const uint32_t *skip;
  size_t skips;
  uint32_t over, reserved;
} cfm_waf_judge_t;
typedef struct { uint32_t id, action, ttl, reserved; cfm_waf_str_t reason; } cfm_waf_ruling_t;
typedef struct { uint32_t id, reserved; cfm_waf_str_t text; } cfm_waf_note_t;
typedef struct {
  uint32_t size, hits, notes, head, asked, reserved;
  const cfm_waf_ruling_t *hit;
  const cfm_waf_note_t *note;
} cfm_waf_verdict_t;
int cfm_waf_judge_v1(void *r, const cfm_waf_request_t *in, const cfm_waf_judge_t *how, cfm_waf_verdict_t *out);
typedef struct {
  uint32_t size, flags;
  cfm_waf_str_t line;
  const uint32_t *skip;
  size_t skips;
  cfm_waf_str_t count_as;
  size_t wide;
  uint32_t after_challenge, after_high_risk;
} cfm_waf_decide_t;
typedef struct {
  uint32_t size, hits, notes, silents, head, cleared, cleared_head, turned, uncounted, failed;
  const cfm_waf_ruling_t *hit;
  const cfm_waf_note_t *note;
  const uint32_t *silent;
} cfm_waf_decision_t;
int cfm_waf_decide_v1(void *r, const cfm_waf_request_t *in, const cfm_waf_decide_t *how, cfm_waf_decision_t *out);
]]

local NONE = {}
_M.NONE = NONE          -- no hit
local started, on = false, false
local unable = false    -- the engine has rules, and this worker cannot ask it
local errors, wide_errors, upload_errors, judge_errors = 0, 0, 0, 0
local ready             -- the ctx that `inp` tells of
-- what the last ask() led to, for judge(): whose it was, whether more of the body was asked
-- about, and what the counts said
local last = { ctx = nil, twice = false, wide = false, over = {} }
local ffi, C_ask, C_loaded, C_rate, C_upload, C_judge, C_decide, get_request, inp, out, file
local i_method, i_uri, i_raw_uri, i_query, i_host, i_cookie, i_body, i_client, i_peer, i_facts -- inp's strings
local addr -- cfm_tables.addr: left alone, a trusted proxy's

local function log(...)
  if ngx and ngx.log then ngx.log(ngx.WARN, "[cfm_waf] ", ...) end
end

-- The rules that count: how long a window is and how many are a hit
local COUNTED = {
  [501] = { "auth_window_sec", 20, "auth_burst_threshold", 8 },
  [502] = { "auth_wp_login_head_window_sec", 20, "auth_wp_login_head_threshold", 3 },
  [512] = { "xmlrpc_post_window_sec", 60, "xmlrpc_post_threshold", 6 },
}

function _M.cdef(f) pcall(f.cdef, CDEF) end -- a second cdef throws

-- The engine's calls. false: this cfm-edge has none to ask.
local function reach()
  local ok, base
  ok, ffi = pcall(require, "ffi")
  if not ok then return false end
  ok, base = pcall(require, "resty.core.base")
  local no_base = not ok or type(base) ~= "table" or not base.get_request
  get_request = not no_base and base.get_request or nil
  _M.cdef(ffi)
  pcall(ffi.cdef, "int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);")
  -- an older cfm-edge has no such symbol: indexing ffi.C throws
  local ok_a, a = pcall(function() return ffi.C.cfm_waf_request_v1 end)
  local ok_l, l = pcall(function() return ffi.C.cfm_waf_loaded_v1 end)
  if not (ok_a and ok_l) then return false end
  if no_base then
    for id in pairs(RULES) do unable = unable or l(nil, 0, id) == 1 end
    return false
  end
  C_ask, C_loaded = a, l
  local ok_r, r = pcall(function() return ffi.C.cfm_waf_rate_v1 end)
  C_rate = ok_r and r or nil -- engine 14
  local ok_u, u = pcall(function() return ffi.C.cfm_waf_upload_v1 end)
  C_upload = ok_u and u or nil -- engine 19
  local ok_j, j = pcall(function() return ffi.C.cfm_waf_judge_v1 end)
  C_judge = ok_j and j or nil -- engine 20
  local ok_d, d = pcall(function() return ffi.C.cfm_waf_decide_v1 end)
  C_decide = ok_d and d or nil -- engine 21
  return true
end

-- Once per worker, at its first request: a worker's set never changes.
local function start()
  started = true
  local has = C_ask or reach()
  local n, not_run = 0, {}
  for id in pairs(RULES) do
    -- without a set: whichever this worker has. 2 (engine 16): its mode is disabled in the
    -- rules file, so the engine does not run it
    local said = has and C_loaded(nil, 0, id) or 0
    if said == 1 then n = n + 1 elseif said ~= 2 then not_run[#not_run + 1] = id end
  end
  table.sort(not_run)
  log("kind=waf_request_native rules=", n, " not_run=", not_run[1] and table.concat(not_run, ",") or "-")
  if n == 0 then return end
  inp, out = ffi.new("cfm_waf_request_t"), ffi.new("cfm_waf_answer_t")
  inp.size, out.size = ffi.sizeof(inp), ffi.sizeof(out)
  i_method, i_uri, i_raw_uri, i_query, i_host, i_cookie, i_body =
    inp.method, inp.uri, inp.raw_uri, inp.query, inp.host, inp.cookie, inp.body
  i_client, i_peer, i_facts = inp.client, inp.peer, inp.facts
  local ok_t, tab = pcall(require, "cfm_tables")
  addr = ok_t and type(tab) == "table" and tab.addr or nil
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

-- What we have of this request, into the engine's struct.
local function tell(ctx)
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
  -- nor one before 11 these (1, asked about in a second pass, is no longer sent): 2, it was
  -- not read; 4 (since 12), nobody said its length and it was not read. And how much of a
  -- body cfm.lua reads.
  inp.body_flags = (ctx.body_unread == true and 2 or 0)
    + (ctx.no_body_length == true and 4 or 0)
  inp.body_read = det.BODY_CUT
  -- nor one before 14 these. Without the ranges of the trusted proxies nobody is one
  give(i_client, ctx.ip)
  give(i_peer, ctx.peer)
  give(i_facts, ctx.body_facts_line)
  inp.client_flags = addr and select(2, addr(ctx.ip)) == true and 1 or 0
end

-- This request's hits, { hits = { [id] = { tag, <in the log's words, or nil>, number, value } },
-- nr = { [id] = true } }, and `said` for check()'s sites. nil: none, or no answer.
local function ask(ctx)
  ready, last.ctx = nil, nil
  tell(ctx)
  local n = C_ask(get_request(), inp, out)
  if n < 0 then
    -- -3: more header lines than an older engine reads, which the sender chose
    if n ~= -3 then silent("request", "rc=" .. n, ctx.host, ctx.uri) end
    return nil
  end
  ready = ctx
  last.ctx, last.twice, last.wide, last.over = ctx, false, false, {}
  if n == 0 then return nil end
  -- the engine's memory, good until the next call
  local a, said = { hits = {}, nr = {} }, {}
  for i = 0, out.hits - 1 do
    local h = out.hit[i]
    local id, tag, number = h.id, ffi.string(h.tag.data, h.tag.len), h.number
    said[id] = RULES[id] and RULES[id](tag, ffi.string(h.value.data, h.value.len), ctx, number)
    a.hits[id] = { tag, said[id], number, nil }
    -- 10034 to 10036 write what they read into their evidence line; 614's are the rules it is for
    if id >= 10034 and id <= 10036 or id == 614 then a.hits[id][4] = ffi.string(h.value.data, h.value.len) end
  end
  for i = 0, out.unread - 1 do a.nr[out.unread_id[i]] = true end
  return a, said
end

-- Counts this request for a rule that counts, and whether it is one of too many. A request that
-- could not be counted (no memory for it) is none, and native_silent has it.
function _M.over(a, id, ctx)
  if type(ctx.ip) ~= "string" or ctx.ip == "" then return false end -- nobody to count
  local of = COUNTED[id]
  local window, limit = tonumber(CFG[of[1]] or of[2]) or of[2], tonumber(CFG[of[3]] or of[4]) or of[4]
  if window < 1 then window = 1 end
  local kind, client = a.hits[id][1], det.client_key(ctx.ip)
  local n = C_rate and C_rate(id, kind, #kind, client, #client, math.min(window * 1000, 86400000)) or 0
  if n < 1 then
    silent("request", "count=" .. id .. ",rc=" .. n, ctx.host, ctx.uri)
    last.over[id] = false
    return false
  end
  if n == 1 then n = 0 end -- the first only opens the window: a threshold of 1 needs a second
  last.over[id] = n >= limit
  return n >= limit
end

local function failed(what, err)
  errors = errors + 1
  if errors >= MAX_ERRORS then on = false end
  log("kind=waf_request_error in=", what, on and "" or " off=1", " err=", clean(err, 300))
end

-- check()'s start: this request's answer (nil: nothing hit, or no answer), and what the engine
-- says of the rules that hit.
function _M.ask(ctx)
  if not started then
    local ok, err = pcall(start)
    if not ok then on, unable = false, true; failed("start", err) end
  end
  if not on then
    if unable or errors >= MAX_ERRORS then silent("gave_up", unable and "start" or "errors", ctx.host, ctx.uri) end
    return nil, NONE
  end
  local ok, a, said = pcall(ask, ctx)
  if not ok then
    failed("ask", a)
    silent("request", a, ctx.host, ctx.uri)
    return nil, NONE
  end
  return a, said or NONE
end

local function wider(ctx, a)
  local to = math.min(tonumber(CFG.body_scan_wide) or 0, det.BODY_CUT)
  local len = type(ctx.body) == "string" and #ctx.body or 0
  if tonumber(inp.body_budget) >= math.min(len, to) then return nil end
  inp.body_budget = to
  last.twice = true
  if C_ask(get_request(), inp, out) <= 0 then return nil end
  local found
  for i = 0, out.hits - 1 do
    local h = out.hit[i]
    local id, tag = h.id, ffi.string(h.tag.data, h.tag.len)
    local before = a and a.hits[id]
    if RULES[id] and not (before and before[1] == tag)
       and RULES[id](tag, ffi.string(h.value.data, h.value.len), ctx, h.number) then
      found = found or {}
      found[#found + 1] = { id, tag }
    end
  end
  return found
end

-- What the rules find only with more of the body of ctx, about which ask() was the last question:
-- { { <id>, <the engine's tag> }, … }, by id, or nil; `a` is ask()'s answer. Not 614: that this
-- could not be asked says nothing of the request. An error is a line in the log, and after
-- MAX_ERRORS of them this worker asks this no more; the other question goes on.
function _M.look_wider(ctx, a)
  last.wide = true
  if not on or ready ~= ctx or wide_errors >= MAX_ERRORS then return nil end
  ready = nil
  local ok, found = pcall(wider, ctx, a)
  if not ok then
    wide_errors = wide_errors + 1
    log("kind=waf_wide_error", wide_errors >= MAX_ERRORS and " off=1" or "", " err=", clean(found, 300))
    return nil
  end
  if found then table.sort(found, function(x, y) return x[1] < y[1] end) end
  return found
end

-- What the engine says of the uploaded files of ctx, on which rule `id` has hit at the body's byte
-- `at`: a name as it was sent (401: the one it refuses, 414: the one in the zip, else that of the
-- file the byte is in) and whether it is WordPress's own media upload. nil, false: not found, or
-- not reported.
local function upload(ctx, id, at)
  if not on or not C_upload then return nil, false end
  file = file or ffi.new("cfm_waf_upload_t")
  file.size = ffi.sizeof(file)
  tell(ctx)
  if C_upload(get_request(), inp, id, at, file) ~= 0 then return nil, false end
  return file.name.data ~= nil and ffi.string(file.name.data, file.name.len) or nil, file.leave % 2 == 1
end
local function uploaded(ctx, id, at)
  local ok, name, leave = pcall(upload, ctx, id, at or 0)
  if ok then return name, leave end
  -- the engine's other answers go on without it
  upload_errors = upload_errors + 1
  if upload_errors >= MAX_ERRORS then C_upload = nil end
  log("kind=waf_upload_error", C_upload and "" or " off=1", " err=", clean(name, 300))
  return nil, false
end

-- The extension of the file that the byte at `at` is in; "none"; nil: in no file.
function _M.upload_ext(ctx, id, at)
  local name = uploaded(ctx, id, at)
  return name and (name:lower():match("%.([%w]+)$") or "none"):sub(1, 8) or nil
end

-- What the reason of a hit of 401, 414 or 415 says behind the engine's tag, which holds no byte of
-- the request: the file's name (401, 414) or its extension (415). `h`: { tag =, o = }.
local DOTTED = { HTACCESS = true, HTPASSWD = true, ENV = true }
function _M.upload_words(ctx, id, h)
  if id == 415 then return (h.tag:gsub("_CHANCE$", "_DEEP")) .. ":" .. (_M.upload_ext(ctx, id, h.o) or "-") end
  local name = uploaded(ctx, id)
  name = name and ":" .. name:gsub("%c", "."):sub(1, 64) or ""
  local kind = h.tag:match("^UPLOAD_FNAME_([%u_]+)$")
  if not kind then return h.tag .. name:lower() end
  return "UPLOAD_FNAME:" .. (DOTTED[kind] and "." or "") .. kind:lower():gsub("_", ".") .. name
end

-- Whether the request is WordPress's own media upload, a login's cookie and a nonce with it, and every
-- file in it a photo, a film or a document (cfm-edge modules/cfm_waf/src/files.rs says which addresses,
-- and what an attacker who forges all that has of it).
function _M.wordpress_media(ctx)
  local _, leave = uploaded(ctx, 415)
  return leave
end

-- What cfm-edge's own judge would do with the hits of this request (cfm_waf_judge_v1, engine 20; its
-- NATIVE-WAF-DECIDE.md), for the check() that just ended, of the same ctx: nothing may be asked in between. line:
-- the hits on the body, as check() read them; skip: the excluded ids; flags: 1 critical_only, 2 a panel's host, 4 its web
-- disk. The counts are handed over: a login is counted once. The verdict: hits = { { id, action, ttl, reason } }, head
-- (its place there, 0: none), notes = { { id, text } }, and which counts (501, 502, 512) and whether the second look
-- it asked for, next to those check() did (`counted`, `wide`). nil, why: none.
local ACTION = { "logonly", "challenge", "challenge_v2", "challenge_click", "block" }
local OVER = { [501] = 1, [502] = 2, [512] = 4 }
local how, verdict, skips
local function skip_ids(skip) -- held by `skips` while the engine reads them
  local ids = {}
  for id in pairs(skip or NONE) do ids[#ids + 1] = id end
  skips = #ids > 0 and ffi.new("uint32_t[?]", #ids, ids) or nil
  return skips, #ids
end
function _M.judge(ctx, line, skip, flags)
  if not C_judge then return nil, "older" end
  if last.ctx ~= ctx then return nil, "not_asked" end
  last.ctx = nil
  if judge_errors >= MAX_ERRORS then return nil, "gave_up" end
  how, verdict = how or ffi.new("cfm_waf_judge_t"), verdict or ffi.new("cfm_waf_verdict_t")
  how.size, verdict.size = ffi.sizeof(how), ffi.sizeof(verdict)
  how.skip, how.skips = skip_ids(skip)
  how.flags = flags + (last.twice and 8 or 0)
  give(how.line, line)
  how.over = 0
  for id, bit in pairs(OVER) do if last.over[id] then how.over = how.over + bit end end
  tell(ctx)
  local rc = C_judge(get_request(), inp, how, verdict)
  if rc ~= 0 then
    -- one that keeps panicking is asked no more in this worker, and each hit then counts as not compared
    if rc == -4 then judge_errors = judge_errors + 1 end
    return nil, "rc=" .. tonumber(rc)
  end
  local v = { hits = {}, notes = {}, head = verdict.head, asked = verdict.asked, counted = 0 }
  for i = 0, verdict.hits - 1 do
    local h = verdict.hit[i]
    v.hits[i + 1] = { h.id, ACTION[h.action] or "?", h.ttl, ffi.string(h.reason.data, h.reason.len) }
  end
  for i = 0, verdict.notes - 1 do
    local h = verdict.note[i]
    v.notes[i + 1] = { h.id, ffi.string(h.text.data, h.text.len) }
  end
  for id, bit in pairs(OVER) do if last.over[id] ~= nil then v.counted = v.counted + bit end end
  if last.wide then v.counted = v.counted + 8 end
  return v
end

-- The verdict on this request, by cfm-edge alone (cfm_waf_decide_v1, engine 21): its rules, the counts, the second look
-- and what is done with the hits, in one call. line, skip and flags as judge() has them; after_challenge and
-- after_high_risk: "logonly" | "block", what becomes of a challenge of a client who has solved one.
-- { hits = { { reason, ttl, action, waf_rule_id } }, head = <that one of them, or nil>, cleared = { <the headline's>, <its action>, <it was
-- a challenge> }, notes = { { id, text } }, failed }. nil, why: no verdict. What had no answer is
-- told to native_silent, as ask() does.
local decide_how, decision
local count_as -- held here, for the engine reads it: a /64 is a string that nothing else holds
function _M.decide(ctx, line, skip, flags, after_challenge, after_high_risk)
  if not started then
    local ok, err = pcall(start)
    if not ok then on, unable = false, true; failed("start", err) end
  end
  if not C_decide then return nil, "older" end
  if not on then return nil, "off" end
  if judge_errors >= MAX_ERRORS then return nil, "gave_up" end
  ready, last.ctx = nil, nil
  decide_how, decision = decide_how or ffi.new("cfm_waf_decide_t"), decision or ffi.new("cfm_waf_decision_t")
  local h, o = decide_how, decision
  h.size, o.size, h.flags = ffi.sizeof(h), ffi.sizeof(o), flags
  h.skip, h.skips = skip_ids(skip)
  give(h.line, line)
  -- whom a login is counted to
  count_as = type(ctx.ip) == "string" and ctx.ip ~= "" and det.client_key(ctx.ip) or nil
  give(h.count_as, count_as)
  h.wide = math.min(tonumber(CFG.body_scan_wide) or 0, det.BODY_CUT)
  h.after_challenge = after_challenge == "block" and 5 or 1
  h.after_high_risk = after_high_risk == "logonly" and 1 or 5
  tell(ctx)
  local rc = C_decide(get_request(), inp, h, o)
  if rc ~= 0 then
    if rc == -4 then judge_errors = judge_errors + 1 end
    return nil, "rc=" .. tonumber(rc)
  end
  local v = { hits = {}, notes = {}, failed = o.failed ~= 0 }
  for i = 0, o.hits - 1 do
    local x = o.hit[i]
    v.hits[i + 1] = { reason = ffi.string(x.reason.data, x.reason.len), ttl = x.ttl, action = ACTION[x.action] or "block", waf_rule_id = x.id }
  end
  v.head = v.hits[o.head]
  if v.head then v.cleared = { v.hits[o.cleared_head], ACTION[o.cleared], o.turned ~= 0 } end
  for i = 0, o.notes - 1 do
    local x = o.note[i]
    v.notes[i + 1] = { x.id, ffi.string(x.text.data, x.text.len) }
  end
  if o.silents > 0 then
    local ids = {}
    for i = 0, o.silents - 1 do ids[i + 1] = tonumber(o.silent[i]) end
    silent("rules", "nr=" .. table.concat(ids, ","), ctx.host, ctx.uri)
  end
  for id, bit in pairs(OVER) do
    if math.floor(o.uncounted / bit) % 2 == 1 then silent("request", "count=" .. id, ctx.host, ctx.uri) end
  end
  return v
end

-- clean: cfm_waf's native_clean (client bytes for a log line); silent: its native_silent.
function _M.init(cfg, detectors, utils, native_clean, native_silent)
  CFG, det, util, clean, silent = cfg, detectors, utils, native_clean, native_silent
end

-- tests only: stand in for the FFI. ask_fn(r, in, out) and loaded_fn(set, len, id) as the
-- C functions, request_fn() the request, rate_fn as cfm_waf_rate_v1, upload_fn as
-- cfm_waf_upload_v1. Starts the worker anew.
function _M._set(ask_fn, loaded_fn, request_fn, rate_fn, upload_fn, judge_fn, decide_fn)
  ffi = require("ffi")
  C_ask, C_loaded, get_request, C_rate, C_upload, C_judge, C_decide = nil, nil, nil, rate_fn, upload_fn, judge_fn, decide_fn
  started, on, unable, errors, wide_errors, upload_errors, judge_errors = false, false, false, 0, 0, 0, 0
  if ask_fn then
    C_ask, C_loaded, get_request = ask_fn, loaded_fn, request_fn or function() return nil end
    pcall(ffi.cdef, CDEF)
  end
end

return _M
