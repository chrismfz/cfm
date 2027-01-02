-- cfm_waf_native_request: cfm-edge's WAF engine asked for its verdict on a request and what
-- cfm.lua holds of its body, in one call (cfm_waf_decide_v1, engine 22; cfm-edge's
-- NATIVE-WAF-DECIDE.md). It asks every rule of configs/cfm-waf.rules, counts the logins, looks at
-- more of a body where the verdict needs it, and says every hit that counts, the headline, and what
-- both are for a client who has solved a challenge. No WAF rule and no part of the verdict is
-- decided in Lua (edge-native/0008, 0010 to 0014 and 0021).
--
-- Told once per worker: what the node sets for itself (cfm_waf_config.lua). A worker says once
-- which rules it does not have:
--   [cfm_waf] kind=waf_request_native rules=<how many it runs> not_run=<ids, or ->
--
-- No verdict (no engine, or one from before 21; a call that it does not know): the request passes
-- uninspected, which cfm_waf.lua counts and edge_health's `waf-native-rules` reports. What a request
-- brings about itself is a verdict: rule 614's. So nothing here stops asking after some errors: a
-- sender who found one could switch the WAF off with it.

local _M = {}

local util = require("cfm_waf_util")
local MODES = require("cfm_waf_modes")

-- cfm-edge modules/ngx_cfm/src/waf_request.rs, waf_judge.rs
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
typedef struct { uint32_t id, action, ttl, was; cfm_waf_str_t reason; } cfm_waf_ruling_t;
typedef struct { uint32_t id, reserved; cfm_waf_str_t text; } cfm_waf_note_t;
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
int cfm_waf_node_v1(const char *name, size_t name_len, const char *value, size_t value_len);
]]
function _M.cdef(f) pcall(f.cdef, CDEF) end -- a second cdef throws

local ACTION = { "logonly", "challenge", "challenge_v2", "challenge_click", "block" }
-- `was`: the site sets what the rule does, and this is what it would have done. 0 (also of an engine before 24): it does not.
local WAS = { "none", "logonly", "challenge", "challenge_v2", "challenge_click", "block" }
local COUNTS = { [501] = 1, [502] = 2, [512] = 4 } -- in `uncounted`

local pushes -- cfm-edge's count of what the daemon was told (push_ffi); nil: not looked for yet
local C_hold, C_said -- the comparison of step 5.5; nil: an older cfm-edge
local CFG, own, silent -- cfm_waf.lua's settings, those of the node's own that are the engine's, its native_silent
local started, on, why = false, false, "start"
local of_any_method = false -- the engine keeps a DELETE's or a GET's body from every rule but 448 (engine 23)
local USUAL = { post = true, put = true, patch = true }
local ffi, C_decide, get_request
local C -- tests: the engine's functions by name
local inp, how, out
-- held here while the engine reads them
local skips, count_as
local addr, client_key -- cfm_tables': a trusted proxy's address, whom a login is counted to

local function log(level, ...)
  if ngx and ngx.log then ngx.log(level or ngx.WARN, "[cfm_waf] ", ...) end
end

-- An older cfm-edge has no such symbol: indexing ffi.C throws.
local function symbol(name)
  local ok, f = pcall(function() return (C or ffi.C)[name] end)
  return ok and f or nil
end

-- A setting's value as the engine reads it. false is the mode "disabled", as it always was here; a
-- number is a whole one, and a window within the engine's day; of a list, what is no text is left out.
local function as_text(name, value)
  if value == false then return "disabled" end
  if type(value) == "table" then
    local l = {}
    for _, v in ipairs(value) do if type(v) == "string" then l[#l + 1] = v end end
    return table.concat(l, ",")
  end
  local n = not name:find("^%d+$") and tonumber(value)
  if n and n == n then
    local window = name:find("_window_sec$") ~= nil
    return ("%.0f"):format(math.floor(math.max(window and 1 or 0, math.min(n, window and 86400 or 4294967295))))
  end
  return tostring(value)
end

-- What the node sets for itself, name by name; a rule by its number. One that the engine does not
-- know stays without effect, is said, and is no longer `own`.
local function tell_own(set)
  local refused = {}
  for name, value in pairs(own or {}) do
    local text = as_text(name, value)
    if not (set and set(name, #name, text, #text) == 1) then
      refused[#refused + 1] = name .. "=" .. text
      own[name] = nil
    elseif value == false then
      own[name] = text
    end
  end
  if refused[1] then
    table.sort(refused)
    log(ngx.ERR, "cfm_waf_config.lua: NOT applied, ", set and "nothing that the engine knows" or "this cfm-edge takes no settings", ": ",
      (table.concat(refused, " "):sub(1, 500):gsub("[^\32-\126]", "?")))
  end
end

local function start()
  started = true
  local ok, base
  ok, ffi = pcall(require, "ffi")
  if not ok then why = "no ffi"; return end
  ok, base = pcall(require, "resty.core.base")
  if not ok or type(base) ~= "table" or not base.get_request then why = "no resty.core"; return end
  get_request = base.get_request
  _M.cdef(ffi)
  pcall(ffi.cdef, "int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);")
  C_decide = symbol("cfm_waf_decide_v1")
  local loaded = symbol("cfm_waf_loaded_v1")
  if not (C_decide and loaded) then why = "older"; return end
  pcall(ffi.cdef, "int cfm_waf_v1(void);")
  local version = symbol("cfm_waf_v1")
  of_any_method = version ~= nil and tonumber(version()) >= 23
  local n, not_run = 0, {}
  for id in pairs(MODES) do
    -- without a set: whichever this worker has. 2: its mode is disabled in the rules file
    local has = loaded(nil, 0, id)
    if has == 1 then n = n + 1 elseif has ~= 2 then not_run[#not_run + 1] = id end
  end
  table.sort(not_run)
  log(nil, "kind=waf_request_native rules=", n, " not_run=", not_run[1] and table.concat(not_run, ",") or "-")
  inp, how, out = ffi.new("cfm_waf_request_t"), ffi.new("cfm_waf_decide_t"), ffi.new("cfm_waf_decision_t")
  inp.size, how.size, out.size = ffi.sizeof(inp), ffi.sizeof(how), ffi.sizeof(out)
  local ok_t, tables = pcall(require, "cfm_tables")
  tables = ok_t and type(tables) == "table" and tables or {}
  addr, client_key = tables.addr, tables.count_key
  on = true
  -- last, and caught: no setting of a node may leave a worker without the WAF
  local told, err = pcall(tell_own, symbol("cfm_waf_node_v1"))
  if not told then log(ngx.ERR, "cfm_waf_config.lua: NOT applied: ", (tostring(err):gsub("[^\32-\126]", "?"))) end
  -- from here on this worker's cfm-edge may ask about a request without a body itself (its NATIVE-FLOW.md, step 5.4 b)
  pcall(ffi.cdef, "void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget);")
  local tell_all = symbol("cfm_waf_told_v1")
  if told and tell_all then
    -- (the budget of a request that names no type of body: the engine reads the query by it too)
    pcall(tell_all, CFG.enabled == true and 1 or 0, (util.header_lines()), math.min(util.body_budget({}), 1e9))
  end
  -- and about one with a body (step 5.6): how far it reads one of each type, and how far the second look goes
  pcall(ffi.cdef, "void cfm_waf_budgets_v1(const uint32_t *of, size_t n);")
  local tell_budgets = symbol("cfm_waf_budgets_v1")
  if told and tell_budgets then
    local of = {}
    for i, t in ipairs({ "", "application/x-www-form-urlencoded", "application/json", "application/xml", "multipart/form-data" }) do
      of[i] = math.min(util.body_budget({ ["content-type"] = t }), 1e9)
    end
    of[6] = math.max(0, math.min(tonumber(CFG.body_scan_wide) or 0, util.BODY_CUT))
    pcall(tell_budgets, ffi.new("uint32_t[6]", of), 6)
  end
  -- and, for the panel ports, what becomes of a request with more header lines than are read: 0 nothing, 1 it is logged, 2 refused
  pcall(ffi.cdef, "void cfm_waf_headers_v1(int how);")
  local tell_headers = symbol("cfm_waf_headers_v1")
  if told and tell_headers then
    pcall(tell_headers, not select(2, util.header_lines()) and 0 or CFG.max_header_lines_mode == "block" and 2 or 1)
  end
  -- and do what follows from a hit (step 5.5): how often it may tell the daemon of one client, and whether rule 530 sends a crawler on. A window that
  -- is no whole number of seconds within a day it is not told, and then hits stay here
  pcall(ffi.cdef, [[
    void cfm_hit_told_v1(uint32_t push_secs, int redirect);
    int cfm_hit_hold_v1(void *r);
    void cfm_hit_said_v1(void *r, int what, const char *text, size_t len, const char *key, size_t key_len, uint32_t secs);
  ]])
  C_hold, C_said = symbol("cfm_hit_hold_v1"), symbol("cfm_hit_said_v1")
  local tell_hits = symbol("cfm_hit_told_v1")
  if told and tell_hits and _M.whole_secs(CFG.push_cooldown_sec) then
    pcall(tell_hits, CFG.push_cooldown_sec, CFG.wc_cart_crawl_redirect == false and 0 or 1)
  end
end

-- A string the caller does not have is NULL: the engine's rules on it match nothing.
local function give(to, s)
  if type(s) == "string" then
    to.data, to.len = s, #s
  else
    to.data, to.len = nil, 0
  end
end

-- An engine before 23 would let every rule act on the body of a DELETE or a GET, which no rule ever had: it is not
-- told of one. The packages ask for 23, but an edge that was not restarted since may still be running.
local function untold(ctx)
  return not of_any_method and not USUAL[util.lower(ctx.method or "")]
end

-- What we have of this request, into the engine's struct.
local function tell(ctx)
  local no_body = untold(ctx)
  inp.max_headers = util.header_lines()
  give(inp.method, ctx.method or "GET")
  give(inp.uri, ctx.uri or "")
  give(inp.raw_uri, ctx.raw_uri)
  give(inp.query, ctx.args or "")
  give(inp.host, ctx.host)
  give(inp.cookie, ctx.cookie or "")
  give(inp.body, not no_body and ctx.body or "")
  inp.body_budget = math.min(util.body_budget(ctx.headers or {}), 1e9)
  -- 2: it was not read; 4: nobody said its length and it was not read
  inp.body_flags = (ctx.body_unread == true and 2 or 0) + (ctx.no_body_length == true and 4 or 0)
  inp.body_read = util.BODY_CUT
  give(inp.client, ctx.ip)
  give(inp.peer, ctx.peer)
  give(inp.facts, not no_body and ctx.body_facts_line or nil)
  -- without the ranges of the trusted proxies nobody is one
  inp.client_flags = addr and select(2, addr(ctx.ip)) == true and 1 or 0
end

-- What the engine is told of the request's host: 2 a panel's proxy subdomain, 4 its web disk. The names
-- are few, and most requests are for none.
local function host_flags(host)
  local first = type(host) == "string" and host:match("^(%a+)%.")
  if not first then return 0 end
  local ph, name = require("cfm_panel_hosts"), first:lower()
  local known = false
  for _, p in ipairs(ph.PREFIXES) do known = known or p == name end
  if not known then return 0 end
  -- A cPanel Web Disk host (webdisk.<domain>, Apache to cpdavd). The Host is the client's, so it counts
  -- only under cfm.lua Step 0d's gates: a registrable-domain name (asked about the same name under
  -- `cpanel.`) and Apache's settings, which route every webdisk.* Host to cpdavd. Elsewhere a spoofed
  -- `Host: webdisk.x` would reach a docroot.
  local disk = name == "webdisk" and ph.is_proxy_panel_host("cpanel." .. host:lower():sub(9)) and ph.proxy_hosts_reach_panel()
  return (ph.is_proxy_panel_host(host) and 2 or 0) + (disk and 4 or 0)
end

-- as cfm_waf_excluded.lua has them: a rule's number, and above its 16 bits what it does on this site
local function skip_ids(skip)
  local ids = {}
  for id in pairs(skip or {}) do ids[#ids + 1] = id end
  skips = #ids > 0 and ffi.new("uint32_t[?]", #ids, ids) or nil
  return skips, #ids
end

-- The verdict on a request; ctx: cfm_waf.check's. line: the hits on its body, as $cfm_waf_hits or
-- cfm_waf_body_v1 has them; nil: none. { hits = { { reason, ttl, action, waf_rule_id, was } }, in the order they
-- were found; head = <that one of them, or nil>; cleared = { <the headline's>, <its action>, <it was a
-- challenge> }; notes = { { id, text } }, what is to be logged of a rule; failed: the judge fell over, and this is
-- the strongest action of what hit }. nil, why: none, and why.
function _M.decide(ctx, line)
  if not started then start() end
  if not on then return nil, why end
  if untold(ctx) then line = nil end
  -- (what comes to a panel's own port is the panel's, whatever name it is asked by)
  how.flags = (ctx.panel_port and 0 or host_flags(ctx.host)) + (ctx.critical_only == true and 1 or 0)
  how.skip, how.skips = skip_ids(ctx.skip_rule_ids)
  give(how.line, line)
  count_as = type(ctx.ip) == "string" and ctx.ip ~= "" and (client_key and client_key(ctx.ip) or ctx.ip) or nil
  give(how.count_as, count_as)
  how.wide = math.max(0, math.min(tonumber(CFG.body_scan_wide) or 0, util.BODY_CUT))
  how.after_challenge = ctx.after_challenge == "block" and 5 or 1
  how.after_high_risk = ctx.after_high_risk == "logonly" and 1 or 5
  tell(ctx)
  local rc = C_decide(get_request(), inp, how, out)
  if rc == -5 and line then
    -- a line of another rules file: that is no reason to ask nothing of the request itself
    silent("body", "line", ctx.host, ctx.uri)
    give(how.line, nil)
    rc = C_decide(get_request(), inp, how, out)
  end
  if rc ~= 0 then return nil, "rc=" .. tonumber(rc) end
  -- the engine's memory, good until the next call
  local o, str = out, ffi.string
  local v = { hits = {}, notes = {}, failed = o.failed ~= 0 }
  for i = 0, o.hits - 1 do
    local x = o.hit[i]
    v.hits[i + 1] = { reason = str(x.reason.data, x.reason.len), ttl = x.ttl, action = ACTION[x.action] or "block", waf_rule_id = x.id, was = WAS[x.was] }
  end
  v.head = v.hits[o.head]
  if v.head then v.cleared = { v.hits[o.cleared_head], ACTION[o.cleared], o.turned ~= 0 } end
  for i = 0, o.notes - 1 do
    local x = o.note[i]
    v.notes[i + 1] = { x.id, str(x.text.data, x.text.len) }
  end
  if o.silents > 0 then
    local ids = {}
    for i = 0, o.silents - 1 do ids[i + 1] = tonumber(o.silent[i]) end
    silent("rules", "nr=" .. table.concat(ids, ","), ctx.host, ctx.uri)
  end
  for id, bit in pairs(COUNTS) do
    if math.floor(o.uncounted / bit) % 2 == 1 then silent("request", "count=" .. id, ctx.host, ctx.uri) end
  end
  return v
end

function _M.whole_secs(n) return type(n) == "number" and n >= 1 and n <= 86400 and n % 1 == 0 end

-- Looked for apart from start(): an unblock (cfm_purge.lua) or the stats may be a worker's first request.
local function push_ffi()
  if pushes then return pushes end
  pushes = {}
  local ok, f = pcall(require, "ffi")
  if not ok then return pushes end
  pcall(f.cdef, [[
    int cfm_waf_push_v1(const char *key, size_t len, const char *ip, size_t ip_len, uint32_t secs);
    int cfm_waf_push_forget_v1(const char *ip, size_t len);
    int cfm_waf_pushed_v1(void);
    int cfm_waf_spare_v1(const char *client, size_t len, uint32_t secs);
  ]])
  for name, sym in pairs({ push = "cfm_waf_push_v1", forget = "cfm_waf_push_forget_v1", count = "cfm_waf_pushed_v1", spare = "cfm_waf_spare_v1" }) do
    local there, fn = pcall(function() return (C or f.C)[sym] end)
    pushes[name] = there and fn or nil
  end
  return pushes
end

-- Is this the first time in `secs` that the daemon is told of `key`, a hit of `ip`? One count for this Lua and for cfm-edge's own requests. nil: cfm-edge
-- has none (an older one), or cannot say.
function _M.push_first(key, ip, secs)
  local push = push_ffi().push
  if not push or not _M.whole_secs(secs) then return nil end
  local n = tonumber(push(key, #key, ip, #ip, secs))
  if n < 0 then return nil end
  return n == 1
end

-- May this login pass, which came back from the challenge that it met? One of a client does in `secs`; one count for this Lua and for cfm-edge's own
-- requests (NATIVE-FLOW.md, step 5.6). nil as above.
function _M.spare(client, secs)
  local spare = push_ffi().spare
  if not spare or not _M.whole_secs(secs) then return nil end
  local n = tonumber(spare(client, #client, secs))
  if n < 0 then return nil end
  return n == 1
end

-- An unblock: whatever the daemon was told of this client counts no more, and its next hit is told. Returns whether it had been told of it lately (of an IPv6 address:
-- of its /64); nil: cfm-edge has no such count.
function _M.push_forget(ip)
  local forget = push_ffi().forget
  local n = forget and tonumber(forget(ip, #ip)) or -1
  if n < 0 then return nil end
  return n == 1
end

-- Of how many clients the daemon was told lately; nil as above.
function _M.pushed()
  local count = push_ffi().count
  local n = count and tonumber(count()) or -1
  return n >= 0 and n or nil
end

-- Right after the verdict on this request: does cfm-edge hold what follows against what it would do itself (NATIVE-FLOW.md, step 5.5)? Then it
-- is told all of it, in order: said(1, <what the daemon was told, or nil: it had heard of this client>, <key>, <seconds>), said(2, <what it was told of the refusal>),
-- said(3, <where a crawler was sent>).
function _M.hold() return C_hold ~= nil and C_said ~= nil and C_hold(get_request()) == 1 end
function _M.said(what, text, key, secs)
  text, key = text or "", key or ""
  C_said(get_request(), what, text, #text, key, #key, secs or 0)
end

-- cfm_waf.lua's, at a worker's first request, whatever becomes of that: cfm-edge itself waits for it.
function _M.begin() if not started then start() end end

-- cfg: cfm_waf.lua's settings; own_settings: { [<name, or a rule's number as text>] = value }, those that the
-- node sets for itself and the engine acts on; native_silent: cfm_waf.lua's.
function _M.init(cfg, own_settings, native_silent)
  CFG, own, silent = cfg, own_settings, native_silent
end

-- tests only: starts the worker anew; functions: in place of the engine's, by name.
function _M._restart(functions) started, on, why, of_any_method, C = false, false, "start", false, functions; pushes, C_hold, C_said = nil end

return _M
