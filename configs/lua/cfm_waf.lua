-- /var/lib/cfm/lua/cfm_waf.lua (CFM-managed canonical location)
--
-- The WAF as cfm.lua and cfm_panel.lua ask it: check(ctx) has cfm-edge's verdict on a request
-- (cfm_waf_native_request.lua), and the rest is what is done around one: a node's own settings, the
-- lines in the log, which hits are pushed to the daemon, what a test address is told.
--
-- What a rule matches, its mode, whether its ban is held, its place and its reason stand once, in
-- configs/cfm-waf.rules; how the hits of a request become a verdict is cfm-edge's judge
-- (modules/cfm_waf/src/judge.rs, its NATIVE-WAF-DECIDE.md). The Lua that did it until 2026-12-30 is in
-- edge-native/0021-waf-verdict. Docs: docs/waf.md.

local _M = {}

local util = require("cfm_waf_util")
local native_req = require("cfm_waf_native_request")
local shd = require("cfm_shdict")
-- By rule id: its name, its family, its mode (generated from configs/cfm-waf.rules).
local MODES = require("cfm_waf_modes")

-- ─────────────────────────────────────────────────────────────────────────────
-- SETTINGS
-- ─────────────────────────────────────────────────────────────────────────────
-- What the Lua itself acts on. A node may set these, and the engine's (ENGINE_SETTINGS), in
-- /etc/cfm/cfm_waf_config.lua (docs/waf.md "A node's own settings").
local CFG = {
  enabled = true,

  -- Rule 530's crawler redirect (cart_crawl_redirect below): false turns it off.
  wc_cart_crawl_redirect = true,

  -- 501's window, for cfm.lua's cap on a cleared client's logins. The engine's too.
  auth_window_sec = 20,

  push_cooldown_sec = 60,

  -- Header lines the WAF reads (cfm_waf_util.waf_request_headers; a value
  -- below 100 counts as 100, the edge's own floor). A request with MORE lines
  -- is, per max_header_lines_mode: "logonly" (default, burn-in) — logged
  -- (`[cfm] header_lines=over_max`), passed, its first max_header_lines lines
  -- inspected; "block" — refused (431 on the web edge, a WAF_HEADER_LINES
  -- block-tier hit on the panel ports, enforced when the panel WAF enforces).
  -- max_header_lines = 0: read 1000 lines, never log or refuse. No client
  -- sends anywhere near 1000.
  max_header_lines      = 1000,
  max_header_lines_mode = "logonly",

  -- Body scan budget, keyed by request Content-Type. How much of a body the rules on the
  -- query and the body read (sqli, php wrappers, ssrf, js proto, log4shell, superglobal, c2,
  -- php object injection …, some CVEs) is the
  -- entry that matches the request's Content-Type, so a single huge body cannot starve the
  -- worker: work scales with the budget, not the request size.
  --
  -- INVARIANT (audit F08): cfm.lua's `waf_body_max_len` — the cap on how many
  -- body bytes are read and handed to the WAF — must be >= the LARGEST value
  -- here, or that reader truncates the body before these budgets ever apply.
  -- If you raise any entry above 32768, raise waf_body_max_len to match.
  -- scripts/tests/cfm_waf_body_budget_test.lua asserts the relationship.
  body_scan_budget = {
    urlencoded = 8192,
    json       = 32768,
    multipart  = 16384,
    xml        = 16384,
    other      = 2048,
  },

  -- How much of a longer body is asked about once more, for the log only (0: not at all; never more
  -- than cfm.lua holds, 32 KB). What only that finds is a logonly hit of 427 or 428, WIDE, with the
  -- rules' ids. When the fleet's hits say that no visitor is among them, body_scan_budget
  -- goes up instead.
  body_scan_wide    = 32768,

  -- body_scan_budget where the table above is missing. How far the engine reads of a path or a
  -- query is its own (configs/cfm-waf.rules).
  max_scan_len      = 2048,
}

-- And what the engine acts on, whose defaults are its own (cfm-edge modules/cfm_waf/src/judge.rs `Node`);
-- a rule's mode, `rule_<name>`, next to them.
local ENGINE_SETTINGS = {
  default_ttl_sec = true, block_ttl_sec = true, auth_ttl_sec = true,
  auth_wp_login_head_ttl_sec = true, auth_wp_login_noua_ttl_sec = true,
  auth_xmlrpc_multicall_ttl_sec = true, auth_xmlrpc_pingback_ttl_sec = true, xmlrpc_post_ttl_sec = true,
  bad_ua_min_score = true, auth_burst_direct_mode = true, php_file_body_multipart_mode = true,
  auth_window_sec = true, auth_burst_threshold = true,
  auth_wp_login_head_window_sec = true, auth_wp_login_head_threshold = true,
  xmlrpc_post_window_sec = true, xmlrpc_post_threshold = true,
  xmlrpc_jetpack_nets = true,
}

local RULE_IDS = {}
for id, r in pairs(MODES) do RULE_IDS[r.name] = id end

local function err_log(...)
  if ngx and ngx.log then ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua", ...) end
end

-- Optional operator overrides. The operator edits /etc/cfm/cfm_waf_config.lua;
-- the daemon copies it to /var/lib/cfm/lua/cfm_waf_config.lua (root:cfm 0640,
-- internal/wafconfig), because the worker cannot read root-only /etc/cfm.
-- Loaded once per worker: an edit applies at the next edge reload. A file that
-- is present but fails to load (syntax error) or returns no table used to be
-- skipped silently, leaving the operator believing a rule was overridden.
-- own: what it sets for the engine, { [<name, or a rule's number as text>] = value }.
local own = {}
do
  local ok, usercfg = pcall(require, "cfm_waf_config")
  if ok and type(usercfg) == "table" then
    for k, v in pairs(usercfg) do
      local id = RULE_IDS[k]
      if id then own[tostring(id)] = v elseif ENGINE_SETTINGS[k] then own[k] = v end
      if CFG[k] ~= nil then
        CFG[k] = v
      elseif not id and not ENGINE_SETTINGS[k] then
        err_log(": ", tostring(k):sub(1, 64):gsub("[^%w_]", "?"), " ignored: no such setting or rule")
      end
    end
  else
    local why
    if not ok then
      local msg = tostring(usercfg)
      if not msg:find("module 'cfm_waf_config' not found", 1, true) then
        why = msg
      end
    elseif usercfg == true then
      -- require() yields true for a chunk that returns nothing.
      why = "returned nothing (expected `return { rule_<name> = \"<mode>\" }`)"
    else
      why = "returned a " .. type(usercfg) .. ", not a table"
    end
    if why then err_log(" ignored, WAF overrides NOT applied: ", why) end
  end
end

util.init(CFG)

-- ─────────────────────────────────────────────────────────────────────────────
-- THE ENGINE
-- ─────────────────────────────────────────────────────────────────────────────

-- log_evidence: one edge error-log line (WARN) carrying the value a rule
-- matched, for a rule whose cfm.waf.log record alone cannot tell an attack
-- from a legitimate client (the request body is logged nowhere). Read it with
-- the node MCP's edge_error_tail (grep "[cfm_waf] evidence"). host and value
-- are client data: cut to EVIDENCE_MAX bytes, every byte outside printable
-- ASCII, a quote or a backslash replaced, and quoted, so a line can neither
-- be split nor carry a terminal escape or a fake key=. One line per rule and
-- IP per EVIDENCE_EVERY seconds per worker (a client can repeat the request
-- at will; keyed per rule, so one rule's line never hides another's). Which hit
-- has one, and what it says, is the engine's.
local EVIDENCE_MAX, EVIDENCE_EVERY, EVIDENCE_IPS = 200, 60, 1000
local evidence_last, evidence_n = {}, 0
local function evidence_text(v)
  v = tostring(v or ""):sub(1, EVIDENCE_MAX)
  return (v:gsub('[^\32-\126]', "?"):gsub('["\\]', "?"))
end
local function log_evidence(rule_id, host, ip, value)
  if type(value) ~= "string" or not (ngx and ngx.log and ngx.WARN) then return end
  local now = ngx.now and ngx.now() or 0
  local key = tostring(rule_id) .. "|" .. tostring(ip)
  local last = evidence_last[key]
  if last and now - last < EVIDENCE_EVERY then return end
  if not last then
    evidence_n = evidence_n + 1
    if evidence_n > EVIDENCE_IPS then evidence_last, evidence_n = {}, 1 end
  end
  evidence_last[key] = now
  ngx.log(ngx.WARN, "[cfm_waf] evidence rule=", tostring(rule_id), ' host="', evidence_text(host),
    '" ip=', evidence_text(ip), ' value="', evidence_text(value), '"')
end

function _M.enabled()
  native_req.begin()
  return CFG.enabled == true
end

-- Client bytes for a log line.
local function native_clean(v, max)
  v = tostring(v or "-")
  if #v > max then v = v:sub(1, max) end
  return (v:gsub("[%z\1-\32\92\127-\255]", function(c) return string.format("\\x%02X", c:byte()) end))
end

-- What the engine had no answer for, for a reason of ours, by kind and hour: /__ssl_debug's `waf_silent`, which
-- edge_health's waf-native-rules reads (its wafSilentKinds says what each is). The first of a kind in a minute
-- is a line in the log.
--   verdict: a request without a verdict: it passed uninspected
--   judge:   the engine's judge fell over; the request had the strongest action of what hit it
--   rules, request, body: rules that it did not report; a login that it could not count; a body
--            it said nothing of
local SILENT = { "verdict", "judge", "rules", "request", "body" }
local function silent_key(what, hour) return "wafsilent|" .. what .. "|" .. hour end
local function native_silent(what, why, host, uri)
  local d = ngx and ngx.shared and ngx.shared.cfm_metrics
  if not d then return end
  shd.incr(d, silent_key(what, math.floor(ngx.now() / 3600)), 1, 7200)
  if d:add("wafsilent_log|" .. what, 1, 60) then
    ngx.log(ngx.WARN, "[cfm_waf] kind=waf_no_answer what=", what, " why=", native_clean(why, 200),
      " host=", native_clean(host, 128), " uri=", native_clean(uri, 256),
      " request_id=", native_clean(ngx.var and ngx.var.request_id, 64))
  end
end

native_req.init(CFG, own, native_silent)

-- `loaded(set, len, id)`, `version()`: which rules a worker runs, and its engine. nil: a cfm-edge without one.
local native = { tried = false, loaded = nil, version = nil }
local function native_ffi()
  if native.tried then return native.loaded end
  native.tried = true
  local ok_ffi, ffi = pcall(require, "ffi")
  if not ok_ffi then return nil end
  -- pcall: a second cdef of the same type in this VM throws
  pcall(ffi.cdef, [[
    int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);
    int cfm_waf_v1(void);
  ]])
  -- an older cfm-edge has no such symbol: indexing ffi.C throws
  local ok_sym, fn = pcall(function() return ffi.C.cfm_waf_loaded_v1 end)
  if ok_sym and fn then native.loaded = fn end
  local ok_v, v = pcall(function() return ffi.C.cfm_waf_v1 end)
  if ok_v and v then native.version = v end
  return native.loaded
end

-- A POST that cfm.lua kept while its visitor solved a challenge, and puts back
-- (ngx.req.set_body_data): it never passed nginx's body filter, so $cfm_waf_hits and
-- $cfm_body_facts say nothing of it, or speak of the body of the GET that carried it. The
-- engine reads it here in one call (cfm-edge engine 16, cfm_waf_body_v1). cfm.lua calls this once the request has the
-- POST's method and Content-Type, with all of its body, and before check(). Returns its
-- $cfm_body_facts line; its $cfm_waf_hits line is body_line's, for check(). nil: not reported (an older
-- cfm-edge, cfm_body off, a call that failed).
local replay = { tried = false }
function _M.native_replay(body)
  if not (ngx and ngx.ctx) then return nil end
  ngx.ctx.cfm_waf_replay = nil
  if not replay.tried then
    replay.tried = true
    local ok_f, ffi = pcall(require, "ffi")
    local ok_b, base = pcall(require, "resty.core.base")
    if ok_f and ok_b and type(base) == "table" and base.get_request then
      native_req.cdef(ffi) -- cfm_waf_str_t
      pcall(ffi.cdef, [[
        typedef struct { uint32_t size; cfm_waf_str_t hits, facts; } cfm_waf_lines_t;
        int cfm_waf_body_v1(void *r, const unsigned char *body, size_t len, cfm_waf_lines_t *out);
      ]])
      local ok, fn = pcall(function() return ffi.C.cfm_waf_body_v1 end)
      if ok and fn then
        replay.ffi, replay.fn, replay.request = ffi, fn, base.get_request
        replay.out = ffi.new("cfm_waf_lines_t")
        replay.out.size = ffi.sizeof(replay.out)
      end
    end
  end
  if not replay.fn or type(body) ~= "string" then return nil end
  local out, str = replay.out, replay.ffi.string
  local ok, rc = pcall(replay.fn, replay.request(), body, #body, out)
  if not ok or rc ~= 0 then return nil end
  if out.hits.data ~= nil then ngx.ctx.cfm_waf_replay = str(out.hits.data, out.hits.len) end
  if out.facts.data ~= nil then return str(out.facts.data, out.facts.len) end
  return nil
end
_M._replay = replay -- for tests

-- The line of the engine's hits on this request's body: $cfm_waf_hits, or a replayed POST's own. nil, why: none.
local function body_line()
  local line
  if ngx.ctx and ngx.ctx.cfm_resumed_post then
    line = ngx.ctx.cfm_waf_replay
    if line == nil then return nil, "resumed" end
  else
    local ok, v = pcall(function() return ngx.var.cfm_waf_hits end)
    line = ok and v or nil
  end
  if type(line) ~= "string" or line == "" then return nil, "no_line" end
  -- done=0: the body was not read to its end
  if not line:find("^v=1 set=%x+ done=1") then return nil, "not_done" end
  return line
end

-- What this worker runs, for edge_health's waf-native-rules (the edge's
-- /__ssl_debug?waf_set=<12 hex>&waf_ids=<id>,…, loopback only): the engine's
-- version and which of `ids` this worker's own set loaded, when that set is
-- `set` (the rules file's sha256, first 12 hex). The worker is asked, not the
-- log: a log line says what a load printed, not what serves now. nil without
-- a well-formed question, so the DNAT health probe's answer is unchanged.
function _M.native_state(set, ids)
  if type(set) ~= "string" or not set:match("^%x%x%x%x%x%x%x%x%x%x%x%x$") then return nil end
  if type(ids) ~= "string" or #ids > 4096 or not ids:match("^[%d,]+$") then return nil end
  local loaded = native_ffi()
  if not loaded or not native.version then return "waf=none" end
  local have, other = {}, 0
  for id in ids:gmatch("%d+") do
    -- 2 (cfm-edge's engine 16): it has the rule, whose mode is disabled
    if #id <= 9 and loaded(set, #set, tonumber(id)) ~= 0 then
      have[#have + 1] = id
    elseif #id <= 9 and loaded(nil, 0, tonumber(id)) ~= 0 then
      other = other + 1 -- of another version of the file, which decides until the reload
    end
  end
  -- of this hour and the last one
  local d, silent = ngx.shared and ngx.shared.cfm_metrics, ""
  if d then
    local now, l = math.floor(ngx.now() / 3600), {}
    for _, what in ipairs(SILENT) do
      local n = (d:get(silent_key(what, now)) or 0) + (d:get(silent_key(what, now - 1)) or 0)
      if n > 0 then l[#l + 1] = what .. ":" .. n end
    end
    silent = "\nwaf_silent=" .. (l[1] and table.concat(l, ",") or "-")
  end
  return "waf=ok\nwaf_engine=" .. tonumber(native.version()) .. "\nwaf_loaded=" .. table.concat(have, ",") .. "\nwaf_other=" .. other .. silent
end

-- tests only: the two calls of native_state.
function _M._native_set_loaded(fn, version)
  native.tried, native.loaded, native.version = true, fn, version
end

-- ─────────────────────────────────────────────────────────────────────────────
-- THE VERDICT
-- ─────────────────────────────────────────────────────────────────────────────

-- ctx: uri, args, method, raw_uri, host, ip, peer, cookie, headers, body (as much as cfm.lua holds),
-- body_unread, no_body_length, body_facts_line; skip_rule_ids: the vhost's excludes and modes, as cfm_waf_excluded.lua has them;
-- critical_only: the site's owner switched its WAF off, and only the kept families count (cfm_waf_excluded.lua);
-- after_challenge, after_high_risk: what becomes of a challenge of a client who has solved one.
--
-- Returns hit, reason, ttl, action, hits, rule_id, cleared: the headline, every hit that counts in the order they were
-- found ({ reason, ttl, action, waf_rule_id }), and what the verdict is for a client who has solved a challenge
-- ({ <its headline, a hit>, <the action>, <it was a challenge> }). false: nothing hit. nil: no verdict, the
-- request was not inspected.
function _M.check(ctx)
  -- the node's own (cfm.lua is through with them before it asks, but it is not the only caller)
  if type(ctx) ~= "table" or ctx.self_origin or not CFG.enabled then return false end
  local line, no_line
  if (ctx.body or "") ~= "" then line, no_line = body_line() end
  local v, why = native_req.decide(ctx, line)
  if not v then
    native_silent("verdict", why, ctx.host, ctx.uri)
    return nil
  end
  if v.failed then native_silent("judge", "panicked", ctx.host, ctx.uri) end
  if no_line and util.lower(ctx.method or "") == "post" and native_ffi() and native.loaded(nil, 0, 416) ~= 0 then
    native_silent("body", no_line, ctx.host, ctx.uri or "")
  end
  for _, e in ipairs(v.notes) do log_evidence(e[1], ctx.host, ctx.ip or "", e[2]) end
  local h = v.head
  if not h then return false end
  return true, h.reason, h.ttl, h.action, v.hits, h.waf_rule_id, v.cleared
end

-- Reason families whose first ":"-tag stays in the should_push cooldown key —
-- see the comment inside should_push. Add a family here ONLY if its tag set is
-- fixed and small and the family has no block tier.
local PUSH_KEY_KEEPS_TAG = {
  WAF_FETCH_METADATA = true,
  -- Rule 530's tag is the client class (CRAWLER / NO_REFERER / XSITE), the
  -- split its burn-in is read by. Three tags; only NO_REFERER outside an
  -- in-app browser is challenged (2026-12-15), the rest logonly. Rule 531
  -- (the wishlist link) carries the same three.
  WAF_CART_CRAWL = true,
  WAF_WISHLIST_CRAWL = true,
  -- Rule 447's tag is the folder, nine of them, and its burn-in is read by folder: a sweep of one
  -- client goes through them all. Logonly.
  WAF_PHP_DIR = true,
  -- Rules 105 and 448, both logonly: five tags (what the path is, and where it stood), and the request's method, seven.
  WAF_TRAVERSAL_FIELD = true,
  WAF_BODY_METHOD = true,
  -- Rules 340 and 341, logonly: three and four tags.
  WAF_OBJECT_FIELD = true,
  WAF_SQLI_SUBQUERY = true,
  -- Rules 449, 450 and 451, logonly: eleven tags (what the cookie holds, and how), seven (what the file is) and three.
  WAF_COOKIE_COMMAND = true,
  WAF_UPLOAD_PROGRAM = true,
  WAF_SCRIPT_FIELD = true,
  -- Rules 452 and 453, logonly: seven tags (whose role, and how it was sent) and three.
  WAF_GUEST_ROLE = true,
  WAF_GUEST_OPTION = true,
  -- Rule 454, logonly: three tags (UNION, WORDS, BLIND).
  WAF_SQLI_FIELD = true,
}

-- Families whose push window is longer than push_cooldown_sec. Rule 530's
-- clients send about one request per IP per minute (Meta's ~350 addresses
-- spread ~130 a day each; the residential rotation 1-2 per address), so a
-- 60 s window pushed nearly every hit: ~80 k waf_trigger rows, RPCs and
-- waf.log lines a day on one node. An hour per (ip, tag) keeps who and which
-- population, and drops most of the volume. Applied to the logonly tier only:
-- an operator who promotes the rule gets the normal window, or its ban and
-- rung mark would lapse while the client kept hitting.
-- Rule 612 the same (2026-12-01): ~375 k lines a week on 8 nodes from ~15 k
-- IPs, the same address back every few minutes (a scraper walking a forum
-- ~50 times an hour, a comment spammer, an uptime poller). Nothing reads the
-- per-hit rows (the challenge-score seed it was built for was dropped
-- 2026-09-29); an hour per (ip, tag) keeps which clients and which tag.
local PUSH_COOLDOWN_FAMILY = {
  WAF_CART_CRAWL = 3600,
  WAF_WISHLIST_CRAWL = 3600, -- 531: 530's clients, on the wishlist link
  WAF_FETCH_METADATA = 3600,
}

-- also_rule_ids: the distinct waf_rule_ids in a check()'s `hits` other than
-- the headline one — the first ALSO_RULE_IDS_MAX in evaluation order, then
-- sorted (capping after a sort would always drop the high ids, the 10xxx CVE
-- band first). cfm.lua ships them on the ip_push so a rule that only ever
-- matches BEHIND a stronger one (a logonly scanner that loses the headline to
-- a challenge-tier rule) is measurable. A rule behind a BLOCK is not asked
-- on that request, so it cannot appear here, but for the blocks whose ban is held and
-- those that wait (511, 201). Record-only.
local ALSO_RULE_IDS_MAX = 16
function _M.also_rule_ids(hits, headline_id)
  local out, seen = {}, {}
  if type(hits) ~= "table" then return out end
  for _, h in ipairs(hits) do
    local id = tonumber(h and h.waf_rule_id)
    if id and id > 0 and id ~= headline_id and not seen[id] then
      seen[id] = true
      out[#out + 1] = id
      if #out >= ALSO_RULE_IDS_MAX then break end
    end
  end
  table.sort(out)
  return out
end

-- The hits whose rule does another thing on this site than elsewhere, "<rule>:<what it would have done>" ("none": nothing,
-- or it does not say); nil: there is none. The headline's stands first: the daemon goes by it, and keeps what is only the
-- site's from the address and from its firewall (waf_site_mode.go).
function _M.site_modes(hits, headline_id)
  local out
  for _, h in ipairs(type(hits) == "table" and hits or {}) do
    if h.was then
      out = out or {}
      local s = tostring(h.waf_rule_id) .. ":" .. h.was
      if h.waf_rule_id == headline_id then
        table.insert(out, 1, s)
        out[ALSO_RULE_IDS_MAX + 1] = nil
      elseif #out < ALSO_RULE_IDS_MAX then
        out[#out + 1] = s
      end
    end
  end
  return out
end

-- The headline does what it does only because the site says so (waf_site_mode.go siteModeOwn): cfm.lua answers this
-- request, nothing that counts refusals hears of it, and no push of another site's waits for it.
function _M.site_own(action, id, hits)
  for _, h in ipairs(type(hits) == "table" and hits or {}) do
    if h.waf_rule_id == id then return h.was ~= nil and h.was ~= action end
  end
  return false
end

-- The verdict a WAF test address ([webdetector] WAF_TEST_IPS) is told in its
-- X-CFM-WAF response header: "none" when nothing matched, else the headline
-- "<rule id>:<action>" first, then every other matched rule's, at most
-- ALSO_RULE_IDS_MAX of them ("401:block,402:block,418:logonly"). Rule ids
-- and actions only: never a reason tag, which can carry request bytes.
function _M.test_verdict(hit, headline_id, action, hits)
  if not hit then return "none" end
  local hid = tonumber(headline_id)
  local out = { tostring(hid or 0) .. ":" .. tostring(action or "challenge"):gsub("[^%w_]", "") }
  local seen = { [hid or 0] = true }
  if type(hits) == "table" then
    for _, h in ipairs(hits) do
      local id = tonumber(h and h.waf_rule_id)
      if id and id > 0 and not seen[id] then
        seen[id] = true
        local a = tostring(h.action or "-"):gsub("[^%w_]", "")
        out[#out + 1] = id .. ":" .. a
        if #out > ALSO_RULE_IDS_MAX then break end
      end
    end
  end
  return table.concat(out, ",")
end

-- NATIVE: cfm-edge tells of the hits it does itself (a request without a body, a host that is `all` in cfm-middle.conf; its NATIVE-FLOW.md, step 5.5) by the
-- same key and window, modules/cfm_waf/src/told.rs, in one count with these. Both make scripts/tests/fixtures/waf_told.tsv.
-- Returns whether to tell, the key, and its window.
function _M.should_push(shdict, ip, reason, action, rule_id, site_own)
  if not shdict or not ip or ip == "" then return true end
  -- Dedup on (ip, reason FAMILY, action tier).
  --   * FAMILY (the part before the first ":", the same identity
  --     WAF_HIGH_RISK_REASONS keys on) drops the volatile ":score=N" / per-hit
  --     tag that scored rules append — e.g. "WAF_BAD_UA:<tag>:score=6". Keying
  --     on the whole reason gave every hit a distinct key, so a scanner
  --     sweeping many URIs from one IP escaped the 60s cooldown entirely and
  --     emitted a cfm.waf.log record + ip_push RPC per hit (audit F31).
  --   * ACTION tier is essential and must NOT be dropped: WAF families mix
  --     enforcement tiers (e.g. WAF_RCE = block rules 320/329/332 + challenge_v2 322-327),
  --     and the Go waf_security autoblock feeds on `action=block` pushes only.
  --     A family+ip-only key would let a cheap logonly recon hit consume the
  --     window and SUPPRESS the later block hit's push, so the IP is never
  --     autoblocked (a security under-report and an evasion primitive). Keying
  --     the action guarantees the first block hit of a family always pushes,
  --     while same-tier score/tag floods still collapse to one push per window.
  --   * RULE ID for the block tier (when the caller passes it): a family can
  --     have several block rules with different autoblock arming — WAF_CVE has
  --     the armed 10018/10019 next to 10020, which is held per rule
  --     (HoldAutoblock, RULE_<id> = 0). A family-keyed block window let a held rule's hit
  --     swallow the armed rule's push for push_cooldown_sec: send the held
  --     request first, then the real one, and no ban or alert followed. One
  --     push per (block rule, ip) per window is still bounded by the number of
  --     block rules. Lower tiers stay family-keyed (Phase 1 only feeds block).
  local fam = (reason and reason:match("^([^:]+)")) or "WAF"
  local key_reason = fam
  if PUSH_KEY_KEEPS_TAG[fam] then
    -- Families whose tags are a FIXED, small set of categories that are meant to
    -- be compared against each other (not a volatile per-hit score/tag) keep the
    -- tag in the key: WAF_FETCH_METADATA's NO_FETCH_META_NO_ACCEPT_LANG vs
    -- NO_FETCH_META_IN_APP (and NO_FETCH_META_GFE) are populations read apart
    -- (the in-app pool is a real person's), and they share CGNAT mobile IPs — a
    -- family-keyed window would drop whichever tag fires second per IP in the
    -- window and bias exactly that comparison. Safe here because the family has
    -- no block rule and feeds no autoblock (its challenge tier, 530's
    -- NO_REFERER since 2026-12-15, never does) and has three tags, so a
    -- per-IP flood still collapses to at most three pushes per window.
    key_reason = (reason and reason:match("^[^:]+:[^:]+")) or fam
  end
  -- challenge_v2 is its own action tier, like the others, so a plain-challenge
  -- window never masks the push that writes the daemon's rung mark. It is
  -- host-agnostic like every tier. The mark is per IP (handleIPPush ->
  -- MarkChallengeV2IP), so the first push arms every web host of the IP. The
  -- key carried the Host from 2026-09-23, while the mark was per (ip,host) and
  -- a family-keyed window dropped it for every host after the first; a
  -- push_v2_host_cap budget bounded it, because $host is client-chosen. Both
  -- went once the mark became per IP.
  local rid = tonumber(rule_id)
  if action == "block" and rid and rid > 0 then
    key_reason = key_reason .. "#" .. rid
  end
  -- What a rule does for one site only leaves no decision and no ban: its push must not stand for one that does.
  if site_own then key_reason = key_reason .. "#site" end
  local k  = "wafpush|" .. key_reason .. "|" .. (action or "na") .. "|" .. ip
  local win = (action == "logonly" and PUSH_COOLDOWN_FAMILY[fam]) or CFG.push_cooldown_sec
  local first = native_req.push_first(k, ip, win)
  if first == nil then first = shdict:add(k, 1, win) == true end
  return first, k, win
end
-- cfm-edge's word on what follows from a hit, next to cfm.lua's (cfm_waf_native_request.lua)
_M.hold, _M.said = native_req.hold, native_req.said
_M.spare = native_req.spare -- the one login that passes after its challenge

local CHALLENGES = { challenge = true, challenge_v2 = true, challenge_click = true }

-- For cfm.lua's post-clearance login cap: rule 501's hit at a challenge tier
-- (the tier the post-clearance conversion turned into logonly), anywhere in
-- the hit list, not only as the headline: an equal-tier rule that runs
-- earlier, 302 on a stray `<script` arg, takes the headline. nil when 501 did
-- not match, or matched at logonly (an operator stepping 501 back). Also how
-- long its window is.
function _M.hits_auth_burst(hits)
  if type(hits) ~= "table" then return nil end
  for _, h in ipairs(hits) do
    if type(h) == "table" and tonumber(h.waf_rule_id) == RULE_IDS.rule_auth_burst
       and CHALLENGES[h.action] then
      return h
    end
  end
  return nil
end
function _M.auth_window_sec() return math.max(1, math.min(tonumber(CFG.auth_window_sec) or 20, 86400)) end

-- cfm.lua's question after a logonly verdict: should this request get rule
-- 530's crawler redirect? True when the hit list carries 530 with its
-- CRAWLER tag and the redirect is on.
function _M.cart_crawl_redirect(hits)
  if CFG.wc_cart_crawl_redirect == false then return false end
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id == RULE_IDS.rule_wc_cart_get_crawl and h.reason == "WAF_CART_CRAWL:CRAWLER" then
      return true
    end
  end
  return false
end
_M.query_without_field = util.query_without_field

-- What this node runs, for cfm_stats.lua: the Lua's settings, each rule's mode, and what cfm_waf_config.lua
-- sets for the engine.
function _M.get_config()
  local snap = {}
  for id, r in pairs(MODES) do snap[r.name] = own[tostring(id)] or r.mode end
  for k in pairs(ENGINE_SETTINGS) do snap[k] = own[k] end
  for k, v in pairs(CFG) do snap[k] = v end
  return snap
end

return _M
