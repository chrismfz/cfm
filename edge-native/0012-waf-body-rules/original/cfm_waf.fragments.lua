-- Fragments of configs/lua/cfm_waf.lua at a93a98f1 (where check() asked these rules, and how the engine's answer to each was read and compared), in its
-- order: not a module, never loaded. Sites' names in the comments are left out.

-- ===== body_facts_prefilter_log (CFG), and the comments of 418 to 420 above it (line 334)
  -- rule_padded_body (428): the same in a JSON, XML or text body.
  -- rule_b64_deep_field (441): PHP, or 427's words, in base64 (DEEP_<kind>) or in base64 twice (DEEP2_<kind>) in a form's field, wherever in the body (added 2026-12-28 logonly). Only cfm-edge's engine opens it (17): no Lua behind it.
  -- rule_b64_deep_body (442): the same in a JSON, XML or text body; rule_b64_deep_file (443): PHP and a shell's words so in an uploaded file.
  -- rule_body_facts_past (418): rule 418 (WAF_PHP_WEBSHELL_BODY): cfm-edge's body facts ($cfm_body_facts, ngx_cfm) saw PHP in a body with a marker past the 32 KB these rules read (past=1): PHP context (<?php, <?=, the verified short tag php_short, a webshell's name), or a call next to a request superglobal (sg_*; narrowed 2026-12-16, so a bare eval( in an article is not PHP). Shadow 2026-12-16..19: every hit was a code editor's save (WordPress's file editor newcontent, WPCode), which no longer counts since 2026-12-19 (cfm_waf_detectors BF_PAST_EDITOR_FIELDS: complete facts, the field once, the raw path); the replay of every node's facts (5.2 M lines) then left 0 hits, and the test address's samples answered as the container did. Block since 2026-12-19, ONLY for PHP context in an uploaded FILE (det.body_facts_past_enforced): the facts' past=1 is the body's, not the marker's, so a field whose <?php sits in the first 32 KB (a long post explaining PHP) would count once any marker ends past 32 KB (independent review); in a file that early <?php is 402's block already. A field (_FIELD), a call next to a superglobal (_SG_; the test corpus's PHP tutorial) and HIDDEN stay logonly in every mode: cfm-edge #83 reports past per marker (pm=1; a field then counts only on a marker that is itself past, a file on any PHP context once a marker of that part is past), but a second <?php block late in a post still counts, so fields wait for a burn-in; the enforced tag wins over a decoy part in front of it. Edge 403 only: the ban is held per rule (HoldAutoblock, RULE_418 = 0; WAF_PHP_WEBSHELL_BODY is armed by 416), so it runs late, with the held rules (after 419). <?= in a binary part counts only next to a call or a superglobal (bf_first_evidence). Not on is_known_legit_php_upload_endpoint. Off without the facts (an edge without ngx_cfm, cfm_body off): not reported, never "clean".
  -- rule_body_facts_disguise (419): rule 419 (WAF_UPLOAD_CONTENT): the facts say an uploaded file is not what it claims, whole: a script name over other bytes or with another declared type (DISGUISE, `~mm`), or an image / PDF / audio file carrying a PHP marker (POLYGLOT). 402 / 412 / 415 read only what is within 32 KB. Shadow 2026-12-16..18; block since 2026-12-18: the replay of every body on 8 nodes after #2133 (3.2 M) found 12 hits, all attacks (.php as GIF / PNG with eval / system, wp-file-manager and comment-image shell uploads, the DedeCMS PNG), 0 FP. Edge 403 only: the ban is held per rule (HoldAutoblock, RULE_419 = 0), so it runs late, with the held rules (after 415). Not on is_known_legit_php_upload_endpoint. No facts (an older cfm-edge, cfm_body off): not reported, the rule stands down.
  -- rule_body_facts_glued (420): rule 420 (WAF_UPLOAD_CONTENT): the facts say `glued=1`: the body's own multipart delimiter stands inside an uploaded file, as a line of its own but not at a line's start (FACTS_GLUED). PHP can read other parts from such a body than the ones the facts list, so 418 / 419 cannot vouch for it. No browser or HTTP library puts its own delimiter there: they pick a random one. Block from the start (CLAUDE.md §6: the marker is the evasion itself), edge 403 only: the ban is held per rule (HoldAutoblock, RULE_420 = 0), so it runs late, last but for 613: a rule that names a payload keeps the headline. No exempt endpoint: a plugin zip or a snippet save has no such line either. An older cfm-edge does not write the key: not reported.
  -- Log (WARN, at most one a minute per rule) a hit of a body-PHP rule
  -- (det.BODY_FACTS_PREFILTER_RULES) on a body whose facts hold no marker:
  -- what skipping the Lua body scan on clean facts would miss. Measurement
  -- only (cfm.lua, body_facts_prefilter_miss).
  body_facts_prefilter_log = true,

-- ===== 404, 417, 403 and 405: how far they read and from what score on (CFG) (line 560)
  -- Raw PHP webshell body scanner tuning
  php_webshell_max_scan_len = 2048,
  php_webshell_min_score    = 5,
  -- Rule 417's window: the whole body the edge reads for the WAF
  -- (waf_body_max_len, 32 KB by default), not 404's 2 KB head.
  php_webshell_deep_scan_len = 32768,

  -- Obfuscation scorers (script body + upload file content)
  script_obfuscation_max_scan_len = 8192,
  script_obfuscation_min_score    = 6,

  upload_obfuscation_max_scan_len = 8192,
  upload_obfuscation_min_score    = 6,

-- ===== NATIVE_LIMITS: with another limit here, the Lua decided (line 634)
-- NATIVE_LIMITS: what the Lua twins of configs/cfm-waf.rules read and score by. The
-- engine has the shipped values in that file, so "native" holds only with those: on
-- a node that sets another one, its rules at "native" are compared as in shadow and
-- the Lua decides (else a wider window or a lower score would be lost in silence).
-- Not those of cfm_waf_native_request.lua: it takes only the rules back that read to
-- the length that was changed. NATIVE_BODY is for all of them.
-- 415's budget is upload_content_deep_compared's to check.
local NATIVE_LIMITS = { "max_scan_len", "php_webshell_max_scan_len", "php_webshell_min_score",
  "php_webshell_deep_scan_len", "script_obfuscation_max_scan_len", "script_obfuscation_min_score",
  "upload_obfuscation_max_scan_len", "upload_obfuscation_min_score" }

-- ===== NATIVE_ALONE's place among them, NATIVE_BODY, and the start of the block that reads cfm_waf_config.lua (line 644)
-- The rules only the engine has: no Lua stands behind them, and none can decide.
local NATIVE_ALONE = { 427, 428, 441, 442, 443, 614 }
local IS_ALONE = {}
for _, id in ipairs(NATIVE_ALONE) do IS_ALONE[id] = true end
_M.NATIVE_ALONE = NATIVE_ALONE -- cfm-edge's tools/waf-bench.sh: nothing to compare
local NATIVE_BODY = 32768 -- and the bytes of a body the Lua gets (CFM_WAF_BODY_MAX_LEN)
_M._native_limits = NATIVE_LIMITS -- for tests
do
  local shipped = {}
  for _, k in ipairs(NATIVE_LIMITS) do shipped[k] = CFG[k] end
  local ok, usercfg = pcall(require, "cfm_waf_config")
  if ok and type(usercfg) == "table" then
    for k, v in pairs(usercfg) do

-- ===== NATIVE_LIMITS: the check of them (line 701)
  local other, all
  for _, k in ipairs(NATIVE_LIMITS) do
    if tonumber(CFG[k]) ~= shipped[k] then other = k .. " = " .. tostring(CFG[k]) .. ", not " .. shipped[k] end
  end
  if det.BODY_CUT ~= NATIVE_BODY then
    other, all = "CFM_WAF_BODY_MAX_LEN = " .. tostring(det.BODY_CUT) .. ", not " .. NATIVE_BODY, true
  end
  if other and type(CFG.native_source) == "table" then
    local n = 0
    for id, src in pairs(CFG.native_source) do
      if src == "native" and not IS_ALONE[id] and not native_req.ALONE[id] and (all or not native_req.RULES[id]) then
        CFG.native_source[id] = "shadow"; n = n + 1
      end
    end
    if n > 0 and ngx and ngx.log then
      ngx.log(ngx.ERR, "[cfm_waf] native_source: ", n, " rule(s) at native kept in shadow, the Lua decides: ", other)
    end
  end
end

-- ===== how one rule was read (line 1148)
-- a function of its own: no closure per rule and request
local function native_read() return ngx.var.cfm_waf_hits end

-- What the engine says of rule `id`, of a line already read (`p`, or nil and `why`):
-- "hit", tag | "miss", nil | nil, why (the Lua twin decides); a third value, the tag
-- of a match past the window (past=1), which is neither, and a fourth, that match
-- whole.
local function native_answer(id, p, why, loaded)
  if not p then return nil, why end
  loaded = loaded or native_ffi()
  if not loaded then return nil, "no_ffi" end
  if loaded(p.set, #p.set, id) ~= 1 then return nil, "not_loaded" end
  local h, f = p.hits[id], p.past[id]
  local far = f and f.tag
  if p.nr[id] then return nil, "nr", far, f end
  if h then return "hit", h.tag, far, f end
  return "miss", nil, far, f
end

-- ===== native_now, with a line for the tests (line 1204)
_M._replay = replay -- for tests

-- This request's line, parsed, or nil, why. `line` is a seam for tests.
local function native_now(line)
  if ngx and ngx.ctx and ngx.ctx.cfm_resumed_post then
    if ngx.ctx.cfm_waf_replay == nil then return nil, "resumed" end
    return native_line(ngx.ctx.cfm_waf_replay)
  end
  if line == nil and ngx and ngx.var then
    local ok, v = pcall(native_read)
    line = ok and v or nil
  end
  return native_line(line)
end

-- ===== native_verdict (tests) (line 1219)
-- The same for one rule, read afresh; for tests, like `line` and `loaded`.
local function native_verdict(id, line, loaded)
  local p, why = native_now(line)
  return native_answer(id, p, why, loaded)
end
_M.native_verdict = native_verdict

-- ===== the summary's window (line 1306)
-- how the Lua read this request (why=, last on the line): run only for a line
-- that is written, and a fault in it costs the token, never the request.
local PARITY_MAX = 30
local PARITY_WINDOW = 300
local parity = { minute = -1, n = {} }

-- ===== what was compared, and how: kind=waf_parity_summary, NATIVE_SAMPLE, native_says_clean and native_decide (line 1333)
-- Per worker, per rule: what shadow compared in the current window.
local summary = { window = -1, by_id = {} }
-- agree + differ = compared; both_hit + lua_only + native_only are its
-- requests with a hit on either side (two misses agree too, and say nothing of
-- a hit). nr: the engine did not have the rule's input. past: matches past the
-- window, never compared. lua_skipped: at "native", the requests the engine called
-- clean and the Lua was not run for; there `compared` holds the rest, every hit
-- and the sample. Of NATIVE_ALONE nothing is compared: native_only is their matches in the
-- window, past those behind it. A new key goes last (readers grep the line).
local SUMMARY_KEYS = { "compared", "agree", "differ", "no_line", "not_done", "not_loaded",
                       "no_ffi", "resumed", "malformed", "nr", "both_hit", "lua_only",
                       "native_only", "past", "lua_skipped" }
local function native_flush(w)
  for id, c in pairs(summary.by_id) do
    local parts = {}
    for _, k in ipairs(SUMMARY_KEYS) do parts[#parts + 1] = k .. "=" .. (c[k] or 0) end
    if ngx and ngx.log then
      ngx.log(ngx.WARN, "[cfm_waf] kind=waf_parity_summary v=1 rule=", id, " window=", PARITY_WINDOW,
        " start=", summary.window * PARITY_WINDOW, " ", table.concat(parts, " "))
    end
  end
  summary.window, summary.by_id = w, {}
end
local function native_count(id, key)
  local c = summary.by_id[id]
  if not c then c = {}; summary.by_id[id] = c end
  c[key] = (c[key] or 0) + 1
end
_M._native_summary = summary

-- What native_decide read last, and for whom: the check() with this table of
-- headers. check() clears it when it starts, and another one that runs in between
-- has a table of its own, so an answer never reaches a request it is not of.
-- Read for each rule ($cfm_waf_hits, ngx.ctx, the clock), 18 rules cost a login
-- 0.01 to 0.02 ms more (2026-12-25).
local current = { headers = nil, p = nil, why = nil }
local function native_request(headers)
  if headers == nil or headers ~= current.headers then
    local w = math.floor((ngx and ngx.now and ngx.now() or 0) / PARITY_WINDOW)
    if w ~= summary.window then native_flush(w) end
    current.p, current.why = native_now()
    current.headers = headers
  end
  return current.p, current.why
end

-- At "native" the engine is asked first, and its clean answer is the rule's: true =
-- the caller does not run the Lua twin, which is where the time goes. False is
-- everything else, and the caller goes on as in shadow (the twin, then
-- native_decide): the rule is not at "native", its answer is not used (`skipped`),
-- the engine cannot answer, it has a hit (inside the window or past it), or this
-- is the one in NATIVE_SAMPLE that is compared all the same. So a hit of the
-- engine always meets the Lua's, and a miss of its own shows in the sample.
-- `id2`, `skipped2`: a second rule of the same detector, clean only together.
local NATIVE_SAMPLE = 64
local native_tick = {}
-- A rule that only the engine has (NATIVE_ALONE): its hit in the window and past it, or nil.
-- Without the engine there is no such rule.
local function native_alone(id, headers, skipped)
  local src = CFG.native_source
  if type(src) ~= "table" or src[id] == "lua" or skipped then return nil end
  local p, unread = native_request(headers)
  local v, tag, far, past = native_answer(id, p, unread)
  if v == nil then native_count(id, tag) elseif v == "hit" then native_count(id, "native_only") end
  if far then native_count(id, "past") end
  return v == "hit" and p.hits[id] or nil, far and past or nil
end
local function native_says_clean(id, headers, skipped, id2, skipped2)
  local src = CFG.native_source
  if type(src) ~= "table" or src[id] ~= "native" or skipped then return false end
  if id2 and (src[id2] ~= "native" or skipped2) then return false end
  local p, unread = native_request(headers)
  local v, _, far = native_answer(id, p, unread)
  if v ~= "miss" or far then return false end
  if id2 then
    v, _, far = native_answer(id2, p, unread)
    if v ~= "miss" or far then return false end
  end
  -- starts at the rule's own number: the samples of several rules do not all fall
  -- on one request
  local n = (native_tick[id] or id) + 1
  native_tick[id] = n
  if n % NATIVE_SAMPLE == 0 then return false end
  native_count(id, "lua_skipped")
  if id2 then native_count(id2, "lua_skipped") end
  return true
end

-- The rule's tag as the source switch says. `lua_tag` is the Lua twin's
-- answer (nil = no hit); `to_tag(kind, headers)` turns the engine's tag into the
-- same shape (a module-level function: no closure per request). `skipped`:
-- the vhost excludes this rule or runs critical_only, so its answer is not
-- used and nothing is compared. `why`, `body`: native_parity's. Returns the tag
-- that decides, and the engine's match past the window or nil: only a rule made
-- for it (426) may read that one.
local function native_decide(id, lua_tag, to_tag, headers, host, uri, skipped, why, body)
  local src = type(CFG.native_source) == "table" and CFG.native_source[id] or "lua"
  if src ~= "shadow" and src ~= "native" then return lua_tag end
  if skipped then return lua_tag end
  local p, unread = native_request(headers)
  local v, tag, far, past = native_answer(id, p, unread)
  if far then native_count(id, "past") end
  if v == nil then
    native_count(id, tag)
    return lua_tag, past
  end
  local ntag = (v == "hit") and to_tag(tag, headers) or nil
  native_count(id, "compared")
  native_count(id, ntag == lua_tag and "agree" or "differ")
  if ntag or lua_tag then
    native_count(id, (ntag and lua_tag) and "both_hit" or (lua_tag and "lua_only" or "native_only"))
  end
  if ntag ~= lua_tag then native_parity(id, lua_tag, ntag, host, uri, why, body, headers, src) end
  if src == "native" then return ntag, past end
  return lua_tag, past
end
_M.native_decide = native_decide
_M._native_sample, _M._native_tick = NATIVE_SAMPLE, native_tick -- for tests

-- Rule 416's engine tag (the kind) plus the Lua's Content-Type class.
local function native_tag_416(kind, headers)
  return kind .. "_" .. det.php_file_body_class(headers)
end
-- Rule 402's engine tag is the Lua's own, and so are those of 404, 412, 417 (its
-- caller adds DEEP_), 426, 431, 434 and 436 to 439. For 401 and 414 the caller
-- compares the kind of name (det.upload_filename_kind, det.upload_archive_kind).
local function native_tag_same(tag) return tag end
-- Rule 415's, where the Lua blocks on a short tag that only chance put there: the
-- engine has a tag of its own for one. Where the Lua blocks on code, that tag is
-- a disagreement: the engine missed the code. The other way round is an agreement
-- and proves nothing about the chance test: the Lua stops at the first file, and
-- the engine's code may be a later one's.
local function native_tag_415(tag)
  return tag == "UPLOAD_PHP_TAG_CHANCE" and "UPLOAD_PHP_TAG_DEEP" or tag
end

-- ===== in check(): what native_request() read last is forgotten (line 1561)
  local ip      = ctx.ip      or ""
  local shdict  = ctx.shdict
  local headers = ctx.headers or {}
  current.headers = nil
  local body    = ctx.body    or ""

-- ===== 404 (line 2370)
  -- ── 15) Raw PHP webshell body (scored) ───────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_webshell_body, "logonly")
    -- Not where code is what the request saves (Code Snippets' and String Locator's
    -- REST routes), as 417. For a logged-in visitor of wp-admin the rule's challenge, as
    -- before it blocked (after clearance a 403, the family being high-risk).
    if mode == "block" and uri:find("/wp-admin/", 1, true)
       and lower(cookie):find("wordpress_logged_in_", 1, true) then
      mode = "challenge_v2"
    end
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local head_tag
      -- NATIVE: stage 3 (CFG.native_source[404]), as 434 below.
      do
        local rid = RULE_IDS.rule_php_webshell_body
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          head_tag = native_decide(rid, det.detect_php_webshell_body(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_webshell_body_why, body)
        end
      end
      -- 417 (late, below) reads the whole body only when the head scored
      -- nothing, and a short body only where the head could not read it.
      st.php_body_head_read = true
      st.php_body_head_hit = head_tag ~= nil
      if head_tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_PHP_WEBSHELL_BODY:" .. head_tag, ttl, mode, RULE_IDS.rule_php_webshell_body) then goto done end
      end
    end
  end

-- ===== 405 (line 2402)
  -- ── 16) Script / JS obfuscation scorer (raw POST body) ───────────────────
  do
    local mode = rule_mode(CFG.rule_script_obfuscation, "logonly")
    if mode ~= "disabled" and body_inspect_ok then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[405]), as 434 below.
      do
        local rid = RULE_IDS.rule_script_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_script_obfuscation(body, headers), native_tag_obf, headers, ctx.host, uri,
            skipped, det.script_obfuscation_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SCRIPT_OBFUSCATION:" .. tag, ttl, mode, RULE_IDS.rule_script_obfuscation) then goto done end
      end
    end
  end

-- ===== 401 (line 2529)
  -- ── 17) Upload filename extension blacklist ───────────────────────────────
  do
    local mode = rule_mode(CFG.rule_upload_filename, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[401]), as 402 below. The
      -- engine says what kind of name it is, the Lua the name too: the kinds are
      -- compared, and the hit keeps the Lua's words where both say the same.
      do
        local rid = RULE_IDS.rule_upload_filename
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_applies(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          tag = det.detect_upload_filename(body, headers)
          if compared then
            local kind = det.upload_filename_kind(tag)
            local said = native_decide(rid, kind, native_tag_same, headers, ctx.host, uri,
              skipped, det.upload_filename_why, body)
            if said ~= kind then tag = said end
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_FNAME:" .. tag, ttl, mode, RULE_IDS.rule_upload_filename) then goto done end
      end
    end
  end

-- ===== 414 (line 2567)
  do
    local mode = rule_mode(CFG.rule_upload_archive_php, "logonly")
    if mode ~= "disabled" and body_inspect_ok and php_hostile_asset_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[414]), as 401 above. The
      -- engine reads every upload's zip: only here does its answer mean a webshell.
      do
        local rid = RULE_IDS.rule_upload_archive_php
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_applies(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          tag = det.detect_upload_archive_php(body, headers)
          if compared then
            local kind = det.upload_archive_kind(tag)
            local said = native_decide(rid, kind, native_tag_same, headers, ctx.host, uri,
              skipped, det.upload_archive_php_why, body)
            if said ~= kind then tag = said end
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_FNAME:" .. tag, ttl, mode, RULE_IDS.rule_upload_archive_php) then goto done end
      end
    end
  end

-- ===== 402 (line 2594)
  -- ── 18) Upload content / webshell byte scan ───────────────────────────────
  do
    local mode = rule_mode(CFG.rule_upload_content, "logonly")
    if mode ~= "disabled"
       and body_inspect_ok
       and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[402]): cfm-edge's engine
      -- (engine 2) answers the same question from the same 2 KB, and from the
      -- file parts its own scanner found. The Lua stands behind it (NATIVE-WAF.md). Only
      -- a request past 402's Content-Type gate is compared: on any other both
      -- say nothing, and that is no evidence.
      do
        local rid = RULE_IDS.rule_upload_content
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_applies(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          tag = det.detect_upload_content(body, headers)
          if compared then
            tag = native_decide(rid, tag, native_tag_same, headers, ctx.host, uri,
              skipped, det.upload_content_why, body)
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, RULE_IDS.rule_upload_content) then goto done end
      end
    end
  end

-- ===== 403 (line 2625)
  -- ── 19) Upload obfuscation scorer (multipart file content) ───────────────
  do
    local mode = rule_mode(CFG.rule_upload_obfuscation, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[403]), as 434 below.
      do
        local rid = RULE_IDS.rule_upload_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_upload_obfuscation(body, headers), native_tag_obf, headers, ctx.host, uri,
            skipped, det.upload_obfuscation_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_OBFUSCATION:" .. tag, ttl, mode, RULE_IDS.rule_upload_obfuscation) then goto done end
      end
    end
  end

-- ===== 412 (line 3153)
  -- ── 46) Polyglot upload (W4) ─────────────────────────────────────────────
  -- Multipart parts whose Content-Type / filename claim "image" but whose
  -- first 64 bytes carry an executable opener (`<?php`, `<?=` with a PHP
  -- expression, `<script`). Distinct from rule 402 (raw substring scan over
  -- the whole multipart body) — W4 parses parts and bounds the search so a
  -- legit form field containing `<?php` text can't trigger.
  do
    local mode = rule_mode(CFG.rule_polyglot_upload, "logonly")
    if mode ~= "disabled" and body_inspect_ok then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[412]), as 434 below.
      do
        local rid = RULE_IDS.rule_polyglot_upload
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_polyglot_upload(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.polyglot_upload_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, RULE_IDS.rule_polyglot_upload) then goto done end
      end
    end
  end

-- ===== 431 (line 3182)
  -- ── 53) PHP char-pool function-name builder (431) ────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_char_pool_obfuscation, "challenge_v2")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[431]), as 434 below.
      do
        local rid = RULE_IDS.rule_php_char_pool_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_char_pool_obfuscation(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_char_pool_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:" .. tag, ttl, mode, RULE_IDS.rule_php_char_pool_obfuscation) then goto done end
      end
    end
  end

-- ===== 434 (line 3203)
  -- ── 56) PHP superglobal-fed callable (434) ───────────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_superglobal_callable, "challenge_v2")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[434]): cfm-edge's engine answers
      -- the same question from the same 2 KB. The Lua stands behind it (NATIVE-WAF.md).
      do
        local rid = RULE_IDS.rule_php_superglobal_callable
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_superglobal_callable(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_superglobal_callable_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:" .. tag, ttl, mode, RULE_IDS.rule_php_superglobal_callable) then goto done end
      end
    end
  end

-- ===== 436 (line 3225)
  -- ── 58) PHP multi-decode-chain proximity scorer (436) ────────────────────
  do
    local mode = rule_mode(CFG.rule_php_decode_chain, "challenge_v2")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[436]), as 434 above.
      do
        local rid = RULE_IDS.rule_php_decode_chain
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_decode_chain(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_decode_chain_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:" .. tag, ttl, mode, RULE_IDS.rule_php_decode_chain) then goto done end
      end
    end
  end

-- ===== 437 and 438 (line 3299)
    if (mode_enc ~= "disabled" or mode_b64 ~= "disabled") and body_inspect_ok
       and (not wp_admin or wp_preauth) then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[437] / [438]): cfm-edge's
      -- engine answers each rule from the same 2 KB. The Lua stands behind it
      -- (NATIVE-WAF.md); a body with both openers is 438's, as before.
      do
        local rid437, rid438 = RULE_IDS.rule_php_encoded_opener, RULE_IDS.rule_php_encoded_opener_b64
        local skip438 = mode_b64 == "disabled" or critical_only or (skip_rule_ids and skip_rule_ids[rid438]) or false
        local skip437 = mode_enc == "disabled" or critical_only or (skip_rule_ids and skip_rule_ids[rid437]) or false
        if not native_says_clean(rid438, headers, skip438, rid437, skip437) then
          local first, hex = det.detect_php_encoded_opener(body, headers)
          local b64 = first == "B64_PHP_OPENER" and first or nil
          b64 = native_decide(rid438, b64, native_tag_same, headers, ctx.host, uri,
            skip438, det.php_encoded_opener_why, body)
          hex = native_decide(rid437, hex, native_tag_same, headers, ctx.host, uri,
            skip437, det.php_encoded_opener_why, body)
          tag = b64 or hex
        end
      end
      if tag then
        local is_b64 = (tag == "B64_PHP_OPENER")
        local mode, rid
        if wp_preauth then
          -- 437 stays suppressed here; 438 is logonly-only (burn-in).
          if is_b64 and mode_b64 ~= "disabled" then
            mode, rid = "logonly", RULE_IDS.rule_php_encoded_opener_b64
          end
        else
          mode = is_b64 and mode_b64 or mode_enc
          rid  = is_b64 and RULE_IDS.rule_php_encoded_opener_b64 or RULE_IDS.rule_php_encoded_opener
        end
        if mode and mode ~= "disabled" then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_BACKDOOR:" .. tag, ttl, mode, rid) then goto done end
        end
      end
    end
  end

-- ===== 439 (line 3348)
  do
    local mode = rule_mode(CFG.rule_php_numeric_xor_obfuscation, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[439]), as 434 above.
      do
        local rid = RULE_IDS.rule_php_numeric_xor_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_numeric_xor_obfuscation(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_numeric_xor_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        -- recorded last, as 10045's TOKEN: low-risk after clearance
        st.php_numeric_xor = { reason = "WAF_BACKDOOR:" .. tag, ttl = ttl, action = mode }
      end
    end
  end

-- ===== 416 (line 3409)
  do
    local mode = rule_mode(CFG.rule_php_file_body, "logonly")
    local webdav = false
    if m_lower == "put" or m_lower == "patch" then
      webdav = det.is_webdav_target(uri, ctx.host)
    end
    if mode ~= "disabled" and (body or "") ~= "" and not webdav
       and (m_lower == "post" or m_lower == "put" or m_lower == "patch") then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[416]): cfm-edge's
      -- engine answers the same question (its php_file_start check, the kind
      -- only); the class is this file's. The Lua stands behind it (NATIVE-WAF.md).
      do
        local rid = RULE_IDS.rule_php_file_body
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_file_body(body, headers), native_tag_416,
            headers, ctx.host, uri, skipped)
        end
      end
      if tag then
        -- the multipart leg has its own mode (block since 2026-12-22), never
        -- above the rule's (a 416 the operator set to logonly stays so)
        local m = mode
        if tag:sub(-10) == "_MULTIPART" then
          local mm = rule_mode(CFG.php_file_body_multipart_mode, "logonly")
          if mm == "disabled" or (ACTION_SEVERITY[mm] or 0) < (ACTION_SEVERITY[mode] or 0) then
            m = mm
          end
        end
        if m ~= "disabled" then
          local ttl = (m == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_PHP_WEBSHELL_BODY:BODY_IS_" .. tag, ttl, m, RULE_IDS.rule_php_file_body) then goto done end
        end
      end
    end
  end

  -- The late group starts here: every armed block family has run, so a held block is
  -- recorded where it is found from now on. Those that came before it are at the group's end
  -- (record_held()).
  st.late = true

-- ===== 415 (line 3873)
  do
    local mode = rule_mode(CFG.rule_upload_content_deep, "logonly")
    if mode ~= "disabled"
       and body_inspect_ok
       and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[415]): cfm-edge's engine
      -- (engine 3) reads the same files. Compared without the file's extension,
      -- which only the Lua names, and with what the Lua let go as
      -- UPLOAD_PHP_TAG_CHANCE: that the engine saw it too is an agreement, that it
      -- saw nothing is not. A hit is always the Lua's to decide, at "native" too: a
      -- _CHANCE one is one file's and never says that every file may go. Clean is
      -- another matter: with no opener in any file there is nothing to let go.
      do
        local rid = RULE_IDS.rule_upload_content_deep
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_deep_compared(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          local chance
          tag, chance = det.detect_upload_content_deep(body, headers, raw_uri, args, ctx.host)
          if compared then
            local said = tag and tag:match("^[^:]+") or chance
            native_decide(rid, said, (tag and chance) and native_tag_415 or native_tag_same,
              headers, ctx.host, uri, skipped, det.upload_content_deep_why, body)
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, RULE_IDS.rule_upload_content_deep) then goto done end
      end
    end
  end

-- ===== 419 and 418 (line 3920)
  do
    local f = ctx.body_facts
    if f and body_inspect_ok and not legit_archive_upload then
      local mode = rule_mode(CFG.rule_body_facts_disguise, "logonly")
      if mode ~= "disabled" and not spare[419] then
        local tag = said[419]
        if tag == nil then tag = det.detect_body_facts_disguise(f) end
        -- NATIVE: stage 3 (CFG.native_source[419]), cfm_waf_native_request.lua.
        st[419] = tag or false
        if tag then
          st.twin_hit = true
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_UPLOAD_CONTENT:FACTS_" .. tag, ttl, mode, RULE_IDS.rule_body_facts_disguise) then goto done end
        end
      end
      mode = rule_mode(CFG.rule_body_facts_past, "logonly")
      if mode ~= "disabled" and not spare[418] then
        local tag = said[418]
        if tag == nil then tag = det.detect_body_facts_past(f, raw_uri, args) end
        -- NATIVE: stage 3 (CFG.native_source[418]), cfm_waf_native_request.lua.
        st[418] = tag or false
        if tag then
          st.twin_hit = true
          if not det.body_facts_past_enforced(tag) then mode = "logonly" end -- every enforcing mode, challenge included
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_PHP_WEBSHELL_BODY:FACTS_" .. tag, ttl, mode, RULE_IDS.rule_body_facts_past) then goto done end
        end
      end
    end
  end

-- ===== 426 (line 3955)
  do
    local mode = rule_mode(CFG.rule_upload_content_whole, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload
       and det.upload_content_applies(headers) then
      local rid426 = RULE_IDS.rule_upload_content_whole
      local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid426]) or false
      -- NATIVE: stage 3 (CFG.native_source[426]) in the window, the Lua
      -- behind it. Past it nothing in Lua reads, and the engine's match is the hit.
      local tag, ext, past
      if not native_says_clean(rid426, headers, skipped) then
        tag, ext = det.detect_upload_content_whole(body, headers)
        tag, past = native_decide(rid426, tag, native_tag_same, headers, ctx.host, uri, skipped,
          det.upload_content_whole_why, body)
      end
      local seen = tag and ("ext=" .. (ext or "-"))
      if not tag and past then
        tag = past.tag .. "_PAST"
        seen = "o=" .. tostring(past.o) .. " part=" .. (past.k or "-")
      end
      if tag then
        -- which file, for reading the hits: the body is logged nowhere
        if not skipped then log_evidence(rid426, ctx.host, ip, seen) end
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, rid426) then goto done end
      end
    end
  end

-- ===== 427, 428 and 441 to 443: how each asked (line 3990)
  if body_inspect_ok and not legit_archive_upload then
    for _, rid in ipairs(NATIVE_ALONE) do
      local mode = rule_mode(CFG[MODES[rid].name], "logonly")
      if mode ~= "disabled" and rid ~= RULE_IDS.rule_unanswered then -- that one is at ::done::
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local near, far = native_alone(rid, headers, skipped)
        if near and owner_hit(st, rid, near.tag) then near = nil end
        local hit = near or far

-- ===== 417 (line 4075)
  do
    local dmode = rule_mode(CFG.rule_php_webshell_body_deep, "logonly")
    -- Not on the code-editor / installer endpoints the other body-PHP rules
    -- stand down for (is_known_legit_php_upload_endpoint: Code Snippets and
    -- String Locator saves, the plugin / theme installer): there a whole PHP
    -- file is the request's purpose, and at block it would be a 403.
    if dmode ~= "disabled" and body_inspect_ok and not st.php_body_head_hit
       and not legit_archive_upload then
      local head_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
      local deep_len = tonumber(CFG.php_webshell_deep_scan_len) or 32768
      if deep_len > head_len
         and (#body > head_len or not st.php_body_head_read or det.php_body_head_blind(body, headers)) then
        local tag
        -- NATIVE: stage 3 (CFG.native_source[417]), as 434 above: compared
        -- only here, where the Lua reads.
        do
          local rid = RULE_IDS.rule_php_webshell_body_deep
          local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
          if not native_says_clean(rid, headers, skipped) then
            tag = native_decide(rid, det.detect_php_webshell_body(body, headers, deep_len), native_tag_same, headers, ctx.host, uri,
              skipped, det.php_webshell_deep_why, body)
          end
        end
        if tag then
          local ttl = (dmode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_PHP_WEBSHELL_BODY:DEEP_" .. tag, ttl, dmode, RULE_IDS.rule_php_webshell_body_deep) then goto done end
        end
      end
    end
  end

-- ===== 420 (line 4141)
  do
    local f = ctx.body_facts
    local mode = rule_mode(CFG.rule_body_facts_glued, "logonly")
    if f and body_inspect_ok and mode ~= "disabled" and not spare[420] then
      -- NATIVE: stage 3 (CFG.native_source[420]), cfm_waf_native_request.lua.
      st[420] = (said[420] or f.glued) and "GLUED" or false
      if st[420] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:FACTS_GLUED", ttl, mode, RULE_IDS.rule_body_facts_glued) then goto done end
      end
    end
  end

-- ===== 614: the body's line (line 4283)
       -- native_req.source costs 2 us)
       and (type(CFG.native_source) ~= "table" or CFG.native_source[rid] ~= "lua") then
      local a = st.native and st.native ~= 0 and st.native.hits[rid]
      local p = body ~= "" and type(CFG.native_source) == "table" and native_request(headers) or nil
      local b = p and p.hits[rid]
      -- what the vhost, or the node, takes: 420 is that shape's own rule
      if b and b.tag == "BODY" and (skip_rule_ids and skip_rule_ids[420] or CFG.rule_body_facts_glued == "disabled") then
        b = nil
      end
      if a or b then
        local skip = { skip_rule_ids or native_req.NONE, critical_only }
        for _, h in ipairs({ a and { tag = a[1], ids = a[4], n = a[3], nr = st.native.nr } or false,
                             b and { tag = b.tag, ids = b.k, n = b.o, nr = p.nr, body = true } or false }) do
          local seen = h and native_unanswered(h, skip, h.body and legit_archive_upload, php_hostile_asset_upload)

-- ===== after 614: what the engine said nothing of (line 4309)
    native_silent_rules(st.native.nr, h and { ids = h[4], n = h[3] }, ctx.host, uri)
  end
  if body_inspect_ok and type(CFG.native_source) == "table" then
    local p, why = native_request(headers)
    if p then
      local h = p.hits[RULE_IDS.rule_unanswered]
      native_silent_rules(p.nr, h and { ids = h.k, n = h.o }, ctx.host, uri)
    -- 416 is every version's; else this worker has no engine, or is told not to ask it
    elseif CFG.native_source[416] ~= "lua" and native_ffi() and native.loaded(nil, 0, 416) ~= 0 then
      native_silent("body", why, ctx.host, uri)
    end
  end

-- ===== in _M.check(): the last of st's slots (line 4386)
               [10014] = 0, [10016] = 0, [10021] = 0, [10022] = 0, [10024] = 0, [10027] = 0, [10028] = 0,
               [10031] = 0, [10033] = 0, [10038] = 0, [10039] = 0, [10040] = 0, [10041] = 0, [10044] = 0,
               [10045] = 0, [418] = 0, [419] = 0, [420] = 0, [501] = 0, [502] = 0, [512] = 0 }

-- ===== the facts read by CFM (cfm.lua asked these two) (line 4736)
-- cfm.lua's reader of cfm-edge's body facts: the parsed $cfm_body_facts, or
-- nil when not reported (cfm_waf_detectors.parse_body_facts).
function _M.parse_body_facts(line)
  return det.parse_body_facts(line)
end

-- cfm.lua's question after a check on a body with facts: the id of a
-- body-PHP rule (det.BODY_FACTS_PREFILTER_RULES) that hit although the facts
-- hold no marker, or nil. What a facts pre-filter would have missed;
-- measurement only, off with body_facts_prefilter_log = false.
function _M.body_facts_prefilter_miss(f, hits)
  -- incomplete facts (cut=1, or hidden= parts with evidence the line could
  -- not list, cfm-edge #68) say nothing about what the body held
  if CFG.body_facts_prefilter_log == false or not f or f.any_hit or f.cut or f.incomplete then return nil end
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id and det.BODY_FACTS_PREFILTER_RULES[h.waf_rule_id] then
      return h.waf_rule_id
    end
  end
  return nil
end
