-- Fragments of configs/lua/cfm_waf.lua at ec53ca20: the sites of rules 501, 502 and 512 with
-- their Lua behind the engine, CFG.native_source with its reader, and the comparison (kind=waf_parity),
-- in its order: not a module, never loaded. Every line that went or was changed is here as it was,
-- but for the words "cfm-edge's engine alone (native_req.ALONE)" behind the other rules' sites.

-- ===== line 534
  -- Scan cap of the detectors here that read the start of a query or of a body
  -- without its Content-Type. The body-aware ones prefer body_scan_budget above
  -- via util.body_budget(headers).

-- ===== line 539
  -- How much of the path and of the query cfm-edge's engine reads, each, for most of the rules
  -- on them, whatever is written here (audit F30: more padding than that hides a payload). No
  -- rule here reads it any more.
  uri_scan_len      = 8192,

-- ===== line 567
  -- The native WAF engine (cfm-edge's cfm_waf_rules, NATIVE-WAF.md): per rule id, who
  -- decides. "native" (every rule of configs/cfm-waf.rules, filled in below): the engine, and
  -- the rule's Lua here runs only where it has no answer (an older cfm-edge, `cfm edge waf
  -- off`, a rule it did not load or report) and on the few
  -- requests that are compared all the same. "shadow": both run, the Lua decides, a
  -- disagreement is logged kind=waf_parity. "lua": this file alone.
  -- NATIVE: stage 3 since 2026-12-28 (all of them at native on the 8 nodes that night).
  -- 427, 428, 441 to 443 and 614 were made for the engine and have no Lua: "lua" switches them off.
  -- The Lua of native_req.ALONE's rules is gone (since 2026-12-29; edge-native/0008 and 0010 to
  -- 0013): the engine decides them whatever is written here, and reads as far as it ships to
  -- read, whatever max_scan_len and uri_scan_len say. What is left to switch are the rules that
  -- count: 501, 502 and 512.
  -- What stays in Lua of a rule at "native": the gates that only the host can answer (the
  -- RULES of cfm_waf_native_request.lua; 415's two waivers), the order, modes, excludes and bans.
  native_source = {},

-- ===== line 594
for id, r in pairs(MODES) do CFG[r.name], CFG.native_source[id] = r.mode, "native" end

-- ===== line 602
local NATIVE_ALONE = { 427, 428, 441, 442, 443, 614 }
local IS_ALONE = {}
for _, id in ipairs(NATIVE_ALONE) do IS_ALONE[id] = true end
_M.NATIVE_ALONE = NATIVE_ALONE -- cfm-edge's tools/waf-bench.sh: nothing to compare
local NATIVE_BODY = 32768

-- ===== line 617
      if k == "native_source" and type(v) == "table" then
        -- by rule: `native_source = { [501] = "shadow" }` moves that one and leaves
        -- the others where they ship
        for id, src in pairs(v) do
          if native_req.ALONE[id] then
            if src ~= "native" and ngx and ngx.log then
              ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua: native_source[", id, "] = ", tostring(src),
                " ignored: only cfm-edge's engine has this rule (its mode, or an exclude, turns it off)")
            end
          elseif CFG.native_source[id] and (src == "lua" or src == "shadow" or src == "native") then
            CFG.native_source[id] = src
          elseif ngx and ngx.log then
            ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua: native_source[", type(id), " ", tostring(id), "] = ",
              tostring(src), " ignored (the number of a rule in configs/cfm-waf.rules; lua, shadow or native)")
          end
        end
      elseif k == "native_source" and v ~= "lua" then
        -- the word "lua" takes every rule back to the Lua; no other word is one

-- ===== line 636
          ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua: native_source = ", tostring(v),
            " ignored (a table by rule, or \"lua\" for all of them)")

-- ===== line 660

  if det.BODY_CUT ~= NATIVE_BODY and type(CFG.native_source) == "table" then
    local n = 0
    for id, src in pairs(CFG.native_source) do
      if src == "native" and not IS_ALONE[id] and not native_req.ALONE[id] then
        CFG.native_source[id] = "shadow"; n = n + 1
      end
    end
    if n > 0 and ngx and ngx.log then
      ngx.log(ngx.ERR, "[cfm_waf] native_source: ", n, " rule(s) at native kept in shadow, the Lua decides: ",
        "CFM_WAF_BODY_MAX_LEN = ", tostring(det.BODY_CUT), ", not ", NATIVE_BODY)
    end
  end

-- ===== line 1162
  if not r or mode == "disabled" or native_req.source(id) ~= "native" then return false end

-- ===== line 1228
  for id in pairs(nr) do if not named[id] and (native_req.source(id) or "lua") ~= "lua" then left[#left + 1] = id end end

-- ===== line 1234
local PARITY_MAX = 30
local parity = { minute = -1, n = {} }
local function native_parity(id, lua_tag, native_tag, host, uri, why, body, headers, src)
  local m = math.floor((ngx and ngx.now and ngx.now() or 0) / 60)
  if m ~= parity.minute then parity.minute, parity.n = m, {} end
  parity.n[id] = (parity.n[id] or 0) + 1
  if parity.n[id] > PARITY_MAX then return end
  if ngx and ngx.log then
    local rid = ngx.var and ngx.var.request_id
    local tail = ""
    if why then
      local ok, w = pcall(why, body, headers)
      tail = " why=" .. native_clean(ok and w or "error", 200)
    end
    ngx.log(ngx.WARN, "[cfm_waf] kind=waf_parity rule=", id, " lua=", native_clean(lua_tag, 200),
      " native=", native_clean(native_tag, 200), " host=", native_clean(host, 128),
      " uri=", native_clean(uri, 256), " request_id=", native_clean(rid, 64),
      src == "native" and " src=native" or "", tail)
  end
end

native_req.init(CFG, det, util, native_parity, native_clean, native_silent)

-- ===== line 1327
local ALONE_FAMILY = { [427] = "WAF_PADDED:", [428] = "WAF_PADDED:" }

-- ===== line 1329
  for _, id in ipairs(ALONE_FAMILY[rid] and OWNERS[kind] or IN_B64) do
    if type(st[id]) == "string" then return true end -- 0: it did not run

-- ===== line 1357
  local shdict  = ctx.shdict

-- ===== line 1379
  -- site drops. None is of a kept family, so they do not count at all (no
  -- shdict).
  if critical_only then shdict = nil end

-- ===== line 1383
  -- cfm-edge's engine on the request and what we hold of its body: compared with the
  -- twins' answers (st[<rule id>], st.twin_hit) once this check is over.
  -- spare[<rule id>]: the engine found nothing, and at "native" that answer is enough, so
  -- the rule's twin does not run (cfm_waf_native_request.lua). In shadow it is empty.
  -- said[<rule id>]: what the engine found, as the twin would say it, and that is the rule's
  -- answer (nil: the twin's is asked, of a rule that has one).
  local spare, said = native_req.NONE, native_req.NONE
  st.native, spare, said = native_req.ask(ctx)

-- ===== line 2013
  -- (cfm-edge's engine alone, native_req.ALONE: it reads the zips of every upload.)

-- ===== line 2117
  -- ── 25) WP-specific auth checks ──────────────────────────────────────────
  -- The three burst detectors below take a host for their counter key and
  -- are passed nil, so they count per client ACROSS vhosts (key host "-";
  -- a client is its address, an IPv6 one its /64: cfm_selfip.count_key). That
  -- is how the fleet's thresholds were tuned: these calls used to read an
  -- undeclared global `host`, always nil, and a per-vhost key would let a
  -- spray split across a server's vhosts stay under every threshold.
  do
    local mode = rule_mode(CFG.rule_auth_wp_checks, "challenge")
    if mode ~= "disabled" and not spare[502] then
      local tag, what, n = nil, said[502], nil
      local over
      if what then
        -- a HEAD counts, and is a hit from the threshold on, or by itself
        local certain = not what:find(":COUNTS$")
        tag = what:match("^[^:]*")
        if tag == "AUTH_WP_LOGIN_HEAD" and shdict then over = native_req.over(st.native, 502, ctx) else over = false end
        if tag == "AUTH_WP_LOGIN_HEAD" and not over and not certain then tag = nil end
      end
      if over == nil then -- not the engine's to say, or it could not count: the Lua does
        tag, what, n = det.detect_wp_login_probe(uri, method, headers, ip, nil, shdict)
      end
      -- NATIVE: stage 3 (CFG.native_source[502]), cfm_waf_native_request.lua.
      st[502] = what or false
      if what then
        st.twin_hit, st.count = true, st.count or {}
        st.count[502] = n
      end
      if tag == "AUTH_WP_LOGIN_HEAD" then
        local ttl = CFG.auth_wp_login_head_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_auth_wp_checks) then goto done end
      elseif tag == "AUTH_WP_LOGIN_NO_UA_REF" then
        local ttl = CFG.auth_wp_login_noua_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_auth_wp_checks) then goto done end
      end
    end
  end

-- ===== line 2214
  -- ── 27) Generic XML-RPC POST burst ───────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_xmlrpc_post_burst, "block")
    if mode ~= "disabled" and not spare[512] and not st.pingback_skip_burst then
      local tag, what, n = nil, said[512], nil
      local over
      if what then
        if shdict then over = native_req.over(st.native, 512, ctx) else over = false end
        tag = over and what or nil
      end
      if over == nil then -- not the engine's to say, or it could not count: the Lua does
        tag, what, n = det.detect_xmlrpc_post_burst(ip, nil, uri, method, shdict, args, headers, body)
      end
      -- NATIVE: stage 3 (CFG.native_source[512]), cfm_waf_native_request.lua.
      if shdict then st[512] = what or false end
      if what then
        st.twin_hit, st.count = true, st.count or {}
        st.count[512] = n
      end
      if tag then
        local ttl = CFG.xmlrpc_post_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_xmlrpc_post_burst) then goto done end
      end
    end
  end

  -- ── 28) Generic auth endpoint burst ──────────────────────────────────────
  -- Counts credential submissions (detect_auth_burst). It used to skip every
  -- request whose client IP is the TCP peer, i.e. every direct client: the
  -- rule ran only behind a trusted proxy (Cloudflare). Direct clients now
  -- count too, capped at auth_burst_direct_mode (challenge_v2 since
  -- 2026-10-13, after a logonly burn-in). Proxied clients keep the rule's
  -- mode. The panel ports read no body (ctx.body_unread), so it never runs
  -- there, as before; cPanel's own login_log detector
  -- (internal/detectors/cpanel) bans failures.
  do
    local mode = rule_mode(CFG.rule_auth_burst, "challenge")
    if mode ~= "disabled" and not ctx.body_unread then
      local peer = ctx.peer or ""
      if peer == "" or ip == peer then
        -- An unknown value (a typo) is logonly, never a silent "disabled".
        local cap = CFG.auth_burst_direct_mode
        if not ACTION_SEVERITY[cap] then cap = "logonly" end
        if ACTION_SEVERITY[cap] < (ACTION_SEVERITY[mode] or 0) then mode = cap end
      end
      if mode ~= "disabled" and not spare[501] then
        local tag, what, n = nil, said[501], nil
        local over
        if what then
          if shdict then over = native_req.over(st.native, 501, ctx) else over = false end
          tag = over and what or nil
        end
        if over == nil then -- not the engine's to say, or it could not count: the Lua does
          tag, what, n = det.detect_auth_burst(ip, nil, uri, method, shdict, args, body, headers)
        end
        -- NATIVE: stage 3 (CFG.native_source[501]), cfm_waf_native_request.lua.
        if shdict then st[501] = what or false end
        if what then
          st.twin_hit, st.count = true, st.count or {}
          st.count[501] = n
        end
        if tag then
          local ttl = CFG.auth_ttl_sec or CFG.default_ttl_sec
          if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_auth_burst) then goto done end
        end
      end
    end
  end

-- ===== line 2394
  -- URI basename matches a known webshell name, as cfm-edge's engine says (alone:
  -- native_req.ALONE). Two confidence tiers: proper-noun names (c99.php, r57.php, wso.php, b374k.php …) route to

-- ===== line 3000
  -- (cfm-edge's engine alone, native_req.ALONE; its UPLOAD_PHP_TAG_CHANCE, a short tag that only

-- ===== line 3064
  if line and line.any and body_inspect_ok and not legit_archive_upload and type(CFG.native_source) == "table" then
    for _, rid in ipairs(NATIVE_ALONE) do

-- ===== line 3068
      if (near or far) and mode ~= "disabled" and rid ~= RULE_IDS.rule_unanswered -- that one is at ::done::
         and CFG.native_source[rid] ~= "lua" and not (critical_only or skip_rule_ids and skip_rule_ids[rid]) then

-- ===== line 3075
          if record((ALONE_FAMILY[rid] or "WAF_B64_INJECT:") .. hit.tag .. (near and "" or "_PAST"), ttl, mode, rid) then goto done end

-- ===== line 3316
    if mode ~= "disabled" and not (skip_rule_ids and skip_rule_ids[rid])
       -- (No call here: on every request, one of native_req.source costs 2 us)
       and (type(CFG.native_source) ~= "table" or CFG.native_source[rid] ~= "lua") then
      local a = st.native and st.native ~= 0 and st.native.hits[rid]

-- ===== line 3341
  if st.native and st.native ~= 0 then

-- ===== line 3412
  -- native_req's part, one slot per rule it compares (0: its twin did not run): a
  -- table with its slots there costs less than one that grows on every request
  local st = { native = false, twin_hit = false,
               [501] = 0, [502] = 0, [512] = 0 }

-- ===== line 3418
    if st.native then native_req.settle(st.native, st, ctx) end

-- ===== line 3421
  if st.native then native_req.raised() end
