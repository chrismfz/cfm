-- Fragments of configs/lua/cfm_waf.lua at abf00942 (where check() asked these rules, and the texts
-- made for them alone), in its order: not a module, never loaded.
--
-- The texts below stand between get_norm_ab() and get_php_fields(), which are still there, for the
-- CVE rules. All of them come back before a site does: a name without its `local` is a global of
-- the worker, and the next request is read with this one's text.

-- ===== the upvalues scan_str (get_scan_ua) and header_string, which nothing here used any more (line 35)
local scan_str      = util.scan_str
local header_string = util.header_string

-- ===== the texts made of the path, the query and the body: their locals, get_scan_ua and get_body_lc (line 1622)
  -- Pre-computed normalized scan strings, lazily initialised on first use.
  -- scan_str(uri,args) is shared by the SQLi rules and the RCE-marker ones.
  -- norm_args_body is shared by php_wrappers/ssrf/js_proto (3 rules).
  -- Without this, each rule independently calls normalize()+url_decode twice.
  local _scan_ua, _norm_ab, _body_lc, _norm_body
  -- Comment-stripped SQLi scan pair (sc, scw), memoized PER SURFACE so the
  -- three SQLi rules share one strip_sql_comments + '+'-collapse pass instead
  -- of recomputing it each (uri+args and args+body surfaces) — audit F30b.
  local _sqli_ua_sc, _sqli_ua_scw, _sqli_ab_sc, _sqli_ab_scw

  local function get_scan_ua()
    if not _scan_ua then _scan_ua = scan_str(uri, args) end
    return _scan_ua
  end

  -- lower(cap(body,max_scan_len)), shared by the five RCE-marker detectors
  -- (reverse_shell/persistence/rootkit/lolbin/coinminer) (audit F59).
  local function get_body_lc()
    if not _body_lc then _body_lc = lower(cap(body or "", CFG.max_scan_len)) end
    return _body_lc
  end

-- ===== get_norm_body (330's) (line 1652)
  -- The POST body alone, decoded like get_norm_ab's body side (JSON escapes,
  -- %xx twice, lowercase), for a rule the query must not feed (330: rule 302
  -- already reads the query).
  local function get_norm_body()
    if not _norm_body then
      local b = cap(body or "", util.body_budget(headers))
      if b ~= "" and b:find("\\", 1, true) then
        local ct = lower(util.header_string(headers["content-type"] or headers["Content-Type"]))
        if ct:find("json", 1, true) or b:find("^%s*[%[{]") then b = util.json_unescape_ascii(b) end
      end
      _norm_body = normalize(b)
    end
    return _norm_body
  end

-- ===== get_sqli_ua and get_sqli_ab (line 1700)
  -- Comment-stripped SQLi scan pair for each surface, computed once and shared
  -- by detect_sqli / detect_sqli_blind_lexical / detect_sqli_union_variant.
  -- Each returns (sc, scw): the strip_sql_comments output and its '+'-collapsed
  -- variant (see det.sqli_scan_strings). Previously every one of the three
  -- rules recomputed this on the SAME string — 3x the strip + gsub per surface
  -- per request. Called via the `det` table so it stays interceptable in tests.
  local function get_sqli_ua()
    if not _sqli_ua_sc then
      _sqli_ua_sc, _sqli_ua_scw = det.sqli_scan_strings(get_scan_ua(), true)
    end
    return _sqli_ua_sc, _sqli_ua_scw
  end
  local function get_sqli_ab()
    if not _sqli_ab_sc then
      _sqli_ab_sc, _sqli_ab_scw = det.sqli_scan_strings(get_norm_ab())
    end
    return _sqli_ab_sc, _sqli_ab_scw
  end

-- ===== 328 (line 2359)
  do
    local mode = rule_mode(CFG.rule_log4shell, "logonly")
    if mode ~= "disabled" and not spare[328] then
      local tag = said[328]
      if tag == nil then tag = det.detect_log4shell(args, body, headers, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[328]), cfm_waf_native_request.lua.
      st[328] = tag or false
      if tag then
        st.twin_hit = true
        -- The template-shaped tags stay logonly whatever the mode: a cleared
        -- customer's JS or template text can carry them, and WAF_CVE is
        -- high-risk and armed (a challenge-tier hit is a 403 and a ban).
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_CVE:LOG4SHELL:" .. tag, ttl, mode, RULE_IDS.rule_log4shell)
      end
    end
  end

-- ===== 305 (line 2394)
  do
    local mode = rule_mode(CFG.rule_php_wrappers, "logonly")
    if mode ~= "disabled" and not spare[305] then
      local tag = said[305]
      if tag == nil then tag = det.detect_php_wrappers(args, body, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[305]), cfm_waf_native_request.lua.
      st[305] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_PHP_WRAPPER:" .. tag, ttl, mode, RULE_IDS.rule_php_wrappers) then goto done end
      end
    end
  end

-- ===== 601 (line 2424)
  do
    local mode = rule_mode(CFG.rule_ctrl_chars, "logonly")
    if mode ~= "disabled" and not spare[601] then
      -- NATIVE: stage 3 (CFG.native_source[601]), cfm_waf_native_request.lua.
      st[601] = false
      if said[601] or det.detect_ctrl_chars(args, body, headers, uri) then
        st[601], st.twin_hit = "CTRL_CHARS", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CTRL_CHARS", ttl, mode, RULE_IDS.rule_ctrl_chars) then goto done end
      end
    end
  end

-- ===== 701 (line 2438)
  do
    local mode = rule_mode(CFG.rule_ssrf, "challenge")
    if mode ~= "disabled" and not spare[701] then
      local tag = said[701]
      local admin = uri:find("^/wp%-admin/", 1, false) ~= nil
      if tag == nil then
        tag = det.detect_ssrf_proto(args, body, get_norm_ab())
        -- less what ordinary content carries
        if tag then tag = det.ssrf_proto_tag(tag, get_norm_ab(), admin) end
      end
      -- WP All Import (`pmxi-*`), WPvivid, UpdraftPlus, BackWPup, and
      -- similar plugins legitimately store `ftp://` URLs as plugin
      -- configuration. The admin then revisits those settings pages and
      -- the saved URL is echoed in query strings / hidden form fields,
      -- which trips SSRF_FTP — but the FTP URL is plugin state, not an
      -- attacker-controlled fetch target. Suppress that one tag on
      -- /wp-admin/ paths; the other SSRF tags (FILE, GOPHER, DICT,
      -- LDAP, TFTP, STRATUM, SFTP, IP-obfuscation flavours) still fire
      -- because no benign WP plugin stores those.
      if admin and tag == "SSRF_FTP" then tag = nil end
      -- NATIVE: stage 3 (CFG.native_source[701]), cfm_waf_native_request.lua.
      st[701] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SSRF:" .. tag, ttl, mode, RULE_IDS.rule_ssrf) then goto done end
      end
    end
  end

-- ===== 301 (line 2755)
  do
    local mode = rule_mode(CFG.rule_sqli, "challenge")
    if mode ~= "disabled" and not spare[301] then
      -- URI + query args (cheap, every request).
      local hit = said[301] or det.detect_sqli(get_sqli_ua())
      -- The probe shapes measured on the fleet's queries (2026-11-18):
      -- path + query only, never the body.
        or det.detect_sqli_probe(get_sqli_ua())
      -- Plus the POST body: form-field SQLi (e.g. a WHMCS ticket subject/
      -- message submitted as application/x-www-form-urlencoded) lands in
      -- the body, which uri+args does not cover. get_sqli_ab reuses the
      -- already-budgeted args+body scan string (get_norm_ab) and memoizes the
      -- comment-strip so the three SQLi rules share it (F30b).
      if not hit and body_inspect_ok then
        hit = det.detect_sqli(get_sqli_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[301]), cfm_waf_native_request.lua.
      st[301] = false
      if hit then
        st[301], st.twin_hit = "SQLI", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SQLI", ttl, mode, RULE_IDS.rule_sqli) then goto done end
      end
    end
  end

-- ===== 309 (line 2788)
  do
    local mode = rule_mode(CFG.rule_sqli_blind_lexical, "block")
    if mode ~= "disabled" and not spare[309] then
      local hit = said[309] or det.detect_sqli_blind_lexical(get_sqli_ua())
      if not hit and body_inspect_ok then
        hit = det.detect_sqli_blind_lexical(get_sqli_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[309]), cfm_waf_native_request.lua.
      st[309] = false
      if hit then
        st[309], st.twin_hit = "SQLI_LEXICAL", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SQLI_LEXICAL", ttl, mode, RULE_IDS.rule_sqli_blind_lexical) then goto done end
      end
    end
  end

-- ===== 318 (line 2816)
  do
    local mode = rule_mode(CFG.rule_superglobal_override, "logonly")
    if mode ~= "disabled" and not spare[318] then
      local tag = said[318]
      if tag == nil then tag = det.detect_superglobal_override(uri, args, get_scan_ua()) end
      if not tag and body_inspect_ok then
        tag = det.detect_superglobal_override(uri, args, get_norm_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[318]), cfm_waf_native_request.lua.
      st[318] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SUPERGLOBAL:" .. tag, ttl, mode, RULE_IDS.rule_superglobal_override) then goto done end
      end
    end
  end

-- ===== 307 (line 2839)
  do
    local mode = rule_mode(CFG.rule_xxe, "logonly")
    if mode ~= "disabled" and not spare[307] and body_inspect_ok then
      local by = said[307]
      local tag = by and by:match("^[^+]*")
      if by == nil then tag = det.detect_xxe(body, headers) end
      -- The detector is loose (a DOCTYPE and the word `system` anywhere; an
      -- ENTITY and `public` anywhere): an Illustrator SVG's internal
      -- entities match it. A block needs an external entity declaration
      -- (`<!ENTITY x SYSTEM "…">` / `PUBLIC "…"`); the rest stays challenge_v2.
      local external
      if by then external = by ~= tag else external = tag and det.xxe_external_entity(body) end
      -- NATIVE: stage 3 (CFG.native_source[307]), cfm_waf_native_request.lua.
      st[307] = tag and (external and tag .. "+EXTERNAL" or tag) or false
      if tag then st.twin_hit = true end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_XXE:" .. tag, ttl, mode, RULE_IDS.rule_xxe) then goto done end
      end
    end
  end

-- ===== 605 (line 2862)
  do
    local mode = rule_mode(CFG.rule_crlf_injection, "logonly")
    if mode ~= "disabled" and not spare[605] then
      local tag = said[605]
      if tag == nil then tag = det.detect_crlf_injection(args, body) end
      -- NATIVE: stage 3 (CFG.native_source[605]), cfm_waf_native_request.lua.
      st[605] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CRLF:" .. tag, ttl, mode, RULE_IDS.rule_crlf_injection) then goto done end
      end
    end
  end

-- ===== 606 (line 2878)
  do
    local mode = rule_mode(CFG.rule_http_smuggling, "logonly")
    if mode ~= "disabled" and not spare[606] then
      local tag = said[606]
      if tag == nil then tag = det.detect_http_smuggling(args, body) end
      -- NATIVE: stage 3 (CFG.native_source[606]), cfm_waf_native_request.lua.
      st[606] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HTTP_SMUGGLING:" .. tag, ttl, mode, RULE_IDS.rule_http_smuggling) then goto done end
      end
    end
  end

-- ===== 510 and 511 (line 2933)
  do
    local xtag, real_pingback = nil, false
    if said[510] ~= nil then
      xtag = said[510] or said[511]
      real_pingback = xtag ~= nil and xtag:find(":REAL$") ~= nil
      xtag = xtag and xtag:match("^[^:]*")
    elseif not spare[510] and not det.is_known_legit_xmlrpc(uri, args, headers, body, ip) then
      xtag, real_pingback = det.detect_xmlrpc_probe(uri, method, body, ip, args, headers)
    end
    -- NATIVE: stage 3 (CFG.native_source[510] / [511]), cfm_waf_native_request.lua.
    if rule_mode(CFG.rule_xmlrpc_multicall, "block") ~= "disabled" then st[510] = false end
    if rule_mode(CFG.rule_xmlrpc_pingback, "block") ~= "disabled" then st[511] = false end
    if xtag then
      st.twin_hit = true
      if xtag == "AUTH_WP_XMLRPC_PINGBACK" then
        if st[511] == false then st[511] = xtag .. (real_pingback and ":REAL" or "") end
      elseif st[510] == false then
        st[510] = xtag
      end
    end

    if xtag == "AUTH_WP_XMLRPC_MULTICALL" then
      local mode = rule_mode(CFG.rule_xmlrpc_multicall, "block")
      if mode ~= "disabled" then
        local ttl = CFG.auth_xmlrpc_multicall_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. xtag, ttl, mode, RULE_IDS.rule_xmlrpc_multicall) then goto done end
      end
    elseif xtag == "AUTH_WP_XMLRPC_PINGBACK" then
      local mode = rule_mode(CFG.rule_xmlrpc_pingback, "block")
      if mode ~= "disabled" then
        -- A real pingback is a call WordPress (IXR) dispatches to
        -- pingback.ping: the LAST method name. The detector also fires on
        -- the words anywhere in the first 2 KB, which any XML-RPC call can
        -- carry as a param; such a request is still a 511 block, but it
        -- counts toward 512 below and keeps the long IP block, or adding the
        -- words would buy a credential sprayer out of every ban now that
        -- 511's own is held.
        local ttl = CFG.auth_xmlrpc_pingback_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        local excluded = critical_only or (skip_rule_ids and skip_rule_ids[RULE_IDS.rule_xmlrpc_pingback])
        -- A real pingback that 511 STOPS here (block, challenge,
        -- challenge_v2; a server never solves a challenge) never reaches
        -- PHP. It stops this request only: its IP decision is block_ttl_sec
        -- (10 s), not the 30 min that 403'd / challenged every request from
        -- the sender's (shared hosting) server on every vhost here, and it
        -- skips 512 below (a block used to end evaluation before 512
        -- counted; a ban for a request that never ran is the incident this
        -- hold fixes). A pingback 511 lets through (logonly, excluded)
        -- reaches WordPress and counts toward 512 as it always did.
        if real_pingback and not excluded
           and (ACTION_SEVERITY[mode] or 0) > (ACTION_SEVERITY.logonly or 0) then
          ttl = CFG.block_ttl_sec or ttl
          st.pingback_skip_burst = true
        end
        -- A block is recorded late (see "XML-RPC pingback block, deferred"):
        -- its autoblock is held in code (RULE_511 = 0), and as the first
        -- block hit it would own the headline and shadow an armed rule on
        -- the same body (a serialized object, 329).
        if mode == "block" and not excluded then
          st.xmlrpc_pingback = { reason = "WAF_AUTH_BURST:" .. xtag, ttl = ttl }
        else
          record("WAF_AUTH_BURST:" .. xtag, ttl, mode, RULE_IDS.rule_xmlrpc_pingback)
        end
      end
    elseif xtag == "AUTH_WP_XMLRPC_HIDDEN_METHOD" then
      -- A ≥32 KB call with no method name in the part the edge reads
      -- (padding past waf_body_max_len). New (2026-10-09): reported under
      -- 510 at logonly whatever 510's mode, for a burn-in before it blocks.
      if rule_mode(CFG.rule_xmlrpc_multicall, "block") ~= "disabled" then
        record("WAF_AUTH_BURST:" .. xtag, CFG.default_ttl_sec, "logonly", RULE_IDS.rule_xmlrpc_multicall)
      end
    end
  end

-- ===== the end of the comment above 329 and 333 (line 3129)
  -- not the route (FP 2026-09-21; see is_joomla_autoupdate_request).

-- ===== 329 and 333 (line 3130)
  do
    local mode = rule_mode(CFG.rule_php_object_injection, "block")
    local mode_cookie = rule_mode(CFG.rule_php_object_injection_wp_cookie, "block")
    local wp_cookie = lower(cookie):find("wordpress_logged_in_", 1, true) ~= nil
    -- 333 is never stronger than 329: an operator's 329 exclude (per vhost,
    -- a site owner's rule exclude) or a weaker 329 mode silenced the cookie
    -- case before 333 existed, and must still.
    if skip_rule_ids and skip_rule_ids[RULE_IDS.rule_php_object_injection] then
      mode_cookie = "disabled"
    elseif (ACTION_SEVERITY[mode] or 0) < (ACTION_SEVERITY[mode_cookie] or 0) then
      mode_cookie = mode
    end
    -- NATIVE: stage 3 (CFG.native_source[329] / [333]), cfm_waf_native_request.lua.
    if mode ~= "disabled" then st[329] = false end
    if mode_cookie ~= "disabled" then st[333] = false end
    if ((wp_cookie and mode_cookie ~= "disabled") or (not wp_cookie and mode ~= "disabled"))
       and not spare[329]
       and not det.is_akeeba_restore_endpoint(uri)
       and not det.is_joomla_autoupdate_request(uri, args, body, headers) then
      local tag = said[wp_cookie and 333 or 329]
      if tag == nil then
        tag = det.detect_php_object_injection(get_norm_ab(), args, body)
        -- WP All Import's upload of a product export (333 only: 329's request
        -- has no login, so it is not the plugin's screen).
        if tag and wp_cookie and det.is_wp_all_import_upload(uri, m_lower, args, body, headers) then tag = nil end
      end
      if tag then st[wp_cookie and 333 or 329], st.twin_hit = tag, true end
      if tag and wp_cookie then
        -- Rule 333. A block is deferred (late group / ::done::); a logonly
        -- or challenge mode is recorded at ::done::, last: as the first
        -- logonly hit it would take the headline (and the push) from every
        -- later logonly rule.
        st.php_obj_cookie = {
          reason = "WAF_RCE:PHP_OBJECT_INJECTION:" .. tag .. ":WP_LOGGED_IN",
          ttl = (mode_cookie == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec,
          action = mode_cookie,
        }
        tag = nil
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:PHP_OBJECT_INJECTION:" .. tag, ttl, mode, RULE_IDS.rule_php_object_injection) then goto done end
      end
    end
  end

-- ===== 304 (line 3184)
  do
    local mode = rule_mode(CFG.rule_b64_injection, "logonly")
    if mode ~= "disabled" and not spare[304] and body_inspect_ok then
      local tag = said[304]
      if tag == nil then tag = det.detect_b64_injection(body) end
      -- NATIVE: stage 3 (CFG.native_source[304]), cfm_waf_native_request.lua.
      st[304] = tag or false
      if tag then
        st.twin_hit = true
        -- F13: the B64_OBJ_INJECT sub-rule was dead (a Lua `%b` balanced-match
        -- typo) until this release. Reviving a previously-silent sub-rule straight
        -- into the scanner's challenge tier could FP-challenge legit apps that
        -- base64(serialize($obj)) into a POST body, so this ONE tag burns in at
        -- logonly first (cap the effective mode at logonly). Promote to challenge
        -- after watching hit-rates. Mirrors the F11 rule-438 burn-in split.
        -- `mode ~= "disabled"` already gates the outer block, so disabling rule 304
        -- still silences this tag too. Safe against tier-downgrade: the detector
        -- returns B64_OBJ_INJECT only as a DEFERRED fallback (see
        -- detect_b64_injection), so a hostile sibling (eval/system/union-select)
        -- anywhere in the body always wins first and keeps the rule's real tier —
        -- an object marker can't be used to shadow it down to logonly.
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_B64_INJECT:" .. tag, ttl, mode, RULE_IDS.rule_b64_injection) then goto done end
      end
    end
  end

-- ===== 338 (line 3212)
  do
    local mode = rule_mode(CFG.rule_b64_nested, "logonly")
    if mode ~= "disabled" and not spare[338] then
      local tag = said[338]
      if tag == nil then tag = det.detect_b64_nested(m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[338]), cfm_waf_native_request.lua.
      st[338] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_B64_INJECT:" .. tag, ttl, mode, RULE_IDS.rule_b64_nested) then goto done end
      end
    end
  end

-- ===== 322 (line 3254)
  do
    local mode = rule_mode(CFG.rule_reverse_shell, "logonly")
    if mode ~= "disabled" and not spare[322] then
      local tag = said[322]
      if tag == nil then tag = det.detect_reverse_shell(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[322]), cfm_waf_native_request.lua.
      st[322] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:REVERSE_SHELL:" .. tag, ttl, mode, RULE_IDS.rule_reverse_shell) then goto done end
      end
    end
  end

-- ===== 323 (line 3282)
  do
    local mode = rule_mode(CFG.rule_persistence, "logonly")
    if mode ~= "disabled" and not spare[323] then
      local tag = said[323]
      if tag == nil then tag = det.detect_persistence(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[323]), cfm_waf_native_request.lua.
      st[323] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:PERSISTENCE:" .. tag, ttl, mode, RULE_IDS.rule_persistence) then goto done end
      end
    end
  end

-- ===== 324 (line 3299)
  do
    local mode = rule_mode(CFG.rule_rootkit_artifacts, "logonly")
    if mode ~= "disabled" and not spare[324] then
      local tag = said[324]
      if tag == nil then tag = det.detect_rootkit_artifacts(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[324]), cfm_waf_native_request.lua.
      st[324] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:ROOTKIT:" .. tag, ttl, mode, RULE_IDS.rule_rootkit_artifacts) then goto done end
      end
    end
  end

-- ===== 325 (line 3319)
  do
    local mode = rule_mode(CFG.rule_lolbin, "logonly")
    if mode ~= "disabled" and not spare[325] then
      local tag = said[325]
      if tag == nil then tag = det.detect_lolbin(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[325]), cfm_waf_native_request.lua.
      st[325] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:LOLBIN:" .. tag, ttl, mode, RULE_IDS.rule_lolbin) then goto done end
      end
    end
  end

-- ===== 326 (line 3340)
  do
    local mode = rule_mode(CFG.rule_java_deserialize, "logonly")
    if mode ~= "disabled" and not spare[326] then
      local tag = said[326]
      if tag == nil then tag = det.detect_java_deserialize(headers, args, body) end
      -- NATIVE: stage 3 (CFG.native_source[326]), cfm_waf_native_request.lua.
      st[326] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:JAVA_DESERIALIZE:" .. tag, ttl, mode, RULE_IDS.rule_java_deserialize) then goto done end
      end
    end
  end

-- ===== 702 (line 3360)
  do
    local mode = rule_mode(CFG.rule_c2_tunnel, "logonly")
    if mode ~= "disabled" and not spare[702] then
      local tag = said[702]
      if tag == nil then
        -- The query-only tokens (raw GitHub / Gist) read the query to the same
        -- cap get_norm_ab gives it (the body budget or the request-line budget,
        -- whichever is larger), not max_scan_len: 2 KB of query padding must not
        -- push the URL out of reach.
        local na = normalize(cap(args or "", CFG.max_scan_len))
        if #(args or "") > CFG.max_scan_len then
          local acap = util.body_budget(headers)
          local ucap = util.uri_scan_cap()
          if ucap > acap then acap = ucap end
          if acap > CFG.max_scan_len then na = normalize(cap(args, acap)) end
        end
        tag = det.detect_c2_tunnel(args, body, get_norm_ab(), na)
      end
      -- NATIVE: stage 3 (CFG.native_source[702]), cfm_waf_native_request.lua.
      st[702] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_C2:TUNNEL:" .. tag, ttl, mode, RULE_IDS.rule_c2_tunnel) then goto done end
      end
    end
  end

-- ===== 327 (line 3392)
  do
    local mode = rule_mode(CFG.rule_coinminer, "logonly")
    if mode ~= "disabled" and not spare[327] then
      local tag = said[327]
      if tag == nil then tag = det.detect_coinminer(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[327]), cfm_waf_native_request.lua.
      st[327] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:COINMINER:" .. tag, ttl, mode, RULE_IDS.rule_coinminer) then goto done end
      end
    end
  end

-- ===== 330 (line 3663)
  do
    local mode = rule_mode(CFG.rule_xss_body, "logonly")
    if mode ~= "disabled" and not spare[330] and body_inspect_ok and not det.xss_body_admin_request(uri, cookie, headers, ctx.host) then
      local tag = said[330]
      if tag == nil then
        tag = det.detect_xss_body(get_norm_body())
        if tag and det.xss_body_own_client(uri, headers, ctx.host) then tag = nil end
      end
      -- NATIVE: stage 3 (CFG.native_source[330]), cfm_waf_native_request.lua.
      st[330] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_XSS_BODY:" .. tag, ttl, mode, RULE_IDS.rule_xss_body) then goto done end
      end
    end
  end

-- ===== 440 (line 4122)
  do
    local mode = rule_mode(CFG.rule_plugin_dropper_cmd, "block")
    if mode ~= "disabled" and not spare[440] then
      local tag = said[440]
      if tag == nil then tag = det.detect_plugin_dropper_cmd(uri, method, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[440]), cfm_waf_native_request.lua.
      st[440] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:PLUGIN_CMD:" .. tag, ttl, mode, RULE_IDS.rule_plugin_dropper_cmd) then goto done end
      end
    end
  end

-- ===== 319 (line 4148)
  do
    local mode = rule_mode(CFG.rule_sqli_union_variant, "challenge")
    if mode ~= "disabled" and not spare[319] then
      local hit = said[319] or det.detect_sqli_union_variant(get_sqli_ua())
      if not hit and body_inspect_ok then
        hit = det.detect_sqli_union_variant(get_sqli_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[319]), cfm_waf_native_request.lua.
      st[319] = false
      if hit then
        st[319], st.twin_hit = "SQLI_UNION_VARIANT", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SQLI_UNION_VARIANT", ttl, mode, RULE_IDS.rule_sqli_union_variant) then goto done end
      end
    end
  end

-- ===== 303 (line 4170)
  do
    local mode = rule_mode(CFG.rule_js_proto, "logonly")
    if mode ~= "disabled" and not spare[303] then
      local tag = said[303]
      if tag == nil then tag = det.detect_js_proto(args, body, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[303]), cfm_waf_native_request.lua.
      st[303] = tag or false
      if tag then st.twin_hit = true end
      -- Only the __proto__ leg was measured (all 18 917 burn-in hits): the
      -- constructor + .prototype leg is ordinary JavaScript source too, so it
      -- stays at challenge_v2 under a block mode.
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_JS_PROTO:" .. tag, ttl, mode, RULE_IDS.rule_js_proto) then goto done end
      end
    end
  end

-- ===== 331 (line 4378)
  do
    local mode = rule_mode(CFG.rule_shell_write_exec, "block")
    if mode ~= "disabled" and not spare[331] then
      local tag = said[331]
      if tag == nil then tag = det.detect_shell_write_exec(get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[331]), cfm_waf_native_request.lua.
      st[331] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:SHELL_" .. tag, ttl, mode, RULE_IDS.rule_shell_write_exec) then goto done end
      end
    end
  end
