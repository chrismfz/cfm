-- Fragments of configs/lua/cfm_waf.lua at b4056124 (where check() asked these rules, and the texts
-- made for them alone), in its order: not a module, never loaded.

-- ===== an upvalue of the texts below (line 36)
local strip_data_uri = util.strip_data_uri

-- ===== the declaration of the locals they are kept in, one set a request (line 1628)
  local _scan_ua, _scan_ua_nodata, _norm_ab, _norm_args, _norm_args_wide, _body_lc, _norm_body

-- ===== the texts of 302, 306, 310, 312 to 317, 335, 339 and 801 (line 1639)
  -- Same URI+args scan surface, but with an embedded `data:` URI in the PATH
  -- truncated at the scheme (strip_data_uri). Used ONLY by XSS (302): a data:
  -- payload's inline on…=/<script (incl. slashless/empty-mime data: URIs the
  -- detector's own uri_is_data_uri_path guard doesn't cover) would false-positive
  -- reflected-XSS. RCE (320) deliberately scans the RAW surface instead — its
  -- structural markers (${jndi:…}, ;wget/;curl) must stay full-surface so a data:
  -- prefix can't smuggle them past a block-tier rule, and its lone base64 FP is
  -- already paren-anchored + inline-gated. Structural rules (traversal/long-path)
  -- likewise keep get_scan_ua() (the RAW uri) so a data:-prefixed ../ can't slip.
  local function get_scan_ua_nodata()
    if not _scan_ua_nodata then
      local u = strip_data_uri(uri)
      -- No data: URI in the path (the overwhelming common case) → the stripped
      -- surface is byte-identical to the raw one, so reuse the memoized
      -- get_scan_ua() instead of paying a second normalize pass per request.
      if u == uri then
        _scan_ua_nodata = get_scan_ua()
      else
        _scan_ua_nodata = scan_str(u, args)
      end
    end
    return _scan_ua_nodata
  end

  -- args-only normalize, shared by cmd_param_key/cmd_payload/debug_toggles/
  -- php_serialize (audit F58) — each used to recompute it per request.
  -- Must use CFG.max_scan_len (the detectors' cap), which is the SAME CFG object
  -- passed to det.init, so the memoized string is byte-identical to theirs.
  local function get_norm_args()
    if not _norm_args then _norm_args = normalize(cap(args or "", CFG.max_scan_len)) end
    return _norm_args
  end
  -- The same, to the request-line budget (uri_scan_len): for a rule whose
  -- payload query padding would otherwise push past max_scan_len (306).
  local function get_norm_args_wide()
    if not _norm_args_wide then
      if #(args or "") <= CFG.max_scan_len then _norm_args_wide = get_norm_args()
      else
        local n = util.uri_scan_cap()
        if n <= CFG.max_scan_len then _norm_args_wide = get_norm_args()  -- never narrower
        else _norm_args_wide = normalize(cap(args, n)) end
      end
    end
    return _norm_args_wide
  end


-- ===== 201 (line 2102)
  do
    local mode = rule_mode(CFG.rule_bad_ua, "logonly")
    if mode ~= "disabled" and not spare[201] then
      local score, tag
      if said[201] then
        tag, score = said[201]:match("^(.*):score=(%d+)$")
        score = tonumber(score)
      else
        score, tag = det.detect_bad_ua_scored(headers, uri, method, args)
      end
      local threshold = tonumber(CFG.bad_ua_min_score) or 4
      -- NATIVE: stage 3 (CFG.native_source[201]), cfm_waf_native_request.lua.
      st[201] = false
      if score >= threshold then
        st[201], st.twin_hit = tag .. ":score=" .. score, true
        -- score >= 99 is reserved by detect_bad_ua_scored() for deterministic,
        -- high-confidence scanner / synthetic-client identities. A challenge
        -- has no security value for these hits, so challenge-tier rule 201
        -- promotes this hit only to block. Keep an explicit logonly override
        -- audit-only, and preserve an explicit block override for all scores.
        -- The same for a secret's path (URI_ENV, URI_GIT, a configuration or
        -- backup file) asked for with an empty User-Agent or a script's: ~9,300
        -- requests in the logs of 8 nodes, no visitor (ledger, 2026-12-28).
        -- Not on a panel's own ports or paths: there a script fetches a backup
        -- (/cpsess<N>/getsqlbackup/), as 104 knows.
        local action = mode
        local secret = tag:find("URI_", 1, true) and not ctx.body_unread
          and not uri:find("^/cpsess%d+/") and not uri:find("^/get%l*backup/")
        if (score >= 99 or secret) and mode ~= "logonly" then
          action = "block"
        end
        local ttl = (action == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = "WAF_BAD_UA:" .. tag .. ":score=" .. score
        -- A block is recorded late (before traversal, see "Bad UA block,
        -- deferred" below): WAF_BAD_UA has no block-tier rule, so its
        -- autoblock is not armed, and as the first block hit it owned the
        -- headline and `goto done` skipped the armed families. `sqlmap` with
        -- a SQLi payload lost the 6h ban and the alert; a CVE probe from
        -- nuclei lost the WAF/CVE alert.
        if action == "block" then
          -- a secret's path waits longer: 104 (late too) names what was asked for
          st.bad_ua = { reason = reason, ttl = ttl, last = score < 99 and mode ~= "block" }
        else
          record(reason, ttl, action, RULE_IDS.rule_bad_ua)
        end
      end
    end
  end

-- ===== 202 (line 2155)
  do
    local mode = rule_mode(CFG.rule_ua_quoted, "logonly")
    if mode ~= "disabled" and not spare[202] then
      local tag = said[202]
      if tag == nil then tag = det.detect_quoted_ua(headers) end
      -- NATIVE: stage 3 (CFG.native_source[202]), cfm_waf_native_request.lua.
      st[202] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UA_QUOTED:" .. tag, ttl, mode, RULE_IDS.rule_ua_quoted) then goto done end
      end
    end
  end

-- ===== 603 (line 2171)
  do
    local mode = rule_mode(CFG.rule_header_vulns, "logonly")
    if mode ~= "disabled" and not spare[603] then
      local tag = said[603]
      if tag == nil then tag = det.detect_header_vulns(headers, uri, method) end
      -- NATIVE: stage 3 (CFG.native_source[603]), cfm_waf_native_request.lua.
      st[603] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HEADER_VULN:" .. tag, ttl, mode, RULE_IDS.rule_header_vulns) then goto done end
      end
    end
  end

-- ===== 321 (line 2187)
  do
    local mode = rule_mode(CFG.rule_proxy_header_sqli, "logonly")
    if mode ~= "disabled" and not spare[321] then
      local tag = said[321]
      if tag == nil then tag = det.detect_proxy_header_sqli(headers) end
      -- NATIVE: stage 3 (CFG.native_source[321]), cfm_waf_native_request.lua.
      st[321] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_PROXY_HDR:" .. tag, ttl, mode, RULE_IDS.rule_proxy_header_sqli)
      end
    end
  end

-- ===== 604 (line 2429)
  do
    local mode = rule_mode(CFG.rule_content_type_anomaly, "logonly")
    if mode ~= "disabled" and not spare[604] then
      local tag = said[604]
      if tag == nil then tag = det.detect_content_type_anomaly(headers) end
      -- NATIVE: stage 3 (CFG.native_source[604]), cfm_waf_native_request.lua.
      st[604] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CT_ANOMALY:" .. tag, ttl, mode, RULE_IDS.rule_content_type_anomaly) then goto done end
      end
    end
  end

-- ===== why 320 reads the path as it is (line 2445)
  -- RCE scans the RAW surface (get_scan_ua), NOT the data:-stripped one. Its
  -- structural markers (${jndi:…}, ;wget/;curl/|bash) are never valid inside a
  -- base64/image/JS data: payload, so they MUST stay full-surface — otherwise a
  -- data: path prefix (`/data:image/x,${jndi:…}`) evades this block-tier rule.
  -- detect_rce already suppresses the one real data: FP (a base64 blob whose
  -- letters spell eval/exec/system) surgically: that branch is paren-anchored
  -- (`eval(` can't occur in base64) AND inline-gated on uri_is_data_uri_path, so
  -- the raw surface needs no outer strip here.

-- ===== 320 (line 2453)
  do
    local mode = rule_mode(CFG.rule_rce, "block")
    -- A raw `+` in the query string read as the space it is there
    -- (`;wget+http://…`), as PHP reads it: normalize() leaves it as is. The
    -- path's `+`, and a `%2B`, stay a literal plus. This rule's markers only.
    -- Rebuilt only when a raw `+` could matter: every marker that has a space
    -- also has a `;` or `|`, so a scan without one needs no second pass.
    if mode ~= "disabled" and not spare[320] then
      local rce_s = get_scan_ua()
      if not said[320] and (args or ""):find("+", 1, true) and rce_s:find("[;|]") then
        rce_s = util.scan_str(uri, (args:gsub("%+", " ")))
      end
      -- NATIVE: stage 3 (CFG.native_source[320]), cfm_waf_native_request.lua.
      st[320] = (said[320] or det.detect_rce(uri, args, rce_s)) and "RCE" or false
      if st[320] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        ttl, mode = mode_ttl_action(mode, ttl)
        if record("WAF_RCE", ttl, mode, RULE_IDS.rule_rce) then goto done end
      end
    end
  end

-- ===== 308 (line 2498)
  do
    local mode = rule_mode(CFG.rule_shellshock, "logonly")
    if mode ~= "disabled" and not spare[308] then
      local tag = said[308]
      if tag == nil then tag = det.detect_shellshock(headers, uri) end
      -- NATIVE: stage 3 (CFG.native_source[308]), cfm_waf_native_request.lua.
      st[308] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_SHELLSHOCK:" .. tag, ttl, mode, RULE_IDS.rule_shellshock)
      end
    end
  end

-- ===== 607 (line 2514)
  do
    local mode = rule_mode(CFG.rule_exploit_methods, "challenge")
    if mode ~= "disabled" and not spare[607] then
      local maction, mtag = "block", said[607]
      if mtag == nil then maction, mtag = det.detect_exploit_method(method) end
      -- NATIVE: stage 3 (CFG.native_source[607]), cfm_waf_native_request.lua.
      st[607] = mtag or false
      if mtag then st.twin_hit = true end
      local reason = mtag and ("WAF_EXPLOIT_METHOD:" .. mtag) or "WAF_EXPLOIT_METHOD"
      if maction == "block" then
        local final = (mode == "logonly") and "logonly" or "block"
        local ttl = (final == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record(reason, ttl, final, RULE_IDS.rule_exploit_methods) then goto done end
      elseif maction == "challenge" then
        local final = (mode == "block") and "block" or mode
        local ttl = (final == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record(reason, ttl, final, RULE_IDS.rule_exploit_methods) then goto done end
      end
    end
  end

-- ===== 302 (line 2890)
  do
    local mode = rule_mode(CFG.rule_xss, "challenge")
    if mode ~= "disabled" and not spare[302] then
      -- NATIVE: stage 3 (CFG.native_source[302]), cfm_waf_native_request.lua.
      st[302] = (said[302] or det.detect_xss(uri, args, get_scan_ua_nodata())) and "XSS" or false
      if st[302] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_XSS", ttl, mode, RULE_IDS.rule_xss) then goto done end
      end
    end
  end

-- ===== 310 (line 3226)
  do
    local mode = rule_mode(CFG.rule_cmd_params, "logonly")
    if mode ~= "disabled" and not spare[310] then
      local tag = said[310]
      if tag == nil then tag = det.detect_cmd_param_key(args, get_norm_args(), uri) end
      -- NATIVE: stage 3 (CFG.native_source[310]), cfm_waf_native_request.lua.
      st[310] = tag or false
      if tag then
        st.twin_hit = true
        record("WAF_CMD_PARAM:" .. tag, (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec, mode, RULE_IDS.rule_cmd_params)
      end
    end
  end

-- ===== 312 (line 3241)
  if not spare[312] then
    local tag = said[312] or said[313] or said[314] or said[315] or said[316] or said[317]
    if tag == nil then tag = det.detect_cmd_payload(args, get_norm_args()) end
    -- NATIVE: stage 3 (CFG.native_source[312] to [317], a rule for each tag),
    -- cfm_waf_native_request.lua. The one function runs at any mode, so all six have an answer.
    st[312], st[313], st[314], st[315], st[316], st[317] = false, false, false, false, false, false
    if tag then
      st[rule_id_for_cmd_payload(tag)] = tag
      st.twin_hit = true
      local mode = cmd_payload_mode(tag)
      if mode ~= "disabled" then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CMD_PAYLOAD:" .. tag, ttl, mode, rule_id_for_cmd_payload(tag)) then goto done end
      end
    end
  end

-- ===== 339 (line 3259)
  do
    local mode = rule_mode(CFG.rule_cmd_payload_shell_redirect, "logonly")
    if mode ~= "disabled" and not spare[339] then
      local tag = said[339]
      if tag == nil then tag = det.detect_query_shell_redirect(get_norm_args_wide()) end
      -- NATIVE: stage 3 (CFG.native_source[339]), cfm_waf_native_request.lua.
      st[339] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CMD_PAYLOAD:" .. tag, ttl, mode, RULE_IDS.rule_cmd_payload_shell_redirect) then goto done end
      end
    end
  end

-- ===== 801 (line 3275)
  do
    local mode = rule_mode(CFG.rule_debug_toggles, "logonly")
    if mode ~= "disabled" and not spare[801] then
      local tag = said[801]
      if tag == nil then tag = det.detect_debug_toggles(args, get_norm_args()) end
      -- NATIVE: stage 3 (CFG.native_source[801]), cfm_waf_native_request.lua.
      st[801] = tag or false
      if tag then
        st.twin_hit = true
        if record("WAF_DEBUG_TOGGLE:" .. tag, CFG.default_ttl_sec, mode, RULE_IDS.rule_debug_toggles) then goto done end
      end
    end
  end

-- ===== 306 (line 3359)
  do
    local mode = rule_mode(CFG.rule_serialize, "logonly")
    if mode ~= "disabled" and not spare[306] then
      local tag = said[306]
      if tag == nil then tag = det.detect_php_serialize(args, get_norm_args_wide()) end
      -- NATIVE: stage 3 (CFG.native_source[306]), cfm_waf_native_request.lua.
      st[306] = tag or false
      if tag then
        st.twin_hit = true
        if record("WAF_SERIALIZE:" .. tag, CFG.default_ttl_sec, mode, RULE_IDS.rule_serialize) then goto done end
      end
    end
  end

-- ===== 411 (line 3463)
  do
    local mode = rule_mode(CFG.rule_webshell_ping, "logonly")
    if mode ~= "disabled" and not spare[411] then
      local tag = said[411]
      if tag == nil then tag = det.detect_webshell_ping(method, headers, uri) end
      -- NATIVE: stage 3 (CFG.native_source[411]), cfm_waf_native_request.lua.
      st[411] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_WEBSHELL:" .. tag, ttl, mode, RULE_IDS.rule_webshell_ping) then goto done end
      end
    end
  end

-- ===== 608 (line 3610)
  do
    local mode = rule_mode(CFG.rule_smuggling_cl, "logonly")
    if mode ~= "disabled" and not spare[608] then
      local tag = said[608]
      if tag == nil then tag = det.detect_smuggling_cl(headers) end
      -- NATIVE: stage 3 (CFG.native_source[608]), cfm_waf_native_request.lua.
      st[608] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HTTP_SMUGGLING:" .. tag, ttl, mode, RULE_IDS.rule_smuggling_cl) then goto done end
      end
    end
  end

-- ===== 102 (line 3628)
  do
    local mode = rule_mode(CFG.rule_long_path_segment, "logonly")
    if mode ~= "disabled" and not spare[102] then
      local tag = said[102]
      if tag == nil then tag = det.detect_long_path_segment(uri) end
      -- NATIVE: stage 3 (CFG.native_source[102]), cfm_waf_native_request.lua.
      st[102] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_LONG_PATH:" .. tag, ttl, mode, RULE_IDS.rule_long_path_segment) then goto done end
      end
    end
  end

-- ===== 609 (line 3647)
  do
    local mode = rule_mode(CFG.rule_header_flood, "logonly")
    if mode ~= "disabled" and not spare[609] then
      local tag = said[609]
      if tag == nil then tag = det.detect_header_flood(headers) end
      -- NATIVE: stage 3 (CFG.native_source[609]), cfm_waf_native_request.lua.
      st[609] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HEADER_FLOOD:" .. tag, ttl, mode, RULE_IDS.rule_header_flood) then goto done end
      end
    end
  end

-- ===== 332 (line 3914)
  do
    local mode = rule_mode(CFG.rule_php_code_args, "logonly")
    if mode ~= "disabled" and not spare[332] then
      local tag = said[332]
      if tag == nil then tag = (args or "") ~= "" and det.detect_php_code_args(cap(args, util.uri_scan_cap())) end
      -- NATIVE: stage 3 (CFG.native_source[332]), cfm_waf_native_request.lua.
      st[332] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:PHP_ARGS_" .. tag, ttl, mode, RULE_IDS.rule_php_code_args) then goto done end
      end
    end
  end

-- ===== 101 (line 4591)
  do
    local mode = rule_mode(CFG.rule_traversal, "block")
    if mode ~= "disabled" and not spare[101] then
      -- NATIVE: stage 3 (CFG.native_source[101]), cfm_waf_native_request.lua.
      st[101] = (said[101] or det.detect_traversal(uri, args, get_scan_ua())) and "TRAVERSAL" or false
      if st[101] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        ttl, mode = mode_ttl_action(mode, ttl)
        if record("WAF_TRAVERSAL", ttl, mode, RULE_IDS.rule_traversal) then goto done end
      end
    end
  end

-- ===== 103 (line 4610)
  do
    local mode = rule_mode(CFG.rule_traversal_raw_path, "block")
    if mode ~= "disabled" and not spare[103] then
      -- NATIVE: stage 3 (CFG.native_source[103]), cfm_waf_native_request.lua.
      st[103] = (said[103] or det.detect_raw_path_dotdot(raw_uri)) and "RAW_PATH" or false
      if st[103] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        ttl, mode = mode_ttl_action(mode, ttl)
        if record("WAF_TRAVERSAL:RAW_PATH", ttl, mode, RULE_IDS.rule_traversal_raw_path) then goto done end
      end
    end
  end

-- ===== 613 (line 4743)
  do
    local mode = rule_mode(CFG.rule_content_type_repeated, "block")
    if rule_mode(CFG.rule_content_type_anomaly, "logonly") == "disabled"
       or (ctx.skip_rule_ids and ctx.skip_rule_ids[RULE_IDS.rule_content_type_anomaly]) then
      mode = "disabled"
    end
    if mode ~= "disabled" and not spare[613] then
      -- NATIVE: stage 3 (CFG.native_source[613]), cfm_waf_native_request.lua.
      st[613] = (said[613] or det.detect_content_type_repeated(headers)) and "CT_REPEATED" or false
      if st[613] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CT_ANOMALY:CT_REPEATED", ttl, mode, RULE_IDS.rule_content_type_repeated) then goto done end
      end
    end
  end

-- ===== 530 (line 4805)
  do
    local cart_tag
    local mode = rule_mode(CFG.rule_wc_cart_get_crawl, "challenge_v2")
    if mode ~= "disabled" and not spare[530] then
      local tag, in_app = said[530], nil
      if tag then
        in_app = tag:find("+IN_APP", 1, true) ~= nil
        tag = tag:match("^[^+]*")
      else
        tag, in_app = det.detect_wc_cart_get_crawl(m_lower, args, headers, cookie, ctx.host, get_norm_ab)
      end
      -- 530 excluded on this vhost records nothing: 531 then takes the link.
      -- NATIVE: stage 3 (CFG.native_source[530]), cfm_waf_native_request.lua.
      st[530] = tag and (in_app and tag .. "+IN_APP" or tag) or false
      if tag then st.twin_hit = true end
      cart_tag = tag and not (skip_rule_ids and skip_rule_ids[RULE_IDS.rule_wc_cart_get_crawl])
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CART_CRAWL:" .. tag, ttl, mode, RULE_IDS.rule_wc_cart_get_crawl) then goto done end
      end
    end
    -- The wishlist link (531): the same detector on another field. Not when 530
    -- counted the request, so a link that carries both fields is counted once.
    mode = rule_mode(CFG.rule_wc_wishlist_get_crawl, "logonly")
    if mode ~= "disabled" and not spare[531] and not cart_tag then
      local tag, in_app = said[531], nil
      if tag then
        in_app = tag:find("+IN_APP", 1, true) ~= nil
        tag = tag:match("^[^+]*")
      else
        tag, in_app = det.detect_wc_cart_get_crawl(m_lower, args, headers, cookie, ctx.host, get_norm_ab, "add_to_wishlist")
      end
      -- NATIVE: stage 3 (CFG.native_source[531]), cfm_waf_native_request.lua.
      st[531] = tag and (in_app and tag .. "+IN_APP" or tag) or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_WISHLIST_CRAWL:" .. tag, ttl, mode, RULE_IDS.rule_wc_wishlist_get_crawl) then goto done end
      end
    end
  end

-- ===== 334 (line 4856)
  do
    local mode = rule_mode(CFG.rule_sqli_shape, "challenge_v2")
    if mode ~= "disabled" and not spare[334] then
      local tag = said[334]
      if tag == nil then
        local _, scw = get_sqli_ua()
        tag = det.detect_sqli_shape(get_scan_ua(), scw)
      end
      -- NATIVE: stage 3 (CFG.native_source[334]), cfm_waf_native_request.lua.
      st[334] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_SQLI_SHAPE:" .. tag, ttl, mode, RULE_IDS.rule_sqli_shape)
      end
    end
  end

-- ===== 335 (line 4873)
  do
    local mode = rule_mode(CFG.rule_probe_marker, "challenge_v2")
    if mode ~= "disabled" and not spare[335] then
      local tag = said[335]
      if tag == nil then tag = det.detect_probe_marker(uri, get_scan_ua(), get_norm_args()) end
      -- NATIVE: stage 3 (CFG.native_source[335]), cfm_waf_native_request.lua.
      st[335] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_PROBE:" .. tag, ttl, mode, RULE_IDS.rule_probe_marker)
      end
    end
  end

-- ===== 337 (line 4960)
  do
    local mode = rule_mode(CFG.rule_cf_noclient, "logonly")
    if mode ~= "disabled" and not spare[337] and ctx.peer then
      local okr, sip = pcall(require, "cfm_selfip")
      local tp = okr and type(sip) == "table" and sip.is_trusted_proxy or nil
      local tag = said[337]
      if tag == nil then tag = tp and det.detect_cf_noclient(ip, ctx.peer, ctx.cf_ip, ctx.headers, tp) end
      -- NATIVE: stage 3 (CFG.native_source[337]), cfm_waf_native_request.lua.
      if tp then st[337] = tag or false end
      if tag then
        st.twin_hit = true
        record("WAF_CF_NOCLIENT:" .. tag, CFG.default_ttl_sec, mode, RULE_IDS.rule_cf_noclient)
      end
    end
  end
