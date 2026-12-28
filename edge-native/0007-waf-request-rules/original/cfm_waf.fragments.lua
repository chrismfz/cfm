-- Fragments of configs/lua/cfm_waf.lua at 1fb3a25a (where check() asked them), in its order: not a module, never loaded.

-- ===== rule 602: line 2551 =====
  -- ── 11) Bare IP Host ──────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_ip_host, "logonly")
    if mode ~= "disabled" and not spare[602] then
      -- NATIVE: stage 3 (CFG.native_source[602]), cfm_waf_native_request.lua.
      st[602] = false
      if said[602] or det.detect_ip_host(header_string(headers["Host"] or headers["host"])) then
        st[602], st.twin_hit = "IP_HOST", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_IP_HOST", ttl, mode, RULE_IDS.rule_ip_host) then goto done end
      end
    end
  end

-- ===== rule 410, 413: line 3417 =====
  -- ── 34) Webshell drop path (W1) ──────────────────────────────────────────
  -- URI basename matches a known webshell name. Two confidence tiers share one
  -- detector: proper-noun names (c99.php, r57.php, wso.php, b374k.php …) route to
  -- rule 413 (block, near-zero legit use); generic/ambiguous names (shell.php,
  -- x.php, adminer.php, alfa.php …) route to rule 410 (challenge for uncleared
  -- clients; a dropper is stopped). The rule_mode legacy-boolean fallback MUST
  -- match each rule's real default (block / challenge), or a `= true` config
  -- would silently downgrade the rule.
  do
    local mode_known = rule_mode(CFG.rule_webshell_path_known, "block")
    local mode_amb   = rule_mode(CFG.rule_webshell_path, "challenge")
    if (mode_known ~= "disabled" or mode_amb ~= "disabled") and not spare[410] then
      local tag, is_known = said[413] or said[410], said[413]
      if tag == nil then tag, is_known = det.detect_webshell_path(uri) end
      -- NATIVE: stage 3 (CFG.native_source[410] / [413]), cfm_waf_native_request.lua.
      st[410], st[413] = tag and not is_known and tag or false, tag and is_known and tag or false
      if tag then
        st.twin_hit = true
        local mode = is_known and mode_known or mode_amb
        local rid  = is_known and RULE_IDS.rule_webshell_path_known or RULE_IDS.rule_webshell_path
        if mode ~= "disabled" then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if tag:find("^TOOL:") then -- recorded last, as 10045's TOKEN: low-risk after clearance
            st.owner_tool = { reason = "WAF_WEBSHELL:" .. tag, ttl = ttl, action = mode }
          elseif record("WAF_WEBSHELL:" .. tag, ttl, mode, rid) then goto done end
        end
      end
    end
  end

-- ===== rule 104: line 4715 =====
  -- ── Secret file by name (104, block, ban held) ─────────────────────────
  -- Late, after every armed block family and the held rules: a block
  -- promotion holds its ban (HoldAutoblock), and a held block must not shadow
  -- an armed one (CLAUDE.md §6). Before 612, 530 and 531, which are weaker tells.
  do
    local mode = rule_mode(CFG.rule_secret_file_path, "block")
    if mode ~= "disabled" and not spare[104] then
      local tag = said[104]
      if tag == nil then tag = det.detect_secret_file_path(m_lower, uri, ctx.host) end
      -- NATIVE: stage 3 (CFG.native_source[104]), cfm_waf_native_request.lua.
      st[104] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SECRET_FILE:" .. tag, ttl, mode, RULE_IDS.rule_secret_file_path) then goto done end
      end
    end
  end

-- ===== rule 612: line 4793 =====
  do
    local mode = rule_mode(CFG.rule_fetch_metadata_missing, "logonly")
    if mode ~= "disabled" and not spare[612] then
      local tag = said[612]
      if tag == nil then tag = det.detect_fetch_metadata_missing(headers, method, uri) end
      -- NATIVE: stage 3 (CFG.native_source[612]), cfm_waf_native_request.lua.
      st[612] = tag or false
      if tag then
        st.twin_hit = true
        -- The in-app tag (a real person inside TikTok & co., header-poor by the
        -- app's stack) is measurement-only: the rule's mode is per-rule, so a
        -- promotion of the tell proper would otherwise enforce on that known
        -- real-person pool exactly as on automation. Clamp it to logonly here —
        -- it is recorded, counted and separable, but never challenged/blocked
        -- whatever rule_fetch_metadata_missing is set to.
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_FETCH_METADATA:" .. tag, ttl, mode, RULE_IDS.rule_fetch_metadata_missing) then goto done end
      end
    end
  end

-- ===== rule 336: line 4907 =====
  do
    local mode = rule_mode(CFG.rule_scanner_ua, "challenge_v2")
    if mode ~= "disabled" and not spare[336] then
      local tag = said[336]
      if tag == nil then tag = det.detect_scanner_ua(headers) end
      -- NATIVE: stage 3 (CFG.native_source[336]), cfm_waf_native_request.lua.
      st[336] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_SCANNER_UA:" .. tag, ttl, mode, RULE_IDS.rule_scanner_ua)
      end
    end
  end
