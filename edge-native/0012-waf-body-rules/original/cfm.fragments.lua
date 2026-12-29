-- Fragments of configs/lua/cfm.lua at a93a98f1 (the body facts), in its
-- order: not a module, never loaded.

-- ===== what cfm.lua made of $cfm_body_facts (line 1858)
    -- cfm-edge's body facts ($cfm_body_facts, ngx_cfm): complete once the body
    -- is read, since the module finishes the line at the body's last buffer.
    -- nil = not reported (an edge without ngx_cfm, cfm_body off, no body read):
    -- rules 418 / 419 / 420 then stand down. pcall: an edge without the variable.
    local body_facts, body_facts_line
    if req_body ~= "" and waf.parse_body_facts then
      local okf, line
      if ngx.ctx.cfm_resumed_post then
        -- a replayed POST: the variable knows the GET that carried it, not this body
        okf, line = pcall(waf.native_replay, ngx.ctx.cfm_resumed_body)
        ngx.ctx.cfm_resumed_body = nil
      else
        okf, line = pcall(function() return ngx.var.cfm_body_facts end)
      end
      if okf and line then
        local okp, f = pcall(waf.parse_body_facts, line)
        if okp then body_facts, body_facts_line = f, line end
      end
    end

-- ===== in the WAF's ctx (line 1884)
      body_facts = body_facts,
      body_facts_line = body_facts_line, -- as the variable has it, for the native engine

-- ===== body_facts_prefilter_miss (line 1945)
    -- A body-PHP rule's hit on a body whose facts hold no marker: what a facts
    -- pre-filter would miss (measurement only, cfm_waf body_facts_prefilter_log).
    if body_facts and waf_ran and waf.body_facts_prefilter_miss then
      local okm, miss = pcall(waf.body_facts_prefilter_miss, body_facts, waf_hits)
      if okm and miss and (not SH or SH:add("bfpfmiss|" .. tostring(miss), 1, 60)) then
        log_ev(ngx.WARN, "[cfm] body_facts_prefilter_miss waf_rule_id=", tostring(miss),
               " request_id=", ngx.var.request_id or "-")
      end
    end
