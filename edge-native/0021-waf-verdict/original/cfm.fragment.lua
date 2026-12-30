-- edge-native/0021: what cfm.lua did with a verdict for a client who has solved a challenge, verbatim at f4ec71cb.
-- In front of it, check() gave six values (hit, reason, ttl, action, hits, rule id), and no nil for "no verdict".
      -- next to the WAF code that emits the reason strings.
      local converted_from_challenge = false
      if clearance_allow and waf and waf.after_clearance then
        local converted, did_convert
        converted, reason, ttl, waf_rule_id, did_convert = waf.after_clearance(
          waf_hits, waf_action, reason, ttl, waf_rule_id,
          CFG.waf_after_clearance_challenge,
          CFG.waf_after_clearance_high_risk)
        if did_convert then
          log_route(ngx.INFO, "waf_post_clearance_convert ip=" .. ip ..
            " reason=" .. tostring(reason) ..
            " from=" .. tostring(waf_action) .. " to=" .. tostring(converted))
          waf_action = converted
          converted_from_challenge = true
          if CFG.debug_headers then ngx.header["X-CFM-WAF-Converted"] = converted end
        end
      end

      -- ClamAV upload scan (notify-only): spend it only when the WAF did NOT
      -- block this request. A `block` already stops the malware at the edge,
      -- so rescanning the same payload wastes ClamAV resources and produces a
      -- redundant infected-upload notification. For everything else — a clean
      -- pass, a logonly hit, or a challenge — the payload may reach origin
      -- or is a rule-gap signal worth an alert, which is exactly what the scan
      -- is for. (Gated on the routing action, taken after the post-clearance
