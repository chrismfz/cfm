-- cfm_waf.lua at af47215a, the parts that went; `-- …` stands for what is still there.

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

-- …

-- What this node runs, for cfm_stats.lua: the Lua's settings, each rule's mode, and what cfm_waf_config.lua
-- sets for the engine.
function _M.get_config()
  local snap = {}
  for id, r in pairs(MODES) do snap[r.name] = own[tostring(id)] or r.mode end
  for k in pairs(ENGINE_SETTINGS) do snap[k] = own[k] end
  for k, v in pairs(CFG) do snap[k] = v end
  return snap
end

