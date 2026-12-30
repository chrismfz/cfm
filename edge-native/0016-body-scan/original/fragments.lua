-- Verbatim pieces of the files below, as of main 50b252f8. Not a module.

-- ==== configs/lua/cfm.lua
-- Shadow marker scan of a cut body (cfm_body_facts kind=markers): which
-- attack markers sit past waf_body_max_len, where the rules never look, and
-- what one pass over the whole body costs. Log only, under pcall; off with
-- body_markers = false in cfm_waf_config.lua (waf.body_markers_enabled).
local function note_markers(body, path, max_len)
  local f = ngx.ctx.cfm_bf
  if not (bf_ok and bf.markers and f and f.o == "cut") then return end
  if not waf_ok or (waf.body_markers_enabled and not waf.body_markers_enabled()) then return end
  pcall(bf.markers, f, body, path, max_len)
end


-- ==== configs/lua/cfm.lua
    -- A cut body's check is also timed per detector function (bf.prof_begin
    -- swaps in timed wrappers until bf.prof_end; log-only, cfm_body_facts).
    -- Off with body_prof = false in cfm_waf_config.lua (waf.body_prof_enabled).
    local bf_prof
    if bf_ok and bf.prof_begin and not (waf.body_prof_enabled and not waf.body_prof_enabled()) then
      local okp, p = pcall(bf.prof_begin, ngx.ctx.cfm_bf)
      if okp then bf_prof = p end
    end

-- ==== configs/lua/cfm.lua
  -- A raise between bf.prof_begin and bf.prof_end (outside waf.check, which
  -- is xpcall'd): put the detector functions back now, not at the log phase,
  -- which for a proxied upload under fail_open can be minutes away.
  if bf_ok and bf.prof_end then pcall(bf.prof_end) end

-- ==== configs/lua/cfm.lua
local function b64url_decode(s)
  s = tostring(s or ""):gsub("-", "+"):gsub("_", "/")
  local pad = #s % 4
  if pad == 2 then s = s .. "=="
  elseif pad == 3 then s = s .. "="
  elseif pad == 1 then return nil end
  return ngx.decode_base64(s)
end

local function hex_from_bin(bin)
  if not bin then return "" end
  return (bin:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end

local function ct_eq_hex(a, b)
  if #a ~= #b then return false end
  local diff = 0
  for i = 1, #a do
    diff = bit.bor(diff, bit.bxor(a:byte(i), b:byte(i)))
  end
  return diff == 0
end


-- ==== configs/lua/cfm_panel.lua
local function mark_passed(ip, host, ok_ttl)
    local ttl = tonumber(ok_ttl or 0) or 0
    if ttl <= 0 then return end

    local sh = challenge_state()
    if not sh then return end

    sh:set(ttl_key(ip, host), 1, ttl)
end

local function has_bypass_ttl(ip, host)
    local sh = challenge_state()
    if not sh then return false end

    return sh:get(ttl_key(ip, host)) ~= nil
end

local function cooldown_active(ip, host)
    local sh = challenge_state()
    if not sh then return false end

    return sh:get(cooldown_key(ip, host)) ~= nil
end


-- ==== configs/lua/cfm_waf.lua
  -- Per-function timing of a body past 32 KB (cfm_body_facts kind=prof, log
  -- only; docs/waf.md "Body coverage measurement"). false turns it off: no
  -- function is wrapped. Read by cfm.lua through body_prof_enabled() below.
  body_prof = true,
  -- Shadow scan of a body past 32 KB for attack markers beyond what the rules
  -- see (cfm_body_facts kind=markers, log only; docs/waf.md "Body coverage
  -- measurement"). false turns it off. Read by cfm.lua through
  -- body_markers_enabled() below.
  body_markers = true,

-- ==== configs/lua/cfm_waf.lua
-- cfm.lua's question before a body's check: may cfm_body_facts time it per
-- function? Off only with body_prof = false in cfm_waf_config.lua.
function _M.body_prof_enabled()
  return CFG.body_prof ~= false
end

-- cfm.lua's question after reading a body past 32 KB: may cfm_body_facts scan
-- it for markers past the window? Off only with body_markers = false in
-- cfm_waf_config.lua.
function _M.body_markers_enabled()
  return CFG.body_markers ~= false
end


-- ==== configs/lua/cfm.lua (in get_req_body_for_waf, after each note_body of a body that was read)
    note_markers(data, nil, max_len)
      note_markers(nil, body_file, max_len)

-- ==== configs/lua/cfm.lua (right after waf.check() and waf_us)
    if bf_prof then pcall(bf.prof_end) end

-- ==== configs/lua/cfm.lua (instead of the same call without its last argument)
    if bf_ok then pcall(bf.after_check, ngx.ctx.cfm_bf, waf_us, host, uri, method, ngx.var.server_port, bf_prof) end

-- ==== configs/lua/cfm.lua (only for ct_eq_hex)
local bit = require "bit"

-- ==== configs/lua/cfm_panel.lua (only for mark_passed and has_bypass_ttl)
local function ttl_key(ip, host)
    return "panel_ok|" .. tostring(ip or "-") .. "|" .. tostring(host or "-")
end
