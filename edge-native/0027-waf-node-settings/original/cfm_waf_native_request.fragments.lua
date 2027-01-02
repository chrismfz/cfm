-- cfm_waf_native_request.lua at af47215a, the parts that went; `-- …` stands for what is still there.

-- A setting's value as the engine reads it. false is the mode "disabled", as it always was here; a
-- number is a whole one, and a window within the engine's day; of a list, what is no text is left out.
local function as_text(name, value)
  if value == false then return "disabled" end
  if type(value) == "table" then
    local l = {}
    for _, v in ipairs(value) do if type(v) == "string" then l[#l + 1] = v end end
    return table.concat(l, ",")
  end
  local n = not name:find("^%d+$") and tonumber(value)
  if n and n == n then
    local window = name:find("_window_sec$") ~= nil
    return ("%.0f"):format(math.floor(math.max(window and 1 or 0, math.min(n, window and 86400 or 4294967295))))
  end
  return tostring(value)
end

-- What the node sets for itself, name by name; a rule by its number. One that the engine does not
-- know stays without effect, is said, and is no longer `own`.
local function tell_own(set)
  local refused = {}
  for name, value in pairs(own or {}) do
    local text = as_text(name, value)
    if not (set and set(name, #name, text, #text) == 1) then
      refused[#refused + 1] = name .. "=" .. text
      own[name] = nil
    elseif value == false then
      own[name] = text
    end
  end
  if refused[1] then
    table.sort(refused)
    log(ngx.ERR, "cfm_waf_config.lua: NOT applied, ", set and "nothing that the engine knows" or "this cfm-edge takes no settings", ": ",
      (table.concat(refused, " "):sub(1, 500):gsub("[^\32-\126]", "?")))
  end
end

-- … in start(), at its end:
  -- last, and caught: no setting of a node may leave a worker without the WAF
  local told, err = pcall(tell_own, symbol("cfm_waf_node_v1"))
  if not told then log(ngx.ERR, "cfm_waf_config.lua: NOT applied: ", (tostring(err):gsub("[^\32-\126]", "?"))) end
  -- from here on this worker's cfm-edge may ask about a request without a body itself (its NATIVE-FLOW.md, step 5.4 b)
  pcall(ffi.cdef, "void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget);")
  local tell_all = symbol("cfm_waf_told_v1")
  if told and tell_all then
    -- (the budget of a request that names no type of body: the engine reads the query by it too)
    pcall(tell_all, CFG.enabled == true and 1 or 0, (util.header_lines()), math.min(util.body_budget({}), 1e9))
  end
  -- and about one with a body (step 5.6): how far it reads one of each type, and how far the second look goes
  pcall(ffi.cdef, "void cfm_waf_budgets_v1(const uint32_t *of, size_t n);")
  local tell_budgets = symbol("cfm_waf_budgets_v1")
  if told and tell_budgets then
    local of = {}
    for i, t in ipairs({ "", "application/x-www-form-urlencoded", "application/json", "application/xml", "multipart/form-data" }) do
      of[i] = math.min(util.body_budget({ ["content-type"] = t }), 1e9)
    end
    of[6] = math.max(0, math.min(tonumber(CFG.body_scan_wide) or 0, util.BODY_CUT))
    pcall(tell_budgets, ffi.new("uint32_t[6]", of), 6)
  end
  -- and, for the panel ports, what becomes of a request with more header lines than are read: 0 nothing, 1 it is logged, 2 refused
  pcall(ffi.cdef, "void cfm_waf_headers_v1(int how);")
  local tell_headers = symbol("cfm_waf_headers_v1")
  if told and tell_headers then
    pcall(tell_headers, not select(2, util.header_lines()) and 0 or CFG.max_header_lines_mode == "block" and 2 or 1)
  end
  -- and do what follows from a hit (step 5.5): how often it may tell the daemon of one client, and whether rule 530 sends a crawler on. A window that
  -- is no whole number of seconds within a day it is not told, and then hits stay here
  pcall(ffi.cdef, [[
    void cfm_hit_told_v1(uint32_t push_secs, int redirect);
    int cfm_hit_hold_v1(void *r);
    void cfm_hit_said_v1(void *r, int what, const char *text, size_t len, const char *key, size_t key_len, uint32_t secs);
  ]])
  C_hold, C_said = symbol("cfm_hit_hold_v1"), symbol("cfm_hit_said_v1")
  local tell_hits = symbol("cfm_hit_told_v1")
  if told and tell_hits and _M.whole_secs(CFG.push_cooldown_sec) then
    pcall(tell_hits, CFG.push_cooldown_sec, CFG.wc_cart_crawl_redirect == false and 0 or 1)
  end
end

-- …

-- cfm_waf.lua's, at a worker's first request, whatever becomes of that: cfm-edge itself waits for it.
function _M.begin() if not started then start() end end

-- cfg: cfm_waf.lua's settings; own_settings: { [<name, or a rule's number as text>] = value }, those that the
-- node sets for itself and the engine acts on; native_silent: cfm_waf.lua's.
function _M.init(cfg, own_settings, native_silent)
  CFG, own, silent = cfg, own_settings, native_silent
end

