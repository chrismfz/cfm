-- cfm_panel.lua: an armed country / ASN / ip deny on the panel ports
-- (:2083/:2087/:2096), matched at the edge (cfm_client_deny.lua) with
-- cfm-edge's own country and ASN (cfm_native.lua) as at cfm.lua Step 3, and
-- the country the panel's decision question carries. Pins:
--   1) a match refuses the login page without asking the daemon, also a client
--      with a valid clearance, labelled cfm_block_policy;
--   2) no match, no module, a raise: the daemon decides, as before;
--   3) nobody the daemon lets through first is refused: IGNORE_IPS / self, the
--      WAF test addresses, nobody at all when the self check cannot tell;
--   4) FP_POLICY = 0, PANEL_DECISION_MODE = off / logonly: no refusal here;
--   5) the API / SSO paths and the panel's own pages are never asked about;
--   6) the daemon's own policy_deny gets the same label, a block for another
--      reason keeps the listener's.

local panel_path = "configs/lua/cfm_panel.lua"
local fails = 0
local function check(c, m)
  if not c then
    fails = fails + 1
    io.stderr:write("FAIL: " .. tostring(m) .. "\n")
  end
end

local FAKES = { "cjson.safe", "cfm_decision", "cfm_bridge_cfg", "cfm_clearance", "cfm_native", "cfm_client_deny",
  "cfm_selfip", "cfm_waf", "cfm_tlsfp" }

-- o: deny (what deny() answers; "raise"), country (what native.country()
-- answers; "raise"), absent (a set of modules that do not load), self (what
-- is_self_origin answers; "raise"), verdict, cleared, uri, cfg (bridge fields).
local function run(o)
  local r = { asked = 0, compared = 0, denied = 0, lines = {} }
  local absent = o.absent or {}
  local function put(name, mod)
    package.loaded[name] = nil
    package.preload[name] = function()
      if absent[name] or not mod then error("no " .. name) end
      return mod
    end
  end
  put("cjson.safe", { encode = function() return "{}" end, decode = function() return nil end })
  put("cfm_waf", nil)
  put("cfm_tlsfp", { value = function() return nil end })
  put("cfm_decision", { new = function()
    return {
      get = function(_, _, _, _, _, _, _, _, country, scope)
        r.asked, r.country, r.scope = r.asked + 1, country, scope
        return o.verdict or { ip_action = "allow", vhost_action = "allow" }
      end,
      rpc = function() return "", nil end,
    }
  end })
  local cfg = { clearance_refresh = true, cookie_life_sec = 2700, waf_test_ips = {} }
  for k, v in pairs(o.cfg or {}) do cfg[k] = v end
  put("cfm_bridge_cfg", { get = function() return cfg end, token = function() return "secret" end })
  put("cfm_clearance", {
    validate = function() if o.cleared then return true, "ok" end return false, "missing" end,
    mint = function() return "M" end,
    normalize_host = function(h) return h end,
    panel_scope = function() return "panel:2083" end,
  })
  local native = { asn = function() return "64500" end, country = function(ip)
    r.native_ip = ip
    if o.country == "raise" then error("boom") end
    return o.country, true
  end }
  put("cfm_native", native)
  put("cfm_client_deny", {
    deny = function(ip, cc, asn)
      r.denied, r.deny_ip, r.deny_cc = r.denied + 1, ip, cc
      r.deny_asn = asn and asn(ip)
      if o.deny == "raise" then error("boom") end
      return o.deny
    end,
    compare = function(ip, cc, asn, d)
      r.compared, r.cmp_ip, r.cmp_cc, r.cmp_d = r.compared + 1, ip, cc, d
      r.cmp_asn = asn and asn(ip)
      if o.deny == "raise" then error("boom") end
    end,
  })
  put("cfm_selfip", { is_self_origin = function()
    if o.self == "raise" then error("boom") end
    return o.self or false
  end })

  local uri = o.uri or "/login/"
  local dict = { get = function() return nil end, set = function() end, add = function() return true end, delete = function() end }
  local function log(_, ...)
    local p = {}
    for i = 1, select("#", ...) do p[i] = tostring((select(i, ...))) end
    r.lines[#r.lines + 1] = table.concat(p)
  end
  _G.ngx = {
    INFO = 1, WARN = 2, DEBUG = 3, ERR = 0, NOTICE = 5,
    HTTP_TEMPORARY_REDIRECT = 307, HTTP_FORBIDDEN = 403, HTTP_NOT_FOUND = 404, HTTP_INTERNAL_SERVER_ERROR = 500,
    header = {}, ctx = {},
    var = {
      uri = uri, request_uri = uri, host = "cpanel.example.com", remote_addr = "192.0.2.7", args = "",
      http_user_agent = "Mozilla/5.0", scheme = "https", server_port = "12083", cfm_upstream = "cfm_panel_2083",
      cookie_cfm_clearance_p2083 = o.cleared and "TOK" or nil,
      cfm_panel_origin = "https://127.0.0.1:2083", cfm_panel_challenge_mode = "forced",
      cfm_panel_challenge_location = "/__cfm_challenge",
    },
    req = { get_method = function() return o.method or "GET" end, get_uri_args = function() return {} end,
      get_headers = function() return {} end, is_internal = function() return false end },
    shared = { cfm_decisions = dict },
    now = function() return 1000 end, time = function() return 1000 end, log = log,
    redirect = function(loc) r.redirect = loc end,
    exit = function(code) r.exit = code end,
    decode_base64 = function(s) return s end, unescape_uri = function(v) return v end, escape_uri = function(v) return v end,
  }
  local ok, err = pcall(function() assert(loadfile(panel_path))() end)
  check(ok, "the panel handler raised: " .. tostring(err))
  r.upstream, r.cache = _G.ngx.var.cfm_upstream, _G.ngx.header["Cache-Control"]
  for _, name in ipairs(FAKES) do package.loaded[name], package.preload[name] = nil, nil end
  return r
end
local function line(r, what)
  for _, l in ipairs(r.lines) do if l:find(what, 1, true) then return true end end
  return false
end
local function passed_on(r, m) -- the login page's own way: the challenge
  check(r.exit == nil and r.redirect ~= nil and r.asked == 1 and r.upstream == "cfm_panel_2083",
    m .. ": exit=" .. tostring(r.exit) .. " asked=" .. r.asked .. " up=" .. tostring(r.upstream))
end

-- 1) refused at the edge
for _, o in ipairs({ {}, { cleared = true }, { method = "POST" }, { uri = "/" }, { absent = { cfm_decision = true } } }) do
  o.deny, o.country = true, "RU"
  local r = run(o)
  check(r.exit == 403 and r.asked == 0 and r.redirect == nil and r.compared == 0, "refused without a question: " .. tostring(r.exit) .. " " .. r.asked)
  check(r.upstream == "cfm_block_policy" and r.cache == "private, no-store", "its label: " .. tostring(r.upstream))
  check(r.deny_ip == "192.0.2.7" and r.deny_cc == "RU" and r.deny_asn == "64500", "asked with the edge's country and ASN")
  check(line(r, "[cfm_panel_decision] enforce=block") and line(r, "policy_deny=edge"), "its line")
end

-- 2) the daemon decides
do
  local r = run({ country = "GR" })
  passed_on(r, "no match")
  check(r.country == "GR" and r.scope == "panel:2083", "the question carries the edge's country: " .. tostring(r.country))
  check(r.compared == 1 and r.cmp_cc == "GR" and r.cmp_asn == "64500" and r.cmp_ip == "192.0.2.7" and r.cmp_d.ip_action == "allow", "compared once")
  r = run({ deny = "raise", country = "GR" })
  passed_on(r, "a raise")
  r = run({ deny = "raise", country = "GR", verdict = { ip_action = "block", vhost_action = "allow" } })
  check(r.exit == 403 and r.compared == 1, "a raise while comparing keeps the daemon's block")
  for _, c in ipairs({ "raise", "" }) do
    r = run({ country = c })
    passed_on(r, "country " .. c)
    check(r.country == "" and r.deny_cc == "", "not known here: the daemon looks it up")
  end
  r = run({}) -- the daemon decides (cfm edge geo native off)
  passed_on(r, "no native country")
  check(r.country == "", "asked as before")
  r = run({ deny = true, country = "RU", absent = { cfm_client_deny = true } })
  passed_on(r, "no cfm_client_deny")
  r = run({ country = "RU", absent = { cfm_native = true } })
  passed_on(r, "no cfm_native")
  check(r.country == "" and r.denied == 1 and r.deny_asn == nil and r.compared == 1, "an address still matches without it")
end

-- 3) whom the daemon lets through first
for _, o in ipairs({ { self = true }, { self = "raise" }, { absent = { cfm_selfip = true } },
  { cfg = { waf_test_ips = { ["192.0.2.7"] = true } } } }) do
  o.deny, o.country = true, "RU"
  local r = run(o)
  passed_on(r, "let through")
  check(r.denied == 0, "not matched at all")
end

-- 4) the switches
do
  local r = run({ deny = true, country = "RU", cfg = { fp_policy = false } })
  passed_on(r, "FP_POLICY = 0")
  check(r.denied == 0 and r.compared == 0, "FP_POLICY = 0: neither matched nor compared")
  r = run({ deny = true, country = "RU", cfg = { panel_decision_mode = "logonly" },
    verdict = { ip_action = "block", vhost_action = "allow", policy_deny = true } })
  passed_on(r, "logonly")
  check(r.denied == 0 and r.compared == 1 and line(r, "logonly=would_enforce"), "logonly: the daemon's verdict is recorded")
  r = run({ deny = true, country = "RU", cfg = { panel_decision_mode = "off" } })
  check(r.exit == nil and r.redirect and r.denied == 0 and r.asked == 0 and r.compared == 0, "off: nothing asked")
end

-- 5) never these
for _, uri in ipairs({ "/json-api/version", "/execute/Email/list_pops", "/cpsess1234567890/frontend/jupiter/index.html", "/__cfm_challenge" }) do
  local r = run({ deny = true, country = "RU", uri = uri })
  check(r.exit == nil and r.redirect == nil and r.denied == 0 and r.asked == 0, uri .. " is not asked about")
end

-- 6) the daemon's refusals
do
  local function up(v) local r = run({ verdict = v }) check(r.exit == 403, "refused") return r.upstream end
  check(up({ ip_action = "block", vhost_action = "allow", policy_deny = true }) == "cfm_block_policy", "a policy deny")
  check(up({ ip_action = "block", vhost_action = "allow" }) == "cfm_panel_2083", "an address block keeps counting")
  check(up({ ip_action = "block", vhost_action = "block", policy_deny = true }) == "cfm_panel_2083", "a vhost's too")
  check(up({ ip_action = "allow", vhost_action = "allow", rule_action = "block" }) == "cfm_panel_2083", "a rule's as before")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_panel_client_deny_test: OK")
