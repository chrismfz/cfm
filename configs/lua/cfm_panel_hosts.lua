-- cfm_panel_hosts.lua — the canonical list of panel-ish subdomain prefixes.
--
-- cfm.lua goes by it on the web's ports. cfm-edge's Site Cache rules have PREFIXES too (a panel
-- host is never cached): cfm_cache_test.lua holds the two together (CLAUDE.md: never keep a second copy of a
-- list/matcher that can drift).
--
-- It also has what the web edge passes of cPanel's own API (is_session_api) and the gates for that
-- (is_proxy_panel_host, proxy_hosts_reach_panel). Without this module cfm.lua skips Step 0d. That
-- fails closed: the WAF and challenge still run. What the panel's own ports pass is cfm-edge's list
-- (modules/cfm_flow/src/panel.rs, OWN and OWN_BELOW), and its OWN_IN_SESSION is SESSION_KINDS here.

local _M = {}

-- cPanel/WHM proxy-style subdomains plus the common webmail aliases.
_M.PREFIXES = { "cpanel", "whm", "webmail", "webdisk", "mail" }

local set = {}
for _, p in ipairs(_M.PREFIXES) do set[p] = true end

-- is_panel_prefix("cpanel") → true. Accepts the bare first label.
function _M.is_panel_prefix(label)
  return label ~= nil and set[label] == true
end

-- The cPanel proxy subdomains that Apache hands to cpsrvd (cpanel.X → :2083,
-- whm.X → :2087, webmail.X → :2096). A narrower set than PREFIXES on purpose:
-- `mail.` is an ordinary vhost name and `webdisk.` goes to cpdavd, so neither
-- is known to reach cpsrvd's API. Only these hosts get the web-edge API
-- passthrough (cfm.lua Step 0d).
_M.PROXY_PREFIXES = { "cpanel", "whm", "webmail" }

local proxy_set = {}
for _, p in ipairs(_M.PROXY_PREFIXES) do proxy_set[p] = true end

-- SECOND_LEVEL_LABELS: the second-level names ccTLD registries sell under
-- (com.gr, co.uk, com.au, …). Under one of them a tenant's OWN registrable
-- domain has three labels (`cpanel.com.gr`, `webmail.co.uk`).
_M.SECOND_LEVEL_LABELS = { "com", "net", "org", "edu", "gov", "co", "ac", "or", "ne", "go", "mil", "nom", "gen", "biz", "info" }

local sld_set = {}
for _, l in ipairs(_M.SECOND_LEVEL_LABELS) do sld_set[l] = true end

-- is_proxy_panel_host("cpanel.example.com") → true. The part after the prefix
-- must be a domain that is NOT itself a bare public suffix. A proxy subdomain
-- always sits on a registrable domain (cpanel.example.gr,
-- cpanel.example.com.gr). A name that is prefix + suffix (`webmail.gr`,
-- `cpanel.com.gr`, `whm.co.uk`) can only be a tenant's OWN domain, and that
-- vhost comes before cPanel's catch-all proxy vhost in Apache's order.
-- Rule: at least three labels, and exactly three only if the middle label is
-- not a second-level name under a two-letter ccTLD. This is a heuristic, not
-- the Public Suffix List. Residual: a tenant domain named like
-- `cpanel.<3rd-level-suffix>`.
function _M.is_proxy_panel_host(host)
  local h = (host or ""):lower()
  local labels = {}
  for l in (h .. "."):gmatch("([^%.]*)%.") do labels[#labels + 1] = l end
  if #labels < 3 or proxy_set[labels[1]] ~= true then return false end
  for i = 1, #labels do
    if labels[i] == "" then return false end -- empty label / trailing dot
  end
  if #labels == 3 and sld_set[labels[2]] and #labels[3] == 2 then return false end
  return true
end

-- proxy_hosts_reach_panel() — on this node, does Apache route EVERY
-- cpanel.*/whm.*/webmail.* Host to cpsrvd? True only when
-- /var/cpanel/cpanel.config has BOTH:
--   * proxysubdomains=1: cPanel installs a catch-all proxy vhost
--     (`ServerAlias cpanel.* whm.* webmail.* …`), so even a Host naming no
--     local domain reaches the panel;
--   * proxysubdomainsoverride=0: tenants cannot create a real subdomain named
--     cpanel./webmail./whm. The cPanel default is 1, which lets a tenant's own
--     `webmail.example.com` vhost (a docroot app) win over the proxy.
-- Anywhere else (DirectAdmin or no panel, proxysubdomains off, override on)
-- a `Host: cpanel.x` can land on a docroot or the default vhost, and the
-- web-edge passthrough would be a WAF bypass into that site, so it stays off.
-- Fail closed: an unreadable/missing file or an absent key reads as off
-- (an absent override key is cPanel's default, 1). Re-read at most once per
-- PROXY_CFG_TTL seconds, by one worker when a shared dict is passed (module
-- state survives requests via package.loaded). The file is 0644 root on cPanel.
_M.CPANEL_CONFIG = "/var/cpanel/cpanel.config"
_M.PROXY_CFG_TTL = 60

local proxy_cfg = { at = nil, on = false }

local function read_proxy_cfg()
  local proxy, override
  local f = io.open(_M.CPANEL_CONFIG, "r")
  if f then
    for line in f:lines() do
      local k, v = line:match("^(proxysubdomains%a*)%s*=%s*(%S*)")
      if k == "proxysubdomains" then proxy = v
      elseif k == "proxysubdomainsoverride" then override = v end
      if proxy and override then break end
    end
    f:close()
  end
  return proxy == "1" and override == "0"
end

-- sh (optional): a shared dict. When given, one worker reads the file per
-- TTL and the others read the dict, so there is no per-worker blocking read.
-- The dict value carries the time of the file read ("1|<t>" / "0|<t>"), and a
-- worker trusts it only until <t> + TTL. So a cpanel.config change reaches
-- every worker within one TTL, not two stacked ones.
function _M.proxy_hosts_reach_panel(now, sh)
  now = now or ((ngx and ngx.now) and ngx.now()) or os.time()
  if proxy_cfg.at and now - proxy_cfg.at < _M.PROXY_CFG_TTL then
    return proxy_cfg.on
  end
  local on, read_at
  if sh then
    local v = sh:get("cfm_cpanel_proxy_reach")
    if type(v) == "string" then
      local bit, t = v:match("^([01])|([%d%.]+)$")
      t = tonumber(t)
      if bit and t and now - t < _M.PROXY_CFG_TTL and t <= now then
        on, read_at = (bit == "1"), t
      end
    end
  end
  if on == nil then
    on, read_at = read_proxy_cfg(), now
    if sh then
      sh:set("cfm_cpanel_proxy_reach", (on and "1|" or "0|") .. tostring(now), _M.PROXY_CFG_TTL)
    end
  end
  proxy_cfg.at, proxy_cfg.on = read_at, on
  return on
end

-- Tests only: forget the cached answer.
function _M._reset_proxy_cfg() proxy_cfg.at, proxy_cfg.on = nil, false end

-- is_session_api(uri) — the /cpsess<N>/ session-token subset: the API, login
-- and websocket calls cPanel's own UI makes (File Manager save/upload, …).
-- It is the ONLY part the web edge passes through (cfm.lua Step 0d). The rest
-- of what the panel ports pass (/api/, /session, /execute/, /json-api/ …) are
-- ordinary app route names; a Host that did not really reach cpsrvd would
-- hand those to a docroot app without the WAF. A `/cpsess<digits>/` path is
-- cPanel's alone.
local SESSION_KINDS = { "json-api", "execute", "xml-api", "login", "websocket" }
_M.SESSION_KINDS = SESSION_KINDS

-- Case-insensitive: the Go decision engine sees only a lowercased URI (its
-- log parser lowercases), so both sides must agree on that. Under Step 0d's
-- gates the request reaches cpsrvd, which rejects a bogus-case path itself.
function _M.is_session_api(uri)
  local kind = (uri or ""):lower():match("^/cpsess%d+/([%a%-]+)/")
  if not kind then return false end
  for _, k in ipairs(SESSION_KINDS) do
    if kind == k then return true end
  end
  return false
end

return _M
