-- /var/lib/cfm/lua/cfm_waf_detectors.lua (CFM-managed canonical location)
--
-- What cfm_waf.lua and log-cfm.lua read of a request themselves. The WAF's rules are cfm-edge's
-- engine's (edge-native/0008 and 0010 to 0014); here are the gates that only the host can
-- answer and the login endpoints. The fields and the files of a form are the engine's to read
-- (cfm_waf_native_request.lua, edge-native/0017-php-field-reader).
--
-- Initialisation: cfm_waf.lua calls _M.init(CFG, util) once at module
-- load. CFG and the named util helpers are then available as upvalues
-- to every function here. Late-binding upvalues mean their bodies
-- can be defined before init() runs (Lua reads upvalues at call time).
--
-- auth_endpoint_tag, the list of login endpoints, is log-cfm.lua's (the login-outcome
-- column, docs/webdetector-signals-v2.md); the engine's 501 has its own copy (cfm-edge
-- modules/cfm_waf/src/login.rs): change the two together.

local _M = {}

-- Late-bound upvalues populated by _M.init().
local CFG, util
-- The %XX decoder is pure (no CFG), so it is bound at load: the paths that
-- use it (the query's names) work before _M.init and with a partial util alike.
local url_decode_once = require("cfm_waf_util").url_decode_once
_M.trim_ows = require("cfm_waf_util").trim_ows -- a field: the chunk is at Lua's 200 locals
local has, header_string, lower, strip_host_port

-- has/lower are pure (cfm_waf_util requires nothing), so they are bound at
-- load as well: _M.auth_endpoint_tag is called by log-cfm.lua, which can run
-- in a worker before cfm_waf has called init(). init() rebinds them to the
-- same functions.
do
  local ok, u = pcall(require, "cfm_waf_util")
  if ok and type(u) == "table" then has, lower = u.has, u.lower end
end

function _M.init(cfg, u)
  CFG  = cfg
  util = u
  has                                = u.has
  header_string                      = u.header_string
  lower                              = u.lower
  strip_host_port                    = u.strip_host_port
end

-- ─────────────────────────────────────────────────────────────────────────────
-- BLOCK-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

-- The name PHP registers a decoded request variable under, as
-- php_register_variable_ex() (PHP 8) builds it: the name ends at a NUL,
-- leading SPACES (only) go, ` ` and `.` become `_`, and an array name ends at
-- its first `[`. A `[` with no `]` after it becomes `_` instead, and from there
-- on every ` `, `.` and `[` becomes `_` too. Callers that compare case-
-- insensitively lowercase first.
local function php_var_name(k)
  local z = k:find("\0", 1, true)
  if z then k = k:sub(1, z - 1) end
  k = k:gsub("^ +", "")
  local b = k:find("[", 1, true)
  if not b then return (k:gsub("[ %.]", "_")) end
  local base = k:sub(1, b - 1):gsub("[ %.]", "_")
  if k:find("]", b + 1, true) then return base end
  return base .. "_" .. k:sub(b + 1):gsub("[ %.%[]", "_")
end

-- application/x-www-form-urlencoded decode (php_url_decode): `+` is a space,
-- %XX a byte (cfm_waf_util's url_decode_once), a malformed % stays literal.
local function _form_unescape(s)
  return url_decode_once((s:gsub("%+", " ")))
end

-- The query string without every field PHP registers as `name` (decoded,
-- php_var_name: `add.to.cart` is not `add-to-cart`, `add-to-cart[]` is). The
-- kept pairs stay as the client sent them, in order. Returns the new query
-- and how many pairs were dropped. Rule 530's redirect (cfm.lua) strips
-- `add-to-cart` with it, through the same reader the rule detected it with.
function _M.query_without_field(args, name)
  if not args or args == "" then return "", 0 end
  local kept, dropped = {}, 0
  for part in args:gmatch("[^&]+") do
    local eq = part:find("=", 1, true)
    local k = eq and part:sub(1, eq - 1) or part
    if k:find("[%%+]") then k = _form_unescape(k) end
    if k:find("[%z %.%[]") then k = php_var_name(k) end
    if k == name then dropped = dropped + 1 else kept[#kept + 1] = part end
  end
  return table.concat(kept, "&"), dropped
end

-- A Magento SOAP call: a …/soap[/<store>] path (its SOAP front name, which can sit in a
-- subdirectory; the controller handles the body whatever follows the store) whose query names
-- its `services` (every SOAP client sends them there). A shop's own
-- page can be called soap, but Magento refuses a SOAP call without them. cfm.lua reads such a
-- body whatever its Content-Type, as SoapServer does, so that the engine has it for rules 10027
-- and 10028. The word anywhere in the query is enough: a body read for nothing costs little, and
-- which field it is in is the engine's to read.
function _M.magento_soap_call(uri, args)
  if not args or args == "" or not uri or not uri:find("[Ss][Oo][Aa][Pp]") then return false end
  local p = lower(uri):gsub("/+", "/")
  if not (p:find("/soap/?$") or p:find("/soap/", 1, true)) then return false end
  return has(lower(_form_unescape(args)), "services")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- CHALLENGE-CLASS DETECTORS
-- ─────────────────────────────────────────────────────────────────────────────

-- xss_body_admin_request: a request rule 330 leaves alone — a logged-in
-- WordPress user (wordpress_logged_in_ cookie: the block / classic editor,
-- Elementor and the other page builders save markup through admin-ajax and
-- the REST API with it), a request carrying Authorization (REST / API
-- clients: application passwords, WooCommerce keys, site managers; also any
-- form behind HTTP basic auth), WordPress's admin pages except admin-ajax.php
-- and admin-post.php (anonymous front-end forms post there too), Joomla's
-- /administrator/, Live Helper Chat's operator area /site_admin/, and a
-- cPanel session path (/cpsess<N>/: File Manager saving a user's .html) on a
-- cpanel./whm./webmail. proxy host only (cfm_panel_hosts.is_proxy_panel_host).
-- Not on any host, as the malpath matchers skip it: a body rule's request
-- still reaches the app (WordPress boots for POST /cpsess1/x and its plugins
-- read $_POST), so a host-free skip would let a payload go unlogged. Not
-- gated on proxy_hosts_reach_panel either: the File Manager hit came from a
-- node where that gate is off. The module missing (upgrade lag): no skip.
local xss_panel_hosts
local function xss_is_panel_host(host)
  if xss_panel_hosts == nil then
    local ok, m = pcall(require, "cfm_panel_hosts")
    xss_panel_hosts = (ok and type(m) == "table" and m.is_proxy_panel_host) and m or false
  end
  return xss_panel_hosts and xss_panel_hosts.is_proxy_panel_host(host) or false
end

function _M.xss_body_admin_request(uri, cookie, headers, host)
  if has(lower(cookie or ""), "wordpress_logged_in_") then return true end
  if headers and (headers["authorization"] or headers["Authorization"]) then return true end
  local u = lower(uri or "")
  if has(u, "/wp-admin/") and not has(u, "/wp-admin/admin-ajax.php")
     and not has(u, "/wp-admin/admin-post.php") then return true end
  if has(u, "/administrator/") then return true end
  if has(u, "/site_admin/") then return true end
  if u:find("^/cpsess%d+/") and xss_is_panel_host(host) then return true end
  return false
end

-- ─────────────────────────────────────────────────────────────────────────────
-- AUTH / BRUTE / XML-RPC HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

-- log-cfm.lua's auth_field skips any POST whose URI holds neither "login"
-- nor "admin" before calling this: a new leg keyed on neither must change
-- that pre-check too (scripts/tests/cfm_log_auth_test.lua pins every leg).
local function auth_endpoint_tag(uri, method)
  uri = lower(uri or "")
  method = lower(method or "get")

  if has(uri, "/wp-login.php") then return "AUTH_WP_LOGIN" end
  -- phpMyAdmin's index.php serves every action, so not login-only: a POST
  -- there counts only with a password field (pma_password on its login
  -- form; none of its other forms posts one).
  if has(uri, "phpmyadmin") and method == "post" then return "AUTH_PHPMYADMIN" end
  if has(uri, "/xmlrpc.php")   then return "AUTH_WP_XMLRPC" end
  if has(uri, "/user/login") then return "AUTH_DRUPAL_LOGIN" end


if has(uri, "/administrator/index.php") then
  -- Treat Joomla admin as auth only for real login-ish flows,
  -- not every authenticated backend/template/ajax request.
  if method == "post" then
    return "AUTH_JOOMLA_ADMIN"
  end

  if has(uri, "option=com_login") then
    return "AUTH_JOOMLA_ADMIN"
  end

  if has(uri, "view=login") then
    return "AUTH_JOOMLA_ADMIN"
  end
end



  if has(uri, "/admin") and (has(uri, "login") or has(uri, "auth")) then
    return "AUTH_MAGENTO_ADMIN"
  end
  if has(uri, "/admin/") and (has(uri, "index.php") or has(uri, "login")) then
    return "AUTH_OPENCART_ADMIN"
  end

  if has(uri, "/admin/login") then return "AUTH_ADMIN_LOGIN" end
  if has(uri, "/login") and method == "post" then return "AUTH_LOGIN_POST" end

  return nil
end
_M.auth_endpoint_tag = auth_endpoint_tag

-- client_key: the per-client counter key for ip (cfm_selfip.count_key: an
-- IPv6 client's /64, docs/edge-ipv6.md "IPv6 /64 grouping"); the address
-- itself when cfm_selfip cannot load (the client key then, cfm_ipkey).
function _M.client_key(ip) -- not a local: the chunk is at LuaJIT's 200-local cap
  local ok, sip = pcall(require, "cfm_selfip")
  if ok and type(sip) == "table" and sip.count_key then return sip.count_key(ip) end
  local ok2, ik = pcall(require, "cfm_ipkey")
  if ok2 and type(ik) == "table" and ik.client then return ik.client(ip) end
  return ip
end


-- How much of a body cfm.lua reads (waf_body_max_len, cfm_cfg.lua): cfm-edge's engine is told,
-- for the rules that ask whether it saw the whole body.
_M.BODY_CUT = tonumber(os.getenv("CFM_WAF_BODY_MAX_LEN") or "") or 32768

-- The networks WordPress.com / Jetpack call a site's xmlrpc.php from, as
-- Jetpack publishes them (https://jetpack.com/ips-v4.txt, the same eight
-- ranges as its "Add Jetpack IPs to an Allowlist" page; read 2026-10-09).
-- CFG.xmlrpc_jetpack_nets overrides the list (cfm_waf_config.lua) when they
-- change. IPv4 only: Jetpack publishes no IPv6 range.
local JETPACK_NETS_DEFAULT = {
  "122.248.245.244/32", "54.217.201.243/32", "54.232.116.4/32", "192.0.80.0/20",
  "192.0.96.0/20", "192.0.112.0/20", "195.234.108.0/22", "192.0.64.0/18",
}
local jp_src, jp_ranges
local function ipv4_num(ip)
  local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return nil end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
  return ((a * 256 + b) * 256 + c) * 256 + d
end
local function jetpack_ranges()
  local src = CFG.xmlrpc_jetpack_nets
  if type(src) ~= "table" then src = JETPACK_NETS_DEFAULT end
  if src ~= jp_src then
    local r = {}
    for _, cidr in ipairs(src) do
      local ip, bits = tostring(cidr):match("^([%d%.]+)/(%d+)$")
      local n, b = ip and ipv4_num(ip), tonumber(bits)
      if n and b and b >= 0 and b <= 32 then
        local size = 2 ^ (32 - b)
        local lo = n - (n % size)
        r[#r + 1] = { lo, lo + size - 1 }
      end
    end
    jp_src, jp_ranges = src, r
  end
  return jp_ranges
end
local function is_jetpack_ip(ip)
  ip = tostring(ip or ""):gsub("^::ffff:", "")
  local n = ipv4_num(ip)
  if not n then return false end
  for _, r in ipairs(jetpack_ranges()) do
    if n >= r[1] and n <= r[2] then return true end
  end
  return false
end
_M.is_jetpack_ip = is_jetpack_ip

-- ─────────────────────────────────────────────────────────────────────────────
-- UPLOADS
-- ─────────────────────────────────────────────────────────────────────────────

-- Rule 415 (cfm-edge's engine alone): PHP or JSP code in an uploaded file, in the body's first
-- 16 KB. Of a short open tag (`<?` / `<?=`, never `<?php`) in a binary file that opens no
-- plain-text statement the engine says UPLOAD_PHP_TAG_CHANCE, when no file holds any other code:
-- compressed data spells `<? x(` by chance. It counts as code, but on the upload pages of Roundcube and
-- WordPress, behind a login: Roundcube's is known here, WordPress's by the engine
-- (cfm_waf_native_request.lua, wordpress_media). A PDF attached in Roundcube was blocked three times on
-- qualityweb (2026-12-18), then a product photo in WordPress's media library, then a small size of one (2026-12-29). Two wider waivers
-- were reviewed and dropped (2026-12-19): one read from cfm-edge's facts (their short-tag check is
-- narrower, and a decoy file could vouch for the shell), one keyed on the bytes holding no
-- superglobal or shell call (a `<?=` shell built from getenv() / getallheaders() avoids any such
-- list, and the sender picks the magic bytes).
--
-- Roundcube's attachment upload, read where it can only be Roundcube (third
-- review): a cpanel. / whm. / webmail. proxy host (xss_is_panel_host, as rule
-- 302's cPanel carve-out: on any other vhost a POST to /cpsess1/... boots
-- that site's front controller and its plugins read $_POST); the RAW path
-- ($request_uri before `?`), exactly, with no `%`, `//` or dot segment
-- (nginx's $uri decodes and merges them: `/x/up.php/..%2f..%2fcpsess1/...`);
-- and the upload action as a whole query parameter. Residual: with
-- proxysubdomainsoverride=1 a tenant's own webmail.<domain> site can be an
-- app (as for 302).
function _M.roundcube_upload(raw_uri, args, host)
  if type(raw_uri) ~= "string" then return false end
  local path = raw_uri:match("^[^?]*")
  if not path:match("^/cpsess%d+/3rdparty/roundcube/") then return false end
  if path:find("%", 1, true) or path:find("//", 1, true)
     or path:find("/%.%.?/") or path:find("/%.%.?$") then return false end
  if not xss_is_panel_host(host) then return false end
  local a = args or ""
  return (a:match("^_action=upload%f[&%z]") or a:match("&_action=upload%f[&%z]")) ~= nil
end

-- The host of an absolute URL (a Referer or an Origin), lowercased, without
-- userinfo, port or a trailing dot; nil for anything else ("null", a
-- relative Referer).
local function url_host(s)
  local auth = s and s:match("^%a[%w+.%-]*://([^/?#]*)")
  if not auth or auth == "" then return nil end
  return (lower(strip_host_port((auth:gsub("^.*@", "")))):gsub("%.$", ""))
end

-- A request header, lowercased, from either spelling of its name; "" if absent.
local function hdr_lower(headers, name, canon)
  return lower(header_string(headers[name] or headers[canon]) or "")
end

-- The request's own host as the browser named it (the Host header, else the
-- edge's), lowercased, without a port or a trailing dot; "" when unknown.
local function request_host(headers, req_host)
  local host = header_string(headers["host"] or headers["Host"])
  if host == "" then host = req_host or "" end
  return (lower(strip_host_port(host)):gsub("%.$", ""))
end

-- Same site for Sec-Fetch-Site same-site: equal, one under the other, or
-- siblings under a parent that still has a dot (a.example.gr / b.example.gr,
-- not example.gr / other.gr). An approximation of the registrable domain;
-- a sibling under a public suffix such as com.gr also passes, and only to
-- logonly, with the browser's own same-site header.
local function parent(h) return h:match("^[^.]+%.(.+%..+)$") end
local function same_site(a, b)
  if not a or not b then return false end
  if a == b then return true end
  if a:sub(-#b - 1) == "." .. b or b:sub(-#a - 1) == "." .. a then return true end
  local pa = parent(a)
  return pa ~= nil and pa == parent(b)
end

-- Rule 330's other gate, asked only once its markup matched: did one of the
-- site's own pages, or a program with a key of its own, send this POST? Every
-- legitimate hit of the logonly burn-in (2026-11-06 .. 12-27, 8 nodes) was an
-- editor or an admin screen CFM does not know (Moodle, CS-Cart, WHMCS, custom
-- shops), and each one carried its own site's Referer; the payload scanners
-- carried none, or a search engine's. An FP filter like xss_body_admin_request,
-- not a control: a client that forges a Referer passes, unlogged.
--   * a same-site Referer or Origin (same_site: www. / apex and siblings too);
--   * neither, but a browser's own same-site Sec-Fetch-Site (a page under
--     Referrer-Policy: no-referrer, whose Origin is then "null");
--   * an API credential header (a webhook's X-…-Signature, X-Api-Key, a
--     plugin's X-…-Token; not a CSRF token, which says nothing of a client);
--   * /xmlrpc.php: a WordPress app posting an article sends its login in the
--     body and cannot solve a challenge.
function _M.xss_body_own_client(uri, headers, req_host)
  if lower(uri or ""):find("/xmlrpc%.php$") then return true end
  headers = headers or {}
  local ref = url_host(header_string(headers["referer"] or headers["Referer"]))
  local org = url_host(header_string(headers["origin"] or headers["Origin"]))
  local host = request_host(headers, req_host)
  if host ~= "" and (same_site(ref, host) or same_site(org, host)) then return true end
  if not ref and not org then
    local sfs = hdr_lower(headers, "sec-fetch-site", "Sec-Fetch-Site")
    if sfs == "same-origin" or sfs == "same-site" then return true end
  end
  for name, v in pairs(headers) do
    local n = lower(tostring(name))
    if (n:find("signature", 1, true) or n:find("api%-?key$")
        or (n:find("^x%-.*token$") and not n:find("[cx]srf")))
       and header_string(v) ~= "" then
      return true
    end
  end
  return false
end

-- Rule 416's Content-Type class (the tag's suffix): what the body claimed to
-- be. The engine's tag is only the kind of file.
function _M.php_file_body_class(headers)
  headers = headers or {}
  local ct = lower(header_string(headers["content-type"] or headers["Content-Type"]))
  -- MULTIPART only when the media type itself is multipart/* (PHP decides on
  -- it, cut at the first `;`, `,` or blank): a parameter such as
  -- `application/octet-stream; x=multipart/` must not move a body to the
  -- multipart leg's own mode, which may be below the rule's (review,
  -- 2026-12-21)
  local media = ct:match("^%s*([^;,%s]*)") or ""
  if ct == "" then return "NONE"
  elseif media:sub(1, 10) == "multipart/" then return "MULTIPART"
  elseif has(ct, "application/octet-stream") then return "OCTET"
  elseif has(ct, "x-www-form-urlencoded") then return "FORM"
  elseif has(ct, "json") then return "JSON"
  elseif has(ct, "xml") then return "XML"
  elseif has(ct, "text/") then return "TEXT"
  end
  return "OTHER"
end

-- ── WebDAV targets (shared by rules 403 and 104) ──────────────────────────
-- A request a WebDAV client makes on behalf of the site's owner:
--   * Nextcloud / ownCloud (/remote.php/dav, /remote.php/webdav, at any
--     prefix: an install in a subdirectory). A path that only carries the
--     segment after another script (/x.php/remote.php/...) is served by that
--     script, never as a file, so the match cannot leak a file.
--   * a cPanel Web Disk host (webdisk.<domain>, Apache to cpdavd). The Host
--     is the client's, so it counts only under cfm.lua Step 0d's gates: a
--     registrable-domain name (cfm_panel_hosts.is_proxy_panel_host, asked
--     about the same name under `cpanel.`) and proxysubdomains=1 with
--     proxysubdomainsoverride=0, which route every webdisk.* Host to cpdavd.
--     Elsewhere a spoofed `Host: webdisk.x` would reach a docroot.
-- uri is the decoded path (ngx.var.uri); host the request's Host.
_M.is_webdav_target = (function()
  return function(uri, host)
    if lower(uri or ""):find("/remote%.php/") then return true end
    local h = lower(host or "")
    if not h:find("^webdisk%.") then return false end
    local okp, ph = pcall(require, "cfm_panel_hosts")
    if not (okp and type(ph) == "table" and ph.is_proxy_panel_host
            and ph.proxy_hosts_reach_panel) then
      return false
    end
    return (ph.is_proxy_panel_host("cpanel." .. h:sub(9))
            and ph.proxy_hosts_reach_panel()) and true or false
  end
end)()

-- body_facts_past_enforced(tag): 418 enforces (blocks) PHP context in an uploaded FILE only
-- (2026-12-19). A post with a second `<?php` block after its first 32 KB still counts there, so a
-- field (`_FIELD`), a call next to a superglobal (`_SG_`) and HIDDEN stay logonly whatever 418's
-- mode, by choice, until a burn-in on cfm-edge's per-marker facts.
function _M.body_facts_past_enforced(tag)
  if type(tag) ~= "string" or tag:sub(1, 5) ~= "PAST_" then return false end
  return tag:sub(-5) == "_FILE" and not tag:find("_SG_", 1, true)
end

return _M
