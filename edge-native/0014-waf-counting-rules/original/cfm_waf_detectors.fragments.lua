-- Fragments of configs/lua/cfm_waf_detectors.lua at ec53ca20: what rules 501, 502 and 512 counted
-- with, in its order: not a module, never loaded. They use the upvalues `cap` (util.cap) and
-- `shd` (require "cfm_shdict"), and util.json_unescape_ascii, which went with them.

-- ===== line 793
-- A fixed-window hit counter: the count of hits on key in the window its
-- first hit opened (`win` seconds). cfm_shdict.incr: one atomic incr, the
-- key's TTL set at creation and left alone, so the window closes `win` after
-- its first hit as it did with the old ts/cnt pair; never dict:incr with an
-- init (cfm_shdict.lua). nil when the dict refuses (full, wrong type).
local function window_count(shdict, key, win)
  -- A window under 1 s would be no expiry (0) or a refused add (< 0).
  if not win or win < 1 then win = 1 end
  local cnt = shd.incr(shdict, key, 1, win)
  -- The first hit only opens the window, as the old ts/cnt pair did: a
  -- threshold of 1 still needs a second hit.
  if cnt and cnt < 2 then return 0 end
  return cnt
end

-- The password field names a login form posts, as PHP registers them
-- (php_var_name): WordPress `pwd`, Drupal `pass`, Joomla `passwd`, OpenCart
-- and most custom forms `password`, phpMyAdmin `pma_password`; plus `login`, Magento's login[username] +
-- login[password] array, read only on its admin route.
-- waf_body_max_len as cfm.lua reads it (cfm_cfg.lua).
local AUTH_BODY_CUT = tonumber(os.getenv("CFM_WAF_BODY_MAX_LEN") or "") or 32768
_M.BODY_CUT = AUTH_BODY_CUT

-- body_was_cut: did the edge see less than the whole body PHP will read? It
-- reads the first waf_body_max_len bytes, or none of it (no Content-Length on
-- HTTP/3, a read that failed). A complete body of exactly that size reads as
-- cut too, on the safe side. The one test for "cut" (501's padded login, 511's
-- real-pingback check); keep it here rather than a copy per rule.
local function body_was_cut(body, headers)
  local clen_raw = headers and (headers["content-length"] or headers["Content-Length"])
  local clen = tonumber(header_string(clen_raw)) or 0
  return #body >= AUTH_BODY_CUT or clen > #body or (body == "" and clen_raw == nil)
end
local AUTH_QUERY_FIELDS = { route = true, _format = true }
local AUTH_PASSWORD_FIELDS = { pwd = true, pass = true, passwd = true, password = true, login = true,
                               pma_password = true }

-- Rule 501 counts credential SUBMISSIONS: a POST to a login endpoint that
-- carries a password field, read the way PHP reads the body
-- (php_request_fields). It used to count every request to the endpoint, so
-- an OpenCart / Joomla / Magento admin navigating or saving (`/admin/
-- index.php?route=…`, `POST /administrator/index.php`) or a GET of the login
-- page counted like a guess (edge Lua sweep 2026-10-09). XML-RPC carries no
-- form field and is left to 510-512, which read its payload.
--
-- Returns the tag from the threshold on (else nil), then for every submission that
-- counts the tag it counts as, and how many there were (window_count).
function _M.detect_auth_burst(ip, host, uri, method, shdict, args, body, headers)
  if not shdict or not ip or ip == "" then return nil end
  -- POST only: PHP fills $_POST for a POST alone.
  if lower(method or "") ~= "post" then return nil end
  body = body or ""
  headers = headers or {}

  local luri = lower(uri or "")
  local tag = auth_endpoint_tag(uri, method)
  -- Magento's admin login posts to the admin route itself (`/admin/`,
  -- `/admin/admin/index/index/key/…`), which no path test can tell from an
  -- admin save; its form is login[username] + login[password]. A path
  -- SEGMENT `admin` only: WordPress's /wp-admin/admin-ajax.php (its hottest
  -- POST) must not pay a field parse here.
  local magento = not tag and (luri:find("/admin/", 1, true) or luri:find("/admin$"))
  if not tag and not magento then return nil end
  -- XML-RPC is 510-512's (they read its payload, Jetpack carve-out included).
  if tag == "AUTH_WP_XMLRPC" then return nil end

  -- An endpoint that only logs in. The Joomla / OpenCart admin index serves
  -- every admin action, so only its login route qualifies (OpenCart's sits in
  -- the query; Joomla's option=com_login is posted in the body).
  -- The query keys as PHP registers them in $_GET (php_request_fields):
  -- `route=common%2Flogin`, `%5Fformat=`, `.format=` (PHP's `_format`).
  -- Parsed only for the two tags that read it. The value is compared after
  -- its leading blanks, as OpenCart 4 trims $_GET (`route=%20common/login`).
  local q
  local function q_has(name, prefix)
    if not q then
      q = (args and args ~= "") and _M.php_request_fields("get", args, "", headers, AUTH_QUERY_FIELDS) or {}
    end
    for _, v in ipairs(q[name] or {}) do
      if not prefix or lower((v:gsub("^[%s%z]+", ""))):sub(1, #prefix) == prefix then return true end
    end
    return false
  end
  local login_only = tag == "AUTH_WP_LOGIN" or tag == "AUTH_DRUPAL_LOGIN" or tag == "AUTH_LOGIN_POST"
    or tag == "AUTH_ADMIN_LOGIN" or tag == "AUTH_MAGENTO_ADMIN"
    or (tag == "AUTH_OPENCART_ADMIN" and q_has("route", "common/login"))

  -- The edge reads the first waf_body_max_len bytes of a body, or none of it
  -- (no Content-Length on HTTP/3, a read that failed). A login form is never
  -- that big: a body cut there (a complete one of exactly that size reads as
  -- cut too, on the safe side), or a POST whose body went unread, was padded
  -- to push the password past the cut, and PHP still reads it. Counted by the
  -- path, as the rule always did, on a login-only endpoint; a big body on an
  -- admin index is an upload or a save. Residual: a Joomla admin login padded
  -- past the cut (its login posts a session CSRF token too).
  local cut = body_was_cut(body, headers)
  if body == "" and not cut then return nil end

  local cred = false
  if cut then
    cred = login_only
  elseif tag == "AUTH_DRUPAL_LOGIN" and q_has("_format") then
    -- Drupal's REST login decodes the body by `_format` (json, xml …),
    -- whatever the Content-Type says: any body is a login attempt.
    cred = true
  else
    local f = _M.php_request_fields("post", args, body, headers, AUTH_PASSWORD_FIELDS)
    local function in_body(t)
      local n = 0
      for i = 1, #(t or {}) do if t.srcs[i] == "body" then n = n + 1 end end
      return n
    end
    if magento then
      if in_body(f.login) >= 2 then tag, cred = "AUTH_MAGENTO_ADMIN", true end
    else
      -- `login` alone is a username; two of them are Magento's
      -- login[username] + login[password] (its storefront loginPost too).
      for name, t in pairs(f) do
        if name ~= "login" and in_body(t) > 0 then cred = true; break end
      end
      if not cred and in_body(f.login) >= 2 then cred = true end
      -- A JSON login (SPA forms): a password key in the body, by media type
      -- or by shape, its \u00XX escapes decoded as json_decode reads them.
      if not cred and (php_media_type(php_content_type(headers)):find("json", 1, true) or body:find("^%s*{")) then
        local lb = lower(util.json_unescape_ascii(body))
        cred = lb:find('"pass"%s*:') or lb:find('"password"%s*:') or lb:find('"pwd"%s*:')
               or lb:find('"passwd"%s*:') or false
      end
    end
  end
  if not cred then return nil end

  local win = tonumber(CFG.auth_window_sec or 20) or 20
  local thr = tonumber(CFG.auth_burst_threshold or 8) or 8

  -- Per client across vhosts, whatever `host` says (cfm_waf.lua step 25).
  local host_key = "-"

  -- One atomic counter per window (window_count): the get-then-set pair it
  -- replaces lost increments between workers and could restart a window.
  -- Per client: an IPv6 client's /64 (client_key).
  local cnt = window_count(shdict, "auth|w|" .. _M.client_key(ip) .. "|" .. host_key .. "|" .. tag, win)
  return cnt and cnt >= thr and tag or nil, tag, cnt
end

-- Returns the tag of a hit (else nil); then what the request is by itself, `:COUNTS` for a
-- HEAD that is a hit from the threshold on only; then how many of those there were.
function _M.detect_wp_login_probe(uri, method, headers, ip, host, shdict)
  uri = lower(uri or "")
  method = lower(method or "get")
  headers = headers or {}

  if not has(uri, "/wp-login.php") then return nil end

  local ua  = lower(headers["user-agent"] or headers["User-Agent"] or "")
  local ref = lower(headers["referer"]   or headers["Referer"]   or "")
  local accept = lower(headers["accept"] or headers["Accept"] or "")

  if method == "head" then
    local empty_ua = (ua == "")
    local missing_accept = (accept == "")
    local suspicious_ua_family =
      has(ua, "sqlmap") or has(ua, "nikto") or has(ua, "nmap") or has(ua, "masscan")
      or has(ua, "curl/") or has(ua, "python-requests") or has(ua, "wget/")

    local repeated_head, counted = false, nil
    if shdict and ip and ip ~= "" then
      local win = tonumber(CFG.auth_wp_login_head_window_sec or 20) or 20
      local thr = tonumber(CFG.auth_wp_login_head_threshold or 3) or 3
      -- Per client across vhosts, whatever `host` says (cfm_waf.lua step 25).
      local host_key = "-"

      -- Per client: an IPv6 client's /64 (client_key).
      local cnt = window_count(shdict, "authwph|w|" .. _M.client_key(ip) .. "|" .. host_key .. "|AUTH_WP_LOGIN_HEAD", win)
      if cnt and cnt >= thr then
        repeated_head = true
      end
      counted = cnt
    end

    local certain = empty_ua or missing_accept or suspicious_ua_family
    return (certain or repeated_head) and "AUTH_WP_LOGIN_HEAD" or nil,
      certain and "AUTH_WP_LOGIN_HEAD" or "AUTH_WP_LOGIN_HEAD:COUNTS", counted
  end

  if method == "post" and ua == "" and ref == "" then
    return "AUTH_WP_LOGIN_NO_UA_REF", "AUTH_WP_LOGIN_NO_UA_REF"
  end

  return nil
end


-- ===== line 1031
-- Narrow carve-out for known-legit WordPress XML-RPC traffic.
-- Goal: avoid challenging Jetpack while keeping generic XML-RPC protection.
-- The markers below are the client's to send (`?for=jetpack`, a UA, the word
-- in the body), so since 2026-10-09 the request must also come from a
-- Jetpack network (is_jetpack_ip): a marker alone let any client run
-- system.multicall / pingback.ping past rules 510-512 and 501.
local function is_known_legit_xmlrpc(uri, args, headers, body, ip)
  uri = lower(uri or "")

  -- F24: gate on the URI FIRST. This predicate runs on the WAF hot path for every
  -- request (cfm_waf.lua sections 26 & 28), but only /xmlrpc.php traffic can ever
  -- be "legit xmlrpc" — so short-circuit before the args/body normalize
  -- (double-url-decode + lowercase + cap) below, which was pure waste on the
  -- ~99% of requests that aren't xmlrpc.
  if not has(uri, "/xmlrpc.php") then
    return false
  end
  if not is_jetpack_ip(ip) then
    return false
  end

  args = normalize(cap(args or "", CFG.max_scan_len))
  body = normalize(cap(body or "", CFG.max_scan_len))
  headers = headers or {}

  local ua = lower(headers["user-agent"] or headers["User-Agent"] or "")

  -- Jetpack commonly identifies itself via query/body markers.
  if has(args, "for=jetpack") then
    return true
  end
  if has(body, "jetpack") then
    return true
  end
  if has(ua, "jetpack") or has(ua, "wordpress.com") then
    return true
  end

  return false
end
_M.is_known_legit_xmlrpc = is_known_legit_xmlrpc

-- Returns the tag from the threshold on (else nil), then the tag of every POST that counts,
-- and how many there were (window_count).
function _M.detect_xmlrpc_post_burst(ip, host, uri, method, shdict, args, headers, body)
  if not shdict or not ip or ip == "" then return nil end

  uri = lower(uri or "")
  method = lower(method or "get")

  if method ~= "post" then return nil end
  if is_known_legit_xmlrpc(uri, args, headers, body, ip) then
    return nil
  end

  if not has(uri, "/xmlrpc.php") then return nil end

  local win = tonumber(CFG.xmlrpc_post_window_sec or 60) or 60
  local thr = tonumber(CFG.xmlrpc_post_threshold or 6) or 6

  -- Per client across vhosts, whatever `host` says (cfm_waf.lua step 25).
  local host_key = "-"

  -- Per client: an IPv6 client's /64 (client_key); the legit-caller check
  -- above stays on the address.
  local cnt = window_count(shdict, "xmlrpc|w|" .. _M.client_key(ip) .. "|" .. host_key, win)
  return cnt and cnt >= thr and "AUTH_WP_XMLRPC_POST_BURST" or nil, "AUTH_WP_XMLRPC_POST_BURST", cnt
end
