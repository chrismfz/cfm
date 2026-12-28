-- Fragments of configs/lua/cfm_waf_detectors.lua at 1fb3a25a, in its order: not a module, never loaded.

-- ===== rule 602: line 1229 =====
function _M.detect_ip_host(host)
  local h = strip_host_port(host)
  if h == "" then return false end
  if is_ipv4_literal(h) then return true end
  if is_ipv6_literal(h) then return true end
  return false
end


-- ===== rule 336: line 2371 =====
-- detect_scanner_ua (rule 336, challenge_v2): User-Agents that name a scanner or
-- misspell a browser on purpose, measured on the same logs. None loaded a
-- page's assets like a browser.
--   UA_MOZLILA          `Mozlila/5.0 (… Bulid/NRD90M …) … Moblie Safari`:
--                       the webshell hunt for `/images/images/cache.php`,
--                       `/moddofuns.php`, `/filefuns.php`. The token is the
--                       misspelt product, not `Bulid/`: some real Huawei
--                       browsers send `Bulid/` and load pages like people.
--   UA_NEMESIIS         `nemesiis-bulk/3.0 (CVE-…)`, `bissa-nemesiis/1.0`,
--                       `nemesiis-go/1.0`: ASP.NET `/(X(A))/` and `a"b.aspx`
--                       probes.
--   UA_PHPREGEXSCANNER  `PhpRegexScanner/1.0`: SQLi and SSTI probes in
--                       shop filters.
local SCANNER_UA = {
  { "mozlila/",        "UA_MOZLILA" },
  { "nemesiis",        "UA_NEMESIIS" },
  { "phpregexscanner", "UA_PHPREGEXSCANNER" },
}
function _M.detect_scanner_ua(headers)
  headers = headers or {}
  local ual = lower(header_string(headers["user-agent"] or headers["User-Agent"]))
  if ual == "" then return nil end
  for _, t in ipairs(SCANNER_UA) do
    if has(ual, t[1]) then return t[2] end
  end
  return nil
end

-- ===== rule 612: line 4390 =====
-- detect_fetch_metadata_missing: the edge-only "Sec-Fetch tell" (Track-2 Stage 1b,
-- docs/challenge.md §11). A request that CLAIMS a modern Sec-Fetch-capable
-- browser but ships none of the headers such a browser always sends on a page
-- navigation is an automation stack that only spoofed its User-Agent.
--
-- Stacked, deliberately conservative (logonly SHADOW — measure the FP rate via
-- waf_fp_hunt before this weight ever feeds a score). ALL of:
--   1. method GET|HEAD and Accept contains text/html  → a top-level page
--      navigation (assets/XHR carry their own Sec-Fetch-Dest, out of scope).
--   1a. NOT an infrastructure path (`/robots.txt`, `/.well-known/*`) — those are
--      fetched header-poor by crawlers and ACME/DCV/security validators.
--   2. NO Sec-Fetch-* header at all.
--   3. NO Accept-Language.
--   4. UA claims Chrome >= 76 or Firefox >= 90         → a browser that WOULD
--      send Sec-Fetch (Chrome 76+/FF 90+). Safari is intentionally excluded:
--      Sec-Fetch is only Safari 16.4+ (Mar 2023) and old iOS is a live FP
--      population — and headless stacks overwhelmingly spoof Chrome anyway.
--   5. NOT a self-declared crawler (ua_is_declared_crawler).
--   6. A named in-app browser (ua_is_in_app_browser) that satisfies 1-5 gets
--      NO_FETCH_META_IN_APP instead of the tell proper — checked LAST, so a UA
--      that is also a declared crawler, or a fetch of an infra path, never
--      reaches it.
-- A real browser NORMALLY satisfies 1+4 but never 2+3 together; an honest
-- curl/wget/python client fails 4 (it doesn't claim a browser). The known
-- exceptions — a real Chromium WebView inside a social app ships neither header
-- on a navigation (clause 6), and crawlers/validators fetch infra paths
-- header-poor (clause 1a) — are handled explicitly, which is why this rule can
-- never be promoted past logonly on the "no real browser trips it" argument
-- alone. Returns one of three tags, or nil:
--   NO_FETCH_META_NO_ACCEPT_LANG — the tell proper (browser-claiming automation);
--   NO_FETCH_META_IN_APP         — clause 6: a named in-app browser
--                                  (IN_APP_UA_TOKENS) that satisfies 1-5; still
--                                  recorded, separable, weighted on its own, and
--                                  clamped to logonly by the caller (cfm_waf.lua)
--                                  whatever the rule's mode — measurement only.
--   NO_FETCH_META_GFE            — clause 7: a ",gzip(gfe)" (Google-front-end
--                                  relayed) UA that satisfies 1-6; measured
--                                  apart, follows the rule's mode (not clamped).
--
-- Two suppress-only carve-outs return nil instead of measuring (they can only
-- stand the rule down, never accuse): infrastructure paths (`/robots.txt`,
-- `/.well-known/*` — hit by crawlers + ACME/DCV/security validators that claim
-- `text/html` yet ship no other browser headers) and self-declared bots (clause
-- 5's named tokens). A flagged client's real page fetches still trip it.
--
-- ⚠️ LOAD-BEARING INVARIANT — the "no Accept-Language" clause (3) is NOT optional.
-- Sec-Fetch is HTTPS-only (fetch-metadata spec), and this WAF also runs on the
-- plain-HTTP :80 vhost, where a REAL browser sends NO Sec-Fetch either — so on
-- HTTP clause (2) is satisfied by every real browser and Accept-Language is the
-- ONLY thing separating them from automation. Dropping clause (3) to "strengthen"
-- the rule would mass-false-positive on real HTTP browser traffic. Keep both.
--
-- Cheap-first ordering: the Sec-Fetch/Accept-Language checks stand down the common
-- case (a real browser, which sends both) before the ~50-token crawler scan, so
-- that loop only runs for the tiny set that already looks header-poor.
function _M.detect_fetch_metadata_missing(headers, method, path)
  headers = headers or {}
  method = lower(method or "get")
  if method ~= "get" and method ~= "head" then return nil end

  -- (1) HTML navigation only.
  local accept = lower(headers["accept"] or headers["Accept"] or "")
  if not has(accept, "text/html") then return nil end

  -- (1a) Infrastructure paths that legitimate crawlers and ACME/DCV/security
  -- validators fetch (they claim text/html but ship no other browser headers)
  -- are a separate category: measuring the tell there is noise, not signal — the
  -- same client's real page fetches still trip it. Suppress-only (path is
  -- spoofable, but this can only stand the rule DOWN). Placed AFTER the text/html
  -- gate so lower(path) runs only for the nav set, not every asset/XHR GET (the
  -- cheap-first ordering this detector documents). `path` is the request path
  -- only (no query); nil is treated as "".
  local p = lower(path or "")
  -- robots.txt / .well-known (ACME/DCV/security validators), the IAB ad-verification
  -- files (ads.txt/app-ads.txt crawlers: RhythmOne, code200 — 612 hygiene 2026-09-23),
  -- and feed endpoints (RSS pollers claim text/html but ship no browser headers).
  -- Suppress-only (path is spoofable, but this can only stand the rule DOWN).
  if p == "/robots.txt" or p == "/ads.txt" or p == "/app-ads.txt"
     or begins(p, "/.well-known/") or p:match("/feed/?$") then return nil end

  -- (2) Any Sec-Fetch-* present → a real browser (or a stack that bothers to send
  -- them); stand down. Presence, not value — a present-but-empty header still
  -- counts as "sent". This eliminates the common case (real HTTPS browsers) first.
  if headers["sec-fetch-site"] or headers["Sec-Fetch-Site"]
     or headers["sec-fetch-mode"] or headers["Sec-Fetch-Mode"]
     or headers["sec-fetch-dest"] or headers["Sec-Fetch-Dest"]
     or headers["sec-fetch-user"] or headers["Sec-Fetch-User"] then
    return nil
  end

  -- (3) A real browser always sends its language preferences. Presence, not value
  -- (matches the Sec-Fetch treatment above): a present-but-empty Accept-Language
  -- still counts as "sent". This is the load-bearing HTTP clause (see header note).
  if headers["accept-language"] ~= nil or headers["Accept-Language"] ~= nil then
    return nil
  end

  local ua = lower(headers["user-agent"] or headers["User-Agent"] or "")
  if ua == "" then return nil end -- empty UA is rule_bad_ua's job, not this tell

  -- (4) UA must claim a Sec-Fetch-capable browser, else it isn't "lying".
  local claims = false
  local cver = ua:match("chrome/(%d+)")
  if cver and tonumber(cver) >= 76 then
    claims = true
  else
    local fver = ua:match("firefox/(%d+)")
    if fver and tonumber(fver) >= 90 then claims = true end
  end
  if not claims then return nil end

  -- (5) Known crawlers are a separate category — never part of this measurement.
  -- After every cheap gate, so this ~50-token scan (and clause 6's) runs only
  -- for the already-header-poor tiny set.
  if ua_is_declared_crawler(ua) then return nil end

  -- (5b) Viber's link-preview fetcher (612 hygiene 2026-09-23): a header-poor
  -- navigation with a FIXED stale build UA and no self-identifying token,
  -- landing on shared product/article URLs — the largest benign pool in the
  -- tell (~1.2k hits/7d from ~1k GR residential IPs). The preview hop gives no
  -- other signal (the separate og:image fetch does carry a "Viber/" token), so
  -- key on the build string (plain substring — a longer UA still matches).
  -- Suppress-only, and sound ONLY because this rule is
  -- logonly MEASUREMENT: a spoofed build buys no bypass (the tell enforces
  -- nothing), and when Viber bumps the build this simply stops matching and the
  -- hit falls back to the generic tag. Revisit if 612 is ever promoted.
  if has(ua, "chrome/108.0.5359.98") then return nil end

  -- (6) In-app browsers (a person inside TikTok & co.) are real navigations that
  -- happen to ship header-poor: the tell's known false-positive pool, not
  -- automation. Recorded under their own tag, never silently dropped (see
  -- IN_APP_UA_TOKENS for why a suppress would be the wrong shape here).
  if ua_is_in_app_browser(ua) then return "NO_FETCH_META_IN_APP" end

  -- (7) ",gzip(gfe)" — Google's front end appends it to a request it relays
  -- (2026-10-06: ~90 hits/7d, Google LLC plus some mobile-carrier egress,
  -- ordinary article URLs). Could be a person behind a Google proxy or a bot on
  -- Google infrastructure, and the string is trivially spoofable, so it is
  -- neither suppressed nor clamped: its own tag, measured apart, following the
  -- rule's mode. Whether it deserves an exemption is decided on its own counts
  -- before any promotion (keyed on Google's ranges, not on the string).
  if has(ua, "gzip(gfe)") then return "NO_FETCH_META_GFE" end

  return "NO_FETCH_META_NO_ACCEPT_LANG"
end


-- ===== rule 410, 413: line 8888 =====
-- Webshell drop-name basenames are matched on the URI's final path segment
-- (after the last "/", before "?"), so legitimate paths like
-- `/help/r57.php-explained.html` don't trigger. New entries: append the
-- lowered basename to the appropriate set. Don't include path prefixes
-- (e.g. `/uploads/c99.php` would never match — `c99.php` is what we test).
--
-- The list is split by confidence into two tiers (mirrors the 437/438 split):
--
--   WEBSHELL_NAMES_KNOWN — proper-noun webshell/tool names with essentially
--   zero legitimate use (c99, r57, wso, b374k, indoxploit, p0wny, aspxspy,
--   jspspy, …). A request for one of these at any path is a drop probe.
--   Routed to rule 413 (`rule_webshell_path_known`), block-tier.
--
--   WEBSHELL_NAMES — generic / ambiguous names that are OVERWHELMINGLY attack
--   probes but carry a residual false-positive tail: `adminer.php` (a real DB
--   tool), `alfa.php` (the ALFA shell, but "alfa" is a real word/brand), and
--   short numeric/single-letter names (`1.php`, `x.php`, `a.php`, `shell.php`,
--   `cmd.jsp`) that can be a developer's scratch file. Routed to rule 410
--   (`rule_webshell_path`), challenge-tier. NOTE: WAF_WEBSHELL is a high-risk
--   reason, so this challenge is only recoverable for an as-yet-uncleared
--   client — a client already holding a clearance cookie has its 410 challenge
--   converted to block (post_clearance_action). An automated dropper is stopped
--   either way.
local WEBSHELL_NAMES_KNOWN = {
  ["c99.php"]            = true,
  ["c99shell.php"]       = true,
  ["r57.php"]            = true,
  ["r57shell.php"]       = true,
  ["b374k.php"]          = true,
  ["wso.php"]            = true,
  ["wsoshell.php"]       = true,
  ["ws0.php"]            = true,  -- wso/wso-shell variant, not generic "ws"
  ["webshell.php"]       = true,
  ["minishell.php"]      = true,
  ["p0wny.php"]          = true,
  ["p0wny-shell.php"]    = true,
  ["alfashell.php"]      = true,  -- unambiguous; bare alfa.php is challenge-tier (below)
  ["indoxploit.php"]     = true,
  ["aspxspy.aspx"]       = true,
  ["aspxshell.aspx"]     = true,
  ["jspspy.jsp"]         = true,
  ["jshell.jsp"]         = true,
}

local WEBSHELL_NAMES = {
  ["adminer.php"]        = "TOOL",  -- legit DB tool; challenge, never hard-block
  ["alfa.php"]           = true,  -- ALFA TEaM shell, but "alfa" is a real word/brand (Alfa Romeo/Insurance, alpha): no ban
  ["shell.php"]          = true,
  ["mini.php"]           = true,
  ["ws.php"]             = "TOOL",  -- a gallery's API; the same
  ["x.php"]              = true,
  ["xx.php"]             = true,
  ["xxx.php"]            = true,
  ["1.php"]              = true,
  ["2.php"]              = true,
  ["3.php"]              = true,
  ["a.php"]              = true,
  ["cmd.aspx"]           = true,
  ["cmd.jsp"]            = true,
}

-- [W1] Webshell drop path. Returns "PATH:<basename>", is_known on hit ("TOOL:" for
-- what an owner may have there: a challenge, `modes` of 410); nil on miss. `is_known` is true for the block-tier proper-noun set, false for the
-- ambiguous challenge-tier set — the caller picks the rule id / mode from it.
-- Pure URI inspection — no body, headers, or normalisation beyond lower().
-- Cost: one lower() + a single string.match for the basename + set lookups.
function _M.detect_webshell_path(uri)
  if not uri or uri == "" then return nil end

  -- Strip query and fragment, isolate basename. lower() last so the table
  -- keys can be lowercase only.
  local path = uri:match("^([^?#]+)") or uri
  local base = (path:match("^.*/(.*)$") or path)
  if not base or base == "" then return nil end
  base = lower(base)

  if WEBSHELL_NAMES_KNOWN[base] then
    return "PATH:" .. base, true
  end
  local kind = WEBSHELL_NAMES[base]
  if kind then
    return (kind == "TOOL" and "TOOL:" or "PATH:") .. base, false
  end
  return nil
end


-- ===== rule 104: line 11621 =====
-- ── Rule 104: a request for a secret file by name (WAF_SECRET_FILE) ─────────
-- A GET / HEAD / POST whose path names a file that holds secrets and that no
-- visitor asks for: an app's .env, a Git checkout or its credentials, an SSH
-- key, cloud credentials, Terraform state, a shell history, a copy of
-- wp-config.php (wp-config.*, editor leftovers included) or of another PHP
-- file (.bak / .old / .save, an editor's ~ / .swp / .swo / .orig),
-- /proc/self/environ.
--
-- The malpath list (webdetector_malpaths.txt) names the same files, but it is
-- read from the access log: the request that starts the malpath challenge has
-- already been served. Rule 201 scores /.env, /.git/ and wp-config.php too,
-- but only for a client whose User-Agent already scored (empty, a script
-- library), and scanners send a browser's: on earth (2026-12-13) it had 0
-- URI_ENV / URI_WPCONFIG hits against thousands of such requests in the
-- access log. This rule is the in-path check, on the first request.
--
-- Narrow on purpose (CLAUDE.md §6, "promote logonly -> challenge -> block"):
--   * GET, HEAD and POST only: the reads (Apache's default handler serves a
--     static file to a POST too). WebDAV verbs (PUT, MOVE, PROPFIND, ...)
--     never match.
--   * A WebDAV client reads every file it syncs with a plain GET, so a
--     WebDAV target (is_webdav_target: Nextcloud's /remote.php/, a gated
--     cPanel Web Disk host) never matches, and neither does a cPanel session
--     path (/cpsess<N>/...: File Manager's viewer reads a customer's .env or
--     wp-config.php there, on the panel ports and the proxy subdomains). A
--     docroot holds no /cpsess<N>/ directory, so that skip leaks nothing.
--   * The last path segment is matched by exact name, prefix or suffix,
--     never as a substring of the whole path (/blog/environment/ is not .env).
--   * .env templates (.env.example, .env.sample, .env.dist, .env.template)
--     are published on purpose and never match.
-- Tags: ENV, GIT, SSH_KEY, SSH_DIR, AWS, HTPASSWD, TERRAFORM, CREDENTIALS,
-- HISTORY, WPCONFIG, PHP_BACKUP, PROC_ENVIRON; since 2026-12-20 (the names a
-- GCP sweep and the malpath list ask for, read from the fleet's edge logs)
-- CRED_DOTFILE, SFTP_CONFIG, APPSETTINGS, APP_SECRETS, DOCKER,
-- DOCKER_COMPOSE, KUBE, WP_DEBUG_LOG, SQL_DUMP. Never: a single-page app's
-- runtime config (/config.json, /config.js, /env.js, /env.json,
-- /runtime-config.json, /firebase-config.json): sites on the fleet serve
-- them to their visitors' browsers (greenstrom.gr, ivessel.ai), and a
-- Firebase web config is public by design. Since 2026-12-21 BUILD_CONFIG:
-- a JavaScript project's build or process config by name
-- (SECRET_BUILD_CONFIG_STEMS), which no page ever loads.
-- Built in a closure: the main chunk is at Lua's 200-local limit, so this
-- section adds no local to it.
_M.detect_secret_file_path = (function()
  local SECRET_FILE_METHODS = { get = true, head = true, post = true }
  local SECRET_FILE_DIRS = {
    { "/.git/",             "GIT" },
    { "/.ssh/",             "SSH_DIR" },
    { "/.aws/",             "AWS" },
    { "/proc/self/environ", "PROC_ENVIRON" },
    -- 2026-12-20 (the GCP sweep): a Docker / Kubernetes client's config
    -- holds registry and cluster credentials.
    { "/.docker/",          "DOCKER" },
    { "/.kube/",            "KUBE" },
  }
  -- 2026-12-20: whole paths, matched at the end of the path.
  local SECRET_FILE_PATH_SUFFIXES = {
    -- WordPress's WP_DEBUG_LOG default: paths, queries, sometimes
    -- credentials and customers' e-mail addresses.
    { "/wp-content/debug.log", "WP_DEBUG_LOG" },
    -- An editor's SFTP plugin config, with the server's password.
    { "/.vscode/sftp.json",    "SFTP_CONFIG" },
  }
  -- 2026-12-20: database dumps by the names the sweeps ask for (no generic
  -- *.sql: a site may publish one on purpose), each also gzip / zip / tar.gz
  -- / bz2 compressed.
  local SECRET_FILE_SQL_STEMS = {
    ["database"] = true, ["dump"] = true, ["db"] = true, ["backup"] = true,
    ["mysql"] = true, ["db_backup"] = true, ["data"] = true,
    ["mysqldump"] = true, ["dbdump"] = true, ["www"] = true,
  }
  local SECRET_FILE_SQL_EXTS = { ".sql", ".sql.gz", ".sql.zip", ".sql.tar.gz", ".sql.bz2" }
  -- 2026-12-21: a JavaScript project's build or process config, .js / .cjs /
  -- .mjs / .ts / .cts / .mts. A bundler or process manager reads it from the
  -- project's directory; no page ever loads it, so a request for one is a
  -- scanner's (a 2026-12-20/21 sweep asked for all of them on every node;
  -- four days of the 7 edge nodes' logs held no 200 from a real file).
  -- ecosystem.config (pm2) carries the app's environment, next / nuxt /
  -- vite / webpack / gatsby configs often an env block, knexfile and
  -- ormconfig the database credentials. These files do sit in docroots
  -- (a WordPress plugin's webpack.config.js, a Laravel app's vite.config.js),
  -- which is why they are worth refusing. A runtime config the browser
  -- loads (/config.js, /env.js, /runtime-config.js, /aws-exports.js) is not
  -- one of them. The static-asset locations in cfm-edge.conf skip cfm.lua,
  -- so their regex leaves these names out (a .js one would never reach this
  -- rule otherwise); cfm_waf_secret_file_test.lua pins that regex to this
  -- list.
  local SECRET_BUILD_CONFIG_STEMS = {
    "ecosystem.config", "next.config", "nuxt.config", "vite.config",
    "webpack.config", "webpack.mix", "gatsby-config", "knexfile", "ormconfig",
  }
  local SECRET_BUILD_CONFIG = {}
  for i = 1, #SECRET_BUILD_CONFIG_STEMS do SECRET_BUILD_CONFIG[SECRET_BUILD_CONFIG_STEMS[i]] = true end
  local SECRET_BUILD_CONFIG_EXTS = { js = true, cjs = true, mjs = true, ts = true, cts = true, mts = true }
  _M.SECRET_BUILD_CONFIG_STEMS = SECRET_BUILD_CONFIG_STEMS  -- the edge conf's static regex (test)
  local SECRET_FILE_NAMES = {
    [".env"]             = "ENV",
    [".git"]             = "GIT",
    [".git-credentials"] = "GIT",
    [".htpasswd"]        = "HTPASSWD",
    ["id_rsa"]           = "SSH_KEY",
    ["id_dsa"]           = "SSH_KEY",
    ["id_ecdsa"]         = "SSH_KEY",
    ["id_ed25519"]       = "SSH_KEY",
    [".bash_history"]    = "HISTORY",
    [".zsh_history"]     = "HISTORY",
    [".sh_history"]      = "HISTORY",
    [".mysql_history"]   = "HISTORY",
    [".psql_history"]    = "HISTORY",
    [".python_history"]  = "HISTORY",
    -- 2026-12-20 (the GCP sweep and the malpath list): client dotfiles
    -- that hold a token or a password.
    [".npmrc"]           = "CRED_DOTFILE",
    [".pypirc"]          = "CRED_DOTFILE",
    [".netrc"]           = "CRED_DOTFILE",
    [".pgpass"]          = "CRED_DOTFILE",
    [".my.cnf"]          = "CRED_DOTFILE",
    [".s3cfg"]           = "CRED_DOTFILE",
    [".boto"]            = "CRED_DOTFILE",
    [".dockercfg"]       = "DOCKER",
    ["sftp-config.json"] = "SFTP_CONFIG",
    [".ftpconfig"]       = "SFTP_CONFIG",
    -- An ASP.NET app's settings (connection strings); a framework's
    -- secrets / database settings (Rails, Symfony).
    ["appsettings.json"] = "APPSETTINGS",
    ["secrets.yml"]      = "APP_SECRETS",
    ["secrets.yaml"]     = "APP_SECRETS",
    ["database.yml"]     = "APP_SECRETS",
    ["database.yaml"]    = "APP_SECRETS",
    ["parameters.yml"]   = "APP_SECRETS",
    ["parameters.yaml"]  = "APP_SECRETS",
  }
  local SECRET_FILE_SUFFIXES = {
    { ".tfstate",              "TERRAFORM" },
    { ".tfstate.backup",       "TERRAFORM" },
    { ".tfvars",               "TERRAFORM" },
    { ".tfvars.json",          "TERRAFORM" },
    { "credentials.json",      "CREDENTIALS" },
    { "service-account.json",  "CREDENTIALS" },
    { "service_account.json",  "CREDENTIALS" },
  }
  local SECRET_FILE_ENV_TEMPLATES = { example = true, sample = true, dist = true, template = true }
  local SECRET_FILE_PHP_LEFTOVERS = { ".php~", ".php.swp", ".php.swo", ".php.orig" }

  local function ends_with(s, suffix)
    return #s >= #suffix and s:sub(-#suffix) == suffix
  end

  -- method: lower-case; uri: the decoded path (ngx.var.uri, no query, on the
  -- web edge and the panel gate alike); host: the request's Host.
  return function(method, uri, host)
    if not SECRET_FILE_METHODS[method or ""] then return nil end
    if type(uri) ~= "string" or uri == "" then return nil end
    local p = lower(uri)
    if p:find("^/cpsess%d+/") then return nil end
    if _M.is_webdav_target(p, host) then return nil end

    for i = 1, #SECRET_FILE_DIRS do
      local d = SECRET_FILE_DIRS[i]
      if has(p, d[1]) then return d[2] end
    end
    for i = 1, #SECRET_FILE_PATH_SUFFIXES do
      local s = SECRET_FILE_PATH_SUFFIXES[i]
      if ends_with(p, s[1]) then return s[2] end
    end

    local last = p:match("^.*/(.*)$") or p
    if last == "" then return nil end

    -- An editor's `name~` copy is the same file (.env~, .htpasswd~).
    local tag = SECRET_FILE_NAMES[last] or SECRET_FILE_NAMES[last:gsub("~$", "")]
    if tag then return tag end

    -- appsettings.<environment>.json (appsettings.Production.json).
    if last:match("^appsettings%.[%w_-]+%.json$") then return "APPSETTINGS" end
    -- docker-compose.yml / .yaml and its per-environment copies
    -- (docker-compose.prod.yml): the services' environment, passwords too.
    if last:match("^docker%-compose%.ya?ml$")
       or last:match("^docker%-compose%.[%w_-]+%.ya?ml$") then
      return "DOCKER_COMPOSE"
    end
    do
      -- The bare stem too (/knexfile, /next.config): with Apache's MultiViews
      -- on, content negotiation serves knexfile.js for it.
      if SECRET_BUILD_CONFIG[last] then return "BUILD_CONFIG" end
      local stem, ext = last:match("^(.+)%.(%a+)$")
      if stem and SECRET_BUILD_CONFIG[stem] and SECRET_BUILD_CONFIG_EXTS[ext] then
        return "BUILD_CONFIG"
      end
    end
    for i = 1, #SECRET_FILE_SQL_EXTS do
      local ext = SECRET_FILE_SQL_EXTS[i]
      if ends_with(last, ext) and SECRET_FILE_SQL_STEMS[last:sub(1, #last - #ext)] then
        return "SQL_DUMP"
      end
    end

    if last:sub(1, 5) == ".env." then
      for word in last:sub(6):gmatch("[^.]+") do
        if SECRET_FILE_ENV_TEMPLATES[word] then return nil end
      end
      return "ENV"
    end

    for i = 1, #SECRET_FILE_SUFFIXES do
      local s = SECRET_FILE_SUFFIXES[i]
      if ends_with(last, s[1]) then return s[2] end
    end

    -- wp-config.php and every copy of it (.bak, .old, .txt, .php~, .php.swp);
    -- wp-config-sample.php (a hyphen) is the published template.
    if last:sub(1, 10) == "wp-config." then return "WPCONFIG" end
    if has(last, ".php.bak") or has(last, ".php.old") or has(last, ".php.save") then
      return "PHP_BACKUP"
    end
    -- An editor leftover of a PHP file is served as its source (config.php~,
    -- db.php.swp, index.php.orig): the same disclosure as a .bak copy.
    for i = 1, #SECRET_FILE_PHP_LEFTOVERS do
      if ends_with(last, SECRET_FILE_PHP_LEFTOVERS[i]) then return "PHP_BACKUP" end
    end
    return nil
  end
end)()
