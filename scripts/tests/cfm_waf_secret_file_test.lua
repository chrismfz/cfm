-- Tests for rule 104 (rule_secret_file_path, WAF_SECRET_FILE, block since
-- 2026-12-20, its ban capped in Go): a GET / HEAD / POST for a secret file by
-- name.
--
-- The positives are paths from the fleet's edge logs (2026-12-12/13, the
-- census behind the malpath list's fifth read): .env and its variants, Git
-- checkouts, SSH keys, Terraform state, credential JSON, shell histories,
-- wp-config.php copies, PHP .bak / .old / .save copies (the blackpedals.gr
-- `.php.bak_pre_android` that a site served with 200), /proc/self/environ.
-- The negatives are what a site serves on purpose or a site owner's own tool
-- reads: .env templates, wp-config-sample.php, a slug that only contains a
-- name, a non-PHP editor leftover, a public key, a WebDAV verb, a WebDAV
-- target (Nextcloud, a gated cPanel Web Disk host), a cPanel session path
-- (File Manager's viewer). The 2026-12-20 additions (dotfiles with a token,
-- SFTP configs, appsettings, docker-compose, /.docker/, /.kube/, framework
-- secrets YAML, WordPress's debug.log, database dumps by name) are paths a
-- GCP sweep and others asked for on orion, earth and virgo that day; the
-- single-page-app runtime configs the same sweep asked for are negatives
-- (sites on the fleet serve them).

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local function set_only(map)
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then waf.set_rule(k, "disabled") end
  end
  for k, m in pairs(map) do waf.set_rule(k, m) end
end

local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"

local function req(uri, method, host)
  host = host or "example.gr"
  return { uri = uri, args = "", method = method or "GET", raw_uri = uri,
           host = host, ip = "203.0.113.7",
           headers = { host = host, ["user-agent"] = CHROME,
                       accept = "text/html,application/xhtml+xml",
                       ["accept-language"] = "el-GR,el;q=0.9" },
           body = "", cookie = "" }
end

local function fires(uri, tag, method, host)
  local hit, reason, _, action, _, rid = waf.check(req(uri, method, host))
  local label = (method or "GET") .. " " .. uri
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == "WAF_SECRET_FILE:" .. tag,
        label .. " — reason WAF_SECRET_FILE:" .. tag .. " (got " .. tostring(reason) .. ")")
  check(rid == 104, label .. " — rule 104 (got " .. tostring(rid) .. ")")
  check(action == "logonly", label .. " — logonly (got " .. tostring(action) .. ")")
end
local function clean(uri, method, host)
  local hit, reason, _, _, _, rid = waf.check(req(uri, method, host))
  check(not (hit == true and rid == 104),
        (method or "GET") .. " " .. uri .. " — must NOT fire 104 (got " .. tostring(reason) .. ")")
end

-- ── Shipped configuration ──────────────────────────────────────────────────
check(waf.get_config().rule_secret_file_path == "block", "104 ships block")
do
  local hit, reason, _, action, _, rid = waf.check(req("/.env"))
  check(hit == true and rid == 104 and action == "block" and reason == "WAF_SECRET_FILE:ENV",
        "shipped: /.env is a 403 as rule 104 (got " .. tostring(action) .. " " .. tostring(reason) .. ")")
end

set_only({ rule_secret_file_path = "logonly" })

-- ── Positives ──────────────────────────────────────────────────────────────
fires("/.env", "ENV")
fires("/laravel/.env", "ENV")
fires("/.ENV", "ENV")
fires("/.env.local", "ENV")
fires("/.env.production", "ENV")
fires("/.env.bak", "ENV")
fires("/.git/config", "GIT")
fires("/.git/HEAD", "GIT")
fires("/app/.git/logs/HEAD", "GIT")
fires("/id_rsa", "SSH_KEY")
fires("/backup/id_ed25519", "SSH_KEY")
fires("/id_ecdsa", "SSH_KEY")
fires("/id_dsa", "SSH_KEY")
fires("/.ssh/authorized_keys", "SSH_DIR")
fires("/.aws/credentials", "AWS")
fires("/.htpasswd", "HTPASSWD")
fires("/terraform.tfstate", "TERRAFORM")
fires("/infra/terraform.tfstate.backup", "TERRAFORM")
fires("/prod.tfvars", "TERRAFORM")
fires("/credentials.json", "CREDENTIALS")
fires("/azure-credentials.json", "CREDENTIALS")
fires("/google-service-account.json", "CREDENTIALS")
fires("/firebase_service_account.json", "CREDENTIALS")
fires("/.bash_history", "HISTORY")
fires("/.zsh_history", "HISTORY")
fires("/.python_history", "HISTORY")
fires("/wp-config.php", "WPCONFIG")
fires("/blog/wp-config.php.bak", "WPCONFIG")
fires("/wp-config.php.save", "WPCONFIG")
fires("/wp-config.php_", "WPCONFIG")
fires("/config.inc.php.bak", "PHP_BACKUP")
fires("/index.php.old", "PHP_BACKUP")
fires("/configuration.php.save", "PHP_BACKUP")
fires("/wp-content/themes/blackpedals/inc/install-v001.php.bak_pre_android", "PHP_BACKUP")
fires("/proc/self/environ", "PROC_ENVIRON")
fires("/vite/@fs/proc/self/environ", "PROC_ENVIRON")
fires("/.env", "ENV", "HEAD")
-- Apache's default handler serves a static file to a POST too.
fires("/.env", "ENV", "POST")
-- Editor leftovers of a secret are secrets (the malpath list has them too).
fires("/wp-config.php~", "WPCONFIG")
fires("/wp-config.php.swp", "WPCONFIG")
fires("/wp-config.php.orig", "WPCONFIG")
fires("/.env.swp", "ENV")
fires("/wp-config.bak", "WPCONFIG")
fires("/wp-config.old", "WPCONFIG")
fires("/wp-config.txt", "WPCONFIG")
fires("/.git", "GIT")
fires("/.git-credentials", "GIT")
fires("/.env~", "ENV")
fires("/.htpasswd~", "HTPASSWD")
-- A PHP file's editor leftover is served as its source.
fires("/public_html/config.php~", "PHP_BACKUP")
fires("/site/.functions.php.swp", "PHP_BACKUP")
fires("/site/db.php.swo", "PHP_BACKUP")
fires("/index.php.orig", "PHP_BACKUP")
-- Only the decoded path reaches the rule (no query cut): a %3F the edge
-- decoded into "?" is part of the path.
fires("/x?/.env", "ENV")

-- 2026-12-20 additions (paths from the fleet's edge logs that day).
fires("/.npmrc", "CRED_DOTFILE")
fires("/.netrc", "CRED_DOTFILE")
fires("/.pgpass", "CRED_DOTFILE")
fires("/.my.cnf", "CRED_DOTFILE")
fires("/.s3cfg", "CRED_DOTFILE")
fires("/.pypirc", "CRED_DOTFILE")
fires("/.boto", "CRED_DOTFILE")
fires("/.dockercfg", "DOCKER")
fires("/.docker/config.json", "DOCKER")
fires("/.kube/config", "KUBE")
fires("/sftp-config.json", "SFTP_CONFIG")
fires("/.vscode/sftp.json", "SFTP_CONFIG")
fires("/.ftpconfig", "SFTP_CONFIG")
fires("/appsettings.json", "APPSETTINGS")
fires("/appsettings.Production.json", "APPSETTINGS")
fires("/api/appsettings.Development.json", "APPSETTINGS")
fires("/docker-compose.yml", "DOCKER_COMPOSE")
fires("/docker-compose.yaml", "DOCKER_COMPOSE")
fires("/docker-compose.prod.yml", "DOCKER_COMPOSE")
fires("/secrets.yml", "APP_SECRETS")
fires("/config/database.yml", "APP_SECRETS")
fires("/app/config/parameters.yml", "APP_SECRETS")
fires("/wp-content/debug.log", "WP_DEBUG_LOG")
fires("/blog/wp-content/debug.log", "WP_DEBUG_LOG")
fires("/database.sql", "SQL_DUMP")
fires("/dump.sql", "SQL_DUMP")
fires("/db.sql", "SQL_DUMP")
fires("/backup.sql.gz", "SQL_DUMP")
fires("/backup.sql.zip", "SQL_DUMP")
fires("/data/dump.sql", "SQL_DUMP")
fires("/mysqldump.sql", "SQL_DUMP")
fires("/www.sql", "SQL_DUMP")
fires("/db_backup.sql.tar.gz", "SQL_DUMP")

-- 2026-12-21: a JavaScript project's build / process config (the sweep's
-- .js names; four days of the 7 edge nodes' logs held no 200 from a real file).
fires("/ecosystem.config.js", "BUILD_CONFIG")
fires("/next.config.js", "BUILD_CONFIG")
fires("/next.config.mjs", "BUILD_CONFIG")
fires("/app/next.config.js", "BUILD_CONFIG")
fires("/nuxt.config.ts", "BUILD_CONFIG")
fires("/vite.config.js", "BUILD_CONFIG")
fires("/laravel/vite.config.js", "BUILD_CONFIG")
fires("/wp-content/plugins/gp-premium/webpack.config.js", "BUILD_CONFIG")
fires("/webpack.mix.js", "BUILD_CONFIG")
fires("/gatsby-config.js", "BUILD_CONFIG")
fires("/knexfile.js", "BUILD_CONFIG")
fires("/ormconfig.cjs", "BUILD_CONFIG")
fires("/NEXT.CONFIG.JS", "BUILD_CONFIG")
-- The bare stem: Apache's MultiViews serves knexfile.js for /knexfile.
fires("/knexfile", "BUILD_CONFIG")
fires("/next.config", "BUILD_CONFIG")

-- ── Negatives ──────────────────────────────────────────────────────────────
-- Published templates and samples.
clean("/.env.example")
clean("/.env.sample")
clean("/.env.dist")
clean("/.env.local.example")
clean("/.env.template")
clean("/wp-config-sample.php")
clean("/wp-admin/setup-config.php")
-- Editor leftovers of a file whose source is no secret.
clean("/site/style.css~")
clean("/site/notes.txt.swp")
-- Names that only contain a secret name, or a neighbour of one.
clean("/blog/environment/")
clean("/.envrc")
clean("/my.env")
clean("/.github/workflows/ci.yml")
clean("/.gitignore")
clean("/.gitlab-ci.yml")
clean("/id_rsa.pub")
clean("/products/id_rsa-guide")
clean("/.htaccess")
clean("/config.php.dist")
clean("/backup.php")
clean("/index.php")
clean("/wp-content/plugins/x/admin.php")
clean("/docs/terraform-tfstate-explained/")
clean("/credentials.json/edit")
clean("/proc/self/")
-- 2026-12-20: what a site serves on purpose next to the new names.
-- A single-page app's runtime config (greenstrom.gr, ivessel.ai serve them).
clean("/config.json")
clean("/config.js")
clean("/env.js")
clean("/env.json")
clean("/runtime-config.json")
clean("/firebase-config.json")
clean("/asset-manifest.json")
clean("/.vite/manifest.json")
clean("/openapi.json")
-- 2026-12-21: runtime configs a browser loads stay out of BUILD_CONFIG, and
-- so do neighbours of its names.
clean("/runtime-config.js")
clean("/aws-exports.js")
clean("/config.prod.js")
clean("/next.config.json")
clean("/next.config.js.map")
clean("/my-next.config.js")
clean("/docs/vite.config.js/")
clean("/vite.config.html")
clean("/webpack.config.prod.js")
-- Neighbours of the new names.
clean("/appsettings")
clean("/appsettings.json.html")
clean("/docker-compose-guide/")
clean("/blog/docker-compose.html")
clean("/wp-content/debug.log.html")
clean("/wp-content/uploads/debug.log.png")
clean("/my-database.sql")
clean("/downloads/sample.sql")
clean("/schema.sql")
clean("/db.sqlite")
clean("/.npmrc.example")
clean("/.dockerignore")
clean("/docs/kube/config")
-- cPanel's own database backup download is a session path.
clean("/cpsess1234567890/getsqlbackup/db.sql.gz")
clean("/")
-- WebDAV verbs never match.
clean("/.env", "PUT")
clean("/wp-config.php.bak", "MOVE")
clean("/.git/config", "PROPFIND")
clean("/.env", "DELETE")

-- A WebDAV client reads every file it syncs with a plain GET.
clean("/remote.php/dav/files/u/proj/.git/config")
clean("/nextcloud/remote.php/webdav/site/.env")
-- cPanel File Manager's viewer (decoded %2f), on the panel ports and the
-- proxy subdomains; a docroot holds no /cpsess<N>/ directory.
clean("/cpsess1234567890/viewer/home/u/public_html/.env")
clean("/cpsess1/viewer/home/u/public_html/wp-config.php")
-- Not a session path: the prefix must be /cpsess<digits>/.
fires("/cpsessx/.env", "ENV")
fires("/blog/cpsess1/.env", "ENV")

-- A cPanel Web Disk host counts only under Step 0d's gates.
do
  local stub_reach, stub_reg = true, true
  package.loaded["cfm_panel_hosts"] = {
    is_proxy_panel_host     = function(h) return stub_reg and h == "cpanel.example.gr" end,
    proxy_hosts_reach_panel = function() return stub_reach end,
  }
  clean("/public_html/.env", "GET", "webdisk.example.gr")
  clean("/public_html/wp-config.php~", "GET", "WebDisk.Example.gr")
  -- The gate off (proxysubdomains=0 or override=1): a spoofed Host reaches
  -- a docroot.
  stub_reach = false
  fires("/public_html/.env", "ENV", "GET", "webdisk.example.gr")
  stub_reach = true
  -- is_proxy_panel_host refuses the name.
  fires("/.env", "ENV", "GET", "webdisk.other.gr")
  -- No cfm_panel_hosts: fail closed (the rule runs).
  package.loaded["cfm_panel_hosts"] = nil
  package.preload["cfm_panel_hosts"] = function() error("absent") end
  fires("/.env", "ENV", "GET", "webdisk.example.gr")
  package.preload["cfm_panel_hosts"] = nil
end

-- ── Direct detector calls ──────────────────────────────────────────────────
local det = require("cfm_waf_detectors")
check(det.detect_secret_file_path("get", "") == nil, "empty uri")
check(det.detect_secret_file_path("get", nil) == nil, "nil uri")
check(det.detect_secret_file_path(nil, "/.env") == nil, "nil method")
check(det.detect_secret_file_path("get", "/.env", nil) == "ENV", "nil host")

-- ── The static-asset locations leave the BUILD_CONFIG names to cfm.lua ─────
-- Both static-asset locations in cfm-edge.conf skip cfm.lua, so a .js build
-- config would reach the origin without meeting this rule. Their regex carries
-- a negative lookahead built from det.SECRET_BUILD_CONFIG_STEMS: one list,
-- pinned here.
do
  local stems = det.SECRET_BUILD_CONFIG_STEMS
  check(type(stems) == "table" and #stems > 0, "SECRET_BUILD_CONFIG_STEMS exported")
  local alts = {}
  for i = 1, #(stems or {}) do alts[i] = (stems[i]:gsub("%.", "\\.")) end
  local want = "(?!.*/(?:" .. table.concat(alts, "|") .. ")\\.js$)"
  local f = io.open("configs/cfm-edge.conf", "r")
  local conf = f and f:read("*a") or ""
  if f then f:close() end
  local n, with = 0, 0
  for line in conf:gmatch("[^\n]+") do
    if line:find("^%s*location ~%* \"%^%(%?!%.%*\\%.%(%?:phtml") and line:find("css|js", 1, true) then
      n = n + 1
      if line:find(want, 1, true) then with = with + 1 end
    end
  end
  check(n == 2, "cfm-edge.conf has 2 static-asset locations (got " .. n .. ")")
  check(with == n, "every static-asset location leaves the BUILD_CONFIG names to cfm.lua: " .. want)
end

-- ── Off switch ─────────────────────────────────────────────────────────────
set_only({ rule_secret_file_path = "disabled" })
clean("/.env")

-- ── A promotion to block is a block (the edge 403) ─────────────────────────
set_only({ rule_secret_file_path = "block" })
do
  local hit, reason, _, action, _, rid = waf.check(req("/.env"))
  check(hit == true and rid == 104 and action == "block" and reason == "WAF_SECRET_FILE:ENV",
        "block mode — 403 as rule 104 (got " .. tostring(action) .. " " .. tostring(reason) .. ")")
end

-- ── 104 is armed: a held rule on the same request must not take its headline ─
-- (wafsec sees only the headline, and 101 / 103 ban nobody).
set_only({ rule_secret_file_path = "block", rule_traversal = "block", rule_traversal_raw_path = "block" })
do
  local r = req("/.env")
  r.raw_uri = "/x/%2e%2e/.env"
  local hit, reason, _, action, _, rid = waf.check(r)
  check(hit == true and rid == 104 and action == "block",
        "104 owns the headline over 103 (got " .. tostring(rid) .. " " .. tostring(reason) .. ")")
  r = req("/.env")
  r.args = "f=../../../../etc/passwd"
  hit, reason, _, action, _, rid = waf.check(r)
  check(hit == true and rid == 104 and action == "block",
        "104 owns the headline over 101 (got " .. tostring(rid) .. " " .. tostring(reason) .. ")")
  -- Alone, the traversal rules still block.
  r = req("/x")
  r.raw_uri = "/a/%2e%2e/x"
  hit, _, _, _, _, rid = waf.check(r)
  check(hit == true and rid == 103, "103 alone still blocks (got " .. tostring(rid) .. ")")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_secret_file_test: OK")
