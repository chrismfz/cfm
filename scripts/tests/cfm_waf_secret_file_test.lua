-- Tests for rule 104 (rule_secret_file_path, WAF_SECRET_FILE, logonly): a GET /
-- HEAD for a secret file by name.
--
-- The positives are paths from the fleet's edge logs (2026-12-12/13, the
-- census behind the malpath list's fifth read): .env and its variants, Git
-- checkouts, SSH keys, Terraform state, credential JSON, shell histories,
-- wp-config.php copies, PHP .bak / .old / .save copies (the blackpedals.gr
-- `.php.bak_pre_android` that a site served with 200), /proc/self/environ.
-- The negatives are what a site serves on purpose or a WebDAV client handles
-- by itself: .env templates, wp-config-sample.php, editor leftovers, a slug
-- that only contains a name, a public key, a write method.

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

local function req(uri, method)
  local host = "example.gr"
  return { uri = uri, args = "", method = method or "GET", raw_uri = uri,
           host = host, ip = "203.0.113.7",
           headers = { host = host, ["user-agent"] = CHROME,
                       accept = "text/html,application/xhtml+xml",
                       ["accept-language"] = "el-GR,el;q=0.9" },
           body = "", cookie = "" }
end

local function fires(uri, tag, method)
  local hit, reason, _, action, _, rid = waf.check(req(uri, method))
  local label = (method or "GET") .. " " .. uri
  check(hit == true, label .. " — hit=true (got " .. tostring(hit) .. ")")
  check(reason == "WAF_SECRET_FILE:" .. tag,
        label .. " — reason WAF_SECRET_FILE:" .. tag .. " (got " .. tostring(reason) .. ")")
  check(rid == 104, label .. " — rule 104 (got " .. tostring(rid) .. ")")
  check(action == "logonly", label .. " — logonly (got " .. tostring(action) .. ")")
end
local function clean(uri, method)
  local hit, reason, _, _, _, rid = waf.check(req(uri, method))
  check(not (hit == true and rid == 104),
        (method or "GET") .. " " .. uri .. " — must NOT fire 104 (got " .. tostring(reason) .. ")")
end

-- ── Shipped configuration ──────────────────────────────────────────────────
check(waf.get_config().rule_secret_file_path == "logonly", "104 ships logonly")
fires("/.env", "ENV")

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

-- ── Negatives ──────────────────────────────────────────────────────────────
-- Published templates and samples.
clean("/.env.example")
clean("/.env.sample")
clean("/.env.dist")
clean("/.env.local.example")
clean("/.env.template")
clean("/wp-config-sample.php")
clean("/wp-admin/setup-config.php")
-- Editor leftovers: WebDAV clients write and read them by themselves.
clean("/wp-config.php~")
clean("/public_html/config.php~")
clean("/site/.functions.php.swp")
clean("/site/db.php.orig")
clean("/.env.swp")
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
clean("/")
-- Not a read: WebDAV writes and moves never match.
clean("/.env", "PUT")
clean("/wp-config.php.bak", "MOVE")
clean("/.git/config", "PROPFIND")
clean("/.env", "POST")

-- ── The panel gate passes $request_uri, query included ─────────────────────
local det = require("cfm_waf_detectors")
check(det.detect_secret_file_path("get", "/.env?x=1") == "ENV", "query cut: /.env?x=1")
check(det.detect_secret_file_path("get", "/index.php?f=.env") == nil, "query cut: .env in the query only")
check(det.detect_secret_file_path("get", "") == nil, "empty uri")
check(det.detect_secret_file_path("get", nil) == nil, "nil uri")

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

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("cfm_waf_secret_file_test: OK")
