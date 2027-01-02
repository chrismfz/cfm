# Account forensics (`account_forensics`)

Read-only compromise triage of one cPanel account, as an MCP tool: "is this
account hacked, and where". It does in one call what an operator otherwise
does by hand on every incident: find the WordPress installs, list the admins
from the database, look for implants, snippets, uploads PHP and cron
persistence.

- MCP: `account_forensics` (`user`*, `days` default 14, max 90). From
  cfm-web: `node_call node=<server> tool=account_forensics arguments={"user":"x"}`.
  cfm-web needs no change: `node_call` forwards any node tool.
- API: `GET /api/v1/system/account-forensics?user=&days=`, admin only (a
  scoped token gets 403; `docs/endpoint_scope_inventory.md`).
- Code: `internal/acctforensics` (walk, database, findings),
  `internal/apiserver/account_forensics_endpoint.go`,
  `internal/mcpserver/account_forensics.go`.

## Why, and the plan it belongs to

The OPS notes of orion, rigel, earth and virgo (2026-11/12) show the same
cleanup repeated by hand: SQL-injected hidden admins (orion), an
unfinished install taken over (rigel), an old LFI backdoor (earth),
the 2026-12-01 credential replay across four nodes (ShellBot: login with a
stolen password → wp-file-manager → `mu-plugins/ea_*.php`, `wp-helper-*`),
a WPCode-snippet backdoor (virgo), the WP Rocket CVE drop. Each time:
find, dump, quarantine, reset, write the OPS entry, copy a watch script to
every node.

The plan has three phases; only the first is built.

1. **Read-only triage on the node** (this tool, and `wp_checksums` for file
   integrity against wordpress.org). Built.
2. **An incident ("case") in cfm-web**: the indicators, the nodes and
   accounts hit, a watch window that re-runs the sweep instead of an
   `ir-watch.sh` copied to each node, and a fleet sweep of one indicator.
   Not built.
3. **Cleanup actions as a CLI** (`cfm ir …`): quarantine (move, never
   delete, with a manifest), a database dump before any database change,
   remove an admin, reset passwords and sessions, rotate salts,
   `DISALLOW_FILE_EDIT`, a marked `.htaccess` block, reinstall from wp.org.
   Every action writes its rollback manifest and its OPS.md entry
   (WHY / BEFORE / CHANGE / AFTER / ROLLBACK / FOLLOW-UP). Run by an operator
   (or an agent with the operator's approval) over ssh; the node MCP stays
   read-only. Not built.

## Rules (why it looks the way it does)

- **It never runs customer code.** `wp-config.php` and `version.php` are
  read as text with regular expressions; no `include`, no wp-cli, no PHP
  binary. The same rule held in the WP Rocket fix (the option was changed
  through HEX/UNHEX, not WordPress).
- **It never writes** and never follows a symlink. Every directory is
  opened relative to its parent's descriptor with `O_NOFOLLOW` and must be
  the inode the parent's listing stat'ed, and files are read the same way:
  a directory the account swaps for a symlink while the scan runs is not
  entered (a path-based walk would follow it, as root). A symlink is never
  walked, and one that points out of the home is a finding (the
  symlink-attack kit on earth), except cPanel's own `access-logs` link to
  the account's domlogs. A home that is itself a symlink (a moved account)
  is walked only when the account owns its target; otherwise the call
  fails rather than report an empty account.
- **Directories are listed in batches** (512 names), and the bounds are
  checked inside a directory too: one huge cache directory cannot run past
  the budget. Discovery gets 40 % of the 12 s, so the installs it found
  are always checked with the rest. At most 200 installs are reported (then
  `truncated`); the cap stops discovery only, those 200 get every check.
- **Known benign shapes are not findings:** cPanel's `access-logs` link, a
  link to `/dev/null` (`.bash_history` hardening), the CloudLinux selector
  environments (`virtualenv/`, `nodevenv/`, `rubyvenv/`: links into
  `/opt/alt`, not walked), and an incident file name inside a `vendor/` or
  locale directory (`lang/`, `languages/`, `locale/`, `i18n/`: Carbon ships
  `Lang/sh.php`, the Serbo-Croatian locale).
- **A planted config cannot point the scan elsewhere.** `wp-config.php` is
  used only when the account's uid owns it, and its database is read only
  when cPanel's map (`/var/cpanel/databases/<user>.json`) lists it as the
  account's and `DB_HOST` is local. Without a map only the full `<user>_`
  prefix counts: the 8-character prefix of an old account can be another,
  shorter account's full one. The identifiers are checked against
  `^[A-Za-z0-9_]{1,64}$` before they go into SQL.
- **A decoy in wp-config.php is a finding, not a silent pick.** The file is
  read as text: comments are dropped outside string literals, the first
  `define()` and the last `$table_prefix` win (as in PHP), and a value with
  more than one different literal (one inside a string, a dead branch) is
  `wp_config_ambiguous`. A database read with no `siteurl` is
  `db_no_siteurl`: an empty decoy database would otherwise read as clean.
- **The database session is read-only** (`SET SESSION TRANSACTION READ
  ONLY`), and every query runs on that one connection: a dropped connection
  fails the remaining queries instead of being replaced by a fresh,
  writable session. Credentials are the ones the MySQL governor auto-detects
  (`/root/.my.cnf`, the governor cnf, DirectAdmin's conf); the open is bounded
  by the scan's 4 s database budget. The session also gets a server-side
  limit per statement, 1.5 s (`max_statement_time` on MariaDB,
  `max_execution_time` on MySQL): on a client timeout the driver only
  closes its socket and the query keeps running, and that closed socket
  fails every later query of the scan. Under the client's 2 s, the server's
  error ends a slow query and the connection stays usable.
- **The report's strings are the account's.** Paths, admin logins and
  emails, snippet titles and excerpts, crontab lines and symlink targets are
  written by the account (or its attacker); the MCP description tells the
  model they are data, never instructions.
- **At most two scans run at once per node**; a third gets `429` with
  `Retry-After` (a retry storm or a fan-out must not start parallel root
  walks).
- **Unknown is not clean.** The walk is bounded (12 s, 400k entries) under
  cfm-web's 20 s `node_call` timeout; a cut-short scan sets `truncated` with a
  reason and leads `findings` with `scan_truncated`. A snippet store that
  exists but could not be read says so (`snippets_unread`); only a missing
  table reads as absent.

## What it checks

Per WordPress install (a directory with `wp-includes/version.php`, found up
to five levels under the home; `mail/`, `logs/`, `.cpanel/` and the like are
skipped):

| Check | Finding | Severity |
|---|---|---|
| Admin with a duplicate login (all users, case-insensitive) | `admin_duplicate_login` | high |
| Admin whose role WordPress did not write (`s:1:"1"` or `b:0` instead of `b:1`, the SQL-injected admins on orion, 2026-11-17; any value still grants the role, WordPress takes roles from the keys) | `admin_caps_not_written_by_wordpress` | high |
| Admin registered in the window | `admin_registered_in_window` | high |
| Admin with no email / with an application password | `admin_no_email`, `admin_has_application_password` | medium |
| Active plugin from the incident list | `ioc_plugin_active` | high |
| `wp-config.php` value with competing literals (a decoy) | `wp_config_ambiguous` | medium |
| Database read has no `siteurl` (wrong or decoy database) | `db_no_siteurl` | medium |
| WPCode post or Code Snippets row calling eval, assert, base64_decode, gzinflate, str_rot13, create_function, wp_set_auth_cookie, wp_create_user, shell functions | `snippet_suspicious` | high |
| …or only request superglobals, file_put_contents, exec/system, curl_exec, add_role | `snippet_suspicious` | medium |
| Incident file/dir names (table below) | `ioc_name` | high |
| PHP under `wp-content/uploads/` (not a tiny `index.php`) | `php_in_uploads` | high |
| PHP in `wp-content/cache/background-css` or `fonts` (WP Rocket CVE-2026-125812) | `php_in_cache` | high |
| A trigger or event in any of the account's databases that writes to WordPress's users (the 2026-12 backdoor; `docs/wp-sweep.md`) | `db_code` | high |
| A routine that does, or any other trigger on a WordPress table | `db_code` | medium |
| The databases' triggers, events and routines could not be read | `db_code_unread` | info |
| A mu-plugin changed in the window (all mu-plugins are listed) | `mu_plugin_changed` | medium |
| Empty PHP files (a webshell Imunify emptied) | `zero_byte_php` | medium |
| PHP in `wp-admin/`, `wp-includes/` or the install root changed in the window (a core update too) | `core_changed` | medium |

The report also carries, per install, the PHP changed under `wp-content`
counted per plugin/theme (`recent_php_by_component`), so "the plugin that
changed yesterday" stands out from a routine update.

Account-wide: `symlink_out_of_home` (high), `htaccess_changed` (medium),
`cron_suspicious` (medium: fetch-and-run, base64 decode, `/tmp`, `/dev/shm`,
`perl -e`, `python -c`, `php -r`, `nohup`), `crontab_unreadable` (medium: the
crontab exists but could not be read, so the cron check did not run), and
`scan_incomplete` (info: read errors during the walk; see `errors`).

**SSH keys and their history** come from the daemon's persistence audit
(`docs/persistence-audit.md`; read from its last scan, no new scan), under
`persistence`: the authorized_keys files the account logs in with (a shared
home's included) and its key, cron and file changes in the window, newest
first, each with the window it happened in. Findings:

| Finding | kind | severity |
|---|---|---|
| A key that carries a critical flag now (the mdrfckr botnet key) | `ssh_key_flagged` | high |
| A key that carries a warning flag now (unparsable, a group-writable file, …) | `ssh_key_flagged` | medium |
| A key file whose keys were not read (a symlink out of the home, a read error) | `ssh_keys_not_read` | medium |
| A change the audit published in the window (flagged, or a key added for root) | `persistence_change` | high |
| Any other key added in the window | `ssh_key_added` | medium |
| Any other cron line added in the window | `cron_line_added` | medium |
| The audit's last scan failed | `persistence_audit_failing` | info |

Ten of each kind are named, the rest counted. A change is named as the
daemon log names it (a cron line by its hash; the crontab's lines are in
`crontab`). The audit off (`PERSIST_AUDIT = 0`), not scanned yet, or with
its baseline inside the window is said in `persistence.notes`: then
"no change" is not "nothing added".

"Changed in the window" is mtime OR ctime: an attacker resets mtime, not
ctime. The cost: a restore (JetBackup), a fixperms or a chown also sets
ctime, so after one of those nearly everything reads as changed; the
per-component counts and the restore date tell the two apart.

### Incident names

One list, in `internal/acctforensics/walk.go`; add a name with its source.

| Name | Where | Source |
|---|---|---|
| `wp-file-manager` | plugin dir / active plugin | orion and rigel cleanups (2026-11-17), credential replay (2026-12-01) |
| `wp-helper-*` | plugin dir / active plugin | credential replay (2026-12-01) |
| `ea_*.php` | `mu-plugins/` | credential replay (2026-12-01) |
| `it.php` | `mu-plugins/` | dropper re-writing it (orion, 2026-11-26) |
| `sag.php`, `sh.php` | anywhere | rigel cleanup (2026-11-17) |

## File integrity against wordpress.org (`wp_checksums`)

A second tool, for the question the triage cannot answer: which core or
plugin file was changed or added. An implant keeps a plugin's file name and
can reset its mtime; it cannot keep the release's md5.

- MCP: `wp_checksums` (`user`*, `install` = one install's path from
  `account_forensics`, absolute or relative to the home; `plugins` default
  true). API: `GET /api/v1/system/wp-checksums?user=&install=&plugins=`,
  admin only. A named install is opened directly beneath the home (no
  symlink followed) with no discovery walk, so nothing else in the home
  (a crowd of files) can stop its check; "no such install" (404) is
  answered only when that directory holds no `wp-includes/version.php`
  (nor a `wp-load.php` beside a `wp-includes`, or a
  `wp-includes/version.php`, that is a symlink). Without
  `install`, the check counts its own entries apart from the discovery's,
  and a discovery cut short is `discovery_incomplete` (medium: an install
  it did not reach is not in the report). Code: `internal/acctforensics/checksums.go` (the check),
  `wporg.go` (the source and its cache).
- **Core**: the version and the locale come from `wp-includes/version.php`
  (`$wp_version`, `$wp_local_package`); the set is
  `api.wordpress.org/core/checksums/1.0/?version=&locale=`, falling back to
  `en_US` when the locale has none (its translated files then show as
  `modified_other`; its `wp-includes/version.php`, which only appends the
  `$wp_local_package` line, is compared without that line). A version with
  no published set, or none readable, is `core_unknown_release` (medium):
  wordpress.org publishes every release, so a `$wp_version` changed to
  dodge the check (`6.5.2-src`, `abc`) is itself a finding, as is a beta
  or dev build on a live site, and a `version.php` that is a symlink (not
  followed, so the version is not read). The install root's files, `wp-admin/` and
  `wp-includes/` are compared, plus the release's files at the root of
  `wp-content/plugins/` (`index.php`, `hello.php`); the rest of
  `wp-content/` is the site's own. A missing or symlinked `wp-admin/` /
  `wp-includes/` is `core_tree_not_compared` (medium: its files are hidden
  from the check). In those two trees, which hold the release's files and
  nothing else, a `.htaccess`, `.user.ini` or `php.ini` the release lacks
  is `core_extra_config` (medium: it can make a file run as PHP or prepend
  one; cPanel's Directory Privacy writes a `.htaccess` too), a `.js` is
  `core_extra_js` (medium: it runs in visitors' browsers), and a name
  with a PHP extension anywhere (`a.php.png`, which Apache's `AddHandler`
  runs) or any symlink the release does not have is `core_extra_php`. The
  same holds in a compared plugin or bundled theme (`plugin_extra_config`,
  `plugin_extra_js`, ...). A
  directory standing where the release has a file (`wp-login.php/`, whose
  `index.php` a web server serves) is `core_modified`. Discovery also finds an install whose `wp-includes`, or
  `wp-includes/version.php`, is a symlink (a `wp-load.php` or
  `wp-settings.php` beside it, symlinks too), so such an install does not
  vanish from the report.
- **Plugins**: every directory under `wp-content/plugins/` whose root PHP
  file carries `Plugin Name:` and a `Version:` (`<slug>.php` first, then
  the other header files, up to three versions tried: an added header file
  does not choose the set); the set is
  `downloads.wordpress.org/plugin-checksums/<slug>/<version>.json` (an md5
  list when the release was rebuilt). No set (a premium or custom plugin, a
  version wordpress.org does not have), a symlinked plugin directory, a
  single-file plugin and a plugin the budget did not reach are
  `plugins_unverified` (each with its reason), not clean. A slug that is a
  wordpress.org plugin (its information API at `api.wordpress.org` knows
  it) whose installed version has no set, or whose root PHP has no
  readable `Version:` (`v5.3`, a deleted line, a main file that is a
  symlink), is `plugin_unknown_version` (medium): a changed header, or a
  premium build sharing the slug. A
  symlinked plugin directory named after a wordpress.org plugin is
  `plugin_not_compared` (medium). When that question fails, the plugin's
  reason says so (a transport failure counts as the source unreachable).
  A directory with no PHP file at its root (a symlinked one counts as PHP)
  is not loaded as a plugin, but its files are still served: one named
  after a wordpress.org plugin is `plugin_unknown_version` (medium; a known
  plugin with its main file renamed); an empty one is listed in
  `plugins_unverified` and never asked about. A `wp-content` or `wp-content/plugins`
  that is a symlink or not a directory is `plugins_dir_not_compared`
  (medium: every plugin under it is hidden).
- **Bundled themes**: the core set lists the themes the release bundles
  (`wp-content/themes/twentytwentyfour/`, ...). Such a theme directory
  is compared against those files: `theme_modified` / `theme_extra_php`
  (high), `theme_modified_other` (info), `theme_hidden` / `theme_missing`
  as for core. When its `style.css` is not the release's (an update since
  the release, or a dodge), the theme is compared against its own
  wordpress.org release, the one its `style.css` `Version:` names: the
  release zip from `downloads.wordpress.org/theme/<slug>.<version>.zip`
  (wordpress.org publishes no theme checksums; the md5 of every file is
  taken from the zip and cached), with the same findings. When no release
  has that version (a changed header), or the zip could not be fetched, or
  `style.css` is deleted or not a file, it is compared against the bundled
  files all the same, and code that differs or is not in them is
  `theme_unknown_version` (medium: an update reads the same); with no code
  changed it is `themes_unverified` (info). A symlinked theme
  directory is `theme_not_compared` (medium). A bundled theme the site removed is not
  mentioned. Other themes are not compared.
- **Severity rules** (whatever the account can do to keep code out of the
  compare is never info). They close the class, not each way into it:
  1. **A check that stopped is never clean.** Any stop of the check phase
     (its time budget, the entry limit, a cancel), wherever it lands (a
     listing, a fetch, a lookup, mid-compare), is one `check_incomplete`
     (medium), with the reason and the sets it left uncompared.
  2. **Release code not compared is medium.** A php/js file of the
     release under a directory of the release that was not walked (a
     symlink, not a directory, not entered, too deep) is `*_hidden`
     (medium): an include follows a symlink, so what stands there may run.
     A release file absent from a directory that was listed cannot run and
     stays `*_missing` (info), as a deleted `xmlrpc.php` should. A
     directory where the release has a file is `*_modified` (high). A
     listed entry that could not be stat'ed (a race, a mount) is not
     absent: a release file there is `*_not_hashed`, a release directory
     `*_hidden`.
  3. **What hides a whole set is medium:** a version that dodges the check
     (`core_unknown_release`, `plugin_unknown_version`), a symlinked core
     tree, plugins directory or wordpress.org plugin directory
     (`core_tree_not_compared`, `plugins_dir_not_compared`,
     `plugin_not_compared`, `theme_not_compared`), plugins over the cap
     (`plugins_over_cap`).
  Info is left for what is not the account's doing: a premium or custom
  plugin wordpress.org does not know, plugins not asked for
  (`plugins=false`), a node without a source or without outbound access.
- Code, for every set: php and js, a `block.json` (WordPress requires its
  `render` file and loads its scripts), and in a bundled theme its block
  templates (`.html`, which can carry a script).
- Findings: `core_modified` (high: a code file differs, or a symlink or a
  directory stands where the release has a file), `core_extra_php` (high: PHP in
  `wp-admin/` or `wp-includes/` the release lacks), `core_root_extra_php`
  (medium: PHP at the install root other than `wp-config.php`; another app
  or a dropper; a PHP-named symlink the release does not have is an extra
  too, shown with its target, never followed; counted and listed apart, `extra_php_root`, so a crowd of
  them never pushes a core-tree file out of the list), `plugin_modified` / `plugin_extra_php` (high; a plugin
  that writes its own PHP files shows here too), `core_modified_other` /
  `plugin_modified_other` (info: css, txt, translations), `core_unverified`
  (info: no set, or the fetch failed), `*_not_hashed` (medium when a php/js
  release file could not be compared: a padded implant over 32 MB must not
  read clean, and a release file wordpress.org lists with no usable md5;
  info otherwise), `*_hidden` (medium, rule 2), `*_missing` (info: release
  files absent from a directory that was listed), `*_extra_config` /
  `*_extra_js` (medium), the `theme_*` kinds of the bundled themes above.
- Extra PHP that is not reported as an implant (listed apart):
  - `*_extra_stub` (info): no PHP code at all (comments only, or at most 256 bytes
    of plain text with no `<`: "Silence is golden", All-in-One WP
    Migration's "Kangaroos cannot jump here"; a `<script>`, a meta refresh
    or PHP 5's `<script language="php">` is not a guard). A line comment
    ends at `\r` as in PHP. Code is told from comments by a small
    tokenizer that keeps strings whole. Not in `wp-admin/` or
    `wp-includes/`: the release has no stub there, so any extra file in
    them stays `core_extra_php` (an emptied webshell is evidence too).
  - `core_extra_known` (info): `wordfence-waf.php` at the install root
    (never inside a plugin) when its whole code is Wordfence's loader, as
    `wordfenceClass::getWAFBootstrapContent` writes it: include, if it
    exists, `__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php'`
    (older releases wrote the absolute path, which must be under this
    install), the same path in both places, and only when the install's
    wordfence plugin was then compared to the end (otherwise it is
    `core_root_extra_php`: what it includes was not checked). With
    `plugins=false` it stays info and says the plugin was not compared. Anything more, including the variant that also includes
    the previous `auto_prepend_file`, stays `core_root_extra_php`.
  - `core_old_file` (medium): a file a past release shipped and an update
    failed to delete, from `$_old_files` / `$_old_requests_files` in
    `wp-admin/includes/update-core.php` (read only when that file's bytes
    match the release's md5), and no newer than the install's
    `wp-includes/version.php`. Medium, not info: an implant can take one of
    these public names, and the account sets both dates, so the date test
    only sends an obviously fresh file to `core_extra_php`; it is not
    evidence that an older one is a leftover.
- Bounds: 15 s in all (discovery a quarter of it), files over 32 MB (WordPress
  7.1 ships a 13 MB `worker.min.js`) are listed
  in `not_hashed`, at most 150 plugins per install that ask the source (a
  symlinked one asked about counts, and one left over the cap is counted
  in `plugins_over_cap` too; an empty directory does not; the rest are listed in
  `plugins_unverified`, and `plugins_over_cap` is medium); a cut-short check is
  `truncated` and its unknown `missing` counts read 0, not "nothing missing".
  Files are opened like the triage's (descriptors, no symlink, the inode the
  listing saw).
- **Network and cache**: the node needs outbound HTTPS to `api.wordpress.org`
  and `downloads.wordpress.org` (5 s per request, inside the 15 s budget; a
  redirect is followed only to https on a wordpress.org host). After the
  first fetch that does not reach the source (a transport error or a
  timeout; an HTTP answer or a set that does not parse is that set's
  alone), the rest of that check asks nothing more and reads "unreachable", so a node without
  outbound access answers within the budget. A fetched set never changes and
  is kept in `/var/lib/cfm/wp-checksums` (`core/<locale>/<version>.json`,
  `plugins/<slug>/<version>.json`, `themes/<slug>/<version>.json`; root,
  0700); "none published" (core:
  `{"checksums": false}` only; any other answer is an error, not cached) is
  kept for an hour (a new release's checksums can appear minutes after it).
  Files older than 90 days, and the directories left empty, are pruned (at
  most once a day; a set still in use is fetched again). This cache is the tool's only
  write.
- Verified against the real releases (2026-12-03): WordPress 6.5.2 en_US and
  the el build (2,666 core files each, and the three bundled themes) and
  Akismet 5.3 / 5.3.2 read clean;
  an appended `eval` in `wp-includes/load.php` and a new
  `wp-includes/wp-tmp.php` were found.

## Not covered (yet)

Next steps, in order, are in `docs/ROADMAP.md` §9e.

- WordPress only. Joomla, a bare PHP site or a non-WP directory is checked
  only for incident names, symlinks and `.htaccess` (the 2026-11-17 `ini.php` LFI
  on earth would not be found by name).
- cPanel accounts only (the account is a unix user with its home named after
  it). DirectAdmin is not tested.
- Themes other than the ones the release bundles, and a bundled theme
  updated since the release: wordpress.org publishes no theme checksums.
- Server configuration outside the compared trees: a `.htaccess` /
  `.user.ini` / `php.ini` at the install root or above it
  (`auto_prepend_file`, `AddHandler`), and CGI scripts (`.cgi`, `.pl`):
  they are not release files. `account_forensics` reads the `.htaccess`
  files; a prepend in a `.user.ini` is not read yet.
- A filesystem that serves the daemon (root) other bytes than PHP (a FUSE
  mount the account runs, which sees each caller's uid): the check reads
  what root is given. A FUSE mount in the home is itself the finding to
  look for (`findmnt`), outside this tool.
- Multisite: only the main site's tables.
- Not a malware scanner: Imunify / ClamAV / LMD stay that.
- An administrator is the exact `administrator` role key in
  `<prefix>capabilities`; a custom role carrying `manage_options` is not
  listed.

## Testing

`go test ./internal/acctforensics/` builds a fixture home and uses SQLite
for the database. SQLite accepts more than MySQL does, so a change to a
query also gets the live run against a real MariaDB/MySQL:

```bash
CFM_ACCTFORENSICS_MYSQL_DSN='root@unix(/run/mysqld/mysqld.sock)/' \
  go test -count=1 -run LiveMySQL ./internal/acctforensics/
```

It creates and drops a database `acme_wp`, and also checks that the
read-only session refuses a write.
