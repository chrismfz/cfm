// Package webdetector — Go-side mirror of the cfm_waf RULE_IDS table.
//
// Source of truth lives in configs/lua/cfm_waf.lua (the RULE_IDS local table
// for ids, the CFG table for default modes). Drift between Lua and Go is
// caught by TestWAFRuleIDs_LuaParity and TestWAFRuleIDs_DefaultModeLuaParity
// in waf_rule_ids_test.go, which parse cfm_waf.lua at test time. (The mode
// parity test exists because 12 DefaultMode entries had silently drifted from
// the shipped Lua defaults by 2026-09 — none at block tier, so autoblock was
// never mis-armed, but DefaultMode=="block" IS the wafsec arming source.)
//
// Stable numeric IDs grouped by first digit:
//   1xx path / traversal
//   2xx client identity (UA)
//   3xx injection (SQLi, XSS, RCE, b64, deserialization, XXE, shellshock, …)
//   4xx upload / malware / obfuscation
//   5xx auth abuse / brute force
//   6xx header / protocol anomaly
//   7xx SSRF / external interaction
//   8xx info disclosure / debug
//   9xx reserved (behavioural rules)
//   10xxx named-vulnerability (CVE) detectors — see WAF_CVE.md (the 9xx
//         band is too small for long-term CVE coverage). rule_log4shell keeps
//         its historical 328; new CVE rules use 10000+.
//
// NEVER renumber an existing ID — operators reference these in per-vhost
// exclusions, dashboards, and tickets.

package webdetector

import "sort"

// WAFRule describes one cfm_waf rule entry exposed to operators.
type WAFRule struct {
	ID            int    `json:"id"`             // stable numeric handle
	Name          string `json:"name"`           // CFG key, e.g. "rule_traversal"
	Group         int    `json:"group"`          // ID / 100, e.g. 3 for the injection family
	GroupName     string `json:"group_name"`     // "injection", "upload", …
	ReasonFamily  string `json:"reason_family"`  // canonical WAF_* prefix the rule emits
	DefaultMode   string `json:"default_mode"`   // built-in default mode in Lua CFG (informational)
	// HoldAutoblock: a block rule whose waf_security ban is held in code (the
	// default for its RULE_<id> key is 0) while its family stays armed. For a
	// rule whose edge 403 is right but whose ban can land on a legitimate
	// user; an operator's RULE_<id> in detectors.conf still wins. A held block
	// rule shadows armed ones, so cfm_waf.lua evaluates it late (CLAUDE.md §6).
	// Not in the API JSON: it is only the code default (an operator's RULE_<id>
	// decides), and scoped callers read this registry too.
	HoldAutoblock bool `json:"-"`
}

// wafRuleIDs is the in-process registry. Keep entries sorted by ID — the
// /api/v1/waf/rules endpoint and `cfm webtop waf rules` CLI both rely on
// stable iteration order.
var wafRuleIDs = []WAFRule{
	// 1xx path / traversal
	// 101 promoted challenge→block 2026-09-05 after a clean 6-server FP review
	// (docs/waf.md). Its autoblock family (WAF_TRAVERSAL) is deliberately HELD at
	// 0 for a burn-in — see waf_security_register.go. Block tier is also what the
	// panel-port gate (cfm_panel.lua) enforces, so traversal now denies on the
	// cPanel/WHM/webmail ports too (7-day panel burn-in: 0 hits, six servers).
	{ID: 101, Name: "rule_traversal", ReasonFamily: "WAF_TRAVERSAL", DefaultMode: "block"},
	{ID: 102, Name: "rule_long_path_segment", ReasonFamily: "WAF_LONG_PATH", DefaultMode: "challenge_v2"},
	// 103 (2026-09-22): a `..` segment in the RAW request path — ngx.var.uri,
	// which rule 101 scans, is already dot-segment-resolved by nginx, so the
	// WordPress pretty-permalink route of CVE-2026-87902 was invisible. Block
	// from day one for that CVE; WAF_TRAVERSAL, so its autoblock is held (403
	// only). Web edge only: the panel gate passes no raw_uri.
	{ID: 103, Name: "rule_traversal_raw_path", ReasonFamily: "WAF_TRAVERSAL", DefaultMode: "block"},
	// 104 (2026-12-13): a GET / HEAD / POST for a secret file by name (.env,
	// a Git checkout, an SSH key, cloud credentials, Terraform state, a shell
	// history, a wp-config.* copy, a PHP .bak / .old / .save copy or a PHP
	// file's editor leftover (~, .swp, .swo, .orig); since 2026-12-20 also a
	// client dotfile with a token, an SFTP config, appsettings*.json,
	// docker-compose*.yml, /.docker/, /.kube/, a framework's secrets YAML,
	// /wp-content/debug.log and database dumps by name). The in-path twin of
	// the malpath list, which acts only after the access log line, so the
	// first request is served. Logonly burn-in from 2026-12-13; block (an edge
	// 403) since 2026-12-20 after a clean 7-day fleet read (~136k hits on 6
	// nodes, no visitor's request), with its ban HELD: the scanners it meets
	// rotate thousands of addresses (a GCP sweep on 2026-12-20), and the
	// malpath challenge and its escalation stay what bans. The hold also keeps
	// WAF_SECRET_FILE (key SECRET_FILE), armed by this block rule, from
	// banning: RULE_104 = 1 arms it.
	{ID: 104, Name: "rule_secret_file_path", ReasonFamily: "WAF_SECRET_FILE", DefaultMode: "block", HoldAutoblock: true},

	// 2xx client identity
	// Mixed-mode: challenge is the parent default; score >= 99 is hard-blocked in Lua.
	{ID: 201, Name: "rule_bad_ua", ReasonFamily: "WAF_BAD_UA", DefaultMode: "challenge_v2"},
	// A User-Agent that starts with a double quote: a form-spam tool seen on
	// every edge node, ~93% from Tor exits (2026-11-26). Logonly burn-in, then
	// challenge_v2; the Lua caps a "block" setting at challenge_v2, so it never
	// arms WAF_BAD_UA's autoblock.
	{ID: 202, Name: "rule_ua_quoted", ReasonFamily: "WAF_BAD_UA", DefaultMode: "logonly"},

	// 3xx injection
	{ID: 301, Name: "rule_sqli", ReasonFamily: "WAF_SQLI", DefaultMode: "block"},
	{ID: 309, Name: "rule_sqli_blind_lexical", ReasonFamily: "WAF_SQLI_LEXICAL", DefaultMode: "block"},
	// 319: UNION variants 301's adjacent `union select` misses. Block since
	// 2026-12-01 (449 hits / 438 IPs in 7 days, the residential-proxy sqlmap
	// scanner 301/309 also catch, 0 FP); its ban is held: the scanner's IPs are
	// Greek homes making one request each, so the 403 does the work. Held per
	// rule, so cfm_waf.lua runs it late with the other held rules.
	{ID: 319, Name: "rule_sqli_union_variant", ReasonFamily: "WAF_SQLI_UNION_VARIANT", DefaultMode: "block", HoldAutoblock: true},
	{ID: 318, Name: "rule_superglobal_override", ReasonFamily: "WAF_SUPERGLOBAL", DefaultMode: "challenge_v2"},
	{ID: 302, Name: "rule_xss", ReasonFamily: "WAF_XSS", DefaultMode: "challenge_v2"},
	// Explicit XSS markup in a POST body (a tag with an event handler, an
	// attribute breakout, <script); not for a logged-in WordPress user, a
	// request with Authorization, /wp-admin/ (except admin-ajax / admin-post),
	// /administrator/, LHC's /site_admin/ or a cPanel /cpsess<N>/ path on a
	// cpanel./whm./webmail. proxy host.
	// Nor for a request from the site's own pages (a same-site Referer /
	// Origin), a program with a key header or /xmlrpc.php
	// (det.xss_body_own_client): every legitimate hit of the logonly burn-in
	// was one of those. challenge_v2 since 2026-12-27.
	{ID: 330, Name: "rule_xss_body", ReasonFamily: "WAF_XSS_BODY", DefaultMode: "challenge_v2"},
	// A shell command in the args or body that writes an executable file
	// into the site (wget/curl -O x.php, … > x.php) or backdates one
	// (touch -d): the webshell terminal of tophair.gr, which 310-317 (query
	// only) never read. Blocks since 2026-12-06, edge 403 only: the ban is
	// held per rule (a tutorial pasted into a comment could carry one).
	{ID: 331, Name: "rule_shell_write_exec", ReasonFamily: "WAF_RCE", DefaultMode: "block", HoldAutoblock: true},
	// PHP source in the query string: a call to a file writer or code runner
	// with something only PHP source carries, in the same parameter (<?php, a superglobal, a
	// decoder, `$x=`, `;return`, `'.'`, a chr() chain). The eval RCEs of
	// Fabrik (dmkomotinis.gr), ThinkPHP, SPIP, Magento, Drupal, which 320
	// (shell / jndi markers) and the body scanners never read. Block since
	// 2026-11-17 (7-day burn-in on 8 nodes: 44 hits, every one an exploit),
	// armed with WAF_RCE.
	{ID: 332, Name: "rule_php_code_args", ReasonFamily: "WAF_RCE", DefaultMode: "block"},
	// 303: __proto__ / constructor.prototype. Block since 2026-11-17 (the
	// React2Shell sweep, ~19 000 hits / ~5 800 IPs a week, no solve); its ban
	// is held: armed at threshold 1 that is ~830 bans and alerts a day. Held
	// per rule rather than per family, so cfm_waf.lua runs it late with the
	// other held rules.
	{ID: 303, Name: "rule_js_proto", ReasonFamily: "WAF_JS_PROTO", DefaultMode: "block", HoldAutoblock: true},
	{ID: 304, Name: "rule_b64_injection", ReasonFamily: "WAF_B64_INJECT", DefaultMode: "challenge_v2"},
	// 338: 438's base64 `<?php` opener or 331's file-writing command under a
	// second base64 layer (CVE-2026-154967's payloads). Logonly burn-in. A
	// promotion to block would be WAF_B64_INJECT's first block rule and arm
	// the family's autoblock: decide the ban in the same change.
	{ID: 338, Name: "rule_b64_nested", ReasonFamily: "WAF_B64_INJECT", DefaultMode: "logonly"},
	{ID: 305, Name: "rule_php_wrappers", ReasonFamily: "WAF_PHP_WRAPPER", DefaultMode: "block"},
	{ID: 306, Name: "rule_serialize", ReasonFamily: "WAF_SERIALIZE", DefaultMode: "challenge_v2"},
	// 307: XXE DOCTYPE / ENTITY SYSTEM. Block since 2026-11-17 (85 hits a
	// week, all datacenter scanners); its ban, held through a burn-in, is
	// armed since 2026-11-24 (220 hits / 91 IPs in 5.5 days on 8 nodes, all
	// datacenter, 0 GR/CY).
	{ID: 307, Name: "rule_xxe", ReasonFamily: "WAF_XXE", DefaultMode: "block"},
	// 308, 310, 321 (and 328, 10038 below): challenge_v2 / logonly until
	// 2026-12-27, then block with the ban held per rule: every kept hit was a
	// scanner, none from GR/CY, and a 403 is enough. 308, 310 and 321 are their
	// family's only block rule, so the hold is what keeps it from banning.
	// cfm_waf.lua records these blocks late (hold()), after the armed families.
	{ID: 308, Name: "rule_shellshock", ReasonFamily: "WAF_SHELLSHOCK", DefaultMode: "block", HoldAutoblock: true},
	{ID: 310, Name: "rule_cmd_params", ReasonFamily: "WAF_CMD_PARAM", DefaultMode: "block", HoldAutoblock: true},
	{ID: 311, Name: "rule_cmd_payload", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	{ID: 312, Name: "rule_cmd_payload_semi_cmd", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	{ID: 313, Name: "rule_cmd_payload_pipe_wget", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	{ID: 314, Name: "rule_cmd_payload_pipe_curl", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	{ID: 315, Name: "rule_cmd_payload_pipe_bash", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	{ID: 316, Name: "rule_cmd_payload_pipe_sh", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	{ID: 317, Name: "rule_cmd_payload_backtick", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "challenge_v2"},
	// 339: `2>&1` / `2>/dev/null` in the query (webshell commands). Logonly
	// burn-in; as with 338, a block here arms WAF_CMD_PAYLOAD's autoblock.
	{ID: 339, Name: "rule_cmd_payload_shell_redirect", ReasonFamily: "WAF_CMD_PAYLOAD", DefaultMode: "logonly"},
	{ID: 320, Name: "rule_rce", ReasonFamily: "WAF_RCE", DefaultMode: "block"},
	{ID: 321, Name: "rule_proxy_header_sqli", ReasonFamily: "WAF_PROXY_HDR", DefaultMode: "block", HoldAutoblock: true},
	{ID: 322, Name: "rule_reverse_shell", ReasonFamily: "WAF_RCE", DefaultMode: "challenge_v2"},
	{ID: 323, Name: "rule_persistence", ReasonFamily: "WAF_RCE", DefaultMode: "challenge_v2"},
	{ID: 324, Name: "rule_rootkit_artifacts", ReasonFamily: "WAF_RCE", DefaultMode: "challenge_v2"},
	{ID: 325, Name: "rule_lolbin", ReasonFamily: "WAF_RCE", DefaultMode: "challenge_v2"},
	{ID: 326, Name: "rule_java_deserialize", ReasonFamily: "WAF_RCE", DefaultMode: "challenge_v2"},
	{ID: 327, Name: "rule_coinminer", ReasonFamily: "WAF_RCE", DefaultMode: "challenge_v2"},
	// 328: block since 2026-12-27 (ban held) for its Log4Shell-only tags (JNDI,
	// DEFAULT_VAL, LOWER, UPPER, RESOLVED, DEEP); NESTED / ENV / SYS / MAIN / DATE / BASE64
	// stay logonly at ANY mode (cfm_waf.lua LOG4SHELL_LOGONLY_TAGS): template
	// syntax a cleared customer can send, in a high-risk armed family.
	{ID: 328, Name: "rule_log4shell", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	{ID: 329, Name: "rule_php_object_injection", ReasonFamily: "WAF_RCE", DefaultMode: "block"},
	// 333: rule 329's object with a wordpress_logged_in_ cookie (tag
	// :WP_LOGGED_IN). The cookie used to skip 329, a free bypass (any client
	// can send it); a logonly shadow 2026-12-05..07 saw 0 hits. Block since
	// 2026-12-07, edge 403 only: the ban is held per rule (a real admin
	// request is the FP to fear). Deferred to the late group.
	{ID: 333, Name: "rule_php_object_injection_wp_cookie", ReasonFamily: "WAF_RCE", DefaultMode: "block", HoldAutoblock: true},
	// 334: sqlmap / scanner SQLi shapes past 301 / 309 / 319's value-break
	// guard (2026-12-21 fleet read: 9 597 matches, 0 legitimate). challenge_v2
	// since 2026-12-22, after a 24 h burn-in with 0 legitimate hits; its own
	// family, with no block rule, so it arms nothing.
	{ID: 334, Name: "rule_sqli_shape", ReasonFamily: "WAF_SQLI_SHAPE", DefaultMode: "challenge_v2"},
	// 335: scanner probe markers (OAST canary hosts, SSTI arithmetic, Vite
	// dev-server paths, an absolute sensitive file as a query value) and
	// 336: scanner User-Agents rule 201 does not know (2026-12-21 fleet
	// read: 0 legitimate matches). challenge_v2 since 2026-12-22, after a 24 h
	// burn-in; 335's OAST and SSTI_ARITH stay logonly at ANY mode (cfm_waf.lua
	// PROBE_LOGONLY_TAGS), since real crawlers follow links a scanner left
	// them in. Their own families, with no block rule, so they arm nothing.
	{ID: 335, Name: "rule_probe_marker", ReasonFamily: "WAF_PROBE", DefaultMode: "challenge_v2"},
	{ID: 336, Name: "rule_scanner_ua", ReasonFamily: "WAF_SCANNER_UA", DefaultMode: "challenge_v2"},
	// 337: a request from a Cloudflare address that names no real client
	// (no CF-Connecting-IP, the Workers placeholder 2a06:98c0:3600::103, or
	// another Cloudflare address): Workers used as a rotating proxy pool
	// (2026-12-21 fleet read: ~94k + ~14.6k requests, mostly /.git/ probes,
	// mixed with real Worker-hosted services). Logonly measurement, recorded
	// last; its own family, with no block rule, so it arms nothing (and the
	// sink refuses to ban a trusted-proxy address anyway).
	{ID: 337, Name: "rule_cf_noclient", ReasonFamily: "WAF_CF_NOCLIENT", DefaultMode: "logonly"},

	// 4xx upload / malware
	{ID: 401, Name: "rule_upload_filename", ReasonFamily: "WAF_UPLOAD_FNAME", DefaultMode: "block"},
	{ID: 402, Name: "rule_upload_content", ReasonFamily: "WAF_UPLOAD_CONTENT", DefaultMode: "block"},
	{ID: 403, Name: "rule_upload_obfuscation", ReasonFamily: "WAF_UPLOAD_OBFUSCATION", DefaultMode: "challenge_v2"},
	{ID: 404, Name: "rule_php_webshell_body", ReasonFamily: "WAF_PHP_WEBSHELL_BODY", DefaultMode: "challenge_v2"},
	{ID: 405, Name: "rule_script_obfuscation", ReasonFamily: "WAF_SCRIPT_OBFUSCATION", DefaultMode: "challenge_v2"},
	{ID: 410, Name: "rule_webshell_path", ReasonFamily: "WAF_WEBSHELL", DefaultMode: "challenge_v2"},
	{ID: 411, Name: "rule_webshell_ping", ReasonFamily: "WAF_WEBSHELL", DefaultMode: "challenge_v2"},
	{ID: 412, Name: "rule_polyglot_upload", ReasonFamily: "WAF_UPLOAD_CONTENT", DefaultMode: "challenge_v2"},
	{ID: 413, Name: "rule_webshell_path_known", ReasonFamily: "WAF_WEBSHELL", DefaultMode: "block"},
	// 414: PHP webshell hidden inside an uploaded .zip (ZIP entry-name scan).
	// Shares the WAF_UPLOAD_FNAME family with 401 so it inherits that family's
	// block + waf_security autoblock intent. Scoped to Joomla asset uploads
	// (option=com_ + task=asset.upload*), where a php-bearing zip is never
	// legitimate — so it ships at `block`.
	{ID: 414, Name: "rule_upload_archive_php", ReasonFamily: "WAF_UPLOAD_FNAME", DefaultMode: "block"},
	// 415: 402's openers in each uploaded file, whole. Block since 2026-11-24
	// (7-day burn-in: one hit, a .png carrying <?php through Bricksforge's
	// upload; 0 FP), ban held: WAF_UPLOAD_CONTENT is armed by 402.
	{ID: 415, Name: "rule_upload_content_deep", ReasonFamily: "WAF_UPLOAD_CONTENT", DefaultMode: "block", HoldAutoblock: true},
	// A POST / PUT / PATCH body that is a PHP file (opens with
	// <?php / <?=, or a GIF header and one), whatever its Content-Type
	// says. A php://input dropper's upload (dmkomotinis.gr's up.php took
	// yavuzshell.php as application/octet-stream), which 402 (multipart)
	// and 404 (textual types, 2 KB) miss. Block since 2026-11-17 (7-day
	// burn-in: 289 hits, the PHPUnit eval-stdin.php sweep and a PUT
	// dropper); its ban, held through a burn-in, is armed since 2026-11-24
	// (74 hits / 66 IPs in 5.5 days on 8 nodes, all datacenter, 0 GR/CY).
	{ID: 416, Name: "rule_php_file_body", ReasonFamily: "WAF_PHP_WEBSHELL_BODY", DefaultMode: "block"},
	// 404's scorer over the whole body the edge read (32 KB), when 404's
	// 2 KB head scored nothing: PHP saved through a form field (a plugin
	// editor, a file manager's put, a webshell's own editor) past the head
	// (orion 2026-11-15, rigel 2026-11-17). A whole legitimate plugin file
	// saved through an editor is scored too. Block since 2026-11-24 (7-day
	// burn-in: 5 hits, every one an attacker; 0 FP), ban held so such a save
	// is a 403, never a 6 h ban.
	{ID: 417, Name: "rule_php_webshell_body_deep", ReasonFamily: "WAF_PHP_WEBSHELL_BODY", DefaultMode: "block", HoldAutoblock: true},
	// 418 / 419: cfm-edge's body facts ($cfm_body_facts, ngx_cfm), the whole
	// body as PHP reads it. Logonly shadow from 2026-12-16 (docs/edge-body-facts.md):
	// 418 PHP context, or a call next to a superglobal (2026-12-16), in a body with a marker past the 32 KB the
	// Lua rules read (past=1); 419 an uploaded file that is not what it
	// claims (a script name over other bytes, a PHP marker in an image).
	// 419 blocks since 2026-12-18 (the replay of every body on 8 nodes: 12
	// hits, all attacks, 0 FP), ban held: WAF_UPLOAD_CONTENT is armed by 402,
	// and a 6 h ban waits on the rule's live record.
	// 418 blocks since 2026-12-19, PHP context in an uploaded FILE only (a
	// field, a call next to a superglobal and HIDDEN stay logonly in the Lua,
	// until cfm-edge reports past per part): every shadow hit was a
	// code editor's save, which no longer counts; the replay of every node's
	// facts (5.2 M lines) left 0. Ban held: WAF_PHP_WEBSHELL_BODY is armed by
	// 416.
	{ID: 418, Name: "rule_body_facts_past", ReasonFamily: "WAF_PHP_WEBSHELL_BODY", DefaultMode: "block", HoldAutoblock: true},
	{ID: 419, Name: "rule_body_facts_disguise", ReasonFamily: "WAF_UPLOAD_CONTENT", DefaultMode: "block", HoldAutoblock: true},
	// 420: the facts' glued=1 (cfm-edge from 2026-12-23), the body's own
	// multipart delimiter inside an uploaded file: PHP may read other parts
	// than the ones 418 / 419 judged. No sender's own delimiter stands there,
	// so it blocks from the start; ban held, as 419's.
	{ID: 420, Name: "rule_body_facts_glued", ReasonFamily: "WAF_UPLOAD_CONTENT", DefaultMode: "block", HoldAutoblock: true},
	{ID: 421, Name: "rule_php_split_string_canary", ReasonFamily: "WAF_DROPPER", DefaultMode: "logonly"},
	{ID: 422, Name: "rule_php_dropper_wget_curl", ReasonFamily: "WAF_DROPPER", DefaultMode: "logonly"},
	{ID: 423, Name: "rule_php_dropper_markers", ReasonFamily: "WAF_DROPPER", DefaultMode: "logonly"},
	{ID: 424, Name: "rule_php_filesize_recon", ReasonFamily: "WAF_DROPPER", DefaultMode: "logonly"},
	{ID: 425, Name: "rule_php_touch_antiforensic", ReasonFamily: "WAF_DROPPER", DefaultMode: "logonly"},
	// 426: JSP or ImageMagick MVG code anywhere in an uploaded file
	// (2026-12-24). The first rule cfm-edge's native engine reads whole
	// (configs/cfm-waf.rules, scope: whole); the Lua reads the 32 KB it has.
	// A block promotion must set HoldAutoblock or arm it on purpose:
	// WAF_UPLOAD_CONTENT is armed by 402.
	{ID: 426, Name: "rule_upload_content_whole", ReasonFamily: "WAF_UPLOAD_CONTENT", DefaultMode: "logonly"},
	{ID: 430, Name: "rule_htaccess_poisoning", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 431, Name: "rule_php_char_pool_obfuscation", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 432, Name: "rule_php_polyglot_full_body", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 433, Name: "rule_php_eval_loader_b64", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 434, Name: "rule_php_superglobal_callable", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 435, Name: "rule_php_concat_funcname_eval", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 436, Name: "rule_php_decode_chain", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	{ID: 437, Name: "rule_php_encoded_opener", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "challenge_v2"},
	// 438: a base64 `<?php` opener in a POST body. Block since 2026-11-17
	// (14 hits a week, all exploits: Bricks, WP Project Manager), armed with
	// WAF_BACKDOOR. Still logonly on the pre-auth admin-ajax / admin-post
	// surface (WPCode saves send it) and off on the rest of /wp-admin/.
	{ID: 438, Name: "rule_php_encoded_opener_b64", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "block"},
	{ID: 439, Name: "rule_php_numeric_xor_obfuscation", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "logonly"},
	// 440: the fake-plugin dropper's download / run command on its own PHP
	// file (vol2.gr, 2026-11-04). WAF_BACKDOOR's first block rule. Its ban is
	// held through a burn-in: `task=run` on any plugin PHP is enough, and a
	// page can make a visitor's browser send it (an <img> src).
	{ID: 440, Name: "rule_plugin_dropper_cmd", ReasonFamily: "WAF_BACKDOOR", DefaultMode: "block", HoldAutoblock: true},

	// 5xx auth abuse
	{ID: 501, Name: "rule_auth_burst", ReasonFamily: "WAF_AUTH_BURST", DefaultMode: "challenge_v2"},
	{ID: 502, Name: "rule_auth_wp_checks", ReasonFamily: "WAF_AUTH_BURST", DefaultMode: "challenge_v2"},
	// A logged-in WordPress privileged action (create user, change role,
	// upload or activate a plugin, upload a theme, edit a file) that did not
	// come from its own form: a stored XSS driving an administrator's browser
	// (tophair.gr, 2026-10-06).
	// Logonly through burn-in. The IP is the victim's: a block promotion must
	// set HoldAutoblock.
	{ID: 503, Name: "rule_wp_admin_cross_screen", ReasonFamily: "WAF_ADMIN_XSCREEN", DefaultMode: "logonly"},
	{ID: 510, Name: "rule_xmlrpc_multicall", ReasonFamily: "WAF_AUTH_BURST", DefaultMode: "block"},
	// 511: every pingback.ping is a 403, but its ban is held: WordPress itself
	// sends one when a post links to our site, and at threshold 1 that banned
	// the sender's shared hosting server fleet-wide (35 of ~680 hits, fleet
	// review 2026-10-15). 510 and 512 keep the family's autoblock.
	{ID: 511, Name: "rule_xmlrpc_pingback", ReasonFamily: "WAF_AUTH_BURST", DefaultMode: "block", HoldAutoblock: true},
	{ID: 512, Name: "rule_xmlrpc_post_burst", ReasonFamily: "WAF_AUTH_BURST", DefaultMode: "block"},
	// 520 intentionally skipped: the SP Page Builder contact-form mail-relay
	// rule (2026-10-06), removed 2026-10-08 (CHANGELOG "Removed").
	// 530: a WooCommerce add-to-cart GET from a crawler or from a browser UA
	// with no same-site Referer and no cart/login cookie (crawl cost, not an
	// attack). challenge_v2 since 2026-12-15 for the NO_REFERER tag only (not
	// a named in-app browser's): the Lua clamps CRAWLER, XSITE and in-app to
	// logonly. Every tag is client-authored, so no block rule and the family
	// is never armed for waf_security (a challenge tier never feeds it).
	{ID: 530, Name: "rule_wc_cart_get_crawl", ReasonFamily: "WAF_CART_CRAWL", DefaultMode: "challenge_v2"},
	// 531: the same crawl on the wishlist link (?add_to_wishlist=<id>, YITH
	// WooCommerce Wishlist), 530's detector and tags. Logonly through burn-in;
	// like 530, never a block rule.
	{ID: 531, Name: "rule_wc_wishlist_get_crawl", ReasonFamily: "WAF_WISHLIST_CRAWL", DefaultMode: "logonly"},

	// 6xx header / protocol anomaly
	{ID: 601, Name: "rule_ctrl_chars", ReasonFamily: "WAF_CTRL_CHARS", DefaultMode: "challenge_v2"},
	{ID: 602, Name: "rule_ip_host", ReasonFamily: "WAF_IP_HOST", DefaultMode: "challenge_v2"},
	{ID: 603, Name: "rule_header_vulns", ReasonFamily: "WAF_HEADER_VULN", DefaultMode: "challenge_v2"},
	{ID: 604, Name: "rule_content_type_anomaly", ReasonFamily: "WAF_CT_ANOMALY", DefaultMode: "challenge_v2"},
	{ID: 605, Name: "rule_crlf_injection", ReasonFamily: "WAF_CRLF", DefaultMode: "challenge_v2"},
	{ID: 606, Name: "rule_http_smuggling", ReasonFamily: "WAF_HTTP_SMUGGLING", DefaultMode: "challenge_v2"},
	{ID: 607, Name: "rule_exploit_methods", ReasonFamily: "WAF_EXPLOIT_METHOD", DefaultMode: "challenge_v2"},
	{ID: 608, Name: "rule_smuggling_cl", ReasonFamily: "WAF_HTTP_SMUGGLING", DefaultMode: "challenge_v2"},
	{ID: 609, Name: "rule_header_flood", ReasonFamily: "WAF_HEADER_FLOOD", DefaultMode: "challenge_v2"},
	{ID: 610, Name: "rule_range_abuse", ReasonFamily: "WAF_RANGE_ABUSE", DefaultMode: "logonly"},
	{ID: 611, Name: "rule_bad_utf8", ReasonFamily: "WAF_BAD_UTF8", DefaultMode: "disabled"},
	// Fetch-metadata missing (headless / automation "Sec-Fetch tell") — Track-2
	// Stage 1b. logonly SHADOW: no edge-block rule, so its WAF_FETCH_METADATA
	// family stays un-armed in waf_security (WAFFamilyHasBlockRule == false).
	{ID: 612, Name: "rule_fetch_metadata_missing", ReasonFamily: "WAF_FETCH_METADATA", DefaultMode: "logonly"},
	// 613: more than one Content-Type line (block since 2026-12-22). Edge 403
	// only: the ban is held, no attack is proven by the header alone. The
	// family is armed by this block rule, so 604 (a challenge) would ban if it
	// were promoted to block: hold it then.
	{ID: 613, Name: "rule_content_type_repeated", ReasonFamily: "WAF_CT_ANOMALY", DefaultMode: "block", HoldAutoblock: true},

	// 7xx SSRF
	{ID: 701, Name: "rule_ssrf", ReasonFamily: "WAF_SSRF", DefaultMode: "challenge_v2"},
	{ID: 702, Name: "rule_c2_tunnel", ReasonFamily: "WAF_C2", DefaultMode: "challenge_v2"},

	// 8xx info disclosure / debug
	{ID: 801, Name: "rule_debug_toggles", ReasonFamily: "WAF_DEBUG_TOGGLE", DefaultMode: "challenge_v2"},

	// 10xxx named-vulnerability (CVE) detectors — see WAF_CVE.md.
	{ID: 10001, Name: "rule_cve_simple_file_list_upload", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10002, Name: "rule_cve_joomla_jce_profile_import", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10003, Name: "rule_cve_ninja_forms_fu_upload", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10004, Name: "rule_cve_litespeed_hash_privesc", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10005, Name: "rule_cve_revslider", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10006, Name: "rule_cve_w3tc", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10007's ban is held since 2026-12-27 (operator: the 403 is enough for a
	// read of the plugin's REST routes).
	{ID: 10007, Name: "rule_cve_post_smtp", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	{ID: 10008, Name: "rule_cve_fusion_builder", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10009, Name: "rule_cve_kirki_forgot_password", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10010, Name: "rule_cve_gf_multi_uploader", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10011, Name: "rule_cve_wp2shell", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10012, Name: "rule_cve_woocommerce_payments", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10013, Name: "rule_cve_gravity_smtp", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10014, Name: "rule_cve_sppagebuilder_upload", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10015 intentionally skipped: the never-released, then removed vBulletin
	// runMaths CVE-2026-61511 block rule (see WAF_CVE.md "Removed").
	{ID: 10016, Name: "rule_cve_elementor_pro_form_upload", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10017: CVE-2026-87902, WordPress core page-template traversal — a
	// `pagename` query var (GET or POST) carrying a `..` segment. Armed.
	{ID: 10017, Name: "rule_cve_wp_pagename_traversal", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10018 / 10019 / 10020: CVE-2026-19632, TranslatePress <= 3.3.1 unauth
	// account takeover. 10018 = `trp-edit-translation` on a password-reset
	// request without a WordPress login (armed); 10020 = the same request WITH
	// one (a translator in the editor preview, which adds the parameter to
	// every form); 10019 = unauthenticated trp_get_translations_regular with
	// string_ids. 10020 blocks at the edge with its autoblock held: a
	// translator submitting a lost-password form in the preview sends it, and
	// a 6 h ban of the office IP is the wrong answer. 10019 was held the same
	// way (a translator whose login expired with the editor open) and is
	// armed since 2026-11-17: 87 hits in 7 days on 8 nodes, all datacenter.
	{ID: 10018, Name: "rule_cve_translatepress_reset_preview", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10019, Name: "rule_cve_translatepress_id_lookup", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10020, Name: "rule_cve_translatepress_reset_preview_authed", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10021 / 10022: CVE-2026-109618 (and the OOM producer of
	// CVE-2026-109619), PHP core RCE via out-of-memory in the startup
	// multipart parse. 10021 (armed) = a part with too many headers, too many
	// empty file controls, a too deeply nested name, or parts inside one
	// another. 10022 = a multipart
	// POST with no Content-Length on a streaming location: edge block with
	// its autoblock held, since a streaming upload client sends it too.
	{ID: 10021, Name: "rule_cve_php_multipart_oom", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10022, Name: "rule_cve_php_multipart_no_length", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10023 / 10024: CVE-2026-109619 as the PHP2Shell tool exploits it (it
	// passed 10021). 10023 (armed) = the tool's User-Agent or boundary.
	// 10024 (armed) = a PHP_SESSION_UPLOAD_PROGRESS multipart field without a
	// same-site Referer or Origin, or with one but no same-site
	// Sec-Fetch-Site; logonly with both (a browser's own form, also from a
	// www./sibling host) or with Origin "null", no Referer and a same-origin
	// / same-site Sec-Fetch-Site (Referrer-Policy: no-referrer).
	{ID: 10023, Name: "rule_cve_php2shell_tool", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10024, Name: "rule_cve_php_upload_progress", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10025 / 10026: CVE-2026-1844 / CVE-2026-1841 / CVE-2026-109987,
	// PixelYourSite unauth stored XSS. The plugin stores the traffic source,
	// landing page and UTMs of a Store API checkout in the WooCommerce order
	// unescaped, and the script runs in the admin who opens the order.
	// 10025 (armed) = executable markup, a handler-attribute breakout or a
	// script URL in the plugin's own cookies, names nothing else sends.
	// 10026 = the same in the session copies it takes from the raw request
	// path, the Referer's host and the utm_* query: request parts every site
	// sees, so edge block with its autoblock held.
	{ID: 10025, Name: "rule_cve_pixelyoursite_xss", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10026, Name: "rule_cve_pixelyoursite_session_xss", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10027 / 10028: CVE-2026-48356 "PolyShell", Magento unauth file upload
	// through a cart item's custom option file_info. 10027 (armed) =
	// custom_options + file_info + base64_encoded_data in a cart-save request
	// (REST cart routes, SOAP cart services), any spelling Magento reads as
	// them; no legitimate client sends a file this way. 10028 = the
	// inferences on a cart-save request 10027 could not read (a body the edge
	// did not hold whole, an XML entity, an unreadable encoding): edge block
	// with its autoblock held. It also logs (logonly) the same names on a
	// route that saves no cart, where no file is written.
	{ID: 10027, Name: "rule_cve_magento_polyshell", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	{ID: 10028, Name: "rule_cve_magento_polyshell_unseen", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10029: CVE-2026-67282, Fabrik (Joomla) list-filter eval RCE: an
	// `[eval]` index set on a Fabrik request field. Block since 2026-11-17
	// (14 days on 8 nodes: EVAL_ZERO only from real users, EVAL_ARG only
	// from the attacker); armed, so the first probe bans before a payload.
	{ID: 10029, Name: "rule_cve_fabrik_listfilter_eval", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10030: Drupal render-array callback keys sent as request data:
	// CVE-2026-108097 (SA-CORE-2026-014, #region_callback) and CVE-2018-7600
	// (Drupalgeddon2, #post_render / #pre_render / #lazy_builder /
	// #access_callback). Drupal builds those keys server-side; a 7-day read of
	// all 8 edge nodes found them only in attacks. Armed.
	{ID: 10030, Name: "rule_cve_drupal_render_callback", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10031 / 10032 / 10033: the request shapes of the php-src advisories of
	// 2026-11-19. Logonly burn-in 2026-11-21..28 (8 nodes, no exploit shape
	// seen), then block with the ban held per rule: an edge 403, no
	// waf_security ban (RULE_100xx = 1 arms one). 10031 = CVE-2026-129289, a
	// FastCGI request or length-prefixed FastCGI parameter name in a POST
	// body (PHP-FPM request smuggling through an unread body). 10032 =
	// CVE-2026-129496, an HTTP Basic Authorization header over nginx's
	// default 8 KB per-header limit (another scheme's, OVERSIZE, stays
	// logonly in the Lua). 10033 = CVE-2026-129289's first leg: a multipart
	// body that leaves bytes PHP never reads (GARBLED_STOP,
	// BOUNDARY_TOO_LARGE, and NO_BOUNDARY since 2026-12-14;
	// GARBLED_STOP_SMALL stays logonly).
	{ID: 10031, Name: "rule_cve_php_fpm_smuggle", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	{ID: 10032, Name: "rule_cve_php_oversized_auth", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	{ID: 10033, Name: "rule_cve_php_multipart_desync", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10034 / 10035: CVE-2026-125812, WP Rocket < 3.24.2 unauth RCE through
	// the page beacon. 10034 = POST admin-ajax.php action=rocket_beacon whose results
	// JSON carries a preconnect_external_domain entry that is not a bare
	// origin (the browser sends url.origin only), or a preload_fonts entry
	// naming fonts.googleapis.com as PHP stores it (PRELOAD_FONTS). Edge
	// 403 with the ban held for good (RULE_10034 = 1 arms it on a node): the
	// 403 alone stops the write, and a false positive on a page every visitor
	// loads would otherwise ban them all; a cut beacon body that is not the
	// browser's shape is 10034 too (OVERSIZE). 10035 =
	// beacon JSON the edge could not decode (UNPARSED), or a body cut inside
	// results, the large legitimate beacon's shape (OVERSIZE_RESULTS); logonly.
	{ID: 10034, Name: "rule_cve_wp_rocket_beacon", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	{ID: 10035, Name: "rule_cve_wp_rocket_beacon_unseen", ReasonFamily: "WAF_CVE", DefaultMode: "logonly"},
	// 10036: Sneeit Framework unauth RCE (call_user_func on the request's
	// `callback`): action sneeit_articles_pagination (CVE-2025-6389, <= 8.3) or
	// sneeit_compact_menu_mega_content (CVE-2026-106125, <= 8.7) with a
	// `callback` naming a dangerous PHP/WordPress function. Blocks since
	// 2026-12-06, edge 403 only: the ban is held per rule (deny, no autoblock).
	{ID: 10036, Name: "rule_cve_sneeit_callback", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10037: CVE-2023-23752, Joomla! 4.0.0-4.2.7 API access-check bypass: a
	// `public` query key on /api/index.php/ (INDEX) or a root /api/v1/config|users
	// path (SEF, logonly in code). INDEX blocks since 2026-12-04, edge 403 only:
	// the ban is held per rule (fleet decision: deny, no autoblock).
	{ID: 10037, Name: "rule_cve_joomla_api_public", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10038: CVE-2024-34102 "CosmicSting", Magento 2.3.1 .. 2.4.7 unauth
	// XXE through nested deserialization: a `sourceData` key in a web API
	// call's input (SOURCE_DATA), an XML entity declaration or external DTD
	// in a REST body (XML_ENTITY / XML_DTD), or a cut body on the guest /
	// customer cart routes (OVERSIZE). Block since 2026-12-27 after a logonly
	// burn-in that saw only attacks; the ban is held per rule.
	{ID: 10038, Name: "rule_cve_magento_cosmicsting", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10039: CVE-2025-54236 "SessionReaper", Magento unauth nested
	// deserialization that loads an uploaded PHP session file. Stage 1 on the
	// customer address file upload: a `sess_` file name (SESSION_FILE), a PHP
	// object in a file part (SESSION_OBJECT), a cut body (OVERSIZE); a `sess_`
	// file holding an object on any other route (OTHER_ROUTE, rule 10040's);
	// stage 2, a sessionConfig key in a web API call (SESSION_CONFIG). Block
	// (armed) for SESSION_FILE / OVERSIZE, in BURNIN_ENFORCE_IDS;
	// SESSION_OBJECT / SESSION_CONFIG are rule 10041's. Runs before rule 329.
	{ID: 10039, Name: "rule_cve_magento_sessionreaper", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
	// 10040: 10039's OTHER_ROUTE (a `sess_` file part holding a PHP object
	// off the address file upload route). Edge 403 with the ban held per
	// rule: a host admin moving real session files would match. Late, with
	// the held rules; in BURNIN_ENFORCE_IDS.
	{ID: 10040, Name: "rule_cve_magento_sessionreaper_elsewhere", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10041: 10039's SESSION_OBJECT / SESSION_CONFIG (an object in a file
	// part on the upload route; a sessionConfig key in a web API call).
	// Logonly burn-in 2026-12-05..07, every hit an attack; block since
	// 2026-12-07, edge 403 only: the ban is held per rule. Detected in
	// 10039's pass, recorded late with the held rules; in BURNIN_ENFORCE_IDS.
	{ID: 10041, Name: "rule_cve_magento_sessionreaper_held", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10042: 10011's OVERSIZE (CVE-2026-63030, wp2shell): a POST to WordPress
	// core's batch route exactly whose body the edge did not hold whole, the
	// padding antalaktica.gr was taken with (2026-11-15). A size, not a
	// marker, so edge 403 only: the ban is held per rule (an editor behind a
	// renamed login cookie or an Application Password client sending a large
	// batch would match). Detected in 10011's step-0 pass, recorded late with
	// the held rules; in BURNIN_ENFORCE_IDS.
	{ID: 10042, Name: "rule_cve_wp2shell_oversize", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10043: vBulletin runMaths() RCE (CVE-2026-61511) on the ajax/render
	// route: a number field holding an expression (PAGE_FIELD) or a field
	// calling a name built from digits (PAYLOAD), or a body the edge did
	// not hold whole (OVERSIZE). Edge 403 only: the ban is
	// held per rule (its predecessor 10015 was removed for a ban on forum
	// mathematics). Late, with the held rules; in BURNIN_ENFORCE_IDS.
	{ID: 10043, Name: "rule_cve_vbulletin_runmaths", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10044: Tatsu Builder / Typehub unauthenticated font-zip upload to RCE
	// (CVE-2021-25094): admin-ajax.php action=add_custom_font with a PHP
	// name in the zip (PHP_IN_ZIP), or without a WordPress login cookie
	// (ANON). Edge 403 only: the ban is held per rule (an editor whose login
	// expired sends the ANON shape). Late, with the held rules; in
	// BURNIN_ENFORCE_IDS.
	{ID: 10044, Name: "rule_cve_tatsu_font_upload", ReasonFamily: "WAF_CVE", DefaultMode: "block", HoldAutoblock: true},
	// 10045: YOOtheme Pro for Joomla customizer RCE (CVE-2026-154967): the
	// `call` directive or base64 PHP in the base64 JSON of the `customizer`
	// field, or a customizer session token of user 0. Armed: the exploit's own
	// markers, which none of the stored layouts read holds. Its TOKEN tag (a guest
	// asking for the token) is challenge_v2 at most, logonly after clearance,
	// so it bans only where CFM_WAF_AFTER_CLEARANCE_CHALLENGE = block. In
	// BURNIN_ENFORCE_IDS.
	{ID: 10045, Name: "rule_cve_yootheme_customizer", ReasonFamily: "WAF_CVE", DefaultMode: "block"},
}

// wafRuleGroupNames maps the leading digit (id/100) to a human-readable label.
// Used by /api/v1/waf/rules and the CLI "rules" subcommand.
var wafRuleGroupNames = map[int]string{
	1: "path",
	2: "client_identity",
	3: "injection",
	4: "upload_malware",
	5: "auth_abuse",
	6: "header_protocol",
	7: "ssrf",
	8:   "info_disclosure",
	9:   "reserved",
	100: "cve", // id/100 for the 10000+ named-vulnerability band
}

// WAFRules returns a copy of the rule registry with Group / GroupName filled
// in. Sorted by ID. Safe to expose to API/CLI consumers.
func WAFRules() []WAFRule {
	out := make([]WAFRule, len(wafRuleIDs))
	for i, r := range wafRuleIDs {
		r.Group = r.ID / 100
		r.GroupName = wafRuleGroupNames[r.Group]
		out[i] = r
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// WAFRuleByID looks up a rule by ID. Returns the zero value and false when
// the ID is unknown.
func WAFRuleByID(id int) (WAFRule, bool) {
	for _, r := range wafRuleIDs {
		if r.ID == id {
			r.Group = r.ID / 100
			r.GroupName = wafRuleGroupNames[r.Group]
			return r, true
		}
	}
	return WAFRule{}, false
}

// WAFRuleByName looks up a rule by its CFG key (e.g. "rule_traversal").
func WAFRuleByName(name string) (WAFRule, bool) {
	for _, r := range wafRuleIDs {
		if r.Name == name {
			r.Group = r.ID / 100
			r.GroupName = wafRuleGroupNames[r.Group]
			return r, true
		}
	}
	return WAFRule{}, false
}

// WAFReasonFamilies returns the sorted, distinct set of WAF reason-families
// (the `WAF_*` prefix a rule emits, e.g. "WAF_SQLI"). It is the authoritative
// family list — the waf_security detector maps every one of these to a per-IP
// autoblock threshold, so a family added to the registry is automatically a
// configurable knob (and a coverage test asserts none is silently dropped).
func WAFReasonFamilies() []string {
	seen := make(map[string]struct{}, len(wafRuleIDs))
	out := make([]string, 0, len(wafRuleIDs))
	for _, r := range wafRuleIDs {
		if r.ReasonFamily == "" {
			continue
		}
		if _, ok := seen[r.ReasonFamily]; ok {
			continue
		}
		seen[r.ReasonFamily] = struct{}{}
		out = append(out, r.ReasonFamily)
	}
	sort.Strings(out)
	return out
}

// WAFFamilyHasBlockRule reports whether any rule in the given reason-family
// ships at edge action `block`. Only these families can feed the Phase-1
// waf_security autoblock (which is scoped to edge-block hits); the rest are
// challenge/logonly and stay edge-only until a later phase.
func WAFFamilyHasBlockRule(family string) bool {
	for _, r := range wafRuleIDs {
		if r.ReasonFamily == family && r.DefaultMode == "block" {
			return true
		}
	}
	return false
}
