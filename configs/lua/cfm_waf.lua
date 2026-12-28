-- /var/lib/cfm/lua/cfm_waf.lua (CFM-managed canonical location)
--
-- CFM inline WAF
--
-- Design goals:
--   1) Cheap request-side checks first
--   2) Unified rule modes: disabled | logonly | challenge | block
--   3) Easy to tune/promote rules without renaming config keys
--   4) Keep expensive body inspection narrow and conservative
--
-- Public API:
--   _M.enabled() -> bool
--   _M.check(ctx) -> hit(bool), reason(string), ttl_sec(int), action(string)
--   _M.should_push(shdict, ip, reason, action, rule_id) -> bool
--
-- ctx fields expected from caller:
--   uri, args, method, host, ip, peer, cf_ip, cookie, shdict, headers, body

local _M = {}

-- Sub-modules. _M.init() chains init() into both.
local util = require("cfm_waf_util")
local det  = require("cfm_waf_detectors")
local native_req = require("cfm_waf_native_request")
local shd = require("cfm_shdict")
-- What each rule does with a hit: its mode, the modes of some of its tags, and whether its
-- ban is held. Written from configs/cfm-waf.rules (`make waf-modes`), the one place to
-- change them; the daemon's registry comes from the same file.
local MODES = require("cfm_waf_modes")

-- Util helpers used inline by _M.check below.
local lower         = util.lower
local cap           = util.cap
local normalize     = util.normalize
local scan_str      = util.scan_str
local strip_data_uri = util.strip_data_uri
local header_string = util.header_string
local is_known_legit_php_upload_endpoint = util.is_known_legit_php_upload_endpoint
local is_php_hostile_asset_upload = util.is_php_hostile_asset_upload

-- ─────────────────────────────────────────────────────────────────────────────
-- CONFIG
-- ─────────────────────────────────────────────────────────────────────────────
local CFG = {
  enabled = true,

  -- Rule modes:
  --   "disabled"     -> detector skipped
  --   "logonly"      -> log/push only, never challenge/block inline
  --   "challenge"    -> send to challenge server
  --   "challenge_v2" -> same challenge page as "challenge" at the edge; the
  --                     rung difference bites at VERIFY: the push records a
  --                     per-IP v2 mark daemon-side, and a solve on any web
  --                     host that fails the passive humanity score earns no
  --                     clearance
  --                     (see challenge_v2.go D5). Set per rule via
  --                     cfm_waf_config.lua; rule_xss ships at this tier
  --                     (the one default, see its entry below).
  --   "block"        -> return 403 immediately

  -- ── Core request-side protections ─────────────────────────────────────────
  -- rule_traversal (101): ../, null bytes, basic traversal markers
                                       -- (signal-confirmed: encoded forms, null bytes,
                                       --  multi-hop, or single ../ paired with a
                                       --  sensitive sink — see detect_traversal).
                                       -- Promoted challenge→block 2026-09-05 after a
                                       -- clean 6-server FP review: 11 507 hits/7 d,
                                       -- 0 from GR, every sampled hit a scanner
                                       -- payload (.env / /proc/self/environ / pearcmd
                                       -- / .git/config / /etc/passwd) — docs/waf.md.
                                       -- Block tier also means the panel-port gate
                                       -- (cfm_panel.lua, enforces block hits only under
                                       -- PANEL_WAF_MODE=enforce) now DENIES traversal
                                       -- on :2083/:2087/:2096 — 7-day panel burn-in
                                       -- on all six servers: 0 hits.
  -- rule_traversal_raw_path (103): rule 103: a `..` segment in the RAW request path
                                       -- ($request_uri). ngx.var.uri (what rule 101 sees)
                                       -- is already decoded and dot-segment-RESOLVED by
                                       -- nginx, while the origin gets the raw path — the
                                       -- WordPress pretty-permalink route of CVE-2026-87902
                                       -- (path -> `pagename`) was invisible to the WAF.
                                       -- Block from day one (2026-09-22) for that critical,
                                       -- actively-probed CVE: browsers and HTTP libraries
                                       -- never send a dot segment (RFC 3986 §5.2.4), and a
                                       -- root-escaping one is already a 400 from nginx.
                                       -- Family WAF_TRAVERSAL: autoblock held (403 only).
                                       -- Web edge only — the panel gate passes no raw_uri.
  -- rule_secret_file_path (104): rule 104 (WAF_SECRET_FILE): a GET / HEAD / POST for a secret file by name: .env and
                                       -- .env.<x> but not its templates, .git, .git-credentials, .htpasswd, id_rsa / id_dsa /
                                       -- id_ecdsa / id_ed25519, a shell history, *.tfstate / *.tfvars, *credentials.json,
                                       -- *service-account.json, wp-config.*, *.php.bak / .old / .save or a PHP file's editor
                                       -- leftover, a client dotfile with a token (.npmrc, .netrc, .pgpass, .my.cnf, ...),
                                       -- sftp-config.json, appsettings*.json, docker-compose*.yml, secrets / database /
                                       -- parameters .yml, a database dump by name (db.sql, dump.sql.gz, ...), a JavaScript
                                       -- build / process config (next.config.js, ecosystem.config.js, knexfile.js, ...,
                                       -- since 2026-12-21; the static-asset locations leave those to cfm.lua); an exact name's
                                       -- name~ copy too; or a path under /.git/, /.ssh/, /.aws/, /.docker/, /.kube/,
                                       -- /proc/self/environ, or ending /wp-content/debug.log or /.vscode/sftp.json. A WebDAV
                                       -- target (/remote.php/, a gated webdisk.* host) and a /cpsess<N>/ path never match. The
                                       -- in-path twin of the malpath list, which is read from the access log after the request
                                       -- was served. Logonly burn-in 2026-12-13; block (an edge 403) since 2026-12-20 after a
                                       -- clean 7-day read on 6 nodes (~136k hits, no visitor's request). Its ban is held
                                       -- (`hold`): the malpath challenge and its escalation stay what bans.
  -- rule_rce (320): strong RCE / shell / jndi markers
  -- rule_exploit_methods (607): TRACE/TRACK/CONNECT etc
  -- rule_xss (302): cheap reflected-XSS style patterns.
                                       -- Promoted challenge→challenge_v2
                                       -- 2026-09-22 (operator decision, same
                                       -- day the tier shipped): XSS probes are
                                       -- a favourite scanner/solver-farm smoke
                                       -- test, so their solves get the Rung-1
                                       -- humanity gate at verify. Same page
                                       -- served; FP cost unchanged (a real
                                       -- user's solve still passes — absence
                                       -- never convicts, D5b).
  -- rule_xss_body (330): explicit markup in a POST body (attribute breakout `" onmouseover=`, `<script` tag, a tag carrying an event handler; `javascript:` dropped 2026-10-24, it was 99.8% of the hits and all noise), not with a WordPress login cookie or an Authorization header, or on /wp-admin/ (not admin-ajax / admin-post), /administrator/, LHC's /site_admin/ or a cPanel /cpsess<N>/ path on a cpanel./whm./webmail. host, nor (2026-12-27) from the site's own pages (a same-site Referer / Origin) or a program with an API key or signature header. Rule 302 reads the path and query, and a stored-XSS payload in a form field (LHC's chat email field, 2026-10-22) passed unseen. Logonly 2026-10-22..12-27: every legitimate hit (editors, shop admins) came from the site's own page, the scanners sent no Referer. It arms no ban (the family has no block rule), and is logonly for a client with clearance.
  -- rule_shell_write_exec (331): rule 331: a shell command in the args OR body that writes an executable file into the site (wget/curl -O x.php, curl -O of a .php URL, echo|base64 -d|cat … > x.php) or backdates one (touch -d/-t/-r). Rules 310-317 read the query only: the tophair.gr webshell terminal (/?dark&term=1, 2026-10-08) POSTed exactly these and nothing matched. Block since 2026-12-06 (logonly 2026-10..12: every hit an exploit from datacenter or proxy IPs, one per site: `{source}<?=`echo` template injection, the WP Project Manager `|system` RCE, pearcmd config-create; none from a Greek ISP). Edge 403 only: the ban is held per rule (HoldAutoblock, RULE_331 = 0; a tutorial pasted into a comment could still carry one), so the check runs in the late group, before 417; family WAF_RCE.
  -- rule_php_code_args (332): rule 332: PHP source in the query string: a call to a file writer / code runner (file_put_contents, fopen, fwrite, eval, system, shell_exec, assert, include, call_user_func, …, or one named from 'pi'.'eces') with something only PHP source carries (<?php / <?=, a superglobal, a decoder such as base64_decode(, `$x=`, `;return`, `'.'`, a chr() chain). The eval-style RCEs of Fabrik (dmkomotinis.gr, 2026-11-12), ThinkPHP, SPIP, Magento, Drupal: 320 reads only shell / jndi markers, and the body scanners never read the query. Promoted logonly→block 2026-11-17 (burn-in: 44 hits / 34 IPs in 7 days on 8 nodes, every one an exploit, 0 FP); family WAF_RCE, armed (6h ban).
  -- rule_sqli (301): cheap SQLi signatures + DBMS-unique blind primitives (promoted challenge→block 2026-07 after a clean 6-server FP review: 24/24 TP, 0 FP)
  -- rule_sqli_blind_lexical (309): word/method-colliding blind tokens (extractvalue(/updatexml(/benchmark(/…); promoted challenge→block 2026-08-23 after expanded fleet burn-in; prior 188/188 TP, 0 FP review (docs/waf.md)
  -- rule_sqli_union_variant (319): obfuscated UNION (union all/distinct select, union(select, union/**/select) that rule 301's adjacent `union select` misses; promoted logonly→challenge 2026-08-23, challenge→challenge_v2 2026-09-23, challenge_v2→block 2026-12-01 (449 hits / 438 IPs in 7 days on 8 nodes, sqlmap's `UNION ALL SELECT '<32 random>'-- <tag>` from the residential-proxy SQLi scanner 301/309 also catch, 0 FP). Ban held per rule (HoldAutoblock, RULE_319 = 0): the scanner's IPs are Greek homes, and one request each. Recorded late, with the held rules — docs/waf.md
  -- rule_sqli_shape (334): rule 334 (added 2026-12-21; challenge_v2 since 2026-12-22): sqlmap / scanner SQLi shapes that reached the origin past 301 / 309 / 319 (UNION_OPERAND: `<value> union [all] select <SQL operand>` after a value ending in a letter; CHR_CONCAT; EXEC_COMMENT `/*!50000`; NUM_TAUTOLOGY `and (N=N`; ORDER_BY_DASH `order by 1-- -`; SLEEP_SPACE `and sleep (3)`, a space before the paren), path + query only. Fleet read 2026-12-21 (8 nodes, every kept access-log rotation): 9 597 matches, 231 passed to the origin, all attacks, 0 legitimate; 24 h burn-in on 8 nodes: 57 hits as the headline, 86 more behind 319, 0 legitimate. Block since 2026-12-29 (320 distinct requests, no visitor), ban held: home addresses send them. Recorded last (at ::done::) — docs/waf.md "SQLi shapes past the value-break guard"
  -- rule_probe_marker (335): rule 335 (added 2026-12-21; challenge_v2 since 2026-12-22 for VITE_FS and LFI_ABS only): scanner probe markers nothing else caught — OAST (an out-of-band canary host: bxss.me, interactsh, Burp Collaborator…), SSTI_ARITH (`{{27084*27084}}`, `${7*7}`, `$((6*7))`), VITE_FS (`/@fs/…`, `/@id/__vite…`), LFI_ABS (a query value that is `/etc/passwd`, `/proc/self/environ` or `c:\windows\win.ini`, no `../`). Fleet read 2026-12-21 (8 nodes, every kept access-log rotation): 0 legitimate matches; 24 h burn-in: VITE_FS 566, LFI_ABS 31, 0 legitimate. VITE_FS and LFI_ABS block since 2026-12-29 (~1,400 distinct requests, no visitor), ban held. OAST and SSTI_ARITH stay logonly at ANY mode (`modes` in configs/cfm-waf.rules): a scanner leaves its marker in links that real crawlers then follow (136 of 137 SSTI_ARITH hits were Meta's crawler). Recorded last, like 334 — docs/waf.md "Probe markers (335) and scanner User-Agents (336)"
  -- rule_scanner_ua (336): rule 336 (added 2026-12-21; challenge_v2 since 2026-12-22): self-named or misspelt scanner User-Agents rule 201 does not know — `Mozlila/` (the cache.php / moddofuns.php webshell hunt), `nemesiis`, `PhpRegexScanner`. Not `Bulid/`: real Huawei browsers send it. 24 h burn-in: 2 007 hits as the headline, 0 legitimate. Block since 2026-12-29 (~12,900 distinct requests, no visitor), ban held. Recorded last, like 334 — same doc section
  -- rule_cf_noclient (337): rule 337 (added 2026-12-21): a request from a Cloudflare address that names no real client — no CF-Connecting-IP (tag NOCLIENT), the Workers placeholder 2a06:98c0:3600::103 (WORKER) or another Cloudflare address (CF_CLIENT); ":CFW" when a CF-Worker header came too. Cloudflare Workers used as a rotating proxy pool (fleet 2026-12-15..21: ~94k + ~14.6k requests, ~65% /.git/, ~4.2k install.php?step=1), mixed with real Worker-hosted services. Recorded last (at ::done::), so it is the headline only when nothing else hit, and behind a block it rides also_rule_ids. Logonly measurement; family WAF_CF_NOCLIENT has no block rule; nothing could ban the source anyway (a Cloudflare address) — docs/waf.md "Cloudflare with no client (337)"
  -- rule_superglobal_override (318): request param KEY named like a PHP superglobal (_GET/_SERVER/GLOBALS/…) = variable poisoning; promoted logonly→challenge_v2 2026-09-23 (attack-only — a WHMCS logout probe was the only 30d hit, 0 FP; a real user's solve still passes)

  -- ── Safer rollout / audit-first rules ─────────────────────────────────────
  -- rule_php_wrappers (305): php:// phar:// data:// zip:// expect:// glob:// (args/body only; edge-block + autoblock-armed since 2026-07-18)
  -- rule_ip_host (602): Host header is bare IPv4/IPv6 literal
                                         -- (promoted from logonly: 2026-05 hit analysis showed
                                         --  100% scanner traffic against raw IPv4 hosts —
                                         --  real users never set Host to a server IP literal;
                                         --  challenge→challenge_v2 2026-09-23: the one challenge
                                         --  rule where headless scanners were seen SOLVING —
                                         --  their solves now face the Rung-1 humanity gate)
  -- rule_ctrl_chars (601): suspicious ASCII control chars in args/body. Block since 2026-12-29 (~220 distinct requests, no visitor since the two exemptions), ban held.
                                         -- (promoted from logonly: detector already excludes
                                         --  multipart/binary CTs; 0 hits over 6 weeks ×
                                         --  5 servers — no legit traffic produces these bytes)
  -- rule_php_webshell_body (404): raw POST-body PHP webshell scorer (<?php + exec/superglobals). Block since 2026-12-29, ban held; not on is_known_legit_php_upload_endpoint (its one visitor was an administrator saving a snippet), in wp-admin for a logged-in visitor the challenge it was.
  -- rule_php_webshell_body_deep (417): rule 417: 404's scorer over the whole body the edge read (php_webshell_deep_scan_len, 32 KB), when 404's 2 KB head scored nothing. PHP source saved through a form field lands past 2 KB: a plugin-editor save with an eval of a header at line 32 (apolymanseisantoniou.gr, orion, 2026-11-15), a file manager's cmd=put / a webshell editor saving a shell whose comment header fills the first 2 KB ("ANTI-BLANK & WAF BYPASS", zerooneoliveoil.gr, rigel, 2026-11-17). Promoted logonly→block 2026-11-24 (burn-in: 5 hits in 7 days on 8 nodes, every one an attacker: a Joomla template-editor `system($_GET)` tool on kspk.gr twice, a Helix3 eval spray; 0 FP); ban held per rule (HoldAutoblock, RULE_417 = 0): a whole legitimate plugin file saved through an editor still scores, and that must be a 403, not a 6 h ban. Exempt, like the other body-PHP rules, on is_known_legit_php_upload_endpoint (Code Snippets, String Locator, the plugin / theme installer). Recorded late, with the held rules.
  -- rule_b64_injection (304): POST-body base64 decode heuristic scanner
  -- rule_b64_nested (338): rule 338 (added 2026-12-27): 438's base64 `<?php` opener or 331's file-writing command in the DECODED text of a base64 field / JSON string, a second base64 layer none of 304 / 331 / 438 reads (CVE-2026-154967's payloads, 35 of 35 missed on virgo). Logonly burn-in: its false positives are not measured. Family WAF_B64_INJECT.

  -- ── Auth / brute / XML-RPC ────────────────────────────────────────────────
  -- rule_auth_burst (501): generic login endpoint burst
  -- rule_auth_wp_checks (502): HEAD wp-login (qualified/repeated), no UA+Referer POST wp-login
                                         -- rollout: start this rule in "logonly" to baseline HEAD noise,
                                         -- then promote to "challenge" after validating logs.
  -- rule_wc_cart_get_crawl (530): rule 530 (challenge_v2 since 2026-12-15, the NO_REFERER tag only, never a named in-app browser's; CRAWLER, XSITE and in-app stay logonly): a GET/HEAD with add-to-cart=<id> (WooCommerce adds to the cart and writes a session for it) from a crawler UA, or from a browser UA with no same-site Referer / Fetch Metadata and no WooCommerce session or login cookie (tags CRAWLER / NO_REFERER / XSITE). ~265k a day on six nodes (2026-11-17), mostly meta-externalagent; every tag is client-authored, so no ban and no block: since 2026-11-24 the CRAWLER tag gets cfm.lua's 301 without add-to-cart (wc_cart_crawl_redirect below); since 2026-12-15 NO_REFERER is challenged (one-page residential farms, ~100k a day on seven nodes, none of their addresses a person who solved with input), XSITE and in-app stay measurement only.
  -- rule_wc_wishlist_get_crawl (531): rule 531: 530's crawl on the wishlist link, a GET/HEAD with add_to_wishlist=<id> (YITH WooCommerce Wishlist; each request runs the shop, uncached unless the micro tier is armed), same stand-downs and tags (CRAWLER / NO_REFERER / XSITE). Stands aside when 530 tagged the request (a link carrying both fields is 530's). challenge_v2 for NO_REFERER since 2026-12-29 (CRAWLER, XSITE and in-app browsers logonly, as 530): docs/waf.md "Rule 531". No redirect for CRAWLER. Every tag is client-authored, so no block and no ban.
  -- Rule 530's CRAWLER tag (a declared crawler UA) answered with a 301 to the
  -- same URL without add-to-cart, so the shop writes no session and cart for
  -- it (cfm.lua, after the WAF; the hit is still logged and pushed as
  -- logonly). Not behind a trusted proxy (Cloudflare): a CDN cache rule that
  -- ignores Cache-Control could serve the 301 to shoppers on the same URL.
  -- false turns it off (cfm_waf_config.lua, applied at the next edge reload).
  wc_cart_crawl_redirect = true,
  -- Per-function timing of a body past 32 KB (cfm_body_facts kind=prof, log
  -- only; docs/waf.md "Body coverage measurement"). false turns it off: no
  -- function is wrapped. Read by cfm.lua through body_prof_enabled() below.
  body_prof = true,
  -- Shadow scan of a body past 32 KB for attack markers beyond what the rules
  -- see (cfm_body_facts kind=markers, log only; docs/waf.md "Body coverage
  -- measurement"). false turns it off. Read by cfm.lua through
  -- body_markers_enabled() below.
  body_markers = true,
  -- A POST body the edge reads only because the location buffers it (no
  -- Content-Length, or over 1 MB, off cfm.lua's path allowlist) decides like
  -- any other body. false puts such bodies back in burn-in: only cfm.lua's
  -- BURNIN_ENFORCE_IDS block, every other hit is logged as logonly
  -- (docs/waf.md "Which request bodies the WAF reads"). Read by cfm.lua
  -- through body_buffered_enforced() below.
  body_buffered_enforce = true,
  -- rule_xmlrpc_multicall (510): system.multicall in XML-RPC body
  -- rule_xmlrpc_pingback (511): pingback.ping in XML-RPC body. Edge 403 only: autoblock held in code (RULE_511 = 0), WordPress's own pingback client sends it. Recorded late, after the armed families.
  -- rule_xmlrpc_post_burst (512): generic repeated POST /xmlrpc.php

  -- ── Audit / payload rules ─────────────────────────────────────────────────
  -- rule_cmd_params (310): suspicious parameter keys: exec= passthru= shell_exec= eval= assert= system= cmd= command=. Block since 2026-12-27 (scanners only, 0 GR/CY); ban held (HoldAutoblock, RULE_310 = 0), recorded late
                                         -- (cmd=/system=/command= are now value-aware: fires only
                                         --  when value contains shell metachars or known shell tokens —
                                         --  see detect_cmd_param_key in cfm_waf_detectors.lua)
  rule_cmd_payload      = "challenge_v2", -- fallback/default mode for payload-y separators/tokens in args
                                       -- (every emitted tag has an explicit override below; this value
                                       --  is the safety net for any new tag added to detect_cmd_payload)
  -- rule_debug_toggles (801): xdebug, trace, debug, stacktrace
                                       -- (promoted from logonly: narrow value-equality match —
                                       --  debug=1|true, trace=1|true, etc. — 0 hits in 6 weeks;
                                       --  challenge→challenge_v2 2026-09-23: only scanners fire it)
  -- rule_serialize (306): PHP serialized object markers
                                       -- (promoted from logonly: serialized blobs in URL args are
                                       --  insecure-deserialization probes; legit apps carry these
                                       --  in cookies/POST bodies, not URL args — 0 hits in 6 weeks)
  -- rule_php_object_injection (329): UNAUTH PHP object injection O:N:"…"/C:N:"…" (deserialization->RCE); with a wordpress_logged_in_ cookie it is rule 333's (below)
                                       -- in args OR body, incl. base64 (Tzo/Qzo). Emits WAF_RCE (armed).
                                       -- Enforced on unauth requests only: legit serialized blobs ride
                                       -- authenticated admin-ajax; rule 306 keeps the auth'd case at
                                       -- challenge (args); 333 takes 329's object with the cookie.
  -- rule_php_object_injection_wp_cookie (333): rule 329's object with a wordpress_logged_in_ cookie (tag :WP_LOGGED_IN). The cookie used to skip 329 (legit serialized blobs were assumed to ride admin-ajax), which made it a free bypass: the edge cannot check it and any client can send one (the SessionReaper upload, 2026-12-04, Magento). Logonly shadow 2026-12-05..07: 0 hits fleet-wide in 48 h. Block since 2026-12-07, edge 403 only: the ban is held (HoldAutoblock, RULE_333 = 0), since a real admin request is the FP to fear (2026-12-21: WP All Import's upload of a product export, let through since: det.is_wp_all_import_upload); late, with the held rules (at ::done:: when an earlier block ended the check).

  -- Per-tag override modes for cmd payloads.
  -- Empty/nil means: fall back to rule_cmd_payload.
  -- rule_cmd_payload_semi_cmd (312): PAY_SEMI_CMD
  -- rule_cmd_payload_pipe_wget (313): PAY_PIPE_WGET
  -- rule_cmd_payload_pipe_curl (314): PAY_PIPE_CURL
  -- rule_cmd_payload_pipe_bash (315): PAY_PIPE_BASH
  -- rule_cmd_payload_pipe_sh (316): PAY_PIPE_SH
  -- rule_cmd_payload_backtick (317): PAY_BACKTICK
                                                  -- (promoted from logonly: detector already
                                                  --  suppresses backticks in q/s/term/search/query
                                                  --  free-text params and only fires when the backtick
                                                  --  wraps a real shell command — 0 hits in 6 weeks)
  -- rule_cmd_payload_shell_redirect (339): rule 339 (added 2026-12-27): PAY_REDIR_STDOUT / PAY_REDIR_NULL, `2>&1` or `2>/dev/null` in the query, how the shells of CVE-2026-154967 were driven. A day of virgo's access log (1.74 M lines) held 15, all the attacker's. Logonly burn-in.

  -- ── Research additions – all logonly for initial FP observation ────────────
  -- Sources: uusec-waf (BSD), ZhongKui (Apache2), anti_ddos_challenge (MIT),
  --          nginx_waf (MIT).  Promote individually after watching logs.

  -- [top-6]  Header vulnerability bundle
  -- rule_bad_ua (201): mixed-mode: scored hits (4-98) challenge_v2; a score >= 99 blocks, and since 2026-12-29 one with a URI_ tag (a secret, configuration or backup file asked for with an empty or script User-Agent, off the panels). No block rule in its family, so nothing bans.
                                       -- v2 (2026-09-23): a JS-capable headless browser hiding behind an
                                       -- empty/library UA solves a v1 challenge and passes — v2 scores that
                                       -- solve. A real user's UA never trips the scored tier, and a non-JS
                                       -- script never solves either way, so v2 adds no FP (webhooks are
                                       -- suppressed pre-score by the machine-style endpoint list).
  -- rule_ua_quoted (202): rule 202: a User-Agent that starts with a double quote ("Mozilla/5.0 ...": nginx logs \x22). A form-spam tool on every edge node (2026-11-26: ~7.3k requests in about a day of logs, from ~210 IPs, ~93% Tor exits, the rest VPN / datacenter) filling CF7, comment, WooCommerce / OpenCart / WHMCS register and ticket forms; no browser sends it. Block since 2026-12-29 after a month of logonly (~3,500 requests, no visitor), ban held; a family of its own (WAF_UA_QUOTED), so that 201's blocks stay without a ban.
  -- rule_shellshock (308): Shellshock CVE-2014-6271 () { pattern in headers (CGI env vars). Block since 2026-12-27 (scanners only, 0 GR/CY); ban held (HoldAutoblock, RULE_308 = 0), recorded late
  -- rule_header_vulns (603): httpoxy (Proxy:), CVE-2025-24813 (Tomcat PUT
                                      -- /session + Content-Range); If:/Lock-Token: removed (FP case 12)

  -- [top-7]  Content-Type validation
  -- rule_content_type_anomaly (604): non-standard charset bypass; malformed multipart boundary
                                            -- (all observed hits POST `/` against webmail / MX hosts
                                            --  with non-string CT — never legitimate browser traffic)
  -- rule_content_type_repeated (613): rule 613 (WAF_CT_ANOMALY:CT_REPEATED): more than one Content-Type line, any method. Apache joins the lines for PHP, others keep one, so what each reader takes the body for differs: a WAF evasion, not a client. 604 also reports it (CT_NON_STRING) and only challenges, and a client holding a clearance cookie got logonly there. Block since 2026-12-22, edge 403 only (HoldAutoblock, RULE_613 = 0), so it runs last of the block rules; stands down where 604 is disabled or excluded. 46 days of cfm.waf.log on 8 nodes held our own tests and one scanner. Also denied on the panel ports.
  -- rule_unanswered (614): rule 614 (WAF_UNREAD:BUDGET / BODY / FAULT): a rule that acts could not be asked about this request. It costs more work than the engine spends on one (BUDGET), its body can be read in more than one way (BODY), or a rule failed on it (FAULT, a fault of ours). Challenge_v2 from the start (operator, 2026-12-28): 0 of 16.4 M requests on three nodes in a week. Logonly after clearance. Only cfm-edge's engine (18) says it: no Lua behind it.

  -- Fetch-metadata missing (headless / automation tell) — logonly SHADOW.
  -- Fires ONLY when a UA CLAIMS a Sec-Fetch-capable browser (Chrome >= 76 /
  -- Firefox >= 90) yet a text/html GET|HEAD navigation carries NO Sec-Fetch-*
  -- AND NO Accept-Language — a stacked weak signal, categorical together, that a
  -- real browser normally never trips (Track-2 Stage 1b; docs/challenge.md §11).
  -- Honest curl/wget/python clients never claim a browser, so they never match;
  -- self-declared crawlers and infra paths are skipped in the detector, and the
  -- known real-browser exception (in-app WebViews: social apps such as TikTok,
  -- Google's ad SDK)
  -- is recorded under its own NO_FETCH_META_IN_APP tag so it stays separable,
  -- and that tag is CLAMPED to logonly at the record() call: a promotion here
  -- only ever escalates the tell proper (NO_FETCH_META_NO_ACCEPT_LANG), never
  -- the in-app pool. logonly-only for burn-in — promote past logonly only after
  -- watching waf_activity per tag, never on "no real browser trips it" alone.
  -- Since 2026-12-01 a logonly hit is pushed once an hour per (ip, tag)
  -- (PUSH_COOLDOWN_FAMILY), so waf_activity counts IP-hours, not requests.

  -- [top-8]  Proxy header integrity
  -- rule_proxy_header_sqli (321): a single quote in XFF, X-Real-IP, Client-IP, X-Client-IP. Block since 2026-12-27 (scanners only, 0 GR/CY); ban held (HoldAutoblock, RULE_321 = 0), recorded late
                                         -- (challenge→challenge_v2 2026-09-23: datacenter-proxy
                                         --  scanners only; solves get the Rung-1 humanity gate)

  -- [top-9]  SSRF + JS prototype pollution
  -- rule_ssrf (701): SSRF protocol schemes (file://, gopher://, …) + IP obfuscation
                                       -- (no legitimate browser/HTTP client sends these schemes)
  -- rule_js_proto (303): JS __proto__ / constructor.prototype pollution. Promoted challenge_v2→block 2026-11-17: 18 916 hits / 5 786 IPs in 7 days on 8 nodes, the React2Shell sweep (POST / with __proto__, Google Cloud / aiohttp), not one IP solved a challenge. Ban held per rule (HoldAutoblock, RULE_303 = 0): at threshold 1 that is ~830 bans and alerts a day. Recorded late, with the held rules.

  -- [top-10] XXE + CRLF + HTTP request smuggling
  -- rule_xxe (307): XXE DOCTYPE/ENTITY SYSTEM in request body. Promoted challenge_v2→block 2026-11-17 (85 hits / 55 IPs in 7 days, all datacenter scanners). Ban held through a burn-in, armed 2026-11-24 (220 hits / 91 IPs in 5.5 days, all datacenter, 0 GR/CY): RULE_307 = 1.
  -- rule_crlf_injection (605): CRLF / HTTP response-splitting in args or body.
                                        -- content-type/content-length are the FP-prone, low-impact tags:
                                        -- they appear legitimately in request BODIES (multipart part
                                        -- headers; page-builder/API/oEmbed save payloads embedding HTTP
                                        -- header text — a wp-admin/admin-ajax page-builder POST tripped
                                        -- CRLF_CONTENT_TYPE, a confirmed FP vs a logged-in admin). So
                                        -- detect_crlf_injection scopes content-type/content-length (raw AND
                                        -- URL-encoded) to the ARGS surface for ALL requests (generalises the
                                        -- old multipart-only carve-out); Set-Cookie/Location stay
                                        -- full-surface. Promoted logonly→challenge_v2 2026-09-23: the
                                        -- body-FP tags are already args-scoped, and the one remaining
                                        -- full-surface body case (a contact form tripping CRLF_LOCATION)
                                        -- is a HUMAN who solves the challenge and passes — absence never
                                        -- convicts — so v2 challenges the attack shape at no cost to that
                                        -- user, while a headless response-splitter that solves is scored.
  -- rule_http_smuggling (606): HTTP verb embedded in body / querystring (smuggling)
                                       -- (request-smuggling primitive; never benign)

  -- [CVE] Named-vulnerability detectors (family WAF_CVE, IDs 10000+; see
  -- WAF_CVE.md). Exact exploit shapes only. Shipping at `block` requires a
  -- near-zero-FP fingerprint. WAF_CVE is armed for autoblock by default
  -- (CVE=1), so a block here 403s the request AND nft-bans + Slack/mails as
  -- WAF/CVE-YYYY-NNNN; hold a lower-confidence CVE rule with RULE_<id>=0 in
  -- [waf_security] (not by un-arming the family). rule_log4shell (328) is also
  -- WAF_CVE (block with its ban held, its template-shaped tags logonly).
  -- rule_cve_simple_file_list_upload (10001): CVE-2025-34085 / CVE-2020-36847: Simple File List (WP) unauth upload->rename RCE. Endpoints ee-upload-engine.php (PHP tag in upload) + ee-file-engine.php (rename target ->.php/.phtml/.php[0-9]); param names vary across PoCs so we key on endpoint + exec-ext/php-tag marker.
  -- rule_cve_joomla_jce_profile_import (10002): CVE-2026-48907: Joomla JCE (<2.9.99.5) unauth PHP upload->RCE. POST index.php?option=com_jce, JCE action value "profiles.import" (a multipart field, not a key=value pair), + php-executable multipart upload filename (double-ext .xml.php). Keyed on component+action-value+exec-ext, not the random filename/CSRF field.
  -- rule_cve_ninja_forms_fu_upload (10003): CVE-2026-0740: Ninja Forms File Uploads add-on unauth arbitrary file upload + path traversal. POST wp-admin/admin-ajax.php, action value "nf_fu_upload" + (php-executable upload filename OR image_jpg=../ traversal). Keyed on the specific action (NOT bare admin-ajax) + exploit marker.
  -- rule_cve_litespeed_hash_privesc (10004): CVE-2024-28000: LiteSpeed Cache (<6.4) unauth privesc. Request presents a litespeed_hash / litespeed_role COOKIE (weak 6-char crawler-simulation hash brute-forced to become admin). Cookie is internal-only; a real visitor never sets it (zero FP). Runs on all methods (cookie-based, not body-gated).
  -- rule_cve_revslider (10005): CVE-2015-1579 (+ classic upload RCE): Slider Revolution virtual-patch. Leg A LFI = action=revslider_show_image + ../ traversal in img. Leg B RCE = action=revslider_ajax_action + client_action=update_plugin (unauth only). Behavioural (shape-based), protects all versions, not just the vulnerable one.
  -- rule_cve_w3tc (10006): CVE-2026-5032 + CVE-2025-9501: W3 Total Cache mfunc RCE surface. Leg A = User-Agent contains "W3 Total Cache" (token-leak bypass, zero FP). Leg B = mfunc/mclude marker in a POST to wp-comments-post.php / wp-json/wp/v2/comments (dynamic-fragment eval RCE; substring match, not exact tag form).
  -- rule_cve_post_smtp (10007): CVE-2025-11833 (+ CVE-2023-6875): Post SMTP unauth email-log disclosure -> account takeover. UNAUTH request to the /wp-json/post-smtp/ REST namespace (get-log/connect-app) or the postman_email_log admin page. Gated on absence of the WP logged-in cookie so real admin usage is exempt. Edge 403 only since 2026-12-27: the ban is held (HoldAutoblock, RULE_10007 = 0; a plugin's own page can make a visitor's browser ask for the route), recorded late.
  -- rule_cve_fusion_builder (10008): CVE-2026-6279 + CVE-2026-8713: Avada/Fusion Builder unauth admin-ajax. Leg A RCE = action=fusion_get_widget_markup + base64 render_logics decoding to a dangerous callable (call_user_func sink). Leg B file-delete = action=fusion_form_submit_ajax + privacy_expiration_action (server-only field).
  -- rule_cve_kirki_forgot_password (10009): CVE-2026-8206: Kirki (<=6.0.6) unauth account takeover. POST /wp-json/KirkiComponentLibrary/v1/kirki-forgot-password with a target username + attacker email (no email/username cross-check) -> reset link mailed to attacker. Keyed on endpoint + both params.
  -- rule_cve_gf_multi_uploader (10010): CVE-2025-23921: Multi Uploader for Gravity Forms (<=1.1.3) unauth arbitrary upload->RCE. POST gf_page=upload with gform_unique_id set to a ../ traversal ending in .phtml/.php (webshell). php-exec is in the FIELD VALUE not filename=, so rule 401 misses it. Actively exploited.
  -- rule_cve_wp2shell (10011): CVE-2026-63030 + CVE-2026-60137 ("wp2shell"): WordPress CORE unauth RCE chain (6.9–6.9.4 / 7.0–7.0.1; fixed 6.9.5/7.0.2), public PoC, actively exploited. Gated on a POST (or a query _method=POST / X-HTTP-Method-Override: POST) naming batch/v1 (path, ?rest_route=, or a POST-body rest_route). Tags: the "///" primer (DESYNC) and SQL breakout in author_exclude/author_not_in (SQLI), JSON or form-encoded (`requests[<i>][path]` only). Armed. Runs in step 0 (burn-in order). PATH_CONFUSION (Imunify's //[/:] marker) and NESTED (a batch inside a batch) are logonly burn-in (WP2SHELL_BURNIN). A cut body is rule 10042's (OVERSIZE). In BURNIN_ENFORCE_IDS.
  -- rule_cve_wp2shell_oversize (10042): CVE-2026-63030 ("wp2shell"), rule 10011's OVERSIZE: a POST (or overridden GET / PUT) to WordPress core's batch route exactly (`^/batch/v1/*$` as rest_route, or a path ending /batch/v1: not a plugin's acme-batch/v1, a /batch/v12 or a path going on past it; another app's own /…/batch/v1 does match) whose body the edge did not hold whole (antalaktica.gr 2026-11-15: 2.7-3.1 MB padding put the payload past waf_body_max_len). A size, not a marker: block, edge 403 only, the ban held (HoldAutoblock, RULE_10042 = 0), since an editor behind a renamed login cookie or an Application Password client with a large batch would match (the 403 flood counter still counts the 403s). WAF_CVE, so a site owner's WAF switch keeps it and a tenant cannot exclude it: an operator's per-vhost exclude of 10042 is the remedy. A wordpress_logged_in_* cookie by name AND a REST nonce (X-WP-Nonce / ?_wpnonce=) is OVERSIZE:WP_LOGGED_IN, logonly. Detected in 10011's step-0 pass (after its markers), recorded late with the held rules (at ::done:: when an earlier block ended the check, at once in cfm.lua's burn-in second pass); in BURNIN_ENFORCE_IDS. 10011 disabled, logonly or challenge leaves it on, a marker in the held part included.
  -- rule_cve_woocommerce_payments (10012): CVE-2023-28121: WooCommerce Payments (4.8.0–5.6.1) unauth auth-bypass->privesc. The X-WCPAY-Platform-Checkout-User request header is trusted as the current user id with no validation; an attacker sets it to 1 and mints an admin (POST /wp-json/wp/v2/users roles=administrator). Header is server-set by WooPay only — a client never sends it (near-zero FP); keyed on header presence, all methods. Exempt genuine WooPay source nets via waf_security ALLOW_NETS.
  -- rule_cve_gravity_smtp (10013): CVE-2026-4020: Gravity SMTP (<=2.1.4) unauth sensitive-info exposure. REST route /gravitysmtp/v1/tests/mock-data has permission_callback=true and dumps the full System Report (PHP/DB/server versions, paths, plugins, API keys/tokens). Keyed on the plugin-unique route (both permalink forms) + UNAUTH gate — the only legit caller is the wp-admin settings screen, which carries the logged-in cookie.
  -- rule_cve_sppagebuilder_upload (10014): CVE-2026-48908: Joomla SP Page Builder (com_sppagebuilder) asset.upload* (uploadCustomIcon/uploadImage/uploadFont) — unauth arbitrary file upload->RCE ("ANTONKILL", actively exploited 2026-07). Runs before rules 401/414 for CVE attribution. Keyed on component+task + a php-exec payload (direct filename / php-in-zip / php content); reuses the hardened upload detectors. Near-zero FP (a legit icon/image/font upload never carries PHP). Body-budget caveat: a php entry past waf_body_max_len is ClamAV's backstop.
  -- rule_cve_wp_pagename_traversal (10017): CVE-2026-87902 (GHSA-7hp8-65ch-5whp): WordPress core 4.7.0–7.1.1 unauth page-template path traversal. get_page_template() builds page-{$pagename}.php from the url-decoded `pagename` query var without the `..` check, so a readable local .php outside the theme gets included (RCE via pearcmd.php when register_argc_argv=On). Fires on a `pagename` value (query string, urlencoded or multipart POST — WP reads $_POST first) holding a `..` segment; a real pagename is a slug path and never does (near-zero FP). The pretty-permalink route (path -> pagename) is rule 103. Armed like every WAF_CVE block rule: 6h ban + WAF/CVE-2026-87902 alert.
  -- rule_cve_translatepress_reset_preview (10018): CVE-2026-19632 (TranslatePress <= 3.3.1, fixed 3.3.2): `trp-edit-translation` on a password-reset request (wp-login.php lostpassword/retrievepassword, or WooCommerce's lost-password POST) forces translation preview so the reset mail — key included — is stored as a translatable string. Its one legitimate source is the editor preview, which adds it to every form; a hit with a WordPress login cookie is filed under id 10020 (same mode, autoblock held in code), one without under 10018 (armed: 6h ban + WAF/CVE-2026-19632 alert). Fleet sightings 09-15..10-08: the titan attack only.
  -- rule_cve_translatepress_reset_preview_authed (10020): CVE-2026-19632, 10018's request WITH a WordPress login cookie: most likely a translator submitting a lost-password form inside the editor preview (the preview adds the parameter to every form). Edge 403 only; autoblock held in code (RULE_10020 = 0) so the translator is not banned.
  -- rule_cve_translatepress_id_lookup (10019): CVE-2026-19632 second leg: unauthenticated action=trp_get_translations_regular with string_ids reads stored strings back by id. Only the logged-in editor (trp-editor.js) sends string_ids; gated on no wordpress_logged_in_ cookie (FP filter, a junk cookie bypasses it). Edge block; armed since 2026-11-17 (was held per rule, RULE_10019 = 0, against banning a translator whose login expired mid-session): 87 hits in 7 days on 8 nodes, every one from a datacenter (Datacamp, DigitalOcean, Oracle), none from GR or a residential network.
  -- rule_cve_php_multipart_oom (10021): CVE-2026-109618 (GHSA-w8hw-w9fx-j79w; also the OOM producer of CVE-2026-109619, GHSA-6wmf-4rv5-p3rp): PHP < 8.2.35/8.3.36/8.4.27/8.5.12 unauth RCE via out-of-memory during the startup multipart parse (mod_php confirmed). Keyed on the body shapes the advisory names, on a multipart POST: a part with >16 header lines (PART_HEADERS), >=128 empty-filename file controls (EMPTY_FILES), a file part's name nested >16 levels or a plain field's >32 (NESTING), parts inside one another (OVERLAP, not the advisory's). Real forms send none of them (fastest FP lever: a per-host/path WAF exclude for 10021, which also covers the body burn-in). Armed like every WAF_CVE block rule: the exploit needs many attempts (AC:H), and the 6h ban on the first one stops the rest. Not a substitute for the PHP update.
  -- rule_cve_php_multipart_no_length (10022): CVE-2026-109618, the fourth shape: a multipart POST with no Content-Length (NO_CL) that nginx streams to the origin as it is (cfm.lua no_body_length: a body the edge never read — a failed HTTP/3 read, a streaming path off the body allowlist; a body read in full first goes upstream with a real Content-Length). Edge block, autoblock held per rule (RULE_10022 = 0): a non-browser client that streams multipart chunked (Go io.Pipe, curl -F f=@-, Java chunked mode) sends the same shape, and a 6h ban of it (and its NAT) is the wrong answer. Runs late, with 10019/10020, so the held hit cannot take the ban from an armed rule.
  -- rule_cve_php_upload_progress (10024): CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp) as PHP2Shell exploits it: a multipart field (or file part) named PHP_SESSION_UPLOAD_PROGRESS, any case, with neither a same-site Referer nor a same-site Origin (NO_REFERER / XSITE), or with one but no same-site Sec-Fetch-Site (NO_FETCH_METADATA: the scanner forged a same-site Referer here): block; a browser's own upload-progress form sends all three (SAME_SITE) and is logonly. Source: Imunify360 ruleset 8.85 (77866818 / 77236259), which caught the tool on this fleet on 2026-10-21 after it passed the edge; Origin and Fetch Metadata are our additions (a browser sends both on a POST; under Referrer-Policy: no-referrer the Origin is "null", which with Sec-Fetch-Site same-origin is SAME_SITE; Sec-Fetch-Site same-site also accepts a www./sibling host). The name is read from the multipart parse (PHP joins a name split across header lines). Armed: a scanner hitting many sites is what it bans. Runs in step 0 after 10021 and is enforced in the body burn-in (cfm.lua BURNIN_ENFORCE_IDS). Not a substitute for session.upload_progress.enabled = 0 and the PHP update.
  -- rule_cve_php2shell_tool (10023): CVE-2026-109618/109619, the public PHP2Shell tool by its request head: User-Agent `php2shell-...` (seen here as php2shell-scanner) or one of its multipart boundaries (B7kQpoc61N, UctxPoc20NN, -*nphp618/619, *php2shell). Source: Imunify360 ruleset 8.85 rule 77318849 and this fleet's edge logs. Armed; header-only, so it holds on the panel ports too. A renamed tool passes.
  -- rule_cve_pixelyoursite_xss (10025): CVE-2026-1844 / CVE-2026-1841 / CVE-2026-109987: PixelYourSite (free < 11.4.3, PRO < 12.6.8) unauth stored XSS. On a Store API checkout the plugin stores its traffic-source, landing-page and UTM values in the WooCommerce order unescaped, and the order screen prints them, so the admin who opens the order runs the attacker's script (tophair.gr 2026-10-06: fake plugin + two admins in 15 s; ~100 planted orders on 16 fleet shops from 2026-02-13). This rule reads only the plugin's own cookies (pysTrafficSource, pys_landing_page, pys_utm_* and last_ twins): executable markup (a script/iframe/object/embed/meta/base element, or any element with an event handler, srcdoc or javascript:), a landing value whose inner quote opens a handler attribute, or a javascript:/vbscript:/data: landing URL. A bare `<`/`>` or a placeholder such as `<campaign_name>` does not count. Armed: no other software sends these names, and a ban stops the bot before its checkout. Repeated Cookie headers are also read as Apache merges them.
  -- rule_cve_pixelyoursite_session_xss (10026): CVE-2026-1844 / -1841 / -109987, the session copies PixelYourSite fills on a session's first request: the raw request path (landing page), the host parse_url takes from the Referer (traffic source) and the utm_* query fields (UTMs), with the same executable-markup / attribute-breakout tests as 10025. These are request parts every site sees, so a scanner or link checker can trip them without the plugin: edge 403 only, autoblock held per rule (HoldAutoblock, RULE_10026 = 0). Runs late with the other held rules.
  -- rule_cve_magento_polyshell (10027): CVE-2026-48356 "PolyShell": Magento Open Source / Adobe Commerce unauth arbitrary file upload through a cart item's custom option `file_info` (base64 file, attacker's name and extension). Blocks a cart-save request (REST cart-items routes for guest / customer / admin carts, the quote save PUT …/carts/<id>, sync / async / async-bulk, route read from $uri and the raw path; SOAP naming a cart or cart-item repository) carrying custom_options, file_info AND base64_encoded_data in its JSON keys, XML element / attribute names (SOAP is XML whatever its type) or query / form-field bracket keys (a multipart POST reaches Magento's input through $_POST), in any spelling Magento reads as them (it drops `_` and ignores case; FILE_INFO). Source: Sansec, Magento's own code, the 2026-10-29 attack on orion. Armed: no legitimate client sends a file this way.
  -- rule_cve_magento_polyshell_unseen (10028): CVE-2026-48356, the inferences, 403 with the autoblock held per rule (HoldAutoblock, RULE_10028 = 0). On a cart-save request 10027 could not read (late with the other held rules; right after 10027 in cfm.lua's burn-in second pass): a body the edge did not hold whole (OVERSIZE: cut past waf_body_max_len or declared but unread, with custom_options in view or on the guest / customer cart-save routes; on SOAP naming a cart service), an XML entity declaration (XML_ENTITY), or a JSON / XML body the scan cannot read as Magento would (UNREADABLE). Late, logonly: the same three names on a web API request that saves no cart (FILE_INFO_ELSEWHERE: an order an integration writes back can carry them, and no file is written there).
  -- rule_cve_magento_cosmicsting (10038): CVE-2024-34102 "CosmicSting" (APSB24-40; Magento 2.3.1 .. 2.4.7; 2.2.x and 2.3.0 build no nested constructor args): unauthenticated XXE through nested deserialization — the web API filled constructor parameters from the input, down to a SimpleXMLElement's `sourceData` (every XXE-capable one in core is named so), whose XML loads a remote DTD and exfiltrates app/etc/env.php (the admin-JWT crypt key). PoC: POST /rest/all/V1/guest-carts/<id>/estimate-shipping-methods, {"address":{"totalsReader":{"collectorList":{"totalCollector":{"sourceData":{"data":"<?xml …<!ENTITY % … SYSTEM …>","options":16}}}}}}. On a REST (write method) or SOAP call: a `sourceData` key in the JSON keys, XML names or query / form bracket keys, as Magento reads them (`_` dropped, case ignored) (SOURCE_DATA); in a REST JSON / XML body, an XML entity declaration (XML_ENTITY) or an external DTD — DOCTYPE SYSTEM, PUBLIC off www.w3.org, UTF-16 XML in a JSON value (XML_DTD); a REST body cut past waf_body_max_len on the guest-carts / carts/mine routes (OVERSIZE). Sources: Assetnote / slcyber write-up, spacewasp CVE-2024-34102.md, Magento's ServiceInputProcessor per tag (2026-12-05). Logonly 2026-12-05..27, block since: ban held (HoldAutoblock, RULE_10038 = 0), recorded late, in cfm.lua's BURNIN_ENFORCE_IDS.
  -- rule_cve_magento_sessionreaper (10039): CVE-2025-54236 "SessionReaper" (Magento / Adobe Commerce; Adobe's hotfix MCLOUD-14016 ships for 2.4.x, and 2.3.7 has the same ServiceInputProcessor::getConstructorData and upload controller, so an EOL 2.3 shop has no patch): unauthenticated nested deserialization that points the session save path at a PHP session file the attacker uploaded through the customer address file upload (/customer/address_file/upload, `custom_attributes[…]`; Adobe did not patch the upload). Stage 1 only, as PHP and Magento read it: on that route a file part whose stored name (basename, [^a-z0-9_.-] -> `_`) starts `sess_` (SESSION_FILE), a file part holding a PHP object O:N:"/C:N:" (SESSION_OBJECT), a multipart body cut past waf_body_max_len (OVERSIZE: PHP's session decoder takes any padding before `_|O:…`, which hides it from rule 329's scan); stage 2, a `sessionConfig` name in a REST (write) / SOAP call's input, read as 10038 reads `sourceData` (SESSION_CONFIG: the PoC's sink, `context → urlBuilder → session → sessionConfig → savePath`, from guest-carts …/order, …/set-payment-information, …/estimate-shipping-methods). Rule 329 blocked the one upload seen (mars, 2026-12-04), but only records (logonly) a request carrying a wordpress_logged_in_ cookie, which a Magento shop ignores; this one runs first; a logonly tag is listed with 329's block (also_rule_ids). Padding past waf_body_max_len on the cart routes is 10038's OVERSIZE. Sources: Adobe's patch (magento-cloud-patches 7f46bdfe78...38d355d5ce), magento2 2.3.7 / 2.4.7 source, Sansec's SessionReaper write-ups (IOC `_|O:31:"GuzzleHttp\Cookie\FileCookieJar"`), the public PoC alexb616/SessionReaper-CVE-2025-54236, read 2026-12-05. Block since 2026-12-05 for SESSION_FILE and OVERSIZE (a `sess_` file upload has no legitimate use, and padding before it would turn a SESSION_FILE block into an OVERSIZE; no legit request on the route in the fleet's retained edge logs; armed: WAF_CVE's 6 h ban), in cfm.lua's BURNIN_ENFORCE_IDS; SESSION_OBJECT and SESSION_CONFIG are rule 10041's (block, ban held, since 2026-12-07). OTHER_ROUTE is rule 10040's.
  -- rule_cve_magento_sessionreaper_held (10041): CVE-2025-54236 "SessionReaper", rule 10039's SESSION_OBJECT (a file part holding a PHP object on the address file upload) and SESSION_CONFIG (a `sessionConfig` name in a REST / SOAP call's input, the chain's stage 2). Logonly burn-in 2026-12-05..07: every hit an attack (4 SESSION_CONFIG on inoxweb.gr, each the second step of a blocked SESSION_FILE upload or a PoC replay; 0 SESSION_OBJECT). Block since 2026-12-07, edge 403 only: the ban is held (HoldAutoblock, RULE_10041 = 0); detected by 10039's pass, recorded late with the held rules (at ::done:: when an earlier block ended the check, early in cfm.lua's burn-in second pass; in BURNIN_ENFORCE_IDS). 10039 disabled leaves it on.
  -- rule_cve_magento_sessionreaper_elsewhere (10040): CVE-2025-54236 "SessionReaper" stage 1 off the address file upload route (rule 10039's route is the one Sansec and the PoC name; Sansec says the upload controller is reachable more than one way): a multipart file part whose stored name starts `sess_` AND holds a PHP object (OTHER_ROUTE). Block since 2026-12-05, edge 403 only: the ban is held per rule (HoldAutoblock, RULE_10040 = 0), since a host admin moving real PHP session files through a file manager would match. Late, with the other held rules (early in cfm.lua's burn-in second pass, like 10028; in BURNIN_ENFORCE_IDS).
  -- rule_cve_fabrik_listfilter_eval (10029): CVE-2026-67282 (Fabrik for Joomla 1.0.0–4.6.7, fixed in 4.7.2 with CVE-2026-66915): unauth RCE through the list filter, which runs `<table>___<element>[value]` as PHP when the element also carries `[eval]` set. Fires on a request field (query, urlencoded or multipart POST) with an `[eval]` index on a Fabrik request (option=com_fabrik, `fabrik` in the path, or the element name's `___`): EVAL_ARG / EVAL_BODY for a set value, EVAL_ZERO (always logonly) for `=0`. Source: the dmkomotinis.gr compromise (earth, 2026-11-12). Fabrik's own filter form posts `[eval]=0` (POST bodies, which the access log does not carry). Promoted logonly→block 2026-11-17 (burn-in: a 14-day read of all 8 nodes' cfm.waf.log found EVAL_ZERO only, 10 hits from Greek users on three Fabrik sites, and EVAL_ARG / EVAL_BODY only from the attacker); WAF_CVE armed, so the first probe (`[value]=1;` with `[eval]=1`) bans, before any payload reaches rule 332.
  -- rule_cve_drupal_render_callback (10030): CVE-2026-108097 (SA-CORE-2026-014, Drupal Field UI, fixed 2026-10-14 in 10.6.19 / 11.3.19 / 11.4.10) and CVE-2018-7600 (Drupalgeddon2): a render-array callback key (#region_callback, #post_render, #pre_render, #lazy_builder, #access_callback) sent as a request-field NAME or a JSON object KEY (JSON body on POST / PUT / PATCH; in a field value that is a JSON document, #region_callback only), or in the query of Drupal 7's `destination` (never the words in a value). Runs right after 10027 and is enforced in the body burn-in (cfm.lua BURNIN_ENFORCE_IDS). Drupal builds those keys server-side, so no legitimate request carries one; a 7-day read of all 8 edge nodes (2026-11-18) found them only in attacks (the lab-route probe, a Drupalgeddon2 payload that got a 200). Block, WAF_CVE armed: three EOL Drupal sites on the fleet (8.6, 9.3) cannot take the core patch.
  -- rule_cve_elementor_pro_form_upload (10016): CVE-2026-32475: Elementor Pro (<4.2.2) Forms File Upload unauth arbitrary upload->RCE. validation() return-vs-continue mismatch on an empty (UPLOAD_ERR_NO_FILE) first part skips the extension blocklist for a following .php part, which process_field() still moves into public wp-content/uploads/elementor/forms/. POST admin-ajax.php action=elementor_pro_forms_send_form (nopriv) + php-exec upload filename (the surviving extension IS the vuln; content leg intentionally omitted — rule 402 covers php content). Runs before rule 401 for CVE attribution; reuses the hardened rule-401 detector. Near-zero FP (a legit Elementor form upload never carries a php-executable file). Body-budget caveat: a filename past waf_body_max_len is ClamAV's backstop.
  -- rule_cve_php_fpm_smuggle (10031): CVE-2026-129289 (GHSA-qc49-hpvq-g2w6, php-src 2026-11-19, fixed 8.2.36/8.3.37/8.4.28/8.5.13): PHP-FPM request smuggling through an unread body on a kept-open backend connection (fastcgi_keep_conn, enablereuse, LSAPI): a malformed multipart stops PHP's parser and a FastCGI request in the body is read as the next one (SCRIPT_FILENAME, REMOTE_ADDR, PHP_ADMIN_VALUE). Fires on the raw POST body (any content type) holding a FastCGI BEGIN_REQUEST record followed by a PARAMS record (FCGI_BEGIN_REQUEST, read as fcgi_read_request accepts it: any version, reserved byte or request id, role 1-3), or a length-prefixed SCRIPT_FILENAME / PATH_TRANSLATED / PHP_ADMIN_VALUE / REMOTE_ADDR parameter (FCGI_PARAMS). Logonly burn-in 2026-11-21..28 (0 hits on 8 nodes), then block, ban held per rule (HoldAutoblock, RULE_10031 = 0). Late, with the held rules: the exploit's own request (php://input in PHP_ADMIN_VALUE) is 305's, an armed block. Not a substitute for the PHP update.
  -- rule_cve_php_oversized_auth (10032): CVE-2026-129496 (GHSA-gr4f-wgx5-jpfv, php-src 2026-11-19): ext/date use-after-free; the advisory's FPM code-execution proof used an HTTP Basic Authorization header larger than nginx's default per-header limit (8 KB), which this edge (64 KB) lets through. BASIC_OVERSIZE / OVERSIZE (any other scheme), with `:len=N`. Logonly burn-in 2026-11-21..28 (0 hits), then BASIC_OVERSIZE blocks, ban held per rule (HoldAutoblock, RULE_10032 = 0); OVERSIZE stays logonly (forced in code). Late (header only). Not a substitute for the PHP update.
  -- rule_cve_php_multipart_desync (10033): CVE-2026-129289's first leg, for the class of PHP multipart parser desyncs: a multipart POST that leaves bytes PHP never reads. GARBLED_STOP (a part with a Content-Disposition but neither name nor filename ends PHP's parse, checked against PHP 8.3.6, and more than one 5120-byte read buffer of content follows: certainly unread; `:rest=trunc` for a body the edge holds only in part), GARBLED_STOP_SMALL (a smaller rest: PHP may still leave some unread), NO_BOUNDARY (no boundary parameter: PHP parses nothing; mostly broken clients, a noise baseline), BOUNDARY_TOO_LARGE (a boundary PHP refuses, over 5116 bytes, or of 5115 / 5116, which it reads unlike the readers here). Logonly burn-in 2026-11-21..28 (0 GARBLED_STOP / BOUNDARY_TOO_LARGE on 8 nodes; 108 NO_BOUNDARY, one site's broken client and a scanner), then GARBLED_STOP / BOUNDARY_TOO_LARGE block with the ban held per rule (HoldAutoblock, RULE_10033 = 0); GARBLED_STOP_SMALL stays logonly (forced in code); NO_BOUNDARY blocks too since 2026-12-14 (2026-11-28..12-14 on 8 nodes: one site's desktop activator, given a path exclude on its node, and scanners posting to /). Late, with 10031 and the held rules.
  -- rule_cve_vbulletin_runmaths (10043): CVE-2026-61511 (vBulletin 5.x / 6.x < 6.2.2), rule 10043: unauthenticated RCE through ajax/render/<template>, whose fields reach runMaths()'s eval() (digits, `.` and `^` only). PAGE_FIELD: a page number / index / count field holding a bitwise operator, a call or a string join; PAYLOAD: any other field that calls a function name built from joined and XORed digits, read as the sink reads it; OVERSIZE: a body the edge did not hold whole. Only on the ajax/render route. Block from the start (CLAUDE.md §6: exploited on alfisti.gr, orion, 2026-12-22, where 439 only logged it); edge 403 only, the ban is held (HoldAutoblock, RULE_10043 = 0), because the removed 10015 would have banned forum users for mathematics. In BURNIN_ENFORCE_IDS.
  -- rule_cve_tatsu_font_upload (10044): CVE-2021-25094 (Tatsu Builder < 3.3.12 and its Typehub plugin), rule 10044: admin-ajax.php action=add_custom_font (nopriv) unzips the uploaded `file` under wp-content/uploads/typehub/custom/ with no login or nonce check, and a dot-prefixed .php survives its own type check. PHP_IN_ZIP: a PHP-executable name, .htaccess or .user.ini in the zip; ANON: any other call without a wordpress_logged_in_ cookie (the only caller is the plugin's settings page in wp-admin). Block from the start (CLAUDE.md §6: used against laicdesign.gr, orion, 2026-12-03, where only ClamAV noticed); edge 403 only, the ban is held (HoldAutoblock, RULE_10044 = 0): an editor whose login expired sends the ANON shape.
  -- rule_cve_yootheme_customizer (10045): CVE-2026-154967 (YOOtheme Pro for Joomla 5.0.0-5.0.59, 4.5.0-4.5.36; fixed 5.0.60 / 4.5.38), rule 10045: unauthenticated RCE through the customizer preview. In the POST field `customizer` (base64 JSON): the GraphQL directive `call` (CALL) or base64 PHP (PHP); a customizer_session of user 0 (GUEST_TOKEN). TOKEN, the guest's `p=customizer` that hands out the token, is never above challenge_v2, and logonly after clearance. Source: the 5.0.58 / 5.0.59 code against 5.0.60 and 35 payloads read from two sites' sessions on virgo (2026-12-26). Block from the start (CLAUDE.md §6: actively exploited, keyed on the exploit's own marker), armed. In BURNIN_ENFORCE_IDS.
  -- rule_cve_wp_rocket_beacon (10034): CVE-2026-125812 (WP Rocket < 3.24.2): unauthenticated POST action=rocket_beacon (admin-ajax.php; keyed on the fields, not the path, which a security plugin can rename) whose `results` JSON carries a preconnect_external_domain entry that is not a bare origin (NON_ORIGIN). add_data() stored it through sanitize_url() only; the page printed it as a dns-prefetch link that LazyLoad for CSS background images / Host Fonts Locally fetched and wrote to the cache as .php (wp-content/cache/background-css/). The browser sends url.origin only (wpr-beacon.js), and the 3.24.2 fix (OriginTrait::get_origin) keeps only scheme://host[:port], so any other entry is the exploit; so is a cut beacon body that is not the browser's shape (OVERSIZE: no single results starting {" and running to the end of the held body, an extra field, a short field over 4 KB, no body; a large real beacon is cut inside results and passes). Residuals: padding before action, or inside results. Sources: the CVE record (Patchstack), Patchstack's 2026-11-27 advisory, the wp-rocket v3.24.1..v3.24.2 diff. Also PRELOAD_FONTS: a preload_fonts entry naming fonts.googleapis.com once read as PHP stores it (stored through sanitize_url() only, unchanged in 3.24.2; Host Fonts Locally fetched it from the attacker's host; seen in the wild with the preconnect payload). Edge 403 with the ban held for good (RULE_10034 = 0; = 1 arms it on a node): the 403 alone stops the write, and a false positive on a page every visitor loads would ban them all; late with the other held rules.
  -- rule_cve_sneeit_callback (10036): Sneeit Framework (bundled with ThemeForest themes) unauthenticated RCE: a nopriv ajax handler hands the request's `callback` to call_user_func() with `args`. PAGINATION: action=sneeit_articles_pagination, CVE-2025-6389 (sneeit_articles_pagination_callback, <= 8.3; reason WAF_CVE:CVE_2025_6389:SNEEIT:…). MEGA_MENU: action=sneeit_compact_menu_mega_content, CVE-2026-106125 (sneeit_compact_menu_mega_content_callback, <= 8.7, Wordfence CNA 2026-11-27; reason WAF_CVE:CVE_2026_106125:SNEEIT:…). Fires when the `callback` names a dangerous PHP/WordPress function (code/command execution, file writes, user/option writes, callback runners); keyed on the fields (query or body), not the admin-ajax path. Generic hook/render/dump callbacks a theme might pass (do_shortcode, apply_filters, do_action, get_option, print_r, file, …) are tagged `_HOOK` and stay logonly whatever the mode. Every hit logs the callable as a `[cfm_waf] evidence` line. Fleet: logonly 2026-12-03..06 recorded 469 MEGA_MENU hits on 7 nodes, one per vhost, from AWS / Tencent sweeps; Imunify blocks the same requests. Block since 2026-12-06, edge 403 only: the ban is held per rule (HoldAutoblock, RULE_10036 = 0), so the check runs in the late group with the other held rules.
  -- rule_cve_joomla_api_public (10037): CVE-2023-23752 (Joomla! 4.0.0-4.2.7, fixed 4.2.8; KEV): any `public` query key on an API request bypasses the access check (4.2.7 ApiApplication: `$route['vars']['public'] === false`; 4.2.8 ApiRouter drops the key), leaking configuration.php (DB password) via /api/index.php/v1/config/application and the user list via /v1/users. INDEX: `/api/index.php/` anywhere in the path. SEF: a root /api/v1/config/ or /api/v1/users path (the .htaccess rewrite), held at logonly in code whatever the mode (other apps serve /api/v1/users). Sources: the Joomla advisory, the 4.2.7..4.2.8 diff, the Metasploit / Vulhub PoCs, earth 2026-12 (32 x the PoC GET, blocked by Imunify). Block since 2026-12-04 (INDEX; SEF stays logonly): 3 days of edge logs on 8 nodes held only the PoC, from scanners. Edge 403 only: the ban is held per rule (HoldAutoblock, RULE_10037 = 0), so the check runs in the late group with the other held rules.

  -- [top-4]  Upload controls
  -- rule_upload_filename (401): webshell extension in multipart filename (.php, .jsp, user.ini …)
  -- rule_upload_content (402): webshell bytes / PHP tags inside uploaded file content
  -- rule_php_file_body (416): rule 416: a POST / PUT / PATCH body that IS a PHP file (opens with <?php / <?=, or a GIF header and one), whatever its Content-Type says: 402 reads multipart, 404 reads textual types and only 2 KB, and a real form / JSON / XML body never opens with a PHP tag. A php://input dropper's upload, as dmkomotinis.gr's up.php took yavuzshell.php as application/octet-stream (2026-11-12). Promoted logonly→block 2026-11-17 (burn-in: 289 hits / 269 IPs in 7 days, the PHPUnit eval-stdin.php sweep and a PUT dropper, 0 FP); family WAF_PHP_WEBSHELL_BODY, ban held through a burn-in, armed 2026-11-24 (74 hits / 66 IPs in 5.5 days, all datacenter, 0 GR/CY): RULE_416 = 1.
  -- rule_upload_content_deep (415): rule 415: 402's PHP/JSP openers (+ the `<?` short open tag) in each uploaded FILE, whole, where 402 reads only its head (added 2026-10-09). Promoted logonly→block 2026-11-24 (burn-in: one hit in 7 days on 8 nodes, a `.png` carrying `<?php` through Bricksforge's form_file_upload on novamotors.sa; the two admin media uploads of the first burn-in did not recur; 0 FP); ban held per rule (HoldAutoblock, RULE_415 = 0), since WAF_UPLOAD_CONTENT is armed by 402. Recorded late, with the held rules: a held block rule shadows armed ones.
  -- rule_upload_content_whole (426): rule 426 (WAF_UPLOAD_CONTENT): JSP (`<jsp:`) or ImageMagick MVG (`push graphic-context`) code anywhere in an uploaded file, where 402 reads the body's first 2 KB and 415 `<jsp:` in the first 16 KB of a body's files (added 2026-12-24). The first rule cfm-edge's native engine reads whole (scope: whole, configs/cfm-waf.rules): the Lua reads the 32 KB window it has, a match past it (tag _PAST) is the engine's alone. Without the engine (cfm edge waf / body off, an older cfm-edge) or on a challenge-resumed POST only the window is read. Logonly until its hits are read; a block promotion decides HoldAutoblock in the same change (WAF_UPLOAD_CONTENT is armed by 402). Not on is_known_legit_php_upload_endpoint.
  -- rule_padded_field (427): the plain words of 301, 309, 322 to 325, 327 and 328 in a form's field, wherever in the body (added 2026-12-28 logonly). WAF_PADDED:<kind>, `_PAST` past the first 32 KB. Only cfm-edge's engine reads it: no Lua behind it.
  -- rule_padded_body (428): the same in a JSON, XML or text body.
  -- rule_b64_deep_field (441): PHP, or 427's words, in base64 (DEEP_<kind>) or in base64 twice (DEEP2_<kind>) in a form's field, wherever in the body (added 2026-12-28 logonly). Only cfm-edge's engine opens it (17): no Lua behind it.
  -- rule_b64_deep_body (442): the same in a JSON, XML or text body; rule_b64_deep_file (443): PHP and a shell's words so in an uploaded file.
  -- rule_body_facts_past (418): rule 418 (WAF_PHP_WEBSHELL_BODY): cfm-edge's body facts ($cfm_body_facts, ngx_cfm) saw PHP in a body with a marker past the 32 KB these rules read (past=1): PHP context (<?php, <?=, the verified short tag php_short, a webshell's name), or a call next to a request superglobal (sg_*; narrowed 2026-12-16, so a bare eval( in an article is not PHP). Shadow 2026-12-16..19: every hit was a code editor's save (WordPress's file editor newcontent, WPCode), which no longer counts since 2026-12-19 (cfm_waf_detectors BF_PAST_EDITOR_FIELDS: complete facts, the field once, the raw path); the replay of every node's facts (5.2 M lines) then left 0 hits, and the test address's samples answered as the container did. Block since 2026-12-19, ONLY for PHP context in an uploaded FILE (det.body_facts_past_enforced): the facts' past=1 is the body's, not the marker's, so a field whose <?php sits in the first 32 KB (a long post explaining PHP) would count once any marker ends past 32 KB (independent review); in a file that early <?php is 402's block already. A field (_FIELD), a call next to a superglobal (_SG_; the test corpus's PHP tutorial) and HIDDEN stay logonly in every mode: cfm-edge #83 reports past per marker (pm=1; a field then counts only on a marker that is itself past, a file on any PHP context once a marker of that part is past), but a second <?php block late in a post still counts, so fields wait for a burn-in; the enforced tag wins over a decoy part in front of it. Edge 403 only: the ban is held per rule (HoldAutoblock, RULE_418 = 0; WAF_PHP_WEBSHELL_BODY is armed by 416), so it runs late, with the held rules (after 419). <?= in a binary part counts only next to a call or a superglobal (bf_first_evidence). Not on is_known_legit_php_upload_endpoint. Off without the facts (an edge without ngx_cfm, cfm_body off): not reported, never "clean".
  -- rule_body_facts_disguise (419): rule 419 (WAF_UPLOAD_CONTENT): the facts say an uploaded file is not what it claims, whole: a script name over other bytes or with another declared type (DISGUISE, `~mm`), or an image / PDF / audio file carrying a PHP marker (POLYGLOT). 402 / 412 / 415 read only what is within 32 KB. Shadow 2026-12-16..18; block since 2026-12-18: the replay of every body on 8 nodes after #2133 (3.2 M) found 12 hits, all attacks (.php as GIF / PNG with eval / system, wp-file-manager and comment-image shell uploads, the DedeCMS PNG), 0 FP. Edge 403 only: the ban is held per rule (HoldAutoblock, RULE_419 = 0), so it runs late, with the held rules (after 415). Not on is_known_legit_php_upload_endpoint. No facts (an older cfm-edge, cfm_body off): not reported, the rule stands down.
  -- rule_body_facts_glued (420): rule 420 (WAF_UPLOAD_CONTENT): the facts say `glued=1`: the body's own multipart delimiter stands inside an uploaded file, as a line of its own but not at a line's start (FACTS_GLUED). PHP can read other parts from such a body than the ones the facts list, so 418 / 419 cannot vouch for it. No browser or HTTP library puts its own delimiter there: they pick a random one. Block from the start (CLAUDE.md §6: the marker is the evasion itself), edge 403 only: the ban is held per rule (HoldAutoblock, RULE_420 = 0), so it runs late, last but for 613: a rule that names a payload keeps the headline. No exempt endpoint: a plugin zip or a snippet save has no such line either. An older cfm-edge does not write the key: not reported.
  -- Log (WARN, at most one a minute per rule) a hit of a body-PHP rule
  -- (det.BODY_FACTS_PREFILTER_RULES) on a body whose facts hold no marker:
  -- what skipping the Lua body scan on clean facts would miss. Measurement
  -- only (cfm.lua, body_facts_prefilter_miss).
  body_facts_prefilter_log = true,
  -- rule_upload_archive_php (414): PHP webshell compressed inside an uploaded .zip (ZIP entry name scan). Scoped to Joomla asset uploads (option=com_ + task=asset.upload), where a php-bearing zip is never legitimate → safe to block.
  -- rule_script_obfuscation (405): raw POST-body PHP/JS obfuscation scorer
  -- rule_upload_obfuscation (403): multipart uploaded file content obfuscation scorer. Block since 2026-12-29 (~190 distinct requests behind 303, no visitor), ban held.

  -- ── Phase 1 — webshell delivery + reverse shell (logonly rollout) ─────────
  -- Sources: docs/waf.md "Detector phases" §Phase 1 / §Phase 2 / §Phase 5 (B5).
  -- Landed at logonly per the rollout playbook, then promoted on hit-rate data:
  -- the webshell drop-path split (410 ambiguous / 413 proper-noun) and ping now
  -- ship at challenge/block. NOTE: WAF_WEBSHELL is a high-risk reason, so for a
  -- client already holding a valid clearance cookie a rule-410 challenge is
  -- converted to block (post_clearance_action) — the challenge tier is only
  -- "recoverable" for as-yet-uncleared clients.
  -- rule_webshell_path (410): URI basename matches a generic/ambiguous webshell name (shell.php, x.php, adminer.php, alfa.php, …). Block since 2026-12-29 (~29,600 distinct requests, no visitor), ban held; adminer.php (a tool owners install) and ws.php (a gallery's API) stay a challenge (`modes`), and pass once it is solved.
  -- rule_webshell_path_known (413): URI basename matches a proper-noun webshell (c99.php, r57.php, wso.php, b374k.php, …) — near-zero legit use
  -- rule_reverse_shell (322): bash -i >& /dev/tcp/, python -c 'import socket', socat tcp-connect …
                                       -- (post-exploit primitive; no legitimate request shape)
  -- rule_webshell_ping (411): POST + empty UA + CL:0 + URI ends in .php — webshell C2 fingerprint
                                       -- (narrow 4-signal AND-match; no legit traffic fits all four)

  -- ── Phase 2 — post-exploitation / RCE markers (logonly rollout) ───────────
  -- Sources: docs/waf.md "Detector phases" §Phase 2 (R2/R3/R4). All three
  -- emit family WAF_RCE so they share high-risk post-clearance routing.
  -- C1 (Log4Shell) is NOT here — already covered by detect_rce (rule 320).
  -- rule_persistence (323): crontab -e, /etc/cron.d/, [Unit] ExecStart= …
                                        -- (post-exploit; never appears in legitimate HTTP)
  -- rule_rootkit_artifacts (324): LD_PRELOAD=, /etc/ld.so.preload, insmod /tmp/
                                        -- (kernel/loader artifacts; not part of any web request)
  -- rule_lolbin (325): certutil -urlcache -split, bitsadmin /transfer, -EncodedCommand
                                        -- (LOLBin command-line fragments; web traffic doesn't carry these)

  -- ── Phase 3 — known-CVE fingerprints (logonly rollout) ───────────────────
  -- Java deserialization (CVE-2015-7501 / -2017-9805 / -2017-12149 / -2019-2725
  -- pattern). Family WAF_RCE so it shares high-risk post-clearance routing.
  -- rule_rce (320) already catches the bare "${jndi:" Log4Shell marker;
  -- rule_log4shell (328) extends C1 with evasion variants (${lower:j}…,
  -- ${env:X:-j}…, ${${::-j}…) that defeat substring matching on rule 320.
  -- rule_java_deserialize (326): rO0AB base64 prefix / 0xACED0005 magic / aced0005 hex
                                        -- (Java-serialization-specific marker; not in legit web traffic)
  -- rule_log4shell (328): block since 2026-12-27, ban held (HoldAutoblock, RULE_328 = 0), recorded late:
                                         -- ${jndi: in a header, ${::-j}…, ${lower:j}…, ${upper:J}…,
                                        -- lookups that resolve to ${jndi: (${${env:X:-j}ndi…, ${${date:'j'}…)
                                        -- (Log4Shell lookup forms rule 320 misses). challenge_v2 since
                                        -- 2026-11-01: 30 days of fleet hits were all scanners (JNDI in
                                        -- X-Api-Version / Referer). The template-shaped tags (NESTED, ENV,
                                        -- SYS, MAIN, DATE, BASE64) stay logonly: `modes` in configs/cfm-waf.rules.

  -- ── Phase 4 — C2 / exfiltration (logonly rollout) ────────────────────────
  -- Sources: docs/waf.md "Detector phases" §Phase 4. X1 covers tunnel/paste
  -- service hostnames; X2 covers coinminer tool/pool fingerprints (the
  -- stratum scheme is already folded into rule 701 per audit row 16).
  -- rule_c2_tunnel (702): pastebin.com/raw/, webhook.site, ngrok.io, transfer.sh, … rentry.co in the query (RENTRY) blocks since 2026-12-29 (`modes`), ban held.
                                        -- (observed: POSTs to /wp-admin/admin-ajax.php from
                                        --  Tencent ASN referencing raw.githubusercontent.com)
  -- rule_coinminer (327): xmrig --url, pool.minexmr.com, supportxmr.com, nicehash, …
                                        -- (miner CLI / pool URLs; not part of legitimate HTTP)

  -- ── Phase 5 — behavioural / combined-signal (logonly rollout) ────────────
  -- Sources: docs/waf.md "Detector phases" §Phase 5. B2 was already absorbed
  -- as a tightening of rule 607 (status row 18); B5 was shipped earlier
  -- (rule 411). What's left: B1 (HTTP smuggling header pairs), B3 (long
  -- URL segments), B4 (oversized header bag).
  -- rule_smuggling_cl (608): Content-Length + Transfer-Encoding both present, multi-CL, malformed CL
                                        -- (RFC-violating header combos used for request smuggling)
  -- rule_long_path_segment (102): single URL path segment ≥ 800 bytes (Greek/CJK
                                        -- slug-safe; observed abuse is base64 stuffing >1 KB)
                                        -- (challenge→challenge_v2 2026-11-14: held at v1 for
                                        --  Googlebot, which the bypass list keeps out of the WAF
                                        --  entirely, lockdown included; 7-day fleet read: 11 854
                                        --  hits, none from a crawler range, mostly Amazonbot on
                                        --  one Joomla feed loop, already challenged at v1)
  -- rule_header_flood (609): total header bag > 16 KB excluding Cookie/Authorization volume
                                       -- (challenge→challenge_v2 2026-09-23: single-scanner traffic;
                                       --  solves get the Rung-1 humanity gate)
                                        -- (promoted from logonly: 16 KB threshold sits well above
                                        --  typical 1-3 KB real-world headers; 0 hits in 6 weeks)

  -- ── Phase 1 — W4 polyglot upload (logonly rollout) ───────────────────────
  -- Source: docs/waf.md "Detector phases" §Phase 1 (W4). Distinct from rule
  -- 402 (detect_upload_content) which substring-scans the entire raw
  -- multipart body — W4 parses parts and checks the first 64 bytes of any
  -- image-typed / image-extension part for PHP/script openers (ASP/JSP
  -- dropped 2026-11-01: `<%` occurs by chance in ~1 in 1 000 real images).
  -- Same family WAF_UPLOAD_CONTENT (high-risk) so post-clearance routing
  -- is correct when promoted.
  -- rule_polyglot_upload (412): image CT/ext + <?php/<?=expr/<script in first 64 bytes
                                        -- (polyglot image upload; none of 301 123 real images on rigel
                                        -- matched these, 2026-11-01 — `<%` did, 1 in ~1 000, so it went)

  -- ── Backdoor / obfuscation family (431, 434, 436-440) ────────────────────
  -- 431, 434 and 436 are challenge_v2 since 2026-12-27 (logonly before): PHP
  -- inside a JSON or text body, which the upload and webshell rules do not read
  -- that way. The family is high-risk, so a cleared client's hit is a 403
  -- (post_clearance_action); its ban is held (HoldAutoblock): that client may be
  -- a logged-in user pasting code.
  -- rule_php_char_pool_obfuscation (431): $pool[N].$pool[N].$pool[N] function-name extraction
  -- rule_php_superglobal_callable (434): $_GET[c]( / $_POST[c]( / $_SERVER[HTTP_X_…]( minimalist webshell
  -- rule_php_decode_chain (436): 3+ decoder primitives (base64_decode/gzinflate/strrev/…) within 300 bytes
  -- rule_php_numeric_xor_obfuscation (439): phpfuck: a long tight [0-9().^] run with a paren/^/dot storm — arbitrary PHP built for a restricted-charset eval() sink (e.g. vBulletin runMaths / CVE-2026-61511). A challenge since 2026-12-29, never a block (a block companion was removed for FP-banning spaced math posts); logonly after clearance, ban held.
  -- rule_plugin_dropper_cmd (440): the command call of a fake-plugin dropper on the plugin's own PHP file: /wp-content/(mu-)plugins/…/*.php with task=download + a url, or task=run (vol2.gr, 2026-11-04). The field never appeared on that path in a month of seven nodes' traffic. Edge 403, logged to cfm.waf.log / history; the waf_security ban (and its alert) is held in code (RULE_440 = 0) through a burn-in.
  -- rule_php_encoded_opener (437): encoded `<?php` opener — JS `\x` hex-escape form only (`\x3c\x3fphp`).
                                                 -- Audit F16 REMOVED the URL (`%3C%3Fphp`), HTML-entity (`&lt;?php`) and
                                                 --  JS-unicode (`<…`) forms: they are the normal on-wire encodings of
                                                 --  legit content (a form body is url-encoded in its entirety; editors
                                                 --  HTML-escape; Go/JS JSON escapes `<`), so they FP-challenged real
                                                 --  comment/forum/API POSTs, and marker-bearing payloads in them are already
                                                 --  caught by the PHP webshell-body scorer (rule 404 detect_php_webshell_body),
                                                 --  which normalize()-url-decodes the body and scores <?php+exec-marker+
                                                 --  superglobal at challenge. `\x3c` is NOT a `%xx` escape so normalize() never
                                                 --  unwraps it — so 404 never sees a bare hex opener; 437 is its only coverage
                                                 --  for a MARKERLESS hex opener, attack-shaped with ~zero FP. `challenge`
                                                 --  preserves+replays the POST. (logonly→challenge 2026-06-25; narrowed F16.)
  -- rule_php_encoded_opener_b64 (438): encoded `<?php` opener — base64 form (`PD9waHA` at a base64 value boundary). Promoted challenge_v2→block 2026-11-17 (14 hits in 7 days, all exploits: Bricks render_element, WP Project Manager pm/v2); family WAF_BACKDOOR, armed (6h ban). Still logonly on the pre-auth admin-ajax / admin-post surface (WPCode saves send it there) and off on the rest of /wp-admin/.
                                                 -- Split out of rule 437 into its own id (438) on 2026-07-02 so its hit
                                                 --  stream is observable separately from the FP-prone URL form above. Unlike
                                                 --  URL-encoding, a browser NEVER base64-encodes a form field, and the match
                                                 --  is boundary-anchored + case-sensitive, so `PD9waHA` at a value boundary
                                                 --  (`p=PD9waHA…`) is payload-smuggling only (2026-07 six-server review:
                                                 --  16/16 base64 openers POSTed to /xmlrpc.php, botnet-distributed, 0 FP).
                                                 --  Candidate for `block` after a 1-2 week burn-in of this split telemetry.
                                                 --  The weak `<?=` base64 variant (PD89) was 6/6 FP and stays REMOVED from
                                                 --  the detector.


  -- ── Tuning ────────────────────────────────────────────────────────────────

  -- Generic auth burst tuning
  auth_window_sec      = 20,
  auth_burst_threshold = 8,
  -- Rule 501's mode for a client that is its own TCP peer (no trusted proxy),
  -- never stronger than rule_auth_burst. Before 2026-10-09 the rule skipped
  -- direct clients entirely; logonly through a burn-in, challenge_v2 (the
  -- rule's own mode) since 2026-10-13: of ~1 850 direct hits in 86 h on six
  -- nodes, all but 9 single hits came from hosting / VPN / Tor ASNs. Set
  -- "logonly" here to step back without touching the proxied side.
  auth_burst_direct_mode = "challenge_v2",
  auth_ttl_sec         = 600,

  -- WP login helper tuning
  auth_wp_login_head_window_sec = 20,
  auth_wp_login_head_threshold  = 3,
  auth_wp_login_head_ttl_sec = 600,
  auth_wp_login_noua_ttl_sec = 600,

  -- XML-RPC direct body signatures
  auth_xmlrpc_multicall_ttl_sec = 1800,
  auth_xmlrpc_pingback_ttl_sec  = 1800,

  -- Generic XML-RPC POST burst tuning
  xmlrpc_post_window_sec = 60,
  xmlrpc_post_threshold  = 6,
  xmlrpc_post_ttl_sec    = 1800,

  -- Generic defaults
  default_ttl_sec   = 600,
  -- Short IP-ban window after a hard `block` verdict. Deliberately small:
  -- the WAF inspects EVERY request independently, so each malicious payload
  -- is still blocked per-request regardless of any ban — the IP ban is only
  -- defense-in-depth, not the primary control. A long ban (was 3600s) does
  -- more harm than good on shared egress IPs (CGNAT / mobile carriers /
  -- Cloudflare WARP `104.28.154.x`), where it locks out many innocent users
  -- and turns a single false positive into an hour-long lockout for the
  -- whole IP. 10s lets a legitimate client recover almost immediately while
  -- still collapsing rapid multi-vector bursts from a true attacker.
  block_ttl_sec     = 10,
  push_cooldown_sec = 60,

  -- Header lines the WAF reads (cfm_waf_util.waf_request_headers; a value
  -- below 100 counts as 100, the edge's own floor). A request with MORE lines
  -- is, per max_header_lines_mode: "logonly" (default, burn-in) — logged
  -- (`[cfm] header_lines=over_max`), passed, its first max_header_lines lines
  -- inspected; "block" — refused (431 on the web edge, a WAF_HEADER_LINES
  -- block-tier hit on the panel ports, enforced when the panel WAF enforces).
  -- max_header_lines = 0: read 1000 lines, never log or refuse. No client
  -- sends anywhere near 1000.
  max_header_lines      = 1000,
  max_header_lines_mode = "logonly",

  -- Body scan budget, keyed by request Content-Type. The merged args+body
  -- string fed to the body-aware rules (sqli, php wrappers, ssrf, js proto,
  -- log4shell, superglobal, c2, php object injection … via get_norm_ab()
  -- below; traversal 101, rce 320 and xss 302 read scan_str, the URI and
  -- query only, never the body) is capped, body side, to the entry
  -- that matches the request's Content-Type. cap() enforces the byte
  -- ceiling per call, so a single huge body cannot starve the worker —
  -- work scales with the budget, not the request size.
  --
  -- INVARIANT (audit F08): cfm.lua's `waf_body_max_len` — the cap on how many
  -- body bytes are read and handed to the WAF — must be >= the LARGEST value
  -- here, or that reader truncates the body before these budgets ever apply.
  -- If you raise any entry above 32768, raise waf_body_max_len to match.
  -- scripts/tests/cfm_waf_body_budget_test.lua asserts the relationship.
  body_scan_budget = {
    urlencoded = 8192,
    json       = 32768,
    multipart  = 16384,
    xml        = 16384,
    other      = 2048,
  },

  -- Legacy fallback scan cap. Used by the args-only / body-only callsites
  -- without request-headers context (get_norm_args, get_body_lc, and body
  -- detectors invoked outside the engine's hot path). Body-aware rules in the
  -- engine prefer body_scan_budget above via util.body_budget(headers); the
  -- URI+query surface (scan_str) uses uri_scan_len below.
  max_scan_len      = 2048,

  -- Request-line (URI + query string) scan budget for scan_str() — the surface
  -- shared by traversal/rce/xss/sqli. Capped PER SIDE (uri and query each) so a
  -- long path can't evict the query scan and query padding can't push a payload
  -- past the cap before any detector runs (audit F30). Set to the urlencoded
  -- POST-body budget: these same detectors already scan bodies to that depth, so
  -- this introduces no new false-positive class, and a normal short URI pays
  -- nothing (cap() only bounds; work scales with the actual length). Not raised
  -- to the full large_client_header_buffers ceiling (64k) on purpose: the extra
  -- coverage isn't worth the per-request CPU / FP surface on very large requests
  -- for a low-severity defence-in-depth gap. Safe to widen past 2048 only
  -- because strip_sql_comments is O(n) (F62).
  uri_scan_len      = 8192,

  -- Raw PHP webshell body scanner tuning
  php_webshell_max_scan_len = 2048,
  php_webshell_min_score    = 5,
  -- Rule 417's window: the whole body the edge reads for the WAF
  -- (waf_body_max_len, 32 KB by default), not 404's 2 KB head.
  php_webshell_deep_scan_len = 32768,

  -- Obfuscation scorers (script body + upload file content)
  script_obfuscation_max_scan_len = 8192,
  script_obfuscation_min_score    = 6,

  upload_obfuscation_max_scan_len = 8192,
  upload_obfuscation_min_score    = 6,

  -- Bad UA scorer tuning
  -- Signals and their point values (all accumulate):
  --   +2  empty / whitespace-only UA
  --   +2  generic HTTP library UA (python-requests, libwww-perl, winhttp, httrack)
  --   +1  HEAD method (scanners probe existence before fetching)
  --   +1  no Accept header (real browsers always send one)
  --   +1  no Referer on a non-root, non-asset URI
  --   +4  URI targets a sensitive file  (.env, .git/, wp-config.php, ...)
  --   +3  URI targets a credential / backup artifact (passwords.txt, *.sql, ...)
  --   instant  known scanner tool UA (sqlmap, nikto, masscan, ...) bypasses scoring
  --
  -- Threshold examples at default of 4:
  --   empty UA hitting a normal page        = 2  -> pass  (legit bots / your C++ agents)
  --   empty UA + HEAD + no Accept           = 4  -> trigger
  --   empty UA + .git/HEAD URI              = 6  -> trigger
  --   python-requests on any article page   = 2  -> pass  (scrapers, uptime monitors)
  --   python-requests + HEAD + no Accept    = 4  -> trigger
  --   browser UA + anything                 = 0  -> pass  (the URI and header signals
  --                                                count only once the UA scored;
  --                                                a secret file is rule 104's)
  --   empty UA + /backup/db.sql             = 5  -> trigger
  bad_ua_min_score = 4,

  -- The native WAF engine (cfm-edge's cfm_waf_rules, NATIVE-WAF.md): per rule id, who
  -- decides. "native" (every rule of configs/cfm-waf.rules, filled in below): the engine, and
  -- the rule's Lua here runs only where it has no answer (an older cfm-edge, `cfm edge waf
  -- off`, a rule it did not load or report, the body burn-in's second pass) and on the few
  -- requests that are compared all the same. "shadow": both run, the Lua decides, a
  -- disagreement is logged kind=waf_parity. "lua": this file alone.
  -- NATIVE: stage 3 since 2026-12-28 (all 133 rules at native on the 8 nodes that night).
  -- 427, 428, 441 to 443 and 614 were made for the engine and have no Lua: "lua" switches them off.
  -- What stays the Lua's of a rule at "native": the gates that only the host can answer (the
  -- RULES of cfm_waf_native_request.lua; 415's two waivers, so its hits are the Lua's), the
  -- order, modes, excludes and bans. 426 reads each uploaded file whole: past the first 32 KB
  -- only the engine does; "lua" here switches that off.
  native_source = {},

  -- Rule 416 on a body labelled multipart (tag _MULTIPART): a raw PHP file
  -- sent with a multipart Content-Type PHP does not parse (an empty first
  -- Content-Type line, multipart/mixed or /related, no boundary), which the
  -- old multipart exclusion let through to php://input (2026-12-21). Block
  -- since 2026-12-22, ban included (416 is armed): no hit on customer traffic
  -- in ~20 h on 8 nodes (1.09 M bodies of every Content-Type went through 416;
  -- how many were multipart is not counted). Its own switch, never above
  -- the rule's own mode: "logonly" takes it back to its burn-in, "disabled"
  -- turns the leg off.
  php_file_body_multipart_mode = "block",
}
for id, r in pairs(MODES) do CFG[r.name], CFG.native_source[id] = r.mode, "native" end

-- Optional operator overrides. The operator edits /etc/cfm/cfm_waf_config.lua;
-- the daemon copies it to /var/lib/cfm/lua/cfm_waf_config.lua (root:cfm 0640,
-- internal/wafconfig), because the worker cannot read root-only /etc/cfm.
-- Loaded once per worker: an edit applies at the next edge reload. A file that
-- is present but fails to load (syntax error) or returns no table used to be
-- skipped silently, leaving the operator believing a rule was overridden.
--
-- NATIVE_LIMITS: what the Lua twins of configs/cfm-waf.rules read and score by. The
-- engine has the shipped values in that file, so "native" holds only with those: on
-- a node that sets another one, its rules at "native" are compared as in shadow and
-- the Lua decides (else a wider window or a lower score would be lost in silence).
-- Not those of cfm_waf_native_request.lua: it takes only the rules back that read to
-- the length that was changed. NATIVE_BODY is for all of them.
-- 415's budget is upload_content_deep_compared's to check.
local NATIVE_LIMITS = { "max_scan_len", "php_webshell_max_scan_len", "php_webshell_min_score",
  "php_webshell_deep_scan_len", "script_obfuscation_max_scan_len", "script_obfuscation_min_score",
  "upload_obfuscation_max_scan_len", "upload_obfuscation_min_score" }
-- The rules only the engine has: no Lua stands behind them, and none can decide.
local NATIVE_ALONE = { 427, 428, 441, 442, 443, 614 }
local IS_ALONE = {}
for _, id in ipairs(NATIVE_ALONE) do IS_ALONE[id] = true end
_M.NATIVE_ALONE = NATIVE_ALONE -- cfm-edge's tools/waf-bench.sh: nothing to compare
local NATIVE_BODY = 32768 -- and the bytes of a body the Lua gets (CFM_WAF_BODY_MAX_LEN)
_M._native_limits = NATIVE_LIMITS -- for tests
do
  local shipped = {}
  for _, k in ipairs(NATIVE_LIMITS) do shipped[k] = CFG[k] end
  local ok, usercfg = pcall(require, "cfm_waf_config")
  if ok and type(usercfg) == "table" then
    for k, v in pairs(usercfg) do
      if k == "native_source" and type(v) == "table" then
        -- by rule: `native_source = { [434] = "native" }` moves that one and leaves
        -- the others where they ship
        for id, src in pairs(v) do
          if CFG.native_source[id] and (src == "lua" or src == "shadow" or src == "native") then
            CFG.native_source[id] = src
          elseif ngx and ngx.log then
            ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua: native_source[", type(id), " ", tostring(id), "] = ",
              tostring(src), " ignored (the number of a rule in configs/cfm-waf.rules; lua, shadow or native)")
          end
        end
      elseif k == "native_source" and v ~= "lua" then
        -- the word "lua" takes every rule back to the Lua; no other word is one
        if ngx and ngx.log then
          ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua: native_source = ", tostring(v),
            " ignored (a table by rule, or \"lua\" for all of them)")
        end
      else
        CFG[k] = v
      end
    end
  else
    local why
    if not ok then
      local msg = tostring(usercfg)
      if not msg:find("module 'cfm_waf_config' not found", 1, true) then
        why = msg
      end
    elseif usercfg == true then
      -- require() yields true for a chunk that returns nothing.
      why = "returned nothing (expected `return { rule_<name> = \"<mode>\" }`)"
    else
      why = "returned a " .. type(usercfg) .. ", not a table"
    end
    if why and ngx and ngx.log then
      ngx.log(ngx.ERR, "[cfm_waf] cfm_waf_config.lua ignored, WAF overrides NOT applied: ", why)
    end
  end

  local other, all
  for _, k in ipairs(NATIVE_LIMITS) do
    if tonumber(CFG[k]) ~= shipped[k] then other = k .. " = " .. tostring(CFG[k]) .. ", not " .. shipped[k] end
  end
  if det.BODY_CUT ~= NATIVE_BODY then
    other, all = "CFM_WAF_BODY_MAX_LEN = " .. tostring(det.BODY_CUT) .. ", not " .. NATIVE_BODY, true
  end
  if other and type(CFG.native_source) == "table" then
    local n = 0
    for id, src in pairs(CFG.native_source) do
      if src == "native" and not IS_ALONE[id] and (all or not native_req.RULES[id]) then
        CFG.native_source[id] = "shadow"; n = n + 1
      end
    end
    if n > 0 and ngx and ngx.log then
      ngx.log(ngx.ERR, "[cfm_waf] native_source: ", n, " rule(s) at native kept in shadow, the Lua decides: ", other)
    end
  end
end


-- Initialise sub-modules now that CFG is fully populated.
util.init(CFG)
det.init(CFG, util)

-- ─────────────────────────────────────────────────────────────────────────────
-- RULE IDS
-- ─────────────────────────────────────────────────────────────────────────────
-- Stable numeric IDs grouped by first digit:
--   1xx path / traversal
--   2xx client identity (UA)
--   3xx injection (SQLi, XSS, RCE, b64, deserialization, XXE, shellshock, …)
--   4xx upload / malware / obfuscation
--   5xx auth abuse / brute force
--   6xx header / protocol anomaly
--   7xx SSRF / external interaction
--   8xx info disclosure / debug
--   9xx reserved (future CVE detectors, behavioural rules)
--
-- NEVER renumber an existing ID — operators reference these in per-vhost
-- exclusions, dashboards, and tickets. New rules get the next free slot in
-- their semantic group.
local RULE_IDS = {
  -- 1xx path / traversal
  rule_traversal               = 101,
  rule_long_path_segment       = 102,
  rule_traversal_raw_path      = 103,
  rule_secret_file_path        = 104,

  -- 2xx client identity
  rule_bad_ua                  = 201,
  rule_ua_quoted               = 202,

  -- 3xx injection
  rule_sqli                    = 301,
  rule_sqli_blind_lexical      = 309,
  rule_sqli_union_variant      = 319,
  rule_sqli_shape              = 334,
  rule_probe_marker            = 335,
  rule_scanner_ua              = 336,
  rule_cf_noclient             = 337,
  rule_superglobal_override    = 318,
  rule_xss                     = 302,
  rule_xss_body                = 330,
  rule_shell_write_exec        = 331,
  rule_php_code_args           = 332,
  rule_js_proto                = 303,
  rule_b64_injection           = 304,
  rule_b64_nested              = 338,
  rule_php_wrappers            = 305,
  rule_serialize               = 306,
  rule_xxe                     = 307,
  rule_shellshock              = 308,
  rule_cmd_params              = 310,
  rule_cmd_payload             = 311,  -- default tag
  rule_cmd_payload_semi_cmd    = 312,
  rule_cmd_payload_pipe_wget   = 313,
  rule_cmd_payload_pipe_curl   = 314,
  rule_cmd_payload_pipe_bash   = 315,
  rule_cmd_payload_pipe_sh     = 316,
  rule_cmd_payload_backtick    = 317,
  rule_cmd_payload_shell_redirect = 339,
  rule_rce                     = 320,
  rule_proxy_header_sqli       = 321,
  rule_reverse_shell           = 322,
  rule_persistence             = 323,
  rule_rootkit_artifacts       = 324,
  rule_lolbin                  = 325,
  rule_java_deserialize        = 326,
  rule_coinminer               = 327,
  rule_log4shell               = 328,
  rule_php_object_injection    = 329,
  rule_php_object_injection_wp_cookie = 333,

  -- 4xx upload / malware
  rule_upload_filename         = 401,
  rule_upload_content          = 402,
  rule_upload_content_deep     = 415,
  rule_upload_content_whole    = 426,
  rule_padded_field            = 427,
  rule_padded_body             = 428,
  rule_b64_deep_field          = 441,
  rule_b64_deep_body           = 442,
  rule_b64_deep_file           = 443,
  rule_body_facts_past         = 418,
  rule_body_facts_disguise     = 419,
  rule_body_facts_glued        = 420,
  rule_php_file_body           = 416,
  rule_php_webshell_body_deep  = 417,
  rule_upload_archive_php      = 414,
  rule_upload_obfuscation      = 403,
  rule_php_webshell_body       = 404,
  rule_script_obfuscation      = 405,
  rule_webshell_path           = 410,
  rule_webshell_ping           = 411,
  rule_polyglot_upload         = 412,
  rule_webshell_path_known     = 413,
  -- 421 to 425, 430, 432, 433 and 435 are intentionally skipped, as are 503,
  -- 610 and 611: removed 2026-12-27 (CHANGELOG "Removed").
  rule_php_char_pool_obfuscation  = 431,
  rule_php_superglobal_callable   = 434,
  rule_php_decode_chain           = 436,
  rule_php_encoded_opener         = 437,
  rule_php_encoded_opener_b64     = 438,
  rule_php_numeric_xor_obfuscation = 439,
  rule_plugin_dropper_cmd      = 440,

  -- 5xx auth abuse
  rule_auth_burst              = 501,
  rule_auth_wp_checks          = 502,
  rule_xmlrpc_multicall        = 510,
  rule_xmlrpc_pingback         = 511,
  rule_xmlrpc_post_burst       = 512,
  -- 520 is intentionally skipped: the SP Page Builder contact-form relay rule
  -- (2026-10-06), removed 2026-10-08 (CHANGELOG "Removed").
  rule_wc_cart_get_crawl       = 530,
  rule_wc_wishlist_get_crawl   = 531,

  -- 6xx header / protocol anomaly
  rule_ctrl_chars              = 601,
  rule_ip_host                 = 602,
  rule_header_vulns            = 603,
  rule_content_type_anomaly    = 604,
  rule_crlf_injection          = 605,
  rule_http_smuggling          = 606,
  rule_exploit_methods         = 607,
  rule_smuggling_cl            = 608,
  rule_header_flood            = 609,
  rule_fetch_metadata_missing  = 612,
  rule_content_type_repeated   = 613,
  rule_unanswered              = 614,

  -- 7xx SSRF
  rule_ssrf                    = 701,
  rule_c2_tunnel               = 702,

  -- 8xx info disclosure / debug
  rule_debug_toggles           = 801,

  -- 10xxx named-vulnerability (CVE) detectors — see WAF_CVE.md. The 9xx
  -- band is too small for long-term CVE coverage, so CVE rules use 10000+.
  -- (rule_log4shell keeps its historical 328; new CVE rules start here.)
  rule_cve_simple_file_list_upload = 10001,
  rule_cve_joomla_jce_profile_import = 10002,
  rule_cve_ninja_forms_fu_upload = 10003,
  rule_cve_litespeed_hash_privesc = 10004,
  rule_cve_revslider = 10005,
  rule_cve_w3tc = 10006,
  rule_cve_post_smtp = 10007,
  rule_cve_fusion_builder = 10008,
  rule_cve_kirki_forgot_password = 10009,
  rule_cve_gf_multi_uploader = 10010,
  rule_cve_wp2shell = 10011,
  rule_cve_woocommerce_payments = 10012,
  rule_cve_gravity_smtp = 10013,
  rule_cve_sppagebuilder_upload = 10014,
  -- 10015 is intentionally skipped: it was the (never-released, then removed)
  -- vBulletin runMaths CVE-2026-61511 block rule — see WAF_CVE.md "Removed".
  rule_cve_elementor_pro_form_upload = 10016,
  rule_cve_php_multipart_oom = 10021,
  rule_cve_php_multipart_no_length = 10022,
  rule_cve_php2shell_tool = 10023,
  rule_cve_php_upload_progress = 10024,
  rule_cve_pixelyoursite_xss = 10025,
  rule_cve_pixelyoursite_session_xss = 10026,
  rule_cve_magento_polyshell = 10027,
  rule_cve_magento_polyshell_unseen = 10028,
  rule_cve_fabrik_listfilter_eval = 10029,
  rule_cve_drupal_render_callback = 10030,
  rule_cve_php_fpm_smuggle = 10031,
  rule_cve_php_oversized_auth = 10032,
  rule_cve_php_multipart_desync = 10033,
  rule_cve_wp_rocket_beacon = 10034,
  rule_cve_sneeit_callback = 10036,
  rule_cve_joomla_api_public = 10037,
  rule_cve_magento_cosmicsting = 10038,
  rule_cve_magento_sessionreaper = 10039,
  rule_cve_magento_sessionreaper_elsewhere = 10040,
  rule_cve_magento_sessionreaper_held = 10041,
  rule_cve_wp2shell_oversize = 10042,
  rule_cve_vbulletin_runmaths = 10043,
  rule_cve_tatsu_font_upload = 10044,
  rule_cve_yootheme_customizer = 10045,
  rule_cve_wp_pagename_traversal = 10017,
  rule_cve_translatepress_reset_preview = 10018,
  rule_cve_translatepress_reset_preview_authed = 10020,
  rule_cve_translatepress_id_lookup = 10019,
}

-- Per-tag override for cmd_payload sub-rules. Falls back to the parent ID
-- (rule_cmd_payload = 311) when the tag isn't in the override set.
local function rule_id_for_cmd_payload(tag)
  if     tag == "PAY_SEMI_CMD"  then return RULE_IDS.rule_cmd_payload_semi_cmd
  elseif tag == "PAY_PIPE_WGET" then return RULE_IDS.rule_cmd_payload_pipe_wget
  elseif tag == "PAY_PIPE_CURL" then return RULE_IDS.rule_cmd_payload_pipe_curl
  elseif tag == "PAY_PIPE_BASH" then return RULE_IDS.rule_cmd_payload_pipe_bash
  elseif tag == "PAY_PIPE_SH"   then return RULE_IDS.rule_cmd_payload_pipe_sh
  elseif tag == "PAY_BACKTICK"  then return RULE_IDS.rule_cmd_payload_backtick
  end
  return RULE_IDS.rule_cmd_payload
end

-- ─────────────────────────────────────────────────────────────────────────────
-- MODE HELPERS
-- ─────────────────────────────────────────────────────────────────────────────

-- Validate / normalize a rule mode.
-- Also supports legacy booleans:
--   true  -> default_mode
--   false -> disabled
local function rule_mode(v, default_mode)
  if v == "disabled" or v == "logonly" or v == "challenge"
     or v == "challenge_v2" or v == "challenge_click" or v == "block" then
    return v
  end
  if v == true then
    return default_mode or "challenge"
  end
  return "disabled"
end

-- log_evidence: one edge error-log line (WARN) carrying the value a rule
-- matched, for a rule whose cfm.waf.log record alone cannot tell an attack
-- from a legitimate client (the request body is logged nowhere). Read it with
-- the node MCP's edge_error_tail (grep "[cfm_waf] evidence"). host and value
-- are client data: cut to EVIDENCE_MAX bytes, every byte outside printable
-- ASCII, a quote or a backslash replaced, and quoted, so a line can neither
-- be split nor carry a terminal escape or a fake key=. One line per rule and
-- IP per EVIDENCE_EVERY seconds per worker (a client can repeat the request
-- at will; keyed per rule, so one rule's line never hides another's). Call it
-- only for a hit record() will keep (not for a rule excluded on this host).
local EVIDENCE_MAX, EVIDENCE_EVERY, EVIDENCE_IPS = 200, 60, 1000
local evidence_last, evidence_n = {}, 0
local function evidence_text(v)
  v = tostring(v or ""):sub(1, EVIDENCE_MAX)
  return (v:gsub('[^\32-\126]', "?"):gsub('["\\]', "?"))
end
local function log_evidence(rule_id, host, ip, value)
  if type(value) ~= "string" or not (ngx and ngx.log and ngx.WARN) then return end
  local now = ngx.now and ngx.now() or 0
  local key = tostring(rule_id) .. "|" .. tostring(ip)
  local last = evidence_last[key]
  if last and now - last < EVIDENCE_EVERY then return end
  if not last then
    evidence_n = evidence_n + 1
    if evidence_n > EVIDENCE_IPS then evidence_last, evidence_n = {}, 1 end
  end
  evidence_last[key] = now
  ngx.log(ngx.WARN, "[cfm_waf] evidence rule=", tostring(rule_id), ' host="', evidence_text(host),
    '" ip=', evidence_text(ip), ' value="', evidence_text(value), '"')
end
_M._evidence_text = evidence_text  -- tests
function _M._evidence_reset() evidence_last, evidence_n = {}, 0 end  -- tests

local function mode_ttl_action(mode, ttl)
  return ttl, mode
end

-- Severity ordering for highest-severity-wins WAF aggregation.
-- _M.check() records every rule hit and returns the strongest action,
-- so a low-severity logonly never suppresses a later block/challenge.
-- "disabled" stays at 0 so disabled rules never overwrite real findings.
-- challenge_v2 sits between challenge and block: it serves the same page as
-- challenge but arms verify-time scrutiny, so it must win over plain
-- challenge — and only a block may short-circuit evaluation (SEV_BLOCK).
-- challenge_click is challenge_v2 whose solve must also click the page's button.
local ACTION_SEVERITY = {
  disabled     = 0,
  logonly      = 1,
  challenge    = 2,
  challenge_v2 = 3,
  challenge_click = 4,
  block        = 5,
}
local SEV_BLOCK = ACTION_SEVERITY.block
-- The actions that send a client to the challenge page.
local CHALLENGES = { challenge = true, challenge_v2 = true, challenge_click = true }
_M.CHALLENGES = CHALLENGES

-- Held rules that the body burn-in's second pass (cfm.lua) enforces, and that run in front of
-- every other rule there, so that no block it does not enforce ends the check before them.
local BURNIN_FIRST = { [10028] = true, [10031] = true, [10033] = true, [10034] = true, [10040] = true,
  [10041] = true, [10042] = true, [10043] = true, [10044] = true }

-- The mode of rule `id` for a hit, `mode` being the rule's here. As shipped, the tag's own
-- (`modes` in configs/cfm-waf.rules), looked up whole, then without what stands behind a
-- `:`, then without what stands behind a `+`. Where the operator set another mode for the
-- rule: a tag that does not ship above the rule's mode is a cap, so it stays at or under its
-- own; one that ships above it takes the operator's. `tag` is what the detector said
-- (st[id]); without it, or where the caller's reason says more, the reason's parts are tried,
-- from the family on, as far as a header's name (328 and 308 end in one): that is the client's.
local function mode_of(by, tag)
  return by[tag] or by[tag:match("^[^:]*")] or by[tag:match("^[^:+]*")]
end
local function tag_mode(id, tag, mode, reason)
  local r = MODES[id]
  local by = r and r.modes
  if not by then return mode end
  local own = type(tag) == "string" and mode_of(by, tag) or nil
  if not own and reason then reason = reason:match("^(.-HDR):") or reason end
  while not own and reason do
    reason = reason:match("^[^:]*:(.+)$")
    own = reason and mode_of(by, reason)
  end
  if not own or mode == r.mode then return own or mode end
  if ACTION_SEVERITY[own] <= ACTION_SEVERITY[r.mode] and ACTION_SEVERITY[own] < (ACTION_SEVERITY[mode] or 0) then
    return own
  end
  return mode
end
_M._tag_mode = tag_mode -- for tests

local function cmd_payload_mode(tag)
  local override = nil

  if tag == "PAY_SEMI_CMD" then
    override = CFG.rule_cmd_payload_semi_cmd
  elseif tag == "PAY_PIPE_WGET" then
    override = CFG.rule_cmd_payload_pipe_wget
  elseif tag == "PAY_PIPE_CURL" then
    override = CFG.rule_cmd_payload_pipe_curl
  elseif tag == "PAY_PIPE_BASH" then
    override = CFG.rule_cmd_payload_pipe_bash
  elseif tag == "PAY_PIPE_SH" then
    override = CFG.rule_cmd_payload_pipe_sh
  elseif tag == "PAY_BACKTICK" then
    override = CFG.rule_cmd_payload_backtick
  end

  if override == nil then
    return rule_mode(CFG.rule_cmd_payload, "logonly")
  end
  return rule_mode(override, rule_mode(CFG.rule_cmd_payload, "logonly"))
end

function _M.enabled()
  return CFG.enabled == true
end

-- ─────────────────────────────────────────────────────────────────────────────
-- THE NATIVE ENGINE'S HITS ($cfm_waf_hits, cfm-edge NATIVE-WAF.md)
-- ─────────────────────────────────────────────────────────────────────────────
-- cfm-edge's ngx_cfm writes one line per request whose body it read whole:
--   v=1 set=<12 hex> done=1 [nr=<id>,…] <id>:<tag>;t=<target>[;k=<name>];o=<n>;past=<0|1> …
-- nr= (engine 2) names the rules whose input the engine did not have on this
-- request (cfm_body off, its budget spent): not reported, the Lua twin
-- decides those, and only those. past=1 is a match past the window the Lua
-- reads: another answer than the rule's own, so it is counted and never taken
-- for a hit of the rule (its ban would be armed by bytes its twin never saw).
-- Rule 426 is the exception: made to read files whole, it takes both.
-- No line (an older cfm-edge, no cfm_waf_rules drop-in, a body not read or
-- cut short) is "not reported", never clean. A hit counts only for a rule
-- this worker's own set loaded (cfm_waf_loaded_v1 with the line's set=). Of a POST put
-- back after a challenge the variable describes nothing (ngx.req.set_body_data goes past
-- nginx's body filter): its line is native_replay's.
--
-- Shadow is measured, not only its disagreements: every comparison counts
-- (agree / differ, and each reason the engine could not answer), and each
-- worker writes one [cfm_waf] kind=waf_parity_summary line per rule per
-- PARITY_WINDOW seconds in which it compared or skipped anything. Zero
-- disagreement lines with zero `compared` is no evidence (NATIVE-WAF.md).

local native = { tried = false, loaded = nil, version = nil }

local function native_ffi()
  if native.tried then return native.loaded end
  native.tried = true
  local ok_ffi, ffi = pcall(require, "ffi")
  if not ok_ffi then return nil end
  -- pcall: a second cdef of the same type in this VM throws
  pcall(ffi.cdef, [[
    int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);
    int cfm_waf_v1(void);
  ]])
  -- an older cfm-edge has no such symbol: indexing ffi.C throws
  local ok_sym, fn = pcall(function() return ffi.C.cfm_waf_loaded_v1 end)
  if ok_sym and fn then native.loaded = fn end
  local ok_v, v = pcall(function() return ffi.C.cfm_waf_v1 end)
  if ok_v and v then native.version = v end
  return native.loaded
end

-- The line parsed: { set = "…", hits = { [id] = { tag =, t =, k = <a part's or
-- a header's name, escaped by the module, or nil>, o = <offset> } }, past = {the
-- same, for past=1}, nr = { [id] = true } }, or nil, why. Strict: a token
-- after `done=1` that is not the module's grammar makes the whole line
-- "malformed" (a newer format this reader does not know is not reported,
-- never a miss). So does an id twice on the same side of the window, an nr=
-- that is not the first token or repeats an id, and an id both in nr= and a
-- hit (a past=1 one may stand next to nr=: the window's part was not read, a
-- match past it was). Exposed for the tests.
local function native_parse(line)
  if type(line) ~= "string" or line == "" then return nil, "no_line" end
  local set, rest = line:match("^v=1 set=(%x%x%x%x%x%x%x%x%x%x%x%x) done=1(.*)$")
  if not set then return nil, "not_done" end
  local hits, past, nr = {}, {}, {}
  local first = true
  for tok in rest:gmatch("%S+") do
    local list = first and tok:match("^nr=(%d[%d,]*)$")
    first = false
    if list then
      -- every item a number: no empty one (",,", a trailing ",")
      for item in (list .. ","):gmatch("([^,]*),") do
        local n = tonumber(item)
        if not n or nr[n] then return nil, "malformed" end
        nr[n] = true
      end
    else
      local id, tag, t, kv = tok:match("^(%d+):([%u%d_]+);t=([%l%d_]+);(.*)$")
      if not id or not kv:match("o=%d+;past=[01]$") then return nil, "malformed" end
      local n = tonumber(id)
      local side = kv:sub(-1) == "1" and past or hits
      if side[n] or (side == hits and nr[n]) then return nil, "malformed" end
      side[n] = { tag = tag, t = t, k = kv:match("^k=([^;]*);"), o = tonumber(kv:match("o=(%d+);past=[01]$")) }
    end
  end
  return { set = set, hits = hits, past = past, nr = nr }
end
_M.native_parse = native_parse

-- The last line and what native_parse said of it. Every rule of a request reads
-- the same line, and a clean request's is the same from one to the next: parsed
-- for each rule, 15 rules cost a login about 0.02 ms more (2026-12-25), and each
-- new rule would add to it. Nobody may write to the table it answers.
local parsed = { line = nil, p = nil, why = nil }
local function native_line(line)
  if line == nil or line ~= parsed.line then
    parsed.p, parsed.why = native_parse(line)
    parsed.line = line
  end
  return parsed.p, parsed.why
end
-- a function of its own: no closure per rule and request
local function native_read() return ngx.var.cfm_waf_hits end

-- What the engine says of rule `id`, of a line already read (`p`, or nil and `why`):
-- "hit", tag | "miss", nil | nil, why (the Lua twin decides); a third value, the tag
-- of a match past the window (past=1), which is neither, and a fourth, that match
-- whole.
local function native_answer(id, p, why, loaded)
  if not p then return nil, why end
  loaded = loaded or native_ffi()
  if not loaded then return nil, "no_ffi" end
  if loaded(p.set, #p.set, id) ~= 1 then return nil, "not_loaded" end
  local h, f = p.hits[id], p.past[id]
  local far = f and f.tag
  if p.nr[id] then return nil, "nr", far, f end
  if h then return "hit", h.tag, far, f end
  return "miss", nil, far, f
end

-- A POST that cfm.lua kept while its visitor solved a challenge, and puts back
-- (ngx.req.set_body_data): it never passed nginx's body filter, so $cfm_waf_hits and
-- $cfm_body_facts say nothing of it, or speak of the body of the GET that carried it. The
-- engine reads it here in one call (cfm-edge engine 16, cfm_waf_body_v1). cfm.lua calls this once the request has the
-- POST's method and Content-Type, with all of its body, and before check(). Returns its
-- $cfm_body_facts line; its $cfm_waf_hits line is native_now's. nil: not reported (an older
-- cfm-edge, cfm_body off, a call that failed), and for the hits the Lua twins decide.
local replay = { tried = false }
function _M.native_replay(body)
  if not (ngx and ngx.ctx) then return nil end
  ngx.ctx.cfm_waf_replay = nil
  if not replay.tried then
    replay.tried = true
    local ok_f, ffi = pcall(require, "ffi")
    local ok_b, base = pcall(require, "resty.core.base")
    if ok_f and ok_b and type(base) == "table" and base.get_request then
      native_req.cdef(ffi) -- cfm_waf_str_t
      pcall(ffi.cdef, [[
        typedef struct { uint32_t size; cfm_waf_str_t hits, facts; } cfm_waf_lines_t;
        int cfm_waf_body_v1(void *r, const unsigned char *body, size_t len, cfm_waf_lines_t *out);
      ]])
      local ok, fn = pcall(function() return ffi.C.cfm_waf_body_v1 end)
      if ok and fn then
        replay.ffi, replay.fn, replay.request = ffi, fn, base.get_request
        replay.out = ffi.new("cfm_waf_lines_t")
        replay.out.size = ffi.sizeof(replay.out)
      end
    end
  end
  if not replay.fn or type(body) ~= "string" then return nil end
  local out, str = replay.out, replay.ffi.string
  local ok, rc = pcall(replay.fn, replay.request(), body, #body, out)
  if not ok or rc ~= 0 then return nil end
  if out.hits.data ~= nil then ngx.ctx.cfm_waf_replay = str(out.hits.data, out.hits.len) end
  if out.facts.data ~= nil then return str(out.facts.data, out.facts.len) end
  return nil
end
_M._replay = replay -- for tests

-- This request's line, parsed, or nil, why. `line` is a seam for tests.
local function native_now(line)
  if ngx and ngx.ctx and ngx.ctx.cfm_resumed_post then
    if ngx.ctx.cfm_waf_replay == nil then return nil, "resumed" end
    return native_line(ngx.ctx.cfm_waf_replay)
  end
  if line == nil and ngx and ngx.var then
    local ok, v = pcall(native_read)
    line = ok and v or nil
  end
  return native_line(line)
end

-- The same for one rule, read afresh; for tests, like `line` and `loaded`.
local function native_verdict(id, line, loaded)
  local p, why = native_now(line)
  return native_answer(id, p, why, loaded)
end
_M.native_verdict = native_verdict

-- For 614: whether a hit of rule `id` does anything on this node: its mode, or that of one of
-- its tags, is a challenge or a block, and the engine is the one to ask.
local function native_acts(id)
  local r = MODES[id]
  local mode = r and CFG[r.name]
  if not r or mode == "disabled" or type(CFG.native_source) ~= "table" or CFG.native_source[id] ~= "native" then
    return false
  end
  if mode == "block" or CHALLENGES[mode] then return true end
  for _, m in pairs(mode == r.mode and r.modes or native_req.NONE) do
    if m ~= "logonly" then return true end
  end
  return false
end
-- The rules on a body that look at a plugin's or a theme's installer too
-- (is_known_legit_php_upload_endpoint); the others stand down there.
local ON_INSTALLER = { [405] = true, [412] = true, [416] = true, [437] = true, [438] = true }
-- Of the rules the engine names in a hit of 614 (`h.ids`; more than those where `h.n` says so,
-- and then every one it did not report): those, for the log, if one of them acts on this
-- request, else nil. `skip`: the vhost's excluded rules, and whether its owner switched the WAF
-- off, where only the rules that stay on count.
local function native_unanswered(h, skip, installer, asset)
  local ids, yes = {}, false
  for id in (h.ids or ""):gmatch("%d+") do ids[#ids + 1] = tonumber(id) end
  if #ids < (h.n or 0) then
    ids = {}
    for id in pairs(h.nr) do ids[#ids + 1] = id end
    table.sort(ids)
  end
  for _, id in ipairs(ids) do
    yes = yes or native_acts(id) and not skip[1][id]
      and (not skip[2] or _M.WAF_TENANT_KEPT_REASONS[MODES[id].family] == true)
      and (not installer or ON_INSTALLER[id] == true) and (id ~= 414 or asset == true)
  end
  return yes and table.concat(ids, ",", 1, math.min(#ids, 16)) or nil
end

-- For a log line: client bytes (host, uri) escaped as \xNN outside printable
-- ASCII, the backslash included, so no line can be forged or split.
local function native_clean(v, max)
  v = tostring(v or "-")
  if #v > max then v = v:sub(1, max) end
  return (v:gsub("[%z\1-\32\92\127-\255]", function(c) return string.format("\\x%02X", c:byte()) end))
end

-- What the engine had no answer to, and not for what the request was (that is rule 614):
-- counted by the hour for edge_health's waf-native-rules (native_state), and one line a
-- minute, per node and kind:
--   body     a POST's body of which it says nothing: no line, or one this file cannot read
--   rules    rules it did not report: `cfm_body off`, or given up after three faults
--   request  the call for a request's rules failed, or knew no answer
--   gave_up  this worker does not make that call any more (MAX_ERRORS)
-- Today the rule's Lua twin decides there; where it is gone, nobody does.
local SILENT = { "body", "rules", "request", "gave_up" }
local function silent_key(what, hour) return "wafsilent|" .. what .. "|" .. hour end
local function native_silent(what, why, host, uri)
  local d = ngx and ngx.shared and ngx.shared.cfm_metrics
  if not d then return end
  shd.incr(d, silent_key(what, math.floor(ngx.now() / 3600)), 1, 7200)
  if d:add("wafsilent_log|" .. what, 1, 60) then
    ngx.log(ngx.WARN, "[cfm_waf] kind=waf_no_answer what=", what, " why=", native_clean(why, 200),
      " host=", native_clean(host, 128), " uri=", native_clean(uri, 256),
      " request_id=", native_clean(ngx.var and ngx.var.request_id, 64))
  end
end
-- Of a rule the engine did not report (`nr`), those that a hit of 614 does not name.
local function native_silent_rules(nr, hit, host, uri)
  if next(nr) == nil then return end
  local named, n, left = {}, 0, {}
  for id in ((hit and hit.ids) or ""):gmatch("%d+") do named[tonumber(id)], n = true, n + 1 end
  if hit and (hit.n or 0) > n then return end -- more than it names: it is the request
  for id in pairs(nr) do if not named[id] then left[#left + 1] = id end end
  if #left == 0 then return end
  table.sort(left)
  native_silent("rules", "nr=" .. table.concat(left, ","), host, uri)
end

-- kind=waf_parity: one line per disagreement in shadow, at most PARITY_MAX a
-- minute per rule per worker (a flood of one mismatch must not flood the log,
-- nor hide another rule's). `why(body, headers)`, for a rule that has one, says
-- how the Lua read this request (why=, last on the line): run only for a line
-- that is written, and a fault in it costs the token, never the request.
local PARITY_MAX = 30
local PARITY_WINDOW = 300
local parity = { minute = -1, n = {} }
local function native_parity(id, lua_tag, native_tag, host, uri, why, body, headers, src)
  local m = math.floor((ngx and ngx.now and ngx.now() or 0) / 60)
  if m ~= parity.minute then parity.minute, parity.n = m, {} end
  parity.n[id] = (parity.n[id] or 0) + 1
  if parity.n[id] > PARITY_MAX then return end
  if ngx and ngx.log then
    local rid = ngx.var and ngx.var.request_id
    local tail = ""
    if why then
      local ok, w = pcall(why, body, headers)
      tail = " why=" .. native_clean(ok and w or "error", 200)
    end
    ngx.log(ngx.WARN, "[cfm_waf] kind=waf_parity rule=", id, " lua=", native_clean(lua_tag, 200),
      " native=", native_clean(native_tag, 200), " host=", native_clean(host, 128),
      " uri=", native_clean(uri, 256), " request_id=", native_clean(rid, 64),
      src == "native" and " src=native" or "", tail)
  end
end

-- The rules on a request and the start of its body: one call and one comparison for all.
native_req.init(CFG, det, util, native_parity, native_clean, native_silent)

-- Per worker, per rule: what shadow compared in the current window.
local summary = { window = -1, by_id = {} }
-- agree + differ = compared; both_hit + lua_only + native_only are its
-- requests with a hit on either side (two misses agree too, and say nothing of
-- a hit). nr: the engine did not have the rule's input. past: matches past the
-- window, never compared. lua_skipped: at "native", the requests the engine called
-- clean and the Lua was not run for; there `compared` holds the rest, every hit
-- and the sample. Of NATIVE_ALONE nothing is compared: native_only is their matches in the
-- window, past those behind it. A new key goes last (readers grep the line).
local SUMMARY_KEYS = { "compared", "agree", "differ", "no_line", "not_done", "not_loaded",
                       "no_ffi", "resumed", "malformed", "nr", "both_hit", "lua_only",
                       "native_only", "past", "lua_skipped" }
local function native_flush(w)
  for id, c in pairs(summary.by_id) do
    local parts = {}
    for _, k in ipairs(SUMMARY_KEYS) do parts[#parts + 1] = k .. "=" .. (c[k] or 0) end
    if ngx and ngx.log then
      ngx.log(ngx.WARN, "[cfm_waf] kind=waf_parity_summary v=1 rule=", id, " window=", PARITY_WINDOW,
        " start=", summary.window * PARITY_WINDOW, " ", table.concat(parts, " "))
    end
  end
  summary.window, summary.by_id = w, {}
end
local function native_count(id, key)
  local c = summary.by_id[id]
  if not c then c = {}; summary.by_id[id] = c end
  c[key] = (c[key] or 0) + 1
end
_M._native_summary = summary

-- What native_decide read last, and for whom: the check() with this table of
-- headers. check() clears it when it starts, and another one that runs in between
-- has a table of its own, so an answer never reaches a request it is not of.
-- Read for each rule ($cfm_waf_hits, ngx.ctx, the clock), 18 rules cost a login
-- 0.01 to 0.02 ms more (2026-12-25).
local current = { headers = nil, p = nil, why = nil }
local function native_request(headers)
  if headers == nil or headers ~= current.headers then
    local w = math.floor((ngx and ngx.now and ngx.now() or 0) / PARITY_WINDOW)
    if w ~= summary.window then native_flush(w) end
    current.p, current.why = native_now()
    current.headers = headers
  end
  return current.p, current.why
end

-- At "native" the engine is asked first, and its clean answer is the rule's: true =
-- the caller does not run the Lua twin, which is where the time goes. False is
-- everything else, and the caller goes on as in shadow (the twin, then
-- native_decide): the rule is not at "native", its answer is not used (`skipped`),
-- the engine cannot answer, it has a hit (inside the window or past it), or this
-- is the one in NATIVE_SAMPLE that is compared all the same. So a hit of the
-- engine always meets the Lua's, and a miss of its own shows in the sample.
-- `id2`, `skipped2`: a second rule of the same detector, clean only together.
local NATIVE_SAMPLE = 64
local native_tick = {}
-- A rule that only the engine has (NATIVE_ALONE): its hit in the window and past it, or nil.
-- Without the engine there is no such rule.
local function native_alone(id, headers, skipped)
  local src = CFG.native_source
  if type(src) ~= "table" or src[id] == "lua" or skipped then return nil end
  local p, unread = native_request(headers)
  local v, tag, far, past = native_answer(id, p, unread)
  if v == nil then native_count(id, tag) elseif v == "hit" then native_count(id, "native_only") end
  if far then native_count(id, "past") end
  return v == "hit" and p.hits[id] or nil, far and past or nil
end
local function native_says_clean(id, headers, skipped, id2, skipped2)
  local src = CFG.native_source
  if type(src) ~= "table" or src[id] ~= "native" or skipped then return false end
  if id2 and (src[id2] ~= "native" or skipped2) then return false end
  local p, unread = native_request(headers)
  local v, _, far = native_answer(id, p, unread)
  if v ~= "miss" or far then return false end
  if id2 then
    v, _, far = native_answer(id2, p, unread)
    if v ~= "miss" or far then return false end
  end
  -- starts at the rule's own number: the samples of several rules do not all fall
  -- on one request
  local n = (native_tick[id] or id) + 1
  native_tick[id] = n
  if n % NATIVE_SAMPLE == 0 then return false end
  native_count(id, "lua_skipped")
  if id2 then native_count(id2, "lua_skipped") end
  return true
end

-- The rule's tag as the source switch says. `lua_tag` is the Lua twin's
-- answer (nil = no hit); `to_tag(kind, headers)` turns the engine's tag into the
-- same shape (a module-level function: no closure per request). `skipped`:
-- the vhost excludes this rule or runs critical_only, so its answer is not
-- used and nothing is compared. `why`, `body`: native_parity's. Returns the tag
-- that decides, and the engine's match past the window or nil: only a rule made
-- for it (426) may read that one.
local function native_decide(id, lua_tag, to_tag, headers, host, uri, skipped, why, body)
  local src = type(CFG.native_source) == "table" and CFG.native_source[id] or "lua"
  if src ~= "shadow" and src ~= "native" then return lua_tag end
  if skipped then return lua_tag end
  local p, unread = native_request(headers)
  local v, tag, far, past = native_answer(id, p, unread)
  if far then native_count(id, "past") end
  if v == nil then
    native_count(id, tag)
    return lua_tag, past
  end
  local ntag = (v == "hit") and to_tag(tag, headers) or nil
  native_count(id, "compared")
  native_count(id, ntag == lua_tag and "agree" or "differ")
  if ntag or lua_tag then
    native_count(id, (ntag and lua_tag) and "both_hit" or (lua_tag and "lua_only" or "native_only"))
  end
  if ntag ~= lua_tag then native_parity(id, lua_tag, ntag, host, uri, why, body, headers, src) end
  if src == "native" then return ntag, past end
  return lua_tag, past
end
_M.native_decide = native_decide
_M._native_sample, _M._native_tick = NATIVE_SAMPLE, native_tick -- for tests

-- Rule 416's engine tag (the kind) plus the Lua's Content-Type class.
local function native_tag_416(kind, headers)
  return kind .. "_" .. det.php_file_body_class(headers)
end
-- Rule 402's engine tag is the Lua's own, and so are those of 404, 412, 417 (its
-- caller adds DEEP_), 426, 431, 434 and 436 to 439. For 401 and 414 the caller
-- compares the kind of name (det.upload_filename_kind, det.upload_archive_kind).
local function native_tag_same(tag) return tag end
-- Rule 415's, where the Lua blocks on a short tag that only chance put there: the
-- engine has a tag of its own for one. Where the Lua blocks on code, that tag is
-- a disagreement: the engine missed the code. The other way round is an agreement
-- and proves nothing about the chance test: the Lua stops at the first file, and
-- the engine's code may be a later one's.
local function native_tag_415(tag)
  return tag == "UPLOAD_PHP_TAG_CHANCE" and "UPLOAD_PHP_TAG_DEEP" or tag
end
-- Rules 403 and 405: the engine says OBFUSCATED_<4 hex digits>, a bit for each
-- signal; the Lua names them and adds their points (score_obfuscation_blob, whose
-- order this is). Bit 0 first. A tag it cannot read stays as it is: a disagreement.
local OBF_SIGNALS = {
  { "LONG_B64", 2 }, { "B64_600", 1 }, { "BASE64_DECODE", 2 }, { "GZ", 2 }, { "ROT13", 1 },
  { "HEX2BIN", 2 }, { "PREG_EVAL", 3 }, { "CHR_STORM", 2 }, { "ATOB", 2 }, { "NEW_FUNCTION", 3 },
  { "FROMCHARCODE", 2 }, { "TEXTDECODER", 1 }, { "UINT8ARRAY", 1 }, { "XOR_LOOP", 3 }, { "EVAL", 3 },
  { "HEX_STORM", 2 },
}
local function native_tag_obf(tag)
  local bits = tonumber(tag:match("^OBFUSCATED_(%x%x%x%x)$") or "", 16)
  if not bits then return tag end
  local names, score = {}, 0
  for _, s in ipairs(OBF_SIGNALS) do
    if bits % 2 == 1 then names[#names + 1], score = s[1], score + s[2] end
    bits = math.floor(bits / 2)
  end
  return "OBFUSCATED:" .. table.concat(names, "+") .. ":score=" .. score
end

-- What this worker runs, for edge_health's waf-native-rules (the edge's
-- /__ssl_debug?waf_set=<12 hex>&waf_ids=<id>,…, loopback only): the engine's
-- version and which of `ids` this worker's own set loaded, when that set is
-- `set` (the rules file's sha256, first 12 hex). The worker is asked, not the
-- log: a log line says what a load printed, not what serves now. nil without
-- a well-formed question, so the DNAT health probe's answer is unchanged.
function _M.native_state(set, ids)
  if type(set) ~= "string" or not set:match("^%x%x%x%x%x%x%x%x%x%x%x%x$") then return nil end
  if type(ids) ~= "string" or #ids > 4096 or not ids:match("^[%d,]+$") then return nil end
  local loaded = native_ffi()
  if not loaded or not native.version then return "waf=none" end
  local have = {}
  for id in ids:gmatch("%d+") do
    -- 2 (cfm-edge's engine 16): it has the rule, whose mode is disabled
    if #id <= 9 and loaded(set, #set, tonumber(id)) ~= 0 then have[#have + 1] = id end
  end
  -- of this hour and the last one
  local d, silent = ngx.shared and ngx.shared.cfm_metrics, ""
  if d then
    local now, l = math.floor(ngx.now() / 3600), {}
    for _, what in ipairs(SILENT) do
      local n = (d:get(silent_key(what, now)) or 0) + (d:get(silent_key(what, now - 1)) or 0)
      if n > 0 then l[#l + 1] = what .. ":" .. n end
    end
    silent = "\nwaf_silent=" .. (l[1] and table.concat(l, ",") or "-")
  end
  return "waf=ok\nwaf_engine=" .. tonumber(native.version()) .. "\nwaf_loaded=" .. table.concat(have, ",") .. silent
end

-- tests only: stand in for the FFI (`fn(set, len, id)` -> 1 / 0, or nil;
-- `version()` -> the engine's number)
function _M._native_set_loaded(fn, version)
  native.tried, native.loaded, native.version = true, fn, version
end

-- ─────────────────────────────────────────────────────────────────────────────
-- MAIN CHECK
-- ─────────────────────────────────────────────────────────────────────────────

-- Of NATIVE_ALONE, by a hit's kind: the rules that look for the same, and read the start of a
-- body
local OWNERS = { SQL = { 301, 309, 319, 334 }, LOOKUP = { 328 }, READ = { 305, 307, 701 } }
for _, kind in ipairs({ "SHELL", "PERSIST", "FETCH", "MINER" }) do OWNERS[kind] = { 322, 323, 324, 325, 327 } end
local IN_B64 = { 304, 338 }
local ALONE_FAMILY = { [427] = "WAF_PADDED:", [428] = "WAF_PADDED:" }
local function owner_hit(st, rid, kind)
  for _, id in ipairs(ALONE_FAMILY[rid] and OWNERS[kind] or IN_B64) do
    if type(st[id]) == "string" then return true end -- 0: it did not run
  end
  return false
end
local function check_impl(ctx, st)
  if not CFG.enabled then
    return false, nil, nil, nil
  end

  ctx = ctx or {}

  -- Self-origin bypass (defense-in-depth). cfm.lua's "Step 0a" already
  -- short-circuits self-origin requests before they reach the WAF
  -- (cfm.lua:1106), but any caller that invokes waf.check() directly —
  -- a future code path, a test harness, an admin tool — would otherwise
  -- still run every rule against cron / cpanel / monitoring traffic.
  -- ctx.self_origin is computed once by cfm.lua via is_self_origin(ip)
  -- (loopback + link-local + the self-IP set written by Go at
  -- /var/lib/cfm/lua/cfm_self_ips.lua); we just honour it here.
  if ctx.self_origin then
    return false, nil, nil, nil
  end

  local uri     = ctx.uri     or ""
  local args    = ctx.args    or ""
  local method  = ctx.method  or "GET"
  local ip      = ctx.ip      or ""
  local shdict  = ctx.shdict
  local headers = ctx.headers or {}
  current.headers = nil
  local body    = ctx.body    or ""
  local cookie  = ctx.cookie  or ""
  -- The RAW $request_uri (undecoded, dot segments intact) — only rule 103
  -- reads it. nil when the caller does not pass it (the panel gate).
  local raw_uri = ctx.raw_uri
  -- skip_rule_ids: optional set { [rule_id] = true } of IDs to suppress.
  -- Populated by cfm.lua from the per-vhost waf-excludes snapshot when the
  -- operator has marked specific rules as excluded for this host (e.g. to
  -- whitelist a noisy scraper while keeping the rest of the WAF active).
  -- Detectors still execute (their cost is dominated by helpers shared with
  -- other rules), but record() drops the hit so it never logs, never
  -- counts, and never affects severity.
  local skip_rule_ids = ctx.skip_rule_ids
  -- critical_only: the site's owner switched its WAF off (a keep_critical
  -- whole-WAF exclude, cfm_waf_excl.skip_for). Everything still runs, and
  -- record() keeps only the hits of WAF_TENANT_KEPT_REASONS.
  local critical_only = ctx.critical_only == true
  -- The counting rules (wp-login probe, XML-RPC POST burst, auth burst) keep
  -- their counters per client, not per site: counted here, a client of this
  -- site would be blocked on a neighbouring one for requests whose hits this
  -- site drops. None is of a kept family, so they do not count at all (no
  -- shdict, as in the body burn-in pass).
  if critical_only then shdict = nil end

  -- cfm-edge's engine on the request and what we hold of its body: compared with the
  -- twins' answers (st[<rule id>], st.twin_hit) once this check is over. Not in the
  -- body burn-in's second pass, which asks the same of the same request again.
  -- spare[<rule id>]: the engine found nothing, and at "native" that answer is enough, so
  -- the rule's twin does not run (cfm_waf_native_request.lua). In shadow it is empty.
  -- said[<rule id>]: what the engine found, as the twin would say it, and that is the rule's
  -- answer (nil: the twin's is asked; false, of rules with one twin: another of them hit).
  local spare, said = native_req.NONE, native_req.NONE
  if not ctx.burnin_pass then st.native, spare, said = native_req.ask(ctx) end

  -- One-shot gating bools so body/upload rules don't each lower(method) again.
  -- body_inspect_ok is the existing "POST + non-empty body" gate, hoisted.
  local m_lower         = lower(method)
  local body_inspect_ok = (m_lower == "post" and body ~= "")
  -- Authenticated WP plugin/theme installer (and Code Snippets REST) carry
  -- PHP-bearing uploads by design — a plugin/theme archive *is* PHP, often
  -- obfuscated. Reused below to exempt the upload-malware / webshell-content
  -- scanners (401/402/403 and 431, 434, 436 and 439 of the backdoor family) so they don't
  -- flag the PHP that is the upload's whole point. Declared up here (before
  -- any `goto done`) so those jumps don't cross its scope. (437/438 keep
  -- their own broader /wp-admin/ carve-out, with 438's pre-auth admin-ajax/
  -- admin-post logonly exception — see rule 59 / audit F11.)
  local legit_archive_upload = is_known_legit_php_upload_endpoint(uri, args)
  -- Rule 414 (php-inside-zip) fires ONLY on media-asset upload endpoints (see
  -- is_php_hostile_asset_upload) — a positive allowlist, so legit plugin / theme
  -- / extension / backup `.zip` uploads (which contain PHP by design) are never
  -- matched. Computed once here alongside the other upload gates.
  local php_hostile_asset_upload = is_php_hostile_asset_upload(uri, args)

  -- Pre-computed normalized scan strings, lazily initialised on first use.
  -- scan_str(uri,args) is shared by traversal/rce/xss/sqli (4 rules).
  -- norm_args_body is shared by php_wrappers/ssrf/js_proto (3 rules).
  -- Without this, each rule independently calls normalize()+url_decode twice.
  local _scan_ua, _scan_ua_nodata, _norm_ab, _norm_args, _norm_args_wide, _body_lc, _norm_body
  -- Comment-stripped SQLi scan pair (sc, scw), memoized PER SURFACE so the
  -- three SQLi rules share one strip_sql_comments + '+'-collapse pass instead
  -- of recomputing it each (uri+args and args+body surfaces) — audit F30b.
  local _sqli_ua_sc, _sqli_ua_scw, _sqli_ab_sc, _sqli_ab_scw

  local function get_scan_ua()
    if not _scan_ua then _scan_ua = scan_str(uri, args) end
    return _scan_ua
  end

  -- Same URI+args scan surface, but with an embedded `data:` URI in the PATH
  -- truncated at the scheme (strip_data_uri). Used ONLY by XSS (302): a data:
  -- payload's inline on…=/<script (incl. slashless/empty-mime data: URIs the
  -- detector's own uri_is_data_uri_path guard doesn't cover) would false-positive
  -- reflected-XSS. RCE (320) deliberately scans the RAW surface instead — its
  -- structural markers (${jndi:…}, ;wget/;curl) must stay full-surface so a data:
  -- prefix can't smuggle them past a block-tier rule, and its lone base64 FP is
  -- already paren-anchored + inline-gated. Structural rules (traversal/long-path)
  -- likewise keep get_scan_ua() (the RAW uri) so a data:-prefixed ../ can't slip.
  local function get_scan_ua_nodata()
    if not _scan_ua_nodata then
      local u = strip_data_uri(uri)
      -- No data: URI in the path (the overwhelming common case) → the stripped
      -- surface is byte-identical to the raw one, so reuse the memoized
      -- get_scan_ua() instead of paying a second normalize pass per request.
      if u == uri then
        _scan_ua_nodata = get_scan_ua()
      else
        _scan_ua_nodata = scan_str(u, args)
      end
    end
    return _scan_ua_nodata
  end

  -- args-only normalize, shared by cmd_param_key/cmd_payload/debug_toggles/
  -- php_serialize (audit F58) — each used to recompute it per request.
  -- Must use CFG.max_scan_len (the detectors' cap), which is the SAME CFG object
  -- passed to det.init, so the memoized string is byte-identical to theirs.
  local function get_norm_args()
    if not _norm_args then _norm_args = normalize(cap(args or "", CFG.max_scan_len)) end
    return _norm_args
  end
  -- The same, to the request-line budget (uri_scan_len): for a rule whose
  -- payload query padding would otherwise push past max_scan_len (306).
  local function get_norm_args_wide()
    if not _norm_args_wide then
      if #(args or "") <= CFG.max_scan_len then _norm_args_wide = get_norm_args()
      else
        local n = util.uri_scan_cap()
        if n <= CFG.max_scan_len then _norm_args_wide = get_norm_args()  -- never narrower
        else _norm_args_wide = normalize(cap(args, n)) end
      end
    end
    return _norm_args_wide
  end

  -- lower(cap(body,max_scan_len)), shared by the five RCE-marker detectors
  -- (reverse_shell/persistence/rootkit/lolbin/coinminer) (audit F59).
  local function get_body_lc()
    if not _body_lc then _body_lc = lower(cap(body or "", CFG.max_scan_len)) end
    return _body_lc
  end

  -- The form fields PHP registers ($_GET, and $_POST for a POST), parsed
  -- once and shared by the field-keyed CVE rules (10017, 10018/10019/10020).
  local _php_fields
  local function get_php_fields()
    if not _php_fields then _php_fields = det.php_request_fields(m_lower, args, body, headers, det.PHP_FIELDS_WANT) end
    return _php_fields
  end

  -- The POST body alone, decoded like get_norm_ab's body side (JSON escapes,
  -- %xx twice, lowercase), for a rule the query must not feed (330: rule 302
  -- already reads the query).
  local function get_norm_body()
    if not _norm_body then
      local b = cap(body or "", util.body_budget(headers))
      if b ~= "" and b:find("\\", 1, true) then
        local ct = lower(util.header_string(headers["content-type"] or headers["Content-Type"]))
        if ct:find("json", 1, true) or b:find("^%s*[%[{]") then b = util.json_unescape_ascii(b) end
      end
      _norm_body = normalize(b)
    end
    return _norm_body
  end

  local function get_norm_ab()
    if not _norm_ab then
      local budget = util.body_budget(headers)
      -- Cap args and body INDEPENDENTLY (each to the body budget) BEFORE the
      -- concat. The old code did cap(args .. "&" .. body, budget) — args first —
      -- so a query string padded to `budget` bytes evicted the POST body
      -- entirely from this shared scan surface, and every body-aware rule that
      -- reads it (php_wrappers, ssrf, js_proto, sqli, log4shell, superglobal,
      -- c2) then missed a body-borne payload (audit F09). Capping each side
      -- separately guarantees the body always gets its full budget; capping
      -- before the concat also bounds the transient to ~2*budget without
      -- materialising a large body first.
      -- The query side gets the request-line budget (uri_scan_len) when that is
      -- larger: on a GET (no Content-Type, the 2 KB "other" budget) 2 KB of
      -- query padding pushed a php:// / O:… payload past every rule reading
      -- this surface; the query rules on scan_str already read that deep.
      local acap = budget
      local ucap = util.uri_scan_cap()
      if ucap > acap then acap = ucap end
      -- A JSON body's printable \u00XX / \/ escapes are decoded (json_unescape_ascii):
      -- `\u0027` is a quote to the app. JSON by media type or by shape (a body
      -- that opens with { or [; an app may json_decode php://input whatever
      -- the Content-Type says).
      local b = cap(body or "", budget)
      if b ~= "" and b:find("\\", 1, true) then
        local ct = lower(util.header_string(headers["content-type"] or headers["Content-Type"]))
        if ct:find("json", 1, true) or b:find("^%s*[%[{]") then b = util.json_unescape_ascii(b) end
      end
      _norm_ab = normalize(cap(args or "", acap) .. "&" .. b)
    end
    return _norm_ab
  end

  -- Comment-stripped SQLi scan pair for each surface, computed once and shared
  -- by detect_sqli / detect_sqli_blind_lexical / detect_sqli_union_variant.
  -- Each returns (sc, scw): the strip_sql_comments output and its '+'-collapsed
  -- variant (see det.sqli_scan_strings). Previously every one of the three
  -- rules recomputed this on the SAME string — 3x the strip + gsub per surface
  -- per request. Called via the `det` table so it stays interceptable in tests.
  local function get_sqli_ua()
    if not _sqli_ua_sc then
      _sqli_ua_sc, _sqli_ua_scw = det.sqli_scan_strings(get_scan_ua(), true)
    end
    return _sqli_ua_sc, _sqli_ua_scw
  end
  local function get_sqli_ab()
    if not _sqli_ab_sc then
      _sqli_ab_sc, _sqli_ab_scw = det.sqli_scan_strings(get_norm_ab())
    end
    return _sqli_ab_sc, _sqli_ab_scw
  end

  -- ── Severity accumulator ───────────────────────────────────────────────
  -- Highest-severity-wins: every rule that matches calls record(); the
  -- strongest action is what cfm.lua enforces. record() returns true when
  -- it just stored a `block` hit, so the caller can `goto done` and skip
  -- remaining detectors (block is the cap, nothing can exceed it).
  local hits          = {}
  local final_sev     = 0
  local final_reason  = nil
  local final_ttl     = nil
  local final_action  = nil
  local final_rule_id = nil

  -- Deferred blocks of held / un-armed rules, recorded after every armed
  -- block-tier family (before traversal), or at ::done:: if an earlier block
  -- ended evaluation first, so the hit is never lost: st.bad_ua (rule 201,
  -- set at step 1) and st.xmlrpc_pingback (rule 511, set at step 26). They
  -- live in `st` so _M.check can still block as the deferred rule if a later
  -- rule raises. st.pingback_skip_burst (step 26 → 27) is in `st` only
  -- because a local there would sit in the scope of the `goto done` jumps.

  -- Every hit is recorded here, so this is where the mode of its tag counts (tag_mode).
  -- A block of a rule whose ban is held (`hold` in configs/cfm-waf.rules) that comes before
  -- the late group waits in st.held for it (or for ::done::), behind every armed block family,
  -- so it never takes the headline, and with it the ban, from an armed hit on the same request
  -- (CLAUDE.md §6). Any other mode is recorded where it was found. So are, in the body
  -- burn-in's pass, the held rules that run first there on purpose (BURNIN_FIRST).
  local function record(reason, ttl, action, rule_id)
    if MODES[rule_id] then
      local own = tag_mode(rule_id, st[rule_id], action, reason)
      if own ~= action then
        ttl = (own == "block") and CFG.block_ttl_sec or (action == "block") and CFG.default_ttl_sec or ttl
        action = own
      end
      if action == "block" and MODES[rule_id].hold and not st.late and not (ctx.burnin_pass and BURNIN_FIRST[rule_id]) then
        st.held = st.held or {}
        st.held[#st.held + 1] = { reason = reason, ttl = ttl, rule_id = rule_id }
        return false
      end
    end
    local sev = ACTION_SEVERITY[action] or 0
    if sev == 0 then return false end
    -- Per-vhost rule exclusion: drop hits whose rule_id is in the operator's
    -- skip set. The detector's work is wasted (its match cost was already
    -- paid) but the hit never leaks into severity/log/counters — exactly
    -- the semantic the operator asked for ("ignore rule N on this host").
    if skip_rule_ids and rule_id and skip_rule_ids[rule_id] then
      return false
    end
    if critical_only and not _M.is_tenant_kept_reason(reason) then
      return false
    end
    hits[#hits + 1] = { reason = reason, ttl = ttl, action = action, waf_rule_id = rule_id }
    -- 614 says little of who sends it: a cleared client's hit is judged by the headline, so it
    -- never takes that of a high-risk challenge (a node may have set that one to a lesser tier)
    if sev > final_sev and not (rule_id == RULE_IDS.rule_unanswered and sev < SEV_BLOCK and CHALLENGES[final_action]
         and _M.is_high_risk_reason(final_reason)) then
      final_sev     = sev
      final_reason  = reason
      final_ttl     = ttl
      final_action  = action
      final_rule_id = rule_id
    end
    return sev >= SEV_BLOCK
  end

  -- Records every held block; true when one of them blocks.
  local function record_held()
    local list, blocked = st.held, false
    st.held, st.late = nil, true
    for i = 1, list and #list or 0 do
      local b = list[i]
      if record(b.reason, b.ttl, "block", b.rule_id) then blocked = true end
    end
    return blocked
  end

  -- ── 0) PHP core multipart OOM -> RCE (CVE-2026-109618 / -109619) ────────
  -- The body shapes (rule 10021), then 10024 and 10023 below. FIRST, before
  -- every other rule: an armed
  -- block whose request is ALSO built to trip another block rule must still
  -- be recorded, because in cfm.lua's body burn-in (a large or chunked body
  -- on `location /`) only 10021 is enforced, and an earlier block hit would
  -- end the check (`goto done`) before it ran. The length-less leg (10022)
  -- runs late, with 10019.
  do
    local mode = rule_mode(CFG.rule_cve_php_multipart_oom, "block")
    if mode ~= "disabled" and not spare[10021] and body_inspect_ok then
      local tag = said[10021]
      if tag == nil then tag = det.detect_cve_php_multipart_oom(m_lower, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10021]), cfm_waf_native_request.lua.
      st[10021] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_109618:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_multipart_oom) then goto done end
      end
    end
  end
  -- PHP session upload progress (CVE-2026-109619), rule 10024: right after
  -- 10021 and for the same reason (enforced in the body burn-in, so no earlier
  -- block may end the check first). A same-site Referer / Origin is logonly.
  do
    local mode = rule_mode(CFG.rule_cve_php_upload_progress, "block")
    if mode ~= "disabled" and not spare[10024] and body_inspect_ok then
      local tag = said[10024]
      if tag == nil then tag = det.detect_cve_php_upload_progress(m_lower, body, headers, ctx.host) end
      -- NATIVE: stage 3 (CFG.native_source[10024]), cfm_waf_native_request.lua.
      st[10024] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_109619:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_upload_progress) then goto done end
      end
    end
  end
  -- Magento "PolyShell" unauth file upload (CVE-2026-48356), rule 10027: a
  -- cart item's custom option `file_info` writes a base64 file, any name and
  -- extension, to pub/media/custom_options/quote/ (orion, 2026-10-29: GIF+PHP
  -- shells in ~106 KB of JSON). POST / PUT / PATCH, so not behind
  -- body_inspect_ok; the upload rules (401/402) do not decode the base64.
  -- Right after 10024 and for the same reason: a Magento SOAP body can be in
  -- the body burn-in (cfm.lua BURNIN_ENFORCE_IDS), where an earlier block that
  -- is not enforced (10005 on an envelope's text) would end the check first
  -- and turn the pass into logonly.
  do
    local mode = rule_mode(CFG.rule_cve_magento_polyshell, "block")
    if mode ~= "disabled" and not spare[10027] then
      st.polyshell = st.polyshell or {}
      local tag = said[10027]
      if tag == nil then tag = det.detect_cve_magento_polyshell(uri, raw_uri, m_lower, args, body, headers, st.polyshell) end
      -- NATIVE: stage 3 (CFG.native_source[10027]), cfm_waf_native_request.lua.
      st[10027] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_48356:MAGENTO_POLYSHELL:" .. tag, ttl, mode, RULE_IDS.rule_cve_magento_polyshell) then goto done end
      end
    end
  end

  -- ── 0b) WordPress core "wp2shell" unauth RCE chain (CVE-2026-63030 + -60137) ─
  -- Two chained core bugs: a REST batch route-confusion (63030) that smuggles a
  -- raw GET past sanitisation, carrying a core SQLi (60137) in author_exclude.
  -- Cheap-gated on the batch endpoint before materialising the normalized body;
  -- each leg attributes its own CVE id. The gate is the route WordPress serves
  -- (path, query or POST-body rest_route; a GET under _method /
  -- X-HTTP-Method-Override is a POST), not body_inspect_ok: a padded body the
  -- edge did not hold whole is the OVERSIZE tag (antalaktica.gr, 2026-11-15,
  -- 2.7-3.1 MB bodies), and a query-only batch has no body. 10011 and
  -- 10042 are in cfm.lua's BURNIN_ENFORCE_IDS, so a large body read only in
  -- the burn-in pass is still refused; hence here in step 0, with 10021 /
  -- 10024 / 10027: a later block hit that is not enforced in the burn-in
  -- (10005 on revslider words in the padding) would end the pass first and
  -- let the exploit through.
  -- OVERSIZE (a size on the core route, not a marker) is rule 10042's, whose
  -- ban is held: a held block shadows armed ones (CLAUDE.md §6), so its block
  -- is deferred to the late group (st.wp2shell_oversize; at ::done:: if an
  -- earlier block ended the check), and recorded here only in the burn-in
  -- second pass (it ends at the first block) or at a non-block mode.
  do
    local mode = rule_mode(CFG.rule_cve_wp2shell, "block")
    local mode_ov = rule_mode(CFG.rule_cve_wp2shell_oversize, "block")
    -- NATIVE: stage 3 (CFG.native_source[10011] / [10042]), cfm_waf_native_request.lua.
    if mode ~= "disabled" then st[10011] = false end
    if mode_ov ~= "disabled" then st[10042] = false end
    if (mode ~= "disabled" or mode_ov ~= "disabled") and not spare[10011]
       and (said[10011] ~= nil or det.wp2shell_batch_request(m_lower, uri, args, body, headers, get_php_fields)) then
      local deferred, unread = ctx.body_deferred == true, ctx.body_unread == true
      local tag, core, ov = said[10011], nil, nil
      if tag == nil then
        local nab = get_norm_ab()
        core = mode_ov ~= "disabled" and det.wp2shell_core_route(m_lower, uri, args, body, headers, get_php_fields)
        tag = det.detect_cve_wp2shell(nab)
          or det.detect_cve_wp2shell_shape(m_lower, args, body, headers, cookie, nab, deferred, unread, core)
      elseif mode_ov ~= "disabled" then
        -- the engine has an answer for each: 10042's stands where 10011 does not block
        core = said[10042]
        if core and not (tag and mode == "block") then ov = core end
      end
      if tag == "OVERSIZE" or tag == "OVERSIZE:WP_LOGGED_IN" then
        ov, tag = tag, nil
      elseif said[10011] == nil and tag and core and mode ~= "block" then
        -- A marker 10011 does not block (disabled, logonly, challenge) must
        -- not hide 10042's cut body: it stands alone.
        ov = det.wp2shell_oversize(m_lower, args, body, headers, cookie, deferred, unread)
      end
      if tag and mode ~= "disabled" then st[10011], st.twin_hit = tag, true end
      if ov then
        st[10042], st.twin_hit = ov, true
      elseif tag and core and mode == "block" then
        st[10042] = 0 -- not asked: 10011 blocks this one
      end
      if tag and mode ~= "disabled" then
        -- Burn-in tags (PATH_CONFUSION, NESTED) are recorded, never refused.
        if det.WP2SHELL_BURNIN[tag] then mode = "logonly" end
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = (tag == "SQLI")
          and "WAF_CVE:CVE_2026_60137:WP_CORE:BATCH_SQLI"
          or  ("WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_" .. tag)
        if record(reason, ttl, mode, RULE_IDS.rule_cve_wp2shell) then goto done end
      end
      if ov then
        -- A cut body with a login cookie and a nonce is recorded, never refused.
        local m = (ov == "OVERSIZE") and mode_ov or "logonly"
        local ttl = (m == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = "WAF_CVE:CVE_2026_63030:WP_CORE:BATCH_" .. ov
        if m == "block" and not ctx.burnin_pass then
          st.wp2shell_oversize = { reason = reason, ttl = ttl }
        elseif record(reason, ttl, m, RULE_IDS.rule_cve_wp2shell_oversize) then
          goto done
        end
      end
    end
  end

  -- YOOtheme Pro customizer RCE (CVE-2026-154967), rule 10045. Armed, and its
  -- POST can come large or chunked to `/` (BURNIN_ENFORCE_IDS), so it sits
  -- here with 10027. The token request (TOKEN) is only challenged, and is
  -- recorded at ::done::, like 334: as the headline it would turn a cleared
  -- client's 403 for a reverse shell in the same request into logonly.
  do
    local mode = rule_mode(CFG.rule_cve_yootheme_customizer, "block")
    if mode ~= "disabled" and not spare[10045] then
      local tag = said[10045]
      if tag == nil then tag = det.detect_cve_yootheme_customizer(uri, m_lower, args, body, headers, cookie, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[10045]), cfm_waf_native_request.lua.
      st[10045] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if tag == "TOKEN" then
          st.yootheme_token = (mode == "block") and "challenge_v2" or mode
        elseif record("WAF_CVE:CVE_2026_154967:YOOTHEME:" .. tag, ttl, mode, RULE_IDS.rule_cve_yootheme_customizer) then
          goto done
        end
      end
    end
  end

  -- Magento "CosmicSting" XXE (CVE-2024-34102), rule 10038: a `sourceData`
  -- key, an XML entity or external DTD, or a cut body in a web API call.
  -- Its ban is held, so its block is deferred (record()) and never ends the
  -- check here; it is in cfm.lua's BURNIN_ENFORCE_IDS, enforced from ::done::
  -- too. Shares 10027's per-request context.
  do
    local mode = rule_mode(CFG.rule_cve_magento_cosmicsting, "logonly")
    if mode ~= "disabled" and not spare[10038] then
      st.polyshell = st.polyshell or {}
      local tag = said[10038]
      if tag == nil then
        tag = det.detect_cve_magento_cosmicsting(uri, raw_uri, m_lower, args, body, headers,
          ctx.body_unread == true or ctx.body_deferred == true, st.polyshell)
      end
      -- NATIVE: stage 3 (CFG.native_source[10038]), cfm_waf_native_request.lua.
      st[10038] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_CVE:CVE_2024_34102:MAGENTO_COSMICSTING:" .. tag, ttl, mode, RULE_IDS.rule_cve_magento_cosmicsting)
      end
    end
  end

  -- Magento "SessionReaper" (CVE-2025-54236), rule 10039: stage 1, the PHP
  -- session file uploaded through the customer address file upload (a
  -- `sess_` file name, a PHP object in a file part, a body cut past
  -- waf_body_max_len), or a `sess_` file holding an object on any route;
  -- stage 2, a `sessionConfig` name in a web API call's input
  -- (SESSION_CONFIG; shares 10027's per-request context).
  -- SESSION_FILE / OVERSIZE block (armed; in cfm.lua's
  -- BURNIN_ENFORCE_IDS, so its block cannot end the burn-in pass early
  -- unenforced). SESSION_OBJECT / SESSION_CONFIG are rule 10041's, whose
  -- ban is held: a held block shadows armed ones (CLAUDE.md §6), so its
  -- block is deferred to the late group (st.sessionreaper_held; at ::done::
  -- if an earlier block ended the check, listed with that block through
  -- also_rule_ids), and recorded here only in the burn-in second pass (that
  -- pass ends at the first block, as for 10040 below) or at a non-block
  -- mode. OTHER_ROUTE (off the route) is rule 10040's, ban held, late with
  -- the held rules. It runs before rule 329, which blocks a plain upload.
  do
    local mode = rule_mode(CFG.rule_cve_magento_sessionreaper, "block")
    local mode_held = rule_mode(CFG.rule_cve_magento_sessionreaper_held, "block")
    if (mode ~= "disabled" or mode_held ~= "disabled") and not spare[10039] then
      local unread = ctx.body_unread == true or ctx.body_deferred == true
      local tag = said[10039] or said[10041]
      local asked = tag ~= nil
      if not asked then tag = det.detect_cve_magento_sessionreaper(uri, m_lower, body, headers, unread) end
      if tag == "OTHER_ROUTE" then tag = nil end  -- rule 10040's
      if not tag and not asked then
        st.polyshell = st.polyshell or {}
        tag = det.detect_cve_magento_sessionreaper_api(uri, raw_uri, m_lower, args, body, headers, unread, st.polyshell)
      end
      -- NATIVE: stage 3 (CFG.native_source[10039] / [10041]), cfm_waf_native_request.lua.
      local first = tag == "SESSION_FILE" or tag == "OVERSIZE"
      if mode ~= "disabled" then st[10039] = first and tag or false end
      if mode_held ~= "disabled" then st[10041] = not first and tag or false end
      if tag then st.twin_hit = true end
      local reason = tag and ("WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:" .. tag)
      if first then
        if mode ~= "disabled" then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record(reason, ttl, mode, RULE_IDS.rule_cve_magento_sessionreaper) then goto done end
        end
      elseif tag and mode_held ~= "disabled" then
        local ttl = (mode_held == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if mode_held == "block" and not ctx.burnin_pass then
          st.sessionreaper_held = { reason = reason, ttl = ttl }
        elseif record(reason, ttl, mode_held, RULE_IDS.rule_cve_magento_sessionreaper_held) then
          goto done
        end
      end
    end
  end

  -- Drupal render-array callback keys (CVE-2026-108097 / Drupalgeddon2),
  -- rule 10030: a request-field name or a JSON key, query and body (a JSON
  -- body on PUT / PATCH too: JSON:API and REST updates). Right after 10027
  -- (and the logonly 10038, which never ends the check) and for the same reason: Drupalgeddon2's POST /user/register can be a
  -- chunked or large body read in the burn-in (cfm.lua BURNIN_ENFORCE_IDS),
  -- whose pass ends at the first block, enforced or not.
  do
    local mode = rule_mode(CFG.rule_cve_drupal_render_callback, "block")
    if mode ~= "disabled" and not spare[10030] then
      local tag = said[10030]
      if tag == nil then tag = det.detect_cve_drupal_render_callback(m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10030]), cfm_waf_native_request.lua.
      st[10030] = tag or false
      if tag then
        st.twin_hit = true
        local cve = (tag == "REGION_CALLBACK") and "CVE_2026_108097" or "CVE_2018_7600"
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:" .. cve .. ":DRUPAL:" .. tag, ttl, mode, RULE_IDS.rule_cve_drupal_render_callback) then goto done end
      end
    end
  end

  -- Magento PolyShell, a cart-save request rule 10027 could not read (rule
  -- 10028, ban held): cut or unread, an XML entity, an unreadable encoding.
  -- A held rule runs late, so it shadows no armed one's ban; in cfm.lua's
  -- burn-in second pass (ctx.burnin_pass) it runs here instead, for the
  -- same reason as 10027: that pass ends at the first block, and only
  -- BURNIN_ENFORCE_IDS blocks are enforced in it.
  if ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_magento_polyshell_unseen, "block")
    if mode ~= "disabled" then
      st.polyshell = st.polyshell or {}
      -- body_deferred: cfm.lua's first pass over a burn-in body, which it
      -- hands the WAF in a second pass; no body was "cut" here.
      local tag = det.detect_cve_magento_polyshell_unseen(uri, raw_uri, m_lower, args, body, headers,
        ctx.body_unread == true or ctx.body_deferred == true, st.polyshell)
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_48356:MAGENTO_POLYSHELL:" .. tag, ttl, mode, RULE_IDS.rule_cve_magento_polyshell_unseen) then goto done end
      end
    end
  end
  -- SessionReaper off the upload route (rule 10040, ban held) in the burn-in
  -- second pass: early, for the same reason as 10028 above.
  if ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_magento_sessionreaper_elsewhere, "block")
    if mode ~= "disabled" then
      local tag = det.detect_cve_magento_sessionreaper(uri, m_lower, body, headers,
        ctx.body_unread == true or ctx.body_deferred == true)
      if tag == "OTHER_ROUTE" then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:" .. tag, ttl, mode, RULE_IDS.rule_cve_magento_sessionreaper_elsewhere) then goto done end
      end
    end
  end
  -- WP Rocket beacon (rule 10034, ban held) in the burn-in
  -- second pass: early, for the same reason as 10028 above.
  if ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_wp_rocket_beacon, "block")
    if mode ~= "disabled" then
      local tag, ev = det.detect_cve_wp_rocket_beacon(m_lower, args, body, headers, get_norm_ab(), get_php_fields)
      if tag then
        local id = RULE_IDS.rule_cve_wp_rocket_beacon
        if ev and not (skip_rule_ids and skip_rule_ids[id]) then log_evidence(id, ctx.host, ip, ev) end
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_125812:WP_ROCKET:" .. tag, ttl, mode, id) then goto done end
      end
    end
  end
  -- vBulletin runMaths (rule 10043, ban held) in the burn-in second pass:
  -- early, for the same reason as 10028 above.
  if ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_vbulletin_runmaths, "block")
    if mode ~= "disabled" then
      local tag = det.detect_cve_vbulletin_runmaths(uri, m_lower, args, body, headers, get_norm_ab(),
        ctx.body_deferred == true, ctx.body_unread == true)
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_61511:VBULLETIN:" .. tag, ttl, mode, RULE_IDS.rule_cve_vbulletin_runmaths) then goto done end
      end
    end
  end
  -- Tatsu font upload (rule 10044, ban held) in the burn-in second pass:
  -- early, for the same reason as 10028 above.
  if ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_tatsu_font_upload, "block")
    if mode ~= "disabled" and body_inspect_ok then
      local tag = det.detect_cve_tatsu_font_upload(uri, m_lower, args, body, headers, cookie, get_norm_ab(), get_php_fields)
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2021_25094:TATSU:" .. tag, ttl, mode, RULE_IDS.rule_cve_tatsu_font_upload) then goto done end
      end
    end
  end
  -- php-src 2026-11-19 (rules 10031 / 10033, bans held) in the burn-in
  -- second pass: early, for the same reason as 10028 above. Outside that
  -- pass they run late, with the held rules.
  if ctx.burnin_pass then
    do
      local mode = rule_mode(CFG.rule_cve_php_fpm_smuggle, "block")
      if mode ~= "disabled" and body_inspect_ok then
        local tag = det.detect_cve_php_fpm_smuggle(body)
        if tag then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_CVE:CVE_2026_129289:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_fpm_smuggle) then goto done end
        end
      end
    end
    do
      local mode = rule_mode(CFG.rule_cve_php_multipart_desync, "block")
      if mode ~= "disabled" and body_inspect_ok then
        local tag = det.detect_cve_php_multipart_desync(m_lower, body, headers)
        if tag then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_CVE:CVE_2026_129289:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_multipart_desync) then goto done end
        end
      end
    end
  end
  -- The PHP2Shell tool by its request head, rule 10023.
  do
    local mode = rule_mode(CFG.rule_cve_php2shell_tool, "block")
    if mode ~= "disabled" and not spare[10023] then
      local tag = said[10023]
      if tag == nil then tag = det.detect_cve_php2shell_tool(headers) end
      -- NATIVE: stage 3 (CFG.native_source[10023]), cfm_waf_native_request.lua.
      st[10023] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_109619:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php2shell_tool) then goto done end
      end
    end
  end

  -- ── 1) Bad User-Agent (scored) ──────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_bad_ua, "logonly")
    if mode ~= "disabled" and not spare[201] then
      local score, tag
      if said[201] then
        tag, score = said[201]:match("^(.*):score=(%d+)$")
        score = tonumber(score)
      else
        score, tag = det.detect_bad_ua_scored(headers, uri, method, args)
      end
      local threshold = tonumber(CFG.bad_ua_min_score) or 4
      -- NATIVE: stage 3 (CFG.native_source[201]), cfm_waf_native_request.lua.
      st[201] = false
      if score >= threshold then
        st[201], st.twin_hit = tag .. ":score=" .. score, true
        -- score >= 99 is reserved by detect_bad_ua_scored() for deterministic,
        -- high-confidence scanner / synthetic-client identities. A challenge
        -- has no security value for these hits, so challenge-tier rule 201
        -- promotes this hit only to block. Keep an explicit logonly override
        -- audit-only, and preserve an explicit block override for all scores.
        -- The same for a secret's path (URI_ENV, URI_GIT, a configuration or
        -- backup file) asked for with an empty User-Agent or a script's: ~9,300
        -- requests in the logs of 8 nodes, no visitor (ledger, 2026-12-28).
        -- Not on a panel's own ports or paths: there a script fetches a backup
        -- (/cpsess<N>/getsqlbackup/), as 104 knows.
        local action = mode
        local secret = tag:find("URI_", 1, true) and not ctx.body_unread
          and not uri:find("^/cpsess%d+/") and not uri:find("^/get%l*backup/")
        if (score >= 99 or secret) and mode ~= "logonly" then
          action = "block"
        end
        local ttl = (action == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = "WAF_BAD_UA:" .. tag .. ":score=" .. score
        -- A block is recorded late (before traversal, see "Bad UA block,
        -- deferred" below): WAF_BAD_UA has no block-tier rule, so its
        -- autoblock is not armed, and as the first block hit it owned the
        -- headline and `goto done` skipped the armed families. `sqlmap` with
        -- a SQLi payload lost the 6h ban and the alert; a CVE probe from
        -- nuclei lost the WAF/CVE alert.
        if action == "block" then
          -- a secret's path waits longer: 104 (late too) names what was asked for
          st.bad_ua = { reason = reason, ttl = ttl, last = score < 99 and mode ~= "block" }
        else
          record(reason, ttl, action, RULE_IDS.rule_bad_ua)
        end
      end
    end
  end

  -- ── 1b) Quoted User-Agent (rule 202) ────────────────────────────────────
  -- Block, ban held (the addresses are Tor exits), so recorded behind the armed
  -- families. A family of its own: a block rule in WAF_BAD_UA would arm the ban
  -- of 201's own blocks.
  do
    local mode = rule_mode(CFG.rule_ua_quoted, "logonly")
    if mode ~= "disabled" and not spare[202] then
      local tag = said[202]
      if tag == nil then tag = det.detect_quoted_ua(headers) end
      -- NATIVE: stage 3 (CFG.native_source[202]), cfm_waf_native_request.lua.
      st[202] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UA_QUOTED:" .. tag, ttl, mode, RULE_IDS.rule_ua_quoted) then goto done end
      end
    end
  end

  -- ── 2) Header vulnerabilities (httpoxy / CVE-2025-24813) ─────────────────
  do
    local mode = rule_mode(CFG.rule_header_vulns, "logonly")
    if mode ~= "disabled" and not spare[603] then
      local tag = said[603]
      if tag == nil then tag = det.detect_header_vulns(headers, uri, method) end
      -- NATIVE: stage 3 (CFG.native_source[603]), cfm_waf_native_request.lua.
      st[603] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HEADER_VULN:" .. tag, ttl, mode, RULE_IDS.rule_header_vulns) then goto done end
      end
    end
  end

  -- ── 3) Proxy header SQLi / injection ─────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_proxy_header_sqli, "logonly")
    if mode ~= "disabled" and not spare[321] then
      local tag = said[321]
      if tag == nil then tag = det.detect_proxy_header_sqli(headers) end
      -- NATIVE: stage 3 (CFG.native_source[321]), cfm_waf_native_request.lua.
      st[321] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_PROXY_HDR:" .. tag, ttl, mode, RULE_IDS.rule_proxy_header_sqli)
      end
    end
  end

  -- ── 3b) LiteSpeed Cache privesc (CVE-2024-28000): litespeed_hash/role cookie ─
  -- Cookie-based + all-methods (the brute-force is a GET to the REST API), so it
  -- runs here in the early header region, NOT in the POST-gated body block below.
  do
    local mode = rule_mode(CFG.rule_cve_litespeed_hash_privesc, "block")
    if mode ~= "disabled" then st[10004] = false end
    if mode ~= "disabled" and not spare[10004] and cookie ~= "" then
      local tag = said[10004]
      if tag == nil then tag = det.detect_cve_litespeed_privesc(cookie) end
      -- NATIVE: stage 3 (CFG.native_source[10004]), cfm_waf_native_request.lua.
      st[10004] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2024_28000:LITESPEED_CACHE:" .. tag, ttl, mode, RULE_IDS.rule_cve_litespeed_hash_privesc) then goto done end
      end
    end
  end

  -- ── 3b2) PixelYourSite stored XSS (CVE-2026-1844 / -1841 / -109987) ───────
  -- Cookie-based + all-methods like 3b: the payload rides in the
  -- PixelYourSite cookies on every request of the bot's session, so the first
  -- one is refused, before the Store API checkout that would plant it in an
  -- order. The session-copy legs (path, Referer host, utm_* query; 10026,
  -- ban held) run late with the held rules.
  do
    local mode = rule_mode(CFG.rule_cve_pixelyoursite_xss, "block")
    if mode ~= "disabled" and not spare[10025] then
      local tag = said[10025]
      if tag == nil then tag = det.detect_cve_pixelyoursite_xss(cookie, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10025]), cfm_waf_native_request.lua.
      st[10025] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_1844:PIXELYOURSITE:" .. tag, ttl, mode, RULE_IDS.rule_cve_pixelyoursite_xss) then goto done end
      end
    end
  end

  -- ── 3c) Slider Revolution virtual-patch (CVE-2015-1579 LFI + upload RCE) ────
  -- Runs before the traversal step (rule 101 — evaluated after every armed
  -- block-tier family, just before the LAST step) so the REVSLIDER:LFI
  -- attribution wins over a generic WAF_TRAVERSAL hit for the same request.
  -- Behavioural, all-methods.
  do
    local mode = rule_mode(CFG.rule_cve_revslider, "block")
    if mode ~= "disabled" and not spare[10005] then
      local tag = said[10005]
      if tag == nil then tag = det.detect_cve_revslider(m_lower, args, body, cookie) end
      -- NATIVE: stage 3 (CFG.native_source[10005]), cfm_waf_native_request.lua.
      st[10005] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = (tag == "LFI")
          and "WAF_CVE:CVE_2015_1579:REVSLIDER:LFI"
          or  "WAF_CVE:REVSLIDER:PLUGIN_UPLOAD"
        if record(reason, ttl, mode, RULE_IDS.rule_cve_revslider) then goto done end
      end
    end
  end

  -- ── 3d) W3 Total Cache mfunc RCE surface (CVE-2026-5032 UA + CVE-2025-9501) ─
  -- UA leg is all-methods; the mfunc leg is a POST to the comment endpoints.
  do
    local mode = rule_mode(CFG.rule_cve_w3tc, "block")
    if mode ~= "disabled" and not spare[10006] then
      local tag = said[10006]
      if tag == nil then tag = det.detect_cve_w3tc(uri, m_lower, headers, body) end
      -- NATIVE: stage 3 (CFG.native_source[10006]), cfm_waf_native_request.lua.
      st[10006] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = (tag == "UA_TOKEN_LEAK")
          and "WAF_CVE:CVE_2026_5032:W3TC:UA_TOKEN_LEAK"
          or  "WAF_CVE:CVE_2025_9501:W3TC:MFUNC"
        if record(reason, ttl, mode, RULE_IDS.rule_cve_w3tc) then goto done end
      end
    end
  end

  -- ── 3e) Post SMTP unauth email-log disclosure (CVE-2025-11833/CVE-2023-6875) ─
  -- UNAUTH-gated (the detector reads the cookie); all-methods.
  do
    local mode = rule_mode(CFG.rule_cve_post_smtp, "block")
    if mode ~= "disabled" and not spare[10007] then
      local tag = said[10007]
      if tag == nil then tag = det.detect_cve_post_smtp(uri, args, cookie) end
      -- NATIVE: stage 3 (CFG.native_source[10007]), cfm_waf_native_request.lua.
      st[10007] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_CVE:CVE_2025_11833:POST_SMTP:" .. tag, ttl, mode, RULE_IDS.rule_cve_post_smtp)
      end
    end
  end

  -- ── 3f) Avada / Fusion Builder unauth admin-ajax (CVE-2026-6279 RCE + 8713) ─
  do
    local mode = rule_mode(CFG.rule_cve_fusion_builder, "block")
    if mode ~= "disabled" then st[10008] = false end
    if mode ~= "disabled" and not spare[10008] and body_inspect_ok then
      local tag = said[10008]
      if tag == nil then tag = det.detect_cve_fusion_builder(uri, m_lower, args, body) end
      -- NATIVE: stage 3 (CFG.native_source[10008]), cfm_waf_native_request.lua.
      st[10008] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = (tag == "RCE")
          and "WAF_CVE:CVE_2026_6279:FUSION_BUILDER:RCE"
          or  "WAF_CVE:CVE_2026_8713:FUSION_BUILDER:FILE_DELETE"
        if record(reason, ttl, mode, RULE_IDS.rule_cve_fusion_builder) then goto done end
      end
    end
  end

  -- ── 3g) Kirki unauth account takeover via password reset (CVE-2026-8206) ────
  do
    local mode = rule_mode(CFG.rule_cve_kirki_forgot_password, "block")
    if mode ~= "disabled" then st[10009] = false end
    if mode ~= "disabled" and not spare[10009] and body_inspect_ok then
      local tag = said[10009]
      if tag == nil then tag = det.detect_cve_kirki_forgot_password(uri, m_lower, args, body) end
      -- NATIVE: stage 3 (CFG.native_source[10009]), cfm_waf_native_request.lua.
      st[10009] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_8206:KIRKI:" .. tag, ttl, mode, RULE_IDS.rule_cve_kirki_forgot_password) then goto done end
      end
    end
  end

  -- ── 3h) Multi Uploader for Gravity Forms unauth upload->RCE (CVE-2025-23921) ─
  do
    local mode = rule_mode(CFG.rule_cve_gf_multi_uploader, "block")
    if mode ~= "disabled" then st[10010] = false end
    if mode ~= "disabled" and not spare[10010] and body_inspect_ok then
      local tag = said[10010]
      if tag == nil then tag = det.detect_cve_gf_multi_uploader(uri, m_lower, args, body) end
      -- NATIVE: stage 3 (CFG.native_source[10010]), cfm_waf_native_request.lua.
      st[10010] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2025_23921:GF_MULTI_UPLOADER:" .. tag, ttl, mode, RULE_IDS.rule_cve_gf_multi_uploader) then goto done end
      end
    end
  end

  -- ── 3j) WooCommerce Payments unauth auth-bypass -> privesc (CVE-2023-28121) ──
  -- Header-based (X-WCPAY-Platform-Checkout-User is trusted as the user id); all
  -- methods / all paths, so it runs here in the early header region.
  do
    local mode = rule_mode(CFG.rule_cve_woocommerce_payments, "block")
    if mode ~= "disabled" and not spare[10012] then
      local tag = said[10012]
      if tag == nil then tag = det.detect_cve_woocommerce_payments(headers) end
      -- NATIVE: stage 3 (CFG.native_source[10012]), cfm_waf_native_request.lua.
      st[10012] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2023_28121:WOOCOMMERCE_PAYMENTS:" .. tag, ttl, mode, RULE_IDS.rule_cve_woocommerce_payments) then goto done end
      end
    end
  end

  -- ── 3k) Gravity SMTP unauth sensitive-info exposure (CVE-2026-4020) ──────────
  -- REST route + UNAUTH-gated (the detector reads the cookie); all methods.
  do
    local mode = rule_mode(CFG.rule_cve_gravity_smtp, "block")
    if mode ~= "disabled" and not spare[10013] then
      local tag = said[10013]
      if tag == nil then tag = det.detect_cve_gravity_smtp(uri, args, cookie) end
      -- NATIVE: stage 3 (CFG.native_source[10013]), cfm_waf_native_request.lua.
      st[10013] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_4020:GRAVITY_SMTP:" .. tag, ttl, mode, RULE_IDS.rule_cve_gravity_smtp) then goto done end
      end
    end
  end

  -- ── 3l) SP Page Builder unauth arbitrary-upload -> RCE (CVE-2026-48908) ──────
  -- Joomla com_sppagebuilder asset.upload* (uploadCustomIcon/uploadImage/upload
  -- Font) has NO auth check and NO file-type restriction (the "ANTONKILL" vector,
  -- actively exploited 2026-07). Runs BEFORE the generic upload rules (401/414) so
  -- the hit is attributed to the CVE. Near-zero FP: a legit icon/image/font upload
  -- to this endpoint never carries a php-executable filename, a php entry inside a
  -- zip icon-pack, or raw php webshell content. (Body-budget caveat: a php entry
  -- past waf_body_max_len is ClamAV's backstop, not the WAF's — defence in depth.)
  do
    local mode = rule_mode(CFG.rule_cve_sppagebuilder_upload, "block")
    if mode ~= "disabled" and not spare[10014] and body_inspect_ok then
      local tag = said[10014]
      if tag == nil then tag = det.detect_cve_sppagebuilder_upload(uri, m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10014]), cfm_waf_native_request.lua.
      st[10014] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_48908:SPPAGEBUILDER:" .. tag, ttl, mode, RULE_IDS.rule_cve_sppagebuilder_upload) then goto done end
      end
    end
  end

  -- (Rule 520, an SP Page Builder contact-form mail-relay detector, ran here
  -- from 2026-10-06 and was REMOVED on 2026-10-08. The relay seen in the wild
  -- was the site's own `Cc: {{email}}` setting, which no request-side rule can
  -- tell from an honest visitor; the injection it guarded only works on
  -- SP Page Builder <= 3.8.3 (fixed by upgrading); and mirroring PHP's request
  -- parsing on every request kept yielding CPU-DoS and bypass edge cases.)

  -- (A block-tier vBulletin runMaths CVE rule, CVE-2026-61511 / id 10015, was
  -- prototyped here and REMOVED: its phpfuck signature false-positive-banned
  -- legitimate spaced math forum posts on ajax/render routes — form-urlencoded
  -- spaces arrive as `+`, which bridged the run. The technique-level detector
  -- survives as the logonly rule 439 below with a tight run charset. See
  -- WAF_CVE.md and the 2026-08 red-team history.)

  -- ── 4) Content-Type anomaly (charset bypass / malformed boundary) ─────────
  do
    local mode = rule_mode(CFG.rule_content_type_anomaly, "logonly")
    if mode ~= "disabled" and not spare[604] then
      local tag = said[604]
      if tag == nil then tag = det.detect_content_type_anomaly(headers) end
      -- NATIVE: stage 3 (CFG.native_source[604]), cfm_waf_native_request.lua.
      st[604] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CT_ANOMALY:" .. tag, ttl, mode, RULE_IDS.rule_content_type_anomaly) then goto done end
      end
    end
  end

  -- ── 6) RCE ────────────────────────────────────────────────────────────────
  -- RCE scans the RAW surface (get_scan_ua), NOT the data:-stripped one. Its
  -- structural markers (${jndi:…}, ;wget/;curl/|bash) are never valid inside a
  -- base64/image/JS data: payload, so they MUST stay full-surface — otherwise a
  -- data: path prefix (`/data:image/x,${jndi:…}`) evades this block-tier rule.
  -- detect_rce already suppresses the one real data: FP (a base64 blob whose
  -- letters spell eval/exec/system) surgically: that branch is paren-anchored
  -- (`eval(` can't occur in base64) AND inline-gated on uri_is_data_uri_path, so
  -- the raw surface needs no outer strip here.
  do
    local mode = rule_mode(CFG.rule_rce, "block")
    -- A raw `+` in the query string read as the space it is there
    -- (`;wget+http://…`), as PHP reads it: normalize() leaves it as is. The
    -- path's `+`, and a `%2B`, stay a literal plus. This rule's markers only.
    -- Rebuilt only when a raw `+` could matter: every marker that has a space
    -- also has a `;` or `|`, so a scan without one needs no second pass.
    if mode ~= "disabled" and not spare[320] then
      local rce_s = get_scan_ua()
      if not said[320] and (args or ""):find("+", 1, true) and rce_s:find("[;|]") then
        rce_s = util.scan_str(uri, (args:gsub("%+", " ")))
      end
      -- NATIVE: stage 3 (CFG.native_source[320]), cfm_waf_native_request.lua.
      st[320] = (said[320] or det.detect_rce(uri, args, rce_s)) and "RCE" or false
      if st[320] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        ttl, mode = mode_ttl_action(mode, ttl)
        if record("WAF_RCE", ttl, mode, RULE_IDS.rule_rce) then goto done end
      end
    end
  end

  -- ── 6a) Log4Shell evasion variants (C1 extension; rule_rce 320 catches  ──
  --       the bare "${jndi:" forms — this rule covers the lookup-syntax
  --       tricks: ${${::-j}…, ${lower:j}…, ${env:X:-j}…, ${base64:…}).
  do
    local mode = rule_mode(CFG.rule_log4shell, "logonly")
    if mode ~= "disabled" and not spare[328] then
      local tag = said[328]
      if tag == nil then tag = det.detect_log4shell(args, body, headers, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[328]), cfm_waf_native_request.lua.
      st[328] = tag or false
      if tag then
        st.twin_hit = true
        -- The template-shaped tags stay logonly whatever the mode: a cleared
        -- customer's JS or template text can carry them, and WAF_CVE is
        -- high-risk and armed (a challenge-tier hit is a 403 and a ban).
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_CVE:LOG4SHELL:" .. tag, ttl, mode, RULE_IDS.rule_log4shell)
      end
    end
  end

  -- ── 7) Shellshock (CVE-2014-6271) ────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_shellshock, "logonly")
    if mode ~= "disabled" and not spare[308] then
      local tag = said[308]
      if tag == nil then tag = det.detect_shellshock(headers, uri) end
      -- NATIVE: stage 3 (CFG.native_source[308]), cfm_waf_native_request.lua.
      st[308] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_SHELLSHOCK:" .. tag, ttl, mode, RULE_IDS.rule_shellshock)
      end
    end
  end

  -- ── 8) Exploit methods ────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_exploit_methods, "challenge")
    if mode ~= "disabled" and not spare[607] then
      local maction, mtag = "block", said[607]
      if mtag == nil then maction, mtag = det.detect_exploit_method(method) end
      -- NATIVE: stage 3 (CFG.native_source[607]), cfm_waf_native_request.lua.
      st[607] = mtag or false
      if mtag then st.twin_hit = true end
      local reason = mtag and ("WAF_EXPLOIT_METHOD:" .. mtag) or "WAF_EXPLOIT_METHOD"
      if maction == "block" then
        local final = (mode == "logonly") and "logonly" or "block"
        local ttl = (final == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record(reason, ttl, final, RULE_IDS.rule_exploit_methods) then goto done end
      elseif maction == "challenge" then
        local final = (mode == "block") and "block" or mode
        local ttl = (final == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record(reason, ttl, final, RULE_IDS.rule_exploit_methods) then goto done end
      end
    end
  end

  -- ── 9) PHP wrappers ───────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_wrappers, "logonly")
    if mode ~= "disabled" and not spare[305] then
      local tag = said[305]
      if tag == nil then tag = det.detect_php_wrappers(args, body, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[305]), cfm_waf_native_request.lua.
      st[305] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_PHP_WRAPPER:" .. tag, ttl, mode, RULE_IDS.rule_php_wrappers) then goto done end
      end
    end
  end

  -- ── 10) PHP double-extension in URI ──────────────────────────────────────

-- removed --

  -- ── 11) Bare IP Host ──────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_ip_host, "logonly")
    if mode ~= "disabled" and not spare[602] then
      -- NATIVE: stage 3 (CFG.native_source[602]), cfm_waf_native_request.lua.
      st[602] = false
      if said[602] or det.detect_ip_host(header_string(headers["Host"] or headers["host"])) then
        st[602], st.twin_hit = "IP_HOST", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_IP_HOST", ttl, mode, RULE_IDS.rule_ip_host) then goto done end
      end
    end
  end

  -- ── 12) Control chars ─────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_ctrl_chars, "logonly")
    if mode ~= "disabled" and not spare[601] then
      -- NATIVE: stage 3 (CFG.native_source[601]), cfm_waf_native_request.lua.
      st[601] = false
      if said[601] or det.detect_ctrl_chars(args, body, headers, uri) then
        st[601], st.twin_hit = "CTRL_CHARS", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CTRL_CHARS", ttl, mode, RULE_IDS.rule_ctrl_chars) then goto done end
      end
    end
  end

  -- ── 13) SSRF protocol schemes + IP obfuscation ───────────────────────────
  do
    local mode = rule_mode(CFG.rule_ssrf, "challenge")
    if mode ~= "disabled" and not spare[701] then
      local tag = said[701]
      local admin = uri:find("^/wp%-admin/", 1, false) ~= nil
      if tag == nil then
        tag = det.detect_ssrf_proto(args, body, get_norm_ab())
        -- less what ordinary content carries
        if tag then tag = det.ssrf_proto_tag(tag, get_norm_ab(), admin) end
      end
      -- WP All Import (`pmxi-*`), WPvivid, UpdraftPlus, BackWPup, and
      -- similar plugins legitimately store `ftp://` URLs as plugin
      -- configuration. The admin then revisits those settings pages and
      -- the saved URL is echoed in query strings / hidden form fields,
      -- which trips SSRF_FTP — but the FTP URL is plugin state, not an
      -- attacker-controlled fetch target. Suppress that one tag on
      -- /wp-admin/ paths; the other SSRF tags (FILE, GOPHER, DICT,
      -- LDAP, TFTP, STRATUM, SFTP, IP-obfuscation flavours) still fire
      -- because no benign WP plugin stores those.
      if admin and tag == "SSRF_FTP" then tag = nil end
      -- NATIVE: stage 3 (CFG.native_source[701]), cfm_waf_native_request.lua.
      st[701] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SSRF:" .. tag, ttl, mode, RULE_IDS.rule_ssrf) then goto done end
      end
    end
  end

  -- (14, JS prototype pollution, runs late with the held block rules: see
  -- "JS prototype pollution (303)" before traversal.)

  -- ── 15) Raw PHP webshell body (scored) ───────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_webshell_body, "logonly")
    -- Not where code is what the request saves (Code Snippets' and String Locator's
    -- REST routes), as 417. For a logged-in visitor of wp-admin the rule's challenge, as
    -- before it blocked (after clearance a 403, the family being high-risk).
    if mode == "block" and uri:find("/wp-admin/", 1, true)
       and lower(cookie):find("wordpress_logged_in_", 1, true) then
      mode = "challenge_v2"
    end
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local head_tag
      -- NATIVE: stage 3 (CFG.native_source[404]), as 434 below.
      do
        local rid = RULE_IDS.rule_php_webshell_body
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          head_tag = native_decide(rid, det.detect_php_webshell_body(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_webshell_body_why, body)
        end
      end
      -- 417 (late, below) reads the whole body only when the head scored
      -- nothing, and a short body only where the head could not read it.
      st.php_body_head_read = true
      st.php_body_head_hit = head_tag ~= nil
      if head_tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_PHP_WEBSHELL_BODY:" .. head_tag, ttl, mode, RULE_IDS.rule_php_webshell_body) then goto done end
      end
    end
  end

  -- ── 16) Script / JS obfuscation scorer (raw POST body) ───────────────────
  do
    local mode = rule_mode(CFG.rule_script_obfuscation, "logonly")
    if mode ~= "disabled" and body_inspect_ok then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[405]), as 434 below.
      do
        local rid = RULE_IDS.rule_script_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_script_obfuscation(body, headers), native_tag_obf, headers, ctx.host, uri,
            skipped, det.script_obfuscation_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SCRIPT_OBFUSCATION:" .. tag, ttl, mode, RULE_IDS.rule_script_obfuscation) then goto done end
      end
    end
  end

  -- ── CVE) Named-vulnerability fingerprints ────────────────────────────────
  -- Run BEFORE the generic upload rules (17/18) so the CVE reason wins
  -- attribution over WAF_UPLOAD_* for the same request. Exact shapes only.
  do
    local mode = rule_mode(CFG.rule_cve_simple_file_list_upload, "block")
    if mode ~= "disabled" and not spare[10001] and body_inspect_ok then
      local tag = said[10001]
      if tag == nil then tag = det.detect_cve_simple_file_list_upload(uri, m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10001]), cfm_waf_native_request.lua.
      st[10001] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        -- One detector covers CVE-2025-34085 AND CVE-2020-36847 (same plugin/
        -- endpoints/exploit); the reason carries the campaign-primary CVE
        -- (2025-34085). Per-CVE metadata (WAFRule.CVEs) can carry both later.
        if record("WAF_CVE:CVE_2025_34085:SIMPLE_FILE_LIST:" .. tag, ttl, mode, RULE_IDS.rule_cve_simple_file_list_upload) then goto done end
      end
    end
  end

  do
    local mode = rule_mode(CFG.rule_cve_joomla_jce_profile_import, "block")
    if mode ~= "disabled" and not spare[10002] and body_inspect_ok then
      local tag = said[10002]
      if tag == nil then tag = det.detect_cve_joomla_jce_profile_import(uri, m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10002]), cfm_waf_native_request.lua.
      st[10002] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_48907:JOOMLA_JCE:" .. tag, ttl, mode, RULE_IDS.rule_cve_joomla_jce_profile_import) then goto done end
      end
    end
  end

  do
    local mode = rule_mode(CFG.rule_cve_ninja_forms_fu_upload, "block")
    if mode ~= "disabled" and not spare[10003] and body_inspect_ok then
      local tag = said[10003]
      if tag == nil then tag = det.detect_cve_ninja_forms_fu_upload(uri, m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10003]), cfm_waf_native_request.lua.
      st[10003] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_0740:NINJA_FORMS:" .. tag, ttl, mode, RULE_IDS.rule_cve_ninja_forms_fu_upload) then goto done end
      end
    end
  end

  -- Elementor Pro Forms unauth upload -> RCE (CVE-2026-32475). Runs BEFORE the
  -- generic upload rules (17/18) so the CVE reason wins attribution over
  -- WAF_UPLOAD_* for the same request.
  do
    local mode = rule_mode(CFG.rule_cve_elementor_pro_form_upload, "block")
    if mode ~= "disabled" and not spare[10016] and body_inspect_ok then
      local tag = said[10016]
      if tag == nil then tag = det.detect_cve_elementor_pro_form_upload(uri, m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10016]), cfm_waf_native_request.lua.
      st[10016] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_32475:ELEMENTOR_PRO:" .. tag, ttl, mode, RULE_IDS.rule_cve_elementor_pro_form_upload) then goto done end
      end
    end
  end

  -- WordPress core page-template traversal (CVE-2026-87902) — the `pagename`
  -- query-var leg. Runs well before the traversal steps (101/103, last) so a
  -- `pagename=` traversal is attributed to the CVE, which is armed (ban + alert)
  -- where WAF_TRAVERSAL is held. All methods: WP takes pagename from GET or POST.
  do
    local mode = rule_mode(CFG.rule_cve_wp_pagename_traversal, "block")
    if mode ~= "disabled" and not spare[10017] then
      local tag = said[10017]
      if tag == nil then tag = det.detect_cve_wp_pagename_traversal(uri, m_lower, args, body, headers, get_norm_ab(), get_php_fields) end
      -- NATIVE: stage 3 (CFG.native_source[10017]), cfm_waf_native_request.lua.
      st[10017] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_87902:WORDPRESS:" .. tag, ttl, mode, RULE_IDS.rule_cve_wp_pagename_traversal) then goto done end
      end
    end
  end

  -- Fabrik list-filter eval (CVE-2026-67282), block since 2026-11-17.
  -- EVAL_ZERO is recorded logonly whatever the mode: `[eval]=0` is what
  -- Fabrik's own filter form posts, and it runs nothing.
  do
    local mode = rule_mode(CFG.rule_cve_fabrik_listfilter_eval, "logonly")
    if mode ~= "disabled" and not spare[10029] then
      local tag = said[10029]
      if tag == nil then tag = det.detect_cve_fabrik_listfilter_eval(uri, m_lower, args, body, headers, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[10029]), cfm_waf_native_request.lua.
      st[10029] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_67282:FABRIK:" .. tag, ttl, mode, RULE_IDS.rule_cve_fabrik_listfilter_eval) then goto done end
      end
    end
  end

  -- ── 17) Upload filename extension blacklist ───────────────────────────────
  do
    local mode = rule_mode(CFG.rule_upload_filename, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[401]), as 402 below. The
      -- engine says what kind of name it is, the Lua the name too: the kinds are
      -- compared, and the hit keeps the Lua's words where both say the same.
      do
        local rid = RULE_IDS.rule_upload_filename
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_applies(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          tag = det.detect_upload_filename(body, headers)
          if compared then
            local kind = det.upload_filename_kind(tag)
            local said = native_decide(rid, kind, native_tag_same, headers, ctx.host, uri,
              skipped, det.upload_filename_why, body)
            if said ~= kind then tag = said end
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_FNAME:" .. tag, ttl, mode, RULE_IDS.rule_upload_filename) then goto done end
      end
    end
  end

  -- ── 17b) Webshell PHP compressed inside an uploaded ZIP ───────────────────
  -- Same WAF_UPLOAD_FNAME family as rule 401 ("the upload's effective filename
  -- is a webshell"), but reads names out of the ZIP directory so a `.php` hidden
  -- inside an `ico*.zip` is caught. Scoped by a POSITIVE allowlist to JOOMLA
  -- media-asset uploads (option=com_ + task=asset.upload*): plugin/theme/
  -- extension/backup archives legitimately contain PHP and go elsewhere, and the
  -- option=com_ requirement means WordPress/OpenCart/Magento/PrestaShop/Drupal
  -- can't match. See is_php_hostile_asset_upload. Runs at `block` (CFG): on these
  -- endpoints a PHP-bearing zip is unambiguously a webshell drop.
  do
    local mode = rule_mode(CFG.rule_upload_archive_php, "logonly")
    if mode ~= "disabled" and body_inspect_ok and php_hostile_asset_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[414]), as 401 above. The
      -- engine reads every upload's zip: only here does its answer mean a webshell.
      do
        local rid = RULE_IDS.rule_upload_archive_php
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_applies(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          tag = det.detect_upload_archive_php(body, headers)
          if compared then
            local kind = det.upload_archive_kind(tag)
            local said = native_decide(rid, kind, native_tag_same, headers, ctx.host, uri,
              skipped, det.upload_archive_php_why, body)
            if said ~= kind then tag = said end
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_FNAME:" .. tag, ttl, mode, RULE_IDS.rule_upload_archive_php) then goto done end
      end
    end
  end

  -- ── 18) Upload content / webshell byte scan ───────────────────────────────
  do
    local mode = rule_mode(CFG.rule_upload_content, "logonly")
    if mode ~= "disabled"
       and body_inspect_ok
       and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[402]): cfm-edge's engine
      -- (engine 2) answers the same question from the same 2 KB, and from the
      -- file parts its own scanner found. The Lua stands behind it (NATIVE-WAF.md). Only
      -- a request past 402's Content-Type gate is compared: on any other both
      -- say nothing, and that is no evidence.
      do
        local rid = RULE_IDS.rule_upload_content
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_applies(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          tag = det.detect_upload_content(body, headers)
          if compared then
            tag = native_decide(rid, tag, native_tag_same, headers, ctx.host, uri,
              skipped, det.upload_content_why, body)
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, RULE_IDS.rule_upload_content) then goto done end
      end
    end
  end

  -- ── 19) Upload obfuscation scorer (multipart file content) ───────────────
  do
    local mode = rule_mode(CFG.rule_upload_obfuscation, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[403]), as 434 below.
      do
        local rid = RULE_IDS.rule_upload_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_upload_obfuscation(body, headers), native_tag_obf, headers, ctx.host, uri,
            skipped, det.upload_obfuscation_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_OBFUSCATION:" .. tag, ttl, mode, RULE_IDS.rule_upload_obfuscation) then goto done end
      end
    end
  end

  -- ── 20) XSS ───────────────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_xss, "challenge")
    if mode ~= "disabled" and not spare[302] then
      -- NATIVE: stage 3 (CFG.native_source[302]), cfm_waf_native_request.lua.
      st[302] = (said[302] or det.detect_xss(uri, args, get_scan_ua_nodata())) and "XSS" or false
      if st[302] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_XSS", ttl, mode, RULE_IDS.rule_xss) then goto done end
      end
    end
  end

  -- ── 21) SQLi (+ SQL comment bypass) ──────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_sqli, "challenge")
    if mode ~= "disabled" and not spare[301] then
      -- URI + query args (cheap, every request).
      local hit = said[301] or det.detect_sqli(get_sqli_ua())
      -- The probe shapes measured on the fleet's queries (2026-11-18):
      -- path + query only, never the body.
        or det.detect_sqli_probe(get_sqli_ua())
      -- Plus the POST body: form-field SQLi (e.g. a WHMCS ticket subject/
      -- message submitted as application/x-www-form-urlencoded) lands in
      -- the body, which uri+args does not cover. get_sqli_ab reuses the
      -- already-budgeted args+body scan string (get_norm_ab) and memoizes the
      -- comment-strip so the three SQLi rules share it (F30b).
      if not hit and body_inspect_ok then
        hit = det.detect_sqli(get_sqli_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[301]), cfm_waf_native_request.lua.
      st[301] = false
      if hit then
        st[301], st.twin_hit = "SQLI", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SQLI", ttl, mode, RULE_IDS.rule_sqli) then goto done end
      end
    end
  end

  -- ── 21b) SQLi blind-family lexical tokens (separate rule, block) ──────────
  -- benchmark( / extractvalue( / updatexml( / floor(rand( / randomblob( and
  -- "or sleep(" / "and sleep(" are valid SQLi primitives but also collide
  -- case-insensitively with legitimate code/content (XML parsers, PHP,
  -- minified JS, shell prose). The rule completed logonly + challenge burn-in
  -- cleanly and is block-tier as of 2026-08-23. Same uri+args then POST-body
  -- scan; per-vhost exclusions and explicit operator overrides still apply.
  do
    local mode = rule_mode(CFG.rule_sqli_blind_lexical, "block")
    if mode ~= "disabled" and not spare[309] then
      local hit = said[309] or det.detect_sqli_blind_lexical(get_sqli_ua())
      if not hit and body_inspect_ok then
        hit = det.detect_sqli_blind_lexical(get_sqli_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[309]), cfm_waf_native_request.lua.
      st[309] = false
      if hit then
        st[309], st.twin_hit = "SQLI_LEXICAL", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SQLI_LEXICAL", ttl, mode, RULE_IDS.rule_sqli_blind_lexical) then goto done end
      end
    end
  end

  -- (21bb, obfuscated UNION variants (319), runs late with the held block
  -- rules: see "Obfuscated UNION variants (319)" before traversal.)

  -- (21c, SQLi shapes (334), probe markers (335) and scanner User-Agents (336),
  -- is recorded at ::done::, after every other rule: see there.)

  -- ── 21c) Superglobal / variable-override probe (logonly) ──────────────────
  -- A request param KEY named like a PHP superglobal (_GET/_POST/_SERVER/
  -- GLOBALS/…) is a PHP variable-poisoning attempt (extract()/register_globals
  -- patterns). Clean-room addition from the NinjaFirewall gap analysis; ships
  -- `logonly` so it surfaces in the WAF FP review before any enforcement.
  do
    local mode = rule_mode(CFG.rule_superglobal_override, "logonly")
    if mode ~= "disabled" and not spare[318] then
      local tag = said[318]
      if tag == nil then tag = det.detect_superglobal_override(uri, args, get_scan_ua()) end
      if not tag and body_inspect_ok then
        tag = det.detect_superglobal_override(uri, args, get_norm_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[318]), cfm_waf_native_request.lua.
      st[318] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SUPERGLOBAL:" .. tag, ttl, mode, RULE_IDS.rule_superglobal_override) then goto done end
      end
    end
  end

  -- ── 22) XXE (307, block, armed) ───────────────────────────────────────────
  -- Block since 2026-11-17; its ban was held through a burn-in (2026-11-17 to
  -- 2026-11-24, in the late group then) and is armed since 2026-11-24: 220 hits
  -- / 91 IPs in 5.5 days on 8 nodes, every one XXE_SYSTEM from datacenter
  -- scanners, 0 GR/CY. Armed, it runs here again, before every held block rule.
  do
    local mode = rule_mode(CFG.rule_xxe, "logonly")
    if mode ~= "disabled" and not spare[307] and body_inspect_ok then
      local by = said[307]
      local tag = by and by:match("^[^+]*")
      if by == nil then tag = det.detect_xxe(body, headers) end
      -- The detector is loose (a DOCTYPE and the word `system` anywhere; an
      -- ENTITY and `public` anywhere): an Illustrator SVG's internal
      -- entities match it. A block needs an external entity declaration
      -- (`<!ENTITY x SYSTEM "…">` / `PUBLIC "…"`); the rest stays challenge_v2.
      local external
      if by then external = by ~= tag else external = tag and det.xxe_external_entity(body) end
      -- NATIVE: stage 3 (CFG.native_source[307]), cfm_waf_native_request.lua.
      st[307] = tag and (external and tag .. "+EXTERNAL" or tag) or false
      if tag then st.twin_hit = true end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_XXE:" .. tag, ttl, mode, RULE_IDS.rule_xxe) then goto done end
      end
    end
  end

  -- ── 23) CRLF / HTTP response splitting ───────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_crlf_injection, "logonly")
    if mode ~= "disabled" and not spare[605] then
      local tag = said[605]
      if tag == nil then tag = det.detect_crlf_injection(args, body) end
      -- NATIVE: stage 3 (CFG.native_source[605]), cfm_waf_native_request.lua.
      st[605] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CRLF:" .. tag, ttl, mode, RULE_IDS.rule_crlf_injection) then goto done end
      end
    end
  end

  -- ── 24) HTTP request smuggling ────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_http_smuggling, "logonly")
    if mode ~= "disabled" and not spare[606] then
      local tag = said[606]
      if tag == nil then tag = det.detect_http_smuggling(args, body) end
      -- NATIVE: stage 3 (CFG.native_source[606]), cfm_waf_native_request.lua.
      st[606] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HTTP_SMUGGLING:" .. tag, ttl, mode, RULE_IDS.rule_http_smuggling) then goto done end
      end
    end
  end

  -- ── 25) WP-specific auth checks ──────────────────────────────────────────
  -- The three burst detectors below take a host for their counter key and
  -- are passed nil, so they count per client ACROSS vhosts (key host "-";
  -- a client is its address, an IPv6 one its /64: cfm_selfip.count_key). That
  -- is how the fleet's thresholds were tuned: these calls used to read an
  -- undeclared global `host`, always nil, and a per-vhost key would let a
  -- spray split across a server's vhosts stay under every threshold.
  do
    local mode = rule_mode(CFG.rule_auth_wp_checks, "challenge")
    if mode ~= "disabled" and not spare[502] then
      local tag, what, n = nil, said[502], nil
      local over
      if what then
        -- a HEAD counts, and is a hit from the threshold on, or by itself
        local certain = not what:find(":COUNTS$")
        tag = what:match("^[^:]*")
        if tag == "AUTH_WP_LOGIN_HEAD" and shdict then over = native_req.over(st.native, 502, ctx) else over = false end
        if tag == "AUTH_WP_LOGIN_HEAD" and not over and not certain then tag = nil end
      end
      if over == nil then -- not the engine's to say, or it could not count: the Lua does
        tag, what, n = det.detect_wp_login_probe(uri, method, headers, ip, nil, shdict)
      end
      -- NATIVE: stage 3 (CFG.native_source[502]), cfm_waf_native_request.lua.
      st[502] = what or false
      if what then
        st.twin_hit, st.count = true, st.count or {}
        st.count[502] = n
      end
      if tag == "AUTH_WP_LOGIN_HEAD" then
        local ttl = CFG.auth_wp_login_head_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_auth_wp_checks) then goto done end
      elseif tag == "AUTH_WP_LOGIN_NO_UA_REF" then
        local ttl = CFG.auth_wp_login_noua_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_auth_wp_checks) then goto done end
      end
    end
  end


  -- ── 26) XML-RPC strong body signatures ───────────────────────────────────
  do
    local xtag, real_pingback = nil, false
    if said[510] ~= nil then
      xtag = said[510] or said[511]
      real_pingback = xtag ~= nil and xtag:find(":REAL$") ~= nil
      xtag = xtag and xtag:match("^[^:]*")
    elseif not spare[510] and not det.is_known_legit_xmlrpc(uri, args, headers, body, ip) then
      xtag, real_pingback = det.detect_xmlrpc_probe(uri, method, body, ip, args, headers)
    end
    -- NATIVE: stage 3 (CFG.native_source[510] / [511]), cfm_waf_native_request.lua.
    if rule_mode(CFG.rule_xmlrpc_multicall, "block") ~= "disabled" then st[510] = false end
    if rule_mode(CFG.rule_xmlrpc_pingback, "block") ~= "disabled" then st[511] = false end
    if xtag then
      st.twin_hit = true
      if xtag == "AUTH_WP_XMLRPC_PINGBACK" then
        if st[511] == false then st[511] = xtag .. (real_pingback and ":REAL" or "") end
      elseif st[510] == false then
        st[510] = xtag
      end
    end

    if xtag == "AUTH_WP_XMLRPC_MULTICALL" then
      local mode = rule_mode(CFG.rule_xmlrpc_multicall, "block")
      if mode ~= "disabled" then
        local ttl = CFG.auth_xmlrpc_multicall_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. xtag, ttl, mode, RULE_IDS.rule_xmlrpc_multicall) then goto done end
      end
    elseif xtag == "AUTH_WP_XMLRPC_PINGBACK" then
      local mode = rule_mode(CFG.rule_xmlrpc_pingback, "block")
      if mode ~= "disabled" then
        -- A real pingback is a call WordPress (IXR) dispatches to
        -- pingback.ping: the LAST method name. The detector also fires on
        -- the words anywhere in the first 2 KB, which any XML-RPC call can
        -- carry as a param; such a request is still a 511 block, but it
        -- counts toward 512 below and keeps the long IP block, or adding the
        -- words would buy a credential sprayer out of every ban now that
        -- 511's own is held.
        local ttl = CFG.auth_xmlrpc_pingback_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        local excluded = critical_only or (skip_rule_ids and skip_rule_ids[RULE_IDS.rule_xmlrpc_pingback])
        -- A real pingback that 511 STOPS here (block, challenge,
        -- challenge_v2; a server never solves a challenge) never reaches
        -- PHP. It stops this request only: its IP decision is block_ttl_sec
        -- (10 s), not the 30 min that 403'd / challenged every request from
        -- the sender's (shared hosting) server on every vhost here, and it
        -- skips 512 below (a block used to end evaluation before 512
        -- counted; a ban for a request that never ran is the incident this
        -- hold fixes). A pingback 511 lets through (logonly, excluded)
        -- reaches WordPress and counts toward 512 as it always did.
        if real_pingback and not excluded
           and (ACTION_SEVERITY[mode] or 0) > (ACTION_SEVERITY.logonly or 0) then
          ttl = CFG.block_ttl_sec or ttl
          st.pingback_skip_burst = true
        end
        -- A block is recorded late (see "XML-RPC pingback block, deferred"):
        -- its autoblock is held in code (RULE_511 = 0), and as the first
        -- block hit it would own the headline and shadow an armed rule on
        -- the same body (a serialized object, 329).
        if mode == "block" and not excluded then
          st.xmlrpc_pingback = { reason = "WAF_AUTH_BURST:" .. xtag, ttl = ttl }
        else
          record("WAF_AUTH_BURST:" .. xtag, ttl, mode, RULE_IDS.rule_xmlrpc_pingback)
        end
      end
    elseif xtag == "AUTH_WP_XMLRPC_HIDDEN_METHOD" then
      -- A ≥32 KB call with no method name in the part the edge reads
      -- (padding past waf_body_max_len). New (2026-10-09): reported under
      -- 510 at logonly whatever 510's mode, for a burn-in before it blocks.
      if rule_mode(CFG.rule_xmlrpc_multicall, "block") ~= "disabled" then
        record("WAF_AUTH_BURST:" .. xtag, CFG.default_ttl_sec, "logonly", RULE_IDS.rule_xmlrpc_multicall)
      end
    end
  end


  -- ── 27) Generic XML-RPC POST burst ───────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_xmlrpc_post_burst, "block")
    if mode ~= "disabled" and not spare[512] and not st.pingback_skip_burst then
      local tag, what, n = nil, said[512], nil
      local over
      if what then
        if shdict then over = native_req.over(st.native, 512, ctx) else over = false end
        tag = over and what or nil
      end
      if over == nil then -- not the engine's to say, or it could not count: the Lua does
        tag, what, n = det.detect_xmlrpc_post_burst(ip, nil, uri, method, shdict, args, headers, body)
      end
      -- NATIVE: stage 3 (CFG.native_source[512]), cfm_waf_native_request.lua.
      if shdict then st[512] = what or false end
      if what then
        st.twin_hit, st.count = true, st.count or {}
        st.count[512] = n
      end
      if tag then
        local ttl = CFG.xmlrpc_post_ttl_sec or CFG.auth_ttl_sec or CFG.default_ttl_sec
        if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_xmlrpc_post_burst) then goto done end
      end
    end
  end

  -- ── 28) Generic auth endpoint burst ──────────────────────────────────────
  -- Counts credential submissions (detect_auth_burst). It used to skip every
  -- request whose client IP is the TCP peer, i.e. every direct client: the
  -- rule ran only behind a trusted proxy (Cloudflare). Direct clients now
  -- count too, capped at auth_burst_direct_mode (challenge_v2 since
  -- 2026-10-13, after a logonly burn-in). Proxied clients keep the rule's
  -- mode. The panel ports read no body (ctx.body_unread), so it never runs
  -- there, as before; cPanel's own login_log detector
  -- (internal/detectors/cpanel) bans failures.
  do
    local mode = rule_mode(CFG.rule_auth_burst, "challenge")
    if mode ~= "disabled" and not ctx.body_unread then
      local peer = ctx.peer or ""
      if peer == "" or ip == peer then
        -- An unknown value (a typo) is logonly, never a silent "disabled".
        local cap = CFG.auth_burst_direct_mode
        if not ACTION_SEVERITY[cap] then cap = "logonly" end
        if ACTION_SEVERITY[cap] < (ACTION_SEVERITY[mode] or 0) then mode = cap end
      end
      if mode ~= "disabled" and not spare[501] then
        local tag, what, n = nil, said[501], nil
        local over
        if what then
          if shdict then over = native_req.over(st.native, 501, ctx) else over = false end
          tag = over and what or nil
        end
        if over == nil then -- not the engine's to say, or it could not count: the Lua does
          tag, what, n = det.detect_auth_burst(ip, nil, uri, method, shdict, args, body, headers)
        end
        -- NATIVE: stage 3 (CFG.native_source[501]), cfm_waf_native_request.lua.
        if shdict then st[501] = what or false end
        if what then
          st.twin_hit, st.count = true, st.count or {}
          st.count[501] = n
        end
        if tag then
          local ttl = CFG.auth_ttl_sec or CFG.default_ttl_sec
          if record("WAF_AUTH_BURST:" .. tag, ttl, mode, RULE_IDS.rule_auth_burst) then goto done end
        end
      end
    end
  end

  -- ── 29) Suspicious command parameter keys ─────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_cmd_params, "logonly")
    if mode ~= "disabled" and not spare[310] then
      local tag = said[310]
      if tag == nil then tag = det.detect_cmd_param_key(args, get_norm_args(), uri) end
      -- NATIVE: stage 3 (CFG.native_source[310]), cfm_waf_native_request.lua.
      st[310] = tag or false
      if tag then
        st.twin_hit = true
        record("WAF_CMD_PARAM:" .. tag, (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec, mode, RULE_IDS.rule_cmd_params)
      end
    end
  end

  -- ── 30) Suspicious payload markers ───────────────────────────────────────
  if not spare[312] then
    local tag = said[312] or said[313] or said[314] or said[315] or said[316] or said[317]
    if tag == nil then tag = det.detect_cmd_payload(args, get_norm_args()) end
    -- NATIVE: stage 3 (CFG.native_source[312] to [317], a rule for each tag),
    -- cfm_waf_native_request.lua. The one function runs at any mode, so all six have an answer.
    st[312], st[313], st[314], st[315], st[316], st[317] = false, false, false, false, false, false
    if tag then
      st[rule_id_for_cmd_payload(tag)] = tag
      st.twin_hit = true
      local mode = cmd_payload_mode(tag)
      if mode ~= "disabled" then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CMD_PAYLOAD:" .. tag, ttl, mode, rule_id_for_cmd_payload(tag)) then goto done end
      end
    end
  end

  -- ── 30b) A shell redirection in the query (339, logonly) ─────────────────
  do
    local mode = rule_mode(CFG.rule_cmd_payload_shell_redirect, "logonly")
    if mode ~= "disabled" and not spare[339] then
      local tag = said[339]
      if tag == nil then tag = det.detect_query_shell_redirect(get_norm_args_wide()) end
      -- NATIVE: stage 3 (CFG.native_source[339]), cfm_waf_native_request.lua.
      st[339] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CMD_PAYLOAD:" .. tag, ttl, mode, RULE_IDS.rule_cmd_payload_shell_redirect) then goto done end
      end
    end
  end

  -- ── 31) Debug toggles ─────────────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_debug_toggles, "logonly")
    if mode ~= "disabled" and not spare[801] then
      local tag = said[801]
      if tag == nil then tag = det.detect_debug_toggles(args, get_norm_args()) end
      -- NATIVE: stage 3 (CFG.native_source[801]), cfm_waf_native_request.lua.
      st[801] = tag or false
      if tag then
        st.twin_hit = true
        if record("WAF_DEBUG_TOGGLE:" .. tag, CFG.default_ttl_sec, mode, RULE_IDS.rule_debug_toggles) then goto done end
      end
    end
  end

  -- ── 31b) Unauth PHP object injection → WAF_RCE (armed block) ───────────────
  -- Runs BEFORE the serialize rule (32) so an UNAUTHENTICATED object marker gets
  -- the hard WAF_RCE block+ban; an AUTHENTICATED one falls through to rule 32's
  -- WAF_SERIALIZE challenge. Scans args AND body incl. base64 — wider than rule
  -- 32 (args-only). Legit serialized blobs (WooCommerce/Elementor/WPML) ride
  -- authenticated admin-ajax, so a request carrying a wordpress_logged_in_
  -- cookie is NOT enforced here. It used to skip the rule outright, which made
  -- the cookie a free bypass: the edge cannot check it (no WordPress secret),
  -- any client can send one, and a non-WordPress app (Magento: the SessionReaper
  -- upload, 2026-12-04) ignores it. Since 2026-12-05 such a request is scanned
  -- and is rule 333's, tag suffix `:WP_LOGGED_IN` (a logonly shadow until
  -- 2026-12-07, 0 hits in 48 h; block since, its ban held). Its block is
  -- deferred to the late group (st.php_obj_cookie; at ::done:: if an
  -- earlier block ended the check), so it never takes the headline or the
  -- ban from an armed hit. A path exemption was rejected: Magento routes
  -- extra path segments as parameters, so `/wp-admin/` can be appended to
  -- any route.
  -- Akeeba Restore endpoints (Joomla core update / Akeeba Backup restore) are
  -- excluded: they legitimately POST a base64 serialized `factory` object every
  -- extraction step, indistinguishable by shape from an attack (FP 2026-07-17).
  -- So is the same extraction reached through the front controller by Joomla
  -- 5.4+'s automated updates (index.php?jautoupdate=1) — keyed on the payload,
  -- not the route (FP 2026-09-21; see is_joomla_autoupdate_request).
  do
    local mode = rule_mode(CFG.rule_php_object_injection, "block")
    local mode_cookie = rule_mode(CFG.rule_php_object_injection_wp_cookie, "block")
    local wp_cookie = lower(cookie):find("wordpress_logged_in_", 1, true) ~= nil
    -- 333 is never stronger than 329: an operator's 329 exclude (per vhost,
    -- a site owner's rule exclude) or a weaker 329 mode silenced the cookie
    -- case before 333 existed, and must still.
    if skip_rule_ids and skip_rule_ids[RULE_IDS.rule_php_object_injection] then
      mode_cookie = "disabled"
    elseif (ACTION_SEVERITY[mode] or 0) < (ACTION_SEVERITY[mode_cookie] or 0) then
      mode_cookie = mode
    end
    -- NATIVE: stage 3 (CFG.native_source[329] / [333]), cfm_waf_native_request.lua.
    if mode ~= "disabled" then st[329] = false end
    if mode_cookie ~= "disabled" then st[333] = false end
    if ((wp_cookie and mode_cookie ~= "disabled") or (not wp_cookie and mode ~= "disabled"))
       and not spare[329]
       and not det.is_akeeba_restore_endpoint(uri)
       and not det.is_joomla_autoupdate_request(uri, args, body, headers) then
      local tag = said[wp_cookie and 333 or 329]
      if tag == nil then
        tag = det.detect_php_object_injection(get_norm_ab(), args, body)
        -- WP All Import's upload of a product export (333 only: 329's request
        -- has no login, so it is not the plugin's screen).
        if tag and wp_cookie and det.is_wp_all_import_upload(uri, m_lower, args, body, headers) then tag = nil end
      end
      if tag then st[wp_cookie and 333 or 329], st.twin_hit = tag, true end
      if tag and wp_cookie then
        -- Rule 333. A block is deferred (late group / ::done::); a logonly
        -- or challenge mode is recorded at ::done::, last: as the first
        -- logonly hit it would take the headline (and the push) from every
        -- later logonly rule.
        st.php_obj_cookie = {
          reason = "WAF_RCE:PHP_OBJECT_INJECTION:" .. tag .. ":WP_LOGGED_IN",
          ttl = (mode_cookie == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec,
          action = mode_cookie,
        }
        tag = nil
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:PHP_OBJECT_INJECTION:" .. tag, ttl, mode, RULE_IDS.rule_php_object_injection) then goto done end
      end
    end
  end

  -- ── 32) PHP serialize markers ─────────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_serialize, "logonly")
    if mode ~= "disabled" and not spare[306] then
      local tag = said[306]
      if tag == nil then tag = det.detect_php_serialize(args, get_norm_args_wide()) end
      -- NATIVE: stage 3 (CFG.native_source[306]), cfm_waf_native_request.lua.
      st[306] = tag or false
      if tag then
        st.twin_hit = true
        if record("WAF_SERIALIZE:" .. tag, CFG.default_ttl_sec, mode, RULE_IDS.rule_serialize) then goto done end
      end
    end
  end

  -- ── 33) Base64 POST body scanner ──────────────────────────────────────────
  do
    local mode = rule_mode(CFG.rule_b64_injection, "logonly")
    if mode ~= "disabled" and not spare[304] and body_inspect_ok then
      local tag = said[304]
      if tag == nil then tag = det.detect_b64_injection(body) end
      -- NATIVE: stage 3 (CFG.native_source[304]), cfm_waf_native_request.lua.
      st[304] = tag or false
      if tag then
        st.twin_hit = true
        -- F13: the B64_OBJ_INJECT sub-rule was dead (a Lua `%b` balanced-match
        -- typo) until this release. Reviving a previously-silent sub-rule straight
        -- into the scanner's challenge tier could FP-challenge legit apps that
        -- base64(serialize($obj)) into a POST body, so this ONE tag burns in at
        -- logonly first (cap the effective mode at logonly). Promote to challenge
        -- after watching hit-rates. Mirrors the F11 rule-438 burn-in split.
        -- `mode ~= "disabled"` already gates the outer block, so disabling rule 304
        -- still silences this tag too. Safe against tier-downgrade: the detector
        -- returns B64_OBJ_INJECT only as a DEFERRED fallback (see
        -- detect_b64_injection), so a hostile sibling (eval/system/union-select)
        -- anywhere in the body always wins first and keeps the rule's real tier —
        -- an object marker can't be used to shadow it down to logonly.
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_B64_INJECT:" .. tag, ttl, mode, RULE_IDS.rule_b64_injection) then goto done end
      end
    end
  end

  -- ── 33b) A payload under a second base64 layer (338, logonly) ────────────
  do
    local mode = rule_mode(CFG.rule_b64_nested, "logonly")
    if mode ~= "disabled" and not spare[338] then
      local tag = said[338]
      if tag == nil then tag = det.detect_b64_nested(m_lower, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[338]), cfm_waf_native_request.lua.
      st[338] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_B64_INJECT:" .. tag, ttl, mode, RULE_IDS.rule_b64_nested) then goto done end
      end
    end
  end

  -- ── 34) Webshell drop path (W1) ──────────────────────────────────────────
  -- URI basename matches a known webshell name. Two confidence tiers share one
  -- detector: proper-noun names (c99.php, r57.php, wso.php, b374k.php …) route to
  -- rule 413 (block, near-zero legit use); generic/ambiguous names (shell.php,
  -- x.php, adminer.php, alfa.php …) route to rule 410 (challenge for uncleared
  -- clients; a dropper is stopped). The rule_mode legacy-boolean fallback MUST
  -- match each rule's real default (block / challenge), or a `= true` config
  -- would silently downgrade the rule.
  do
    local mode_known = rule_mode(CFG.rule_webshell_path_known, "block")
    local mode_amb   = rule_mode(CFG.rule_webshell_path, "challenge")
    if (mode_known ~= "disabled" or mode_amb ~= "disabled") and not spare[410] then
      local tag, is_known = said[413] or said[410], said[413]
      if tag == nil then tag, is_known = det.detect_webshell_path(uri) end
      -- NATIVE: stage 3 (CFG.native_source[410] / [413]), cfm_waf_native_request.lua.
      st[410], st[413] = tag and not is_known and tag or false, tag and is_known and tag or false
      if tag then
        st.twin_hit = true
        local mode = is_known and mode_known or mode_amb
        local rid  = is_known and RULE_IDS.rule_webshell_path_known or RULE_IDS.rule_webshell_path
        if mode ~= "disabled" then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if tag:find("^TOOL:") then -- recorded last, as 10045's TOKEN: low-risk after clearance
            st.owner_tool = { reason = "WAF_WEBSHELL:" .. tag, ttl = ttl, action = mode }
          elseif record("WAF_WEBSHELL:" .. tag, ttl, mode, rid) then goto done end
        end
      end
    end
  end

  -- ── 35) Reverse shell payload (R1) ───────────────────────────────────────
  -- Literal reverse-shell strings in URI/args/body (bash -i >& /dev/tcp/,
  -- python -c 'import socket', socat tcp-connect …). Family WAF_RCE so it
  -- shares the high-risk routing of rule_rce; distinct rule_id 322 keeps
  -- hit-rate counters and per-vhost exclusions independent.
  do
    local mode = rule_mode(CFG.rule_reverse_shell, "logonly")
    if mode ~= "disabled" and not spare[322] then
      local tag = said[322]
      if tag == nil then tag = det.detect_reverse_shell(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[322]), cfm_waf_native_request.lua.
      st[322] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:REVERSE_SHELL:" .. tag, ttl, mode, RULE_IDS.rule_reverse_shell) then goto done end
      end
    end
  end

  -- ── 36) Webshell ping fingerprint (B5) ───────────────────────────────────
  -- POST + empty UA + Content-Length:0 + URI ending in .php/.phtml/.phar.
  -- Pattern fingerprints C2 channels keeping a webshell warm; legit traffic
  -- almost never matches all four signals at once.
  do
    local mode = rule_mode(CFG.rule_webshell_ping, "logonly")
    if mode ~= "disabled" and not spare[411] then
      local tag = said[411]
      if tag == nil then tag = det.detect_webshell_ping(method, headers, uri) end
      -- NATIVE: stage 3 (CFG.native_source[411]), cfm_waf_native_request.lua.
      st[411] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_WEBSHELL:" .. tag, ttl, mode, RULE_IDS.rule_webshell_ping) then goto done end
      end
    end
  end

  -- ── 37) Persistence markers (R2) ─────────────────────────────────────────
  -- Cron / systemd persistence one-liners (`crontab -e`, `/etc/cron.d/`,
  -- `[Unit]…ExecStart=/`). Family WAF_RCE shares high-risk routing.
  do
    local mode = rule_mode(CFG.rule_persistence, "logonly")
    if mode ~= "disabled" and not spare[323] then
      local tag = said[323]
      if tag == nil then tag = det.detect_persistence(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[323]), cfm_waf_native_request.lua.
      st[323] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:PERSISTENCE:" .. tag, ttl, mode, RULE_IDS.rule_persistence) then goto done end
      end
    end
  end

  -- ── 38) Rootkit artifacts (R3) ───────────────────────────────────────────
  -- LD_PRELOAD / /etc/ld.so.preload / kernel-module insmod patterns.
  do
    local mode = rule_mode(CFG.rule_rootkit_artifacts, "logonly")
    if mode ~= "disabled" and not spare[324] then
      local tag = said[324]
      if tag == nil then tag = det.detect_rootkit_artifacts(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[324]), cfm_waf_native_request.lua.
      st[324] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:ROOTKIT:" .. tag, ttl, mode, RULE_IDS.rule_rootkit_artifacts) then goto done end
      end
    end
  end

  -- ── 39) LOLbins (R4) ─────────────────────────────────────────────────────
  -- Living-off-the-land binary invocations: certutil/bitsadmin downloaders,
  -- powershell -EncodedCommand. The IEX-WebClient downloader and TcpClient
  -- variants are intentionally NOT here — already in R1's REVERSE_SHELL
  -- table to avoid double-counting on the same hit.
  do
    local mode = rule_mode(CFG.rule_lolbin, "logonly")
    if mode ~= "disabled" and not spare[325] then
      local tag = said[325]
      if tag == nil then tag = det.detect_lolbin(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[325]), cfm_waf_native_request.lua.
      st[325] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:LOLBIN:" .. tag, ttl, mode, RULE_IDS.rule_lolbin) then goto done end
      end
    end
  end

  -- ── 40) Java deserialization (C2) ────────────────────────────────────────
  -- Detects ObjectOutputStream payloads by their stable wire-format prefix:
  -- raw bytes 0xAC 0xED 0x00 0x05, base64 prefix "rO0AB", or "aced0005" hex.
  -- These are how RCE chains (Commons Collections, Spring Framework, JBoss
  -- Richfaces — CVE-2015-7501 / -2017-9805 / -2017-12149 / -2019-2725)
  -- arrive over HTTP. PHP serialize is a separate rule (306).
  do
    local mode = rule_mode(CFG.rule_java_deserialize, "logonly")
    if mode ~= "disabled" and not spare[326] then
      local tag = said[326]
      if tag == nil then tag = det.detect_java_deserialize(headers, args, body) end
      -- NATIVE: stage 3 (CFG.native_source[326]), cfm_waf_native_request.lua.
      st[326] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:JAVA_DESERIALIZE:" .. tag, ttl, mode, RULE_IDS.rule_java_deserialize) then goto done end
      end
    end
  end

  -- ── 41) C2 / paste-tunnel hostnames (X1) ─────────────────────────────────
  -- Body or args carries an exfil-friendly hostname (pastebin.com/raw/,
  -- webhook.site, ngrok.io, transfer.sh, …). Family WAF_C2 is distinct from
  -- WAF_SSRF (rule 701) — SSRF is about scheme abuse, C2 is about specific
  -- hostnames known to host attacker infrastructure.
  do
    local mode = rule_mode(CFG.rule_c2_tunnel, "logonly")
    if mode ~= "disabled" and not spare[702] then
      local tag = said[702]
      if tag == nil then
        -- The query-only tokens (raw GitHub / Gist) read the query to the same
        -- cap get_norm_ab gives it (the body budget or the request-line budget,
        -- whichever is larger), not max_scan_len: 2 KB of query padding must not
        -- push the URL out of reach.
        local na = get_norm_args()
        if #(args or "") > CFG.max_scan_len then
          local acap = util.body_budget(headers)
          local ucap = util.uri_scan_cap()
          if ucap > acap then acap = ucap end
          if acap > CFG.max_scan_len then na = normalize(cap(args, acap)) end
        end
        tag = det.detect_c2_tunnel(args, body, get_norm_ab(), na)
      end
      -- NATIVE: stage 3 (CFG.native_source[702]), cfm_waf_native_request.lua.
      st[702] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_C2:TUNNEL:" .. tag, ttl, mode, RULE_IDS.rule_c2_tunnel) then goto done end
      end
    end
  end

  -- ── 42) Coinminer tool/pool fingerprints (X2) ────────────────────────────
  -- xmrig invocation flags, public XMR pool hostnames, monerod etc. The
  -- stratum scheme is already covered by rule 701 (SSRF_STRATUM) — this
  -- rule covers the tool/pool side only.
  do
    local mode = rule_mode(CFG.rule_coinminer, "logonly")
    if mode ~= "disabled" and not spare[327] then
      local tag = said[327]
      if tag == nil then tag = det.detect_coinminer(uri, args, body, get_scan_ua(), get_body_lc()) end
      -- NATIVE: stage 3 (CFG.native_source[327]), cfm_waf_native_request.lua.
      st[327] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:COINMINER:" .. tag, ttl, mode, RULE_IDS.rule_coinminer) then goto done end
      end
    end
  end

  -- ── 43) Smuggling header pairs (B1) ──────────────────────────────────────
  -- Content-Length + Transfer-Encoding both present, multiple CL/TE values,
  -- malformed CL. Distinct from rule 606 (which catches embedded HTTP verbs
  -- in body/args); both share family WAF_HTTP_SMUGGLING for log triage.
  do
    local mode = rule_mode(CFG.rule_smuggling_cl, "logonly")
    if mode ~= "disabled" and not spare[608] then
      local tag = said[608]
      if tag == nil then tag = det.detect_smuggling_cl(headers) end
      -- NATIVE: stage 3 (CFG.native_source[608]), cfm_waf_native_request.lua.
      st[608] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HTTP_SMUGGLING:" .. tag, ttl, mode, RULE_IDS.rule_smuggling_cl) then goto done end
      end
    end
  end

  -- ── 44) Long URL path segment (B3) ───────────────────────────────────────
  -- Single path segment (between two `/`) ≥ 256 chars. Indicator of token
  -- stuffing, base64 in path, or buffer-overflow probing.
  do
    local mode = rule_mode(CFG.rule_long_path_segment, "logonly")
    if mode ~= "disabled" and not spare[102] then
      local tag = said[102]
      if tag == nil then tag = det.detect_long_path_segment(uri) end
      -- NATIVE: stage 3 (CFG.native_source[102]), cfm_waf_native_request.lua.
      st[102] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_LONG_PATH:" .. tag, ttl, mode, RULE_IDS.rule_long_path_segment) then goto done end
      end
    end
  end

  -- ── 45) Header bag flood (B4) ────────────────────────────────────────────
  -- Total header bytes > 16 KB after subtracting Cookie / Authorization
  -- volume (those are session-state, not flood). Different mechanism from
  -- rule 603 (header_vulns) which checks specific CVE headers.
  do
    local mode = rule_mode(CFG.rule_header_flood, "logonly")
    if mode ~= "disabled" and not spare[609] then
      local tag = said[609]
      if tag == nil then tag = det.detect_header_flood(headers) end
      -- NATIVE: stage 3 (CFG.native_source[609]), cfm_waf_native_request.lua.
      st[609] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_HEADER_FLOOD:" .. tag, ttl, mode, RULE_IDS.rule_header_flood) then goto done end
      end
    end
  end

  -- ── 46) Polyglot upload (W4) ─────────────────────────────────────────────
  -- Multipart parts whose Content-Type / filename claim "image" but whose
  -- first 64 bytes carry an executable opener (`<?php`, `<?=` with a PHP
  -- expression, `<script`). Distinct from rule 402 (raw substring scan over
  -- the whole multipart body) — W4 parses parts and bounds the search so a
  -- legit form field containing `<?php` text can't trigger.
  do
    local mode = rule_mode(CFG.rule_polyglot_upload, "logonly")
    if mode ~= "disabled" and body_inspect_ok then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[412]), as 434 below.
      do
        local rid = RULE_IDS.rule_polyglot_upload
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_polyglot_upload(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.polyglot_upload_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, RULE_IDS.rule_polyglot_upload) then goto done end
      end
    end
  end

  -- (Steps 12a, 45a, 47 to 52, 54, 55 and 57 were rules 611, 610, 421 to 425,
  -- 430, 432, 433 and 435, removed 2026-12-27: CHANGELOG "Removed".)

  -- ── 53) PHP char-pool function-name builder (431) ────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_char_pool_obfuscation, "challenge_v2")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[431]), as 434 below.
      do
        local rid = RULE_IDS.rule_php_char_pool_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_char_pool_obfuscation(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_char_pool_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:" .. tag, ttl, mode, RULE_IDS.rule_php_char_pool_obfuscation) then goto done end
      end
    end
  end

  -- ── 56) PHP superglobal-fed callable (434) ───────────────────────────────
  do
    local mode = rule_mode(CFG.rule_php_superglobal_callable, "challenge_v2")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[434]): cfm-edge's engine answers
      -- the same question from the same 2 KB. The Lua stands behind it (NATIVE-WAF.md).
      do
        local rid = RULE_IDS.rule_php_superglobal_callable
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_superglobal_callable(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_superglobal_callable_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:" .. tag, ttl, mode, RULE_IDS.rule_php_superglobal_callable) then goto done end
      end
    end
  end

  -- ── 58) PHP multi-decode-chain proximity scorer (436) ────────────────────
  do
    local mode = rule_mode(CFG.rule_php_decode_chain, "challenge_v2")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[436]), as 434 above.
      do
        local rid = RULE_IDS.rule_php_decode_chain
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_decode_chain(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_decode_chain_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:" .. tag, ttl, mode, RULE_IDS.rule_php_decode_chain) then goto done end
      end
    end
  end

  -- ── 59) PHP encoded `<?php` opener (437 JS `\x` hex-escape · 438 base64) ───
  do
    -- Two rule ids share one detector and the /wp-admin/ carve-out, differing
    -- only in id + mode. 437 = the JS `\x` hex-escape form (`\x3c\x3fphp`) —
    -- audit F16 REMOVED the FP-prone URL / HTML-entity / JS-unicode forms (they
    -- match the normal on-wire encoding of legit content and marker-bearing
    -- payloads in them are already caught by the PHP webshell-body scorer, rule
    -- 404 detect_php_webshell_body, on its normalize()-url-decoded body), leaving
    -- only this attack-shaped form; kept at `challenge`, which preserves+replays.
    -- 438 = the base64 form (`PD9waHA` at a value boundary), which a browser
    -- never emits for a form field → payload-smuggling only, tuned/observed
    -- independently (the block candidate). The detector checks base64 first, so
    -- a base64 opener is attributed to 438 and the hex-escape form to 437.
    local mode_enc = rule_mode(CFG.rule_php_encoded_opener, "logonly")
    local mode_b64 = rule_mode(CFG.rule_php_encoded_opener_b64, "logonly")
    -- WPCode, Code Snippets, Insert PHP Code Snippet, and similar
    -- "save a PHP snippet" plugins POST encoded `<?php` bodies to
    -- /wp-admin/admin-ajax.php or /wp-admin/admin.php on every save.
    -- That's legitimate plugin behavior, not a backdoor upload —
    -- production data showed real Greek WP admins on Chrome 148
    -- residential IPs being challenged here (docs/waf.md FP case 5).
    -- IMPORTANT: those legit saves use the base64 form too — the plugin's
    -- JS base64-encodes the snippet, so `PD9waHA…` (438) appears in a
    -- LEGIT admin-ajax.php save, not just in an attack; base64 is NOT
    -- "attack-only" on this path.
    --
    -- The old carve-out suppressed BOTH openers on ALL /wp-admin/ on the
    -- assumption "these already passed WP's cookie-auth gate." That is
    -- WRONG for admin-ajax.php / admin-post.php (audit F11): both serve
    -- `wp_ajax_nopriv_*` / unauthenticated admin-post actions and are
    -- reachable PRE-auth, so an unauthenticated attacker could smuggle a
    -- base64 `<?php` body there completely unseen. But the edge can't tell
    -- an authed WPCode save from a nopriv attack (both are base64 `<?php`
    -- on admin-ajax; the WP cookie is spoofable), so ENFORCING 438 there
    -- would re-run the FP-case-5 incident.
    --
    -- Compromise (F11, logonly-first): on the pre-auth admin-ajax.php /
    -- admin-post.php surface, keep 437 (url/entity form) fully suppressed
    -- and record the base64 opener (438) at LOGONLY only — visibility into
    -- pre-auth base64 smuggling with ZERO enforcement (no challenge, no
    -- block; and a logonly hit never reaches the autoblock feed, which
    -- ingests only action="block" (waf_security_register.go) — so no ban,
    -- although 438 itself is block-tier elsewhere since 2026-11-17 and its
    -- WAF_BACKDOOR family is autoblock-armed). Watch that
    -- logonly stream (rule 438 on an admin-ajax URI) to separate real
    -- attacks from WPCode noise before any promotion — deliberately logonly
    -- regardless of 438's global tier during this burn-in. The rest of
    -- /wp-admin/ (authed editors) keeps both openers carved out as before;
    -- non-/wp-admin/ paths are unaffected.
    local wp_admin = uri:find("^/wp%-admin/", 1, false) ~= nil
    local wp_preauth = wp_admin
      and (uri:find("admin%-ajax%.php", 1, false)
           or uri:find("admin%-post%.php", 1, false)) ~= nil
    if (mode_enc ~= "disabled" or mode_b64 ~= "disabled") and body_inspect_ok
       and (not wp_admin or wp_preauth) then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[437] / [438]): cfm-edge's
      -- engine answers each rule from the same 2 KB. The Lua stands behind it
      -- (NATIVE-WAF.md); a body with both openers is 438's, as before.
      do
        local rid437, rid438 = RULE_IDS.rule_php_encoded_opener, RULE_IDS.rule_php_encoded_opener_b64
        local skip438 = mode_b64 == "disabled" or critical_only or (skip_rule_ids and skip_rule_ids[rid438]) or false
        local skip437 = mode_enc == "disabled" or critical_only or (skip_rule_ids and skip_rule_ids[rid437]) or false
        if not native_says_clean(rid438, headers, skip438, rid437, skip437) then
          local first, hex = det.detect_php_encoded_opener(body, headers)
          local b64 = first == "B64_PHP_OPENER" and first or nil
          b64 = native_decide(rid438, b64, native_tag_same, headers, ctx.host, uri,
            skip438, det.php_encoded_opener_why, body)
          hex = native_decide(rid437, hex, native_tag_same, headers, ctx.host, uri,
            skip437, det.php_encoded_opener_why, body)
          tag = b64 or hex
        end
      end
      if tag then
        local is_b64 = (tag == "B64_PHP_OPENER")
        local mode, rid
        if wp_preauth then
          -- 437 stays suppressed here; 438 is logonly-only (burn-in).
          if is_b64 and mode_b64 ~= "disabled" then
            mode, rid = "logonly", RULE_IDS.rule_php_encoded_opener_b64
          end
        else
          mode = is_b64 and mode_b64 or mode_enc
          rid  = is_b64 and RULE_IDS.rule_php_encoded_opener_b64 or RULE_IDS.rule_php_encoded_opener
        end
        if mode and mode ~= "disabled" then
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_BACKDOOR:" .. tag, ttl, mode, rid) then goto done end
        end
      end
    end
  end

  -- ── 60) Generic phpfuck / numeric-XOR obfuscation blob (439) ─────────────
  -- Best-effort, technique-level visibility for a phpfuck payload built to
  -- survive ANY restricted-charset eval() sink (vBulletin runMaths /
  -- CVE-2026-61511, custom code, another CMS), keyed purely on the blob shape
  -- with no route to lean on. A challenge at most, never a block: an endpoint-
  -- anchored block companion was removed after it FP-banned spaced math forum
  -- posts (see detect_php_numeric_xor_obfuscation + WAF_CVE.md). A member who
  -- passed the challenge posts the mathematics (LOW_RISK_AFTER_CLEARANCE), and the
  -- ban is held, WAF_BACKDOOR being armed.
  do
    local mode = rule_mode(CFG.rule_php_numeric_xor_obfuscation, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[439]), as 434 above.
      do
        local rid = RULE_IDS.rule_php_numeric_xor_obfuscation
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_numeric_xor_obfuscation(body, headers), native_tag_same, headers, ctx.host, uri,
            skipped, det.php_numeric_xor_why, body)
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        -- recorded last, as 10045's TOKEN: low-risk after clearance
        st.php_numeric_xor = { reason = "WAF_BACKDOOR:" .. tag, ttl = ttl, action = mode }
      end
    end
  end

  -- ── 60b) XSS in the POST body (330, challenge_v2) ────────────────────────
  -- Late on purpose: among hits of one severity the FIRST recorded owns the
  -- headline (record() replaces it only on a higher severity) and the push
  -- window, so here it never takes them from the dropper / backdoor scanners
  -- above (a webshell with an HTML UI posts markup too). 612 stays last.
  -- Explicit markup only (det.detect_xss_body), never for a logged-in
  -- WordPress user or a CMS admin path (det.xss_body_admin_request), nor for
  -- the site's own pages or a program with a key (det.xss_body_own_client):
  -- editors and page builders post markup by design. The gates are an FP
  -- filter, not a control (a junk login cookie or a forged Referer passes):
  -- what is left is the scanner that sends neither.
  do
    local mode = rule_mode(CFG.rule_xss_body, "logonly")
    if mode ~= "disabled" and not spare[330] and body_inspect_ok and not det.xss_body_admin_request(uri, cookie, headers, ctx.host) then
      local tag = said[330]
      if tag == nil then
        tag = det.detect_xss_body(get_norm_body())
        if tag and det.xss_body_own_client(uri, headers, ctx.host) then tag = nil end
      end
      -- NATIVE: stage 3 (CFG.native_source[330]), cfm_waf_native_request.lua.
      st[330] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_XSS_BODY:" .. tag, ttl, mode, RULE_IDS.rule_xss_body) then goto done end
      end
    end
  end

  -- ── 60d) PHP code in the query string (332, block, armed) ──────────────
  -- Late, beside 330: an eval payload can also carry a marker an armed
  -- block rule reads (php://, a SQLi breakout), and that rule keeps the
  -- headline. The detector takes the RAW query (to the request-line budget):
  -- it splits it on `&` before decoding, as PHP does, so an encoded `%26`
  -- inside a payload stays in its parameter. Query only: the same payload in
  -- a POST form is not read (docs/waf.md "Rules 332 and 416").
  do
    local mode = rule_mode(CFG.rule_php_code_args, "logonly")
    if mode ~= "disabled" and not spare[332] then
      local tag = said[332]
      if tag == nil then tag = (args or "") ~= "" and det.detect_php_code_args(cap(args, util.uri_scan_cap())) end
      -- NATIVE: stage 3 (CFG.native_source[332]), cfm_waf_native_request.lua.
      st[332] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:PHP_ARGS_" .. tag, ttl, mode, RULE_IDS.rule_php_code_args) then goto done end
      end
    end
  end

  -- ── 60e) A PHP file as the raw body (416, block, armed) ───────────────────
  -- Block since 2026-11-17; its ban was held through a burn-in (in the late
  -- group then) and is armed since 2026-11-24: 74 hits / 66 IPs in 5.5 days on
  -- 8 nodes, webshell / PHPUnit uploads from datacenters, 0 GR/CY. Armed, it
  -- runs here again, before the held 10019 / 10020 and every other held rule.
  -- The body a php://input dropper writes to disk, which 402 (multipart)
  -- and 404 (textual types, 2 KB) miss: application/octet-stream, or any
  -- label a dropper puts on it. POST, PUT or PATCH: php://input reads the
  -- body of each (cfm.lua reads PUT / PATCH bodies under its size gate).
  -- Not a PUT / PATCH to a WebDAV target (det.is_webdav_target: Nextcloud /
  -- ownCloud's /remote.php/, a gated cPanel Web Disk host): the site owner's
  -- own sync client uploads their .php files there as the raw body.
  do
    local mode = rule_mode(CFG.rule_php_file_body, "logonly")
    local webdav = false
    if m_lower == "put" or m_lower == "patch" then
      webdav = det.is_webdav_target(uri, ctx.host)
    end
    if mode ~= "disabled" and (body or "") ~= "" and not webdav
       and (m_lower == "post" or m_lower == "put" or m_lower == "patch") then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[416]): cfm-edge's
      -- engine answers the same question (its php_file_start check, the kind
      -- only); the class is this file's. The Lua stands behind it (NATIVE-WAF.md).
      do
        local rid = RULE_IDS.rule_php_file_body
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        if not native_says_clean(rid, headers, skipped) then
          tag = native_decide(rid, det.detect_php_file_body(body, headers), native_tag_416,
            headers, ctx.host, uri, skipped)
        end
      end
      if tag then
        -- the multipart leg has its own mode (block since 2026-12-22), never
        -- above the rule's (a 416 the operator set to logonly stays so)
        local m = mode
        if tag:sub(-10) == "_MULTIPART" then
          local mm = rule_mode(CFG.php_file_body_multipart_mode, "logonly")
          if mm == "disabled" or (ACTION_SEVERITY[mm] or 0) < (ACTION_SEVERITY[mode] or 0) then
            m = mm
          end
        end
        if m ~= "disabled" then
          local ttl = (m == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_PHP_WEBSHELL_BODY:BODY_IS_" .. tag, ttl, m, RULE_IDS.rule_php_file_body) then goto done end
        end
      end
    end
  end

  -- The late group starts here: every armed block family has run, so a held block is
  -- recorded where it is found from now on. Those that came before it are at the group's end
  -- (record_held()).
  st.late = true
  -- ── CVE-2026-19632 TranslatePress unauth account takeover (10018-10020) ──
  -- Placed after every armed block-tier family, next to traversal, for the
  -- same reason: 10019 and 10020 block at the edge but their autoblock is
  -- held in code (WAFRule.HoldAutoblock), so evaluated earlier a held hit would
  -- own the headline and take the ban and alert away from an armed rule on
  -- the same request (`string_ids=1` added to a SQLi POST). 10018 is armed
  -- and runs first of the three.
  -- 10018/10020: POST only (a GET of the form sends no mail), reading
  -- $_REQUEST like WordPress; 10019 any method, also taking
  -- the query string although get_translations() reads $_POST (a harmless
  -- over-match). 10020 is the logged-in split of 10018's detector, with its
  -- own mode and its ban held in code.
  do
    local mode_anon = rule_mode(CFG.rule_cve_translatepress_reset_preview, "block")
    local mode_auth = rule_mode(CFG.rule_cve_translatepress_reset_preview_authed, "block")
    if (mode_anon ~= "disabled" or mode_auth ~= "disabled") and not spare[10018] then
      local tag, logged_in = said[10020] or said[10018], said[10020]
      if tag == nil then
        tag, logged_in = det.detect_cve_translatepress_reset_preview(m_lower, args, body, headers, cookie, get_norm_ab(), get_php_fields)
      end
      local mode = logged_in and mode_auth or mode_anon
      -- NATIVE: stage 3 (CFG.native_source[10018] / [10020]), cfm_waf_native_request.lua.
      if mode_anon ~= "disabled" then st[10018] = not logged_in and tag or false end
      if mode_auth ~= "disabled" then st[10020] = logged_in and tag or false end
      if tag then st.twin_hit = true end
      if tag and mode ~= "disabled" then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local id = logged_in and RULE_IDS.rule_cve_translatepress_reset_preview_authed
                   or RULE_IDS.rule_cve_translatepress_reset_preview
        if record("WAF_CVE:CVE_2026_19632:TRANSLATEPRESS:" .. tag, ttl, mode, id) then goto done end
      end
    end
  end
  do
    local mode = rule_mode(CFG.rule_cve_translatepress_id_lookup, "block")
    if mode ~= "disabled" and not spare[10019] then
      local tag = said[10019]
      if tag == nil then tag = det.detect_cve_translatepress_id_lookup(m_lower, args, body, headers, cookie, get_norm_ab(), get_php_fields) end
      -- NATIVE: stage 3 (CFG.native_source[10019]), cfm_waf_native_request.lua.
      st[10019] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_19632:TRANSLATEPRESS:" .. tag, ttl, mode, RULE_IDS.rule_cve_translatepress_id_lookup) then goto done end
      end
    end
  end
  -- Joomla API access-check bypass (CVE-2023-23752, rule 10037): any method,
  -- query only. Block since 2026-12-04 with the ban held per rule
  -- (HoldAutoblock, RULE_10037 = 0), so here with the other held block rules:
  -- evaluated earlier a held hit would own the headline and take the ban
  -- away from an armed rule on the same request. The SEF leg stays logonly
  -- whatever the mode (other apps serve /api/v1/users).
  do
    local mode = rule_mode(CFG.rule_cve_joomla_api_public, "block")
    if mode ~= "disabled" and not spare[10037] then
      local tag = said[10037]
      if tag == nil then tag = det.detect_cve_joomla_api_public(uri, args, headers) end
      -- NATIVE: stage 3 (CFG.native_source[10037]), cfm_waf_native_request.lua.
      st[10037] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2023_23752:JOOMLA:" .. tag, ttl, mode, RULE_IDS.rule_cve_joomla_api_public) then goto done end
      end
    end
  end
  -- SessionReaper's session file off the address file upload route (rule
  -- 10040, CVE-2025-54236): a `sess_` file part holding a PHP object.
  -- Block with the ban held per rule (HoldAutoblock, RULE_10040 = 0), so
  -- here with the other held block rules; in the burn-in second pass it ran
  -- early instead.
  if not ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_magento_sessionreaper_elsewhere, "block")
    if mode ~= "disabled" and not spare[10040] then
      local tag = said[10040]
      if tag == nil then
        tag = det.detect_cve_magento_sessionreaper(uri, m_lower, body, headers,
          ctx.body_unread == true or ctx.body_deferred == true)
      end
      -- NATIVE: stage 3 (CFG.native_source[10040]), cfm_waf_native_request.lua.
      st[10040] = tag == "OTHER_ROUTE" and tag or false
      if tag == "OTHER_ROUTE" then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2025_54236:MAGENTO_SESSIONREAPER:" .. tag, ttl, mode, RULE_IDS.rule_cve_magento_sessionreaper_elsewhere) then goto done end
      end
    end
  end

  -- Sneeit Framework callback RCE (rule 10036): PAGINATION is CVE-2025-6389
  -- (sneeit_articles_pagination_callback, <= 8.3), MEGA_MENU CVE-2026-106125
  -- (sneeit_compact_menu_mega_content_callback, <= 8.7). Any method, query or
  -- body (the handlers read $_REQUEST); keyed on the fields. Block since
  -- 2026-12-06 with the ban held per rule (HoldAutoblock, RULE_10036 = 0), so
  -- here with the other held block rules. Every hit logs the callable it
  -- named (an evidence line: the body is logged nowhere else).
  do
    local mode = rule_mode(CFG.rule_cve_sneeit_callback, "block")
    if mode ~= "disabled" and not spare[10036] then
      local tag, generic, fname = said[10036], nil, nil
      if tag then
        generic, fname = tag:find("_HOOK$") ~= nil, st.native.hits[10036][4]
      else
        tag, generic, fname = det.detect_cve_sneeit_callback(m_lower, args, body, headers, get_norm_ab(), get_php_fields)
      end
      -- NATIVE: stage 3 (CFG.native_source[10036]), cfm_waf_native_request.lua.
      st[10036] = tag or false
      if tag then
        st.twin_hit = true
        -- A generic hook/render callback (`_HOOK`) stays logonly whatever the mode.
        if generic then mode = "logonly" end  -- every enforcing mode, challenge included
        local id = RULE_IDS.rule_cve_sneeit_callback
        if fname and not (skip_rule_ids and skip_rule_ids[id]) then log_evidence(id, ctx.host, ip, "callback=" .. fname) end
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        local reason = tag:find("^PAGINATION") and ("WAF_CVE:CVE_2025_6389:SNEEIT:" .. tag)
                       or ("WAF_CVE:CVE_2026_106125:SNEEIT:" .. tag)
        if record(reason, ttl, mode, id) then goto done end
      end
    end
  end

  -- PHP core multipart OOM (CVE-2026-109618), the length-less shape. Its ban
  -- is held in code (HoldAutoblock), so it runs here with the other held block
  -- rules. Request head only: it holds where the body is not read too.
  do
    local mode = rule_mode(CFG.rule_cve_php_multipart_no_length, "block")
    if mode ~= "disabled" and not spare[10022] then
      local tag = said[10022]
      if tag == nil then tag = det.detect_cve_php_multipart_no_length(m_lower, headers, ctx.no_body_length == true) end
      -- NATIVE: stage 3 (CFG.native_source[10022]), cfm_waf_native_request.lua.
      st[10022] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_109618:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_multipart_no_length) then goto done end
      end
    end
  end

  -- WP Rocket beacon (CVE-2026-125812, rule 10034).
  -- 10034 blocks at the edge with its ban held in code (HoldAutoblock), so it
  -- runs here with the other held rules; in cfm.lua's burn-in second pass it
  -- runs early instead (a renamed ajax path off the read list, sent chunked
  -- or large), as 10028 does.
  if not ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_wp_rocket_beacon, "block")
    if mode ~= "disabled" and not spare[10034] then
      local tag, ev = said[10034], nil
      if tag then
        if tag ~= "OVERSIZE" then ev = st.native.hits[10034][4] end
      else
        tag, ev = det.detect_cve_wp_rocket_beacon(m_lower, args, body, headers, get_norm_ab(), get_php_fields,
          ctx.body_deferred == true, ctx.body_unread == true)
      end
      -- NATIVE: stage 3 (CFG.native_source[10034]), cfm_waf_native_request.lua.
      st[10034] = tag or false
      if tag then
        st.twin_hit = true
        local id = RULE_IDS.rule_cve_wp_rocket_beacon
        if ev and not (skip_rule_ids and skip_rule_ids[id]) then log_evidence(id, ctx.host, ip, ev) end
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_125812:WP_ROCKET:" .. tag, ttl, mode, id) then goto done end
      end
    end
  end

  -- vBulletin runMaths (rule 10043, CVE-2026-61511). Ban held in code, so
  -- here with the other held rules; early in the burn-in second pass.
  if not ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_vbulletin_runmaths, "block")
    if mode ~= "disabled" and not spare[10043] then
      local tag = said[10043]
      if tag == nil then
        tag = det.detect_cve_vbulletin_runmaths(uri, m_lower, args, body, headers, get_norm_ab(),
          ctx.body_deferred == true, ctx.body_unread == true)
      end
      -- NATIVE: stage 3 (CFG.native_source[10043]), cfm_waf_native_request.lua.
      st[10043] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_61511:VBULLETIN:" .. tag, ttl, mode, RULE_IDS.rule_cve_vbulletin_runmaths) then goto done end
      end
    end
  end

  -- Tatsu font upload (rule 10044, CVE-2021-25094). Ban held in code, so
  -- here with the other held rules; early in the burn-in second pass.
  if not ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_tatsu_font_upload, "block")
    if mode ~= "disabled" and not spare[10044] and body_inspect_ok then
      local tag = said[10044]
      if tag == nil then tag = det.detect_cve_tatsu_font_upload(uri, m_lower, args, body, headers, cookie, get_norm_ab(), get_php_fields) end
      -- NATIVE: stage 3 (CFG.native_source[10044]), cfm_waf_native_request.lua.
      st[10044] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2021_25094:TATSU:" .. tag, ttl, mode, RULE_IDS.rule_cve_tatsu_font_upload) then goto done end
      end
    end
  end

  -- php-src advisory of 2026-11-19, CVE-2026-129289 (rules 10031 / 10033).
  -- Block since 2026-11-28 with the ban held per rule (HoldAutoblock,
  -- RULE_10031 / RULE_10033 = 0), so here with the other held block rules:
  -- evaluated earlier a held hit would own the headline and end the check
  -- before an armed rule's ban. The advisory's own request (php://input in
  -- PHP_ADMIN_VALUE) is taken by 305 first, an armed block, which bans; a
  -- smuggled request without a wrapper reaches these. 10033's
  -- GARBLED_STOP_SMALL stays logonly (PHP may still read a small rest): a
  -- forced logonly, as 10024's SAME_SITE. NO_BOUNDARY blocks since
  -- 2026-12-14 (PHP parses no field of such a body; on 8 nodes, 2026-11-28..
  -- 12-14, one site's desktop activator, excluded on its node, and scanners
  -- posting to /). In cfm.lua's burn-in second pass (a
  -- chunked or large body on `location /`, so a POST / routed to
  -- index.php) they run early instead, as 10028 / 10034 do: that pass ends
  -- at the first block and enforces only BURNIN_ENFORCE_IDS, which lists
  -- both.
  if not ctx.burnin_pass then
    do
      local mode = rule_mode(CFG.rule_cve_php_fpm_smuggle, "block")
      if mode ~= "disabled" and not spare[10031] and body_inspect_ok then
        local tag = said[10031]
        if tag == nil then tag = det.detect_cve_php_fpm_smuggle(body) end
        -- NATIVE: stage 3 (CFG.native_source[10031]), cfm_waf_native_request.lua.
        st[10031] = tag or false
        if tag then
          st.twin_hit = true
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_CVE:CVE_2026_129289:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_fpm_smuggle) then goto done end
        end
      end
    end
    do
      local mode = rule_mode(CFG.rule_cve_php_multipart_desync, "block")
      if mode ~= "disabled" and not spare[10033] and body_inspect_ok then
        local tag = said[10033]
        if tag == nil then tag = det.detect_cve_php_multipart_desync(m_lower, body, headers) end
        -- NATIVE: stage 3 (CFG.native_source[10033]), cfm_waf_native_request.lua.
        st[10033] = tag or false
        if tag then
          st.twin_hit = true
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_CVE:CVE_2026_129289:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_multipart_desync) then goto done end
        end
      end
    end
  end

  -- Magento PolyShell, a cart-save request rule 10027 could not read (rule
  -- 10028, held): here with the other held rules, outside the burn-in pass
  -- (where it runs right after 10027).
  if not ctx.burnin_pass then
    local mode = rule_mode(CFG.rule_cve_magento_polyshell_unseen, "block")
    if mode ~= "disabled" and not spare[10028] then
      st.polyshell = st.polyshell or {}
      -- the engine has one answer for this step and the one below: that one's tag is its own
      local tag = said[10028]
      if tag == nil then
        tag = det.detect_cve_magento_polyshell_unseen(uri, raw_uri, m_lower, args, body, headers,
          ctx.body_unread == true or ctx.body_deferred == true, st.polyshell)
      elseif tag == "FILE_INFO_ELSEWHERE" then
        tag = nil
      end
      -- NATIVE: stage 3 (CFG.native_source[10028]), cfm_waf_native_request.lua. The
      -- step below may add a second hit; the engine says this one.
      st[10028] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_48356:MAGENTO_POLYSHELL:" .. tag, ttl, mode, RULE_IDS.rule_cve_magento_polyshell_unseen) then goto done end
      end
    end
  end

  -- Magento PolyShell (rule 10028, CVE-2026-48356): the payload names on a
  -- web API request that saves no cart (an order an integration writes back
  -- can carry them; no file is written there). Logged, not blocked.
  do
    local mode = rule_mode(CFG.rule_cve_magento_polyshell_unseen, "block")
    if mode ~= "disabled" and not spare[10028] then
      st.polyshell = st.polyshell or {}
      local tag = said[10028]
      if tag == nil then
        tag = det.detect_cve_magento_polyshell_elsewhere(uri, raw_uri, m_lower, args, body, headers,
          ctx.body_unread == true or ctx.body_deferred == true, st.polyshell)
      elseif tag ~= "FILE_INFO_ELSEWHERE" then
        tag = nil
      end
      if tag then
        -- NATIVE: as above
        if not ctx.burnin_pass then st[10028], st.twin_hit = st[10028] or tag, true end
        -- logonly: no file is written off the cart-save routes, and an
        -- integration's order write-back can legitimately carry the names
        record("WAF_CVE:CVE_2026_48356:MAGENTO_POLYSHELL:" .. tag, CFG.default_ttl_sec, "logonly",
          RULE_IDS.rule_cve_magento_polyshell_unseen)
      end
    end
  end

  -- PixelYourSite session copies (rule 10026, CVE-2026-1844): raw path,
  -- Referer host, utm_* query. Not specific to the plugin, so the ban is held
  -- in code and it runs here with the other held block rules.
  do
    local mode = rule_mode(CFG.rule_cve_pixelyoursite_session_xss, "block")
    if mode ~= "disabled" and not spare[10026] then
      local tag = said[10026]
      if tag == nil then tag = det.detect_cve_pixelyoursite_session_xss(raw_uri, headers, args) end
      -- NATIVE: stage 3 (CFG.native_source[10026]), cfm_waf_native_request.lua.
      st[10026] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_1844:PIXELYOURSITE:" .. tag, ttl, mode, RULE_IDS.rule_cve_pixelyoursite_session_xss) then goto done end
      end
    end
  end

  -- ── Held CVE / RCE blocks deferred from earlier steps (10042, 10041, 333) ─
  -- wp2shell's OVERSIZE (rule 10042, from the step-0 10011 pass),
  -- SessionReaper's SESSION_OBJECT / SESSION_CONFIG (rule 10041, from the
  -- 10039 pass) and rule 329's object with a wordpress_logged_in_ cookie
  -- (rule 333, step 31b): blocks whose ban is held, so recorded here, after
  -- every armed block family.
  if st.wp2shell_oversize then
    local b = st.wp2shell_oversize
    st.wp2shell_oversize = nil
    if record(b.reason, b.ttl, "block", RULE_IDS.rule_cve_wp2shell_oversize) then goto done end
  end
  if st.sessionreaper_held then
    local b = st.sessionreaper_held
    st.sessionreaper_held = nil
    if record(b.reason, b.ttl, "block", RULE_IDS.rule_cve_magento_sessionreaper_held) then goto done end
  end
  if st.php_obj_cookie and st.php_obj_cookie.action == "block" then
    local b = st.php_obj_cookie
    st.php_obj_cookie = nil
    if record(b.reason, b.ttl, "block", RULE_IDS.rule_php_object_injection_wp_cookie) then goto done end
  end
  -- The held blocks from before the late group (`hold` in configs/cfm-waf.rules).
  if record_held() then goto done end

  -- ── XML-RPC pingback block (rule 511), deferred from step 26 ─────────────
  -- Every pingback.ping blocks (403), but its waf_security ban is held in
  -- code (WAFRule.HoldAutoblock, RULE_511 = 0): WordPress itself sends one
  -- (UA "The Incutio XML-RPC PHP Library -- WordPress/x") when a post links
  -- to one of our sites, and at threshold 1 that banned the sender's shared
  -- hosting server fleet-wide for the section BLOCK (7 d on orion/titan),
  -- every port included (fleet review 2026-10-15: 35 of ~680 hits). A held
  -- block rule shadows armed ones (CLAUDE.md §6), so it is recorded here,
  -- after every armed block family, next to the held 10019/10020.
  if st.xmlrpc_pingback then
    local b = st.xmlrpc_pingback
    st.xmlrpc_pingback = nil
    if record(b.reason, b.ttl, "block", RULE_IDS.rule_xmlrpc_pingback) then goto done end
  end

  -- ── Bad UA block (rule 201), deferred from step 1 ───────────────────────
  -- A score >= 99 scanner identity (sqlmap, nikto, nuclei …) or an operator
  -- `block` mode blocks (a secret's path too, recorded at ::done::), but WAF_BAD_UA has no block-tier rule, so its
  -- autoblock is not armed (waf_security_register.go). Recorded at step 1, it
  -- owned the headline as the first block hit, `goto done` skipped the rest,
  -- and cfm.lua pushes only the headline: the armed SQLi / RCE / CVE hit on
  -- the same request (the scanner's actual payload) never reached autoblock.
  -- Recorded here, after every armed block family and before the held
  -- traversal rules, the armed family owns the headline and the ban; a
  -- scanner request with no armed payload still blocks, labelled as before.
  -- Cost: such a request now runs the remaining detectors (budget-capped
  -- scans) instead of stopping at step 1.
  if st.bad_ua and not st.bad_ua.last then
    local b = st.bad_ua
    st.bad_ua = nil
    if record(b.reason, b.ttl, "block", RULE_IDS.rule_bad_ua) then goto done end
  end

  -- ── Fake-plugin dropper command (440) ────────────────────────────────────
  -- The dropper's own PHP file called with its download / run command
  -- (det.detect_plugin_dropper_cmd). Block: the plugin is already on disk and
  -- this call fetches and runs the payload. Its ban is held in code through a
  -- burn-in (WAFRule.HoldAutoblock: `task=run` on any plugin PHP is enough,
  -- and a page can make a visitor's browser send it), so it runs here with
  -- the other held block rules, after every armed one (CLAUDE.md §6).
  do
    local mode = rule_mode(CFG.rule_plugin_dropper_cmd, "block")
    if mode ~= "disabled" and not spare[440] then
      local tag = said[440]
      if tag == nil then tag = det.detect_plugin_dropper_cmd(uri, method, args, body, headers) end
      -- NATIVE: stage 3 (CFG.native_source[440]), cfm_waf_native_request.lua.
      st[440] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_BACKDOOR:PLUGIN_CMD:" .. tag, ttl, mode, RULE_IDS.rule_plugin_dropper_cmd) then goto done end
      end
    end
  end

  -- ── Obfuscated UNION variants (319) — block, ban held, so late ──────────
  -- rule 301's `union select` signature requires the two keywords ADJACENT, so
  -- it misses `union all select` / `union distinct select` (keyword between),
  -- `union(select` (paren), and `union/**/select` (comment-collapsed to
  -- `unionselect`) — `UNION ALL SELECT` is at least as common as plain UNION
  -- SELECT. This distinct rule catches them under the SAME value-terminator FP
  -- guard. Same uri+args then POST-body scan as the SQLi rules. Block since
  -- 2026-12-01 with its ban held per rule (HoldAutoblock, RULE_319 = 0); a
  -- held block rule shadows armed ones (CLAUDE.md §6), so it runs here, after
  -- every armed block family (an armed 301 / 309 on the same request keeps
  -- the headline and the ban). It was step 21bb.
  do
    local mode = rule_mode(CFG.rule_sqli_union_variant, "challenge")
    if mode ~= "disabled" and not spare[319] then
      local hit = said[319] or det.detect_sqli_union_variant(get_sqli_ua())
      if not hit and body_inspect_ok then
        hit = det.detect_sqli_union_variant(get_sqli_ab())
      end
      -- NATIVE: stage 3 (CFG.native_source[319]), cfm_waf_native_request.lua.
      st[319] = false
      if hit then
        st[319], st.twin_hit = "SQLI_UNION_VARIANT", true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SQLI_UNION_VARIANT", ttl, mode, RULE_IDS.rule_sqli_union_variant) then goto done end
      end
    end
  end

  -- ── JS prototype pollution (303) — block, ban held, so late ─────────────
  -- Block since 2026-11-17 (the React2Shell sweep) with its ban held per rule
  -- (HoldAutoblock, RULE_303 = 0); a held block rule shadows armed ones
  -- (CLAUDE.md §6), so it runs here, after every armed block family. It was
  -- step 14.
  do
    local mode = rule_mode(CFG.rule_js_proto, "logonly")
    if mode ~= "disabled" and not spare[303] then
      local tag = said[303]
      if tag == nil then tag = det.detect_js_proto(args, body, get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[303]), cfm_waf_native_request.lua.
      st[303] = tag or false
      if tag then st.twin_hit = true end
      -- Only the __proto__ leg was measured (all 18 917 burn-in hits): the
      -- constructor + .prototype leg is ordinary JavaScript source too, so it
      -- stays at challenge_v2 under a block mode.
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_JS_PROTO:" .. tag, ttl, mode, RULE_IDS.rule_js_proto) then goto done end
      end
    end
  end

  -- ── Upload content in each file part, whole (415) — block, ban held, so late
  -- Block since 2026-11-24 with its ban held per rule (HoldAutoblock,
  -- RULE_415 = 0): WAF_UPLOAD_CONTENT is armed by 402, and a held block rule
  -- evaluated early would take the headline and end the check before an
  -- armed rule's ban (CLAUDE.md §6). 402 (armed) still runs at step 18 and
  -- owns every file whose head it reads.
  do
    local mode = rule_mode(CFG.rule_upload_content_deep, "logonly")
    if mode ~= "disabled"
       and body_inspect_ok
       and not legit_archive_upload then
      local tag
      -- NATIVE: stage 3 (CFG.native_source[415]): cfm-edge's engine
      -- (engine 3) reads the same files. Compared without the file's extension,
      -- which only the Lua names, and with what the Lua let go as
      -- UPLOAD_PHP_TAG_CHANCE: that the engine saw it too is an agreement, that it
      -- saw nothing is not. A hit is always the Lua's to decide, at "native" too: a
      -- _CHANCE one is one file's and never says that every file may go. Clean is
      -- another matter: with no opener in any file there is nothing to let go.
      do
        local rid = RULE_IDS.rule_upload_content_deep
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local compared = det.upload_content_deep_compared(headers)
        if not (compared and native_says_clean(rid, headers, skipped)) then
          local chance
          tag, chance = det.detect_upload_content_deep(body, headers, raw_uri, args, ctx.host)
          if compared then
            local said = tag and tag:match("^[^:]+") or chance
            native_decide(rid, said, (tag and chance) and native_tag_415 or native_tag_same,
              headers, ctx.host, uri, skipped, det.upload_content_deep_why, body)
          end
        end
      end
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, RULE_IDS.rule_upload_content_deep) then goto done end
      end
    end
  end

  -- ── cfm-edge's body facts (419, 418: block, ban held) — late ───────────────
  -- ctx.body_facts is the parsed $cfm_body_facts (det.parse_body_facts), set by
  -- cfm.lua once the body is read; nil = not reported, and both rules stand
  -- down. Both block, each with its ban held per rule (HoldAutoblock,
  -- RULE_418 = 0, RULE_419 = 0): their families are armed by 416 / 402, so
  -- they stay here in the late group, after every armed block family, or a
  -- headline of theirs would shadow that family's ban (CLAUDE.md §6). 419
  -- first: the more specific of the two, and a block ends the check (420, for
  -- a body these two cannot vouch for, runs near the end). 418
  -- blocks only PHP context in a FILE; a field, a call next to a superglobal
  -- (_SG_) and HIDDEN stay logonly whatever the mode
  -- (det.body_facts_past_enforced). 419 and 418 are not
  -- on the code-editor / installer endpoints the body-PHP rules stand down for.
  do
    local f = ctx.body_facts
    if f and body_inspect_ok and not legit_archive_upload then
      local mode = rule_mode(CFG.rule_body_facts_disguise, "logonly")
      if mode ~= "disabled" and not spare[419] then
        local tag = said[419]
        if tag == nil then tag = det.detect_body_facts_disguise(f) end
        -- NATIVE: stage 3 (CFG.native_source[419]), cfm_waf_native_request.lua.
        st[419] = tag or false
        if tag then
          st.twin_hit = true
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_UPLOAD_CONTENT:FACTS_" .. tag, ttl, mode, RULE_IDS.rule_body_facts_disguise) then goto done end
        end
      end
      mode = rule_mode(CFG.rule_body_facts_past, "logonly")
      if mode ~= "disabled" and not spare[418] then
        local tag = said[418]
        if tag == nil then tag = det.detect_body_facts_past(f, raw_uri, args) end
        -- NATIVE: stage 3 (CFG.native_source[418]), cfm_waf_native_request.lua.
        st[418] = tag or false
        if tag then
          st.twin_hit = true
          if not det.body_facts_past_enforced(tag) then mode = "logonly" end -- every enforcing mode, challenge included
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_PHP_WEBSHELL_BODY:FACTS_" .. tag, ttl, mode, RULE_IDS.rule_body_facts_past) then goto done end
        end
      end
    end
  end

  -- ── JSP / MVG code anywhere in an uploaded file (426) — logonly ───────────
  -- In the late group already: a block promotion holds its ban first (402 arms
  -- WAF_UPLOAD_CONTENT). A block above ends the check before it, so 402's and
  -- 415's own hits do not show here.
  do
    local mode = rule_mode(CFG.rule_upload_content_whole, "logonly")
    if mode ~= "disabled" and body_inspect_ok and not legit_archive_upload
       and det.upload_content_applies(headers) then
      local rid426 = RULE_IDS.rule_upload_content_whole
      local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid426]) or false
      -- NATIVE: stage 3 (CFG.native_source[426]) in the window, the Lua
      -- behind it. Past it nothing in Lua reads, and the engine's match is the hit.
      local tag, ext, past
      if not native_says_clean(rid426, headers, skipped) then
        tag, ext = det.detect_upload_content_whole(body, headers)
        tag, past = native_decide(rid426, tag, native_tag_same, headers, ctx.host, uri, skipped,
          det.upload_content_whole_why, body)
      end
      local seen = tag and ("ext=" .. (ext or "-"))
      if not tag and past then
        tag = past.tag .. "_PAST"
        seen = "o=" .. tostring(past.o) .. " part=" .. (past.k or "-")
      end
      if tag then
        -- which file, for reading the hits: the body is logged nowhere
        if not skipped then log_evidence(rid426, ctx.host, ip, seen) end
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:" .. tag, ttl, mode, rid426) then goto done end
      end
    end
  end

  -- ── What the rules above do not reach (427, 428, 441 to 443) — logonly ──────
  -- 322 to 325 and 327 read a body's first 2 KB, 301, 309 and 328 its first 8 to 32
  -- (body_scan_budget): with padding before it, nothing saw the rest. cfm-edge's engine
  -- searches the whole of it, as it streams. Of the matches in the first 32 KB it tells the
  -- first one, and that is no hit where a rule that knows the word has hit (OWNERS).
  -- 441 to 443 look in what a value holds in base64, and in base64 again.
  -- At `block` its ban is to be decided on its own.
  if body_inspect_ok and not legit_archive_upload then
    for _, rid in ipairs(NATIVE_ALONE) do
      local mode = rule_mode(CFG[MODES[rid].name], "logonly")
      if mode ~= "disabled" and rid ~= RULE_IDS.rule_unanswered then -- that one is at ::done::
        local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
        local near, far = native_alone(rid, headers, skipped)
        if near and owner_hit(st, rid, near.tag) then near = nil end
        local hit = near or far
        if hit then
          log_evidence(rid, ctx.host, ip, "tag=" .. hit.tag .. " o=" .. tostring(hit.o) .. " part=" .. (hit.k or "-"))
          local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record((ALONE_FAMILY[rid] or "WAF_B64_INJECT:") .. hit.tag .. (near and "" or "_PAST"), ttl, mode, rid) then goto done end
        end
      end
    end
  end

  -- ── Traversal (rule 101) — AFTER every armed block-tier family on purpose ──
  -- rule_traversal is block-tier since 2026-09-05, but its autoblock family
  -- (WAF_TRAVERSAL) is HELD un-armed for burn-in (waf_security_register.go).
  -- record() hands the headline reason to the FIRST block hit and `goto done`
  -- ends evaluation there, and cfm.lua pushes only that headline. Evaluated at
  -- its old position (step 5) a block-tier traversal hit would therefore
  -- SHADOW WAF_RCE / WAF_PHP_WRAPPER / WAF_SQLI / WAF_UPLOAD_* / WAF_CVE on any
  -- request that carries both a traversal marker and their payload (wrapper LFI
  -- `php://filter/...resource=../../etc/passwd`, LFI→RCE `../../proc/self/
  -- environ;wget …`, `${jndi:…}&f=../../etc/passwd`) — and because the
  -- traversal family is held, those requests would lose the 6h nft ban and the
  -- alert the armed family gave them. Running last, the armed family owns the
  -- headline and the ban; a traversal-only request still blocks at the edge.
  -- If WAF_TRAVERSAL is ever armed by default this ordering is merely harmless.
  --
  -- Known limits of fixing this by ORDER (decision record in
  -- docs/waf-autoblock-design.md): the order encodes the SHIPPED arming state
  -- only — an operator who arms TRAVERSAL and un-arms an earlier family
  -- (RCE = 0 after an FP) gets the mirror image; and a traversal-only scanner
  -- request runs the remaining detectors before blocking instead of
  -- short-circuiting at step 5 (~11.5k such requests/week fleet-wide — a few
  -- string scans each, negligible). Pushing every block-tier hit instead was
  -- considered and REJECTED: it needs the block short-circuit removed, and
  -- cheap-first with the heavy scanners skipped on blocked requests is the
  -- design. Revisit only if a second held family appears, and then by letting
  -- record() continue past a HELD family's block only.
  do
    local mode = rule_mode(CFG.rule_traversal, "block")
    if mode ~= "disabled" and not spare[101] then
      -- NATIVE: stage 3 (CFG.native_source[101]), cfm_waf_native_request.lua.
      st[101] = (said[101] or det.detect_traversal(uri, args, get_scan_ua())) and "TRAVERSAL" or false
      if st[101] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        ttl, mode = mode_ttl_action(mode, ttl)
        if record("WAF_TRAVERSAL", ttl, mode, RULE_IDS.rule_traversal) then goto done end
      end
    end
  end

  -- ── Raw-path traversal (rule 103) — same family, same late position ───────
  -- A `..` segment in the RAW request path, which nginx resolved away before
  -- rule 101 saw `uri` (see detect_raw_path_dotdot). WAF_TRAVERSAL like 101, so
  -- it sits beside it after every armed block family for the same shadowing
  -- reason; 101 runs first so a request both catch keeps its classic label.
  do
    local mode = rule_mode(CFG.rule_traversal_raw_path, "block")
    if mode ~= "disabled" and not spare[103] then
      -- NATIVE: stage 3 (CFG.native_source[103]), cfm_waf_native_request.lua.
      st[103] = (said[103] or det.detect_raw_path_dotdot(raw_uri)) and "RAW_PATH" or false
      if st[103] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        ttl, mode = mode_ttl_action(mode, ttl)
        if record("WAF_TRAVERSAL:RAW_PATH", ttl, mode, RULE_IDS.rule_traversal_raw_path) then goto done end
      end
    end
  end

  -- ── Shell command writing an executable file (331) — block, ban held, so late
  -- Block since 2026-12-06 with the ban held per rule (HoldAutoblock,
  -- RULE_331 = 0): WAF_RCE is armed, so a held hit placed earlier would take
  -- the headline and the ban from an armed rule on the same request. Still
  -- after the logonly dropper / backdoor scanners, and before 417, which
  -- reads the same terminal posts.
  do
    local mode = rule_mode(CFG.rule_shell_write_exec, "block")
    if mode ~= "disabled" and not spare[331] then
      local tag = said[331]
      if tag == nil then tag = det.detect_shell_write_exec(get_norm_ab()) end
      -- NATIVE: stage 3 (CFG.native_source[331]), cfm_waf_native_request.lua.
      st[331] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_RCE:SHELL_" .. tag, ttl, mode, RULE_IDS.rule_shell_write_exec) then goto done end
      end
    end
  end

  -- ── 404's scorer over the whole body (417) — block, ban held, so late ────
  -- Block since 2026-11-24, ban held per rule (HoldAutoblock, RULE_417 = 0).
  -- Only when 404's 2 KB head scored nothing: PHP saved through a form field
  -- (an editor, a file manager's put) sits wherever the file puts it. A body
  -- no longer than the head is read only where 404 could not read it as PHP
  -- gets it (a multipart body, a JSON one with escapes: php_body_head_blind)
  -- or when 404 did not run; otherwise 417 would score what 404 just scored.
  -- detect_php_webshell_body's cheap raw gate keeps a body with nothing a
  -- score can come from out of the decoder. Late, after every armed block
  -- rule (a held block evaluated earlier would end the check before an armed
  -- rule's ban) and after the logonly body rules (at step 15 it took the
  -- headline and the push from 331, 431-439 and 330).
  do
    local dmode = rule_mode(CFG.rule_php_webshell_body_deep, "logonly")
    -- Not on the code-editor / installer endpoints the other body-PHP rules
    -- stand down for (is_known_legit_php_upload_endpoint: Code Snippets and
    -- String Locator saves, the plugin / theme installer): there a whole PHP
    -- file is the request's purpose, and at block it would be a 403.
    if dmode ~= "disabled" and body_inspect_ok and not st.php_body_head_hit
       and not legit_archive_upload then
      local head_len = tonumber(CFG.php_webshell_max_scan_len) or CFG.max_scan_len
      local deep_len = tonumber(CFG.php_webshell_deep_scan_len) or 32768
      if deep_len > head_len
         and (#body > head_len or not st.php_body_head_read or det.php_body_head_blind(body, headers)) then
        local tag
        -- NATIVE: stage 3 (CFG.native_source[417]), as 434 above: compared
        -- only here, where the Lua reads.
        do
          local rid = RULE_IDS.rule_php_webshell_body_deep
          local skipped = critical_only or (skip_rule_ids and skip_rule_ids[rid]) or false
          if not native_says_clean(rid, headers, skipped) then
            tag = native_decide(rid, det.detect_php_webshell_body(body, headers, deep_len), native_tag_same, headers, ctx.host, uri,
              skipped, det.php_webshell_deep_why, body)
          end
        end
        if tag then
          local ttl = (dmode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
          if record("WAF_PHP_WEBSHELL_BODY:DEEP_" .. tag, ttl, dmode, RULE_IDS.rule_php_webshell_body_deep) then goto done end
        end
      end
    end
  end

  -- ── php-src advisory of 2026-11-19, rule 10032 ──────────────────────────
  -- Block since 2026-11-28 for BASIC_OVERSIZE (the advisory's proof), ban
  -- held per rule (HoldAutoblock, RULE_10032 = 0); OVERSIZE (any other
  -- scheme: a rare legitimate large token) stays logonly. Header only, late,
  -- after every armed block rule, and the held 417.
  do
    local mode = rule_mode(CFG.rule_cve_php_oversized_auth, "block")
    if mode ~= "disabled" and not spare[10032] then
      local tag = said[10032]
      if tag == nil then tag = det.detect_cve_php_oversized_auth(headers) end
      -- NATIVE: stage 3 (CFG.native_source[10032]), cfm_waf_native_request.lua.
      st[10032] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CVE:CVE_2026_129496:PHP:" .. tag, ttl, mode, RULE_IDS.rule_cve_php_oversized_auth) then goto done end
      end
    end
  end
  -- ── Secret file by name (104, block, ban held) ─────────────────────────
  -- Late, after every armed block family and the held rules: a block
  -- promotion holds its ban (HoldAutoblock), and a held block must not shadow
  -- an armed one (CLAUDE.md §6). Before 612, 530 and 531, which are weaker tells.
  do
    local mode = rule_mode(CFG.rule_secret_file_path, "block")
    if mode ~= "disabled" and not spare[104] then
      local tag = said[104]
      if tag == nil then tag = det.detect_secret_file_path(m_lower, uri, ctx.host) end
      -- NATIVE: stage 3 (CFG.native_source[104]), cfm_waf_native_request.lua.
      st[104] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_SECRET_FILE:" .. tag, ttl, mode, RULE_IDS.rule_secret_file_path) then goto done end
      end
    end
  end

  -- ── The body's own delimiter inside a file (420, block, ban held) ───────
  -- Last but for 613, like it: the shape names no payload, so every rule that
  -- does keeps the headline, and the ban an operator may have armed for it.
  do
    local f = ctx.body_facts
    local mode = rule_mode(CFG.rule_body_facts_glued, "logonly")
    if f and body_inspect_ok and mode ~= "disabled" and not spare[420] then
      -- NATIVE: stage 3 (CFG.native_source[420]), cfm_waf_native_request.lua.
      st[420] = (said[420] or f.glued) and "GLUED" or false
      if st[420] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_UPLOAD_CONTENT:FACTS_GLUED", ttl, mode, RULE_IDS.rule_body_facts_glued) then goto done end
      end
    end
  end

  -- ── A repeated Content-Type header (613, block, ban held) ──────────────
  -- The last block rule: the shape says nothing about the payload, so any
  -- rule that names one (331, 10032 and 104 included, an operator may have
  -- armed them) keeps the headline and its ban. 604 switched off or excluded
  -- on the vhost stands 613 down too: that let such a client through before
  -- 613 existed, and must still.
  do
    local mode = rule_mode(CFG.rule_content_type_repeated, "block")
    if rule_mode(CFG.rule_content_type_anomaly, "logonly") == "disabled"
       or (ctx.skip_rule_ids and ctx.skip_rule_ids[RULE_IDS.rule_content_type_anomaly]) then
      mode = "disabled"
    end
    if mode ~= "disabled" and not spare[613] then
      -- NATIVE: stage 3 (CFG.native_source[613]), cfm_waf_native_request.lua.
      st[613] = (said[613] or det.detect_content_type_repeated(headers)) and "CT_REPEATED" or false
      if st[613] then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CT_ANOMALY:CT_REPEATED", ttl, mode, RULE_IDS.rule_content_type_repeated) then goto done end
      end
    end
  end

  -- ── Fetch-metadata missing (headless / automation tell) — logonly ───────
  -- (Last but 530, which is no security finding at all.)
  -- Track-2 Stage 1b, the edge-only "Sec-Fetch tell": a UA that CLAIMS a modern
  -- Sec-Fetch-capable browser (Chrome >= 76 / Firefox >= 90) but sends a text/html
  -- GET|HEAD navigation with NO Sec-Fetch-* AND NO Accept-Language. Stacked weak
  -- signals — a real browser normally emits both — so honest CLI clients (they
  -- don't claim a browser) and self-declared crawlers (skipped in the detector)
  -- never match; the one real-browser exception, in-app WebViews (social apps,
  -- ad SDKs), gets its own NO_FETCH_META_IN_APP tag, clamped to logonly below
  -- whatever the rule's mode is. Google-front-end relayed requests get
  -- NO_FETCH_META_GFE: measured apart, NOT clamped (spoofable, undecided). Shadow-only for burn-in; feeds the per-client challenge
  -- score later, per tag.
  --
  -- Placed LAST on purpose: it is the WEAKEST signal here, so it must never become
  -- the headline `final_reason` ahead of a real finding. record() keeps the strongest
  -- action (highest severity wins) and, among equal-severity logonly hits, the FIRST
  -- to fire owns the headline — so running this after every other rule means it only
  -- surfaces as the primary reason when nothing stronger matched. All hits are still
  -- recorded in `hits`, so nothing is lost either way.
  do
    local mode = rule_mode(CFG.rule_fetch_metadata_missing, "logonly")
    if mode ~= "disabled" and not spare[612] then
      local tag = said[612]
      if tag == nil then tag = det.detect_fetch_metadata_missing(headers, method, uri) end
      -- NATIVE: stage 3 (CFG.native_source[612]), cfm_waf_native_request.lua.
      st[612] = tag or false
      if tag then
        st.twin_hit = true
        -- The in-app tag (a real person inside TikTok & co., header-poor by the
        -- app's stack) is measurement-only: the rule's mode is per-rule, so a
        -- promotion of the tell proper would otherwise enforce on that known
        -- real-person pool exactly as on automation. Clamp it to logonly here —
        -- it is recorded, counted and separable, but never challenged/blocked
        -- whatever rule_fetch_metadata_missing is set to.
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_FETCH_METADATA:" .. tag, ttl, mode, RULE_IDS.rule_fetch_metadata_missing) then goto done end
      end
    end
  end

  -- ── WooCommerce add-to-cart by GET from a crawler (530; 531 below) ───────
  -- Since 2026-12-15 the rule's mode (challenge_v2) applies to the NO_REFERER
  -- tag only, and not to a named in-app browser's: CRAWLER keeps its
  -- logonly verdict (cfm.lua's 301 follows a logonly verdict) and XSITE (a
  -- link from another site: possibly a person) and the in-app tag stay
  -- measurement only.
  -- A cost signal, not an attack, so it runs after every rule, 612 included:
  -- cfm.lua pushes only the headline. At logonly, when both match, 612 owns
  -- the headline and 530 is in also_rule_ids. A challenged NO_REFERER
  -- (2026-12-15) outranks 612's logonly hit and takes the headline, 612 then
  -- in also_rule_ids (its tagged push is not made for that request).
  do
    local cart_tag
    local mode = rule_mode(CFG.rule_wc_cart_get_crawl, "challenge_v2")
    if mode ~= "disabled" and not spare[530] then
      local tag, in_app = said[530], nil
      if tag then
        in_app = tag:find("+IN_APP", 1, true) ~= nil
        tag = tag:match("^[^+]*")
      else
        tag, in_app = det.detect_wc_cart_get_crawl(m_lower, args, headers, cookie, ctx.host, get_norm_ab)
      end
      -- 530 excluded on this vhost records nothing: 531 then takes the link.
      -- NATIVE: stage 3 (CFG.native_source[530]), cfm_waf_native_request.lua.
      st[530] = tag and (in_app and tag .. "+IN_APP" or tag) or false
      if tag then st.twin_hit = true end
      cart_tag = tag and not (skip_rule_ids and skip_rule_ids[RULE_IDS.rule_wc_cart_get_crawl])
      if tag then
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_CART_CRAWL:" .. tag, ttl, mode, RULE_IDS.rule_wc_cart_get_crawl) then goto done end
      end
    end
    -- The wishlist link (531): the same detector on another field. Not when 530
    -- counted the request, so a link that carries both fields is counted once.
    mode = rule_mode(CFG.rule_wc_wishlist_get_crawl, "logonly")
    if mode ~= "disabled" and not spare[531] and not cart_tag then
      local tag, in_app = said[531], nil
      if tag then
        in_app = tag:find("+IN_APP", 1, true) ~= nil
        tag = tag:match("^[^+]*")
      else
        tag, in_app = det.detect_wc_cart_get_crawl(m_lower, args, headers, cookie, ctx.host, get_norm_ab, "add_to_wishlist")
      end
      -- NATIVE: stage 3 (CFG.native_source[531]), cfm_waf_native_request.lua.
      st[531] = tag and (in_app and tag .. "+IN_APP" or tag) or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        if record("WAF_WISHLIST_CRAWL:" .. tag, ttl, mode, RULE_IDS.rule_wc_wishlist_get_crawl) then goto done end
      end
    end
  end

  ::done::
  -- SQLi shapes past the value-break guard (334), probe markers (335) and
  -- scanner User-Agents rule 201 does not know (336). Path, query and
  -- User-Agent only (see the detectors). Here, last: blocks with the ban held,
  -- and where one is at a challenge (a node's own mode), the first hit of a
  -- tier owns the headline, and a cleared client's hit is judged by that
  -- headline, so placed earlier it would turn a high-risk challenge-tier hit
  -- behind it (a reverse shell), which a cleared client gets as a 403, into
  -- logonly. Behind a block they ride also_rule_ids.
  do
    local mode = rule_mode(CFG.rule_sqli_shape, "challenge_v2")
    if mode ~= "disabled" and not spare[334] then
      local tag = said[334]
      if tag == nil then
        local _, scw = get_sqli_ua()
        tag = det.detect_sqli_shape(get_scan_ua(), scw)
      end
      -- NATIVE: stage 3 (CFG.native_source[334]), cfm_waf_native_request.lua.
      st[334] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_SQLI_SHAPE:" .. tag, ttl, mode, RULE_IDS.rule_sqli_shape)
      end
    end
  end
  do
    local mode = rule_mode(CFG.rule_probe_marker, "challenge_v2")
    if mode ~= "disabled" and not spare[335] then
      local tag = said[335]
      if tag == nil then tag = det.detect_probe_marker(uri, get_scan_ua(), get_norm_args()) end
      -- NATIVE: stage 3 (CFG.native_source[335]), cfm_waf_native_request.lua.
      st[335] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_PROBE:" .. tag, ttl, mode, RULE_IDS.rule_probe_marker)
      end
    end
  end
  do
    local mode = rule_mode(CFG.rule_scanner_ua, "challenge_v2")
    if mode ~= "disabled" and not spare[336] then
      local tag = said[336]
      if tag == nil then tag = det.detect_scanner_ua(headers) end
      -- NATIVE: stage 3 (CFG.native_source[336]), cfm_waf_native_request.lua.
      st[336] = tag or false
      if tag then
        st.twin_hit = true
        local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
        record("WAF_SCANNER_UA:" .. tag, ttl, mode, RULE_IDS.rule_scanner_ua)
      end
    end
  end
  -- 10045's TOKEN (step 0): last for the same reason, since it is low-risk
  -- after clearance (LOW_RISK_AFTER_CLEARANCE).
  -- 410's TOOL (step 34) and 439 (step 60), likewise.
  if st.owner_tool then
    record(st.owner_tool.reason, st.owner_tool.ttl, st.owner_tool.action, RULE_IDS.rule_webshell_path)
  end
  if st.php_numeric_xor then
    record(st.php_numeric_xor.reason, st.php_numeric_xor.ttl, st.php_numeric_xor.action,
      RULE_IDS.rule_php_numeric_xor_obfuscation)
  end
  if st.yootheme_token then
    record("WAF_CVE:CVE_2026_154967:YOOTHEME:TOKEN", CFG.default_ttl_sec, st.yootheme_token,
      RULE_IDS.rule_cve_yootheme_customizer)
  end
  -- 614: a rule that acts could not be asked about this request, for what the sender did
  -- (configs/cfm-waf.rules, cfm-edge's `phase: unanswered`). Of its body the engine says it
  -- in $cfm_waf_hits, of the rest in its answer to the call above.
  do
    local rid = RULE_IDS.rule_unanswered
    local mode = rule_mode(CFG.rule_unanswered, "challenge_v2")
    if mode ~= "disabled" and not (skip_rule_ids and skip_rule_ids[rid])
       and type(CFG.native_source) == "table" and CFG.native_source[rid] ~= "lua" then
      local a = st.native and st.native ~= 0 and st.native.hits[rid]
      local p = body ~= "" and native_request(headers) or nil
      local b = p and p.hits[rid]
      -- what the vhost, or the node, takes: 420 is that shape's own rule
      if b and b.tag == "BODY" and (skip_rule_ids and skip_rule_ids[420] or CFG.rule_body_facts_glued == "disabled") then
        b = nil
      end
      if a or b then
        local skip = { skip_rule_ids or native_req.NONE, critical_only }
        for _, h in ipairs({ a and { tag = a[1], ids = a[4], n = a[3], nr = st.native.nr } or false,
                             b and { tag = b.tag, ids = b.k, n = b.o, nr = p.nr, body = true } or false }) do
          local seen = h and native_unanswered(h, skip, h.body and legit_archive_upload, php_hostile_asset_upload)
          if seen then
            log_evidence(rid, ctx.host, ip, "tag=" .. h.tag .. " rules=" .. seen)
            local ttl = (mode == "block") and CFG.block_ttl_sec or CFG.default_ttl_sec
            record("WAF_UNREAD:" .. h.tag, ttl, mode, rid)
          end
        end
      end
    end
  end
  -- What the engine had no answer to for a reason of ours (native_silent).
  if st.native and st.native ~= 0 then
    local h = st.native.hits[RULE_IDS.rule_unanswered]
    native_silent_rules(st.native.nr, h and { ids = h[4], n = h[3] }, ctx.host, uri)
  end
  if body_inspect_ok and type(CFG.native_source) == "table" then
    local p, why = native_request(headers)
    if p then
      local h = p.hits[RULE_IDS.rule_unanswered]
      native_silent_rules(p.nr, h and { ids = h.k, n = h.o }, ctx.host, uri)
    elseif native_ffi() and native.loaded(nil, 0, 416) ~= 0 then -- else this worker has no engine
      native_silent("body", why, ctx.host, uri)
    end
  end
  -- Rule 337 (a Cloudflare address that names no real client, logonly):
  -- here, last, after every rule and behind any block that ended the check,
  -- so it rides also_rule_ids behind a stronger hit (the .git probes it
  -- measures are rule 104 blocks) and is the headline only when nothing
  -- else hit. The Cloudflare ranges are the edge's own trusted_proxies.conf.
  do
    local mode = rule_mode(CFG.rule_cf_noclient, "logonly")
    if mode ~= "disabled" and not spare[337] and ctx.peer then
      local okr, sip = pcall(require, "cfm_selfip")
      local tp = okr and type(sip) == "table" and sip.is_trusted_proxy or nil
      local tag = said[337]
      if tag == nil then tag = tp and det.detect_cf_noclient(ip, ctx.peer, ctx.cf_ip, ctx.headers, tp) end
      -- NATIVE: stage 3 (CFG.native_source[337]), cfm_waf_native_request.lua.
      if tp then st[337] = tag or false end
      if tag then
        st.twin_hit = true
        record("WAF_CF_NOCLIENT:" .. tag, CFG.default_ttl_sec, mode, RULE_IDS.rule_cf_noclient)
      end
    end
  end
  -- An earlier block ended evaluation before a deferred block (10042, 10041,
  -- 333, the held ones', 511, 201) was recorded: keep the hit (it does not take the headline,
  -- an equal-severity hit is already there).
  if st.wp2shell_oversize then
    record(st.wp2shell_oversize.reason, st.wp2shell_oversize.ttl, "block",
      RULE_IDS.rule_cve_wp2shell_oversize)
    st.wp2shell_oversize = nil
  end
  if st.sessionreaper_held then
    record(st.sessionreaper_held.reason, st.sessionreaper_held.ttl, "block",
      RULE_IDS.rule_cve_magento_sessionreaper_held)
    st.sessionreaper_held = nil
  end
  record_held()
  if st.xmlrpc_pingback then
    record(st.xmlrpc_pingback.reason, st.xmlrpc_pingback.ttl, "block", RULE_IDS.rule_xmlrpc_pingback)
    st.xmlrpc_pingback = nil
  end
  if st.bad_ua then
    record(st.bad_ua.reason, st.bad_ua.ttl, "block", RULE_IDS.rule_bad_ua)
    st.bad_ua = nil
  end
  -- Rule 333 (rule 329's object with a wordpress_logged_in_ cookie, see
  -- step 31b): a block an earlier block cut short, or a logonly / challenge
  -- mode, recorded last so a non-block hit is the headline only when nothing
  -- else hit.
  if st.php_obj_cookie then
    record(st.php_obj_cookie.reason, st.php_obj_cookie.ttl, st.php_obj_cookie.action,
      RULE_IDS.rule_php_object_injection_wp_cookie)
    st.php_obj_cookie = nil
  end
  if final_sev == 0 then
    return false, nil, nil, nil
  end
  return true, final_reason, final_ttl, final_action, hits, final_rule_id
end

-- check_impl, plus a deferred block on a raise. Rule 201's block used to end
-- evaluation at step 1 and rule 511's at step 26, so a scanner request
-- (sqlmap, nikto …) or a pingback never reached a later rule; they now run
-- them all first (see "Bad UA block, deferred" and "XML-RPC pingback block,
-- deferred"), and under fail_open a rule that raised would let the request
-- through uninspected (cfm.lua's waf_error) where it used to be blocked.
-- Blocked as the deferred rule here instead (511, then 10042, 10041, 333, the held
-- rules' blocks, 201, the first one pending; the request blocks either way); with no deferred block
-- the error goes up as before. A deferred 511 is stored only when 511 is not excluded for the
-- vhost; 201's is stored regardless, so its exclusion is checked here.
function _M.check(ctx)
  -- native_req's part, one slot per rule it compares (0: its twin did not run): a
  -- table with its slots there costs less than one that grows on every request
  local st = { native = false, twin_hit = false,
               [102] = 0, [103] = 0, [104] = 0, [201] = 0, [202] = 0, [308] = 0, [321] = 0, [336] = 0,
               [410] = 0, [411] = 0, [413] = 0, [602] = 0, [603] = 0, [604] = 0, [607] = 0, [608] = 0,
               [609] = 0, [612] = 0, [613] = 0, [10012] = 0, [10023] = 0, [10032] = 0,
               [101] = 0, [302] = 0, [306] = 0, [310] = 0, [312] = 0, [313] = 0, [314] = 0, [315] = 0,
               [316] = 0, [317] = 0, [320] = 0, [332] = 0, [335] = 0, [801] = 0,
               [301] = 0, [303] = 0, [304] = 0, [305] = 0, [307] = 0, [309] = 0, [318] = 0, [319] = 0,
               [322] = 0, [323] = 0, [324] = 0, [325] = 0, [326] = 0, [327] = 0, [328] = 0, [330] = 0,
               [331] = 0, [334] = 0, [601] = 0, [605] = 0, [606] = 0, [701] = 0, [702] = 0,
               [329] = 0, [333] = 0, [440] = 0, [530] = 0, [10004] = 0, [10005] = 0, [10006] = 0,
               [10007] = 0, [10008] = 0, [10009] = 0, [10010] = 0, [10011] = 0, [10013] = 0, [10017] = 0,
               [10018] = 0, [10019] = 0, [10020] = 0, [10025] = 0, [10026] = 0, [10029] = 0, [10030] = 0,
               [10034] = 0, [10036] = 0, [10037] = 0, [10042] = 0, [10043] = 0,
               [10001] = 0, [10002] = 0, [10003] = 0, [10014] = 0, [10016] = 0, [10021] = 0, [10022] = 0,
               [10024] = 0, [10027] = 0, [10028] = 0, [10031] = 0, [10033] = 0, [10038] = 0, [10039] = 0,
               [10040] = 0, [10041] = 0, [10044] = 0, [338] = 0, [339] = 0, [10045] = 0,
               [337] = 0, [418] = 0, [419] = 0, [420] = 0, [501] = 0, [502] = 0, [510] = 0, [511] = 0,
               [512] = 0, [531] = 0 }
  local ok, hit, reason, ttl, action, hits, rule_id = xpcall(check_impl, debug.traceback, ctx, st)
  if ok then
    if st.native then native_req.settle(st.native, st, ctx) end
    return hit, reason, ttl, action, hits, rule_id
  end
  if st.native then native_req.raised() end
  local c = type(ctx) == "table" and ctx or {}
  local ua = st.bad_ua
  if ua and c.skip_rule_ids and c.skip_rule_ids[RULE_IDS.rule_bad_ua] then ua = nil end
  -- Under critical_only neither deferred block is of a kept family (201 is
  -- WAF_BAD_UA; a deferred 511 is not stored at all).
  if c.critical_only == true then ua = nil end
  -- The held CVE / RCE blocks deferred to the late group (10042, 10041, 333) too,
  -- honouring the vhost's rule excludes and critical_only as record() does.
  local ov = st.wp2shell_oversize
  if ov and c.skip_rule_ids and c.skip_rule_ids[RULE_IDS.rule_cve_wp2shell_oversize] then ov = nil end
  local sr = st.sessionreaper_held
  if sr and c.skip_rule_ids and c.skip_rule_ids[RULE_IDS.rule_cve_magento_sessionreaper_held] then sr = nil end
  local oc = st.php_obj_cookie
  if oc and oc.action ~= "block" then oc = nil end
  if oc and c.skip_rule_ids and c.skip_rule_ids[RULE_IDS.rule_php_object_injection_wp_cookie] then oc = nil end
  if oc and c.critical_only == true then oc = nil end  -- WAF_RCE is not a kept family
  local b, rid = st.xmlrpc_pingback, RULE_IDS.rule_xmlrpc_pingback
  if not b and ov then b, rid = ov, RULE_IDS.rule_cve_wp2shell_oversize end
  if not b and sr then b, rid = sr, RULE_IDS.rule_cve_magento_sessionreaper_held end
  if not b and oc then b, rid = oc, RULE_IDS.rule_php_object_injection_wp_cookie end
  -- the held ones' blocks: the first one the vhost does not exclude.
  for i = 1, (not b and st.held) and #st.held or 0 do
    local h = st.held[i]
    if not (c.skip_rule_ids and c.skip_rule_ids[h.rule_id])
       and not (c.critical_only == true and not _M.is_tenant_kept_reason(h.reason)) then
      b, rid = h, h.rule_id
      break
    end
  end
  if not b then b, rid = ua, RULE_IDS.rule_bad_ua end
  if not b then error(hit, 0) end
  -- One line a minute per node and rule (a scan sends this request by the
  -- thousand while the bug is live); without a dict, every time.
  local sh = c.shdict
  local first = true
  if sh and sh.add then
    local okadd, added, aerr = pcall(sh.add, sh, "waf_" .. rid .. "_raise", 1, 60)
    first = (not okadd) or added or aerr ~= "exists"
  end
  if first and ngx and ngx.log then
    ngx.log(ngx.ERR, "[cfm_waf] rule raised behind a deferred rule-", rid, " block; blocked as ", rid, " ip=",
            tostring(c.ip), " host=", tostring(c.host), " uri=", tostring(c.uri), " err=", tostring(hit))
  end
  -- Only the deferred hits (511 first, 201 kept beside it): hits recorded
  -- before the raise are dropped (main never evaluated those rules on this
  -- request either).
  local out = { { reason = b.reason, ttl = b.ttl, action = "block", waf_rule_id = rid } }
  if ua and b ~= ua then
    out[2] = { reason = ua.reason, ttl = ua.ttl, action = "block", waf_rule_id = RULE_IDS.rule_bad_ua }
  end
  return true, b.reason, b.ttl, "block", out, rid
end

-- Reason families whose first ":"-tag stays in the should_push cooldown key —
-- see the comment inside should_push. Add a family here ONLY if its tag set is
-- fixed and small and the family has no block tier.
local PUSH_KEY_KEEPS_TAG = {
  WAF_FETCH_METADATA = true,
  -- Rule 530's tag is the client class (CRAWLER / NO_REFERER / XSITE), the
  -- split its burn-in is read by. Three tags; only NO_REFERER outside an
  -- in-app browser is challenged (2026-12-15), the rest logonly. Rule 531
  -- (the wishlist link) carries the same three.
  WAF_CART_CRAWL = true,
  WAF_WISHLIST_CRAWL = true,
}

-- Families whose push window is longer than push_cooldown_sec. Rule 530's
-- clients send about one request per IP per minute (Meta's ~350 addresses
-- spread ~130 a day each; the residential rotation 1-2 per address), so a
-- 60 s window pushed nearly every hit: ~80 k waf_trigger rows, RPCs and
-- waf.log lines a day on one node. An hour per (ip, tag) keeps who and which
-- population, and drops most of the volume. Applied to the logonly tier only:
-- an operator who promotes the rule gets the normal window, or its ban and
-- rung mark would lapse while the client kept hitting.
-- Rule 612 the same (2026-12-01): ~375 k lines a week on 8 nodes from ~15 k
-- IPs, the same address back every few minutes (a scraper walking a forum
-- ~50 times an hour, a comment spammer, an uptime poller). Nothing reads the
-- per-hit rows (the challenge-score seed it was built for was dropped
-- 2026-09-29); an hour per (ip, tag) keeps which clients and which tag.
local PUSH_COOLDOWN_FAMILY = {
  WAF_CART_CRAWL = 3600,
  WAF_WISHLIST_CRAWL = 3600, -- 531: 530's clients, on the wishlist link
  WAF_FETCH_METADATA = 3600,
}

-- also_rule_ids: the distinct waf_rule_ids in a check()'s `hits` other than
-- the headline one — the first ALSO_RULE_IDS_MAX in evaluation order, then
-- sorted (capping after a sort would always drop the high ids, the 10xxx CVE
-- band first). cfm.lua ships them on the ip_push so a rule that only ever
-- matches BEHIND a stronger one (a logonly scanner that loses the headline to
-- a challenge-tier rule) is measurable. A rule placed after a BLOCK never runs
-- on that request (`goto done`), so it cannot appear here — except the
-- deferred blocks (10041, 333, the held ones', 511, 201), appended at ::done:: behind an
-- earlier block. Record-only.
local ALSO_RULE_IDS_MAX = 16
function _M.also_rule_ids(hits, headline_id)
  local out, seen = {}, {}
  if type(hits) ~= "table" then return out end
  for _, h in ipairs(hits) do
    local id = tonumber(h and h.waf_rule_id)
    if id and id > 0 and id ~= headline_id and not seen[id] then
      seen[id] = true
      out[#out + 1] = id
      if #out >= ALSO_RULE_IDS_MAX then break end
    end
  end
  table.sort(out)
  return out
end

-- The verdict a WAF test address ([webdetector] WAF_TEST_IPS) is told in its
-- X-CFM-WAF response header: "none" when nothing matched, else the headline
-- "<rule id>:<action>" first, then every other matched rule's, at most
-- ALSO_RULE_IDS_MAX of them ("401:block,402:block,418:logonly"). Rule ids
-- and actions only: never a reason tag, which can carry request bytes.
function _M.test_verdict(hit, headline_id, action, hits)
  if not hit then return "none" end
  local hid = tonumber(headline_id)
  local out = { tostring(hid or 0) .. ":" .. tostring(action or "challenge"):gsub("[^%w_]", "") }
  local seen = { [hid or 0] = true }
  if type(hits) == "table" then
    for _, h in ipairs(hits) do
      local id = tonumber(h and h.waf_rule_id)
      if id and id > 0 and not seen[id] then
        seen[id] = true
        local a = tostring(h.action or "-"):gsub("[^%w_]", "")
        out[#out + 1] = id .. ":" .. a
        if #out > ALSO_RULE_IDS_MAX then break end
      end
    end
  end
  return table.concat(out, ",")
end

function _M.should_push(shdict, ip, reason, action, rule_id)
  if not shdict or not ip or ip == "" then return true end
  -- Dedup on (ip, reason FAMILY, action tier).
  --   * FAMILY (the part before the first ":", the same identity
  --     WAF_HIGH_RISK_REASONS keys on) drops the volatile ":score=N" / per-hit
  --     tag that scored rules append — e.g. "WAF_BAD_UA:<tag>:score=6". Keying
  --     on the whole reason gave every hit a distinct key, so a scanner
  --     sweeping many URIs from one IP escaped the 60s cooldown entirely and
  --     emitted a cfm.waf.log record + ip_push RPC per hit (audit F31).
  --   * ACTION tier is essential and must NOT be dropped: WAF families mix
  --     enforcement tiers (e.g. WAF_RCE = block rules 320/329/332 + challenge_v2 322-327),
  --     and the Go waf_security autoblock feeds on `action=block` pushes only.
  --     A family+ip-only key would let a cheap logonly recon hit consume the
  --     window and SUPPRESS the later block hit's push, so the IP is never
  --     autoblocked (a security under-report and an evasion primitive). Keying
  --     the action guarantees the first block hit of a family always pushes,
  --     while same-tier score/tag floods still collapse to one push per window.
  --   * RULE ID for the block tier (when the caller passes it): a family can
  --     have several block rules with different autoblock arming — WAF_CVE has
  --     the armed 10018/10019 next to 10020, which is held per rule
  --     (HoldAutoblock, RULE_<id> = 0). A family-keyed block window let a held rule's hit
  --     swallow the armed rule's push for push_cooldown_sec: send the held
  --     request first, then the real one, and no ban or alert followed. One
  --     push per (block rule, ip) per window is still bounded by the number of
  --     block rules. Lower tiers stay family-keyed (Phase 1 only feeds block).
  local fam = (reason and reason:match("^([^:]+)")) or "WAF"
  local key_reason = fam
  if PUSH_KEY_KEEPS_TAG[fam] then
    -- Families whose tags are a FIXED, small set of categories that are meant to
    -- be compared against each other (not a volatile per-hit score/tag) keep the
    -- tag in the key: WAF_FETCH_METADATA's NO_FETCH_META_NO_ACCEPT_LANG vs
    -- NO_FETCH_META_IN_APP (and NO_FETCH_META_GFE) are populations read apart
    -- (the in-app pool is a real person's), and they share CGNAT mobile IPs — a
    -- family-keyed window would drop whichever tag fires second per IP in the
    -- window and bias exactly that comparison. Safe here because the family has
    -- no block rule and feeds no autoblock (its challenge tier, 530's
    -- NO_REFERER since 2026-12-15, never does) and has three tags, so a
    -- per-IP flood still collapses to at most three pushes per window.
    key_reason = (reason and reason:match("^[^:]+:[^:]+")) or fam
  end
  -- challenge_v2 is its own action tier, like the others, so a plain-challenge
  -- window never masks the push that writes the daemon's rung mark. It is
  -- host-agnostic like every tier. The mark is per IP (handleIPPush ->
  -- MarkChallengeV2IP), so the first push arms every web host of the IP. The
  -- key carried the Host from 2026-09-23, while the mark was per (ip,host) and
  -- a family-keyed window dropped it for every host after the first; a
  -- push_v2_host_cap budget bounded it, because $host is client-chosen. Both
  -- went once the mark became per IP.
  local rid = tonumber(rule_id)
  if action == "block" and rid and rid > 0 then
    key_reason = key_reason .. "#" .. rid
  end
  local k  = "wafpush|" .. key_reason .. "|" .. (action or "na") .. "|" .. ip
  local win = (action == "logonly" and PUSH_COOLDOWN_FAMILY[fam]) or CFG.push_cooldown_sec
  local ok = shdict:add(k, 1, win)
  return ok == true
end

-- WAF reason families that should escalate to block (instead of degrading to
-- logonly) when a "challenge"-mode rule fires under valid clearance. Match is
-- on the family prefix before the first ":" (so "WAF_RCE:REVERSE_SHELL" still
-- hits). Source of truth: docs/waf.md "High-risk reasons".
_M.WAF_HIGH_RISK_REASONS = {
  WAF_RCE                = true,
  WAF_UPLOAD_CONTENT     = true,
  WAF_UPLOAD_FNAME       = true,
  WAF_UPLOAD_OBFUSCATION = true,
  WAF_CMD_PAYLOAD        = true,
  WAF_B64_INJECT         = true,
  WAF_SHELLSHOCK         = true,
  WAF_PHP_WEBSHELL_BODY  = true,
  WAF_WEBSHELL           = true,
  WAF_TRAVERSAL          = true,
  WAF_XXE                = true,
  WAF_CVE                = true,
  WAF_BACKDOOR           = true,
}

-- For cfm.lua's post-clearance login cap: rule 501's hit at a challenge tier
-- (the tier the post-clearance conversion turned into logonly), anywhere in
-- the hit list, not only as the headline: an equal-tier rule that runs
-- earlier, 302 on a stray `<script` arg, takes the headline. nil when 501 did
-- not match, or matched at logonly (an operator stepping 501 back). Also how
-- long its window is.
function _M.hits_auth_burst(hits)
  if type(hits) ~= "table" then return nil end
  for _, h in ipairs(hits) do
    if type(h) == "table" and tonumber(h.waf_rule_id) == RULE_IDS.rule_auth_burst
       and CHALLENGES[h.action] then
      return h
    end
  end
  return nil
end
function _M.auth_window_sec() return tonumber(CFG.auth_window_sec) or 20 end

-- WAF reason families that keep running when a SITE OWNER switches the WAF
-- off for its site (a keep_critical whole-WAF exclude): a named vulnerability
-- being exploited, or a webshell being reached, is never the site's own
-- traffic. The operator's own excludes have no such limit. Go twin:
-- wafTenantKeptFamilies (internal/webdetector/waf_exclude_tenant.go), kept
-- equal by TestWAFTenantKeptFamilies_LuaParity.
-- WAF_UNREAD (614) with them: it stands for a rule of theirs that could not be asked, and
-- there for no other.
_M.WAF_TENANT_KEPT_REASONS = {
  WAF_CVE      = true,
  WAF_WEBSHELL = true,
  WAF_UNREAD   = true,
}

function _M.is_tenant_kept_reason(reason)
  if not reason or reason == "" then return false end
  local prefix = reason:match("^([^:]+)") or reason
  return _M.WAF_TENANT_KEPT_REASONS[prefix] == true
end

-- Reasons of a high-risk family that say little about a client who solved a
-- challenge: a request that runs nothing and that another application may
-- also get. Exact reasons; after clearance they degrade to logonly instead of
-- a 403 and a ban. 10045's TOKEN: the exploit's POST is judged by itself. 439: a
-- member's mathematics can look like it. 410's TOOL: an owner's own adminer.php, and a
-- gallery's API.
-- Such a hit must be recorded at ::done::, or it hides a high-risk one.
_M.LOW_RISK_AFTER_CLEARANCE = {
  ["WAF_CVE:CVE_2026_154967:YOOTHEME:TOKEN"] = true,
  ["WAF_BACKDOOR:NUMERIC_XOR_OBFUSCATION"] = true,
  ["WAF_WEBSHELL:TOOL:adminer.php"] = true,
  ["WAF_WEBSHELL:TOOL:ws.php"] = true,
}

function _M.is_high_risk_reason(reason)
  if not reason or reason == "" or _M.LOW_RISK_AFTER_CLEARANCE[reason] then return false end
  local prefix = reason:match("^([^:]+)") or reason
  return _M.WAF_HIGH_RISK_REASONS[prefix] == true
end

-- A cleared client's request that a block without a ban heads (a held rule's, 201's): the
-- first hit behind it that would head it as a block of its own after clearance, a challenge
-- of a high-risk family whose ban is not held. That one is then what waf_security hears, as
-- it was before the held rules blocked. nil: the headline stays.
function _M.cleared_headline(hits, rule_id, after_high_risk)
  local r = MODES[rule_id]
  if after_high_risk == "logonly" or not (r and (r.hold or rule_id == RULE_IDS.rule_bad_ua)) then return nil end
  for _, h in ipairs(type(hits) == "table" and hits or {}) do
    local m = MODES[h.waf_rule_id]
    if CHALLENGES[h.action] and not (m and m.hold) and _M.is_high_risk_reason(h.reason) then return h end
  end
  return nil
end

-- Post-clearance challenge-loop converter. Returns (action, was_converted).
-- Only challenge-tier actions (CHALLENGES) are eligible
-- for conversion; everything else passes through unchanged. challenge_v2 gets
-- the same treatment as challenge here: a cleared client already solved a
-- challenge, so re-serving one (of either rung) would loop — the v2 rung is a
-- floor for UNCLEARED clients only, enforced at verify. Defence in depth: if
-- either default is itself "challenge", coerce it to the safe value for that
-- slot. The CFG sanitizer in cfm_cfg.lua whitelists {block, logonly} for the
-- after_* knobs, but a buggy caller passing "challenge" raw must not
-- reintroduce the loop.
function _M.post_clearance_action(action, reason, after_challenge, after_high_risk)
  if not CHALLENGES[action] then return action, false end
  if CHALLENGES[after_high_risk] then after_high_risk = "block" end
  if CHALLENGES[after_challenge] then after_challenge = "logonly" end
  if _M.is_high_risk_reason(reason) then
    return after_high_risk or "block", true
  end
  return after_challenge or "logonly", true
end

-- Live rule-mode tuning. Accepts the same values rule_mode() does:
-- "disabled" | "logonly" | "challenge" | "challenge_v2" | "challenge_click" | "block". Returns
-- true on success, (false, err) on rejection. Per-worker only — changes do
-- not survive reload. Intended for ops kill-switches and tests.
--
-- Name must start with "rule_": this prevents typos like
-- set_rule("max_scan_len", "block") from silently overwriting unrelated
-- numeric tuning fields with a string mode value.
function _M.set_rule(name, mode)
  if type(name) ~= "string" or name:sub(1, 5) ~= "rule_" then
    return false, "invalid rule name"
  end
  if mode ~= "disabled" and mode ~= "logonly" and mode ~= "challenge"
     and mode ~= "challenge_v2" and mode ~= "challenge_click" and mode ~= "block" then
    return false, "invalid mode"
  end
  CFG[name] = mode
  return true
end


-- This exposes the full CFG table (rule modes + tuning values) to cfm_stats.lua
-- without copying data or adding any runtime overhead to the hot path.
 
-- cfm.lua's question before a body's check: may cfm_body_facts time it per
-- function? Off only with body_prof = false in cfm_waf_config.lua.
function _M.body_prof_enabled()
  return CFG.body_prof ~= false
end

-- cfm.lua's question after reading a body past 32 KB: may cfm_body_facts scan
-- it for markers past the window? Off only with body_markers = false in
-- cfm_waf_config.lua.
function _M.body_markers_enabled()
  return CFG.body_markers ~= false
end

-- cfm.lua's question before a check: does a body read only because the
-- location buffers it decide the request? Not with body_buffered_enforce =
-- false in cfm_waf_config.lua (then it is in burn-in).
function _M.body_buffered_enforced()
  return CFG.body_buffered_enforce ~= false
end

-- cfm.lua's reader of cfm-edge's body facts: the parsed $cfm_body_facts, or
-- nil when not reported (cfm_waf_detectors.parse_body_facts).
function _M.parse_body_facts(line)
  return det.parse_body_facts(line)
end

-- cfm.lua's question after a check on a body with facts: the id of a
-- body-PHP rule (det.BODY_FACTS_PREFILTER_RULES) that hit although the facts
-- hold no marker, or nil. What a facts pre-filter would have missed;
-- measurement only, off with body_facts_prefilter_log = false.
function _M.body_facts_prefilter_miss(f, hits)
  -- incomplete facts (cut=1, or hidden= parts with evidence the line could
  -- not list, cfm-edge #68) say nothing about what the body held
  if CFG.body_facts_prefilter_log == false or not f or f.any_hit or f.cut or f.incomplete then return nil end
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id and det.BODY_FACTS_PREFILTER_RULES[h.waf_rule_id] then
      return h.waf_rule_id
    end
  end
  return nil
end

-- cfm.lua's question after a logonly verdict: should this request get rule
-- 530's crawler redirect? True when the hit list carries 530 with its
-- CRAWLER tag, the rule is not disabled and the redirect is on.
function _M.cart_crawl_redirect(hits)
  if CFG.wc_cart_crawl_redirect == false then return false end
  if rule_mode(CFG.rule_wc_cart_get_crawl, "challenge_v2") == "disabled" then return false end
  for _, h in ipairs(hits or {}) do
    if h.waf_rule_id == RULE_IDS.rule_wc_cart_get_crawl and h.reason == "WAF_CART_CRAWL:CRAWLER" then
      return true
    end
  end
  return false
end
_M.query_without_field = det.query_without_field

function _M.get_config()
  -- Return a shallow copy so callers cannot mutate the live CFG table.
  local snap = {}
  for k, v in pairs(CFG) do
    snap[k] = v
  end
  return snap
end

-- Return a shallow copy of the rule_id table so callers (Go-side mirror,
-- /api/v1/waf/rules endpoint, panel UI) can enumerate rules without being
-- able to mutate the live mapping.
function _M.get_rule_ids()
  local snap = {}
  for k, v in pairs(RULE_IDS) do
    snap[k] = v
  end
  return snap
end

-- Look up a single rule's stable numeric ID by its CFG key. Returns nil for
-- unknown keys.
function _M.rule_id_for(cfg_key)
  if type(cfg_key) ~= "string" then return nil end
  return RULE_IDS[cfg_key]
end

return _M
