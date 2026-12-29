# edge-native: edge Lua that moved into cfm-edge

CFM's edge logic is moving, one piece at a time, out of the Lua in
`configs/lua/` and into cfm-edge itself: a Rust module (`ngx_cfm`, ngx-rust),
a C module, or an nginx patch (`chrismfz/cfm-edge`, `patches/`, `modules/`).
The reasons are security (a parser in Rust instead of a string-handling Lua),
stability (no LuaJIT VM state on the hot path) and independence from the Lua
stack. Speed counts only with a measurement: the edge's Lua costs ~1.1 core
across the fleet (`docs/ROADMAP.md` §9f, "Where the edge's Lua spends CPU").

This folder is the record of what moved. Once a piece's Lua is removed from
`configs/lua/`, its entry stays here, for a rollback in an emergency, as a
reference for what the native code must keep doing, and as history. It is a
deliberate exception to the docs policy (CLAUDE.md §7: finished work is
deleted and left to git history): an entry here is the one place that says
how to put the Lua back.

Nothing here is packaged, deployed or run: the package stages `configs/`,
`scripts/` and `plugins/`, `make lua` reads `configs/lua/*.lua`, `make
test-lua` runs `scripts/tests/*_test.lua`, and no guard or workflow walks this
folder. Never load a file from here into an edge as is; a rollback follows
the entry's own steps.

## How a piece moves (CLAUDE.md, "Moving edge Lua into cfm-edge")

1. The native code ships in cfm-edge **off by default or shadow**, next to the
   Lua that still decides (as `cfm_body` did, 2026-12-15).
2. Both sides run the same fixture (the Go↔Lua parity pattern), and their
   live readings are compared on the canaries.
3. The native code decides; the Lua stays as the fallback for an edge
   without it (a feature degrades to "not reported", never breaks).
4. When every node runs a cfm-edge that has it, the Lua is removed, and its
   entry is written here **in the same change**.

## An entry: `NNNN-short-name/`

- `README.md`, with these headings:
  - **What it did**: the Lua's job, its inputs and outputs, the nginx phase.
  - **Why it moved**: the measured reason (security, stability,
    independence; speed only with numbers).
  - **Where it lives now**: the cfm-edge module / patch / directive, the
    variable or log line it produces, the cfm-edge version that first
    carried it.
  - **Behaviour kept and changed**: what the native code must keep doing
    (the parity fixtures), and anything that deliberately differs.
  - **Rollback**: the last CFM release and commit that shipped the Lua, and
    the exact steps to put it back. In an emergency that is a CFM release
    (or a downgrade to that one), not a hand edit: `/var/lib/cfm/lua/` is
    overwritten by the next upgrade (CLAUDE.md §5). A change that restores
    the Lua must also:
    - put the file back in `configs/lua/` AND in `scripts/install-edge.sh`
      `CFM_LUA_MANIFEST` (`check_shared_lua_layout.sh` pins the two equal),
      and in `internal/apiserver/edge_health_reload.go`'s Lua file list;
    - put back the conf lines that loaded or called it (`configs/*.conf`);
    - turn the native side off, so the two never both decide (the
      `ngx_cfm` directive or its drop-in, a patch's variable left unread);
    - put back any Go reader of its log keys or variables, and the Lua↔Go
      parity fixtures and tests that went with it;
    - say what to check after the reload (the log line, the variable, the
      test that must pass).
  - **Tests**: the parity fixture, the cfm-edge tests (Test::Nginx, fuzz),
    and the Lua tests that were removed with it.
- `original/`: the removed Lua files verbatim, with the commit they were
  taken from at the top of the README (`git show <sha>:configs/lua/<file>`).

## In flight

A piece on its way, before its Lua is removed. Its Lua carries a `NATIVE:`
note at the code that moves (`grep -rn 'NATIVE:' configs/lua`): where it
goes, the stage, what still decides. The docs that define the reading
name its source and stage too, so a session reading tells and signals
knows which side feeds a value without opening the Lua. The row and the
note change at each stage; at stage 4 the row becomes an entry below.

| What | Lua | Where it goes | Stage | Since |
|---|---|---|---|---|
| The Site Cache's rules: which request may be served from a copy, which `Set-Cookie` keeps an answer out | `cfm_cache.lua`: `micro_decision`, `static_gate`, `micro_setcookie_filter`. The marks of uncacheable pages, the counts and the locations stay. Since S3 the lifetime of a stored page and the end of an old copy are cfm-edge's doing, asked by `micro_settle` | cfm-edge `ngx_cfm`, `cfm_cache_policy` (`modules/cfm_cache`, `src/cache.rs`; its `NATIVE-CACHE.md`), asked by `cfm_cache_native.lua` | 1: compared; 2 with `SITE_CACHE_NATIVE = 1` | 2026-12-29 |
| Rule 416 (a body that IS a PHP file, `rule_php_file_body`) | `cfm_waf_detectors.lua`: `detect_php_file_body`'s kind (the first 256 bytes: BOM, blanks, `<?php` / `<?=`, the GIF polyglot). Its gates (method, WebDAV), the CT class and the multipart leg's own mode (`php_file_body_class`; `block` since 2026-12-22), the mode and `record()` stay in Lua | cfm-edge's native WAF engine (`cfm_waf_rules`, `NATIVE-WAF.md`): rule 416 of `configs/cfm-waf.rules`, its `php_file_start` check, `$cfm_waf_hits` | 3 (default since 2026-12-28; shadow before): the engine decides, clean answers and hits, and the Lua runs where it has no answer (`docs/waf.md` "Rule 416") and on a sample, which is compared (`[cfm_waf] kind=waf_parity`). `CFG.native_source`; `edge_health` check M says whether the workers loaded it. A POST put back after a challenge is handed to the engine (`native_replay`) | 2026-12-21 |
| Rule 402 (PHP, JSP or ImageMagick code in the first 2 KB of an upload, `rule_upload_content`) | `cfm_waf_detectors.lua`: `detect_upload_content`, whole (its four legs; `has_php_short_echo`, `php_open_tag_loose`). The gates (POST, the Content-Type, `legit_archive_upload`), the mode and `record()` stay in Lua. Two CVE rules (Simple File List, SP Page Builder) call the same function and stay on it | cfm-edge's native WAF engine, version 2: rule 402 of `configs/cfm-waf.rules`, its `php_short_echo` / `php_opener_loose` checks, the file parts from `cfm_body` | 3: as 416, and a disagreement's line ends with `why=` (`upload_content_why`). An engine 1 leaves it out; without `cfm_body on` only a hit of the legs that read the raw body is compared, the rest is `nr=402` | 2026-12-24 |
| Rule 415 (PHP or JSP code in an uploaded file, in the body's first 16 KB, `rule_upload_content_deep`) | `cfm_waf_detectors.lua`: `detect_upload_content_deep`'s openers and its "only chance put it there" test (`bf415_binary_magic`, `bf415_shell_like`). The two endpoints where that test lets a file go (Roundcube's attachments, WordPress's media upload, file by file), the extension in the tag, the gates, the mode and `record()` stay in Lua | cfm-edge's native WAF engine, version 3: rule 415 of `configs/cfm-waf.rules`, its `php_short_tag` / `php_short_tag_code` checks, the file parts from `cfm_body` | 3: as 416, but a hit is the Lua's to decide (a `_CHANCE` hit names one file); there only the engine's clean answer is taken. Compared only where the Lua reads 16 KB too; a disagreement's line ends with `why=` (`upload_content_deep_why`). An engine 2 leaves it out | 2026-12-24 |
| Rule 426 (JSP or ImageMagick code anywhere in an uploaded file, `rule_upload_content_whole`) | `cfm_waf_detectors.lua`: `detect_upload_content_whole`, the first 32 KB only. The gates, the mode (`logonly`), `record()` and the evidence line stay in Lua | cfm-edge's native WAF engine, version 2: rule 426 of `configs/cfm-waf.rules` (`scope: whole`), the file parts from `cfm_body` | 3: as 416. Past the first 32 KB the engine alone reads, and its match is the rule's hit (`_PAST`, `native_decide`'s second answer). Without the engine or `cfm_body on` nobody reads past 32 KB | 2026-12-24 |
| Rules 403 and 405 (code that hides what it is, scored, in an upload or in a form, JSON, XML or text body: `rule_upload_obfuscation`, `rule_script_obfuscation`), 404 and 417 (PHP that reads the request and runs it, scored, in a body's first 2 KB or in all of it: `rule_php_webshell_body`, `rule_php_webshell_body_deep`), 412 (an image upload that opens with PHP or a script, `rule_polyglot_upload`) and 439 (PHP spelled with digits and brackets, `rule_php_numeric_xor_obfuscation`) | `cfm_waf_detectors.lua`: `detect_upload_obfuscation`, `detect_script_obfuscation`, `detect_php_webshell_body`, `detect_polyglot_upload`, `detect_php_numeric_xor_obfuscation`, whole, with their Content-Type gates; `cfm_waf_util.lua`: `score_obfuscation_blob`. The gates (POST; for 403, 417 and 439 the known archive-upload endpoints), "417 only where 404 said nothing and could not read it all", its `DEEP_`, the names behind the engine's bits (`native_tag_obf`), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 5: the six rules of `configs/cfm-waf.rules`, its checks `php_webshell_score`, `obfuscation_score` and `php_numeric_xor` (`modules/cfm_waf/src/score.rs`), `when.media`; the file parts of 412 and the fields of 417 from `cfm_body` | 3: as 416; a disagreement's line ends with `why=` (`php_webshell_body_why`, `php_webshell_deep_why`, `upload_obfuscation_why`, `script_obfuscation_why`, `polyglot_upload_why`, `php_numeric_xor_why`). An engine 4 leaves them out | 2026-12-25 |
| Rules 401 (an upload whose file name a server may run, `rule_upload_filename`) and 414 (a zip with a PHP file in it, on a Joomla asset upload, `rule_upload_archive_php`) | `cfm_waf_detectors.lua`: `detect_upload_filename` (its `bad_fname`, the six readings of the body and PHP's own) and `detect_upload_archive_php` (`zip_bad_index`, `_zip_entry_bad_ext`). CVE rules (Simple File List, SP Page Builder and others) call the same functions and stay on them, so the two do not go when 401 and 414 do. The gates (POST, the Content-Type; for 401 the known archive-upload endpoints; for 414 `is_php_hostile_asset_upload`, without which its hit means nothing), the name in the tag, the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 6: rules 401 and 414 of `configs/cfm-waf.rules`, its checks `upload_filename`, `multipart_filenames` and `zip_php_entry` (`modules/cfm_waf/src/names.rs`), the target `file_name`; PHP's file names from `cfm_body` | 3: as 416; the kind of name is compared (`upload_filename_kind`, `upload_archive_kind`), and a disagreement's line ends with `why=` (`upload_filename_why`, `upload_archive_php_why`). An engine 5 leaves them out | 2026-12-25 |
| Rules 10012, 10023 and 10032 (what a request's headers say; `configs/cfm-waf.rules` has a line on each): what is left of the first step on a request without its body | `cfm_waf_detectors.lua`: `detect_cve_woocommerce_payments`, `detect_cve_php2shell_tool`, `detect_cve_php_oversized_auth`. The modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 8: three rules of `configs/cfm-waf.rules` of phase `request`, their checks in `modules/cfm_waf/src/heads.rs`, one call for all rules of this phase (`cfm_waf_request_v1`, `cfm_waf_native_request.lua`), never in `$cfm_waf_hits` | 3: the engine decides, clean answers and hits; the Lua runs where it has no answer, and on a sample, which is compared (`docs/waf.md` "The rules on a request") | 2026-12-26 |
| Rules 301, 303, 304, 305, 307, 309, 318, 319, 322 to 328, 330, 331, 601, 605, 606, 701 and 702 (a request's query and the start of its body; `configs/cfm-waf.rules` has a line on each): the third step | `cfm_waf_detectors.lua` and `cfm_waf.lua`: the detectors that `waf.check` calls at those ids (each has its `NATIVE:` note), and the texts it makes for them (`get_norm_ab`, `get_norm_body`, `get_body_lc`, the two of `sqli_scan_strings`). The gates that need to know who asks (330's logged-in user and admin pages, 701's `ftp://` under `/wp-admin/`), the tags held at `logonly` (304, 328), 303's answer where it is no block, the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 10: 22 rules of `configs/cfm-waf.rules` of phase `request`, the texts in `modules/cfm_waf/src/texts.rs`, their checks in `src/body.rs`, `src/shell.rs` and, for 701 since version 15, `src/ssrf.rs`, in the same call as the row above, which now gives the body | 3: as the rows above | 2026-12-27 |
| Rules 329, 333, 440, 10004 to 10011, 10013, 10017 to 10020, 10025, 10026, 10029, 10030, 10034 to 10037, 10042 and 10043 (a request as a whole: which screen, endpoint or field it is about; `configs/cfm-waf.rules` has a line on each): the fourth step | `cfm_waf_detectors.lua` and `cfm_waf.lua`: the detectors that `waf.check` calls at those ids (each has its `NATIVE:` note), and what they read a request with: `php_request_fields` (the fields as PHP registers them), the WordPress REST route readers, `wp2shell_batch_request`. Other rules use these too, so they stay longer than the rules do. The deferred blocks (10042, 333), the tags held at `logonly`, the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 11: 26 rules of `configs/cfm-waf.rules` of phase `request`, a check each on the target `request` (`modules/cfm_waf/src/`: `fields.rs` for PHP's fields, `req.rs` for the request, `objects.rs`, `origin.rs`, `plugins.rs`, `batch.rs` and `posted.rs` for the rules), in the same call as the rows above, which now says what became of a body it does not give | 3: as the rows above | 2026-12-27 |
| Rules 10001 to 10003, 10014, 10016, 10021, 10022, 10024, 10027, 10028, 10031, 10033, 10038 to 10041 and 10044 (uploads to a plugin's endpoint, what PHP makes of a multipart body, Magento's web API and address file; `configs/cfm-waf.rules` has a line on each): the fifth step | `cfm_waf_detectors.lua` and `cfm_waf.lua`: the detectors that `waf.check` calls at those ids (each has its `NATIVE:` note), and what they share: `php_multipart_parse`, `polyshell_ctx`, `names_scan`, `body_was_cut`. 401, 402 and 414 use the first too. The deferred block of 10041, the tags held at `logonly` (10024's SAME_SITE, 10033's GARBLED_STOP_SMALL, 10028's FILE_INFO_ELSEWHERE), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 12: 17 rules of `configs/cfm-waf.rules` of phase `request`, a check each on the target `request` (`modules/cfm_waf/src/upload.rs` and `magento.rs`), in the same call as the rows above, which now also says that a body has no length | 3: as the rows above | 2026-12-27 |
| Rules 338 and 10045 (PHP, or a command that writes a file, in base64 that is itself in base64; YOOtheme's customizer) | `cfm_waf_detectors.lua`: `detect_b64_nested` and `detect_cve_yootheme_customizer` with its JSON reader, whole. 10045's TOKEN held at `challenge_v2` and recorded last, the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 13: rules 338 and 10045 of `configs/cfm-waf.rules` of phase `request`, a check each (`modules/cfm_waf/src/nested.rs`, `customizer.rs`), in the same call as the rows above | 3: as the rows above | 2026-12-27 |
| Rules 418, 419, 420, 501, 502, 510, 511 and 512 (cfm-edge's body facts; logins, WordPress's login probed, XML-RPC) | `cfm_waf_detectors.lua`: `parse_body_facts` with `detect_body_facts_past` and `detect_body_facts_disguise`, `detect_auth_burst`, `detect_wp_login_probe`, `detect_xmlrpc_probe` with its reader of method names, `detect_xmlrpc_post_burst` and `window_count`. The modes, windows and thresholds, the client's key (`cfm_selfip.count_key`), Jetpack's addresses, `auth_burst_direct_mode`, the gates for an installer's upload, and `record()` stay in Lua | cfm-edge's native WAF engine, version 14: the same eight rules of `configs/cfm-waf.rules` of phase `request`, a check each (`modules/cfm_waf/src/facts.rs`, `login.rs`), in the same call as the rows above; the counts in `rate.rs` and `modules/ngx_cfm/src/waf_rate.rs`, a call of their own (`cfm_waf_rate_v1`) | 3: as the rows above; 501, 502 and 512 are counted by the engine alone | 2026-12-27 |
| Rules 431 and 436 (PHP that hides the names of the functions it calls, in a POST body: `rule_php_char_pool_obfuscation`, `rule_php_decode_chain`) | `cfm_waf_detectors.lua`: `detect_php_char_pool_obfuscation`, `detect_php_decode_chain`, whole. The gates (POST, the known archive-upload endpoints), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 4: the two rules of `configs/cfm-waf.rules`, a check each (`php_char_pool`, `php_decode_chain`, `modules/cfm_waf/src/hidden.rs`); no `cfm_body` | 3: as 416; a disagreement's line ends with `why=` (`php_char_pool_why`, `php_decode_chain_why`). An engine 3 leaves them out | 2026-12-25 |
| Rule 434 (a superglobal called as a function in a POST body, `rule_php_superglobal_callable`) | `cfm_waf_detectors.lua`: `detect_php_superglobal_callable`, whole. The gates (POST, the known archive-upload endpoints), the mode and `record()` stay in Lua | cfm-edge's native WAF engine, version 2: rule 434 of `configs/cfm-waf.rules`, five legs of a needle and a pattern (`rx`); no `cfm_body` | 3: as 416; a disagreement's line ends with `why=` (`php_superglobal_callable_why`). An engine 1 leaves it out | 2026-12-24 |
| Rules 437 and 438 (an encoded `<?php` opener in a POST body, `rule_php_encoded_opener` / `rule_php_encoded_opener_b64`) | `cfm_waf_detectors.lua`: `detect_php_encoded_opener`, whole (base64 at a value boundary; the `\x3c\x3fphp` escape). The gates (POST, the `/wp-admin/` carve-out and 438's `logonly` on `admin-ajax.php` / `admin-post.php`), "438 before 437", the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 2: rules 437 and 438 of `configs/cfm-waf.rules`, a needle each and one pattern (`rx`) for the boundary; no `cfm_body` | 3: as 416; each rule is compared with its own answer, and a disagreement's line ends with `why=` (`php_encoded_opener_why`). An engine 1 leaves them out | 2026-12-24 |

## Entries

| Entry | What moved | Where it lives now | Lua removed |
|---|---|---|---|
| [`0001-header-order`](0001-header-order/README.md) | The header order's names (`ho` / `hn`): lua-nginx-module's internal FFI in `log-cfm.lua` (`ho_init`, `ffi_header_names`, `_M.header_names`) and the stage 2–3 comparison | cfm-edge `patches/nginx/0007`, `$cfm_hdr_names` (cfm-edge 1.31.11-20261219.195728) | 2026-12-21 |
| [`0002-certificate-store`](0002-certificate-store/README.md) | Which certificate a TLS handshake gets: `sslcollector.lua` whole, its callback, bootstrap and `sslcache` | cfm-edge `ngx_cfm`, `cfm_certs_shadow … own=on` in `cfm-edge.conf` (cfm-edge 1.31.11-20261224.020610) | 2026-12-25 |
| [`0003-country-lookup`](0003-country-lookup/README.md) | The country of an address: `cfm_geo.lua` whole (`lua-resty-maxminddb`), its cache `cfm_geocache`, and the comparison in `cfm_native.lua` | cfm-edge `ngx_cfm`, `cfm_geo_table` (`$cfm_geo_cc`, `$cfm_asn`), from the daemon's `/var/lib/cfm/edge-geo.bin` | 2026-12-26 |
| [`0004-client-hello-fingerprints`](0004-client-hello-fingerprints/README.md) | The ClientHello's fingerprints `ja4`, `ja4n` and `qtp`: `cfm_ja4.lua` whole, the `ssl_client_hello_by_lua_block` that ran it, and the comparison in `cfm_native.lua` | cfm-edge `ngx_cfm`, `cfm_fp` (`$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp`; cfm-edge 1.31.11-20261226.195734) | 2026-12-26 |
| [`0005-tls-tuple`](0005-tls-tuple/README.md) | The `tls_fp` tuple's fields 1 to 7 (protocol, ciphers, curves, ALPN, HTTP version, resumed): the first half of `cfm_tlsfp.lua` `value()`, its `clean` and `cut_to`, and the comparison in `cfm_native.lua` | cfm-edge `ngx_cfm`, `cfm_fp` (`$cfm_tls_tuple`; cfm-edge 1.31.11-20261227.040654) | 2026-12-27 |
| [`0006-clearance-cookie`](0006-clearance-cookie/README.md) | Checking and making `cfm_clearance`: the HMAC, `lua_validate` and `lua_mint` of `cfm_clearance.lua`, and the comparison | cfm-edge `ngx_cfm`, `cfm_clear_check_v1` and `cfm_clear_mint_v1` (cfm-edge 1.31.11-20261227.231205) | 2026-12-28 |
| [`0007-edge-lists`](0007-edge-lists/README.md) | The daemon's lists at the edge: `cfm_lockdown.lua` and `cfm_client_deny.lua` whole, the copy and the polls of `cfm_edgeban.lua`, the revocation list of `cfm_clearance.lua`, `lookup` of `cfm_fppolicy.lua`, the rules and `normalize_ua` of `cfm_ua_emergency.lua`, and the comparison in `cfm_tables.lua` | cfm-edge `ngx_cfm`, `cfm_tables` (`modules/cfm_tables`), from the daemon's `/var/lib/cfm/edge-tables.bin` | 2026-12-29 |
| [`0008-waf-request-rules`](0008-waf-request-rules/README.md) | WAF rules 104, 336, 410, 413, 602 and 612, on the request without its body: their detectors in `cfm_waf_detectors.lua` | cfm-edge's native WAF engine, the rules in `configs/cfm-waf.rules` (engine 18, cfm-edge 1.31.11-20261228.214051) | 2026-12-29 |
| [`0009-cookie-guard`](0009-cookie-guard/README.md) | A site may not set or delete the challenge's cookies: `origin_setcookie_filter` of `cfm_clearance.lua` and its calls in both servers | cfm-edge `ngx_cfm`, `cfm_clear_guard on;` (`modules/ngx_cfm/src/guard.rs`; first in the release of 2026-12-28) | 2026-12-29 |
| [`0010-waf-query-header-rules`](0010-waf-query-header-rules/README.md) | The 32 other WAF rules on a request's path, headers and query (101 to 103, 201, 202, 302, 306, 308, 310, 312 to 317, 320, 321, 332, 334, 335, 337, 339, 411, 530, 531, 603, 604, 607 to 609, 613, 801): their detectors in `cfm_waf_detectors.lua`, and the texts `cfm_waf.lua` made for them | cfm-edge's native WAF engine, the rules in `configs/cfm-waf.rules` (engine 18, cfm-edge 1.31.11-20261228.214051) | 2026-12-29 |

The other native readings so far (`h2fp`, `tls_rtt`, `tcpfp`, `cfm_body`) are new readings, not replacements, and their Lua
counterparts still run.
