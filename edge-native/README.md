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
| Rule 416 (a body that IS a PHP file, `rule_php_file_body`) | `cfm_waf_detectors.lua`: `detect_php_file_body`'s kind (the first 256 bytes: BOM, blanks, `<?php` / `<?=`, the GIF polyglot). Its gates (method, WebDAV), the CT class and the multipart leg's own mode (`php_file_body_class`; `block` since 2026-12-22), the mode and `record()` stay in Lua | cfm-edge's native WAF engine (`cfm_waf_rules`, `NATIVE-WAF.md`): rule 416 of `configs/cfm-waf.rules`, its `php_file_start` check, `$cfm_waf_hits` | 1: shadow. The Lua decides; `cfm_waf.lua` `native_decide` logs a disagreement (`[cfm_waf] kind=waf_parity`); `CFG.native_source[416]`. Only where `cfm edge waf on` (off by default, a canary first); `edge_health` check M says whether the workers loaded it | 2026-12-21 |
| Rule 402 (PHP, JSP or ImageMagick code in the first 2 KB of an upload, `rule_upload_content`) | `cfm_waf_detectors.lua`: `detect_upload_content`, whole (its four legs; `has_php_short_echo`, `php_open_tag_loose`). The gates (POST, the Content-Type, `legit_archive_upload`), the mode and `record()` stay in Lua. Two CVE rules (Simple File List, SP Page Builder) call the same function and stay on it | cfm-edge's native WAF engine, version 2: rule 402 of `configs/cfm-waf.rules`, its `php_short_echo` / `php_opener_loose` checks, the file parts from `cfm_body` | 1: shadow. The Lua decides; as 416, and a disagreement's line ends with `why=` (`upload_content_why`). An engine 1 leaves it out; without `cfm_body on` only a hit of the legs that read the raw body is compared, the rest is `nr=402` | 2026-12-24 |
| Rule 415 (PHP or JSP code in an uploaded file, in the body's first 16 KB, `rule_upload_content_deep`) | `cfm_waf_detectors.lua`: `detect_upload_content_deep`'s openers and its "only chance put it there" test (`bf415_binary_magic`, `bf415_shell_like`). The two endpoints where that test lets a file go (Roundcube's attachments, WordPress's media upload, file by file), the extension in the tag, the gates, the mode and `record()` stay in Lua | cfm-edge's native WAF engine, version 3: rule 415 of `configs/cfm-waf.rules`, its `php_short_tag` / `php_short_tag_code` checks, the file parts from `cfm_body` | 1: shadow. The Lua decides a hit, also at `native` (a `_CHANCE` hit names one file); there only the engine's clean answer is taken. Compared only where the Lua reads 16 KB too; a disagreement's line ends with `why=` (`upload_content_deep_why`). An engine 2 leaves it out | 2026-12-24 |
| Rule 426 (JSP or ImageMagick code anywhere in an uploaded file, `rule_upload_content_whole`) | `cfm_waf_detectors.lua`: `detect_upload_content_whole`, the first 32 KB only. The gates, the mode (`logonly`), `record()` and the evidence line stay in Lua | cfm-edge's native WAF engine, version 2: rule 426 of `configs/cfm-waf.rules` (`scope: whole`), the file parts from `cfm_body` | In the first 32 KB 1: shadow, the Lua decides. Past it the engine alone reads, and its match is the rule's hit (`_PAST`, `native_decide`'s second answer). Without the engine or `cfm_body on` nobody reads past 32 KB | 2026-12-24 |
| Rules 423, 424 and 425 (a PHP dropper's exit markers, its size probe, its forged file time, in a POST body: `rule_php_dropper_markers`, `rule_php_filesize_recon`, `rule_php_touch_antiforensic`) and 430 (`.htaccess` / `.user.ini` directives that run other files as PHP, `rule_htaccess_poisoning`) | `cfm_waf_detectors.lua`: `detect_php_dropper_markers`, `detect_php_filesize_recon`, `detect_php_touch_antiforensic`, `detect_htaccess_poisoning`, whole. The gate (POST), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 2: the four rules of `configs/cfm-waf.rules`, needles and patterns (`pm`, `pm_all`, `rx`), 430 in ten legs; no `cfm_body` | 1: shadow. The Lua decides; a disagreement's line ends with `why=` (`php_dropper_markers_why`, `php_filesize_recon_why`, `php_touch_antiforensic_why`, `htaccess_poisoning_why`). An engine 1 leaves them out | 2026-12-25 |
| Rules 421 and 422 (a PHP probe that prints two joined strings and exits, a wget-then-curl dropper, in a POST body: `rule_php_split_string_canary`, `rule_php_dropper_wget_curl`) and 432 (PHP or JSP in a body that starts as an image, a PDF or a ZIP, `rule_php_polyglot_full_body`) | `cfm_waf_detectors.lua`: `detect_php_split_string_canary`, `detect_php_dropper_wget_curl`, `detect_php_polyglot_full_body`, whole. The gates (POST; for 432 the known archive-upload endpoints), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 2: the three rules of `configs/cfm-waf.rules`, needles and patterns, 421 in three legs and 432 in fourteen, each with an `all_of`; 432 also the `php_short_echo` check; no `cfm_body` | 1: shadow. The Lua decides; a disagreement's line ends with `why=` (`php_split_string_canary_why`, `php_dropper_wget_curl_why`, `php_polyglot_full_body_why`). An engine 1 leaves them out | 2026-12-25 |
| Rules 403 and 405 (code that hides what it is, scored, in an upload or in a form, JSON, XML or text body: `rule_upload_obfuscation`, `rule_script_obfuscation`), 404 and 417 (PHP that reads the request and runs it, scored, in a body's first 2 KB or in all of it: `rule_php_webshell_body`, `rule_php_webshell_body_deep`), 412 (an image upload that opens with PHP or a script, `rule_polyglot_upload`) and 439 (PHP spelled with digits and brackets, `rule_php_numeric_xor_obfuscation`) | `cfm_waf_detectors.lua`: `detect_upload_obfuscation`, `detect_script_obfuscation`, `detect_php_webshell_body`, `detect_polyglot_upload`, `detect_php_numeric_xor_obfuscation`, whole, with their Content-Type gates; `cfm_waf_util.lua`: `score_obfuscation_blob`. The gates (POST; for 403, 417 and 439 the known archive-upload endpoints), "417 only where 404 said nothing and could not read it all", its `DEEP_`, the names behind the engine's bits (`native_tag_obf`), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 5: the six rules of `configs/cfm-waf.rules`, its checks `php_webshell_score`, `obfuscation_score` and `php_numeric_xor` (`modules/cfm_waf/src/score.rs`), `when.media`; the file parts of 412 and the fields of 417 from `cfm_body` | 1: shadow. The Lua decides; a disagreement's line ends with `why=` (`php_webshell_body_why`, `php_webshell_deep_why`, `upload_obfuscation_why`, `script_obfuscation_why`, `polyglot_upload_why`, `php_numeric_xor_why`). An engine 4 leaves them out | 2026-12-25 |
| Rules 401 (an upload whose file name a server may run, `rule_upload_filename`) and 414 (a zip with a PHP file in it, on a Joomla asset upload, `rule_upload_archive_php`) | `cfm_waf_detectors.lua`: `detect_upload_filename` (its `bad_fname`, the six readings of the body and PHP's own) and `detect_upload_archive_php` (`zip_bad_index`, `_zip_entry_bad_ext`). CVE rules (Simple File List, SP Page Builder and others) call the same functions and stay on them, so the two do not go when 401 and 414 do. The gates (POST, the Content-Type; for 401 the known archive-upload endpoints; for 414 `is_php_hostile_asset_upload`, without which its hit means nothing), the name in the tag, the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 6: rules 401 and 414 of `configs/cfm-waf.rules`, its checks `upload_filename`, `multipart_filenames` and `zip_php_entry` (`modules/cfm_waf/src/names.rs`), the target `file_name`; PHP's file names from `cfm_body` | 1: shadow. The Lua decides; the kind of name is compared (`upload_filename_kind`, `upload_archive_kind`), and a disagreement's line ends with `why=` (`upload_filename_why`, `upload_archive_php_why`). An engine 5 leaves them out | 2026-12-25 |
| Rules 104 (a file that holds secrets, by its name, `rule_secret_file_path`), 336 (a scanner's User-Agent, `rule_scanner_ua`), 410 and 413 (a webshell's name in the path, `rule_webshell_path` / `rule_webshell_path_known`), 602 (a site named by an address, `rule_ip_host`) and 612 (a page view without the headers a browser sends, `rule_fetch_metadata_missing`): the first on a request without its body | `cfm_waf_detectors.lua`: `detect_secret_file_path` (but its cPanel web disk gate by the Host, `is_webdav_target`, which stays), `detect_scanner_ua`, `detect_webshell_path`, `detect_ip_host`, `detect_fetch_metadata_missing`. The modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 7 (`NATIVE-WAF-REQUEST.md`): six rules of `configs/cfm-waf.rules` of phase `request`, their checks `ip_host` and `ua_fetch_metadata`, one call for all of them (`cfm_waf_request_v1`), never in `$cfm_waf_hits` | 1: shadow. The Lua decides. `cfm_waf_native_request.lua` asks at the check's start and compares at its end (`kind=waf_parity`, `kind=waf_request_summary`); `native` in a node's `native_source` is refused for them. An engine 6 leaves them out, and a cfm-edge without the call is not asked | 2026-12-26 |
| Rules 102, 103, 201, 202, 308, 321, 411, 603, 604, 607, 608, 609, 610, 613, 10012, 10023 and 10032 (a request's path as it was sent, its method and what its headers say; `configs/cfm-waf.rules` has a line on each): the rest of the first step on a request without its body | `cfm_waf_detectors.lua`: `detect_long_path_segment`, `detect_raw_path_dotdot`, `detect_bad_ua_scored` (its threshold `bad_ua_min_score` stays), `detect_quoted_ua`, `detect_shellshock`, `detect_proxy_header_sqli`, `detect_webshell_ping`, `detect_header_vulns`, `detect_content_type_anomaly`, `detect_exploit_method`, `detect_smuggling_cl`, `detect_header_flood`, `detect_range_abuse`, `detect_content_type_repeated`, `detect_cve_woocommerce_payments`, `detect_cve_php2shell_tool`, `detect_cve_php_oversized_auth`. The modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 8 (202, 321 and 411 run on version 7): 17 rules of `configs/cfm-waf.rules` of phase `request`, their checks in `modules/cfm_waf/src/heads.rs`, in the same call as the six above | 1: shadow. As the six above. An engine 7 leaves 14 of them out | 2026-12-26 |
| Rules 101, 302, 306, 310, 312 to 317, 320, 332, 335 and 801 (a request's query, decoded twice; `configs/cfm-waf.rules` has a line on each): the second step on a request without its body | `cfm_waf_detectors.lua` and `cfm_waf.lua`: the detectors that `waf.check` calls at those ids (each has its `NATIVE:` note), and the texts it makes for them (`scan_query`, `scan_args` and their kin). The modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 9: 14 rules of `configs/cfm-waf.rules` of phase `request`, the texts in `modules/cfm_waf/src/texts.rs`, their checks in `modules/cfm_waf/src/query.rs`, in the same call as the two rows above | 1: shadow. As the rows above. Compared only at `uri_scan_len` 8192 and `max_scan_len` 2048 | 2026-12-26 |
| Rules 301, 303, 304, 305, 307, 309, 318, 319, 322 to 328, 330, 331, 334, 601, 605, 606, 611, 701 and 702 (a request's query and the start of its body; `configs/cfm-waf.rules` has a line on each): the third step | `cfm_waf_detectors.lua` and `cfm_waf.lua`: the detectors that `waf.check` calls at those ids (each has its `NATIVE:` note), and the texts it makes for them (`get_norm_ab`, `get_norm_body`, `get_body_lc`, the two of `sqli_scan_strings`). The gates that need to know who asks (330's logged-in user and admin pages, 701's `ftp://` under `/wp-admin/`), the tags held at `logonly` (304, 328), 303's answer where it is no block, the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 10: 24 rules of `configs/cfm-waf.rules` of phase `request`, the texts in `modules/cfm_waf/src/texts.rs`, their checks in `src/body.rs` and `src/shell.rs`, in the same call as the three rows above, which now gives the body | 1: shadow. As the rows above | 2026-12-27 |
| Rules 431, 433, 435 and 436 (PHP that hides the names of the functions it calls, in a POST body: `rule_php_char_pool_obfuscation`, `rule_php_eval_loader_b64`, `rule_php_concat_funcname_eval`, `rule_php_decode_chain`) | `cfm_waf_detectors.lua`: `detect_php_char_pool_obfuscation`, `detect_php_eval_loader_b64`, `detect_php_concat_funcname_eval`, `detect_php_decode_chain`, whole. The gates (POST, the known archive-upload endpoints), the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 4: the four rules of `configs/cfm-waf.rules`, a check each (`php_char_pool`, `php_eval_loader_b64`, `php_concat_call`, `php_decode_chain`, `modules/cfm_waf/src/hidden.rs`); no `cfm_body` | 1: shadow. The Lua decides; a disagreement's line ends with `why=` (`php_char_pool_why`, `php_eval_loader_b64_why`, `php_concat_funcname_why`, `php_decode_chain_why`). An engine 3 leaves them out | 2026-12-25 |
| Rule 434 (a superglobal called as a function in a POST body, `rule_php_superglobal_callable`) | `cfm_waf_detectors.lua`: `detect_php_superglobal_callable`, whole. The gates (POST, the known archive-upload endpoints), the mode and `record()` stay in Lua | cfm-edge's native WAF engine, version 2: rule 434 of `configs/cfm-waf.rules`, five legs of a needle and a pattern (`rx`); no `cfm_body` | 1: shadow. The Lua decides; a disagreement's line ends with `why=` (`php_superglobal_callable_why`). An engine 1 leaves it out | 2026-12-24 |
| Rules 437 and 438 (an encoded `<?php` opener in a POST body, `rule_php_encoded_opener` / `rule_php_encoded_opener_b64`) | `cfm_waf_detectors.lua`: `detect_php_encoded_opener`, whole (base64 at a value boundary; the `\x3c\x3fphp` escape). The gates (POST, the `/wp-admin/` carve-out and 438's `logonly` on `admin-ajax.php` / `admin-post.php`), "438 before 437", the modes and `record()` stay in Lua | cfm-edge's native WAF engine, version 2: rules 437 and 438 of `configs/cfm-waf.rules`, a needle each and one pattern (`rx`) for the boundary; no `cfm_body` | 1: shadow. The Lua decides; each rule is compared with its own answer, and a disagreement's line ends with `why=` (`php_encoded_opener_why`). An engine 1 leaves them out | 2026-12-24 |
| The ClientHello's fingerprints `ja4`, `ja4n` and `qtp` | `cfm_ja4.lua`, whole, and the `ssl_client_hello_by_lua_block` that runs it | cfm-edge's `cfm_fp` (`modules/cfm_fp`, `$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp`; cfm-edge `NATIVE-FP.md`), on in every build that has it | 3, the native decides (F3): `cfm_ja4.lookup` answers with the edge's, and with the Lua's where the edge has none; `log-cfm.lua` still compares the two on a connection's first request, read in `edge_health` `native-fp`. The Lua goes (F4) after 24 h on all 8 nodes with no difference | 2026-12-26 |
| Who an armed country / ASN / ip `deny` covers | `cfm_fppolicy.lua` `lookup_ip` (`/nginx/ippolicy`, Step 2b) and the daemon's decision (`ClientPolicy`, Step 3), which stay as the fallback | Still Lua: `cfm_client_deny.lua`, from the daemon's list (`/nginx/clientdeny`) and cfm-edge's own country and ASN (`NATIVE-GEO.md`, G4) | 3 (default since 2026-12-25): with `[webdetector] EDGE_CLIENT_DENY = enforce` a match at the edge refuses, every doubt asks the daemon. Back to 1 with `log`: the daemon decides and the edge's answer is counted against it (`edge_health` check O). The panel ports' login pages too (`cfm_panel.lua`) | 2026-12-25 |

## Entries

| Entry | What moved | Where it lives now | Lua removed |
|---|---|---|---|
| [`0001-header-order`](0001-header-order/README.md) | The header order's names (`ho` / `hn`): lua-nginx-module's internal FFI in `log-cfm.lua` (`ho_init`, `ffi_header_names`, `_M.header_names`) and the stage 2–3 comparison | cfm-edge `patches/nginx/0007`, `$cfm_hdr_names` (cfm-edge 1.31.11-20261219.195728) | 2026-12-21 |
| [`0002-certificate-store`](0002-certificate-store/README.md) | Which certificate a TLS handshake gets: `sslcollector.lua` whole, its callback, bootstrap and `sslcache` | cfm-edge `ngx_cfm`, `cfm_certs_shadow … own=on` in `cfm-edge.conf` (cfm-edge 1.31.11-20261224.020610) | 2026-12-25 |
| [`0003-country-lookup`](0003-country-lookup/README.md) | The country of an address: `cfm_geo.lua` whole (`lua-resty-maxminddb`), its cache `cfm_geocache`, and the comparison in `cfm_native.lua` | cfm-edge `ngx_cfm`, `cfm_geo_table` (`$cfm_geo_cc`, `$cfm_asn`), from the daemon's `/var/lib/cfm/edge-geo.bin` | 2026-12-26 |

The other native readings so far (JA4 raw extensions, `h2fp`, `tls_rtt`,
`tcpfp`, `cfm_body`) are new readings, not replacements, and their Lua
counterparts still run.
