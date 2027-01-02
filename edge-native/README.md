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

Nothing here is packaged, deployed or run on a node (cfm-edge's tests read `0021-waf-verdict`): the package stages `configs/`,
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
| What happens to a request: `cfm.lua`'s steps | `cfm.lua`, `cfm_decision.lua` and what they ask | cfm-edge `modules/ngx_cfm/src/flow.rs` (its `NATIVE-FLOW.md`) | step 1 of 8 is done (`0022`); step 2, the steps 0 to 0c of `cfm.lua`: compared (`cfm_flow front`, `edge_health` `native-flow`); step 3, `Client:get` of `cfm_decision.lua` for the web: compared (`cfm_ask`, `edge_health` `native-ask`); step 4, a POST through a challenge (`store_post_resume`, `try_apply_post_resume`): compared (`cfm_post`, `edge_health` `native-post`); step 5.2, what the daemon is only told: cfm-edge sends it where it asks (`cfm_ask_tell_v1`, `Client:tell`); step 5.3, the rest of `cfm.lua` (steps 0d to 4): compared (`cfm_middle`, `$cfm_middle`, `edge_health` `native-flow`); step 5.4, a GET without a body: on by host in `/etc/cfm-edge/cfm-middle.conf` (`cfm_node`); its second dose, the sites with pages in the Site Cache (`cfm_cache.lua`'s `micro_gate`) and the remembered pages (`micro_note`, `cfm_cache_marked_v1`): built, goes with the same switch; step 5.5, what follows from a hit of the WAF on a GET without a body (`cfm.lua` step 2 from `if hit then`, `should_push`, `observe_waf`, `also_rule_ids`, `site_modes`, rule 530's redirect): compared (`cfm_hit_hold_v1`, `scripts/tests/fixtures/waf_told.tsv`), by cfm-edge with `all` in the same file; the push's window is one count for both (`cfm_waf_push_v1`, ended by an unblock: `cfm_purge.lua`); step 5.6, requests with a body and of any method (`waf_should_read_body_or_soap`, `get_req_body_for_waf`, `store_post_resume`, `set_resume_upstream`, `try_apply_post_resume`, rule 501's limit, `cfm_clamav.lua`'s wait): what is read, asked and handed over is compared (`body_same`), by cfm-edge with `whole` in the same file, which every host on all 8 nodes has since 2027-01-02: what `cfm.lua` still does for the sites is what is left to it (`left_…` in the status); the one login that passes after its challenge is one count for both (`cfm_waf_spare_v1`) | 2026-12-30 |
| What follows for an answer of a site with the page cache on: may it be stored, its cookies, its lifetime, the old copy, a trial's word, the `X-CFM-Cache` header | `cfm_cache.lua`: `micro_setcookie_filter`, `trial_answer`, `observe`, `micro_note` (the last for a cfm-edge that remembers no pages) | cfm-edge `modules/ngx_cfm/src/answers.rs` (its `NATIVE-FLOW.md`, step 6) | compared (`$cfm_cache_answers`, `edge_health` `native-cache`, `answer_differ`), the Lua decides; cfm-edge's by host with `on` in `/etc/cfm-edge/cfm-answers.conf`. What may be stored is cfm-edge's word either way (`0015`) | 2027-01-02 |
| What happens to a request on the panel ports | `cfm_panel.lua`, `cfm_panel_hosts.lua` | cfm-edge `modules/cfm_flow/src/panel.rs` (its `NATIVE-PANEL.md`, P2) | `modules/ngx_cfm/src/panel.rs`; `cfm_flow panel` in `cfm-panel-listeners.conf.in`. Compared on nearly every request, the Lua decides (`native-panel`); on by port with `/etc/cfm-edge/cfm-panel.conf` (`12087 on;`), which no node has | 2027-01-02 |
| An account transfer of cPanel's (rsync, dsync) through the panel ports | `cfm_panel_tunnel.lua` | cfm-edge `modules/cfm_tunnel` (its `NATIVE-PANEL.md`, P1) | off; on by port with `/etc/cfm-edge/cfm-tunnel-<port>.conf` | 2027-01-01 |
| Handing an upload to ClamAV on a site whose visitors wait (inline mode) | `cfm_clamav.lua` | with `cfm.lua` | not begun; every other upload: `0019` | 2026-12-30 |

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
| [`0011-waf-query-body-rules`](0011-waf-query-body-rules/README.md) | 28 WAF rules on a request's query and the start of its body (301, 303 to 305, 307, 309, 318, 319, 322 to 331, 333, 338, 440, 510, 511, 601, 605, 606, 701, 702): their detectors in `cfm_waf_detectors.lua`, and the texts `cfm_waf.lua` made for them | cfm-edge's native WAF engine, the rules in `configs/cfm-waf.rules` (engine 18, cfm-edge 1.31.11-20261228.214051) | 2026-12-29 |
| [`0012-waf-body-rules`](0012-waf-body-rules/README.md) | 20 WAF rules on a body's bytes and on cfm_body's facts (401 to 405, 412, 414 to 420, 426, 431, 434, 436 to 439): their detectors in `cfm_waf_detectors.lua`, the reader of `$cfm_body_facts`, and in `cfm_waf.lua` the comparison of each with `$cfm_waf_hits` | cfm-edge's native WAF engine, the rules in `configs/cfm-waf.rules` (engine 18, cfm-edge 1.31.11-20261228.214051) | 2026-12-29 |
| [`0013-waf-cve-rules`](0013-waf-cve-rules/README.md) | The WAF's 43 CVE rules (10001 to 10014, 10016 to 10034, 10036 to 10045): their detectors in `cfm_waf_detectors.lua`, and what `cfm_waf.lua` read a request with for them | cfm-edge's native WAF engine, the rules in `configs/cfm-waf.rules` (engine 18, cfm-edge 1.31.11-20261228.214051) | 2026-12-29 |
| [`0014-waf-counting-rules`](0014-waf-counting-rules/README.md) | The last three WAF rules with a Lua, those that count (501, 502, 512): their detectors and their counter in `cfm_waf_detectors.lua`; and what compared the engine with the Lua, in `cfm_waf_native_request.lua` and `cfm_waf.lua` (`native_source`, `kind=waf_parity`) | cfm-edge's native WAF engine, the rules in `configs/cfm-waf.rules`, the counts by `cfm_waf_rate_v1` (engine 18, cfm-edge 1.31.11-20261228.214051) | 2026-12-29 |
| [`0015-site-cache-rules`](0015-site-cache-rules/README.md) | The Site Cache's rules, its policies at the edge and its counters: `cfm_cache_native.lua` and `cfm_cache_log.lua` whole, five sixths of `cfm_cache.lua` | cfm-edge `ngx_cfm`, `cfm_cache_policy` (`modules/cfm_cache`), from the daemon's `/var/lib/cfm/site-cache.policy` (cfm-edge 1.31.11-20261229.103720); the counters in the daemon | 2026-12-29 |
| [`0016-body-scan`](0016-body-scan/README.md) | The scan of a body over 32 KB for attack markers and for what it is made of, and the timing of its check by detector (log only): two thirds of `cfm_body_facts.lua` | cfm-edge `cfm_body` (`$cfm_body_facts`, `body_facts.log`; since 2026-12-15) | 2026-12-30 |
| [`0017-php-field-reader`](0017-php-field-reader/README.md) | The reader of a form's fields and files as PHP has them (`php_request_fields`), and what still asked it: the leaves of rules 333 and 415, the name of a hit's file, the log's form column | cfm-edge's engine 19 (`fields.rs`, `files.rs`, `cfm_waf_upload_v1`, `cfm_waf_fields_v1`) | 2026-12-30 |
| [`0018-log-line`](0018-log-line/README.md) | The line of each request that the daemon lives on, and its sending: `log-cfm.lua` whole, `auth_endpoint_tag` of `cfm_waf_detectors.lua`, the fingerprints' counts of `cfm_native.lua` | cfm-edge `ngx_cfm`, `cfm_log /run/cfm/ingest.sock;` (`modules/cfm_log`, `src/log.rs`; first in the cfm-edge release after 2026-12-30 13:10 UTC) | 2026-12-30 |
| [`0019-addresses-uploads`](0019-addresses-uploads/README.md) | Whom CFM leaves alone, the key a client is counted under, a trusted proxy's address: `cfm_selfip.lua`, `cfm_ipkey.lua`. And handing an upload to ClamAV, but for inline mode: most of `cfm_clamav.lua` | cfm-edge `cfm_tables` (`cfm_tables_addr_v1`, `cfm_tables_client_v1`) and `cfm_upload_v1` (cfm-edge 1.31.11-20261230.013224) | 2026-12-30 |
| [`0020-throttle-counters`](0020-throttle-counters/README.md) | The counters behind rules that throttle: most of `cfm_rules.lua`, `cfm_ua_emergency.lua` whole, their part of `cfm_purge.lua` | cfm-edge `cfm_throttle on;` (`cfm_throttle_v1`, cfm-edge 1.31.11-20261230.013224) | 2026-12-30 |
| [`0021-waf-verdict`](0021-waf-verdict/README.md) | What becomes of a request's WAF hits: `check()` of `cfm_waf.lua` with every rule's site, `cfm_waf_detectors.lua` and `cfm_waf_judge.lua` whole, two thirds of `cfm_waf_native_request.lua` | cfm-edge's judge (`modules/cfm_waf/src/judge.rs`, `cfm_waf_decide_v1`; engine 21, cfm-edge 1.31.11-20261230.172809) | 2026-12-30 |
| [`0022-static-files`](0022-static-files/README.md) | A request for a static file: the edge ban, what is no read, whether it may come from the cache. `static_gate` of `cfm_edgeban.lua` and of `cfm_cache.lua`, and the access block of the two locations. With it a bypass of `cfm.lua` that nothing could switch on | cfm-edge `cfm_flow static @cfm_static_write;` (`modules/ngx_cfm/src/flow.rs`; the package of this change refuses a cfm-edge without it) | 2026-12-30 |
| [`0023-waf-excludes`](0023-waf-excludes/README.md) | What is excluded from the WAF for a request: `cfm_waf_excl.lua` whole, asking the daemon for the list every 10 seconds in `cfm.lua`, and the comparison with cfm-edge | cfm-edge `cfm_waf_excludes` (`modules/cfm_waf/src/excludes.rs`, `cfm_waf_excluded_v1`; cfm-edge 1.31.11-20261230.232126) | 2026-12-31 |
| [`0024-http3-header`](0024-http3-header/README.md) | The header that offers HTTP/3 (`Alt-Svc`), for the sites that have it on: `cfm_h3_config.lua` whole, and asking the daemon for the list every minute in each worker | cfm-edge `cfm_http3`, `cfm_alt_svc` (`modules/ngx_cfm/src/http3.rs`) | 2026-12-31 |
| [`0025-origin-connections`](0025-origin-connections/README.md) | The connections to the site's own web server: `cfm_origin_ka.lua` whole (the balancer of both upstreams), and the settings `ORIGIN_KEEPALIVE*` | cfm-edge `cfm_origin` (`modules/ngx_cfm/src/origin.rs`) and nginx's own `keepalive` | 2026-12-31 |
| [`0026-tls-stamp`](0026-tls-stamp/README.md) | What the daemon is told of the client's connection with a solved challenge (`X-CFM-TLS` on `/__cfm_verify`): `stamp()` of `cfm_tlsfp.lua` and its fields 10 to 12 | cfm-edge `$cfm_tls_stamp` (`modules/cfm_flow/src/stamp.rs`) | 2027-01-01 |
| [`0027-waf-node-settings`](0027-waf-node-settings/README.md) | What a node sets for its WAF: `cfm_waf_config.lua`, its copier in the daemon (`internal/wafconfig`), and telling cfm-edge of it in each worker | cfm-edge `modules/ngx_cfm/src/waf_settings.rs`, from `[waf]` in `detectors.conf` | 2027-01-02 |
| [`0028-native-stats`](0028-native-stats/README.md) | What the daemon reads of cfm-edge at `/cfm-admin/native-stats`: `stats()` of `cfm_native.lua` and the counters behind it in `cfm_tables.lua`, `cfm_clearance.lua`, `cfm_tlsfp.lua`, `cfm_waf_excluded.lua` and `cfm_cache.lua` | cfm-edge `cfm_stats;` (`modules/ngx_cfm/src/asked.rs`) | 2027-01-02 |

The other native readings so far (`tls_rtt`, `tcpfp`) are new readings, not replacements, and the Lua that hands
them to the daemon with its question still runs.
