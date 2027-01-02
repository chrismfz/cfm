# 0027: what a node sets for its WAF

`original/` holds, verbatim at commit `af47215a` (a `main` that still ran it): the parts of `cfm_waf.lua` and `cfm_waf_native_request.lua` that went, the daemon's copier (`internal/wafconfig`, `cmd/cfm/wafconfig_sync.go`; `.txt`, so
that Go does not build them), and the three tests as they were.

## What it did

The operator wrote a Lua program, `/etc/cfm/cfm_waf_config.lua` (`return { rule_sqli = "logonly", block_ttl_sec = 60 }`). The daemon copied it to `/var/lib/cfm/lua/` every 5 s, for the edge cannot read `/etc/cfm`. Each worker ran it once, put what the Lua
acts on into its own settings, and told cfm-edge the rest at its first request (`cfm_waf_node_v1`), with what both need (`cfm_waf_told_v1`, `cfm_waf_budgets_v1`, `cfm_waf_headers_v1`, `cfm_hit_told_v1`).

## Why it moved

A worker that had no request through the Lua yet knew no settings, and a request that cfm-edge does itself was left to the Lua until then. On cPanel's ports, without their Lua, it would have had no WAF. And a setting should not be a program that runs in the edge.

## Where it lives now

cfm-edge has the defaults (`modules/cfm_flow/src/settings.rs`, `modules/cfm_waf/src/judge.rs`), and a node's own come from `[waf]` in `detectors.conf`: the daemon reads them (`internal/webdetector/waf_settings.go`) and writes them into `edge-node.policy` (its `w`
lines), and `modules/ngx_cfm/src/waf_settings.rs` goes by them. The Lua that is left asks it (`cfm_waf_settings_v1`) and puts what it acts on into `cfm_waf.lua`'s `CFG`, whose own values count only where the edge does not say: no file yet, one of an older CFM's, or an older cfm-edge.

No comparison on the nodes: on 2027-01-02 none of the eight had the file, so what they were told were the same numbers on every one. cfm-edge's `make test-rust` holds its own to those of `cfm_waf.lua`'s `CFG`.

## Behaviour kept and changed

**Kept:** every setting but one, and every default. The names are the same in capitals, but: a rule goes by its number (`RULE_402`), `enabled` is `WAF`, and the table `body_scan_budget` is five keys (`BODY_SCAN_BUDGET_JSON` …).

**Changed:** it applies within seconds, without a reload of the edge. A value outside its bounds is refused with a warning, where the Lua cut it to the next one that fits. `max_scan_len` is gone: it was read only where the table of budgets was missing.
A body type without a budget of its own keeps its default, where the Lua gave it the one of `other`.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is: its file of switches has no `w on`, and then cfm-edge goes by what the Lua tells it.

**To bring the Lua back in a new release:** the fragments and the package back in their places, `startWAFConfigSync(ctx, cfgDir)` after the detectors' start in `cmd/cfm/main.go`, and no `w` lines in `edgeNodeRows`.

## Tests

`TestWAFSettingsFixture` (`scripts/tests/fixtures/waf_settings.txt`, held by both repositories), `TestReadWAFSettings`, `TestWAFSettingsFinding`, `scripts/tests/cfm_waf_check_test.lua`; in cfm-edge `modules/cfm_flow/tests/settings.rs`,
`tests/t/cfm_waf_settings.t`, `tests/t/cfm_panel.t` (22, 23) and `tests/cfm-conf.sh` ("a node's own settings, without a reload").
