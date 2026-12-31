# 0023: what is excluded from the WAF

`original/` holds, verbatim at commit `ccf0f8c3` (a `main` that still ran them): `git show ccf0f8c3:<path>`.

| File | What of it is gone |
|---|---|
| `cfm_waf_excl.lua` | all: the matcher of a value, a scope, an expiry and a client, and each worker's copy of the list |
| `cfm.lua` | `refresh_waf_excludes_if_needed`, `load_waf_excludes_local_cache` and `waf_skip_for` (lines 1098 to 1195), and their call in Step 2 |
| `cfm_waf_excluded.lua` | the comparison of the two. The asking stays, and is now all there is |
| `tests/` | the tests of these; of `cfm_waf_tenant_switch_test.lua` only its part 1 |

With them went `waf_excl_cache_ttl_ms`, `waf_excl_meta_ttl_sec` and `waf_excl_refresh_sec` of `cfm_cfg.lua` (6000, 15 and 10; `CFM_WAF_EXCL_…` in the environment, which no node set).

## What it did

In the access phase, for each request that the WAF runs for: the first request after 10 seconds asked the daemon for its list (`/nginx/waf/excludes?client=1`) and put it into
the shared dict `cfm`, for 15 seconds; each worker decoded it once; and each request was matched against every entry: is the whole WAF off here, or some rules,
or all but the kept families (a site owner's switch)?

## Why it moved

The goal is an edge without Lua, and the main flow (cfm-edge `NATIVE-FLOW.md`, step 5) needs it. Also: the list was lost 15 seconds after the daemon stopped, so the WAF ran on sites
that have it off; and each entry cost each request (4.5 µs with 9, where cfm-edge takes under 0.2 with 2,000).

## Where it lives now

cfm-edge: `modules/cfm_waf/src/excludes.rs` reads and matches, `modules/ngx_cfm/src/waf_excludes.rs` has the directive `cfm_waf_excludes` and `cfm_waf_excluded_v1`, which
`cfm_waf_excluded.lua` asks. The daemon writes `/var/lib/cfm/waf-excludes.policy` (`internal/webdetector/edge_excludes.go`). First in cfm-edge 1.31.11-20261230.232126, where the
nodes compared the two from 2026-12-31 01:33 (Athens) on.

## Behaviour kept and changed

**Kept:** the answers (`waf_exclude_scope.txt`, `waf_exclude_client.txt`, `waf_exclude_value.txt`); a plain whole-WAF entry wins over a site owner's switch; an entry for some clients counts
only for the request's own client, and only where cfm-edge's country table decides; the host is `$host`, the path `$uri`.

**Changed:**
- A change acts within about two seconds, not ten. The last list stays while the daemon is away.
- Letters that are not ASCII have no case either, and `?` is one character, not one byte (the rows marked `lua` in `waf_exclude_value.txt`).
- Without a list every rule runs, as before; now it is said: `kind=waf_excludes_unknown`, and critical in `edge_health` (`native-waf-excludes`).

## Rollback

**First choice: install the CFM package before this change** (2026.12.30). It runs on the newer cfm-edge as it is, and the list needs nothing.

**To bring the Lua back in a new release:** revert the merge of the pull request that wrote this entry (`git log --merges -- edge-native/0023-waf-excludes`), or by hand: `cfm_waf_excl.lua` into `configs/lua/`, the manifest of
`scripts/install-edge.sh` and the list in `internal/apiserver/edge_health_reload.go`; its part of `cfm.lua` and the three settings of `cfm_cfg.lua`; the older `cfm_waf_excluded.lua`,
`ExcludesSeen` in `internal/edgenative` and the check U with it. The bridge's route `/nginx/waf/excludes` stayed for one release and is gone (2026-12-31): it comes back too (`handleWAFExcludes`).
Then, on a test domain: an exclude for one rule is in force within 10 seconds of `cfm webtop waf exclude add`, and gone after `remove`.

## Tests

- **cfm-edge:** `modules/cfm_waf/tests/excludes.rs`, `tests/t/cfm_waf_excludes.t`, `tests/cfm-conf.sh` ("WAF excludes"), `make fuzz-waf` (`excludes`).
- **CFM:** `scripts/tests/cfm_waf_excluded_test.lua`, `TestEdgeExcludes*`, `TestNativeWAFExcludesFinding`.
