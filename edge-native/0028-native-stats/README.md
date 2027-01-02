# 0028: what cfm-edge says of itself, by the Lua

`original/removed.patch` is what this change took out of `configs/`, verbatim, as a diff against commit `3026c431`, a `main` that still ran it. No file went whole: `git show 3026c431:configs/lua/cfm_native.lua` has the first of them.

## What it did

`/cfm-admin/native-stats`, for the daemon (`edge_health`'s native checks, the Site Cache's trials): cfm-edge's status (`cfm_native_status_v1`), and next to it what CFM's Lua had counted in the shared dict `cfm_metrics` of its own questions to cfm-edge:

| | Counted in |
|---|---|
| `geo_decides`: who decides the country, and how often the table said nothing | `cfm_native.lua` `country`, `decides` |
| `fp_seen.tuple`: TLS requests with a `tls_fp` tuple and without | `cfm_tlsfp.lua` `value`, `cfm_native.lua` `tuple_count` |
| `clearance`: cookies checked, by what was said of them, and made or not | `cfm_clearance.lua` |
| `tables_seen`: each of the daemon's lists, and when it was not there | `cfm_tables.lua` |
| `excludes_seen` | `cfm_waf_excluded.lua` |
| `cache_seen` | `cfm_cache.lua` |

`cfm_purge.lua` checked who asked (the real peer on loopback, the bridge's token), and still does for the unblock and for `/__ssl_debug`.

## Why it moved

The goal is an edge without Lua (cfm-edge `NATIVE-FLOW.md`, step 6). And where a request goes its whole way natively, the Lua had nothing to count.

## Where it lives now

cfm-edge: `cfm_stats;` in the location (`modules/ngx_cfm/src/stats.rs`, `asked.rs`), first in the cfm-edge built after 1.31.11-20270102.120000, which the package asks for. It counts where it is asked, in the functions that the Lua calls.

## Behaviour kept and changed

**Kept:** the address, the header `X-CFM-Native`, every name that `internal/edgenative` reads, the two checks of who asks, a token that the daemon wrote a moment ago.

**Changed:**
- **The country and the tuple are counted for whoever reads them**, cfm-edge's own flow too, one by one and not by 16 a worker. New cookies that cfm-edge makes itself are in `clearance` as well; those it only checks itself are not, as before.
- `native-fp`'s `unknown` for "no request read its `tls_fp`" goes by the questions the daemon was asked (`native.ask`). It went by the requests that `cfm.lua` had. So a `cfm_tlsfp.lua` alone that reads nothing, next to a cfm-edge that does, is not seen there
  any more; the comparisons are where it shows (`native-ask`, `hit_differ`).
- `failed` in `excludes_seen`, and a fault of this Lua's own in front of cfm-edge, are not counted: cfm-edge is not asked then. The log line `kind=waf_excludes_unknown` stays.
- `native` is no longer in `/cfm-admin/lua-stats`; no page showed it.
- **With a cfm-edge from before this** the location gives its other page. `edgenative.Fetch` says `ErrOldBinary`, and the checks are `unknown`.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is, which counts for nobody then.

**To bring the Lua back in a new release:** `git apply -R edge-native/0028-native-stats/original/removed.patch` (or by hand where it no longer fits), and the parts of the Lua tests from that commit. The Go readers take both pages as they are. After the reload: `curl -s -H "X-CFM-Token: …" http://127.0.0.1:9080/cfm-admin/native-stats` has a `ts`, the Lua's,
and `cfm edge check` has no `native-*` line that is `unknown`.

## Tests

- **cfm-edge:** `tests/t/cfm_native_stats.t` (who may, a new token, the names, the counts, the unblock); `tests/cfm-conf.sh` with CFM's own configuration reads the page in most of its checks.
- **CFM:** `internal/edgenative` `TestFetch`, the `edge_health_native_*_test.go`, `TestPurgeSharedAsksBoth`. Gone: the parts on counts of `cfm_native_test.lua`, `cfm_tables_test.lua`, `cfm_clearance_native_test.lua`, `cfm_waf_excluded_test.lua`, `cfm_cache_test.lua` and `cfm_tlsfp_test.lua`.
