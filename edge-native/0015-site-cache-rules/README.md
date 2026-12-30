# 0015: the Site Cache's rules, its policies at the edge, and its counters

`original/` holds, verbatim at commit `79e221db` (a `main` that still ran it): `git show 79e221db:<path>`.

| File | From |
|---|---|
| `cfm_cache.lua` | `configs/lua/cfm_cache.lua`, whole |
| `cfm_cache_native.lua` | `configs/lua/cfm_cache_native.lua`, whole: cfm-edge's word, and the comparison |
| `cfm_cache_log.lua` | `configs/lua/cfm_cache_log.lua`, whole: the counters |
| `tests/` | `scripts/tests/cfm_cache*_test.lua`, `cache_cases.lua`, `fixtures/site_cache_edge_parity.lua`; `internal/webdetector/site_cache_edge_parity_test.go` (here with `.txt`, or Go would build it) |

A `cfm_cache.lua` lives on in `configs/lua/`, a sixth of this one: it asks cfm-edge and acts.

## What it did

- **The policies**: each worker asked the daemon for all of them once a minute (`GET /nginx/cache/config`) and built its
  tables of hosts and wildcards.
- **The rules** (`micro_decision`, `static_gate`; access phase): may this request be served from a stored copy. Its method,
  headers, path, host, and every cookie's name against the lists of sessions, logins, languages and consents.
- **The answer** (`micro_setcookie_filter`, `micro_settle`; header filter): which `Set-Cookie` lines are ads' and statistics' and go,
  whether what is left keeps the page out of the cache, how long it is good for, when an old copy goes.
- **The marks** (`micro_note`; log phase) of pages that cannot be stored.
- **The counters** (log phase) per site in the shared dict `cfm_cache_stats`, pushed to the daemon once a minute
  (`POST /nginx/cache/stats`).

## Why it moved

The goal is an edge without Lua. A purge took up to a minute, and a lifetime was one of seven, 5 minutes at most.

## Where it lives now

- **The rules:** cfm-edge's `cfm_cache` crate (`modules/cfm_cache`), asked through the `cfm_cache_*_v1` functions of `ngx_cfm`
  (`src/cache.rs`; its `NATIVE-CACHE.md`). First in cfm-edge 1.31.11-20261229.103720 in the form the Lua now needs (S4).
- **The policies:** the daemon's `/var/lib/cfm/site-cache.policy` (`internal/webdetector/edge_cache.go`), read by `cfm_cache_policy` in
  `configs/cfm-edge.conf` within a second.
- **The counters:** the daemon, from the log lines it has anyway (`internal/webdetector/site_cache_stats.go`,
  `site_cache_history.go`).
- **Still Lua**, in the small `cfm_cache.lua`: the choice of location, the gate variables, the marks and their dict, the
  debug stamp, the two switches. They go with `cfm.lua` itself.

## Behaviour kept and changed

**Kept:** every rule: `scripts/tests/fixtures/site_cache_cases.txt`, first answered by this Lua, holds the crate. 3 million random questions
and, on the 8 nodes on 2026-12-28 and 29, about 1.7 million live ones were answered alike by both, none differently.

**Changed:**
- without cfm-edge's word (no policies loaded, a conf without the directive, an older cfm-edge) **nothing is cached**; there
  is no second opinion. `edge_health` `native-cache` warns;
- `SITE_CACHE_NATIVE` is not read any more; `cfm_bridge_config.lua` says `site_cache_native = true` for workers that still have the Lua of
  before (a failed edge reload): it no longer gets the policies, so cfm-edge must decide for it. That line can go a release later;
- a purge reaches the edge in about 2 s also while `SITE_CACHE = 0`;
- with a conf of other tiers than the Lua's (from before 2026-12-29) no page is cached until the conf is deployed;
- the live counts run since the daemon's start, not the edge's;
- the stamp shows the lifetimes and not the recipes' names, and `not-reported`;
- `cache` and `throttle` are gone from `/cfm-admin/lua-stats`: nothing read the first, nothing counted the second;
- a page of a site with only static files on says nothing in `mwhy=`.

## Rollback

**First choice: install the previous CFM package.** It runs on the same cfm-edge, with this Lua. Its `SITE_CACHE_NATIVE = 0` is the default: the
Lua decides then.

**To bring the Lua back in a new release:** the three files above; `cfm_cache_log.lua` and `cfm_cache_native.lua` in
`CFM_LUA_MANIFEST` (`scripts/install-edge.sh`) and `internal/apiserver/edge_health_reload.go`; in the conf the dict `cfm_cache_stats` and
the counting part of the http-level `log_by_lua_block` (`git show 79e221db:configs/cfm-edge.conf`); in the daemon the two bridge
routes, `SITE_CACHE_NATIVE` in `cfm_bridge_config.lua`, the stats push's store, and `cfm_stats.lua`'s zone totals
(`git diff 79e221db` over `internal/webdetector`, `internal/detectors`, `internal/sslcollector`, `internal/apiserver`). Leave `SITE_CACHE_NATIVE = 0`, so that the
two never both decide. After the reload: `cfm webtop site-cache list`, a page of an armed site twice with the debug stamp
(`status=HIT` the second time), and `edge_health` `native-cache` with no difference.

## Tests

- **cfm-edge:** `modules/cfm_cache/tests` (the cases, the policy file's fixture), `tests/t/cfm_cache.t`, `make fuzz-cache`,
  `tests/cfm-conf.sh` ("site cache": CFM's real configuration on a real nginx).
- **CFM:** `scripts/tests/cfm_cache_test.lua`, `cfm_cache_load_test.lua`, `TestEdgeCacheFixture`,
  `TestSiteCacheTrackingNamesAreTheEdges`, `TestSiteCacheStatsFromTheLog`.
