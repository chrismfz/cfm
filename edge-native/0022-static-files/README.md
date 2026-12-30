# 0022: a request for a static file

`original/` holds, verbatim at commit `968c3f18` (a `main` that still ran them): `git show 968c3f18:<path>`.

| File | What of it is gone |
|---|---|
| `static-location.conf` | the access block of both static-asset locations of `configs/cfm-edge.conf` (lines 1478 to 1500; the HTTPS server has the same) |
| `cfm_edgeban.lua` | `static_gate`. `verdict` stays, for `cfm.lua` Step 0e |
| `cfm_cache.lua` | `static_gate`. The rest is for pages |
| `cfm.lua` | "Step 0: cPanel / webmail targeted bypass", which no configuration could switch on (`$cfm_panel_trusted_bypass`, `$cfm_bypass_panel`) |

## What it did

For a css, js, image, font or map file, which skips `cfm.lua`, in the access phase: refused a banned client behind a trusted proxy; sent what is
no GET, HEAD or OPTIONS, and a GET with `cfm_rt`, to `@cfm_static_write`, where `cfm.lua` runs; opened the cache where the site's policy says so.

## Why it moved

The first step of the main flow (cfm-edge `NATIVE-FLOW.md`). The goal is an edge without Lua. What it costs is in cfm-edge's `BENCHMARKS.md`, 2026-12-30.

## Where it lives now

cfm-edge `modules/ngx_cfm/src/flow.rs`, `cfm_flow static @cfm_static_write;` in both locations. It reads the lists of `cfm_tables` and the policies of
`cfm_cache_policy`, as the Lua did through `cfm_tables.lua` and `cfm_cache.lua`.

## Behaviour kept and changed

**Kept:** the order; 403 with `Cache-Control: private, no-store`, `X-CFM-Action: block` and `X-CFM-Edge-Ban: 1`; a line in the error log for each ban once
a minute; without the daemon's files nobody is refused and nothing cached.

**Changed:**
- `SITE_CACHE = 0`: the daemon's policy file says no for static files (`internal/webdetector/edge_cache.go`). The Lua read the switch itself.
- The bans applied to static files are in `flow.refused` of `/cfm-admin/native-stats`, no longer in `tables_seen.ban`.
- If the native side fails on a request (a panic), `cfm.lua` runs for it, whole.

The header filter and the log phase of such a request still have a little Lua, as every request's.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is.

**To bring the Lua back in a new release:** `static_gate` into both modules and the access block into both locations, in place of `cfm_flow`:
`git diff 968c3f18 -- configs internal/webdetector/edge_cache.go`. `cfm_static_write_test.lua` and the end of `cfm_tables_test.lua` with them. Then, from an address behind a trusted proxy: a banned one gets
403 on a css file, and a second request for a cached site's file has `ucache=HIT` in the access log.

## Tests

- **cfm-edge:** `tests/t/cfm_flow.t`; `tests/cfm-conf.sh` ("static files"); `make bench-flow`.
- **CFM:** `scripts/tests/cfm_static_write_test.lua`, `TestEdgeCacheSwitchedOff`, `TestNativeTablesFinding`.
