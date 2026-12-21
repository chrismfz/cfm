# 0001: the header order's names (`ho` / `hn`)

`original/log-cfm.lua` is `configs/lua/log-cfm.lua` verbatim at commit
`d6c199346b8f8f62072a63462347d768a4836162` (stage 3, the last version
with the FFI reading): `git show d6c1993:configs/lua/log-cfm.lua`. The
removed part is the header-order section, from `local ho_ffi` through
`hdr_order`. The rest of the file did not move and is kept only so the
copy is whole.

## What it did

On a GET for a page (Sec-Fetch-Dest `document` or none), `log-cfm.lua`
(log phase) read the request's header names in arrival order and wrote
two keys into the access log's extension column for the daemon
(`hdrorder_readings.go`, the `ho_div=` / `ho_mix=` readings in
`docs/challenge-arming.md`):

- `ho`: the CRC-32 of the names, lower-case, joined by `,`, with
  `HO_SKIP` and `x-cfm-*` left out and at most 99 kept;
- `hn`: the count of the names kept.

`ngx.req.raw_header()` refuses HTTP/2, so the names came from
lua-nginx-module's internal FFI:
- `ngx_http_lua_ffi_req_get_headers_count` and
  `ngx_http_lua_ffi_req_get_headers`, raw = 0, at most 100;
- set up in `ho_init`, read by `ffi_header_names`, served by
  `_M.header_names`.

That is the call `ngx.req.get_headers()` makes before it drops the order
into a hash table. A failing setup or call turned the reading off for the
worker.

Stages 2 and 3 added `_M.native_header_names` (the variable) and
`ho_compare`. The comparison logged `[cfm_hdr_order] kind=native_diff` and
`kind=native_summary` in the edge's error log.

## Why it moved

**Independence and stability.** The FFI calls symbols that are internal to
lua-nginx-module, not a public API. A lua-nginx-module change could rename
them or change the table element's layout. The reading would then fail
quietly (a nil, logged as `lua=nil` in stage 2), or read wrong memory.

The variable is a public part of cfm-edge, with its own tests (Test::Nginx
`tests/t/hdr_names.t`, which compares it with the FFI, and `smoke.sh`).
Speed was not a reason, and nothing was measured for it.

## Where it lives now

cfm-edge `patches/nginx/0007-header-names-variable.patch` adds the
variable `$cfm_hdr_names`:
- the header names in arrival order, nginx's `lowcase_key`;
- at most 100, joined by `:`, which nginx never keeps in a header name;
- not cacheable, and not found when there are none.

It was first carried by cfm-edge 1.31.11-20261219.195728 (chrismfz/cfm-edge#85).

`log-cfm.lua` keeps its `_M.native_header_names` reader, the gate, `HO_SKIP`,
the cap of 99 and `ho_hash`: what the reading means stays in CFM. A change to
them is made there, never in the patch.

## Behaviour kept and changed

**Kept.** For a given request, `ho` / `hn` are what the FFI gave. The
comparison measured this on all 8 nodes:

| Stage | Window | Comparisons | Differences |
|---|---|---|---|
| 2 (shadow: the FFI decides, the variable is compared) | 2026-12-19 22:16 to 2026-12-20 12:00, Athens | 8,454,347 | 0 |
| 3 (the variable decides, the FFI is the shadow) | 2026-12-21 00:25 to 12:00 | 6,141,603 | 0 |

The HTTP/3 traffic in both windows was small. Alt-Svc is per-vhost opt-in,
so it was about 0.01–0.18 % of the requests.

**Changed:**
- **HTTP/3.** The FFI put a synthetic `host` first, from `:authority`. The
  variable lists `host` only where the client sent a Host header, at its
  arrival position. `host` is in `HO_SKIP`, so the reading is the same,
  unless one of the skipped names stands among the first 100. On HTTP/3
  the FFI's synthetic `host` took one of the 100 slots. This was read from
  the source, not tested, and the comparison saw no such case.
- **An older cfm-edge.** On an edge without 0007 the variable reads nil, and
  the line carries no `ho` / `hn` (not reported). The FFI no longer stands in.
  On 2026-12-21 every node runs a cfm-edge with 0007.
- **The comparison lines are gone.** These are
  `[cfm_hdr_order] kind=native_diff` and `kind=native_summary`.

## Rollback

The last CFM release that shipped the FFI reading is 2026.12.20 (on the
fleet as 2026.12.20-1.194549, then -1.221235), from commit `d6c1993`. A
downgrade to it is the fastest way back. Otherwise, the Lua comes back by
releasing a CFM whose `log-cfm.lua` has the FFI reading again. Never hand-edit `/var/lib/cfm/lua/`: the next upgrade
overwrites it.

1. **Restore the file.** Take `configs/lua/log-cfm.lua` from `d6c1993`
   (stage 3: the variable decides, the FFI is the fallback and the shadow),
   or from `92ec6af` (stage 2: the FFI decides). Use
   `git show <sha>:configs/lua/log-cfm.lua`. Keep any later change to the
   file's other sections, or revert the stage-4 commit itself.
2. **Restore the tests.** Take the header-order block of
   `scripts/tests/cfm_log_form_test.lua` from the same commit (the
   `m.header_names` stubs and the comparison checks).
3. **Nothing else to restore.** No file was added or removed, so
   `CFM_LUA_MANIFEST` and `edge_health_reload.go` do not change. No conf
   line loads it, and no Go reader read the comparison lines.
4. **The native side.** It needs nothing turned off: with the `d6c1993`
   file the variable still decides where it exists. To make the FFI the
   only source, use `92ec6af`'s file. That file reads the variable only
   to compare it.
5. **Release and reload the edge.** Then check that the error log shows
   `[cfm_hdr_order] kind=native_summary` every 10 minutes per worker,
   and that the daemon's `ho_div=` lines continue in
   `/var/log/cfm/cfm.abuse_shadow.log`.

## Tests

- **cfm-edge:**
  - `tests/t/hdr_names.t` (Test::Nginx) compares `$cfm_hdr_names` with the
    FFI's list: HTTP/1.1, HTTP/1.0, the cap, a header Lua adds after a
    first read, and HTTP/2 cookie crumbs.
  - `tests/smoke.sh` checks HTTP/1.1 and HTTP/2 on the packaged binary.
- **CFM:** `scripts/tests/cfm_log_form_test.lua` covers:
  - the order hashed from the variable;
  - no order on a sub-resource or a POST;
  - nothing left after the exclusions;
  - a failing read;
  - the cap of 99;
  - no `ho` on an edge without 0007;
  - the reader of the variable: the `:` split, a `,` kept inside one name,
    nil, empty, and a failing read.
- **Removed with the FFI:** the stage-2 and stage-3 comparison checks (the
  diff and summary lines, and the FFI fallback paths). They are in the
  same file at `d6c1993`.
