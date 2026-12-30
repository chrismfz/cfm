# 0019: the addresses left alone, a client's key, and the uploads

`original/` holds, verbatim at commit `b8d2f990` (a `main` that still ran them): `git show b8d2f990:<path>`.

| File | From |
|---|---|
| `cfm_selfip.lua`, `cfm_ipkey.lua` | `configs/lua/`, whole |
| `cfm_clamav.lua` | `configs/lua/`, whole. It lives on with inline mode alone: `native()`, `wants_scan` and `send_to_bridge_sync` stay |
| `tests/` | `scripts/tests/cfm_{selfip,selfip_native,ipkey,clamav_filepart,clamav_scan_policy,clamav_inline,clamav_native}_test.lua` |

## What it did

- **`cfm_selfip.lua`**: whether CFM leaves a client alone (loopback, the node's own addresses, `IGNORE_IPS`, `IGNORE_NETS`), from two Lua files of
  the daemon's, read every 30 s; whether an address is a trusted proxy's, from nginx's `trusted_proxies.conf`, every 60 s; the key a client is
  counted under.
- **`cfm_ipkey.lua`**: an IPv6 client's /64, and the parsers.
- **`cfm_clamav.lua`**, for a site whose visitors do not wait: it asked the bridge every 10 s which sites are scanned, wrote a body in memory to
  `scanner/pending`, and told the bridge (`/nginx/upload`), which copied a larger one. The visitor waited up to 300 ms for that.

All in the access phase; the addresses for the panel, the static locations and the log phase too.

## Why it moved

The goal is an edge without Lua. Nearly every piece still to move asks about an address. The uploads: a body over 1 MB is linked, not copied, and
nobody waits. Speed was not the reason.

## Where it lives now

- **Addresses:** `internal/edgealone` collects them, `internal/webdetector/edge_tables.go` writes them into the edge tables, and cfm-edge
  answers (`cfm_tables_addr_v1`, `cfm_tables_client_v1`; its `NATIVE-TABLES.md`, "The addresses left alone"). The Lua asks through
  `cfm_tables.lua`: `addr`, `client`, `count_key`.
- **Uploads:** cfm-edge `cfm_upload_v1` (its `modules/ngx_cfm/src/uploads.rs`), the policy `internal/webdetector/edge_uploads.go`, the
  daemon's side `internal/clam/uploads.go` (`docs/clamav.md`).
- First in cfm-edge 1.31.11-20261230.013224.

## Behaviour kept and changed

**Kept:** loopback and 169.254/16 are always left alone, `fe80::/10` never is; the /64 and what is never one
(`scripts/tests/fixtures/ipkey.txt`); a /64 that holds an address left alone counts by address.

**Changed:**
- **Nothing is behind cfm-edge.** Without the daemon's file only loopback is left alone, and `edge_health` `native-tables` is critical. An upload that
  cannot be handed over is not scanned, and `edge_health` `native-uploads` says so.
- An IPv4 client written as IPv6 (`::ffff:a.b.c.d`) is that IPv4 client, as in the daemon. The Lua compared it with neither list.
- A change of `IGNORE_*` acts within seconds.
- `/acctxfer*` on a site in inline mode is handed over by cfm-edge, from the build after 2026-12-30, which the packages ask for.

Before it went, 2026-12-30: 13.3 million answers about addresses on 8 nodes, none differed; about 2,460 uploads, all through cfm-edge, none it could not
hand over.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is.

**To bring the Lua back in a new release:**

1. `cfm_selfip.lua` and `cfm_ipkey.lua` into `configs/lua/`, `scripts/install-edge.sh` `CFM_LUA_MANIFEST` and
   `internal/apiserver/edge_health_reload.go`; `cfm_clamav.lua` over the one there.
2. The callers: `git diff b8d2f990 -- configs/lua`.
3. The daemon's side: `internal/firewall/self_ips_lua.go` and `IPIgnore.WriteLuaCache` (the two files), `/nginx/upload`,
   `/nginx/clam/overrides`, `/nginx/clam/mode_overrides`, the two fields of `WriteClamavLuaConfig`: `git diff b8d2f990 -- internal cmd`.
4. For the Lua to decide, take the `NATIVE` part out of `cfm_clamav.lua`'s `notify_impl`; `cfm_selfip.lua` decides by itself.
5. After the reload: `X-CFM-Bypass: self_ip` for a request from the server itself to one of its own addresses, and a test upload with its `result=` in `cfm.clam.log`.

## Tests

- **cfm-edge:** `modules/cfm_tables` (`ipkey.txt`, `edge_tables.bin`), `make fuzz-tables`, `tests/t/cfm_tables.t`, `tests/t/cfm_uploads.t`,
  `tests/cfm-conf.sh`.
- **CFM:** `scripts/tests/cfm_tables_test.lua`, `cfm_clamav_test.lua`, `cfm_throttle_native_test.lua`, `internal/edgealone`,
  `internal/webdetector/edge_tables_test.go`, `internal/clam`.
