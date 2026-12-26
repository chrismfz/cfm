# 0004: the ClientHello's fingerprints (ja4, ja4n, qtp)

`original/` holds, verbatim at commit
`a3e4b3d1ea6b75a2e4492cbee3b2760b59cc7de3` (the last `main` that ran them): `git show a3e4b3d1:<path>`.

| File | From |
|---|---|
| `cfm_ja4.lua` | `configs/lua/cfm_ja4.lua`, the whole module |
| `cfm-edge.conf.part` | `configs/cfm-edge.conf`: the `ssl_client_hello_by_lua_block` of the 443 server |
| `log-cfm.lua.part` | `configs/lua/log-cfm.lua`: `compare_native`, `stack_ja4n` |
| `cfm_native.lua` | `configs/lua/cfm_native.lua`: with `fp_compare()` and its counters |
| `tests/` | `scripts/tests/cfm_ja4_test.lua`, whole, and `cfm_native_test.lua` and `cfm_log_form_test.lua` as they were |

Only `cfm_ja4.lua` and its test left the repo whole. The other files live on and
go on changing: take their fingerprint lines from here, never the files.

## What it did

On every handshake of the 443 listener, resumed ones and QUIC included, it read
the ciphers and the raw extensions block of the ClientHello (LuaJIT FFI on
cfm-edge's `patches/openssl/0001`) and computed:

- **`ja4`**, the real JA4 (FoxIO);
- **`ja4n`**, the same without the session extensions (41, 42);
- **`qtp`**, CFM's hash of the QUIC transport parameters, over HTTP/3.

It kept them in a worker's LRU under the connection's `SSL *`, with the port and
the address, and `lookup()` gave them to the request: fields 8 and 9 of
`cfm_tlsfp` and `j` / `qt` of the log's extension column. Nothing decides from
them, but for `CHALLENGE_V2_ASK_UA_STACK` (off by default). The panel ports had
no hook and no value.

From phase F3 (2026-12-26) the edge's own were the ones used, the Lua's the
fallback, and `log-cfm.lua` compared the two.

## Why it moved

- **No Lua inside the handshake.** It ran on bytes a stranger sends, before
  anything is known about them.
- **State on the connection, not beside it.** An address can be reused; the
  native values live and go with the connection.
- **The panel ports have them too**, with no hook to render.

Speed was not the reason (24 µs a handshake, 0.3 % of a core for the fleet;
cfm-edge `NATIVE-FP.md`).

## Where it lives now

- cfm-edge: `patches/nginx/0008` (the hook), `modules/cfm_fp` (the parser),
  `modules/ngx_cfm/src/fp.rs` (`cfm_fp`, `$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp`), in
  every build since 1.31.11-20261226.195734, on by default. Design,
  measurements and what each value leaves out: cfm-edge `NATIVE-FP.md`.
- CFM reads them in one place: `cfm_tlsfp.ja4()`.
- `edge_health` check P (`native-fp`) counts connections with and without one.

## Behaviour kept and changed

**Kept:** the values, byte for byte; all three or none (never a partial one); no
value for a hello past 8 KB; never a failed handshake; nothing behind a trusted
proxy.

**Changed:**
- **Nothing stands behind the edge's.** On an older cfm-edge, or with `cfm_fp
  off;` in `/etc/cfm-edge/cfm-fp.conf`, there is no JA4, `ja4n` or `qtp`.
- **The panel ports have them** (since F3).
- **They are not compared live** any more: `native-stats` has `fp_seen`, not
  `fp_compared`.

Measured before it went: on all 8 nodes from 2026-12-26 22:16 (Athens), more than
900,000 connections and 690 over HTTP/3 by 00:30 without a difference (the gate and
its totals are in cfm-edge `NATIVE-FP.md`, F3); and 1,065,782 made-up and broken hellos through
both, without a difference.

## Rollback

**First choice: install the previous CFM package**, any build of the commit above
or before. It computes and compares again, on any cfm-edge; there `cfm_fp off;`
makes the Lua's the ones used.

**To bring the Lua back in a new release:**

1. **The module:** `original/cfm_ja4.lua` to `configs/lua/`. Add it to
   `CFM_LUA_MANIFEST` (`scripts/install-edge.sh`) and to
   `edgePackagedLuaModules` (`internal/apiserver/edge_health_reload.go`).
2. **The hook:** `original/cfm-edge.conf.part` in the 443 server of
   `configs/cfm-edge.conf`, after its `ssl_certificate_key`. It needs
   cfm-edge's `patches/openssl/0001` and its exported symbol.
3. **The readers:** `cfm_tlsfp.ja4()` answers with `require("cfm_ja4").lookup()`,
   which gives the edge's first and the Lua's else.
4. **The comparison**, if wanted: `compare_native` of `original/log-cfm.lua.part`
   and `fp_compare` / `fp_stats` of `original/cfm_native.lua` in place of
   `fp_count`, and the Go side (`git log -p --`): `FP` in `internal/edgenative`,
   `internal/apiserver/edge_health_native_fp.go`.
   cfm-edge's `tests/cfm-conf.sh` reads `fp_seen`: keep that count, or change it there.
5. **The tests:** `original/tests/cfm_ja4_test.lua` to `scripts/tests/`. With
   step 4, also the fingerprint parts of the other two there, merged into the
   live files. `cfm_tlsfp_test.lua` tests `ja4()` against the variables alone: its
   10c and 10c' follow step 3 (before this change they stubbed
   `cfm_ja4.lookup`, `git show a3e4b3d1:scripts/tests/cfm_tlsfp_test.lua`).
6. **After the reload:** `cfm edge check`, `native-fp`.

## Tests

- **cfm-edge:** `modules/cfm_fp` (the vectors of `cfm_ja4_test.lua`; every kind of
  broken hello through the crate and through a frozen copy of this Lua),
  `tests/t/cfm_fp.t`, `tests/cfm-conf.sh` (CFM's own config, the panel listeners
  and HTTP/3).
- **CFM:** `cfm_tlsfp_test.lua` (`ja4()`, fields 8 and 9), `cfm_log_form_test.lua`
  (`j` / `qt`), `cfm_native_test.lua` (the counts),
  `edge_health_native_fp_test.go`.
- **Removed with the Lua:** `original/tests/cfm_ja4_test.lua`.
