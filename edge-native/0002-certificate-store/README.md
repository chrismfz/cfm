# 0002: the certificate store and its callback

`original/` holds, verbatim at commit
`f994875cbe0682b3a77acd2e6679148df0d61cb4` (the last `main` whose edge
configuration used them): `git show f994875:<path>`.

| File | From |
|---|---|
| `sslcollector.lua` | `configs/lua/sslcollector.lua`, the whole module |
| `cfm-edge.conf` | `configs/cfm-edge.conf`: its lines that called the module (below) |
| `cfm-panel-listeners.conf.in` | `configs/cfm-panel-listeners.conf.in`: one `ssl_certificate_by_lua_block` per TLS listener |
| `cfm_stats.lua` | `configs/lua/cfm_stats.lua`: `sslcache_stats`, for `/cfm-admin/lua-stats` |
| `ssl-collector.md` | `docs/ssl-collector.md`: how the workers' half worked |
| `tests/` | `scripts/tests/sslcollector_*_test.lua`, the module's five tests |

Only `sslcollector.lua` and `tests/` left the repo whole. The other files live
on in `configs/` and `docs/` and go on changing: take their certificate lines
from here, never the files.

## What it did

It gave every TLS handshake its certificate, by the name the client asked for:

- **`ssl_certificate_by_lua_block`** on 9043 (TCP and QUIC) and on each panel
  listener called `set_cert()`: the exact name, then the longest wildcard,
  else nothing, which leaves nginx's self-signed certificate.
- **`init_worker_by_lua_block`** started `start_background()`: each worker kept
  its own copy of every certificate, parsed. It loaded
  `/var/lib/cfm/sslcollector/dump.json` at its start, then asked the daemon's
  socket (`/stats`, every 10 s) and fetched `/dumpall` for a new version.
- **`lua_shared_dict sslcache 256m`** held `meta:*`: the versions, the last
  error, the locks. Never a key.
- **`/__ssl_debug`** and `/cfm-admin/lua-stats` read those.

Since 2026-12 it also carried the switches of the move: comparing with the
native store (3a), serving from it (3b), and sleeping behind it (4b).

**What stood around it** left one step later (2026-12-26). It is not copied
here: read it at `496f6a8`, the last `main` that had it (`git show
496f6a8:<path>`).

| Path at `496f6a8` | What it was |
|---|---|
| `internal/edgecli/certs.go` | `cfm edge certs serve\|blob\|parse\|native\|alone\|own on\|off`: they edited `/etc/cfm-edge/cfm-certs.conf`, reloaded, and watched the new workers |
| `internal/edgecerts/edgecerts.go` | the reader and editor of that drop-in |
| `scripts/cfm-edge-certs-guard.sh` | took a parameter out of the drop-in when the installed cfm-edge did not know it: before every edge start (`configs/cfm-edge-listen-v6.service`) and in the package deploy |
| `internal/apiserver/edge_health_certs_serve.go`, `edge_health_certs_native.go` | checks K and L for the drop-in's phases |
| `internal/sslcollector/reload_edge.go` | one reload of the edge once the daemon had its first certificates |
| `internal/sslcollector/token.go` (`WriteLuaConfig`) | wrote `cfm_sslcollector_config.lua` from `SSLCOLLECTOR_OFFLINE_CACHE` |

## Why it moved

- **Memory.** Every worker had its own parsed copy, and LuaJIT held about three
  of them: 380 to 880 MB a worker on earth (7,283 names, 2026-12-23). cfm-edge
  keeps one copy for all workers: an 8 MB file there.
- **Stalls.** Decoding the list stopped a worker for 2 to 3 s at each new
  version. Now one worker loads, in under 1 s there, and the others go on.
- **Independence.** A handshake no longer depends on the LuaJIT VM.

## Where it lives now

- cfm-edge's `ngx_cfm` module: `modules/ngx_cfm/src/certs.rs` (the store),
  `src/certs/callback.rs` (the callback), `modules/cfm_certs` (the index and
  its rules). Design and stages: cfm-edge `NATIVE-CERTS.md`.
- The switch is one line of `configs/cfm-edge.conf`: `cfm_certs_shadow
  /var/lib/cfm/sslcollector/dump.json blob=on own=on;`. The first cfm-edge with
  `own=` is 1.31.11-20261224.020610.
- What it says: `ngx_cfm: cfm_certs_shadow:` and `cfm_certs_callback:` lines in
  the edge's error log; `native*=` on `/__ssl_debug`, through
  `configs/lua/cfm_certs.lua`; `edge_health` checks J and L.
- The daemon's half did not move: the scan, the index, the snapshot and the
  socket (`internal/sslcollector`, `docs/ssl-collector.md`).

## Behaviour kept and changed

**Kept:** the names and their order (exact, longest wildcard), the chain as the
daemon sends it, an expired certificate still served, the last good pair kept
when a new one is damaged, an incomplete snapshot merged instead of replacing.
`internal/sslcollector/testdata/lookup.txt` pins the lookup: cfm-edge's own
tests run it, and the Lua ran it (cfm-edge
`modules/cfm_certs/tools/lookup_parity.lua`, which takes this `original/`).

Measured on the 8 nodes with `own=on` from 2026-12-24: 7.4 million handshakes
in the first night, no wrong certificate, no crash.

**Changed:**
- **Nothing stands behind it.** A store that cannot serve the node answers 503
  on `/__ssl_debug`, and the DNAT failsafe hands the node to the origin,
  without WAF and challenge.
- **It reads the snapshot only**, never the socket. With no snapshot on the
  disk an edge that starts has no certificate until the daemon writes one.
- **The snapshot has limits** (1 MiB for one string, 256 MiB in all). The Lua
  had none. The daemon sends of a large file the PEM blocks only, and leaves out the costliest
  pairs if its list would still pass them.
- **A name with no certificate is counted** (`miss=`), not logged by name: the
  `cache miss sni=` line is gone.
- **The PEM label** must be `CERTIFICATE`. The Lua also took the old `X509
  CERTIFICATE`; the daemon sends it under the new one.

## Rollback

**First choice: install the last CFM package with the Lua.** That is
2026.12.25-1.195219 (or any build of `f994875` or before); no package after it
has the Lua. Its configuration reads `/etc/cfm-edge/cfm-certs.conf` again, which this change
left on the node. With `own=on` in it the native store still answers: `cfm edge
certs own off` then gives phase 4b (the Lua wakes when the native store cannot
serve), and `cfm edge certs native off` the Lua for every handshake.

**To bring the Lua back in a new release:**

1. **The module:** `original/sslcollector.lua` to `configs/lua/`. Add it to
   `CFM_LUA_MANIFEST` (`scripts/install-edge.sh`) and to
   `edgePackagedLuaModules` (`internal/apiserver/edge_health_reload.go`).
2. **The configuration**, from `original/cfm-edge.conf` and
   `original/cfm-panel-listeners.conf.in` into today's files:
   - `lua_shared_dict sslcache 256m;`
   - the `init_worker_by_lua_block` bootstrap
   - the `ssl_certificate_by_lua_block` of the 9043 server and of each panel
     listener
   - `include /etc/cfm-edge/cfm-certs.con[f];` in place of the
     `cfm_certs_shadow` line
   - in both `/__ssl_debug` blocks, `require "sslcollector"` for `cfm_certs`,
     and `ready=` / `version=` from `sslcache`
3. **The native side:** nothing decides twice. With the include back, the
   node's drop-in says who answers. `cfm edge certs native off` everywhere
   makes the Lua the only one. That needs the switches back: the six paths
   above, from `496f6a8`, with their tests and the guard's two callers.
4. **The package's removal of the file:** take `cfm-lua-certs-keep` out of the
   spec's `%pre` and out of `packaging/debian/DEBIAN/preinst`, the calls of
   `scripts/cfm-lua-certs-settle.sh` out of `%triggerpostun` and `postinst`, and its
   part out of `check_package_lua_delivery.sh`.
   `luaStoreGone` (`internal/edgecli/certs.go` at `496f6a8`) sees the file by
   itself.
   Take out the rpm `Conflicts` and deb `Breaks` on the older cfm-edge only if
   one has to be installed.
5. **The readers:** `sslcache_stats` in `cfm_stats.lua` and its cards in
   `dashboard.js` (`git log -p -- internal/webui/static/assets/dashboard.js`).
   Without the paths of step 3, `cfm edge certs` and `edge_health` K / L know
   CFM's current configuration only.
6. **The tests:** `original/tests/` to `scripts/tests/`, and the Lua
   configuration's checks in `check_angie_panel_ssl_hooks.sh`,
   `check_shared_lua_layout.sh` and `check_package_proxy_config_deploy.sh`
   (they now refuse it). Three more expect today's configuration:
   `internal/dnat/panel_listener_legacy_paths_test.go`,
   `internal/edgecerts/edgecerts_test.go` and
   `scripts/tests/cfm_ssl_debug_gate_test.lua`.
7. **After the reload:** the error log has `[sslcollector]` lines from every
   worker, `/__ssl_debug` has `ready=1` and the daemon's version, and `cfm edge
   check` says `served-cert` ok.

Never copy the file into `/var/lib/cfm/lua/` by hand: the next upgrade removes
it.

## Tests

- **cfm-edge:** `modules/cfm_certs` (cargo tests, fuzz), `tests/t/cfm_certs.t`
  and `cfm_certs_callback.t`, and `tests/cfm-conf.sh`, which runs CFM's
  configuration as it ships.
- **CFM:** `scripts/tests/cfm_certs_test.lua` and
  `cfm_ssl_debug_gate_test.lua`, `check_package_lua_delivery.sh` (what an
  upgrade does with the file), and `internal/sslcollector` (the snapshot and its limits).
- **Removed with the Lua:** `original/tests/`, and the `sslcache` half of
  `cfm_stats_scan_cache_test.lua` (at `f994875`).
