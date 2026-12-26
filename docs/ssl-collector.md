# SSL Collector

The SSL Collector (`internal/sslcollector`) finds the TLS certificates and
keys on the host and writes them to one file for cfm-edge, which selects a
certificate per SNI at handshake time with no per-domain nginx config and no
reload.

---

## Architecture

```
cfm daemon (root)
  │  scans, indexes, writes a snapshot at every change
  ▼
/var/lib/cfm/sslcollector/dump.json (+ dump.blob, dump.manifest), 0640 root:cfm
  │  looked at every 10 s by one worker
  ▼
cfm-edge: `cfm_certs_shadow … blob=on own=on;` in cfm-edge.conf
  │  one store per node, in shared memory; its own certificate callback
  ▼
TLS handshake (TCP, QUIC, the panel ports) with the domain's certificate:
the exact name, else the longest wildcard, else the self-signed fallback
```

No Lua is involved. Until 2026-12-25 the edge's Lua (`sslcollector.lua`) did
the edge's half, with a copy of every certificate in each worker, fetched over
a unix socket. That module, this page as it was then (polling, ingests, the
memory measurements, phases 2 to 4b of the move) and the way back are in
`edge-native/0002-certificate-store/`. The native store's design is cfm-edge's
`NATIVE-CERTS.md`.

---

## Discovery and freshness

**1. The daemon picks up the certificate** (`internal/sslcollector`, configured
in `cmd/cfm/main.go`):

| Mechanism | Cadence | Catches |
|-----------|---------|---------|
| fsnotify watcher (`watcher.go`) | 2s debounce | New domains/users and renewals under any watched tree (primary path) |
| Stat loop (`StatEvery`) | 60s | mtime/size changes to already-known cert files |
| Discovery rescan (`DiscoveryEvery`) | 1h | Full re-scan; safety net for anything the watcher missed |

On a `Create` event for a directory (`handleNewDir`) the watcher watches the
new tree and schedules a rescan before its cert/key filename filter runs:
panels create per-domain and per-user directories (`/etc/letsencrypt/live/<domain>`,
`/var/cpanel/ssl/apache_tls/<domain>`, `/home/<user>`) whose names match no
cert/key pattern.

Home trees are watched shallowly (one level): the `/home[0-9]*` mount tops,
the per-user dirs and each user's `domains/` dir, which is exactly the layout
the home scanner reads (Virtualmin `<home>/<user>/domains/<domain>/ssl.{cert,key}`).
The watcher and the scanner share one list of home mounts (`homeMounts()`,
every `/home[0-9]*`), so `/home2`, `/home3`, … are both watched and scanned.

Scanned sources (`sources.go` `discoverPairs`):

- Let's Encrypt: `/etc/letsencrypt/live`
- Mailcow: `/opt/mailcow-dockerized/data/assets/ssl`, the root pair plus its
  immediate SNI host directories; `acme/` and `backups/` are never read
- cPanel: `/var/cpanel/ssl/apache_tls`, `/var/cpanel/ssl/installed/hosts`,
  `/var/cpanel/ssl/cpanel` (service bundles)
- DirectAdmin: `/usr/local/directadmin/data/users`, `/usr/local/directadmin/data/admin`
- Virtualmin/Webmin: `/etc/ssl/virtualmin`, every `/home[0-9]*` (with the
  `ssl.ca` / `ssl.combined` chain), `/etc/webmin/miniserv.pem`
- Exim hostname certs under `/etc` (`exim.crt`/`exim.cert`/`exim.pem` + `exim.key`)

A pair whose key file is missing, empty or a dangling symlink is not indexed
(`buildEntry`). A pair that was indexed and fails to build for a moment (a
cert or key caught mid-rewrite) keeps its entry for 10 minutes
(`buildFailCarry`); while carried it is left out of the payload when its
files cannot be read, hold no PEM block, or changed since the scan that
built it (usually the case: they were being rewritten), and the payload is
then incomplete (see below), so the edge keeps the pair it held. A cert file that is gone, or a cert symlink that
dangles, drops the entry at once. A pair that stays broken leaves at the
first Refresh after the 10 minutes (a watcher event, a stat-loop change or
the hourly rescan).

**2. The edge takes the file.** One worker looks at `dump.json` every 10 s and
loads a new version in under a second; every worker then answers from it. A
new domain or a renewal is live within about 15 s of its files landing on the
disk.

---

**A pair whose key is another certificate's is refused at the scan** (since
2026-12-22, `keycheck.go`), as a certificate that does not parse is: OpenSSL
cannot serve it. It never enters the index, so another pair for the name can
win; a pair indexed before keeps its entry for `buildFailCarry` (10 min),
which covers a renewal caught between writing the certificate and the key. It
is refused here and not when the snapshot is written: a pair left out there
makes the file incomplete, and the edge then merges it instead of replacing
what it holds. Only a proven mismatch is refused: a
key Go cannot parse (encrypted, a curve it lacks) passes as before. A pair is
checked again only when its certificate or its key file changes. The daemon's
log says `pair refused: the key … is not the key of the certificate …`, once
per change.

## A complete snapshot replaces, an incomplete one is merged

The edge replaces its whole store with a new snapshot, so a name the daemon
dropped stops being served (an exact entry outranks a wildcard, so a stale
exact entry would otherwise keep serving an old certificate next to a new
wildcard). It does so only when the file says `"complete": true`. The daemon
leaves out a name whose PEM it cannot read rather than send it empty, and
(since 2026-12-18) a pair whose cert, key or chain file changed since the scan
(mtime or size, read after the PEM: a renewal between the scan and the build
would otherwise put the new PEM under the old version). Such a file is not
complete, and the edge merges it into what it holds. A left-out changed pair
is said on the snapshot's `wrote …` line (`not complete: N pair(s) changed
since the scan`), and the build asks for a rescan at once (at most every 10 s,
the gap doubling up to 5 min while the version does not move; the watcher also
rescans a watched path within seconds), which moves the version. A file
replaced with its mtime and size kept (`cp -p`, `rsync -a`, a restore) is not
seen, by this check nor by the version.

A pair the edge cannot parse keeps the name's previous pair. A large loss of
names is held back by the daemon (the shrink guard below).

---

## The snapshot and `/dumpall`

The daemon writes `/var/lib/cfm/sslcollector/dump.json` (mode `0640`,
`root:cfm`) after a Refresh, through a randomly named temp file
(`dump.json.tmp-*`, O_EXCL) renamed into place. The edge only reads it. The
write:

- is skipped when the file on disk is already this version and complete
  and the manifest below is bound to it with its blob there (its mtime is
  re-stamped instead);
- is refused for an empty index;
- never loses more than a third of the file's names at once (names lost,
  whatever the scan gained). The names the scan lost keep their previous pairs in the file, each until this daemon
  has missed it for an hour, next to everything the scan did find, so
  renewals and new sites still go through (`snapshot_hold.go`; log line
  `shrink guard`). A write comes only with a Refresh, so a removed site
  goes within about two hours. A name is not held on an expired pair, nor
  when the scan has a valid wildcard for it: the edge looks an exact name up
  first, so the old pair would hide the good one. Names lost while a hold runs join it,
  however few, each with its own hour. The clocks are the daemon's own: the
  file's age does not count (a mount lost at boot after days of downtime is
  held too), and a daemon restart starts them again (the file's version says
  a hold runs), which keeps removed
  names longer and holds nothing else back. A loss of a third or less, with
  no hold running, is written at once, and a name whose files are lost but
  that another source still covers with a worse pair is not missing, so not
  held. `CFM_SSLCOLLECTOR_FORCE_SNAPSHOT=1`
  drops the missing names at once. A file with held names has a version of
  its own (`held-…`), never the index's: `/dumpall` does not stream it. Until
  2026-12-22 such a write was refused whole, renewals included, until the
  file was an hour old.

With every write it also writes, in this order and with the same mode:

- `dump.blob`: the store's flat blob (`CFMCERT1`), byte for byte what
  cfm-edge's own encoder makes from this `dump.json` (`certblob.go`; its
  golden test runs a verbatim copy of cfm-edge's fixture,
  `internal/sslcollector/testdata/blob_parity.*`). None past the edge JSON
  reader's limits (a string over 1 MiB, over a million entries);
- `dump.manifest`: a few lines of text (`snapshot_manifest.go` holds the
  format) naming the version, `complete`, the entry counts, the blob's size
  and sha256, and the JSON's device, inode, size and sha256. It names the
  JSON's temp file before the rename, so a new `dump.json` always finds its
  manifest already there.

The edge takes the blob only when `dump.json`'s size and sha256 are the
manifest's (and the blob's its own): a manifest an older daemon left
behind names another JSON and is ignored, and the edge reads the JSON as
before.

`/dumpall` (CFM's own socket, below) streams the snapshot when it is the current version. Otherwise
(between a Refresh's swap and its snapshot write, a write the guard
refused, a failed write) it builds the payload once per version into an
unlinked temp file next to the snapshot, serves it to every concurrent
request and reuses it for 30s when complete. With no room for a temp file it
streams the payload as it is written (never `complete`). The
payload is written entry by entry and is never whole in the daemon's memory;
its header carries `version`, `generated_at`, `exact_n`, `wild_n` and
`complete` ahead of the entries.

Each entry's `key_pem` holds only the PRIVATE KEY block(s) of its key file
(`privateKeyBlocksOnly`), `/cert` too. Panels write key files as bundles
(cPanel's combined key+leaf+chain, DirectAdmin `.combined`, Virtualmin
`ssl.combined`), and the chain is already in `cert_pem` (with any key
scrubbed from a chain file, `stripPrivateKeyBlocks`): sent whole, every chain
went twice (on virgo, 2026-11-23, 4181 of 4193 key files were bundles, and
`dump.json` shrank from 56 to ~32 MB). A key file with no key block is sent
as it is.

---

## Socket endpoints

cfm-edge does not use the socket; `cfm ssl` and curl do. Every endpoint requires the `X-SSLCollector-Token` header (403 without it);
the server refuses to start without a token.

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/dumpall` | GET | All cert+key pairs (exact + wildcard). |
| `/cert?host=X` | GET | Cert+key (and metadata) for one hostname. Uses the in-process PEM cache (`SSLCOLLECTOR_SOCK_PEM_TTL` / `_MAX`). |
| `/stats` | GET | Collector stats, including `Version`. |
| `/refresh` | POST | Runs a Refresh now (204). |
| `/dump?host=X` | GET | The index entry for a host (paths, source, names, expiry; no PEM). |

### Authentication

- The token is kept in `/var/lib/cfm/secrets/sslcollector_sock_token` (dir
  `0700`, file `0600`, root), created once per host by `internal/hostsecrets`:
  copied from `SSLCOLLECTOR_SOCK_TOKEN` in `cfm.conf` when that holds a
  strong token, else generated. After that `cfm.conf` is not consulted, and
  the daemon never writes it. To rotate: set the `cfm.conf` line to
  `placeholder`, delete the file, restart.
- It is mirrored atomically to `/var/lib/cfm/lua/cfm_token.lua`
  (`0640 root:cfm`), where `cfm ssl`, `cfm status` and `cfm health` read it
  (a name from the Lua store's days: no edge code reads it).
- It is compared in constant time (`crypto/subtle.ConstantTimeCompare`).

---

## Security model

### Trust boundary

The `cfm` OS group is the trust boundary. The cfm daemon runs as root and
writes the snapshot, the token and the socket; the cfm-edge workers run as the
`cfm` user (`user cfm;` in the shipped conf; the CFM packages create it as a
system user with `/sbin/nologin`) and read the snapshot. Nothing enforces that
no other account joins the group; keep it that way.

| Scenario | Can reach the keys? | Incremental risk from the socket and the snapshot |
|----------|------------------|------------------------------|
| Remote attacker | No: both are local-only and no API exposes them | None |
| Local root | Yes | None: root reads the cert files directly |
| Local account that joins the `cfm` group | Yes: can read the snapshot and the token | Gains cert+key access |
| nginx worker RCE | Yes | None: the worker already has every pair in shared memory |

### The snapshot file

`dump.json` and `dump.blob` (`0640 root:cfm`) hold the cert+key pairs of every
hosted domain. Unlike the socket they need no token or live daemon: anything
that can read a file as the `cfm` group gets every key.

### Hardening options (not implemented)

Referenced from `socketapi.go`:

1. **SO_PEERCRED.** Verify the connecting process's UID with
   `getsockopt(SO_PEERCRED)` (in `ServeSock` / `authOK`) instead of a
   group-readable token. Removes the "another cfm-group process reads the
   token" vector; does nothing against a compromised worker, which already
   holds the keys.
2. **Encrypted snapshot.** Encrypt `dump.json` with a key only the running
   daemon holds (e.g. generated per start under `/run`) and hands to the
   edge. The file alone becomes useless; but with the daemon down an edge that
   starts cannot decrypt it, and has no certificate at all.

---

## The edge's own store (phase 4c)

`configs/cfm-edge.conf` holds the line, for every node, a new one included:

```
cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json blob=on own=on;
```

`own=on`: the certificate callback is cfm-edge's own, on every TLS server.
`blob=on`: it loads the daemon's ready-made `dump.blob` when the manifest binds
it to the JSON just read, and parses the JSON otherwise. Either way every pair
is parsed with OpenSSL at load. No other store stands behind it, and nothing
switches it: `cfm edge certs` only says whether it is on and whether the
installed and the running cfm-edge can read the line.

- **A name the store does not have** (no certificate, a site that moved away,
  a fresh domain) gets the self-signed certificate. The handshake completes,
  and it is never a reason to act.
- **The store cannot serve the node** (`native_own=`): it is `empty` or
  `damaged` for 5 s, or its `breaker` is open. `/__ssl_debug` then answers
  **503** with the same body, and the DNAT failsafe (every 2 s, 3 in a row)
  takes the edge out of the path, web and panel ports: the origin serves,
  **without WAF and challenge**, until 5 good answers. A node with no
  certificate at all is `empty` too. A store behind its file, a worker
  without a reader slot and an error in asking stay 200.
- **A wrong certificate**: the daemon's guard
  (`internal/apiserver/served_cert_guard.go`) asks the edge every minute, on
  loopback, for up to 10 random names of its index whose certificate is good
  (not self-signed, not expired). Every one wrong, over at least 3
  certificates (and more than are set aside), three times running: the health
  probe fails, so the failsafe acts as above (alert `CERTS/WRONG_ALL`). One
  right takes it back; a daemon restart does not
  (`/var/lib/cfm/served_certs_wrong`). Some wrong, or all of one or two
  certificates: an alert only (`CERTS/WRONG`), so a node with fewer than 3
  certificates is never taken out for it. It counts only when the edge holds
  the index's version and both are 2 minutes old.
  `CFM_DNAT_FAILSAFE_CERTS=0` in the daemon's environment keeps the alerts and
  turns the action off.
- **The breaker**: two workers dead on the same pair within 10 minutes set
  that pair aside (`native_aside=`; its names get the self-signed certificate,
  check L is `critical`) and the rest goes on. Deaths on different pairs, or
  one more after that, open it. Once open it is closed by a restart of the edge
  (out of the path: `cfm edge off`, `systemctl restart cfm-edge`, `cfm edge
  on`); it is in shared memory, which a reload keeps.
- **With the daemon stopped** the store goes on with what it holds, and after
  an edge restart with what the snapshot holds. Nothing runs the failsafe: a
  store that then cannot serve leaves the self-signed certificate up.
- **Behind the daemon:** the store goes on serving what it holds, and new
  sites and renewals wait. `edge_health` check L says so after 10 minutes.
- `/__ssl_debug`, `/cfm-admin/lua-stats` (`certs`) and the dashboard read the
  store through `configs/lua/cfm_certs.lua`: its state and its counts, never a
  certificate or a key.

### Phase 4c, step B: CFM's configuration, no Lua certificate code

- **It needs a cfm-edge with `own=`** (2026-12-24, cfm-edge
  1.31.11-20261224.020610 or later). The packages say so (rpm `Conflicts`,
  deb `Breaks`: only where cfm-edge is installed). The deploy looks for the
  symbol in the installed binary first: without it the edge's configuration
  is not deployed, the live one stays as it is, and a WARNING says to upgrade
  cfm-edge and run the deploy again. `install-edge.sh` refuses likewise.
- **An older cfm-edge installed afterwards** (a forced downgrade) refuses the
  configuration: the running edge goes on, a cold start fails and the
  failsafe leaves the origin serving. Downgrade CFM first. `edge_health`
  check K warns.
- **A new node** starts with an empty store: `/__ssl_debug` answers 503 until
  the daemon has written its first snapshot (seconds after its start), with
  no reload needed. Until then `cfm edge on` waits 10 s, then leaves the
  redirect off, remembers that you want it on (the daemon turns it on when
  the edge can serve, at cfm.conf's priority) and exits 1; `cfm edge panel on`
  does the same. **A node with
  no certificate at all never goes behind the edge.**
- **The way back is the CFM package 2026.12.25-1.195219**, the last with the
  Lua store: every later one has this store only, so the package before the
  installed one is not enough. Its configuration includes the node's old
  drop-in (`/etc/cfm-edge/cfm-certs.conf`, which stays on the disk and is not
  read now). That says `own=on` on the nodes that had it, so the native store
  goes on answering until `cfm edge certs own off` there. Steps:
  `edge-native/0002-certificate-store/README.md`.

### Phase 4c, step C: the Lua store leaves the package

`sslcollector.lua` is not shipped any more, and since the change after it
neither are the switches (`cfm edge certs serve|blob|parse|native|alone|own`),
their start guard and the workers' settings file. All of it is in
`edge-native/0002-certificate-store/`.

- **The package refuses a node that still needs the file** (an upgrade from a
  CFM older than 2026-12-25). Before it installs anything (rpm `%pre`, deb
  `preinst`; the package manager erases the file before any later script could
  help), it looks at the live edge configuration. One that loads the Lua store
  passes only with `own=on` in `/etc/cfm-edge/cfm-certs.conf` and a running
  edge that says `native_own=on` (a stopped edge: the file is enough).
  Otherwise it prints `NOT INSTALLED`, and the installed version stays. Bring
  the node to `cfm edge certs own on` with the CFM it has, then upgrade.
- **If the deploy then leaves the old configuration live** (it says so in a
  WARNING), the certificates are not affected: with `own=on` the Lua's callback
  never runs. The edge log repeats `[sslcollector-bootstrap] require failed`,
  and `/__ssl_debug` no longer says whether the store can serve, so the
  failsafe cannot act on it. Fix what the WARNING names and run the deploy
  again. Until then check K warns and check L says `unknown`.

### What the daemon sends of a certificate file

The snapshot is one file for the whole node, and cfm-edge refuses it whole past
1 MiB in one string or 256 MiB in all. So:

- **A file of a normal size goes out as it is.** Whatever OpenSSL reads in it, the
  edge gets, as always.
- **Of more than 64 KB, only the PEM blocks go out** (`onlyBlocks`): the
  certificates, or the private key. A valid certificate is served whatever else
  its file holds. The fleet's largest is 7 KB (2026-12-25).
- **A pair is left out** when its certificates (or its key) are over 1 MiB even
  so, or one of its files is over 4 MB.
- **When the whole list would pass what the edge takes**, the costliest pairs are
  left out until it fits, and their names go to the next pair that has them. It
  counts what is sent: each certificate once for every name (up to 200 MiB) and
  once in all (up to 80 MiB). The largest node, 7575 names, is at 59 MB.

A pair left out is logged once a day (`certificate files too big to serve`). Its
names get another pair that covers them, or the self-signed certificate; every
other site goes on.

## Configuration reference (`cfm.conf`)

| Key | Default | Description |
|-----|---------|-------------|
| `SSLCOLLECTOR_SOCK_ENABLE` | off when absent; the shipped `cfm.conf` sets `1` | Run the unix socket server (`cfm ssl`). cfm-edge's own store reads the snapshot, which the daemon writes either way. |
| `SSLCOLLECTOR_SOCK_PATH` | `/var/run/sslcollector.sock` | Fixed. The daemon and the `cfm ssl` CLI ignore any other value and log a warning; `cfm config test` lists it under "ignored values". (`cfm ssl --sock` still points one CLI run elsewhere.) |
| `SSLCOLLECTOR_SOCK_TOKEN` | `placeholder` | Read only to create `/var/lib/cfm/secrets/sslcollector_sock_token` when that file is missing. Keep the line with `placeholder`. |
| `SSLCOLLECTOR_SOCK_PEM_TTL` | `10m` | `/cert` PEM cache TTL per entry. |
| `SSLCOLLECTOR_SOCK_PEM_MAX` | `50000` | `/cert` PEM cache size; when full the whole cache is cleared. |
| `SSLCOLLECTOR_OFFLINE_CACHE` | — | Accepted and ignored: it was the Lua store's (until 2026-12-25). |
| `SSLCOLLECTOR_LUA_TOKEN_PATH` | — | Parsed but ignored: the token mirror is always `/var/lib/cfm/lua/cfm_token.lua`. |

Daemon environment variables: `CFM_SSLCOLLECTOR_FORCE_SNAPSHOT=1` (bypass the
snapshot shrink guard), `CFM_DNAT_FAILSAFE_CERTS=0` (above).

## Diagnostics

```bash
cfm ssl stats [--json]          # pairs, exact hosts, wildcards, sources
cfm ssl dump <host> [--json]    # what the disk scan and the daemon index hold for a host
cfm ssl refresh                 # ask the daemon to Refresh (POST /refresh)
```

Each first asks the daemon to Refresh (skip with `--no-daemon-refresh`) and
runs its own scan in the CLI process. That scan only reads the cert files:
it never writes `dump.json`, which is the daemon's. On the edge, `curl -s
http://127.0.0.1:9080/__ssl_debug` shows cfm-edge's store (`native=`,
`native_version=`, `native_own=`) and the `cfm_certs` lines in its error log
say what it loaded or refused.

## Related files

| Path | Purpose |
|------|---------|
| `internal/sslcollector/socketapi.go` | Unix socket HTTP server, endpoint handlers |
| `internal/sslcollector/lifecycle.go` | Socket start/stop wired to config; the token's mirror |
| `internal/sslcollector/token.go` | Writers of the token's mirror and ClamAV's Lua settings (`0640 root:cfm`) |
| `internal/sslcollector/scan.go`, `sources.go`, `watcher.go` | Refresh, scanners, fsnotify watcher |
| `internal/sslcollector/dumpall.go`, `snapshot.go` | Payload writer, `/dumpall` build, snapshot write and guard |
| `configs/cfm-edge.conf` | `cfm_certs_shadow … own=on`: cfm-edge's own store |
| `configs/lua/cfm_certs.lua` | What the store says of itself (`/__ssl_debug`, cfm-admin's counts) |
| `edge-native/0002-certificate-store/` | The Lua store, out of the package since 2026-12-25, and how to put it back |
| `/var/lib/cfm/lua/cfm_token.lua` | Token mirror for CFM's own tools (`0640 root:cfm`) |
| `/var/lib/cfm/lua/cfm_sslcollector_config.lua` | A leftover of the Lua store's days on an upgraded node: written and read by nothing |
| `/var/lib/cfm/sslcollector/` | The snapshot's directory (`0750 root:cfm`: only the daemon writes there, as root; set at every daemon start, `0770` until 2026-12-17) |
| `/var/lib/cfm/sslcollector/dump.json` | Snapshot (`0640 root:cfm`, contains key material) |
| `/var/lib/cfm/sslcollector/dump.blob` | The snapshot as cfm-edge's store loads it (`0640 root:cfm`, contains key material) |
| `/var/lib/cfm/sslcollector/dump.manifest` | Which `dump.blob` goes with which `dump.json` (`0640 root:cfm`) |

---

## Panel listeners

The HTTPS panel listeners in `configs/cfm-panel-listeners.conf.in` (12083,
12087, 12096 and the DirectAdmin 12222; rendered into
`/etc/cfm-edge/cfm-panel-listeners.conf` by the package's proxy-config
deploy) each carry:

- the static fallback cert `ssl_certificate /var/lib/cfm/certs/selfsigned/fullchain.pem;`
  + `ssl_certificate_key /var/lib/cfm/certs/selfsigned/privkey.pem;`
- `ssl_protocols TLSv1.2 TLSv1.3`, as on the main HTTPS listener.

The certificate per SNI is cfm-edge's own store's (`own=on` covers every TLS
server); a name it does not have gets the self-signed fallback.
`scripts/tests/check_angie_panel_ssl_hooks.sh` fails if a `listen … ssl`
panel server block lacks either fallback directive, has a Lua certificate
hook, or `cfm-edge.conf` lost the store's line (`check_shared_lua_layout.sh`
runs it).
