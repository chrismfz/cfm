# SSL Collector

The SSL Collector (`internal/sslcollector`) finds the TLS certificates and
keys on the host and hands them to the cfm-edge workers over a unix
socket, so the edge selects a certificate per SNI at handshake time with no
per-domain nginx config and no reload.

---

## Architecture

**Since phase 4c (2026-12-25), cfm-edge's own store does this, not the Lua.**
CFM's edge configuration has the line `cfm_certs_shadow
/var/lib/cfm/sslcollector/dump.json blob=on own=on;` and no Lua certificate
code: cfm-edge reads the daemon's snapshot from the disk within seconds of a
change, keeps one copy for all workers, and answers every handshake itself
("Phase 4c, step B" and "step C" below). The daemon's half of this page (discovery, the
index, the snapshot) is as ever. What the page says of the workers' Lua
(`sslcollector.lua`: the diagram, the polling, `/dumpall`, `sslcache`) is
history: the module left the package and is kept in
`edge-native/0002-certificate-store/`, with the steps to put it back. The same
goes for the phase 3 and 4a / 4b sections and their switches.

```
cfm daemon (root)
  │
  │  unix socket 0660 root:cfm, /var/run/sslcollector.sock
  │
  ▼
cfm-edge worker (cfm user)
  │
  │  init_worker_by_lua_block  ← can yield / do I/O
  │    start_background()
  │      load_from_snapshot()  ← warms the store from dump.json (if offline cache on)
  │      do_dumpall()          ← fetches ALL cert+key pairs via /dumpall
  │      poll_stats()          ← background poll loop
  │
  │  ssl_certificate_by_lua_block  ← NO yield, NO I/O
  │    M.set_cert()
  │      _store["e:" .. sni], then "w:" suffixes  ← worker-local table lookup only
  │      ssl.set_cert / ssl.set_priv_key on the pre-parsed DER
  ▼
TLS handshake completes with the domain's certificate
```

### No I/O in the handshake path

`M.set_cert()` performs no socket I/O and never yields, which is what makes
it safe for HTTP/3 (QUIC). Every pair must already be in the worker's store
before a handshake for that name; the background timers load it, the
handshake only reads it. That is why `/dumpall` returns every `cert_pem` and
`key_pem` in one payload. A name not in the store gets the static fallback
`ssl_certificate` of the server block.

### Worker-local store, not a shared dict

Pairs live in a worker-local Lua table (`_store`), parsed to DER once at
ingest. A shared dict (`ngx.shared.sslcache`, which this module uses only for
`meta:*` health keys and locks) is enumerable by any Lua code in the process
via `get_keys()`; a worker-local table is reachable only through this module.

---

## Discovery and freshness

**1. The daemon picks up the cert** (`internal/sslcollector`, configured in
`cmd/cfm/main.go`):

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

**2. The workers pull it** (`configs/lua/sslcollector.lua`):

- Each worker polls `/stats` every 10s (`POLL_SECS_MIN`). Until the first
  success it retries every 5s; after that failures back off by doubling up
  to 10 minutes (`POLL_SECS_MAX`).
- When the daemon's `Version` differs from the worker's, the worker fetches
  `/dumpall` after `worker_id × step`, where step is
  `min(2s, 20s / worker_count)` (`DUMPALL_STAGGER_SECS`,
  `DUMPALL_STAGGER_WINDOW`): decoding a large list blocks a worker's event
  loop for about a second, so the workers must not all stall at once.
- A worker makes at most one version-triggered fetch per 30s
  (`DUMPALL_MIN_GAP_SECS`) and none while one is scheduled or running or
  once it holds the newest version. AutoSSL renews in bursts and the daemon
  publishes a version per Refresh; the first change of a burst goes out on
  the stagger alone, later ones fold into one fetch per gap.
- The startup fetch and the age-forced fetch (a worker whose store is older
  than 1h, `FORCE_DUMPALL_AFTER`, retried at most every 10 minutes across
  workers) take the shared `lock:dumpall`; a version-triggered fetch does not.
- The age-forced fetch is skipped while the worker holds, whole, the version
  `/stats` still reports. The version hashes every pair's fingerprint, mtimes
  and name mapping (`stats.go`), so the same version is the same store. The
  skip needs all three of these:
  - its last ingest was a `replace` with every pair parsed;
  - `/stats` confirmed that version within 120s (`STATS_FRESH_SECS`);
  - the store is under 24h old (`FORCE_DUMPALL_SAME_VERSION_AFTER`, the safety
    net).

  After a merge (an incomplete payload, a held shrink) the hourly fetch stays:
  the same version can come complete later, and a lasting shrink is taken
  that way. Measured before the change (titan, 2026-12-16, 12:00–18:00,
  6 workers, 3 420 names): 35 `/dumpall` ingests, 25 of them age-forced,
  for 2 versions.
- A worker that has never ingested anything retries the snapshot on every poll.

A new domain is live on every worker within about 30s (2s watcher debounce +
≤10s poll + ≤20s stagger; longer for a change inside a burst, up to the 30s
gap). The 1h fallbacks bound the worst case (24h for a worker that holds
the reported version whole, which no later change can leave stale: a change
is a new version).

On a cold boot the edge usually starts before the daemon's socket is ready.
Once the socket is bound and the index holds at least one entry, the daemon
issues one `systemctl reload` of `cfm-edge` if that service started
before that moment (`reload_edge.go`, `NudgeEdgeOnFirstReady`), so the
workers re-run their init against a ready socket and snapshot. The
`CFM_SSLCOLLECTOR_RELOAD_EDGE_ON_READY=0` environment variable (daemon
environment) disables it.

---

**A pair whose key is another certificate's is refused at the scan** (since
2026-12-22, `keycheck.go`), as a certificate that does not parse is: OpenSSL
cannot serve it. It never enters the index, so another pair for the name can
win; a pair indexed before keeps its entry for `buildFailCarry` (10 min),
which covers a renewal caught between writing the certificate and the key. It
is refused here and not when the payload is written: a pair left out there
makes every payload incomplete (the edge then merges, and stops comparing and
serving natively, for the whole node). Only a proven mismatch is refused: a
key Go cannot parse (encrypted, a curve it lacks) passes as before. A pair is
checked again only when its certificate or its key file changes. The daemon's
log says `pair refused: the key … is not the key of the certificate …`, once
per change.

## How an ingest updates the worker store

Each `/dumpall` or snapshot ingest builds a new table and, when it may,
swaps it in whole, so a name the daemon dropped stops being served (an
exact entry outranks a wildcard, so a stale exact entry would otherwise keep
serving an old cert next to a new wildcard). Because a replace also strips
every name the payload lacks, a payload replaces the store only when both
hold:

- **It says `"complete": true`.** The daemon leaves out a name whose PEM it
  cannot read rather than send it empty, and (since 2026-12-18) a pair whose
  cert, key or chain file changed since the scan (mtime or size, read after
  the PEM: a renewal between the scan and the build would otherwise put the
  new PEM under the old version); only this flag tells the edge that
  something was left out. A left-out changed pair is said on the snapshot's
  `wrote …` line (`not complete: N pair(s) changed since the scan`), and
  the build asks for a rescan at once (at most every 10 s, the gap doubling
  up to 5 min while the version does not move, as for a carried pair; the
  watcher also rescans a watched path within seconds), which moves the
  version. A file replaced with its mtime and size kept (`cp -p`, `rsync
  -a`, a restore) is not seen, by this check nor by the version. A
  `/dumpall` build that lacks only such pairs is shared by the workers for
  its version (30 s), as a complete one is: during an AutoSSL run each
  worker would otherwise build its own. The snapshot and the per-version `/dumpall` build
  carry it; the last-resort streamed `/dumpall` (no room for a temp file)
  never does. Every incomplete payload is merged into the store.
- **It is not a sudden shrink.** A payload under two thirds of the last
  payload taken is merged while the shrink is younger than an hour
  (`SHRINK_HOLD_SECS`); a shrink that lasts is taken after that, at the next
  version change or forced refresh. The baseline is the last payload taken
  (a worker that has only merged so far uses its store size). The hold is
  timed on the monotonic clock when `resty.core.time` provides it
  (lua-resty-core 0.1.22+), else on the wall clock. Stores of fewer than 3
  names are not guarded.

A payload entry whose PEM is missing or does not parse keeps the worker's
current pair for that name. A held shrink logs `merged, not replaced` and
sets `meta:last_error`. Every ingest logs one line,
`ingest src=… mode=replace|merge_shrink|merge_incomplete|none`.

**A full GC after every ingest that changed the store.** Each pair is OpenSSL
memory (the parsed X509 chain and EVP_PKEY) behind a few bytes of cdata, so
LuaJIT's GC, which counts only those bytes, ran rarely, and the stores an
ingest let go of piled up: titan (3513 names, 2026-11-23) had workers at
410-530 MB PSS. In a container, 20 loads of 3000 pairs took a worker from 51
to 238 MB RSS without it, and a late collect still left 215 MB (the freed
memory is not returned to the OS once fragmented); with a collect right after
each swap it stayed at 92 MB. The collect (`collect_released`) runs in the
ingest's caller, `do_dumpall` (after the shared lock is released) or the
snapshot load, once `ingest_dumpall` has returned: inside it the raw body
(~20 MB on titan) and the decoded payload were still referenced and survived
it. It runs only when the payload stored at least one pair, in a timer, but on
the worker's own event loop: while it runs the worker serves nothing (~50 ms
for 3000 pairs in a container; 85-300 ms on titan, 2026-11-24, on a ~500 MB
heap, after an ingest that already blocks for about a second).

**What still stays: ~3 stores in glibc's heap, not 1.** On titan (collect
only, the night of 2026-11-23/24) a worker's RSS after each ingest rose in
three steps (333 → 432 → 524 MB), then crept ~4 MB/h (535 → 573 MB over 9 h),
and fell back to ~460 MB between ingests; ~290 MB of it is glibc's `[heap]`
(the OpenSSL side). A faithful container repro (this module, a fake daemon on
the socket, 3500 pairs, a 17.6 MB payload, real TLS traffic with ~250 open
connections; 2026-11-24) read `mallinfo` after each ingest: **in use ~160 MB for
a ~53 MB store**, steady from the second ingest, and 2 stores in use right after
boot, before any traffic. A second collect changed nothing, so it is not the
two-cycle finalizer delay. Nothing in this module keeps an old store; the
references are outside it (LuaJIT / lua-resty-core), and finding them means
LuaJIT internals. Accepted as is: the collect bounds it, and titan's workers
went from 410-530 to ~350 MB PSS. `malloc_trim(0)` after the collect was tried
(cfm#1771) and dropped: on titan and in the repro with traffic it returned
nothing (`trim_ms` 0 at first, then ~30-40 ms for no RSS), the memory being in
use, not free.

The collect logs its own line,
`gc src=dumpall|snapshot gc_ms= lua_kb= rss_mb=`: the wall time of the
collect, the Lua heap after it, and the worker's resident set (from `/proc/self/status`), which is where the
OpenSSL side shows.

---

## The snapshot and `/dumpall`

The daemon writes `/var/lib/cfm/sslcollector/dump.json` (mode `0640`,
`root:cfm`) after a Refresh, through a randomly named temp file
(`dump.json.tmp-*`, O_EXCL) renamed into place. Workers only read it. The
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
  its own (`held-…`), never the index's: `/dumpall` does not stream it, and
  3b does not serve natively from it against the Lua's store. Until
  2026-12-22 such a write was refused whole, renewals included, until the
  file was an hour old.

With every write it also writes, for cfm-edge's native certificate store
(cfm-edge ROADMAP.md §4, phase 3c), in this order and with the same mode:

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
before. Until cfm-edge reads it (its phase 3c steps 2 and 3), nothing
reads either file. The Lua never does.

`/dumpall` streams the snapshot when it is the current version. Otherwise
(between a Refresh's swap and its snapshot write, a write the guard
refused, a failed write) it builds the payload once per version into an
unlinked temp file next to the snapshot, serves it to every concurrent
request and reuses it for 30s when complete. With no room for a temp file it
streams the payload to the worker as it is written (never `complete`). The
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

Every endpoint requires the `X-SSLCollector-Token` header (403 without it);
the server refuses to start without a token.

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/dumpall` | GET | All cert+key pairs (exact + wildcard). Used by workers at startup, on a version change and on the age-forced refresh. |
| `/cert?host=X` | GET | Cert+key (and metadata) for one hostname. Uses the in-process PEM cache (`SSLCOLLECTOR_SOCK_PEM_TTL` / `_MAX`). |
| `/stats` | GET | Collector stats, including `Version`. Polled by every worker. |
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
  (`0640 root:cfm`) for the edge.
- It is compared in constant time (`crypto/subtle.ConstantTimeCompare`).

---

## Offline snapshot (`SSLCOLLECTOR_OFFLINE_CACHE`)

With the offline cache on (the default), a worker loads `dump.json` before
its first `/dumpall`, so the edge serves every known certificate even when
the daemon is down at edge start (upgrade, crash; `cfm.service` has
`Restart=always`).

`SSLCOLLECTOR_OFFLINE_CACHE = 0` only stops the **workers reading** the
snapshot (the daemon passes it to them in
`/var/lib/cfm/lua/cfm_sslcollector_config.lua`). Workers then serve the
fallback cert until their first successful `/dumpall`. **The daemon still
writes `dump.json`** (`Refresh` → `WriteSnapshot` does not read the knob) and
`/dumpall` is served from it, so the knob does not keep key material off the
disk.

---

## Security model

### Trust boundary

The `cfm` OS group is the trust boundary. The cfm daemon runs as root and
writes the token and the socket; the cfm-edge workers run as the `cfm`
user (`user cfm;` in the shipped conf; the CFM packages create it as a
system user with `/sbin/nologin`) and
read the token and connect to the socket. Nothing enforces that no other
account joins the group; keep it that way.

| Scenario | Can reach socket? | Incremental risk from socket |
|----------|------------------|------------------------------|
| Remote attacker | No: the socket is local-only and no API exposes it | None |
| Local root | Yes | None: root reads the cert files directly |
| Local account that joins the `cfm` group | Yes: can read the token and connect | Gains cert+key access |
| nginx worker RCE | Yes | None: the worker already holds every pair in `_store` |

### The snapshot file

`dump.json` (`0640 root:cfm`) holds the cert+key pairs of every hosted
domain. Unlike the socket it needs no token or live daemon: anything that can
read a file as the `cfm` group gets every key. As above,
`SSLCOLLECTOR_OFFLINE_CACHE = 0` does not remove it.

### Hardening options (not implemented)

Referenced from `socketapi.go` and `sslcollector.lua`:

1. **SO_PEERCRED.** Verify the connecting process's UID with
   `getsockopt(SO_PEERCRED)` (in `ServeSock` / `authOK`) instead of a
   group-readable token. Removes the "another cfm-group process reads the
   token" vector; does nothing against a compromised worker, which already
   holds the keys.
2. **Encrypted snapshot.** Encrypt `dump.json` with a key only the running
   daemon holds (e.g. generated per start under `/run`), handed to workers
   over the socket. The file alone becomes useless; but with the daemon down
   the workers cannot decrypt it, so the warm-restart benefit is lost exactly
   when it matters.

---

## Native shadow store (cfm-edge, phase 2)

cfm-edge's `ngx_cfm` carries a native copy of this store (`cfm_certs_shadow`,
cfm-edge ROADMAP §4; in every cfm-edge since 2026-12-17, off by default). In
shadow it reads the same `dump.json` with the same rules as `sslcollector.lua`
(names, wildcards, `complete`, `merge_incomplete`, `mode=none`), once per node,
into shared memory, and every worker checks what it reads. **It serves
nothing: the Lua above still chooses every certificate.** It reads only a
regular, root-owned file writable by its owner alone (the daemon's
`0640 root:cfm`), never through a symlink.

On a canary, by hand (nothing in CFM writes this file yet):

```
echo 'cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json;' > /etc/cfm-edge/cfm-certs.conf
cfm-edge -t && systemctl reload cfm-edge
```

Read, at every new version (all at warn, so a node's log shows them):

- `ngx_cfm: cfm_certs_shadow: loaded ver=… complete=… mode=… exact=… wild=… ok=… fail=… pairs=… bytes=… gen=… ms=…`
  next to the same version's `[sslcollector] ingest … reported_exact=… reported_wild=… ok=… fail=… mode=… ver=…`:
  the version and the counts must agree (one `loaded` per node, one `ingest`
  per worker); `ms=` is the load's cost in the one worker that did it;
- no `check FAILED`, no `refused`, no `[alert]`, no worker exit by signal.

Off: `rm /etc/cfm-edge/cfm-certs.conf && cfm-edge -t && systemctl reload cfm-edge`.
A cfm-edge older than 2026-12-17 refuses the directive: remove the file
before installing one.

### Phase 3a: the Lua compares, per name, in live traffic

With a cfm-edge that exports `cfm_certs_lookup_v1` (the 3a build, cfm-edge
#67) and the drop-in above, `sslcollector.lua` asks the native store on one
handshake in 64 (per worker), **after** it has chosen and set its own
certificate, and compares the two answers. It still serves only from its own
store; the comparison runs under `pcall` and only reads.

- **Same pair** means the same entry (`e:<host>` or `w:<suffix>`) and the
  same digest of the `cert_pem` string (leaf and chain, the bytes of the
  dump). The Lua takes the digest at ingest (`ngx.md5`, once per distinct
  PEM) and of the certificate the native lookup copies. Not the dump's
  `fingerprint`: that is the leaf's sha256 from the daemon's scan, read at
  another time than the PEM, and blind to a chain-only change.
- **Compared only when both should agree:** the native answer is a hit or a
  miss, its version is this worker's own (`_worker_version`), this worker's
  last ingest replaced its store with a complete payload, none of the names
  `set_cert` could reach for this SNI (its exact name, its wildcard
  suffixes) is a pair that ingest could not take (one that did not parse,
  or had no PEM: it kept its old pair, or none), and the native answer's
  `flags` is 0 (any bit skips: a merge, an incomplete dump, a refused
  pair, or a reason a later cfm-edge adds). Otherwise the handshake counts
  as `skipped`; a busy store lock, an empty store, a short buffer (the
  buffer starts at 16 KB and doubles, up to 64 KB, with one retry per
  call) or a damaged blob count as `busy` / `empty` / `short` / `bad`,
  never as a disagreement. Since 2026-12-18 a pair the Lua could not take
  skips only the names it reaches, not the whole worker.
- **The key is compared too** (since 2026-12-18), by a digest: the lookup
  copies the key (`opts` 1), its md5 is taken straight from the buffer
  with resty.core's `ngx_http_lua_ffi_md5` (no Lua string is made of the
  native copy; the payload's own `key_pem` was a Lua string already), and
  the buffer is zeroed after every call (and before it is
  replaced by a larger one). The Lua's own digest is of the `key_pem`
  string the payload already holds, taken at ingest. Without that symbol
  only the certificate is compared.
- **Cost:** a digest per distinct PEM at each ingest while the worker may
  compare (earth: ~1050 distinct PEMs, some 15 ms per ingest; also on a 3a
  cfm-edge without the drop-in, until its first sampled handshake turns the
  comparison off), and on a sampled handshake a lookup (tens of µs under the
  store's lock) and one digest.
- **Without the drop-in** the lookup answers "not configured" and the worker
  stops asking (one info line); **an older cfm-edge** has no symbol and
  nothing is asked. An error in the comparison stops that worker asking and
  is logged at error; the handshake is served as before.

Read (warn):

- `[sslcollector] native compare: compared=… agree=… disagree=… skipped=… busy=… empty=… short=… bad=… sample=1/64 callback=off ver=…`
  every 10 min per worker that compared: `disagree=0` is the expected
  reading; `busy` should stay a small share (a publish, or another worker's
  lookup, holds the lock for moments);
- `[sslcollector] native disagrees sni=… lua=<entry>/<digest> native=<entry>/<digest> key=same|differs|- ver=… gen=… (N since last line)`:
  at most one line a minute per worker, the SNI sanitised (a miss is
  reachable with any SNI). Each one is a name the two stores answer
  differently while they claim the same version: compare `cfm ssl dump
  <name>` with the native `loaded` line of that version. Until 2026-12-18
  one benign cause was known: the version hashes the scan's metadata, not
  the PEM bytes, and each payload build reads the files again, so a file
  rewritten between the scan and a build gave the same version two
  different PEMs. A build now leaves such a pair out (above), so any
  disagreement is worth reading. Under `serve=on` a handshake whose two
  pairs differ (`why=disagree`) writes this line too, sampled or not, at the
  same rate limit (since 2026-12-22).

Off: remove the drop-in (above); the Lua alone then serves and compares
nothing.

### Phase 3b: the native store serves (off until `serve=on`)

With cfm-edge's 3b build (cfm-edge #75: `cfm_certs_serve_v1`, a lookup that
copies no PEM) `set_cert` can serve the native store's objects. It does so
only when the drop-in says `serve=on` (`cfm_certs_shadow ... serve=on;`, read
once per worker on its first handshake), and then only for **the pair this
worker's own store would serve**: the same entry, the same certificate and
key digests (the operator's decision, cfm-edge ROADMAP §4). The design and
the reasons are in cfm-edge's ROADMAP §4 "3b design".

- **The order:** this worker's own lookup first. On a miss the native store
  is never asked to serve. Then, under `pcall`: the 3a terms (the worker's
  version, flags 0, a replaced store, no unclean name), one lookup without
  PEMs, the objects from a per-worker cache, and the digests compared.
  Only with both objects ready does it `clear_certs` and set them. Any
  failure after the clear (a `set_cert` / `set_priv_key` that returns nil,
  OpenSSL refusing the key) clears again and sets this worker's own pair in
  the same handshake (`set_fail`). An error, or one failed set, turns native
  serving off in that worker (an ERR line says so).
- **The cache:** one native generation and one version, held as numbers and
  strings, never as a `uint64` cdata key. It maps names to the pair's
  digests, and digests to the objects, so one object serves every name of a
  pair. The objects are parsed from the lookup's buffer
  (`ngx_http_lua_ffi_parse_pem_cert` / `_priv_key`, so no Lua string is
  made of the native key), and the buffer is zeroed after every call. The
  cache is dropped whole when the generation or the version moves: it is
  detached in the handshake, and the objects are freed in a timer (no
  collect in the handshake). Over 4096 pairs (a certificate chain and a
  key each) this worker serves its own pair (no eviction, and the name is
  remembered, so it costs one lookup without PEMs per handshake, not a
  fill, until the cache moves); a pair whose
  digests are not this worker's is never parsed nor counted, and one that
  does not parse is remembered and not parsed again for that generation;
  so is a pair past the 64 KB buffer (`short`), which then costs one
  lookup without PEMs per handshake, not a key copied into the buffer.
- **Shadow while the switch is off:** on the 3a sample the same path runs
  (the lookup without PEMs, the fill, the parse, the digests) and never sets.
  Its results are in the summary's `shadow=`. This is how the new cfm-edge
  paths run on the canaries before any node serves. The shadow keeps the
  objects it built, per worker, until the generation moves: up to one more
  parsed copy of the sampled pairs next to the worker's own store (worker
  RSS). An error in the shadow turns the shadow off in that worker, never
  the 3a comparison: the summary keeps its 3b part (`shadow=error:1`, an
  ERR line says why) and the shadow's objects are released.
- **Reading:** the 3a summary line gains
  `| 3b serve=on|off native=N lua=M why=<reason:count,...> set_fail=N
  us_native=p50/p99 us_lua=p50/p99 shadow=<result:count,...> cache=N`.
  `why` is why this worker's own pair was served while the switch was on:
  `nodigest`, `unclean`, `miss`, `busy`, `empty`, `short`, `bad`, `notconf`,
  `args` (a cfm-edge without the no-PEM lookup), `version`, `flags`,
  `disagree`, `moved` (the generation moved between the two asks),
  `refill` (a name whose memo met another pair that this worker's store
  has since taken at the same version: forgotten, filled at the next
  handshake), `short` (a pair past the 64 KB buffer), `cap`,
  `parse`, `error`; `moved` is any change between the two asks of a fill
  (generation, version, flags or entry). The µs run from the end of this
  worker's own lookup to the certificate set (the monotonic clock, through
  FFI under a name of its own, so no other declaration of `clock_gettime`
  can break it), a reservoir of 256 per path per window; `us_lua` counts
  only handshakes with no native attempt before (with the switch off: every
  one, the baseline). With the switch on, `us_lua` is therefore empty in a
  worker that tries every handshake, and a handshake the native path
  declined (any `why`) is timed in neither list: compare `us_native` with
  the same node's `us_lua` from before the switch. `serve=off(set_fail)` /
  `off(error)` names a worker that turned it off itself; from then on the
  shadow runs in that worker as with the switch off (after `off(error)` it
  will likely fail the same way: `shadow=error:1` next to it). Resumed
  handshakes do not run the callback.
- **Turning it on and off:** `cfm edge certs serve on` / `off`;
  `cfm edge certs` says off, shadow or serving (also a line of `cfm edge`).
  `serve on` is refused unless the drop-in is there (the store runs in
  shadow), `cfm-edge.service` runs, and both the installed binary and the
  running master (`/proc/<pid>/exe`) export `cfm_certs_serve_v1`, and the
  installed cfm-edge carries its own downgrade guard
  (`/usr/lib/cfm-edge/certs-serve-guard-<version>.sh`: its package removes
  `serve=` when another cfm-edge replaces it with a binary that lacks the
  symbol, and on its removal; 20261218.150211 and older do not). It edits
  only the `serve=` of the drop-in's one `cfm_certs_shadow` line (through a
  symlink, its target; the operator's comments and other parameters stay; a
  drop-in of another shape is refused, to edit by hand), runs `cfm-edge -t`,
  reloads, and watches the error log for 20 s, counting only the workers the
  reload started:
  - each new worker says `native serving on in this worker` at its first
    handshake;
  - a new worker dying on a signal puts the old file back and reloads again
    at once (serving off), and the command fails;
  - an `[emerg]` (the master refusing the new configuration: it runs the old
    one) puts the old file back, so the file says what runs;
  - a new worker turning it off itself (`native serving off`, `native set
    failed`) fails the command; that worker serves its own pairs.
  A failed test or reload puts the old file back. `serve off` removes every
  `serve=` outside a comment, whatever the line's shape (it never writes
  `serve=off`, which an older cfm-edge refuses too), tests and reloads,
  whatever the binaries. It needs the configuration to pass its test like
  any reload: when something else fails it, `serve=` is removed but the
  running workers serve natively until that is fixed and the edge reloads.
  The drop-in itself (the store on or off) stays the operator's: the command
  never creates or removes it. Do not edit `serve=` by hand.
- **Before a downgrade:** run `cfm edge certs serve off` before installing
  an older cfm-edge (one without `cfm_certs_serve_v1`) or an older CFM (one
  without this command; its Lua never serves natively anyway). Every config
  test of an older cfm-edge fails on `serve=`: with the edge still running
  that is every reload, and its package does not restart into it.
- **The guard:** `scripts/cfm-edge-certs-guard.sh` runs before every start of
  the edge (first in `cfm-edge-listen-v6.service`, before any config test)
  and from the package deploy (before the edge config is tested). When the
  installed binary lacks `cfm_certs_serve_v1` it removes every `serve=`
  outside a comment, on any line, with a WARNING line, so the store goes
  back to shadow instead of the edge failing its start. It changes nothing
  when it cannot read the binary or the drop-in. It runs only while this
  CFM's units are installed: an older CFM takes it away, hence the step
  above. `edge_health` check K (`certs-serve`) warns while the drop-in has
  `serve=` and the installed binary or the running master lacks the symbol,
  and also when no edge runs and the installed binary lacks it (the edge
  cannot start) (`docs/edge-health.md`).

### Phase 3c: the daemon's blob (step 3: `blob=on`)

The snapshot writes `dump.blob` and `dump.manifest` with `dump.json` (step 1,
above). cfm-edge's loader compares the blob with its own reading of the JSON
on every load (step 2: `blob=same|...` on its `loaded` line), and with
`blob=on` in the drop-in loads it in place of the parse (step 3): a blob the
manifest binds to the JSON just read (its size and sha256) that opens at the
manifest's version and holds a name is published as it is (`blob=used`),
merged into what is loaded for an incomplete dump. No manifest, an unbound
one, or any failed check parses the JSON as before. The Lua reads the JSON
as always; nothing here changes what it serves.

- **Turning it on and off:** `cfm edge certs blob on` / `off`; `cfm edge
  certs` shows `blob=on`. `on` is refused on the same terms as `serve on`,
  the symbol being `cfm_certs_blob_v1`: the installed cfm-edge and the
  running master must export it, and the installed cfm-edge must carry its
  downgrade guard. It adds `blob=on` to the directive line, tests and
  reloads (a refused test or reload puts the file back). The loaded blob is
  kept over the reload; the next change of `dump.json` loads from the blob.
  `off` removes `blob=` (never writes `blob=off`), tests and reloads.
- **The guards:** `scripts/cfm-edge-certs-guard.sh` and cfm-edge's package
  guard remove `blob=` when the installed binary lacks `cfm_certs_blob_v1`,
  each parameter judged on its own symbol (a binary that reads `serve=` but
  not `blob=` keeps the first). `edge_health` check K warns the same way for
  `blob=`.
- **Before a downgrade:** `cfm edge certs blob off`, as for `serve=`.

### `parse=on`: every pair parsed at load (a phase 4 prerequisite)

With `parse=on` in the drop-in (cfm-edge #96), cfm-edge's loader parses every
pair with OpenSSL at load, with the calls the Lua's `store_pair` makes
(lua-nginx-module's `parse_pem_cert`, the whole chain, and
`parse_pem_priv_key`, no password: an encrypted key does not parse). Entry
by entry as the Lua: a name keeps the dump's last entry that parsed; one with
none is refused (a warn line, `entries refused`) and keeps its current pair
(keep_old). No lookup flag is set for it: the Lua refuses the same pair per
name (unclean), so 3a and 3b go on for every other name. The `loaded` line
counts a refused entry in `fail=` as the Lua's ingest line does, and says
`kept=` and `parse_ms=`. Without it the store checks a PEM's shape only.
`parse_ms=` measures the parse check, through the cache of pairs already
parsed (a pair unchanged since the last two loads is not parsed again), but
not the same thing on each path: on the JSON path (`blob=` off or not used)
it is the build plus the check, on the blob path (`blob=used`) the check of
the blob's pairs alone (cfm-edge 20261221.150846 and later; earlier ones
said `-` there). For a canary measurement, read the `loaded` line of the
reload that turned it on (a cold cache) and of the next new version (a warm
one).

- **Turning it on and off:** `cfm edge certs parse on` / `off`; `cfm edge
  certs` shows `parse=on`. Refused on the same terms as `blob on`, the
  symbol being `cfm_certs_parse_v1`. The reload re-reads `dump.json` (the
  mode is part of a load), so its `loaded` line says `parse_ms=` at once.
- **The guards:** `scripts/cfm-edge-certs-guard.sh` and cfm-edge's package
  guard remove `parse=` when the installed binary lacks `cfm_certs_parse_v1`;
  `edge_health` check K warns the same way.
- **Confirmation:** `parse on` / `off` reads the reload's `loaded` line
  (`parse_ms=<ms>` under on, `-` off) and says `confirmed`, or `NOT
  CONFIRMED` when none came in 20 s (an unreadable `dump.json` loads
  nothing).
- **Canary first:** measure `parse_ms=` on a large node (earth) against the
  Lua's own ingest before more nodes. A reload that turns it on during a
  shrink hold merges the current pairs unparsed until the next file
  (cfm-edge ROADMAP §4); under 3b those names are the Lua's own.
- **Before a downgrade:** `cfm edge certs parse off`. To roll back both
  packages, cfm-edge goes first, or `parse off` first: CFM's start guard
  knows `parse=` only from this version on, so an older CFM next to a
  cfm-edge downgraded without its scripts would leave `parse=` in place.

### Phase 4a: `callback=on`, the native store answers first

With `callback=on` in the drop-in (cfm-edge #105, its `NATIVE-CERTS.md`),
cfm-edge answers the certificate callback itself, before this Lua runs. The
Lua's `set_cert` then sees only what the native store passes: a name it does
not hold, no SNI, a store busy or empty, a pair it cannot use, one handshake
in 64 on purpose, and everything when the store is behind the daemon or its
breaker is open. The Lua's own store stays loaded and polled, so a passed
handshake is served as before. Off by default; canary first (titan, then
virgo and earth, then the rest).

- **Turning it on and off:** `cfm edge certs native on` / `off`; `cfm edge
  certs` says `NATIVE FIRST`. `on` is refused on the same terms as `serve
  on`, the symbol being `cfm_certs_callback_v1`. It adds `callback=on`, tests
  and reloads, then watches the error log for 20 s: a new worker dying on a
  signal puts the old file back and reloads; an error line of the callback
  is reported when the 20 s end (exit 1) and left on, because the Lua answers
  those. It needs
  neither `serve=` nor `parse=`: it parses every pair at load by itself, and
  also refuses one whose key is not its certificate's.
- **What the Lua does for it** (`sslcollector.lua`, the `NATIVE:` note):
  - at every poll (10 s) that finds a worker at the daemon's version it says
    so (`cfm_certs_callback_current_v1`). A store at another version for
    30 `interval=`s (5 min at the default 10 s) passes everything to the Lua: this is how a `dump.json` the daemon
    cannot write is noticed. A report counts for 60 s, so with the daemon
    stopped the store goes on answering with what it holds, as the Lua does;
  - it compares every handshake it is passed, not one in 64 (`sample=1/1
    callback=on` on its summary line). With the breaker open it samples
    again, as it then serves all of them, and while the store is empty or at
    another version (nothing to compare) it asks once in 10 s and one in 64.
- **Counting what the Lua still did:** each worker writes, every 10 min,
  `ngx_cfm: cfm_certs_callback: since start set=… sample=… miss=… nosni=…
  busy=… empty=… bad=… pair=… set_fail=… behind=… off=… expired=…
  us=<p50>/<p99> cache=…`. `set` is what the native store answered; the rest
  went to the Lua, by reason. `sample` is about one in 64 of the total and
  `miss` as high as before the switch; any other steady count is a finding.
  The counts are cumulative: read a worker's last line, never add lines up.
- **Stop and turn it off** on: any `native disagrees` line, a worker exiting
  on a signal, `pair` / `set_fail` / `bad` / `behind` / `off` counting,
  `edge_health` check J or L not ok, or misses above the node's baseline.
- **The breaker:** two workers dying inside the callback within 10 min turn
  it off on the node (`cfm_certs_callback: OFF`), and the Lua serves
  everything. It stays open over a reload; `native off` and then `on` (or an
  edge restart, or a hot upgrade) closes it. `edge_health` check L warns
  (`native_callback=open`).
- **The guards:** `scripts/cfm-edge-certs-guard.sh` and cfm-edge's package
  guard remove `callback=` when the installed binary lacks its symbol;
  `edge_health` check K warns the same way.
- **Before a downgrade:** `cfm edge certs native off`. An older CFM's start
  guard does not know `callback=`, so `native off` comes first when both
  packages go back. With an older CFM and `callback=on` left on, the Lua does
  not report versions: only a file the store cannot take is then noticed.

### Phase 4b: `alone=on`, the Lua's store sleeps

With `callback=on alone=on` (cfm-edge's phase 4b, its `NATIVE-CERTS.md`) the
certificates are held once per node, in the native store. Each worker's Lua
store is not loaded, does not poll `/stats` and fetches nothing. Off by
default, and only after a clean day of 4a on the node.

- **Turning it on and off:** `cfm edge certs alone on` / `off`. `on` is
  refused unless the binaries export `cfm_certs_alone_v1`, native is on with
  its breaker closed, and the native store holds the daemon's version now (the
  daemon's edge-health report). It reloads, then watches the new workers for
  20 s as `native on` does; each says `[sslcollector] alone=on: this worker's
  store sleeps`. `cfm edge certs native off` removes `alone=` too.
- **Asleep:** once a second a worker asks `cfm_certs_alone_v1` (0 not alone,
  the store starts as ever; 1 sleep; 2 or more it is needed). No symbol, an
  error or an older cfm-edge: the store starts as ever.
- **Woken:** the native breaker open (2), its store empty or without one name
  (3) or damaged (4) for 3 `interval=`s (30 s at most; at once when the load
  at the edge's start failed), or no reader slot in this worker (5). The
  worker logs `store wakes (<why>)` at error, loads its store and keeps it
  until the next reload. Until it has loaded (2-3 s on earth; up to about 20 s
  for some workers when the Lua cannot read `dump.json` either and all of them
  must fetch it from the daemon), its visitors get the self-signed certificate.
- **Not woken** by a store that is only behind its file: it goes on serving
  what it holds, and new sites and renewals wait. `edge_health` check L says
  that as `critical`.
- **With the daemon stopped** the native store serves what it holds, and after
  an edge restart what `dump.json` / `dump.blob` hold: the workers load it
  before they take connections.
- **What follows the native store meanwhile:** `/__ssl_debug`'s `ready=` /
  `version=` (written every 10 s by the sleeping workers), cfm-admin's
  certificate counts (source `native`), and `lua_store=asleep` or
  `lua_store=woken:<why>` on `/__ssl_debug`.
- **Given up:** the comparison of the two stores (`native disagrees`). Check J
  (served certificates against the daemon's index) is what is left.
- **Before a downgrade:** nothing for cfm-edge alone (its guard and CFM's
  remove `alone=` by its symbol, back to 4a). Before an older CFM, `cfm edge
  certs alone off`: the native store under `alone=on` passes nothing to the
  Lua when it is behind its file or a certificate has expired, so an older
  CFM's Lua would hold the new certificates and never be asked, and its
  start guard does not know `alone=`.

### Phase 4c, step A: `own=on`, no Lua behind the native store

With `own=on` (cfm-edge's phase 4c, its `NATIVE-CERTS.md`) the certificate
callback is cfm-edge's own, on every TLS server. The Lua's
`ssl_certificate_by_lua_block` stays in the configuration and is never run;
its store sleeps and nothing wakes it. It implies `callback=on alone=on`. Off
by default, a canary first, and only after some clean days of 4b.

- **Turning it on and off:** `cfm edge certs own on` / `off`. `on` is refused
  unless the binaries export `cfm_certs_own_v1`, `alone=on` runs with its Lua
  asleep, the store holds the daemon's version, and the running
  `/__ssl_debug` can say 503 (`probe_503=1`). `own off` is 4b again; `alone
  off` and `native off` remove `own=` too.
- **A name the store does not have** (no certificate, a site that moved away,
  a fresh domain) gets the self-signed certificate, as ever. The handshake
  completes, and it is never a reason to act.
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
- **The breaker** is narrower: two workers dead on the same pair within 10
  minutes set that pair aside (`native_aside=`; its names get the self-signed
  certificate, check L is `critical`) and the rest goes on. Deaths on
  different pairs, or one more after that, open it.
- **With the daemon stopped** nothing runs the failsafe: a store that then
  cannot serve either leaves the self-signed certificate up.
- **Before a downgrade:** cfm-edge's guard and CFM's remove `own=` by its
  symbol, back to 4b. Before an older CFM, `cfm edge certs own off`: its
  `/__ssl_debug` never says 503.

### Phase 4c, step B: CFM's configuration, no Lua certificate code

`configs/cfm-edge.conf` holds the store's line itself, `blob=on own=on`, for
every node, a new one included. It has no `ssl_certificate_by_lua_block` (the
panel listeners neither), no `init_worker` bootstrap and no `sslcache` shared
dict. What `own=on` does is step A's text above.

- **No switches.** `cfm edge certs` says that it is CFM's own configuration;
  `serve`, `blob`, `parse`, `native`, `alone` and `own` refuse and change
  nothing. The node's old drop-in (`/etc/cfm-edge/cfm-certs.conf`) stays on
  the disk and is not read.
- **The way back is the previous CFM package.** Its configuration includes
  the drop-in again, so the node returns to what the drop-in says.
- **It needs a cfm-edge with `own=`** (2026-12-24, cfm-edge
  1.31.11-20261224.020610 or later). The packages say so (rpm `Conflicts`,
  deb `Breaks`: only where cfm-edge is installed). The deploy looks for the
  symbol in the installed binary first: without it the edge's configuration
  is not deployed, the live one stays as it is, and a WARNING says to upgrade
  cfm-edge and run the deploy again. `install-edge.sh` refuses likewise.
- **An older cfm-edge installed afterwards** (a forced downgrade) refuses the
  configuration: the running edge goes on, a cold start fails and the
  failsafe leaves the origin serving. Downgrade CFM first.
- **A new node** starts with an empty store: `/__ssl_debug` answers 503 until
  the daemon has written its first snapshot (seconds after its start), with
  no reload needed. Until then `cfm edge on` waits 10 s, then leaves the
  redirect off, remembers that you want it on (the daemon turns it on when
  the edge can serve, at cfm.conf's priority) and exits 1; `cfm edge panel on`
  does the same. **A node with
  no certificate at all never goes behind the edge.**
- **The daemon's reload of the edge** at its first certificates is not done:
  the store finds the file by itself.
- **The breaker**, once open, is closed by a restart of the edge (out of the
  path: `cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`); it is in
  shared memory, which a reload keeps.
- `/__ssl_debug`, `/cfm-admin/lua-stats` (`certs` in place of `sslcache`) and
  the dashboard read the store through `configs/lua/cfm_certs.lua`: its state
  and its counts, never a certificate or a key.
- `SSLCOLLECTOR_OFFLINE_CACHE` and the socket's token concern the Lua only.
  The daemon's socket stays, for `cfm ssl`.

### Phase 4c, step C: the Lua store leaves the package

`sslcollector.lua` is not shipped any more. It is kept whole, with the lines
that called it and the way back, in `edge-native/0002-certificate-store/`.
Steps B and C ship together.

- **The package refuses a node that still needs the file.** Before it installs
  anything (rpm `%pre`, deb `preinst`; the package manager erases the file
  before any later script could help), it looks at the live edge
  configuration. One that loads the Lua store passes only with `own=on` in
  `/etc/cfm-edge/cfm-certs.conf` and a running edge that says
  `native_own=on` (a stopped edge: the file is enough). Otherwise it prints
  `NOT INSTALLED`, and the installed version stays. Bring the node to `cfm edge
  certs own on` with the CFM it has, then upgrade.
- **If the deploy then leaves the old configuration live** (it says so in a
  WARNING), the certificates are not affected: with `own=on` the Lua's callback
  never runs. The edge log repeats `[sslcollector-bootstrap] require failed`,
  and `/__ssl_debug` no longer says whether the store can serve, so the
  failsafe cannot act on it. Fix what the WARNING names and run the deploy
  again. `cfm edge certs own off` (and `alone`, `native`, `serve`) refuses there:
  no Lua store is left to answer.
- **The way back** is the previous CFM package, as for step B.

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
| `SSLCOLLECTOR_OFFLINE_CACHE` | `1` | Nothing reads it since the Lua store left (2026-12-25). |
| `SSLCOLLECTOR_LUA_TOKEN_PATH` | — | Parsed but ignored: the token mirror is always `/var/lib/cfm/lua/cfm_token.lua`. |

Daemon environment variables: `CFM_SSLCOLLECTOR_FORCE_SNAPSHOT=1` (bypass the
snapshot shrink guard), `CFM_SSLCOLLECTOR_RELOAD_EDGE_ON_READY=0` (no edge
reload on first ready).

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
| `internal/sslcollector/lifecycle.go` | Socket start/stop wired to config; token and Lua config mirrors |
| `internal/sslcollector/token.go` | Lua file writers (`0640 root:cfm`) |
| `internal/sslcollector/scan.go`, `sources.go`, `watcher.go` | Refresh, scanners, fsnotify watcher |
| `internal/sslcollector/dumpall.go`, `snapshot.go` | Payload writer, `/dumpall` build, snapshot write and guard |
| `internal/sslcollector/reload_edge.go` | One edge reload on first ready |
| `configs/cfm-edge.conf` | `cfm_certs_shadow … own=on`: cfm-edge's own store |
| `configs/lua/cfm_certs.lua` | What the store says of itself (`/__ssl_debug`, cfm-admin's counts) |
| `edge-native/0002-certificate-store/` | The Lua store, out of the package since 2026-12-25, and how to put it back |
| `/var/lib/cfm/lua/cfm_token.lua` | Token mirror (`0640 root:cfm`) |
| `/var/lib/cfm/lua/cfm_sslcollector_config.lua` | Runtime flags for the workers (`offline_cache`; `0640 root:cfm`) |
| `/var/lib/cfm/sslcollector/` | The snapshot's directory (`0750 root:cfm`: only the daemon writes there, as root; set at every daemon start, `0770` until 2026-12-17) |
| `/var/lib/cfm/sslcollector/dump.json` | Snapshot (`0640 root:cfm`, contains key material) |
| `/var/lib/cfm/sslcollector/dump.blob` | The snapshot as cfm-edge's native store blob (`0640 root:cfm`, contains key material) |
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
