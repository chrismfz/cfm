# edge_health — edge → origin hop correctness check

`edge_health` is a **read-only** node MCP tool over
`GET /api/v1/system/edge-health` (admin-only). It answers one question the raw
tails (`edge_access_tail`, `edge_error_tail`) and generic `config_drift` cannot
in one call: **is the in-path edge → origin hop correct right now, on this
engine, with this config?** It reads the edge logs, the published bridge
config, the engine version, the origin's configuration and the nft ruleset
together, and correlates them. On the node, `cfm edge check` prints the same
report: every check with its severity, and the next step for a non-ok one.
`--json` prints the report as it came, `--window N` sets the access lines to
scan. It exits 0 only when the overall verdict and every finding are ok, so a
warn exits 1: a resolved 421 storm still in the log tail stays warn until it
scrolls out, which a cron alert should allow for. `whats_wrong` surfaces its findings (below).

It exists because of the 2026-08 `421 Misdirected Request` incident
(`docs/proxy-performance.md`): the symptom sat in the edge access log for a
week while the root cause was the engine version (nginx ≥ 1.29.7 turned native
upstream keepalive ON by default, SNI-blind), and nothing correlated the two.

Read-only: it reads files, the nft ruleset, `systemctl show` and the edge
unit's journal, runs the edge binary's `-v` for the version, and makes TLS
handshakes with the edge on 127.0.0.1 (check J: the handshake only, no
request). It never runs `-t`, reloads, blocks or changes config.

Code: `internal/apiserver/edge_health_endpoint.go` (checks A–G),
`internal/apiserver/edge_health_webshield.go` (check H),
`internal/apiserver/edge_health_reload.go` (check I),
`internal/apiserver/edge_health_certs.go` (check J),
`internal/apiserver/edge_health_certs_serve.go` (check K),
`internal/apiserver/edge_health_certs_native.go` (check L),
`internal/apiserver/edge_health_waf_native.go` and `internal/edgewaf` (check M),
`internal/mcpserver/edge_health.go` (the tool),
`internal/mcpserver/whats_wrong_edge_health.go` (the `whats_wrong` mapping).

## Input

- `window` — trailing edge access-log lines to scan (default 50 000, max
  500 000). It bounds checks B and E; the error log scan (check C) is a fixed
  20 000 lines.

## Severities

Each finding carries a `severity`: `ok | warn | critical | unknown`. `overall`
is the maximum (`critical` > `warn` > `unknown` > `ok`). `unknown` means a log,
the version or the ruleset could not be read, and is never silently turned into
`ok`. Where a check needs a timestamp to age its evidence and a line carries
none it can parse, the line counts as fresh (fail-safe toward flagging).

## Checks

| Letter | `check` id | Reads |
|---|---|---|
| A | `engine-version-trap` | engine + version, B's live warm 421s |
| B | `origin-421-fingerprint` | edge access log |
| E | `origin-premature-close` | edge access log (same pass as B) |
| F | `cdn-cached-challenge` | the challenge server's in-memory counts |
| G | `origin-real-ip` | the origin's configuration |
| H | `web-dnat-order` | nft ruleset + WebShield access log |
| I | `edge-reload-stale` | the edge's processes, `/var/lib/cfm/lua`, the edge unit's journal |
| J | `served-cert` | the daemon's certificate index, the edge's `/__ssl_debug`, TLS handshakes with the edge |
| K | `certs-serve` | `/etc/cfm-edge/nginx.conf`, the installed `cfm-edge` and the running master's binary (`/proc/<pid>/exe`) |
| L | `certs-native-fresh` | the daemon's certificate index, its `dump.json` header, the edge's `/__ssl_debug` (`native=`) |
| M | `waf-native-rules` | `/etc/cfm-edge/cfm-waf.conf`, the rules file it names, the edge's `/__ssl_debug?waf_set=…&waf_ids=…` |
| N | `native-geo` | `/etc/cfm-edge/cfm-geo.conf`, the edge's `/cfm-admin/native-stats`, the daemon's ASN counts, `/var/lib/cfm/edge-geo.bin` |
| P | `native-fp` | the edge's `/cfm-admin/native-stats` |
| Q | `native-clearance` | the edge's `/cfm-admin/native-stats` |
| R | `native-tables` | the edge's `/cfm-admin/native-stats`, `/var/lib/cfm/edge-tables.bin`, `/run/cfm/edge-tables.bin` |
| S | `native-cache` | the edge's `/cfm-admin/native-stats`, `/var/lib/cfm/site-cache.policy`, `/run/cfm/site-cache.policy` |
| T | `native-log` | the edge's `/cfm-admin/native-stats` |
| U | `native-waf-excludes` | the daemon's list of WAF excludes, `/var/lib/cfm/waf-excludes.policy`, `/run/cfm/waf-excludes.policy`, the edge's `/cfm-admin/native-stats` |
| V | `native-uploads` | `/var/lib/cfm/nginx/uploads.conf`, the edge's `/cfm-admin/native-stats` |
| W | `native-flow` | the edge's `/cfm-admin/native-stats` |
| X | `native-ask` | the edge's `/cfm-admin/native-stats` |
| Y | `native-http3` | `/var/lib/cfm/http3.policy`, `/run/cfm/http3.policy`, the edge's `/cfm-admin/native-stats` |
| Z | `native-post` | the edge's `/cfm-admin/native-stats` |
| AB | `edge-lua` | the edge's `/__ssl_debug`, its error log |
| AA | `panel-front-door` | the daemon's own question to the panel ports, `/var/log/cfm-edge/access-panel.log` |
| AC | `native-panel` | the edge's `/cfm-admin/native-stats` |
| AD | `waf-settings` | `[waf]` of `detectors.conf`, `/var/lib/cfm/edge-node.policy`, the edge's `/cfm-admin/native-stats` |

### A. Engine + version trap (`engine-version-trap`)

nginx ≥ 1.29.7 (cfm-edge's nginx.org version, the first three components)
turns native upstream keepalive ON by default and SNI-blind.

- Engine not detected ⇒ `unknown`. An edge with an unreadable version
  ⇒ `unknown` (the trap cannot be ruled out).
- Trap + live warm-reuse 421s (check B) ⇒ `critical`.
- Trap, no live warm 421s ⇒ `ok` (informative). This check does NOT
  verify the `keepalive 0` / `proxy_ssl_session_reuse off` invariant (the CI
  gate `check_origin_ka_config.sh` checks the reference config); warning here
  would fire on every healthy node.
- Not the trap engine/version ⇒ `ok`.

### B. Origin 421 / warm-reuse fingerprint (`origin-421-fingerprint`)

Counts the real `status=421` field (read only outside quoted values, see E),
and the **warm-reuse** shape: the line names `cfm_origin_https` and carries the
single value `uct="0.000"` (a retry list such as `uct="0.000, 0.052"` is a
fresh connect and does not match). Evidence: `status_421_total`,
`warm_reuse_421`, `recent_warm_421`, `fresh_window_sec`,
`newest_warm_421_age_sec`, `top_hosts`, `scanned_lines`, `log_file`.

Recency: an edge reload empties the upstream pool, so only warm 421s inside a
5-minute window (`msec=` epoch on each line) are live.

- Live warm-reuse 421s (or warm 421s none of which carries a parseable
  `msec`) ⇒ `critical`.
- Warm-reuse 421s, all older than 5 min ⇒ `warn` (a stopped storm; it decays
  to `ok` as the lines leave the window).
- `status=421` without the warm shape ⇒ `warn` (likely a misconfigured origin
  vhost, not pooling).
- None ⇒ `ok`. Access log unreadable ⇒ `unknown` (and E is skipped).

### E. Origin premature-close / gateway 5xx (`origin-premature-close`)

A gateway status (502/503/504) where **every** upstream attempt logged no
response header (`uht="-"`, or `"-, -"` where nginx tried again) and
`uaddr=` names a real peer: the edge chose an origin and never got a header
back (a dropped connection, or a connect/TLS failure). An application 500
always carries a header, and a response the edge produced itself (a block, a
303 to the challenge) names no peer, so neither counts.

A peer that is CFM's own daemon is not the origin either, and is left out of
the count and the rate. While the daemon restarts (a deploy), the challenge
locations get a refused or reset connection from it, in the very shape of an
origin drop: on 2026-12-17 a deploy on qualityweb read `warn`, "12 of 50000
… across 3 vhosts — an origin-wide fault", all of them `/__cfm_verify` and
`/__cfm_challenge` from `127.0.0.1:9098`. A line is CFM's own when either:

- `up=` is `cfm_own` (the challenge page and the verify), `cfm_challenge` or
  `cfm_challenge_resume`;
- `uaddr=` is the challenge server `127.0.0.1:9098` or the admin API
  `127.0.0.1:6060` (both literal in `configs/cfm-edge.conf`; the admin
  locations keep the server's `up=` label), or a unix socket under
  `/run/cfm/` or `/var/run/cfm/` (the bridge, `cfm_nginx.sock`).

The bridge's own `connect() to unix:/var/run/cfm/cfm_nginx.sock failed` lines
in the error log come from the Lua cosockets (the decision RPC),
which never set `$upstream_addr`: they do not reach this check at all; the
socket test only guards a future `proxy_pass` to it. Both fields are read from
the line with its quoted values blanked, so a client-written `up=` or
`uaddr=` in `cf=` or `ua=` cannot hide a real origin drop. `uht="…"` is found
the same way, by its key outside every quoted value (a `cf=` ending in
` uht=` once made the reader take cf's closing quote for uht's). These lines go to
the evidence (`cfm_own_no_response_header`, and `cfm_own_recent` inside the
freshness window) and to an `ok` summary; they never set the severity. A
daemon restart shows in `service_status` and the cfm journal.

The status is read only from the line with its quoted values blanked:
client-controlled fields such as `cf=` sit before `status=` and nginx does not
escape spaces in them, but escapes `"` as `\x22`, so nothing can be injected
outside the quotes.

Thresholds (`edge_health_endpoint.go`): at least 10 events AND a rate of
0.02 % of the scanned lines for `warn`, 0.2 % for `critical`; live means a drop
inside the last 15 min.

- ≥ 10 events, ≥ 0.2 %, live ⇒ `critical`;
- ≥ 10 events, ≥ 0.02 %, live ⇒ `warn`;
- ≥ 10 events, ≥ 0.02 %, none in 15 min ⇒ `warn` ("appears to have stopped");
- otherwise ⇒ `ok` (below the floor, or none).

The summary names the vhost spread (many vhosts: the origin; one: that app).
`next`: `edge_error_tail grep="upstream prematurely closed"`, then
`dmesg_tail grep=segfault` and `service_status` for the origin daemon.

### F. A CDN caching CFM's challenge (`cdn-cached-challenge`)

The challenge server serves its page only at `/__cfm_challenge`, marks every
response `no-store` for CDNs too (`CDN-Cache-Control`,
`Cloudflare-CDN-Cache-Control`), and sends a **cleared** visitor bounced back
to it for the same target, once per target per breaker window and for web
scope only, to `next` again with a fresh `cfm_nc` parameter (the edge strips it
before the origin on a plain path). It counts those bounces per host and per
distinct client (an IPv4 address, an IPv6 /64) over 24 h, in memory
(`internal/webdetector/challenge_cdn_cache.go`; empty after a daemon restart).
Each bounce writes a `cdn_cached_challenge … relayed=0|1|-` line to
the challenges log (`cfm.challenges.json.log`).

The edge's `/__cfm_challenge` location sends `X-CFM-Relayed:
$xfp_trusted_peer` (`1`: the peer is in `trusted_proxies.conf`; `0`: the peer
is the client). A bounce is filed as:

- relayed (`1`, or no header from an older edge conf), page target ⇒ `hosts`;
  3+ distinct clients on a host ⇒ `warn` ("likely a CDN"). The fix is that
  vhost's CDN rule (respect the origin's `Cache-Control`), then a purge;
- direct (`0`), page target ⇒ `evidence.direct_hosts` (a browser re-opening
  the address, or a CDN the edge does not trust as a proxy), never a warning;
- relayed, download target (`.pdf`, `.zip`, office documents, media …, by the
  path's extension) ⇒ `evidence.download_hosts` (a re-tapped download, or a
  CDN rule caching only file extensions), never a warning;
- direct, download target ⇒ not counted.

The lists use the same 3-client floor and are named in the summary. The
evidence key `ips` is the distinct-client count. The floor is on clients, not
bounces, because the host is the client's own `Host` header: one client must
not be able to make a tenant look like a CDN casualty.

With no challenge server serving (`CHALLENGE_HTTP_LISTEN` unset, or its
listener down) and no host over the floor ⇒ `ok` with `measured: false` (no
challenge page to cache). Hosts already counted still `warn`.

Honest limits:

- a CDN that overrides `no-store` ignores the CDN headers too;
- one that drops the query string from its cache key defeats the `cfm_nc`
  retry;
- one that also caches `/__cfm_challenge?next=X` defeats all of it, and no
  bounce reaches the origin, so F stays silent;
- a cached redirect still challenges every visitor of that URL until the
  entry expires;
- it is a heuristic: a cleared bounce with no CDN (several tabs on one target,
  a bridge-token rotation window, which can hit many IPs at once) counts too,
  hence "likely".

### G. The origin sees the visitor, not 127.0.0.1 (`origin-real-ip`)

The edge proxies to the origin from 127.0.0.1; an origin that does not trust
the loopback with a header the edge sets logs 127.0.0.1 for every visitor and
hands PHP `REMOTE_ADDR=127.0.0.1`. Reads the origin's configuration with the
same probe as `cfm health` and `cfm edge realip` (`internal/originrealip`):

- `ok` when the origin trusts the edge, or when no edge engine runs;
- `unknown` when an edge runs and no origin stack is found;
- `warn` otherwise. `next` is `cfm edge realip fix`, or, where CFM writes nothing
  (LiteSpeed, NGM, some nginx cases), the manual step the finding names.

Per panel and stack: [`origin-real-ip.md`](origin-real-ip.md).

### H. Web traffic reaches the edge, not a DNAT ahead of it (`web-dnat-order`)

A connection is NAT'd once, by the first nat chain that rewrites it. Imunify360
DNATs its sets to WebShield at priority -100, and on a cPanel node its
`remote_proxy_static` set holds Cloudflare's ranges; CFM's web redirect
defaults to -99 (`cfm dnat`), so with that default every Cloudflare visitor
skips the edge (earth, 2026-11-17: ~29 % of its web requests). See
`docs/imunify360-gap-analysis.md` ("WebShield").

The check reads the ruleset (`netfilterdiag.WebDNATAhead`: non-CFM `dnat` /
`redirect` rules in prerouting for tcp/80 or tcp/443 at a priority no later
than `inet cfm_redirect`'s; an equal priority counts) and counts
`/var/log/imunify360-webshield/access.log` over the last 15 min (at most the
last 8 MB; `webshield_count_complete: false` means the count is a floor).
Packet counters are not used: they are cumulative and would keep warning after
the fix.

- ruleset unreadable ⇒ `unknown`;
- no `cfm_redirect` chain (web DNAT off) ⇒ `ok`;
- CFM's redirect runs first ⇒ `ok`;
- a rule ahead owned by anything other than Imunify (Docker publishing :443, a
  hand rule), alone or with Imunify's ⇒ `warn` on the order alone;
- Imunify's rule ahead: WebShield served 100+ requests in the window ⇒ `warn`;
  fewer ⇒ `ok` (Imunify-first is then a working choice); no WebShield log ⇒
  `unknown`.

For another owner's rule, `next` says to move that DNAT after CFM's redirect
or set `NFT_DNAT_PRIORITY` below its priority. For Imunify's:
`NFT_DNAT_PRIORITY = <ahead priority − 1>` in
`/etc/cfm/cfm.conf` (-101 for Imunify's -100) and
`cfm edge on --priority <same>` (one transaction). nft refuses a nat chain at
-200 or below, so a chain ahead at -199 or lower has to move instead. With CFM
first, a client on Imunify's graylist is dropped by Imunify's own filter on the
edge's ports, not given a WebShield captcha.

### I. A reload that did not take (`edge-reload-stale`)

A CFM upgrade installs its Lua modules under `/var/lib/cfm/lua`, then reloads
the edge; the new workers load the new Lua. When that reload fails, the
upgrade still succeeds and the old workers keep running the old Lua (WAF
rules, challenge, bans). rigel, 2026-12-08: after an unclean power loss
securetmp mounted a new `/tmp` over the one cfm-edge's `PrivateTmp=` had
bound, so every `systemctl reload cfm-edge` failed in namespace setup
(`Failed to set up mount namespacing: /run/systemd/unit-root/var/tmp`,
`status=226/NAMESPACE`). The 16:00 upgrade's reload failed twice, and the
workers ran the old Lua until a hand `kill -HUP` at 23:51. Only a restart of
the unit recreates its private dirs.

Two signals, either one warns:

- **stale workers**: the edge's oldest live worker (a child of the unit's
  `MainPID`, from `/proc`, skipping the old workers a successful reload leaves
  finishing their connections, whose title says "is shutting down") started
  before the newest change of a packaged Lua module, more than 15 min ago.
  Not the newest worker: a worker that crashed is respawned from the master's
  old cycle with a fresh start time. A change is the file's ctime, the
  install on this node; the mtime is never read, because rpm and dpkg set it
  from the package, i.e. the build host's clock, and a build host ahead of
  the node would put the Lua after a reload that took. The packaged
  modules are `configs/lua/*.lua` (`edgePackagedLuaModules`, pinned to that
  directory by a test); the files the daemon writes there at run time (tokens,
  `cfm_bridge_config.lua`, the self IPs) are not counted, because the edge
  rereads those itself. The 15 min cover an upgrade, which installs the
  files and reloads seconds later.
- **a failed reload**: the newest reload job systemd recorded for the unit
  since its main process started failed, with no successful one after it
  (`journalctl _PID=1 UNIT=<unit>`, the manager's own lines, so the edge's
  stderr cannot push the job out of the 5 000-line read: `JOB_TYPE=reload` /
  `JOB_RESULT`, or the "Reloaded …" / "Reload failed …" text where those
  fields are missing). This still warns after a hand HUP or `-s reload` has
  refreshed the workers: until a `systemctl reload` succeeds, the next
  upgrade's reload may fail the same way.

Severities:

- no active edge engine ⇒ `ok` (`measured: false`);
- either signal ⇒ `warn`, with the evidence (`oldest_worker_started`,
  `lua_newest_change`, `lua_newest_file`, `reloads_failed`,
  `last_reload_failed_message` with the manager line that preceded it, e.g.
  the `status=226/NAMESPACE`);
- the workers, the Lua dir or the journal cannot be read, and no signal fired
  ⇒ `unknown` (never `ok`). That includes an edge the unit does not track
  (`MainPID=0`: started by hand, a wrong `PIDFile`): `cfm edge check` then
  exits 1 until the edge runs under its unit;
- the Lua is newer than the workers but by less than 15 min ⇒ `ok` (an
  upgrade's reload under way).

`next` starts with the engine's config test (`cfm-edge -t`):
a config that fails it is the usual reason a reload fails, and a
restart would then fail too and leave the edge down, so fix the config and
reload. Only when the test passes was the failure in the unit's own setup
(`status=226/NAMESPACE`), which no reload gets past: restart it, never
reload: `cfm edge off` (80/443 straight to the origin), `systemctl restart
<unit>`, `cfm edge on` (with the panel ports through the edge, `cfm edge
panel off` / `on` around it too). `journalctl -u <unit>` says why the reload
failed. The package's own reload prints a loud
warning naming this check when it fails (the rpm `%post` and the deb
postinst), and never HUPs the master instead: that would hide a unit that
cannot reload.

Not changed here: the cfm-edge unit itself (`chrismfz/cfm-edge`).
`After=securetmp.service`, or `TemporaryFileSystem=` in place of
`PrivateTmp=`, would keep securetmp from breaking it; both go through that
repo's canary recipe.

### J. The edge serves the daemon's certificates (`served-cert`)

The edge picks a certificate per SNI from its own copy of the daemon's
index: cfm-edge's own store. Without this check a store left on an old
version, a pair it kept, or no certificate at all (nginx's default) goes
unseen until a visitor meets it.

The check asks the edge itself. For each sampled name it makes a TLS
handshake with the edge's HTTPS listener on 127.0.0.1 (the DNAT target,
`HTTPS_PORT`, 9043) with that SNI, takes the leaf, and compares its sha256
with the fingerprint the daemon's index holds for the name (the same lookup
as the edge's: the exact name, then the longest wildcard suffix). Only the
handshake: no request is sent, so nothing reaches the access log, the WAF or
the counters. The sample, at most 50 handshakes, 4 at a time, 3 s each, 8 s
in all (the whole report is one `whats_wrong` section with a 25 s budget):

- the names whose certificate changed in the last 7 days (a renewal is where
  a stale copy shows first), newest first, at most 20;
- random exact names up to 40 in all;
- up to 10 random wildcard zones, through the name
  `cfm-edge-health-probe.<zone>`.

Never a name the edge cannot be asked about by SNI: an IP address (a
certificate's CN; a TLS client sends no SNI for one, and the edge then serves
its fallback certificate), or anything but a plain ASCII host name. A probe
the 8 s budget (or the caller) cut off is not a failed handshake: it is
counted in `not_probed` and left out.

It compares only a settled version: the index's version must be the one the
edge reports (`/__ssl_debug` on 127.0.0.1:9080, the DNAT health probe's URL)
and at least 2 min old, and an index that changes while it is read or probed
is not compared. The store is one per node, so its
version is every worker's.
A `held-` one (the shrink guard's file, which keeps every name of the index)
counts as the index's when `dump.json` has it (`edge_version_held`).

Severities:

- no active edge engine ⇒ `ok` (`measured: false`);
- a name served a certificate that does not cover it, has expired or is not
  valid yet, or whose handshake the edge refused with a TLS alert, while the
  index holds a valid, not self-signed one ⇒ `critical` (visitors get a
  certificate error, or cannot connect at all);
- a name served a valid certificate for it that is not the index's (an older
  copy the edge kept), or a handshake that failed
  after the connect without an alert (a timeout, a chain Go cannot parse) ⇒
  `warn`;
- the edge still reports another version 10 min after the index changed ⇒
  `warn`: its store has not taken the daemon's file, so renewals and new
  sites since then are likely not served (check L says more). The names are still probed then
  (that is when an expired copy is served), so a `critical` above wins and
  names the hosts (`edge_behind: true` in the evidence);
- a newer version than 2 min, the edge reporting another version for less
  than 10 min, an index that moved while read or probed, an empty index, or
  no name that can be asked by SNI ⇒ `ok` (`measured: false`);
- no index in this process (or none built yet), `/__ssl_debug` unreadable,
  the edge reporting no version or not ready (just started, its store not
  loaded yet: it serves nginx's fallback until it is), no TCP connection
  to the edge for any name, none finished within the budget, or the caller
  cancelled ⇒ `unknown`. Every handshake failing AFTER
  the connect is not `unknown`: the edge is there and serves nobody.

A served certificate counts as `critical` only against an index entry that
is valid now (not before its `NotBefore`, not after its `NotAfter`, not
self-signed). A refused handshake is one the edge answered
with a TLS alert: Go's client reports it as a `*net.OpError` with
`Op: "remote error"` (`tls.AlertError` is QUIC's only), which is what
an edge without any certificate produces. Go's TLS client parses the whole
chain, more strictly than OpenSSL: a malformed intermediate in a site's chain would show as a failed
handshake (`warn`) where browsers connect.

Evidence: `index_version`, `index_version_since`, `edge_ready`,
`edge_version`, `probed`, `not_probed`, `recent_changes_probed`, `matched`,
and up to 20 each of `wrong`,
`different`, `handshake_refused` and `handshake_failed` (a failed one with
its `error` and `failure`: `dial`, `refused` or `failed`; name, both fingerprints' first 16 hex,
both `not_after`, the served subject, whether it covers the name). What answers on 127.0.0.1:9080 is not trusted: no redirect is followed, a
`version` that is not a short plain token reads `-`, a served subject that
does not look like a host name reads `(other)`, and `cfm edge check` drops
control characters from what it prints. `next`
points at `cfm ssl dump <name>` (the daemon's pair) and `edge_error_tail`
`cfm_certs_shadow` (what the edge's store loaded or refused).

### K. The edge's certificate store is on, and its line can be read (`certs-serve`)

CFM's own edge configuration switches cfm-edge's certificate store on
(`cfm_certs_shadow … blob=on own=on;`, `docs/ssl-collector.md`), and no other
store stands behind it. The check reads the live `/etc/cfm-edge/nginx.conf`,
and the two binaries that load it:
- no such line, or one without `own=on`: `warn`. The live configuration is
  older than CFM's (the package deploy refused to replace it and said why); the
  node's old drop-in may still answer, and check J asks the edge. `next` names
  the deploy;
- the installed binary does not export a parameter's symbol
  (`cfm_certs_blob_v1`, `cfm_certs_own_v1`: an older cfm-edge installed over a
  newer one): `warn`. Every config test fails, so every reload (the unit's
  `ExecReload` tests with the installed binary), the next start and the package
  deploy. With no edge active this one still warns: it is what keeps cfm-edge
  from starting;
- the running master does not (the package installed a new binary, the edge
  still runs the old one): `warn`. `systemctl reload` passes, the master logs
  `[emerg]` and keeps its old configuration;
- a configuration or a binary that cannot be read, or a directive written over
  several lines: `unknown`;
- no cfm-edge active: `ok`, not measured.

`next` for a binary says to upgrade cfm-edge or to restart the edge into the
installed one, out of the path.

Evidence: `config`, `store` (the line), `installed_binary`, `installed_lacks`
(or `installed_error`), `master_pid`, `master_exe`, `master_lacks` (or
`master_exe_error` / `master_error`).

### L. The edge's store holds the daemon's version and can serve (`certs-native-fresh`)

The store loads `dump.json` on its own, every 10 s, and answers every
handshake; what it does not hold nobody serves.

The edge's `/__ssl_debug` reports it (`cfm_certs.lua`: one lookup with no PEM):
`native=ok`, `native_version=`, `native_gen=`, or `native=none` (no lookup in
this cfm-edge), `notconf` (the running workers have no store), `empty`, `busy`,
`bad` (its current blob failed its checks), `error`; and `native_own=` with
`native_aside=`. What it says of itself comes first:
- `native_own=breaker` (workers died in the certificate callback within 10
  minutes, on more than one pair), `empty` or `damaged`: `critical`. The
  endpoint then answers 503, which the check reads, and the DNAT failsafe
  takes the edge out of the path;
- `native_aside=` above 0 (a pair two workers died on, set aside): `critical`;
- `native=ok` without `native_own=`: `warn`, the running configuration is not
  CFM's current one;
- `notconf`, `bad`, `empty` and `busy` (a worker without a reader slot): `warn`;
- no `native=` at all, `none`, or an error in asking: `unknown`.

Then three versions are compared: the index, the `dump.json` header, and the
store's.
- the store holds the index's version: `ok`;
- `dump.json` holds the index's version and the store another one,
  `edgeHealthCertBehind` (10 min) after the index changed: `critical` (its
  loads fail or are refused: `edge_error_tail` with `cfm_certs_shadow`). New
  sites and renewals are not served until it takes the file. Within those 10
  min, `ok` and not compared;
- `dump.json` has a `held-` version: the last scan lost many names, and the
  daemon keeps their previous pairs in the file for an hour or two
  (`docs/ssl-collector.md`). `warn` (a lost mount, or a bulk removal), with
  `snapshot_held` in the evidence; `critical`, with `native_behind`, when the
  store does not hold that version 10 min after the file was written;
- `dump.json` holds any other version than the index: the daemon has not
  written it (a write on its way, or failed), so the store cannot hold it:
  `ok`, not compared, and a `warn` once it has lasted 10 min; an unreadable
  `dump.json` is `unknown`;
- no cfm-edge active: `ok`, not measured.

Evidence: `behind_after_sec`, `index_version`, `index_version_since`,
`native`, `native_version`, `native_generation`, `native_own`, `native_aside`,
`snapshot_version`, `snapshot_complete`, `snapshot_readable`, and
`native_behind` when the store is behind.

### M. The workers run the native WAF rules (`waf-native-rules`)

`cfm edge waf on` refuses when the native WAF engine leaves out a rule it
should run. A CFM upgrade brings a new `cfm-waf.rules` through the deploy's
reload, not through `waf on`, so this check asks again.

CFM reads the rules file itself (`internal/edgewaf`) and asks one running
worker (`/__ssl_debug?waf_set=<the file's sha256, first 12 hex>&waf_ids=<its
ids>`, loopback only, answered by `cfm_waf.lua` `native_state`): `waf=ok`,
`waf_engine=<n>`, `waf_loaded=<ids>`. Every rule whose `engine_min` is at most
`waf_engine` must be there. One that is not does not run at all: no WAF rule has anything
behind the engine (since 2026-12-29), and neither has its verdict (since 2026-12-30, `edge-native/0021-waf-verdict`): a WAF that is not there at all
is `critical`.
- all of them loaded: `ok`; the rules for a newer cfm-edge are named
  (evidence `needs_newer_engine`), they are no fault;
- all of them loaded, and the engine had no answer for a reason of ours: `warn`. The edge counts
  that by the hour (`waf_silent=`, evidence `no_answer`; this hour and the last), and writes one
  `[cfm_waf] kind=waf_no_answer what= why=` line a minute and kind:
  - `verdict`: requests that passed uninspected (`critical` from 20 on; a few come with a restart, and are named in the `ok`). `why=older`: a
    cfm-edge from before engine 21 is still running, whatever is installed; `why=rc=-1`: the worker has no rules;
  - `judge`: the engine's judge fell over on a request, which had the strongest action of what hit it (rule 614, `WAF_UNREAD:JUDGE`). A bug:
    `panicked` in the edge's error log names it;
  - `rules`: rules it did not report: the body facts are off (`cfm edge body on`; without them the
    rules on uploaded files and form fields do not run: `docs/edge-body-facts.md` "In the WAF"), or a rule
    failed three times and the worker gave it up (`panicked` in the edge's error log). Counted
    from engine 18 on: an older one cannot tell these from what the request brought about;
  - `request`, `body` (from 20 on; a few come with a reload, and are named in the `ok`): a call,
    or a body, without an answer; `request` also a login or an XML-RPC call that could not be
    counted (`why=count=<501|502|512>`).

  With the last three the request passes without the rule. The counts
  outlive a reload, so the warning stays for up to two hours after its cause is gone. What the
  request itself brings about, and a rule's first two faults, are rule 614's hits, not this. An
  edge whose Lua does not count yet: `no_answer: not reported`;
- one missing: `warn` (the load line's `not_loaded=` says why);
- none loaded: `ok` with `measured: false` within 15 min of the file's install
  (`edgeHealthReloadGrace`). Then `warn` where the workers still decide by another version of the
  file (`waf_other=<how many>`: a reload pending or failed), and `critical` where they have none (the engine refused it);
- an empty file, no rule in it for this engine, or a running cfm-edge without the engine: `critical`;
- the file missing or unreadable as rules: `warn` (the workers still hold what they loaded);
- no `cfm_waf_rules` in the drop-in: `critical` (`measured: false`), the engine is
  off, and no WAF rule runs;
- the drop-in or the edge unreadable, a drop-in that only includes another
  file, or an edge config or Lua that does not
  report the rules yet: `unknown`.

### N. The edge's country and ASN table (`native-geo`)

`cfm edge geo on`, which the package deploy does by itself where nothing was
decided (`cfm edge geo default`), makes cfm-edge load the daemon's table (cfm-edge
`NATIVE-GEO.md`), and `$cfm_geo_cc` and `$cfm_asn` decide. The daemon's lookup
runs only where the table has no answer, and to compare the ASN. The step back
is `cfm edge geo native off`: shadow, nothing at the edge decides from the
table. The edge has no lookup of its own behind it (until 2026-12 its Lua had:
`edge-native/0003-country-lookup`). While the table has no
answer, a WAF exclude by country or ASN then does not match, and a country deny
is the daemon's alone: it fails open while the daemon is down, where the edge's last
list would have covered it, and for cleared clients it is asked at most 200
times a second per node (`IP_RPC_BUDGET`), so a large burst is refused by degrees.
On a node with `[webdetector] ENRICH = 0` the daemon looks up no country: keep
the table on there.

The ASN is compared, IPv4 and IPv6 apart: the edge sends it with each decision
request (`asn=`, `asnb=`) and the daemon counts it against its own read, in
memory, zero after a daemon restart. The country comes from the same table and
is not compared live; `cfm edge geo check` compares every range of both with
the databases.

| Count | Meaning |
|---|---|
| `agree`, of them `agree_none` | the same answer; both said "no record" |
| `differ` | another answer from databases of the same build |
| `other_version` | the two databases are of different builds, or it is not known (a table swapped in during the request) |
| `not_reported` | the directive is on and the table said nothing for this client |
| `lua_failed` | the daemon's own lookup failed, so there was nothing to compare with (the name is from the Lua's days) |

- no `cfm_geo_table` in the drop-in: `ok` (`measured: false`), the operator
  turned it off; no drop-in at all, with a cfm-edge that can read the table:
  `warn`, nobody decided and the deploy's default did not run or failed;
- the table was not made from the databases on disk (15 min after they came), or
  they are missing: `warn`, with the last build's error when it failed. The edge
  then answers from the old table while the daemon's own lookups use the new
  database;
- the daemon's table file unreadable or damaged: `warn`, the running edge has its
  copy and the next restart would have none;
- at least 20 ASNs in a row, over more than 15 min, that could not be compared (another
  database, or none in the daemon): `warn`;
- the table loaded, no difference: `ok`, with the counts (`measured: false`
  until an ASN was compared);
- where the table decides, the finding says so, with how many countries came
  from it (each time the variable was read) and how many were left to the daemon. The
  first moments after an edge restart are such times: a new table is empty until
  it is read. `warn` when the last was within 15 min, they are at least 20 and
  more than 1 in 100;
- the drop-in and the running Lua disagree on who decides (no reload since, or
  a Lua older than the drop-in): `warn`; so is an edge that still reads the
  table after `cfm edge geo off`;
- any difference: `warn`. One line per 30 s names the address:
  `kind=native_asn` in `cfm.log`.
  One kind is by design: the table has one answer per IPv6 /64, and a database
  that divides a /64 differs for its smaller parts (none in MaxMind's files,
  some in IPLocate's; `cfm edge geo check` counts them apart);
- a running cfm-edge without the function, a part that is off or failed,
  nothing loaded, a refused file, a table that is not the daemon's 15 min
  after it was written, a database missing or over 14 days old: `warn`;
- the drop-in or the edge unreadable, an edge config that predates
  `/cfm-admin/native-stats`, or a running cfm-edge older than the config (the page is
  cfm-edge's own since 2027-01-02): `unknown`, here and in every check that reads it.

### O. The edge's own match of the client denies

In check R since 2026-12-29: cfm-edge matches an armed country / ASN / ip deny from the daemon's
file. `[webdetector] EDGE_CLIENT_DENY = enforce` (default): a match at the edge is the 403, for a
cleared client (Step 2b) and for the rest (Step 3), logged `cfm_block_policy` as the daemon's is.
With no match, or in doubt, the daemon is asked. `log` and `off` leave it to the daemon.

**The panel ports** (`:2083`, `:2087`, `:2096`; `cfm_panel.lua`) do the same where they ask the
daemon for a decision, the login pages, under `PANEL_DECISION_MODE = enforce`; in `logonly` the
daemon's verdict is only recorded, and the edge refuses nobody. The API / SSO / transfer paths and a
page of an open panel session are not asked about, here or there. The edge leaves `IGNORE_IPS` /
`IGNORE_NETS` out from its own copy of the list, as on the web.

The country and the ASN are known at the edge only where `cfm edge geo native on`; elsewhere a
client that only a deny by country or ASN covers is the daemon's (`unsure`).

### P. The edge's own TLS fingerprints (`native-fp`)

cfm-edge computes `ja4`, `ja4n` and `qtp` from each ClientHello and the `tls_fp`
tuple from the handshake (`$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp`, `$cfm_tls_tuple`;
cfm-edge `NATIVE-FP.md`), and is their only source (the Lua before it:
`edge-native/0004-client-hello-fingerprints` and `0005-tls-tuple`). The first three
reach logs and counts; nothing decides from them, but for
`CHALLENGE_V2_ASK_UA_STACK` (off by default). **The tuple decides**: its hash is
the key of the fingerprint policies (a `deny` included), the group challenge, the
solver-farm detector and the Continue ask by networks; the group ask has it in its
key. cfm-edge (its `cfm_log`) counts the TLS connections with a `ja4` and
without, by their first request; and how often the tuple was read and was
there, or not.

| Count | Meaning |
|---|---|
| `seen`, `none` | the web listeners: with a `ja4`, and without (a hello past 8 KB, a broken one) |
| `panel`, `panel_none` | the same on the panel ports |
| `q_seen`, `q_none` | the same for `qtp`, over HTTP/3 only |
| `*_run` | how many had none since the last one seen |
| `syn` (the daemon's count, since its start) | TLS connections with the client's SYN (`$cfm_syn`) and without, by their first request: `seen`, `none`, and `none_run`, how many in a row had none |
| `tuple` | readings of the `tls_fp` on a TLS connection, by cfm-edge or its Lua: `seen`, `none`, `none_at` the last time there was none, `panel_seen` and `panel_none` on the panel ports. `tuple_measured` is false until one was counted: with `FP_POLICY = 0` only a WAF hit needs one |

`warn`:
- one reading without a `tls_fp` in the last 24 h;
- a cfm-edge that builds none (older than 1.31.11-20261227.040654), with them turned
  off, or where `cfm_fp` did not start: no policy on a fingerprint acts there;
- from 50 connections without a `ja4`, when they are more than 1 in 20 of their
  kind or the run is at 50;
- by the same rule, connections without the client's SYN (a cfm-edge older than
  1.31.11-20261227.231205, or a SYN flood): `os_lie` and the group challenge's SYN
  reading do not see them.

`unknown` when nothing counts them (the config has no `cfm_log`: check T; workers older than CFM's Lua),
or when nobody read a tuple in 1000 connections and `FP_POLICY` is on, though the
daemon was asked 1000 questions (check X), each of which has one.
The counts start again with the edge. `measured: false` before a connection. To
turn them all off: a file
`/etc/cfm-edge/cfm-fp.conf` with `cfm_fp off;`, `cfm-edge -t`, `systemctl reload
cfm-edge`: nothing is reported then, and what the tuple decides
stops (the group ask goes on, on a wider key: one without the fingerprint). Remove it to turn
them on.

### Q. The clearance cookie (`native-clearance`)

cfm-edge checks `cfm_clearance` and makes the new one on each accepted request (its
`NATIVE-CLEARANCE.md`; `cfm_clearance.lua` asks it). Nothing else at the edge can. The counts start
again with the edge; a request without the cookie is not counted.

| Count | Meaning |
|---|---|
| `available` | this cfm-edge has the check |
| `ok` | cookies taken |
| `expired`, `ip_mismatch`, `host_mismatch`, `scope_mismatch` | refused: past its time, another address (a phone that changed network), another host, another panel port |
| `bad_sig` | refused: not signed by this node, or not written as CFM writes one |
| `made` | new ones made |
| `not_made`, `not_made_at` | asked for and not made, and the last time: the visitor keeps the old one, until its end |
| `panel_ok`, `panel_made` | how many of `ok` and `made` were for a panel port |

`warn`:
- `available: false`: the running cfm-edge is older than 1.31.11-20261227.231205. The packages
  refuse the pair, but they see the installed one: after an upgrade of both it is so until cfm-edge's
  restart, which comes at the end (`/etc/cfm-edge/no-upgrade-restart` leaves it to you). On the
  sites whoever solves the challenge meets it again, the panel ports let everybody pass it.
  Upgrade cfm-edge, or restart it;
- a new cookie not made in the last 24 h;
- `guard: false`: nothing keeps a site from setting or deleting these cookies (`cfm_clear_guard`, in the
  edge's config). A cookie-consent plugin that clears unknown cookies then makes each of its
  visitors meet the challenge on every page. What the guard takes out is in the edge's error log
  (`cfm_clear_guard: a site's Set-Cookie`).

`unknown` while the edge runs a Lua from before 2026-12-28 (a reload that has not
happened yet: check I), or when cfm-edge gives no status of its own.

### R. The edge tables (`native-tables`)

cfm-edge answers from a file the daemon writes (`cfm edge tables`; cfm-edge `NATIVE-TABLES.md`):
edge bans, client denies, vhost lockdowns, clearances taken back, fingerprint policies and user-agent
rules, and since 2026-12-29 the clients CFM leaves alone and the trusted proxies (the last two next to the Lua). **Nothing is behind the first six**: without the file none of them acts at the edge (nft goes on
dropping its own bans; what a CDN carries passes).

| Count, by list, since the edge's start | Meaning |
|---|---|
| `yes` | requests an entry applied to |
| `none` | cfm-edge had no such list (once a second per worker): a mode that is off, or a deny or policy list the daemon has not confirmed for 10 minutes |
| `unsure` | a deny asks for a country or an ASN that is not known at the edge: the daemon was asked |

`critical`: this cfm-edge cannot read the file (too old), the edge's config does not have
`cfm_tables`, or nothing is loaded. None of the lists acts. Or the clients left alone (this server's own addresses, `IGNORE_IPS`,
`IGNORE_NETS`) are not in the file, or not known to this cfm-edge: they are checked like a visitor.

`warn`:
- the daemon's file is not usable, or older than 150 s (it is written every minute), or cfm-edge does
  not have it 10 s after it was written (`trouble` says why): an unban does not reach the edge;
- the daemon cannot write `/var/lib/cfm/edge-tables.bin` (a full disk) and writes
  `/run/cfm/edge-tables.bin`, in memory, which cfm-edge reads too: the lists are current;
- cfm-edge was asked about a list it did not have in the last hour (`none_at`), and the list is neither
  off nor still to come from cfm-web;
- cfm-edge did not count a request of a rule that throttles in the last hour (`throttle` `none`), and let it pass;
- the edge's config does not have `cfm_flow` (a config that was not deployed): a banned client behind a trusted proxy
  still gets a site's static files, and none is cached;
- the daemon's file does not have the trusted proxies (`trusted_proxies.conf` could not be read): WAF rule 337 stays silent.

A daemon that stopped leaves the last file: bans, lockdowns, clearances taken back and user-agent rules
stay until each one's end, denies and fingerprint policies for 10 minutes.

`unknown` while the edge runs a Lua from before 2026-12-29 (a reload that has not happened yet:
check I).

### S. The Site Cache's rules (`native-cache`)

The rules of the Site Cache (which request may be served from a stored copy, which answer may be
stored) are cfm-edge's alone since 2026-12-29 (its `NATIVE-CACHE.md`), by the policies the daemon writes to
`/var/lib/cfm/site-cache.policy`.

`warn`, each meaning that nothing is cached unless it says otherwise:
- this cfm-edge has no such rules, or the edge's config no `cfm_cache_policy`;
- it has no policies loaded;
- it does not have the daemon's file 10 s after it was written: a purge or a changed policy did not reach it, and it goes
  on with the last;
- it said nothing of requests in the last hour (`none`; a few at a reload are no fault).

`answers` is what follows for an answer of a site with the page cache on: may it be stored, which cookies leave it, for how long is it
good, does the old copy go, and the `X-CFM-Cache` header (cfm-edge's `NATIVE-FLOW.md`, step 6). `cfm_cache.lua` does it, and cfm-edge holds what it
would have done against it (`same`, `differ`); for a host that is `on` in `/etc/cfm-edge/cfm-answers.conf` cfm-edge does it (`storable`,
`kept_out`, `copies`, `trials`, `looks`; `cookies_out`, the lines it took out). No package writes that file; its lines are as
`cfm-middle.conf`'s (`example.com on;`, `"~." on;` for every host, `off` for the Lua alone), and a reload applies it. `warn`, if in the last hour:
- `differ`: cfm-edge would have done something else. `grep answer_differ /var/log/cfm-edge/error.log` names what (`store`, `cookies`,
  `keep`, …). Nobody got anything by it; turn no host on;
- `failed`: a fault of cfm-edge's. The visitor had the answer, and it was not stored;
- `none`: it had no policies for over 1,000 of them. They were not stored.

Never `critical`: the sites are served as without a cache.

### T. The line of a request (`native-log`)

cfm-edge sends the daemon a line of each request (`cfm_log` in `/etc/cfm-edge/nginx.conf`, to `/run/cfm/ingest.sock`; its
`NATIVE-LOG.md`), which the web detector lives on. While the daemon restarts it keeps them, up to 2 minutes, and 4 MB a worker.

`lines`: what all workers did since the edge's start: `sent`; `dropped` (they waited over 2 minutes or were too many, or cfm-edge
was stopped while they waited); `failed` (could not be made: a bug); `away_at`, the last time the daemon was not there.

- `critical`: this cfm-edge has no `cfm_log`, the config does not have it, cfm-edge does not reach the socket now, or the daemon takes
  none of what is sent. No flood, scan or
  login attack in the traffic is seen meanwhile. `ls -l /run/cfm/ingest.sock` (root:cfm 0660), `systemctl status cfm`.
  Not said in the daemon's first 30 s: it takes no line until cfm-web's policies are there, 10 s at most, so that a client that a policy
  holds is not counted as a visitor.
- `warn`: lines were lost in the last day. `grep cfm_log /var/log/cfm-edge/error.log` says when the daemon was away and when it came back.

### U. What is excluded from the WAF (`native-waf-excludes`)

cfm-edge decides what is excluded for a request, by a file that the daemon writes within a second of a change and every minute
(cfm-edge `NATIVE-WAF-EXCLUDES.md`). Where it has none, every rule runs on every site: a site whose WAF was switched off is protected, and may be refused.

- `critical`: the daemon cannot read its own list (`webdetector_waf_excludes.json`: damaged, empty). cfm-edge goes on with the last one, nothing is written over
  the file, and no new exclude is taken. Repair the file (a copy, or `[]` for none) and restart the daemon.
- `critical`: cfm-edge has no list (the edge's config has no `cfm_waf_excludes`, the file is not there, an older cfm-edge), refuses the file, has not read it for
  3 minutes or is behind a change for more than 10 seconds; or the daemon has not written it for 3 minutes. Then an exclude that was taken back goes on.
- `warn`: the last change could not be saved (a full disk; tried again every 10 seconds, lost if the daemon ends first); entries that do not count (the daemon left
  them out, `file.left_out`, its log names them, or this cfm-edge cannot read them); requests of the last hour for which cfm-edge did not say what is excluded
  (`kind=waf_excludes_unknown` in the edge's error log, one line per 5 minutes).
- `ok` with counts since the edge's start: requests with something excluded, and with nothing (`seen`: `all`, `critical`, `rules`, `neither`).
- After an upgrade, until the edge is reloaded, its older Lua still decides by the list it asks the bridge for; the lines about cfm-edge say so, and are `warn` then.

### V. The uploads for ClamAV (`native-uploads`)

cfm-edge hands them to the daemon ([clamav.md](clamav.md), "How an upload gets to the daemon"), and what it cannot hand over is not scanned.

- `warn`: the daemon's policy is not there or over 3 minutes old (no upload is scanned: `[edge-uploads]` in the daemon's log, a full disk?); or, in
  the last day, `failed` uploads could not be handed over (the edge's error log says why: too much waited, a full disk), or `unknown` forms came while
  there was no policy (the daemon was stopped for over 3 minutes).
- `unknown`: a cfm-edge that does not count them.

### W. The first steps of a request (`native-flow`)

The bypass list, edge bans, the node's own addresses and `IGNORE_NETS`, `/.well-known/`, user-agent rules and a fingerprint's policy: `cfm.lua`'s steps 0 to 0c,
which move into cfm-edge (its `NATIVE-FLOW.md`, step 2). By host, `$cfm_front` in `cfm-edge.conf` says who takes them: `compare` (the default: `cfm.lua`,
with cfm-edge's answer next to it), `on` (cfm-edge; `/etc/cfm-edge/cfm-flow.conf`, a line `example.com on;`, then a reload) or `off`.

- `warn`: cfm-edge's answer was another one than `cfm.lua`'s (`differ`; `flow_differ edge=… lua=…` in the edge's error log says which), or it failed on a
  request, which `cfm.lua` then had whole (`front_failed`); or, in the last hour, it was asked about a list or a counter it did not have, and let the request go on (`none`).
- `ok` with counts: what cfm-edge did (`passed`, `bans`, `ua`, `fp`, `went_on`), what was compared (`same`), what it leaves to `cfm.lua` (`left`: a URL with
  `cfm_nc`, a crawler of a site with the page cache).
- The rest of the way (cfm-edge's step 5.3) is compared for every host whose first steps are cfm-edge's: `middle_same`, and `middle_differ` / `middle_fact` / `middle_short`, where
  cfm-edge would have sent the request elsewhere, found out something else itself, or would have asked something that `cfm.lua` never did. `warn` for any other end or question in the last hour, and for another fact above one in a thousand;
  `middle_differ` in the edge's error log has what was known and both ends.
- Where a host has `on` in `/etc/cfm-edge/cfm-middle.conf` (step 5.4), a GET or HEAD is cfm-edge's to its end: `get_site` (`get_page` of them by the Site Cache's pages), `get_challenge`, `get_refused`. `left_…` says why others were
  `cfm.lua`'s. `warn`: one failed and passed in the last hour (`get_failed`), or more than 100 were left because cfm-edge lacks something, the last within ten minutes (`left_switches`: `/var/lib/cfm/edge-node.policy`;
  `left_lists`, `left_token`, `left_waf_settings`, `left_excludes`, `left_verdict`).
- Hits of the WAF on such a request (step 5.5) are `cfm.lua`'s with `on` and `compare`, and held against what cfm-edge would have told this daemon, by which window, and where the request would have gone: `hit_same`,
  `hit_differ` (`warn` for any in the last hour; `hit_differ in=…` in the edge's error log names the fields, never what they hold). `all` in `cfm-middle.conf` has cfm-edge do them: `hit_done`, `hit_told`, `hit_quiet`
  (the daemon had heard of that client lately; one window for cfm-edge and `cfm.lua`, which an unblock ends), and `hit_untold`, of those, what did not get there, a challenge's mark that had no answer in time among them: `warn` above ten, the last within an hour: no
  `cfm.waf.log` record, no ban, no mark for those. `get_failed` counts requests that a fault of cfm-edge's let pass; those that were already to be refused were refused all the same (`get_failed_refused`).
- Requests with a body (step 5.6) are `cfm.lua`'s but where the host is `whole` in `cfm-middle.conf`. cfm-edge holds against `cfm.lua` whether the body would have been read, all that the WAF's engine is asked, and what an upload is
  handed over as: `body_same`, `body_differ` (`warn` for any in the last hour; `body_differ in=…` in the edge's error log names what differs, never what it holds). With `whole`: `body_read`, `body_kept` and `body_back` (a challenged form that waited, and
  came back), and for a site whose visitors wait for ClamAV `scan_asked`, `scan_found` (refused) and `scan_none`, which passed without an answer: `warn` above ten and one in ten, the last within an hour. `warn` for any in the last hour of: `body_lost`, a challenged form that could not be kept, so that its visitor
  has to fill it in again; `back_unread`, one that came back and passed without all that the WAF says of it (no verdict, or a rule that fell over); `unasked`, a request that passed without this daemon's word, for nginx itself had no connection or no memory (not for want of cfm-edge's own places, which it holds). `left_no_place`: a form that `cfm.lua` has, for
  cfm-edge could not have kept it.

### X. Asking this daemon (`native-ask`)

For its decision on a request the edge asks this daemon over `/run/cfm/cfm_nginx.sock`: `cfm_decision.lua` did, and cfm-edge takes it over (its
`NATIVE-FLOW.md`, step 3), with the copies of the answers (90 s) and the breaker. By host, `$cfm_ask_mode` in `cfm-edge.conf`: `compare` (the default: the
Lua asks, and cfm-edge says whether it would have asked the same), `on` (`/etc/cfm-edge/cfm-ask.conf`, a line `example.com on;`, then a reload) or `off`.

- `warn`: cfm-edge would have asked something else (`differ`; `ask_differ in=…` in the edge's error log names the parameters, never their values); a
  fault of its own (`failed`); it has no token; or it leaves the daemon alone just now, which did not answer 3 times in a row (`open`).
- `ok` with counts: `asked`, `copies`, what was not answered (`timeout`, `connect`, `broken`, `http`), `left_alone`, `again` (the daemon had closed the
  connection, and was asked on a new one), `same`.
- `told`: what the daemon only hears (a WAF hit that is logged or refused, a cleared client's sign of life), and nobody waits for. `warn` when it did not take
  (`untold`) more than a tenth: `cfm.waf.log`, the history and the bans miss those.

### Y. The sites that offer HTTP/3 (`native-http3`)

`cfm webtop http3 enable <host>`: cfm-edge adds `Alt-Svc` for these hosts, by the list the daemon writes. Without it a visitor is on HTTP/2, so this is never critical.

- `warn`: no site offers it though some may be on the list (an older cfm-edge, a config without `cfm_http3` or `cfm_alt_svc`, no list); or cfm-edge refuses the daemon's list, is
  behind it, or cannot read some of its lines; or the daemon cannot read its own (`webdetector_http3_overrides.json`): then the edge goes on with the sites it has.
- `ok`: how many sites offer it, `0` on most nodes.

### Z. The POSTs that wait for a challenge (`native-post`)

A POST that meets a challenge is kept (90 s, up to 512 KB) and put back when its visitor has solved it. `cfm.lua` did, and cfm-edge takes it over (its
`NATIVE-FLOW.md`, step 4). By host, `$cfm_post_mode` in `cfm-edge.conf`: `compare` (the default: `cfm.lua` keeps it and puts it back; cfm-edge keeps it
too, and says whether it would have put back the same), `on` (`/etc/cfm-edge/cfm-post.conf`, a line `example.com on;`, then a reload) or `off`.

- `warn`: cfm-edge would have put something else back (`differ`; `post_differ in=…` in the edge's error log names the part, never what is in it), or a
  fault of its own (`failed`).
- `ok` with counts: `kept`, `waiting`, `back`, `same`, `not_theirs` (too late, another client, or a second time), `unfit` (another path, or no
  plain GET), `refused` (no room), `pushed_out` (for a newer one), `gone` (compared, and cfm-edge's had to go already; `cfm.lua` has no limit for a client). Few come back: nearly all that meet a challenge with a POST are bots.

### AA. Does cPanel answer through the edge (`panel-front-door`)

Two looks at the redirected panel ports (`docs/panel-dnat.md`), both only reporting:

- The daemon's question, once a minute, on each port that a panel of this node stands behind: as a browser (sent to the challenge, whose page has to come), and one port, in turn, as a program through to cPanel; all of them while something is wrong. Where the edge does not do, cPanel is asked directly: when it does not
  answer either, it is cPanel's own trouble and no failure of the edge. That, and a browser that gets the login without the challenge (its page is not served, the edge takes the daemon for away, or it cannot read the daemon's secret), keeps nobody out because of CFM: `warn`, and no failed round. `critical` after three rounds in a row, `warn` before; `unknown` where the daemon cannot read whether the panel DNAT is on, has not asked yet, or not for 5 minutes.
- What visitors got in the last hour, from the edge's panel log: requests in a session and at the front door that the edge itself refused (403) or failed on (5xx). `warn` when there are 20 or more, from
  three addresses or more, a tenth of all or more, and three times the share of the day before (half of all where that day has under 200 requests: the log is new after each night's rotation). What an armed policy refuses does not count. It is there because the first question comes from the node itself, which the WAF and the policies leave alone.

`would_off` is how often since the daemon's start the question failed three times in a row: the evidence for letting it switch the panel DNAT off. The way in is `cfm dnat cpanel off`.

### AB. Does `cfm.lua` run (`edge-lua`)

What cfm-edge does not answer itself goes through `cfm.lua`. It can fail in two ways:

- It does not load, or stops at once: a 500 for each of those requests. `/__ssl_debug` goes through it too (`cfm_flow off;` in that location), so the DNAT failsafe hears of it and hands the sites to their own server. `critical`.
- It stops later, on a visitor's request. That request passes to its site without WAF and challenge, and the probe does not hear of it, for the node's own requests leave `cfm.lua` before. The edge's error log says
  `[cfm] request_failure`, with the line in the Lua. `critical` from the first one in the last hour.
- Only its question to the WAF stops (`[cfm] waf_error`): that request goes on without the WAF, and the rest still runs for it. `critical` too.

`warn`: `cfm_panel.lua` failed on a request, which went to cPanel unchecked (`[cfm_panel] request_failure`); another Lua of the edge stopped (`lua entry thread aborted`); the Lua does not find a function of cfm-edge's that it asks (`[cfm] native_missing`, each worker once, when it begins); `/__ssl_debug` is neither its own answer nor an error.
It reads the newest 50,000 lines of the log, and no further back than its last rotation.

### AC. Who decides on cPanel's ports (`native-panel`)

`cfm_panel.lua` decides what becomes of a request there, and cfm-edge says at the end of each whether it would have done the same (`cfm_flow panel` in the panel listeners; cfm-edge's `NATIVE-PANEL.md`, P2). The summary counts the same ends by what ended them:
a port may only be handed over (`12087 on;` in `/etc/cfm-edge/cfm-panel.conf`, and a reload of the edge) once each of them was seen on the node, with no difference. The daemon's own question, once a minute on every port, is counted apart (`own`).

- `warn`: one request in the last day would have ended otherwise, or cfm-edge put another question to the WAF (`differ`), or needed something that the Lua never asked (`short`): `native_differ` in the edge's error log names what differs (what nginx adds to the line is the request's own). Nobody is sent anywhere by it.
- `warn`: more than 50 requests were not compared (`skipped`), more than were, and the last within ten minutes: its workers do not know what this node sets for its WAF. A worker's first request and the 15 s after a change of settings or of the token are always skipped.
- `warn`: it failed in the last hour (`failed`): next to the Lua that changed nothing for anybody; where cfm-edge decides, the request went to cPanel without the WAF and the challenge.
- `warn`: 5 different browsers or more solved the challenge and came back without a good cookie, and nobody had one since the first of them (`row`, counted to 8; `let_in` counts all such visits): the edge has an old secret of this daemon's, or the daemon has none. They were let in to cPanel's login. A cookie from before the secret changed is good at such an edge until it runs out, and holds the warning back as long.
- Where cfm-edge decides itself: it left a check out for more than 20 requests, the last within ten minutes, for a list, a switch or the WAF's settings was not there (`lacked`); or it had no connection
  left to ask this daemon (`unasked`; a browser meets the challenge all the same).

### AD. What this node sets for its WAF (`waf-settings`)

`[waf]` in `detectors.conf` (`docs/waf.md` "A node's own settings"). The summary lists what the node has otherwise than it ships.

- `warn`: the WAF is off on the whole node (`WAF = off`).
- `warn`: a line of the section changes nothing: no such key, no such rule, or no value for it; or a section that nothing reads, such as `[WAF]`.
- `warn`: cfm-edge does not go by it: it is older, does not know one of the settings, or still has another file than the daemon's last one after 15 s; or the daemon could not write that.
- `warn`: `/etc/cfm/cfm_waf_config.lua` is there, which nothing reads since 2027-01-02.

## Output

```jsonc
{
  "ok": true,
  "schema": "system.edge_health.v1",
  "engine": "cfm-edge", "version": "nginx/1.31.11", "nginx_base": "1.31.11",
  "native_keepalive_trap": true,
  "overall": "critical",
  "findings": [
    {
      "check": "origin-421-fingerprint",
      "severity": "critical",
      "summary": "…",
      "evidence": { "status_421_total": 1204, "warm_reuse_421": 1180, "recent_warm_421": 312, "…": "…" },
      "next": "…"
    }
    // one finding per check A–C, E–Z, most severe first
  ]
}
```

Each finding has `check`, `severity`, a one-line `summary`, `evidence`, and a
`next` drill-down when there is one.

## In `whats_wrong`

`whats_wrong` pulls `/api/v1/system/edge-health` as a section
(`evalEdgeHealth`): `critical` ⇒ a critical `edge` finding, `warn` ⇒ a
warning, pointing back at `edge_health`; `ok` and `unknown` emit nothing
(`unknown` would fire on every node that hides its version string). The section
is evaluated only when the health snapshot resolves a known edge engine
(`edgeEngineUnits`: every `edgeengine` engine, so cfm-edge, plus
nginx); otherwise `sources` says it was not evaluated.

## Not checked

- The live-config origin-hop invariant: parse the live edge config and
  assert what `check_origin_ka_config.sh` asserts on the reference config
  (`keepalive 0` on the 443 origin upstream, `proxy_ssl_session_reuse off`). A's "the class
  applies" stays informative until then.
- The Apache-side AH02032 421 fingerprint (origin error log), aborted Lua
  threads, `-t` + reload freshness of the CONF (a conf edited but not
  reloaded; check I covers CFM's Lua and a failed reload), WAF / challenge Lua
  errors.
- Latency split (`uct`/`uht`/`luams`/`sslr`), 499 rates, worker respawns,
  SSL errors in the edge's error log (check J samples the served
  certificates, it does not read those).
- A notifier alert on a 421 rate.
- The two-vhost same-IP integration test (backend-observed SNI == Host, zero
  421) belongs in a test harness, not this read tool.
