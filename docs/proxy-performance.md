# In-path proxy performance: measuring & shaving the CFM hop

Field measurement (2026-07, single dedicated server, same fetcher, fresh
cache-busters, full ~94 KB HTML + TLS): direct-to-Apache ≈ 50 ms,
through CFM DNAT (443→9043) ≈ 76 ms — **the in-path edge costs ~25 ms per
cold request**. That price buys TLS termination + challenge + WAF + rules
+ log-driven scoring, but most of it is avoidable connection overhead,
not filtering work. This doc explains where the milliseconds live, how to
measure the split on any box, and which knobs shave them.

## Where the per-request cost lives

| Segment | What happens today (defaults) | Typical cost |
|---|---|---|
| Client TLS handshake | Full handshake against OpenResty/Angie on a cold connection. A shared `ssl_session_cache` (now on by default) lets *reconnecting* clients resume abbreviated handshakes. | 1 RTT + crypto |
| Access-phase Lua (`cfm.lua`) | Clearance validation, WAF regex battery, shdict lookups. Bridge RPC + GeoIP are cached (90 s / 5 min); the former per-request `loadfile()` churn (self-ips, ignore-nets, bridge token/config, clamav config) is now cached in `cfm_filecache.lua`. | ≲ 1–2 ms warm |
| Backend hop to Apache | `proxy_pass http(s)://$server_addr` (IPv6 bracketed: `$cfm_origin_addr` in the confs, `origin_pass_for` in cfm.lua; bound to `::1` instead of `127.0.0.1` via `$cfm_pass_bind` / `$cfm_origin_bind`) opens a **fresh TCP connection per request**, and on 443 pays a **full upstream TLS handshake per request**. This is usually the largest avoidable slice. | several ms on 443 |
| Response relay | Buffered proxying, loopback. | negligible |

## Measuring the split (do this before and after tuning)

The `cfm` access-log format now carries the split directly:

```
rt=0.081 urt="0.041" uct="0.012" uht="0.040" sslr="." luams=1.4
```

* `uct` (`$upstream_connect_time`) — TCP connect **+ upstream TLS
  handshake** to Apache. Origin keepalive eliminates this on the pooled
  **port-80** path (drops to ~0.000–0.001 on a warm connection); the 443
  path keeps a per-request connection by design (see Knob 2), so `uct`
  stays non-zero there.
* `uht` (`$upstream_header_time`) — `uct` + request send + Apache TTFB.
  `uht - uct` ≈ genuine application time (PHP etc.), not CFM's fault.
* `luams` (`$cfm_lua_ms`) — wall-clock ms from request start to the end of
  the cfm.lua routing decision (stamped on origin-allow paths; `-` on
  challenge/block and on bypass locations that skip cfm.lua). This is the
  whole "CFM thinking time" including the bridge decision RPC on cache
  misses.
* `sslr` (`$ssl_session_reused`) — `r` when the *client* handshake was
  resumed from the session cache; `.` on a full handshake. Watch the ratio
  climb after `ssl_session_cache` deploys. It repeats on every request of a
  connection, so a per-line ratio overstates resumption (an HTTP/2 page load
  is one handshake and dozens of lines): count handshakes on the lines with
  `creq=1`, over HTTP/1.x and HTTP/2 only. nginx gives each HTTP/3 stream a
  connection of its own, so leave `proto="HTTP/3.0"` lines out of the count
  (HTTP/3 is off by default).
* `conn` (`$connection`) / `creq` (`$connection_requests`) — the connection's
  serial number and the request's place on it. `creq=1` is the request that
  opened the connection; `conn` groups the rest of its requests. `conn` is a
  counter that starts again at 1 when the edge restarts, so group by it only
  within one run. Added 2026-11; older lines lack both.
* `rt - uht` ≈ response transfer to the client (network-bound).

So: `rt ≈ luams + uct + (uht - uct) + transfer`. Whatever bucket dominates
tells you what to tune next — don't guess.

## Knob 1 (default ON): client TLS session resumption

`ssl_session_cache shared:cfm_ssl:20m; ssl_session_timeout 4h;` at the
`http {}` level of both `openresty.conf` and `cfm-edge.conf` (panel listeners
inherit it). Repeat visitors and mobile clients that drop/re-open
connections skip the full handshake. No knobs, no caveats; session
resumption bypasses `ssl_certificate_by_lua`, so it coexists with
sslcollector's dynamic certs.

## Knob 1b (default ON, matters only for HTTP/3): the HTTP/3 stream window

`http3_stream_buffer_size 256k; http3_max_concurrent_streams 128;` in the
HTTPS server of both confs (next to `listen 9043 quic`). nginx's default is
64k per stream, and with it parallel HTTP/3 fetches stalled on lossy mobile
paths: of ~50 images on one page, all but one stopped at exactly 65536 bytes
(`bytes=65536 rt=60.000` in the access log) and the browser fell back to
HTTP/2 after 60 s (nginx/nginx#1407, Cosmote 5G client; the maintainer: "what
actually causes the reported stalls is the window").

- **256k is a mitigation still to be measured.** The fix measured in the
  issue was 1m plus a `STREAM_DATA_BLOCKED` patch; an object larger than the
  window may still stall. After enabling HTTP/3 on a vhost, look for
  `bytes=65536` or `bytes=262144` with `rt=60` on `proto="HTTP/3.0"` lines.
- **Memory.** The value is both the per-stream read/write buffer and, times
  the streams, the per-connection window (`initial_max_data`, the 128
  request streams plus nginx's 3 unidirectional ones): (128 + 3) × 256k ≈
  32 MB per QUIC connection, 4× nginx's default (a flat 1m would be ~128 MB).
  The bound holds in both directions: nginx keeps up to 256k of unacked
  response data per stream, so a client that asks for large objects on every
  stream and never ACKs pins up to ~32 MB per connection in worker memory
  (8 MB before). If memory pressure ever shows on UDP 9043, lower
  `http3_max_concurrent_streams`.
- **Who sees it.** The QUIC listener answers any client that speaks HTTP/3
  to UDP 9043, on every vhost. Alt-Svc, per-vhost opt-in (`cfm webtop http3
  enable <host>`), only invites browsers to switch; HTTP/1.1 and HTTP/2 are
  untouched.

## Knob 2 (OPT-IN): origin keepalive — `[webdetector] ORIGIN_KEEPALIVE = 1`

Set in `/etc/cfm/detectors.conf`:

```ini
[webdetector]
ORIGIN_KEEPALIVE = 1
```

and reload the cfm daemon. The daemon publishes the knob to the edge via
`/var/lib/cfm/lua/cfm_bridge_config.lua`; every worker re-reads it within
~10 s (`cfm_bridge_cfg.lua` TTL cache) — **no proxy reload needed**, and
turning it back to `0` rolls back the same way. This is the only switch.

Safety interlock: cfm.lua routes to the pools only when the live proxy
conf also declares them — current `openresty.conf`/`cfm-edge.conf` set the
`$cfm_origin_ka_conf` sentinel next to the other `set $cfm_*` vars. On a
box whose live conf predates the upstream blocks, arming the knob is a
no-op (direct proxying continues) instead of a fleet-wide 502 from
`proxy_pass` resolving a nonexistent upstream.

Once on, cfm.lua's `origin_pass_for()` routes allow-traffic through the
`cfm_origin_http` / `cfm_origin_https` upstream blocks, where
`cfm_origin_ka.lua` (balancer_by_lua) sets the peer to `$server_addr`
(an IPv6 address in brackets, as `set_current_peer` needs) per request — dedicated-IP routing is preserved:

`origin_pass_for()` picks the upstream by the **client's scheme**: an HTTPS
client is proxied to `cfm_origin_https:443`, an HTTP client to
`cfm_origin_http:80`.

* **Port 80** — pooled. HTTP/1.1 keepalive + Host-header vhost routing is
  standard Apache behaviour: one connection serves many vhosts, so reuse is
  always correct.
* **Port 443** — **never pooled** (per-request TLS connection, SNI from
  `proxy_ssl_name $host`). See the box below for why. Only the upstream TLS
  handshake returns on 443; everything else the edge does is unchanged.

Because the split is by client scheme, on a TLS-everywhere panel **most**
traffic is HTTPS and therefore takes the per-request 443 path; the retained
port-80 pool mainly benefits plain-HTTP origin requests (HTTP→HTTPS
redirects, ACME/`.well-known` HTTP DCV, plain-HTTP sites). Don't assume the
knob still eliminates the handshake for your HTTPS document traffic — it does
not, until safe host-keyed 443 pooling lands (see the box).

> ### Why HTTPS origin connections are not pooled (the 421 incident, 2026-08)
>
> An HTTPS origin keepalive pool would only be safe if a connection
> handshaked with `SNI=hostA` were never reused for a request to `hostB`:
> the SNI is fixed in the TLS handshake and cannot change on an established
> connection, so a cross-vhost reuse makes Apache answer `AH02032 …
> 421 Misdirected Request` on shared-IP vhosts.
>
> On `server.speedhost.gr` (OpenResty 1.31.1.1 → Apache) this produced
> ~17.5 k `status=421` responses over a week — warm (`uct=0.000`) connections
> carrying the wrong SNI, across dozens of vhosts, hitting real browsers and
> Googlebot/Bingbot alike — all through the shared `cfm_origin_https` named
> upstream.
>
> **There are three independent reuse layers, and all three must be off on 443
> — or the invariant is unproven.** The first is the one an audit for a
> `keepalive` *directive* misses, because it is a runtime *default*:
>
> 1. **nginx-core native upstream keepalive.** As of **nginx 1.29.7** (this
>    OpenResty ships nginx 1.31.1) it is **ON by default** — `keepalive 32
>    local` — and is **SNI-blind**: it reuses by peer `IP:port` and ignores the
>    SNI extension (lua-resty-core's own docs: native reuse "only considers the
>    IP and port … fails to consider the SNI extension"). The `local` parameter
>    separates pools only by *location*, **not** by `$host`, so every vhost
>    routed through one origin `location` shares the pool. This is the most
>    likely layer behind the incident. **OpenResty** disables it explicitly
>    with **`keepalive 0`** on both `cfm_origin_*` upstreams. **Angie** keeps
>    native upstream keepalive off by engine default AND rejects `keepalive 0`
>    (`angie -t` → `invalid value "0"`, confirmed on Angie 1.12.1), so on Angie
>    the directive is deliberately absent — `keepalive 0` must NOT be added
>    there. The native pool is off on both engines, by different means.
> 2. **The Lua balancer keepalive** (`ngx.balancer.enable_keepalive`) — simply
>    never called for 443.
> 3. **TLS session reuse** (`proxy_ssl_session_reuse`, default **on**). The
>    upstream SSL-session cache is peer-keyed, not SNI-keyed, so a resumed
>    session can carry hostA's TLS identity into a hostB request (nginx docs:
>    "If the errors 'digest check failed' appear … try disabling session
>    reuse"). Disabled with **`proxy_ssl_session_reuse off`** on every 443
>    origin location.
>
> With 1 + 2 + 3 off, every 443 request is a **fresh TCP + fresh TLS/SNI**
> (`proxy_ssl_name $host`) — provably SNI-safe, independent of engine version.
> An earlier revision of this fix relied only on not calling
> `enable_keepalive`; that left the default-on **native** pool active and did
> **not** actually stop the 421s. The knob is now safe to run fleet-wide.
>
> **Future (not yet implemented):** safe 443 pooling is possible only if the
> pool key includes the SNI (e.g. a host-scoped `pool` name for the Lua
> balancer, with native keepalive kept off). Because a wrong assumption here is
> exactly what caused this incident, it MUST be gated behind an integration
> self-test against the **deployed** engine — two strict backend vhosts on one
> IP with different TLS identities, driven `hostA → hostB → hostA → hostB …`.
> The **hard** assertions are backend-observed, for every request:
> backend-seen SNI == HTTP `Host`, no backend connection id crosses `Host`, no
> TLS session is resumed across SNI, and zero `421`. Treat `uct > 0` as a
> *supporting* signal only, not a hard assertion — `$upstream_connect_time` has
> coarse resolution and a very fast loopback handshake can round to `0.000`
> even on a genuinely fresh connection. A stubbed-balancer unit test (like the
> ones in `scripts/tests/cfm_origin_ka_test.lua`) proves the Lua state machine,
> **not** this runtime invariant — the incident is precisely why that
> distinction matters.

> **Deploying a change to `cfm_origin_ka.lua` needs an edge reload.** The
> balancer module is `require`d and `lua_code_cache` is on (the default), so
> running workers hold the compiled module for their lifetime — a new
> `cfm_origin_ka.lua` on disk does **not** take effect until fresh workers
> spawn (`openresty -s reload` / `angie -s reload`). This is unlike the
> `ORIGIN_KEEPALIVE` *knob*, which travels the bridge-config file and is
> re-read within ~10 s with no reload. So the two levers have different
> latencies: to stop a cross-SNI 421 storm **immediately**, set
> `ORIGIN_KEEPALIVE = 0` (rolls back within ~10 s); to ship the code fix that
> makes the knob safe to leave on, deploy the file **and reload** the edge.
> Validate the Lua first (`docs/challenge-waf-release-checklist.md`) — a
> module that fails to load takes the WAF/challenge layer down on reload.

Tuning — all in `[webdetector]`; fields absent (older daemon) fall back to
the built-in defaults below:

| detectors.conf key | Default | Meaning |
|---|---|---|
| `ORIGIN_KEEPALIVE` | `0` | `1` routes allow-traffic through the pooled upstreams |
| `ORIGIN_KEEPALIVE_IDLE_SEC` | `3` | Idle seconds before a pooled **port-80** connection is retired. **Keep below Apache's `KeepAliveTimeout`** (EA4/cPanel default 5 s) so Apache never closes a connection nginx still considers fresh. Clamped to 1–60. |
| `ORIGIN_KEEPALIVE_MAX_REQS` | `1000` | Requests served per pooled port-80 connection before recycling |

(The idle/max-reqs knobs govern the port-80 pool only; 443 is never
pooled.)

Keepalive races are handled: `balancer_by_lua` disables nginx's default
upstream retries, so `cfm_origin_ka.lua` arms exactly one retry
(`set_more_tries(1)`) on each request's first attempt — a pooled
port-80 connection that Apache closed in the idle window is transparently
retried on a fresh connection instead of surfacing a 502.

Engine support (OpenResty vs Angie): the code path is identical — both
load the same lua-nginx-module + lua-resty-core stack, and
`cfm_origin_ka.lua` detects capabilities at runtime rather than assuming
them. Two per-worker tiers:

1. `enable_keepalive` works → port 80 pooled, port 443 per-request
   (SNI-safe). This is the normal case on OpenResty and current Angie.
2. `enable_keepalive` missing or its FFI shim absent from the engine's
   lua module build (possible on some Angie `angie-module-lua` versions) →
   one WARN, the worker permanently degrades to per-request connections on
   port 80 too (no per-request errors). Never worse than the knob being off.

When the knob is on, each worker logs its effective state once per worker,
the first time it routes a request on each port — two separate lines, so a
worker serving only one port logs only one of them:

* `[cfm_origin_ka] HTTP(80) origin pooling active` on the first port-80
  request (the line confirms pooling is on; the live idle/max_reqs follow
  `ORIGIN_KEEPALIVE_*` in detectors.conf) — or, on the degraded tier above, a WARN naming
  the reason: `engine lacks balancer.enable_keepalive` (API absent) or
  `enable_keepalive raised (…) — … degrading to per-request` (FFI shim
  present but throws), and `enable_keepalive failed: …` (a non-raising error
  return, warned once/worker);
* `[cfm_origin_ka] origin port 443: per-request connection, never pooled …`
  on the first port-443 request (and, for any other unpooled port, an
  equivalent `origin port <n>: …` line, once per port).

These are intentionally at WARN, not NOTICE: `error_log` runs at `warn`, so
a NOTICE would never be written — that log blind spot is what hid this
incident's root cause for a week. **They are expected, once-per-worker
activation lines, not error conditions** — a healthy box re-emits them on
every proxy reload (one set per worker), so exclude `[cfm_origin_ka]` from
any warn-count alerting rather than paging on them. After enabling,
`grep '\[cfm_origin_ka\]' error.log` to confirm the module is active and see
which tier the box landed on.

Prerequisites & rollout:

1. **OpenResty shipping nginx ≥ 1.29.7** (the supported floor for this
   reference config). CFM installs track the official OpenResty and Angie repos
   (always latest), so this is satisfied in practice — the fleet is on OpenResty
   1.31.1.1. The 443 SNI-safety guard uses `keepalive 0` to disable nginx-core's
   native pool, which is 1.29.7+ disable semantics; older OpenResty/nginx
   rejects `keepalive 0` at `openresty -t` (and doesn't need it, since native
   keepalive was off by default there). Angie needs no such directive. Only a
   deliberately pinned pre-1.29.7 OpenResty would need version-aware config
   generation — not done here.
2. Apache `KeepAlive On` (cPanel default). If an operator lowered
   `KeepAliveTimeout` below 3 s, lower `ORIGIN_KEEPALIVE_IDLE_SEC` to match.
3. Enable on one box, watch `uct=` in the access log collapse toward 0 on
   warm **HTTP (port 80)** traffic, and grep error.log for the
   `[cfm_origin_ka]` activation lines (above). 443 keeps its per-request
   handshake (`uct > 0`) by design and cannot produce a cross-SNI `421`.
4. The static-asset and streaming bypass locations keep their direct
   `proxy_pass` (they intentionally skip cfm.lua); the pooled path covers
   `location /` and the PHP/admin no-buffer location — i.e. the HTML
   document path that dominates TTFB.

## What is already cached (don't re-solve)

* Bridge decision verdicts: 90 s shdict cache per (ip, host, method,
  scheme, uri-prefix); static assets coalesce to one entry per
  (ip, host, scope). ~95 % of requests never touch the Go socket.
* GeoIP country: 5 min shdict cache per IP.
* WAF excludes: shdict snapshot every 10 s + per-worker decoded cache.
* Small config files (bridge token/config, self-ips, ignore-nets, clamav
  toggle): per-worker TTL cache in `cfm_filecache.lua` (this was the
  per-request `loadfile()` bug fixed in 2026-07).
* The inline WAF itself deliberately has **no** verdict cache — it
  inspects every request's URI/args/headers/body; that's the product.

## Known non-CFM latency

A field TTFB of seconds on mobile while `rt=` stays ~tens of ms is
real-user network (cellular handshake, distance, redirect chains), not
the edge. Prove it with the split fields before touching CFM.
