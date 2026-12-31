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
| Client TLS handshake | Full handshake against the edge (cfm-edge) on a cold connection. A shared `ssl_session_cache` (now on by default) lets *reconnecting* clients resume abbreviated handshakes. | 1 RTT + crypto |
| Access-phase Lua (`cfm.lua`) | Clearance validation, WAF regex battery, shdict lookups. Bridge RPC + GeoIP are cached (90 s / 5 min); the former per-request `loadfile()` churn (self-ips, ignore-nets, bridge token/config, clamav config) is now cached in `cfm_filecache.lua`. | ≲ 1–2 ms warm |
| Backend hop to Apache | `proxy_pass http(s)://$server_addr` (IPv6 bracketed: `$cfm_origin_addr` in the confs, `origin_pass_for` in cfm.lua; bound to `::1` instead of `127.0.0.1` via `$cfm_pass_bind` / `$cfm_origin_bind`) through the upstreams `cfm_origin_http` / `cfm_origin_https`. On 80 a connection is kept for the next request; on 443 each request has a **fresh connection with a full TLS handshake** ("The connections to the origin" below). | ~0.1 ms on 80, ~2.5 ms on 443 |
| Response relay | Buffered proxying, loopback. | negligible |

## Measuring the split (do this before and after tuning)

The `cfm` access-log format now carries the split directly:

```
rt=0.081 urt="0.041" uct="0.012" uht="0.040" sslr="." luams=1.4
```

* `uct` (`$upstream_connect_time`) — TCP connect **+ upstream TLS
  handshake** to Apache. On 443 every request pays it, by design ("The
  connections to the origin" below). On port 80 `0.000` does not say that the
  connection was kept: a fresh one on this machine takes ~0.1 ms, which rounds to
  the same.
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
`http {}` level of `cfm-edge.conf` (panel listeners
inherit it). Repeat visitors and mobile clients that drop/re-open
connections skip the full handshake. No knobs, no caveats; session
resumption skips the certificate callback, so it coexists with the
certificates cfm-edge picks per SNI.

## Knob 1b (default ON, matters only for HTTP/3): the HTTP/3 stream window

`http3_stream_buffer_size 256k; http3_max_concurrent_streams 128;` in the
HTTPS server of `cfm-edge.conf` (next to `listen 9043 quic`). nginx's default is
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

## The connections to the origin

Who is let through goes to the web server of this machine at the address the visitor came to, so a site with an address
of its own keeps it. `cfm.lua`'s `origin_pass_for()` picks the upstream by the **client's scheme**; cfm-edge's `cfm_origin <port>;` in the upstream
makes that address its one peer (first in the cfm-edge built after 1.31.11-20261231.174943; Lua before that:
`edge-native/0025-origin-connections`).

| Upstream | Goes to | Connection |
|---|---|---|
| `cfm_origin_http` | `$server_addr:80` | **kept** by nginx for 3 s, up to 1000 requests, for any site of the same address: HTTP/1.1 says the site in each request |
| `cfm_origin_https` | `$server_addr:443` | **a new one for each request**, SNI from `proxy_ssl_name $host`; never kept (the box below) |

- A WebSocket goes to the address directly: its connection becomes a tunnel, and must not go back to a pool. So do the static-file locations, which skip `cfm.lua`.
- A kept connection that Apache closed in the meantime is found out when the request is sent; nginx then takes another, and in the end a new one; the visitor sees nothing. So a page that kills the Apache process
  that serves it is sent again as often as there are kept connections (at most 32, and never a POST), as it was with the Lua. A
  POST that was sent already is never sent twice, so that one gets a 502 (as with the Lua); 3 s against Apache's 5 s keeps it from happening. An origin that is down is asked once.
- An origin with `KeepAlive Off` works: it says so in each answer, and nothing is kept.

**There is no setting** (until 2026-12-31: `ORIGIN_KEEPALIVE`, `ORIGIN_KEEPALIVE_IDLE_SEC`, `ORIGIN_KEEPALIVE_MAX_REQS`; what a `detectors.conf` still says of them means nothing). The one number that could have to follow a node is
`keepalive_timeout 3s`: it **must stay below Apache's `KeepAliveTimeout`** (5 s with cPanel, and on every node on 2026-12-31). To stop keeping connections in an emergency, write `keepalive 0;` in `cfm_origin_http` of
`/etc/cfm-edge/nginx.conf`, then `cfm-edge -t` and `systemctl reload cfm-edge`; **the next CFM package puts the shipped file back**, so that has to be done again after each upgrade; the same for a lower `keepalive_timeout`.

**Why 3 s and 1000** (measured 2026-12-31 from the access logs of two nodes): port 80 is 2 to 10 % of what goes to the origin, for sites on HTTPS go to 443. Of those requests a kept connection serves

| Kept for | 1 s | 2 s | **3 s** | 4 s | 5 s |
|---|---:|---:|---:|---:|---:|
| node 1 | 22 % | 32 % | **38 %** | 42 % | 46 % |
| node 2 | 42 % | 57 % | **65 %** | 72 % | 76 % |

and each saves ~0.1 ms. One second more is worth nothing that anyone would notice, and is one second nearer to the moment when Apache closes the connection itself.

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
>    incident's OpenResty shipped nginx 1.31.1; cfm-edge's nginx is ≥ 1.29.7
>    too) it is **ON by default** — `keepalive 32 local` — and is **SNI-blind**: it reuses by peer `IP:port` and ignores the
>    SNI extension (lua-resty-core's own docs: native reuse "only considers the
>    IP and port … fails to consider the SNI extension"). The `local` parameter
>    separates pools only by *location*, **not** by `$host`, so every vhost
>    routed through one origin `location` shares the pool. This is the most
>    likely layer behind the incident. `configs/cfm-edge.conf` disables it
>    explicitly with **`keepalive 0`** on `cfm_origin_https`
>    (`check_origin_ka_config.sh` pins it). (Angie, an edge before 2026-12-13,
>    kept it off by engine default and rejected `keepalive 0`: `angie -t` →
>    `invalid value "0"` on Angie 1.12.1.)
> 2. **A balancer's own pool** (then `ngx.balancer.enable_keepalive` in Lua):
>    never used for 443, and gone with the Lua (`edge-native/0025-origin-connections`).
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
> **not** actually stop the 421s.
>
> **Decided 2026-12-29: 443 stays unpooled.** Measured on the fleet, a safe pool
> would save ~0.2 of 384 cores (`docs/ROADMAP.md` §9d); measured again on 2026-12-31, under 1 ms a request. If that is ever
> reopened: safe 443 pooling is possible only if the
> pool key includes the SNI. Because a wrong assumption here is
> exactly what caused this incident, it MUST be gated behind an integration
> self-test against the **deployed** engine — two strict backend vhosts on one
> IP with different TLS identities, driven `hostA → hostB → hostA → hostB …`.
> The **hard** assertions are backend-observed, for every request:
> backend-seen SNI == HTTP `Host`, no backend connection id crosses `Host`, no
> TLS session is resumed across SNI, and zero `421`. Treat `uct > 0` as a
> *supporting* signal only, not a hard assertion — `$upstream_connect_time` has
> coarse resolution and a very fast loopback handshake can round to `0.000`
> even on a genuinely fresh connection. cfm-edge's
> `tests/t/cfm_origin.t` drives two sites on one address that way.

## What is already cached (don't re-solve)

* Bridge decision verdicts: 90 s shdict cache per (ip, host, method,
  scheme, uri-prefix); static assets coalesce to one entry per
  (ip, host, scope). ~95 % of requests never touch the Go socket.
* GeoIP country: 5 min shdict cache per IP.
* WAF excludes: cfm-edge's own copy per worker, from the daemon's file (under 0.2 µs a request).
* Small config files (bridge token/config, self-ips, ignore-nets, clamav
  toggle): per-worker TTL cache in `cfm_filecache.lua` (this was the
  per-request `loadfile()` bug fixed in 2026-07).
* The inline WAF itself deliberately has **no** verdict cache — it
  inspects every request's URI/args/headers/body; that's the product.

## Known non-CFM latency

A field TTFB of seconds on mobile while `rt=` stays ~tens of ms is
real-user network (cellular handshake, distance, redirect chains), not
the edge. Prove it with the split fields before touching CFM.
