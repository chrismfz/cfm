# Site Cache (per-vhost edge caching) — design & as-built reference

Status: **built.** This is the one design doc for per-vhost edge caching in
CFM: what it does, why, and the decisions behind it. Operating it — arming,
verifying, stats, purge, turning Tier B on, incidents — is
[`site-cache-runbook.md`](site-cache-runbook.md).

- **Built:** the per-vhost store + API + CLI with scope checks
  (`internal/webdetector/site_cache*.go`); cfm-edge's own rules and
  policies (its `NATIVE-CACHE.md`), asked by `configs/lua/cfm_cache.lua`; the `SITE_CACHE` kill switch; **Tier A**
  (static assets) for armed vhosts; **Tier B** (micro-cache of anonymous
  pages, HTML or not) with the full §4 rails, enforced for an armed vhost
  (`MICRO_CACHE_ENFORCE = 1`, the default); purge (generation bump);
  per-vhost live stats (§11); the read-only MCP tools `site_cache_status` /
  `site_cache_stats`; the audit log; cache-dir provisioning; the CI guard
  (§13); the cfm-admin **Site cache** page with its recipe catalog (§7.3, §8).
- **Not built (open):** see §14.

An operator (and a scoped cPanel user, for their own domains) turns caching
**on per vhost** — static-asset cache and/or a short micro-cache of anonymous
pages — picks a TTL, **purges** (global or per vhost), and sees per-vhost
state and effectiveness. Managed from the cfm-admin page (§7.3), the API and
the CLI (`cfm webtop site-cache …`); read through MCP.

---

**Who does what (2026-12-29).** The rules of §4 and §4.1 are cfm-edge's (its `cfm_cache` crate and
`NATIVE-CACHE.md`), and so are the policies at the edge: the daemon writes them to a file
(`internal/webdetector/edge_cache.go`) and cfm-edge reads it within a second. `cfm_cache.lua` asks and does what it says:
which location, the gate variables, the marks of §5, the stamp. What follows for an answer (the header filter: §4, §5.5.1, the lifetime, the old copy, the stamp) cfm-edge can do itself,
for a host that is `on` in `/etc/cfm-edge/cfm-answers.conf` ($cfm_cache_answers; its `NATIVE-FLOW.md`, step 6); for the others, all by default, `cfm_cache.lua` does it and cfm-edge compares
(`edge_health` `native-cache`). **A changed rule is a change of
cfm-edge**, with its cases in `scripts/tests/fixtures/site_cache_cases.txt`, which both repositories hold alike. The Lua that
had the rules, polled the policies and counted: `edge-native/0015-site-cache-rules`. Names such as `MICRO_AUTH_*` below are
that Lua's; the crate has the same lists.

## 0. The governing principle (why this exists and how it stays safe)

CFM once shipped **global, unconditional** caching (hardwired in the edge
conf). It broke customer pages, **redirects**, webmail, cPanel and **SSO**, and
was ripped out (remnants: §2). Everything here is a reaction to that failure.
The invariants, in priority order:

1. **Safe by default via per-vhost opt-in.** The per-vhost store is empty by
   default, so an install caches *nothing* until an operator arms a vhost.
   `[webdetector] SITE_CACHE` is therefore a **kill switch, default ON** (a
   default-off master would be a redundant second opt-in). `SITE_CACHE = 0` is
   the panic button: this node's edge stops caching, stamping and pushing
   stats within ~15 s of saving `detectors.conf`, **without** disarming any
   vhost, so re-arming is instant.
2. **Arming is exact-host.** `myip.gr` and `www.myip.gr` are two entries;
   there is no implicit `*.myip.gr`. Wildcards are an explicit, advanced
   opt-in.
3. **Bypass-by-default at the edge.** The conf pre-sets `$cfm_cache_skip "1"`
   and `$cfm_cache_gen "0"` at server level; only cfm-edge (`cfm_flow`) and the Lua (`micro_gate`)
   flips skip to `0`, and only when every §4 gate passes. A
   regression that drops the gate fails closed.
4. **Caching lives behind enforcement.** **A Tier B HIT never bypasses the
   WAF, a challenge or an IP block**: the request runs `cfm.lua` to its Step 4
   allow before any cached page is served. Tier A lives in the static-asset
   location, which never ran `cfm.lua` (assets skip its WAF / challenge /
   bridge decisions, cached or not); an nftables block still applies below the
   edge, and the edge ban check runs there too.
5. **The rails (§4) are absolute.** They do not depend on recipe, TTL or who
   armed the vhost. "Full power" (§9) is freedom over TTL and recipe, never
   over a rail.

**TTL controls staleness, not who-sees-what.** We never store a response that
sets a cookie (Tier B: except tracking-only cookies, which are stripped from
every micro response — §4), never serve the cache to a request with a session
cookie, and never cache redirects or panel traffic. So the worst outcome of an
aggressive TTL is *stale anonymous content*, which the operator opted into and
can purge (§10) — never user A's session served to user B.

---

## 1. Non-goals

- **Not** a CDN, no cache sharing between nodes. Each node caches its own
  origin locally.
- **Not** DNAT-mode caching. The teeth are in the in-path edge only
  (cfm-edge), like the WAF and traffic rules; DNAT clients reach the
  origin directly.
- **Not** an integration with the `ngm1` MCP `site_cache_*` tools — a separate
  product. CFM's own read-only MCP tools happen to share the prefix
  (`site_cache_status`, `site_cache_stats`).
- **Not** a TTL per request: one per vhost, any from 5 s to 24 h (§5.4).

---

## 2. Leftover inventory

The ripped-out global cache left code behind. What became of it, where it
still guides a decision:

- `/var/cache/nginx/cfm_micro` (one undivided micro dir) is **retired**: the
  zones are `cfm_micro_<n>s` per bucket. It may linger on older nodes
  (runbook §10).
- `cfm_pcw.lua` is **not** a cache remnant: it is the live post-clearance
  nav-cadence shadow counter. Do not touch it.
- `cfm_purge.lua` / `nginx_bridge_purge.go` purge per-IP state only. Cache
  purge is the generation bump (§10), not an extension of them.

---

## 3. Architecture at a glance

Two tiers, one management model.

```
                     ┌─────────────────────────────────── EDGE (cfm-edge) ──────────────────────────────────┐
  client ──HTTP(S)─► │ server{}:  set $cfm_cache_skip "1";  set $cfm_cache_gen "0";                         │
                     │           (HTTPS server also: set $cfm_micro_conf "";)                               │
                     │                                                                                      │
                     │ ┌ static-asset location (css/js/img/fonts…), both servers ───────┐  TIER A           │
                     │ │ cfm_flow static: cfm-edge itself, no Lua (no cfm.lua)           │  zone cfm_static  │
                     │ │ proxy_cache cfm_static;  valid 200 1h (origin headers win)     │                   │
                     │ └────────────────────────────────────────────────────────────────┘                   │
                     │ ┌ location / (HTTPS): set $cfm_micro_conf "1"; ──────────────────┐  TIER B           │
                     │ │ access_by_lua_file cfm.lua (full enforcement)                  │  (no proxy_cache  │
                     │ │   Step 4 plain allow → micro_gate() → ngx.exec(@cfm_micro_N)   │     here)         │
                     │ └────────────────────────────────────────────────────────────────┘                   │
                     │ ┌ location @cfm_micro_<n>s  ×8  (internal) ──────────────────────┐  TIER B zones     │
                     │ │ proxy_cache cfm_micro_<n>s;  valid 200 <n>s; origin CC off     │                   │
                     │ └────────────────────────────────────────────────────────────────┘                   │
                     │ log phase: micro_note · the log line (cs / cy / cw: §11)                             │
                     │   ▲ /var/lib/cfm/site-cache.policy  (cfm-edge looks every second)                    │
                     │   │ ingest line per request  (/run/cfm/ingest.sock)              ▼                   │
                     └───┼──────────────────────────────────────────────────────────────┼───────────────────┘
                         │                                                              │
                     ┌───┴─────────────────────── DAEMON (internal/webdetector) ────────┴───────────────────┐
                     │ siteCacheStore ←→ /var/lib/cfm/webdetector_site_cache.json · stats store (RAM)       │
                     │ API /api/v1/site-cache/*   CLI cfm webtop site-cache                                 │
                     │ MCP site_cache_status / site_cache_stats                                             │
                     └──────────────────────────────────────────────────────────────────────────────────────┘
```

- **Tier A — static asset cache** (low risk). Caches
  `css/js/map/woff/woff2/ttf/eot/png/jpg/jpeg/gif/webp/ico` by extension, in
  the static-asset location that already skips `cfm.lua`, on both the HTTP and
  HTTPS servers. Assets are rarely per-user. Its rails:
  - nginx itself never stores a `Set-Cookie` or `private` answer;
  - only GET/HEAD is cached;
  - only a 200 is stored;
  - a request with `Authorization` is never served or stored;
  - panel and webmail hosts are skipped.

  It reads no request cookie and looks at the path only for its extension, so
  per-user safety rests on the origin's response headers (§4 residuals, §14).
- **Tier B — micro-cache of anonymous pages** (high risk — this is what broke
  before). Any anonymous GET/HEAD through the HTTPS `location /`, HTML or not.
  Very short TTL, hard gated (§4); a dry run on a node that sets
  `MICRO_CACHE_ENFORCE = 0`. Absorbs bursts on heavy pages (the `myip.gr`
  case).

A vhost may enable Tier A, Tier B, or both.

---

## 4. Safety rails — the never-cache table (absolute, layered)

Enforced on **every** request regardless of the vhost's recipe/TTL. Two layers:
request-time (Lua, `access` phase) and response-time (nginx-native + a thin
`header_filter`).

| Rail | Enforced where | Prevents |
|---|---|---|
| `GET`/`HEAD` only | `proxy_cache_methods` (default) | POST / logins cached |
| Status: **only `200` is stored** | `map $upstream_status $cfm_cache_non200` → `proxy_no_cache` (hard block, beats any origin `Cache-Control`), not just `proxy_cache_valid` | **3xx redirect / SSO loop cached** (the incident that removed CFM's global cache) |
| Response has `Set-Cookie` → never store | Tier A: nginx default (`Set-Cookie` is never in its `proxy_ignore_headers`). Tier B: the micro locations ignore `Set-Cookie` for nginx's own decision and put `$cfm_sc_unsafe` on `proxy_no_cache` instead. It defaults to `"1"` at server level and only `cfm_cache.micro_setcookie_filter` (the HTTPS server's `header_filter_by_lua_block`) clears it, for a response with no `Set-Cookie` or whose `Set-Cookie` headers are ALL tracking cookies (`_fbp`, `_fbc`, `_ga`, `_ga_<ID>`, `_gid`, `_gat` (exact — `_gat_<id>` is not on the list), `_gcl_au/aw/dc/gb/gf/ha/gs`; since 2026-12-15 TikTok `_ttp`, `ttclid`, `ttcsid`, `ttcsid_<code>`, Pinterest `_pin_unauth`, `_epik`, `_derived_epik` and Microsoft UET `_uetsid`, `_uetvid`, `_uetmsclkid`, each from its vendor's cookie table; plus the vhost's own `tracking_cookies`, exact names or `prefix*`, which the edge ignores for any name its request-side session rules, the daemon's session words (`VHOST_TRACKING_SESSION_*`, pinned to `siteCacheTrackingSession*`), the vhost's `auth_cookies` or `cfm_*` match; the header filter strips with the list of the generation that picked the cache key (`micro_policy_for_response`, this feed's or the previous one's), so a refresh mid-request never strips a stored copy with a shorter list; under `strict_cookies` the same names are ignored on the request side, and whose change — or an `auth_cookies` change while it is set — issues a new generation while micro is on: a stored copy keeps the origin's line, which a shorter list would no longer strip on a HIT), which it then strips — on the fetch and on every HIT, since nginx stores the origin's headers. Any other or unreadable cookie keeps `"1"`: not stored, delivered untouched. The filter removes every tracking line from every micro response, whatever else it carries (a stored copy keeps the first fetch's line, and a cookie set before the micro exec must not turn a HIT into "not tracking-only"). Names are read as the browser stores them (`[A-Za-z0-9_-]`, case-sensitive — `_FBP` is not Meta's; only a `__Secure-` / `__Host-` prefix is matched in any case; `_ga_<ID>` only with Google's upper-case id; `_gcl_` only `au/aw/dc/gb/gf/ha/gs`); a line with a `,` in its name-value pair (several cookies joined) is unreadable → unsafe. The micro key is `g$cfm_cache_gen|sc1|…`, so a downgraded conf without the filter never HITs an entry that holds a tracking line. nginx tests `proxy_no_cache` after the header filters ran (`ngx_http_upstream_send_response` sends the header before testing `no_cache`; verified on nginx 1.24 + lua-nginx-module 0.10.26: `_fbp`-only and Google-only pages MISS → HIT with no cookie served; a session, a session + `_fbp`, a cookie without `=`, `_fbp` + `no-store` never stored, cookies delivered; HEAD-first, stale-on-502, lock waiters and a 300 KB body checked in review). Cost, by design: a visitor never gets the server-set `_fbp` / `_ga` from a micro response, so Safari (which caps script-set cookies at 7 days) keeps them shorter, and a Facebook pixel `eventID` rendered into a stored page is shared by the visitors of one TTL. Residual: storing is fail-closed (a filter error leaves `"1"`), but the strip on a HIT is not — a filter error on a HIT, or old Lua against this conf, would deliver the stored entry's tracking line (an analytics id, never a session) for up to the bucket TTL (plus stale-on-error) | user A's session served to user B; one visitor's analytics id handed to everyone (hence the strip) |
| Request carries a **named app-session cookie** → `$cfm_cache_skip=1` (see §4.1 — **allowlist by name**, NOT "any cookie") | Lua cookie-name allowlist | **logged-in users get stale/foreign content** |
| Origin `Cache-Control: private\|no-store\|no-cache` → never store | Tier A: nginx default (not ignored). Tier B: the micro locations set `proxy_ignore_headers Cache-Control Expires X-Accel-Expires` so the TTL is always the site's, and put the shared-cache "do not store" signals back on `proxy_no_cache` through two `volatile` maps: `$cfm_cc_nostore` (`private` / `no-store` / `no-cache` / `s-maxage=0`, anywhere in the header, any case — `no-cache="Set-Cookie"` counts) and `$cfm_xae_nocache` (`X-Accel-Expires` `0` or any absolute `@<time>`). **Deliberately not `max-age=0`**: it is aimed at browsers too, and the common `.htaccess` recipes (H5BP, WP Rocket: `ExpiresByType text/html "access plus 0 seconds"`) send it on every HTML page, so honouring it would switch micro off for exactly the sites it is for; `s-maxage=0` is the shared-cache opt-out and is honoured | origin keeps the final say on *whether* a page is stored; on Tier B not on *how long* (a `max-age=3600` or far-future `Expires` page would otherwise sit in a micro zone for an hour, or for as long as the date says). Residual: a page whose only "do not cache" signal is `max-age=0`, a past or invalid `Expires`, a malformed `Cache-Control` value nginx would refuse (`max-age="60"`, `max-age=-1`) or `Pragma: no-cache` (nginx never read `Pragma`) is micro-cached for the bucket TTL. Stricter the other way: `X-Accel-Expires: 60` + `Cache-Control: no-cache` (natively stored — `X-Accel-Expires` wins) is not stored |
| A response of **5 MB** or more → never micro-stored | `$cfm_micro_too_big` (a `volatile` map on `$upstream_http_content_length`: 7 digits from 5, or 8+) on every micro location's `proxy_no_cache`; `micro_note` marks the key, so the next requests skip micro. Residual: a chunked response (no `Content-Length`) is not caught; the zone's `max_size` bounds it. Tier A has its own 10 MB `$cfm_cache_too_big` | a dynamic download (a PHP-served zip / PDF / export through `location /`) filling a micro zone and evicting its pages |
| Panel hosts/ports (`:2083/:2087/:2096`), webmail hosts, `/.well-known/`, `/acctxfer*`, cPanel/webmail bypass paths → never | The panel ports are separate listeners with no cache location; a plain `/.well-known/` fetch is routed at `cfm.lua` Step 0a1, and Tier B also skips the whole prefix (the rest of it reaches Step 4). cfm-edge skips BOTH tiers for a host with a panel prefix — the `cfm_panel_hosts.lua` list `cfm.lua` and `cfm_panel.lua` share (`cpanel`, `whm`, `webmail`, `webdisk`, `mail`) plus the cache-only service prefixes `autodiscover`, `autoconfig`, `cpcalendars`, `cpcontacts` — whether the policy is a wildcard or the exact host. Tier B also skips `/.well-known/`, `/acctxfer*`, `/wp-admin`, `/administrator/`, `/admin/`, `/sysadmin/`, `/___proxy_subdomain_*`, any path to a PHP script (`.php`, `.php<digit>`, `.phtml`, `.pht`, `.phar` at the end of the path or of a segment — `/index.php/cart` too), `?doing_wp_cron` and `?_envelope` (WordPress REST then moves the response headers — a `Cart-Token` — into the body) | **cPanel / webmail / SSO / AutoSSL broken** |
| Cache key excludes cookies; carries purge generation, **destination IP**, the **listener scheme** and the **scheme the origin is told** | `proxy_cache_key "g$cfm_cache_gen\|$server_addr\|$scheme\|$cf_xfp://$host$request_uri"` (Tier A); the micro locations add a `sc1` marker after the generation, `g$cfm_cache_gen\|sc1\|…` (Set-Cookie row), and `micro_gate` writes the generation behind a Lua key mark, `t2<gen>` (`MICRO_KEY_MARK`, bumped whenever the built-in tracking list grows: a Lua rolled back to a shorter list never HITs a copy holding a tracking line it would not strip) | per-user fragmentation / leakage; **multi-IP poisoning** — the origin is chosen by `$server_addr`, so without it a request to IP B with `Host: victim` stores B's default vhost under victim's key. **Both** schemes, not either: `$scheme` is the listener (:9080 → origin :80, :9043 → origin :443, which Apache may answer from different vhosts — e.g. a domain with no SSL vhost falls back to the IP's default SSL site), `$cf_xfp` is what the origin is told (differs from `$scheme` only behind a trusted peer such as Cloudflare Flexible SSL). Keying on `$cf_xfp` alone let a direct HTTPS client fill an entry that a Cloudflare visitor on :80 then hit (reproduced) |
| Request the **WAF flagged or could not inspect** → never micro-cached | `cfm.lua` sets `ngx.ctx.cfm_no_micro` on a logonly WAF hit (except rules 337 and 531 when nothing else matched) and on a `waf_error` (fail_open); `micro_cache_target()` then returns no target, before `cfm_cache.micro_gate` runs (so the debug stamp may still read `would`). Tier B only | the response to a payload a rule flagged, or one the WAF never saw, served to other visitors. Includes logonly tells with no payload (rule 612, no `Sec-Fetch-*`) |
| Request carries **`Authorization`** → never read, never store | `map $http_authorization $cfm_req_auth` (any non-empty value → `"1"`; a raw predicate would read `Authorization: 0` as false) on `proxy_cache_bypass` **and** `proxy_no_cache` in every cache location; Tier B `micro_decision` also reports `bypass:authorization` and does not route | **basic-auth (cPanel Directory Privacy) / bearer response served to anonymous visitors** — nginx does not bypass on `Authorization` by itself |
| **Forwarded headers pinned** in cache locations | `proxy_set_header X-Forwarded-Host $host;` and `""` (not sent) for `X-Forwarded-Server/-Port/-Scheme/-Protocol/-Prefix/-Ssl/-Uri/-Path`, `X-Host`, `X-Original-Host`, `X-Original-URL`, `X-Original-Uri`, `X-Rewrite-URL`, `Forwarded`, `Front-End-Https`, `X-Url-Scheme`, `X-Scheme`, `X-HTTP-Method(-Override)`, `X-Method-Override`. Applies to **every** request through a cache location, armed vhost or not (all vhosts' static assets use the Tier A location) | cache poisoning — an app building absolute URLs / routes from these writes attacker input into a page cached for everyone. A denylist of the known URL-building headers, not a proof |
| Lock wait set **per tier** | `proxy_cache_lock_timeout 1s` (Tier A) / `5s` (Tier B) | the timeout must outlast the fill, or a cold-key burst all reaches the origin (when it expires every waiter is sent upstream and nothing is stored); yet on an uncacheable key (Set-Cookie / no-store / non-200) waiters queue at 500 ms steps until it expires — nginx has no hit-for-pass. Static files fill in well under 1 s and a popular 404 is the usual uncacheable key → 1 s. HTML can take seconds to render → 5 s, and Tier B remembers its uncacheable keys (next row) |
| Tier B **remembers an uncacheable key** | cfm-edge's log handler (`modules/cfm_cache/src/marks.rs`; with an older one `cfm_cache.micro_note()` in the http-level `log_by_lua`): a micro request that fetched (`MISS`/`EXPIRED`) an answer nginx could not store (non-200, `$cfm_sc_unsafe` — any non-tracking `Set-Cookie` — `$cfm_cc_nostore`, `$cfm_xae_nocache`, a `*` in `Vary` or a `Vary` over 128 bytes) marks `$server_addr\|$scheme\|$cf_xfp://$host$request_uri`, hashed: with SHA-256 and a random key of the node's own in cfm-edge's shared memory (2 MB, 8 places a page can be in, the one asked about least lately goes), with MD5 in `lua_shared_dict cfm_cache_uncacheable` where cfm-edge remembers none; `micro_gate` skips micro for a marked key (debug token `bypass:uncacheable:<why>`, `mwhy="uncacheable:<why>"`: the mark stores why, in cfm-edge's words, e.g. `setcookie:<name>`, `cache-control`, `status:302`; runbook §4 — and the fetch's own debug stamp says `store=no:<why>`), then the next request after the mark probes again. A `MISS` marks for 60 s; an `EXPIRED` refresh (the page changed: it sets a cookie, went private, redirects, 401/403/404/410) takes the old copy out and marks for 60 s too. A 5xx or a request-level 4xx (400, 405, 406, 408, 411-417, 421, 429, 431) is origin trouble or about the request, not the page: on an `EXPIRED` key it **never marks** (the stale copy absorbs it — next row — and any client could provoke one), on a `MISS` it marks for 5 s, the lock timeout (the lock does not spare the origin — every waiter reaches it, as the next filler or when its wait times out — it only delays each visitor up to 5 s; measured on a cold 503 key, 20 req/s: every request reached the origin either way, p50 5.5 s through the lock vs 0.5 s direct). `X-Accel-Buffering: no` (nginx then streams and stores nothing) counts as not storable; an `X-Accel-Redirect` answer is served by an internal redirect and is neither stored nor remembered | the lock queue above: measured on a 1 s page that sets a cookie, 8 concurrent clients finished at 1, 2, 3.5, 4.5, 5.5, 6, 6, 6 s before the mark and all in ~1 s after it. The dict evicts least-recently-used marks when full (a lost mark costs one re-probe); a conf without the dict just does not remember. Residual (like Varnish hit-for-miss): one client's non-storable answer — a UA or language redirect, a cookie, an origin WAF's 403 — skips micro for that URL for everyone until the mark expires, so a client can keep micro off for one URL with a request per mark; the URL is then served as without micro, nothing wrong is stored |
| Tier B: a stale page is not kept alive by refreshes that cannot be stored; a failing origin is | `proxy_cache_background_update off` and `proxy_cache_use_stale updating error timeout http_500 http_502 http_503 http_504` in the micro locations (Tier A keeps background updates on) | with background updates on, an expired page is served stale while a background fetch refreshes it — and when that fetch cannot be stored (the page now sets a cookie, turned 404, went private) the stale copy is served on every request for as long as the key stays warm. Off, the request that finds the page expired fetches it itself and only requests arriving during that fetch get the stale copy; a page-changed answer then marks the key long enough for the copy to age out (previous row), so it is served for one fetch window. An origin that fails — connection error, timeout, or a 500/502/503/504 answer — keeps the stale copy served, the fetching request included (measured, 10 clients on a hot page whose origin answers 503 after 1 s: 4 origin hits and all clients 200 with this, 31 hits and 31 clients 503 when a 5xx marked the key). There is **no bound** on that while the origin keeps failing and the key gets a request within its zone's `inactive` (30-210 s): an intentional 503 (a maintenance page) is not shown on a warm key — purge the vhost, or set `MICRO_CACHE_ENFORCE = 0`, to show it. Other 5xx (501, 505, 507, CloudLinux's 508 "resource limit reached") are outside what nginx's `use_stale` can cover: the request that refreshes gets them, everyone arriving meanwhile the stale copy. A worker killed during a refresh can leave its entry locked stale: nginx then logs `ignore long locked inactive cache entry` every `inactive` until a restart or a hot binary upgrade makes a new zone (a purge only moves the vhost to a new key). The same line comes, harmlessly, from any fetch slower than its zone's `inactive`; runbook §12 tells the two apart |
| Tier B **forwards no forgeable client-IP / geo / hint header** | micro locations: `X-Forwarded-For $remote_addr` (the real client alone — `mod_remoteip` reads it behind 127.0.0.1, so `REMOTE_ADDR` is unchanged), `CF-IPCountry` / `CF-Visitor` only from the trusted peer (`$cfm_cf_ipcountry` / `$cfm_cf_visitor`, the `$cf_xfp` gate), and `True-Client-IP`, `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`, `X-Originating-IP`, `X-ProxyUser-Ip`, `X-Forwarded`, `X-Country-Code`, `HTTPS`, `X-Arr-Ssl`, `X-Proto`, `CloudFront-Forwarded-Proto`, `Surrogate-Capability`, `Proxy` (httpoxy), `Content-Type`, `Content-Encoding` not sent; `X-Real-IP` / `CF-Connecting-IP` are `$remote_addr` (guard-pinned) | WooCommerce geolocation takes `CF-IPCountry` before any IP lookup, PHP helpers read `Client-IP` / the `X-Forwarded-For` prefix, Flexible-SSL snippets read `CF-Visitor`: a direct client choosing any of them would store its forged answer for everyone. The client IP the origin sees is still a residual (above) — the real one |
| Tier B **never forwards a request body** | `proxy_pass_request_body off` + `proxy_set_header Content-Length ""` in every micro location (micro serves only GET/HEAD) | fat-GET poisoning: a body on a GET is not in the key, yet an app may read it — the WordPress REST API reads a JSON body on any method, so `GET /wp-json/wp/v2/posts` with `{"search":…}` in the body would store an attacker-shaped listing for everyone (verified with Content-Length, chunked and HTTP/2 bodies). Tier A keeps forwarding bodies (static files, and a POST to a static-extension URL must keep working) |
| Tier B request rails | `micro_decision`: a `Range` request, `Accept: text/event-stream` and a partial-page request (`X-Requested-With`, `X-PJAX`, `HX-Request`, `Turbo-Frame`, `X-Inertia` present, empty or not — apps answer those with a fragment, usually without `Vary`), a credential-style request header (`Cart-Token`, `WooCommerce-Session`, `X-WP-Nonce`, `X-Api-Key`, `X-Auth-Token`, `X-Access-Token`) and a `Cookie` header over 8 KB bypass; on the response side a micro location never stores an answer that hands out a session token in a header (`$upstream_http_cart_token` / `$upstream_http_woocommerce_session` on `proxy_no_cache`, and cfm-edge says so too, so the key is remembered) — the token-less `GET /wp-json/wc/store/v1/cart` is how a headless WooCommerce client obtains its `Cart-Token`, and a stored one would put every such shopper in one cart. `X-Requested-With` counts with any value: Android WebView (in-app browsers — Facebook, Instagram) sends its app package in it on every request, so that traffic is not micro-cached — an accepted hit-ratio cost, since an app that tests `!empty($_SERVER['HTTP_X_REQUESTED_WITH'])` would otherwise store the fragment it serves them; micro routes only from the HTTPS server's `location /` (the conf sentinel `set $cfm_micro_conf "1"`, `""` by default at server level; `micro_gate` requires `"1"`), never on an internal redirect (`ngx.req.is_internal()`: a named-location redirect keeps the sentinel; a redirect to a URI re-runs the `""` default), and only on an nginx core ≥ 1.23 (older ones expose only the first of several `Cache-Control` headers to the map). `rewrite … last`, `ngx.req.set_uri(…, true)` and every redirect also keep the sentinel, and all of them make the request internal (verified), so the check refuses them; the guard additionally keeps `location /` free of `rewrite` / `try_files` / `error_page` and of `rewrite_by_lua*` (in it, at its server and http level), and of buffering off there or inherited | a micro location buffers, so an SSE stream would be held back until it ends, and the no-buffer PHP/admin and streaming passthroughs would stop streaming; an older live conf (no sentinel) never gets newer Lua's micro routing |
| Encoding rail (both tiers) | `map $http_accept_encoding $cfm_cache_no_ae` on every cache location's `proxy_no_cache`: a response is stored only for a request that accepts `br` or `gzip` (a plain token, or a `q` above zero; `gzip;q=0` is a refusal). The client is still served, a stored compressed copy carries `Vary` so nginx misses and fetches for it, it just never fills the cache. Residual: on a cold key such a request still takes the cache lock (decided before `proxy_no_cache`), so visitors arriving during its fetch wait for it, at most the lock timeout, then fetch themselves; a bypass would avoid it but send these clients to the origin for every stored image too. Not mirrored by `micro_storable` on purpose: such a fetch must not mark the key uncacheable, or any client without `Accept-Encoding` could switch micro off for a URL | LiteSpeed answers a request without `Accept-Encoding` with the identity body and **no `Vary`**; stored, that copy went to every visitor. Measured on orion 2026-11-24: 53% of the bytes of the 150 heaviest compressible URLs were Tier A HITs served uncompressed (a 485 KB css the origin sends as 42 KB of br) |
| `cfm_clearance` is edge-set, not origin | `$cfm_edge_sc` records the edge's own lines; the filter leaves exactly those out of the store decision (§5.5.1) | edge cookie poisoning the cache, or a cleared visitor never cached |

**Residuals (cannot be seen at the edge).** An origin that varies a `200` on
something outside the key **without sending `Vary`** fills the cache with
whatever the first client got — and on a cold key an attacker can choose to be
that client:
- the **client IP** (`Require ip`, cPanel IP Blocker, a per-IP throttle that
  answers 200) — on Tier B also the country a trusted Cloudflare peer reports
  in `CF-IPCountry`, forwarded but not keyed — or **`Referer`** (hotlink
  protection);
- **`User-Agent` / `Accept` / `Accept-Language` / `Accept-Encoding`** and the
  UA-class hints (`Sec-CH-UA-Mobile`, which `wp_is_mobile()` reads first,
  `X-Wap-Profile`, `X-Operamini-Phone-UA`) — mobile themes, WebP negotiation by
  `.htaccess`, language auto-detect, compression — safe only when the origin
  sends `Vary` (nginx then stores one copy per variant; for compression the
  one case the edge can see, a request that accepts none, is closed by the
  encoding rail); the same goes for an
  origin that renders differently for **Google's address space**: Google's
  user-triggered fetchers (Read Aloud, Translate, link previews;
  `google-proxy-*`) are not on the bypass list since 2026-11-24, so they reach
  Step 4 as visitors, and a site cloaking spam for Google's ranges would get
  it micro-cached for visitors for one lifetime (decided: accepted, like the
  UA residual; a crawler of the bypass list has its own keyspace, §5.3);
- on Tier B, a **non-session preference cookie** the app reads server-side: the
  common WordPress consent / age-gate cookies bypass (Cookie Notice
  `cookie_notice_accepted` / `hu-consent`, CookieYes legacy
  `viewed_cookie_policy`, Moove `moove_gdpr_popup`,
  Age Gate `age_gate*` — as do the language / currency
  cookies; CookieYes' `cookielawinfo-checkbox-*` do not, they are set for every
  visitor on the first view), so a consenting or age-verified visitor is served
  uncached (Complianz' `cmplz_*` do not: the site is not sent them, next point); any
  other such cookie of the site goes in the vhost's `auth_cookies`. (A cheaper
  follow-up would key on the value of a short fixed list instead, as WP Rocket's
  "dynamic cookies" do.) WooCommerce Order Attribution's `sbjs_session` (set
  client-side on every page, never read server-side) is exempt from the
  `*_session` rule, or every returning shopper would bypass; so is PixelYourSite's `pys_start_session` (2026-12-29: `true`,
  written by its script alone; read in Pro 12.6.15 and the free 11.4.10, whose PHP asks only whether it is there, for the words of a log
  line). Its `pys_advanced_form_data` (name, email, phone) bypasses: versions up to 11.4.1 (Pro: 12.6.6 does, 12.6.8 does not) print it into the page;
- on Tier B, **Complianz' answer** (`cmplz_*`; decided 2026-12-29: no site should need a setting for it). Such a request may get a
  copy (`cfm_cache_hide_consent on`), and the micro locations send the site its cookies without them
  (`proxy_set_header Cookie $cfm_cache_cookie`; the names that tell other plugins of the answer, `wp_consent_*` and two more, go
  too), so what is stored is the page of a visitor who did not answer. Of 139
  installs on the fleet 105 had a page cache of their own that knows nothing of the answer either. From a visitor who agreed the site takes nothing back for want of the
  consent (`Max-Age=0` for known cookies of ads and statistics: the plugin's shredder); any other deletion keeps the page out. The cost: a
  `[cmplz-consent-area]` stays blocked in a stored page; `auth_cookies` `cmplz_*` opts a site out;
- on Tier B, `woocommerce_recently_viewed` where the site ignores it (`ignore_recently_viewed`; operator, 2026-12-29: per site, off at
  first). The same safeguard as the consent's: `$cfm_cache_cookie` never has it, in any spelling PHP reads as it and whatever
  the policy says (a request may wait for the cache lock while the policy changes), and the answer's own line is taken out.
  Exact name only, never one on `auth_cookies`. The cost: the widget is empty in stored pages;
- on Tier B, a credential in a **custom header** other than the ones that
  bypass (`Cart-Token` — the WooCommerce Store API's headless session, whose
  cart / checkout GETs send no `Cache-Control` before WooCommerce 10.6 —,
  `WooCommerce-Session`, `X-WP-Nonce`, `X-Api-Key`, `X-Auth-Token`,
  `X-Access-Token`), or a page the app switches to a fragment on a header
  outside the bypass list above (the common partial-page headers do bypass);
  on Tier A, request cookies are not consulted at all (§14 — static assets
  rely on the response-side rails);
- on Tier B, what a stored response **replays**: the origin's own headers as
  sent (an `Age`, a `Cache-Control: max-age` — so a browser may keep its copy
  up to one lifetime longer), a per-response CSP nonce, and an
  `Access-Control-Allow-Origin` echoed from the request `Origin` without
  `Vary: Origin` (the first caller's origin for everyone); and a per-visitor
  token a page renders from a cookie the lists do not know (a cookie whose
  name contains `csrf` or `xsrf` bypasses).

Non-200 answers are safe (only-200 rail), so the classic cached-throttle
(`429`/`503`) incident cannot recur; a 200 that depends on who asked can. Do not
arm a vhost whose pages are gated or negotiated that way.

Collateral of the header pinning: behind a proxy that rewrites `Host` and
supplies its own `X-Forwarded-Host`, a micro-armed vhost's cached (anonymous)
pages build absolute URLs from `$host`, while uncached requests through
`location /` still see the proxy's value.

`check_site_cache_config.sh` pins the conf-side rails above in every
`proxy_cache` location of the edge conf, and refuses every other writer of a rail
variable (any `set*` / `map` / `geo` / named capture / inline Lua on a
`$http_*` / `$upstream_http_*` / `$cookie_*` / `$arg_*` variable SHADOWS the
real value, so `map … $http_authorization` would turn the credentialed-request
rail off). What it checks: §13.

`cfm_clearance`-cookie holders (cleared visitors) are still *anonymous* to the
app, and the cookie is on the ignore-list, so they **may** be served
micro-cache; the cache key never varies on the clearance cookie. As built
they are: `cfm.lua`'s Step 2b fast path is a micro entry (§5.5.1), in the
visitor keyspace, besides Step 4 (uncleared but allowed).

### 4.1 Cookie handling — why the challenge cookie does **not** block caching

The easiest way to neuter micro-cache by accident, so it is a first-class
rail. The bypass is **not** "the request has a `Cookie` header". It is a
**positive allowlist of app-session cookie names**, plus an **ignore-list**
that strict mode treats as anonymous (`micro_cookie_verdict` in
`cfm_cache.lua`; the lists are `MICRO_AUTH_*` / `MICRO_IGNORE_*` there):

- **Auth allowlist (bypass):** the PHP / cPanel ecosystem (`PHPSESSID`,
  `wordpress_logged_in_*`, `wordpress_sec_*`, `wp-postpass_*`,
  `comment_author_*`, `woocommerce_*`, `cpsession`, `whmsession`,
  `roundcube_sessid` / `roundcube_sessauth`, `horde*`, `PrestaShop-*`, `WHMCS*`,
  `laravel_session`, `ci_session`, `XSRF-TOKEN`, …), other stacks' sessions,
  the `*_session` / `*_sid` families, any name containing `csrf` / `xsrf`, the
  language / currency cookies and the server-read consent / age-gate cookies
  (§4 residuals) — plus the vhost's own `auth_cookies`.
- **Ignore-list (anonymous; consulted only under `strict_cookies`):**
  `cfm_clearance` and every `cfm_*` cookie, plus common analytics / consent
  cookies (`_ga`, `_gid`, `_gcl_*`, `_fbp`, the IAB `euconsent*` / `__cmp*`,
  …). In the default mode any cookie NOT on the auth allowlist is anonymous
  anyway.

A name is compared as the app reads it: PHP's `.` / space / lone `[` → `_`
and `a[b]` read as `a`, URL-decoded as older PHP and Rack do, `__Host-` /
`__Secure-` prefixes stripped; parsed in linear time; a `Cookie` header over
8 KB is not micro-cached.

So "won't our own challenge-solve cookie stop caching?" — **no**:
`cfm_clearance` is on the ignore-list. An anonymous-but-cleared visitor is
exactly the burst traffic micro-cache exists for; Step 2b is a micro entry
(§5.5.1). Only a **named app session** bypasses.

**The allowlist's blind spot** is an app with an unknown session-cookie name.
Two layers cover it: (1) the **response-side rails** — a page rendered
per-user almost always sends `Set-Cookie` and/or `Cache-Control:
private|no-cache` (WordPress, Woo, Laravel, Roundcube all do), and both force
"do not store"; (2) the per-vhost **`strict_cookies`** flag, which bypasses on
any cookie not on the ignore-list — max safety, at the cost of not caching
visitors with a stray analytics cookie. Default is the allowlist; strict is
opt-in. This is the trade-off of the classic nginx WordPress micro-cache
recipe, tuned for the cPanel fleet.

**Validate it with the debug stamp**, not guesses: on a micro-armed vhost
`X-CFM-Cache: … microcache=bypass:auth:<cookie>` / `bypass:strict:<cookie>`
names the cookie that declined a request (§11.3; runbook §4). The §11
counters do **not** show it: a request the cookie rails decline never reaches
a cache location, so it is not counted (BYPASS counts something else, §11.1).

Tier A does not consult this allowlist at all (`cfm_flow` does not read
`strict_cookies` / `auth_cookies`); decision and residual in §14. In dry run
(`MICRO_CACHE_ENFORCE = 0`) the Tier B verdict only shows on the debug stamp
(`microcache=would/<n>s` | `microcache=bypass:<reason>`).

---

## 5. Edge mechanics

### 5.1 Cache zones — declared once, inert until used

`proxy_cache_path` must live in `http{}`. Declaring a zone caches nothing; a
zone only bites when a location activates `proxy_cache` **and** the bypass
gate allows it. Declared in the edge conf, under
`/var/cache/nginx/cfm_*` (the dirs the daemon and `scripts/cfm-cache-dirs.sh`
create):

```nginx
# Static (disk): one zone
proxy_cache_path /var/cache/nginx/cfm_static      levels=1:2 keys_zone=cfm_static:20m    max_size=10g  min_free=2g inactive=7d   use_temp_path=off;
# Micro (on disk): four tiers by the longest lifetime in them — cfm_cache.lua MICRO_BUCKETS
cfm_cache_keep on;   # each site's own lifetime (§5.4); a cfm-edge without it refuses this conf
proxy_cache_path /var/cache/nginx/cfm_micro_60s    levels=1:2 keys_zone=cfm_micro_60s:20m    max_size=2g min_free=2g inactive=120s   use_temp_path=off;
proxy_cache_path /var/cache/nginx/cfm_micro_300s   levels=1:2 keys_zone=cfm_micro_300s:20m   max_size=2g min_free=2g inactive=420s   use_temp_path=off;
proxy_cache_path /var/cache/nginx/cfm_micro_3600s  levels=1:2 keys_zone=cfm_micro_3600s:20m  max_size=3g min_free=2g inactive=7200s  use_temp_path=off;
proxy_cache_path /var/cache/nginx/cfm_micro_86400s levels=1:2 keys_zone=cfm_micro_86400s:20m max_size=3g min_free=2g inactive=90000s use_temp_path=off;
```

Tier A has one zone and follows the origin's headers (§5.4); per-TTL static
zones were not built.

**Disk rails.** The Tier A key carries the query string (asset versions ride
on `?ver=`), so every distinct query was a new full object on disk, and a HEAD
(nginx fetches it as a GET) or an aborted GET still stored the whole file. So
every zone keeps `min_free=2g` (the cache manager evicts while the filesystem
has less than 2 GB free), and the Tier A locations add
`proxy_cache_min_uses 2` (a key is stored on its second request: a one-off
random query never reaches the disk) and `$cfm_cache_too_big` on
`proxy_no_cache` (a `Content-Length` of 10 MB or more is never stored; big
media already streams uncached through the passthrough location). The guard
pins all three.

These bound the write amplification; they do not close it: `min_free` is
sampled about every 10 s (a fast fill can overshoot by ~1 GB); a response
without `Content-Length` (chunked compression) is not capped; two tiny
requests (two HEADs, two `Range: bytes=0-0`) still store a full object, once
per `Accept-Encoding` variant; Tier B has no size cap or `min_uses` (bounded
by its zones' `max_size`); random-query keys still take `keys_zone` slots. A
per-vhost fill budget would bound the write rate whatever the headers — not
built (§14).

Each cache location also carries the **anti-stampede** set (§5.6):
`proxy_cache_lock on;`, `proxy_cache_use_stale updating error timeout;`
(Tier B adds `http_500 http_502 http_503 http_504`),
`proxy_cache_background_update on;` (Tier B: `off`, §4) — plus
`proxy_cache_bypass $cfm_cache_skip $cfm_req_auth;` / `proxy_no_cache
$cfm_cache_skip $cfm_cache_non200 $cfm_req_auth …;` (§0, §4) and the key of
§4 (Tier A `g$cfm_cache_gen|$server_addr|$scheme|$cf_xfp://$host$request_uri`,
Tier B the same with `sc1|` after the generation). The guard pins every one.

### 5.2 Per-request decision: cfm-edge's own table

Cache policy is per vhost, low cardinality, so the edge has the whole table and each request is a local lookup: no RPC
on the hot path. The daemon writes `/var/lib/cfm/site-cache.policy` when a policy changes (a spare in `/run/cfm` while
the disk is full); `cfm_cache_policy` in the conf has each worker of cfm-edge look at it once a second. A file it cannot read
leaves the last one in place (`edge_health` `native-cache`). `cfm_cache.lua` asks through the
`cfm_cache_*_v1` functions; its entry points are `micro_gate`, `note_skip`, `micro_setcookie_filter`,
`micro_note`, `observe` and `stats`. No answer is "do not cache". The second, the third and `observe` stand back where cfm-edge did their work
(`$cfm_cache_answers` is `done`).

### 5.3 Insertion points in `cfm.lua`

Micro-cache (Tier B) is decided at the **allow-return**, after all
enforcement: **Step 4** and the **Step 2b clearance fast path** (§5.5.1:
after the WAF, visitor keyspace, only on a conf that declares `$cfm_edge_sc`),
plus the **Step 0
static bypass for a crawler** of the bypass list (kind `1`: Google, Bing,
Apple, DuckDuckGo, Skroutz, …; a CDN `2` is never cached there).
`cfm_micro_entry_structure_test.lua` pins both. The crawler entry is safe
before the WAF because nothing below Step 0 applies to a bypassed client
anyway, and because a crawler gets its **own keyspace**: `micro_gate("crawler")`
prefixes the purge generation (`gc<gen>|…` against a visitor's `g<gen>|…`),
so a page an origin renders for a crawler (an SEO prerender, a hacked site's
spam cloaked for Googlebot) never reaches a visitor, nor a visitor's page a
crawler, and a purge still drops both. A crawler a vhost lockdown holds goes
through the steps and keeps the crawler keyspace at Step 4. Crawlers that are
not on the bypass list (Meta, Amazon, the AI crawlers) are ordinary clients
and reach Step 4 like a visitor (visitor keyspace). Step 4 is after Step 0a1 (the
`/.well-known/` carve-out for a plain fetch), so ACME/DCV is never cached; the
rest of the prefix reaches Step 4 and is refused by the `MICRO_PATH_PREFIX`
rail. `micro_cache_target()` calls `cfm_cache.micro_gate()` under a pcall;
`micro_gate` applies the §4 rails and, on a cache decision, sets

```lua
ngx.var.cfm_cache_skip = "0"
ngx.var.cfm_cache_gen  = "t2" .. gen
return "@cfm_micro_" .. bucket .. "s"   -- cfm.lua then: return ngx.exec(target)
```

HTTPS only (the micro locations live in the HTTPS server), only from the
`location /` carrying the `$cfm_micro_conf "1"` sentinel, never on an internal
redirect, and only while `MICRO_CACHE_ENFORCE = 1`.

Static (Tier A) is decided in the static-asset location, which skips all of
`cfm.lua` for a read (any method but GET / HEAD / OPTIONS leaves for
`@cfm_static_write`, uncached, through `cfm.lua`). cfm-edge does it
(`cfm_flow static @cfm_static_write;`, its `NATIVE-FLOW.md`; the Lua of before is in `edge-native/0022-static-files`): the edge
ban, then the site's policy — no WAF, no decision RPC, no Lua. With `SITE_CACHE = 0` the daemon's file says of
every site that its static files are not cached. For an armed static tier (not a panel host) it sets
`$cfm_cache_skip = "0"` and `$cfm_cache_gen`.

### 5.4 TTL model

`proxy_cache_valid` is a per-location directive that is **not** variablizable, so
until 2026-12-29 each lifetime was a zone and a location of its own (seven buckets, 5 to 300 s). nginx
sends an answer's headers *before* it works out how long the copy is valid, and keeps a time that is
already set: cfm-edge sets it there (`cfm_cache_keep_v1`, called by `cfm_cache.lua`
from the header filter), any from 5 s to 24 h.

- **Tiers:** `MICRO_BUCKETS = {60, 300, 3600, 86400}` s in `cfm_cache.lua`: a zone
  `cfm_micro_<n>s` and an internal location `@cfm_micro_<n>s` each, a lifetime in the first that may
  hold it. Four and not one because of `proxy_cache_use_stale updating`: whoever comes while a page is
  fetched again gets the old copy, however old, and only a zone's `inactive` bounds that (at most twice
  the tier's longest lifetime; the guard checks it). The locations' own
  `proxy_cache_valid 200 5s` is what a page gets when nobody set its time.
- **Another lifetime is a new generation**: a stored page keeps the one it was stored with.
- **An old copy whose page may not be stored any more goes** (`cfm_cache_drop_v1`: a new cookie,
  `private`, a 404), not for an origin in trouble. Its key's mark is the ordinary one.
- **Version skew:** the conf says its largest tier in `$cfm_micro_max`. With another one than the Lua's (the package
  deploys the conf only when `-t` passes) no page is cached until the conf is deployed.
- **TTL source:** only the micro tier's `ttl` (`--micro-ttl`); a recipe name
  does not set it. It is read with the units the daemon accepts (`s`/`m`/`h`/`d`, an optional
  leading `+`), as 5 s at least and 24 h at most; an empty or unparseable one is 5 s. A change
  needs no reload.
- **Static:** one zone, the origin's `Cache-Control` / `Expires` with a
  `proxy_cache_valid 200 1h` fallback. `cfm_flow` reads only the static
  tier's `on`: the stored static recipe and TTL are **labels** (the CLI and
  MCP descriptions say so). Static TTL buckets and a forced
  `Cache-Control: public, immutable` were not built.

### 5.4.1 Old copy, auto-purge, one row for two names (S4, 2026-12-29)

- **`micro.stale`**: for so long after the lifetime whoever comes gets the old copy at once and the new page is fetched
  behind (cfm-edge `cfm_cache_old_v1`). The fetch is a subrequest that shares the visitor's nginx variables,
  so `micro_setcookie_filter` puts `$cfm_sc_unsafe` back to `"1"` each time it runs: what it said of
  the copy must not let the fetched page's own cookie be stored. An answer that may not be
  stored takes the old copy with it (§5.4). `proxy_cache_background_update` stays off for the
  locations: only a vhost that asked has this.
- **`auto_purge`** (`site_cache_autopurge.go`): `saves` or `orders`; the edge's `$cfm_cache_wrote` in the ingest line (`cw`).
  It issues `page_generation`, the pages' version; the static files keep the site's. Whoever fakes a
  save empties a cache at most once in 10 s, and is shown nothing.
- **`www.x` and `x`** (`twinLocked`): the feed has a second row for the other name of an armed exact host, with the same
  generation, unless something stored speaks of that name: a row of its own, one this build cannot load, or any
  wildcard over it. Stats and history are the owner's row.
- **History** (`site_cache_history.go`): counted from the ingest lines (`cs`, `cy`), by the hour for 48 hours and the UTC day for 30.

### 5.5 Open edge items

1. **§5.5.1 Clearance-cookie ordering — CLOSED (2026-11-24).** Step 2b is a
   micro entry. The edge-set `cfm_clearance` refresh
   (`refresh_clearance_cookie` → `append_set_cookie`, `ngx.header` in the
   access phase) survives the `ngx.exec` to `@cfm_micro_<n>s`, HIT included.
   It used to keep `$cfm_sc_unsafe` at `"1"` (the filter reads
   `headers_out`), so nothing a cleared visitor fetched was stored. Now
   `append_set_cookie` records each edge line in `$cfm_edge_sc` (`"\n"`-joined;
   a variable survives the exec, `ngx.ctx` does not), and
   `micro_setcookie_filter` leaves exactly those lines out of the decision;
   `micro_note` reads the same variable. Measured on nginx 1.24 +
   lua-nginx-module 0.10.26 with the real `cfm_cache.lua`, three visitors with
   three clearance values: a plain page and one with `_ga` → MISS, then HIT
   for the others, each with only **their own** `cfm_clearance` (and a
   visitor with none gets the HIT with none); `PHPSESSID` and an
   origin-set `cfm_clearance` (not the edge's exact line) are never stored;
   no cache file holds a clearance value (nginx stores the origin's headers,
   never `headers_out`). A conf without `$cfm_edge_sc` keeps Step 2b out of
   micro (`mwhy=clearance`).
2. **Origin keepalive — OPEN.** Caching sits in front of the origin whatever
   the origin's kept connections; 443 `proxy_ssl_session_reuse off` is
   unaffected. HIT/MISS accounting with keepalive armed is not yet checked on
   a live edge.
3. **`Vary: Cookie` — not built.** Only `Vary: *` or a `Vary` over 128 bytes
   is treated as unstorable (`micro_storable`); any other `Vary`, `Cookie`
   included, gets nginx's native per-variant keying. A cookie that picks a
   variant is already a bypass when it is a session cookie (§4.1). Forcing a
   bypass on `Vary: Cookie` is the open idea.

### 5.6 Performance — this must LOWER CPU, not raise it

The point is fewer origin round-trips, so the machinery must never become the
cost:

- **Invariant 1 — zero per-request daemon RPC.** A cache decision is one
  per-worker table lookup (`cfm_cache.policy_for`); the table is pulled in a
  timer (§5.2). No request ever waits on the daemon.
- **Invariant 2 — near-zero cost when unused.** A `has_any` flag gates both
  tiers: with `SITE_CACHE = 0` or no armed vhost, the static-location gate and
  the Step 4 hook return on one boolean (while cfm-edge's rules are compared, or
  decide, after one lookup of the host there).
  A node that does not use caching pays nothing.
- **Invariant 3 — the request path never blocks on the daemon.** A failed,
  slow or absent pull keeps the last table, or (never pulled) leaves caching
  off. Each pull is one unix-socket request (`Connection: close`, 200 ms
  timeouts) in a timer; there is no circuit breaker.

**Anti-stampede is the actual CPU win.** Under a burst on a heavy page the
origin sees ~one request per TTL window (one filler; everyone else served
stale or briefly queued) instead of N/s of PHP. That holds only while
`proxy_cache_lock_timeout` outlasts the fill: when the wait expires every
waiter goes to the origin and nothing it fetches is stored. Tier B uses 5 s (a
2.5 s render under a cold 20-client burst: 1 origin hit with 5 s, 20 with
1 s — measured), Tier A 1 s. The cost of 5 s is the uncacheable-key queue,
and it is **sustained**: a page that sets a cookie on every anonymous
response (Laravel, PHP `session_start`) is uncacheable on every request, so
under steady concurrency its clients are served one per 500 ms (measured: 10
clients on a 0.3 s Set-Cookie page — 270 requests in ~8 s uncached, 45
through a 5 s-lock micro location). Hence Tier B remembers an uncacheable key
(§4) and only the requests arriving during one probe queue.

**Per-request cost (caching ON for a vhost):**

| Cost | Magnitude | Notes |
|---|---|---|
| policy lookup (cfm-edge's per-worker table) | µs | |
| cache key md5 + lookup | µs | nginx-native, only in cache locations |
| counting | in the daemon, from the log line | §11 |
| **on HIT** | **− origin round-trip, − PHP exec** | the saving |
| on MISS | + key hash + store | trivial vs the origin fetch it wraps |

**Disk vs RAM.** `use_temp_path=off` avoids a cross-filesystem rename. The
micro zones could sit on tmpfs; as built every zone is on disk under
`/var/cache/nginx` (nothing provisions a tmpfs).

### 5.7 Tier B readiness — on-box checklist (a node's first micro vhost, or a new kind of app)

`MICRO_CACHE_ENFORCE` shipped `0` until this passed on a live vhost
(infected.gr, a WordPress blog on virgo, 2026-09-23); it has defaulted to `1`
since, so arming a vhost's micro tier is what turns it on. Run this on a
node's first micro vhost (a site you control). For a new kind of app (a shop,
a membership site) follow runbook §7: arm it `--strict-cookies`, find its
session cookies with the debug stamp, add them with `--auth-cookies`, then run
steps 5–7 here. Who never takes the micro path: requests from loopback, the
box's own IPs and `IGNORE_IPS` / `IGNORE_NETS` (they bypass
`cfm.lua` at Step 0a), the verified-crawler prefixes of
`challenge_waf_bypass.conf` (`$cfm_bypass_ip`, Step 0), any other request an
earlier step allows outright (a plain `/.well-known/` fetch at Step 0a1, …),
— micro serves the Step 4 plain allows and the Step 2b clearance holders (and
the crawler entry, §5.3). So the debug stamp, from the box, shows
the would-cache verdict; the served verdict comes from a **public-IP client
with no `cfm_clearance`** (e.g. `curl` without a cookie jar), read in the edge
access log (`ucache=` and `up=cfm_apache_micro` vs `up=cfm_apache`).

1. **The live conf carries the Tier B rails** (the reference conf ships them;
   a live conf edited by hand may not). In the live conf
   (`/etc/cfm-edge/nginx.conf`):
   `set $cfm_micro_conf "1";` once (in the HTTPS `location /`) and
   `set $cfm_micro_conf "";` once (its server level),
   `cfm_cache_keep on;`, `proxy_cache_background_update off;` once per tier (four), `lua_shared_dict
   cfm_cache_uncacheable`, the `$cfm_cc_nostore`, `$cfm_xae_nocache` and
   `$cfm_micro_too_big` maps;
   the nginx core is ≥ 1.23 (`cfm-edge -V`); then `-t` and a
   reload. Without the sentinel micro never routes (fail-safe), whatever the
   knob says.
2. **Arm micro on the test vhost, strict:**
   `cfm webtop site-cache set <host> --micro micro_safe --micro-ttl 5s --strict-cookies`.
   Enforce is on by default, so strict mode (any cookie not on the ignore list
   bypasses) keeps visitors with a session out of the cache while you check.
3. **Verdicts from the box** (they read the same with or without enforce), against the edge's HTTPS listener :9043
   on the vhost's own IP (so the origin answers from that vhost):
   `curl -sk -o /dev/null -D - -H 'X-CFM-Cache-Debug: 1' -H 'Accept-Encoding: gzip, br' --resolve <host>:9043:<vhost-ip> https://<host>:9043/`
   shows `microcache=would/5s`; add `-H 'Cookie: wordpress_logged_in_x=1'` →
   `bypass:auth:…`; `/wp-login.php` or `/?doing_wp_cron=1` → `bypass:path`;
   `-H 'Range: bytes=0-10'` → `bypass:range`; `webmail.<domain>` (if armed by a
   wildcard) → `bypass:panel`.
4. **Cookies, then enforce:** each session cookie of the app, sent on its own,
   must say `bypass:auth:<name>`; one that says `bypass:strict:<name>` goes into
   `--auth-cookies` (runbook §7). Then drop strict (`--no-strict-cookies`) or
   keep it. `MICRO_CACHE_ENFORCE` must be `1` (the default) for steps 5–7; the
   daemon applies an edited `detectors.conf` on its own within a few seconds (it
   polls the file) and the edge picks it up ~10 s later (no proxy reload).
5. **From the outside client**, request a plain page three times: the access
   log shows `ucache="MISS"` then `"HIT"`, `up=cfm_apache_micro`. `cfm webtop
   site-cache stats <host>` counts the HITs (by tier: `history <host>`).
6. **Remembered-uncacheable:** a page that cannot be stored (one that sets
   a cookie, or WooCommerce `/cart/`, which sends no-cache headers) twice
   from outside: first
   `ucache="MISS"`, then `ucache="-"` with `up=cfm_apache` (served direct) for
   ~60 s. No request on it should take seconds longer than the page renders.
   (Marks are per destination IP: a debug request to another IP does not see
   them.)
7. **Logged-in visitor:** log in to `/wp-admin/` from an outside browser and
   browse the front pages: `up=cfm_apache` / `ucache="-"` on every one
   (bypass), the admin bar shows, no anonymous copy is served; log out →
   anonymous pages are HITs again. (A browser that passed a challenge holds
   `cfm_clearance` and never takes the micro path: use a fresh profile.)
8. **Origin TTL is not honoured:** a page with a long `Cache-Control: max-age`
   still shows `ucache="EXPIRED"` after the TTL.
9. **Error log clean:** no `cfm_cache` / Lua errors and no `using
   uninitialized variable` warnings in the edge error log (a debug request of
   yours that the edge itself rejects with a 400 logs one; that is not it).
10. **Roll back** at any point: `MICRO_CACHE_ENFORCE = 0` (~15 s after the save), and
    `cfm webtop site-cache purge <host>` if something wrong got cached — also
    to show a maintenance / 5xx page instead of the last good copy (a failing
    origin keeps the stale copy served), and for an entry stuck stale after a
    worker crash (§4).

## 6. Data model (the per-vhost store)

`siteCacheStore` in `internal/webdetector/site_cache.go`, JSON at
`/var/lib/cfm/webdetector_site_cache.json` (knob `SITE_CACHE_STORE_PATH`; mode
0600; at most 5000 entries), write-through with atomic save (the mechanics of
`http3_overrides_store.go`), plus the freezing of rows it cannot load
(below). One entry per vhost, with **independent per-tier sub-policies**:

```jsonc
{
  "host": "myip.gr",
  "scope_hosts": ["myip.gr"],          // audit only: [host] if a scoped token created it, absent if an admin did
  "generation": 1758585600123,           // wall-clock ms, replaced by Purge (§10); part of the cache key
  "static": { "enabled": true,  "recipe": "static_aggressive", "ttl": "7d" },  // recipe/ttl: labels at the edge (§5.4)
  "micro":  { "enabled": false, "recipe": "micro_safe",        "ttl": "5s" },  // 5 s to 24 h (§5.4)
  "strict_cookies": false,               // §4.1: bypass on ANY non-ignored cookie
  "auth_cookies": [],                    // §4.1: per-vhost extra app-session cookie names
  "tracking_cookies": [],                // §4 Set-Cookie row: per-vhost extra tracking cookies (micro), exact or prefix*
  "ignore_recently_viewed": false,       // §4: WooCommerce's "recently viewed" cookie keeps no page out (micro); not for a wildcard
  "created_at": "2026-09-21T...", "updated_at": "2026-09-21T..."
}
```

**Generation.** It is in the cache key (§4, via the Lua-set `$cfm_cache_gen`),
so a purge is a generation change: old keys become unreachable and age out
under `inactive`, no filesystem walk. A value must **never be issued twice**
(a remove + re-add that reused one turned still-on-disk objects back into
HITs, undoing a purge). So a new or purged generation is the **wall clock in
ms**, bumped past every generation the store has issued or loaded
(`nextGenerationLocked`) — unique store-wide, so an exact host never shares a
key space with its covering wildcard. Milliseconds because the edge renders
it with Lua `tostring` (`%.14g`), exact only below 1e14. It is not
client-settable. The high-water mark is rebuilt from stored entries on
restart, so a repeat needs the clock to step back (VM restore, boot before
NTP) onto a removed host's exact last value. On load a generation below 1e12
(a legacy counter) or at/above 1e14 is reissued once and the file rewritten.

**`scope_hosts`** records only WHO first enabled caching: exactly `[host]`
when a scoped token created the policy, absent when an admin did, kept across
edits. (It used to hold the token's whole vhost allowlist, which showed a
tenant's domain list to other tenants; legacy entries are trimmed on load and
the file rewritten, as for a stored `:port` or a duplicate host.) Access is
gated by the live token scope at the API, never by this field.

**What the edge gets (`PolicyFeed`) and wildcards.** It has every vhost
with an armed tier: exact hosts first, then `*.suffix` wildcards most
specific (longest) first — cfm-edge takes the most specific, so `x.shop.example.com` gets `*.shop.example.com`
over `*.example.com`. An all-off EXACT host that an armed wildcard covers is
sent as an **opt-out row** (no tier): the exact match wins, so that host
caches nothing — a tenant can opt its vhost out of an admin wildcard. An
all-off narrower wildcard under a broader armed one is an opt-out row too; an
all-off entry nothing armed covers is left out.

**Off vs remove.** Under an armed wildcard the two ways to stop caching
differ:

- **off** (CLI `off`/`disable`; API `set` with both tiers `enabled:false`)
  keeps an all-off entry: the host (or every host under a narrower wildcard)
  is never cached.
- **remove** (CLI `remove`/`rm`; API `remove`) deletes the entry: the host is
  uncached unless an armed wildcard covers it, which then applies.

**Re-arming issues a fresh generation** — static off → on, or micro off → on
with the recipe it kept while off. A tier is often turned off BECAUSE
something wrong got cached (a per-user asset or page, §14), and its zone may
still hold — and, through `use_stale`, serve — those objects. Both tiers share
the generation, so re-arming one also starts the other from an empty cache (a
refill, never a wrong answer). A FIRST micro enable (no stored recipe) keeps
the static cache. Turning a tier off, or any other change, keeps the
generation; so does the `SITE_CACHE = 0` panic button (incident order:
runbook §8, and §10 here).

**Rows this build cannot load** — a recipe or field from a newer build (any
unknown field freezes a row, so a newer build's safety setting is never
ignored after a downgrade), or a malformed hand edit — are kept in the file
as stored and never served. They FAIL CLOSED: the host (when the edge can
match it) is an opt-out (a frozen wildcard: every sub-host with no more
specific policy), so a covering armed wildcard does not start caching it.
`list` names them under `unloadable` (scope-filtered); `get`/`purge` say why
there is no row; a purge does not reach them. A `set` that would arm such a
host is refused (a merge would drop the stored cookie settings); `remove`
deletes it, and any `set` (incl. `off`) replaces it in the same save. Because
any unknown field freezes a row, **a new field must be `omitempty` with its
zero value meaning the old behaviour** — or a downgrade uncaches every vhost.

**`set` rules.** A tier's recipe cannot be cleared through `set` (disable the
tier instead): a disabled tier keeps its recipe, which is how a re-enable
knows to start a fresh generation. Because an all-off entry changes what a
covering wildcard does, `set` creates a NEW all-off entry only when it turns
both tiers off explicitly; a `set` that would merely stage a TTL or a cookie
setting for an unconfigured host is rejected. Hosts carry no `:port` (the
edge strips it from the request Host and the feed): a new policy with a port
is rejected, a stored one normalized.

**Host and cookie validation.** A host is an exact DNS-style name or one
leading `*.` over one: labels of 1-63 characters from `[a-z0-9_-]`, not
starting or ending with `-`, at most 253 characters; an internationalized
name in its punycode (`xn--`) form. A wildcard needs at least two labels
after `*.` (`*.com` would arm every `.com` vhost). A stored row whose host
fails these rules is frozen like any unloadable row (still an opt-out when
the edge can match its host), and `remove <that host>` deletes it (`off`
cannot: the host is invalid for a new policy). `auth_cookies`: at most 32
names of at most 256 bytes; the edge takes a cookie's name up to `=` or
whitespace in a `;`-split pair, so a name with whitespace, `=`, `;` or a
control character could never match and is rejected, as is a 33rd name.
`tracking_cookies`: at most 32 entries, each `[A-Za-z0-9_-]` (at most 128
bytes, as the edge reads a `Set-Cookie` name) or `prefix*` (a prefix of at
least 3); case-sensitive, deduplicated as given; no `__Host-` / `__Secure-`
prefix (the edge strips it); refused when it looks like a session cookie
(`siteCacheTrackingSessionWords`, a `sess` / `wp_` / `wp-` start, a `_session`
/ `_sid` end) or is on the vhost's `auth_cookies`. The edge's own rule is the
real guard (`setcookie_vhost_tracking`): it never treats as tracking a name
its request-side session lists, the vhost's `auth_cookies` or `cfm_*` match.
`cmplz_*` (Complianz) may be listed too, and need not be (§4).
Names are deduplicated case-insensitively as the edge compares them (ASCII
only). Anything else is accepted, RFC 6265 token or not (PHP array cookies
such as `cart[id]`, commas, quotes). A stored row with a name the edge cannot
match freezes on upgrade — fail closed until the name is fixed.

---

## 7. Management surfaces

### 7.1 HTTP API (`/api/v1`, rows in `apiRoutes()` in `http_api.go`)

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/v1/site-cache/list` | scope-filtered; every stored entry (armed, and all-off opt-outs), sorted by host; `unloadable` names hosts whose stored row this build cannot load (treated as opted out, §6); `switches` is the node's `{site_cache, micro_cache_enforce}` as last handed to the edge (§12), returned to every caller (node-wide, not tenant data) |
| GET  | `/api/v1/site-cache/get?host=` | one vhost |
| POST | `/api/v1/site-cache/set` | `requirePOST`; **merge**-upsert (host in body); scoped→own host only. One entry per vhost, so a single upsert replaces the add/update pair — the host is the immutable key. Only the fields present change (`{"host":"x","micro":{"ttl":"30s"}}` retunes one TTL and keeps the static tier and cookie settings; `enabled:false`, `strict_cookies:false`, `ignore_recently_viewed:false` and an empty `auth_cookies` / `tracking_cookies` list are applied, JSON `null` keeps); a new host must enable a tier or turn BOTH tiers off (an opt-out, §6). `scope_hosts` comes from the token (§6) |
| POST | `/api/v1/site-cache/remove?host=` | deletes the vhost's policy (host in the query, not the body); the host then follows a covering armed wildcard (§6 "Off vs remove") |
| POST | `/api/v1/site-cache/purge?host=[&path=]` \| `?all=1` | per-vhost → `{"status":"ok","generation":N}`; `?all=1` (admin only) → `{"status":"ok","purged":N}` (N counts opt-out entries too) |
| GET  | `/api/v1/site-cache/history[?host=][&hours=1..720]` | what the cache gave, per site, tier, people and bots (§5.4.1); scope as stats; `?host=` adds `points`; `sites`: every site with the page cache on, its state and next step (§11.2) |
| GET  | `/api/v1/site-cache/stats[?host=]` | per-vhost cache stats (§11) → `{rows:[…]}`, scope-filtered (own vhosts / all); `?host=` resolves like the edge (§11.3) |

Prefix `site-cache` added to `SharedAPIPrefixes()` so the shared apiserver
proxies it to the engine mux. Never a bare `mux.HandleFunc` (a prefix-coverage
test walks the table). **Lifecycle audit:** every authenticated set / remove /
purge / purge-all that names a host (or all) — including those refused for
scope, admin-only or validation; not unauthenticated calls, nor a body that
fails before naming a host — writes
one `[site_cache] action=… host=… result=ok|notfound|rejected|denied
actor=admin|scoped:<hosts> remote=… detail=…` line to `cfm.log`
(`logSiteCacheAudit`; the handlers are the single choke point: the CLI goes
through this API and the MCP tools only read).

### 7.2 CLI (`cfm webtop site-cache …`)

`case "site-cache", "cache":` in the `webtop` dispatch (`cli.go`), implemented
in `internal/webdetector/cli_site_cache.go` over the JSON API (through
`internal/clihttp`):

```
cfm webtop site-cache list
cfm webtop site-cache get <host>
cfm webtop site-cache set <host> [--static RECIPE|off] [--micro RECIPE|off] [--static-ttl D] [--micro-ttl D]
                                  [--strict-cookies|--no-strict-cookies] [--auth-cookies a,b|--no-auth-cookies]
                                  [--ignore-recently-viewed|--no-ignore-recently-viewed]
                                  # sends ONLY the flags given (merge)
cfm webtop site-cache off <host>          # both tiers off, kept: an opt-out (alias: disable)
cfm webtop site-cache remove <host>       # delete the policy; follows a covering wildcard (alias: rm)
cfm webtop site-cache purge <host>        # or: purge --all
cfm webtop site-cache stats [host]        # hit-ratio + HIT/MISS/BYPASS breakdown
```

### 7.3 cfm-admin page "Site cache"

`/cfm-admin/webdetector/site-cache/`, under "Policy" ("Site cache for
<host>" in the Ctrl-K palette; `?vhost=` opens that site). A
directory-routed page; files in §15. Its words are **Files** (the static tier) and **Pages** (the micro tier). One of three
views is open, and the address says which (`?site=<host>`, `?tool=<key>`; Back works):

- **the list** (`site-cache-overview-model.js`): one row and one step for each site known here, in tabs "Need a look", "On", "Worth a
  trial", "All". What a site gains and the step are the daemon's (`site_cache_advice.go`); the page shortens the words and adds two
  things of its own: a site whose pages take 3 s or more ("a cache does not fix that"), and which candidates are worth a trial (over a
  day: 200 pages of people, 20 % that could be copies, 1 hour of the site's time saved). A scoped caller gets the two switches in each row instead;
- **one site**: the next step, the switches (Files, Pages, how fresh, empty it when I save), what it gives; folded below, the reasons
  one by one, all the other numbers (by the hour, bots, data), and **Advanced**, the whole editor, which always holds the open site;
- **the tools**: all settings (the policy table, Purge all), what it gave, cookies in the way, trials and candidates, live counts, the
  recipes (§8), the rules and the node's switches; for an admin also the §11.3 debug-stamp `curl` (it runs on the server).

Nothing the page can tell is dropped when it is simplified: what leaves the front goes under Advanced, More or Tools (operator,
2026-12-31). When the page cannot tell the node's switches it says to treat an armed micro tier as live.

**Saves are merge patches carrying only what the operator decided** (§6): a
new policy sends only the tiers turned on (both off explicitly for an
opt-out) and the cookie settings when set; an edit sends only the fields that
differ from the policy it loaded; a tier's recipe / TTL go only while it is
on, never the static TTL label. A new-policy form over an existing or
unloadable host, or before the list loaded, is refused; an edit whose policy
changed meanwhile is reloaded if untouched, flagged if not. **Never make a
save resend the whole form:** that silently reverted a concurrent cookie-rail
change, and a new-policy form over an existing host switched its caching off.
Turning the micro tier on asks for confirmation unless the node is known to
be in a dry run.

**Pages for a scoped caller need a trial first** (operator, 2026-12-31): a site's owner or a reseller turns the static tier on freely,
the micro tier only after the site was on trial for a day, or where it was on before (`siteCacheScopedPages`, in the daemon: the
page only explains it). `pages_tried` on a policy whose micro tier is off is what remembers it; deleting the policy forgets it. A
wildcard cannot be tried, so its micro tier is an admin's to turn on. What was on before the rule stays on.

**Scoped users:** `site-cache` stays **out** of `ADMIN_ONLY_NAV_PATHS`
(`controller-bootstrap.js`), and `v1/site-cache/` is in both the viewer write
guard and the scoped self-service write list (`core.js`), like `v1/http3/`. A
host outside the token's vhosts is refused before the request (a literal
match, as the API checks; an empty scope allows nothing). Purge all is not
shown; the switch callouts say the operator set them; a scoped Delete
confirm says an operator wildcard may cover the host. The backend fails closed regardless.

**Parity:** the model is a second copy of daemon and edge rules, so it is
pinned. `site-cache-model.test.js` reads the recipe vocabularies and limits
from `site_cache.go` and the limits of a TTL from `cfm_cache.lua`;
`scripts/tests/fixtures/site_cache_ui_parity.txt` holds TTL, lifetime, host and
cookie cases, run by the JS model (all), the daemon
(`site_cache_ui_parity_test.go`: host and cookie through the real set path,
TTL through `parseCacheTTL`) and the edge (`cfm_cache_ui_parity_test.lua`:
lifetimes).

### 7.4 To the edge (`edge_cache.go`)

`/var/lib/cfm/site-cache.policy`: a first line with a number, the time and a checksum, then a line per host (the letters are in
`edgeCacheRows`). Written on every change, atomically, and checked against the store every minute. cfm-edge refuses a damaged file and
goes on with the last. Pinned by `TestEdgeCacheFixture` and cfm-edge's crate (`fixtures/site_cache.policy`, `.hosts`). The bridge
has no part in it any more.

---

## 8. Recipes

**A recipe is a label.** The daemon accepts the names below
(`staticCacheRecipes` / `microCacheRecipes` in `site_cache.go`) and the edge
uses one only in the debug stamp. What decides caching is the tier's `on`
and, for micro, its `ttl` 5 s to 24 h (empty = 5 s; §5.4) — so
`micro_aggressive` without `--micro-ttl` behaves as 5 s, every static recipe
behaves the same (origin headers, 1 h fallback), and `fullpage_advanced` is
an ordinary micro label. The page's recipes therefore
always send the micro TTL.

Stored vocabulary: `static_lean`, `static_aggressive` (static);
`micro_safe`, `micro_aggressive`, `micro_custom`, `fullpage_advanced`
(micro). `fullpage_advanced` (a planned hours-long full-page tier) was not
built; the page offers it only on an entry that already has it.

The recipes are a **front-end catalog** in `site-cache-recipes.js` (like
`CA_RECIPES` in `challenge-access-recipes.js`): each `build(vars)` emits one
ordinary `set` patch per vhost, and since `set` merges, a recipe changes only
the tier it names:

| Recipe (page) | Sets | For |
|---|---|---|
| Cache static assets | static on, `static_lean` | the usual first step |
| Burst shield (micro-cache 5 s) | micro on, `micro_safe`, `5s` | heavy pages / bursts (`myip.gr`) |
| Near-static pages (micro-cache 10 s to 1 h) | micro on, `micro_aggressive`, `10s`, `30s`, `1m`, `2m`, `5m`, `10m`, `30m` or `1h` | pages that rarely change |
| Static assets + burst shield | both of the above | |
| Never cache this host (opt-out) | both tiers off | a sub-host under an armed wildcard |

A vhost combines at most one static and one micro tier.

**No Simulate (decision).** Unlike traffic rules, where a wrong rule silently
blocks legitimate traffic, a caching mistake is **bounded and reversible**:
the §4 rails mean the worst case is *stale anonymous content*, and the
operator turns the vhost off or purges. Verification is observational:

- **One URL:** read the `X-CFM-Cache` debug stamp
  (`observe … status=<HIT|MISS|BYPASS|…> microcache=would/<n>s|bypass:<reason>`;
  §11.3, runbook §4) — from a trusted source, against the edge's :9043
  listener (loopback :443 reaches the origin; §5.7 step 3).
- **Aggregate:** the §11 stats. (BYPASS is not the micro rails: those
  declines are not counted at all; §11.1.)

---

## 9. Scope model (scoped cPanel self-service — full power, fenced)

Scoped users get the **same power** as admins **over their own vhosts**: any
recipe, custom TTL, off, purge — only for hosts in their token scope,
fail-closed otherwise. It reuses the challenge-access precedent:

- `RequireScopedOrAdmin` + `scopeAllowsVhosts(r, vhosts)` on every write: nil
  scope = admin (unrestricted); empty scope = deny; else every target host
  must be in the token allowlist.
- The host is the entry's immutable key, so checking the ONE requested host
  (literally, lowercased — the store then only trims a trailing dot or a
  port, so it can never land on a different host) covers set, get, remove and
  purge alike.
- List/stats are scope-filtered with `vhostAllowed` on each row's key (an
  out-of-scope row is left out, not redacted).
- **Purge-all** (`?all=1`) is **admin-only** (403 for a scoped caller); a
  scoped caller purges one named in-scope host (`?host=` required).
- Scoped self-service has no switch: it is always on, through the API and the
  page.

Because the §4 rails are absolute, a tenant's "aggressive" choice can still
only cache their own anonymous, cookieless, non-redirect 200s — no
cross-tenant or correctness risk.

Scope matching is literal, as on the HTTP/3 and challenge-access endpoints: a
token whose scope holds `*.example.com` (cPanel lists an account's wildcard
subdomain that way) manages the `*.example.com` policy — and its aggregate
stats row — even if an admin created it. That reaches another tenant only if
another account hosts a sub-host of that domain, which cPanel allows only with
its cross-account subdomain options (off by default).

Recorded in `docs/endpoint_scope_inventory.md` (CLAUDE.md §5): list / get /
stats / set / remove / purge = scoped-allowed (own host); purge-all =
admin-only.

---

## 10. Purge / invalidation

- **Micro-cache is self-healing** up to its lifetime; a long one (over 5 min) needs a
  purge when the site changes.
- **Static needs purge.** Mechanism: the **generation bump** (§6). The key
  includes the generation; a purge stores a new, never-used one → new key
  space → old entries age out under `inactive`. No filesystem walk, no
  `proxy_cache_purge` (commercial) dependency.
- **One path** (`site_cache_purge.go`): a version of its own for `/a/page`, or for all that starts
  with `/a/`, in the entry's `purged` (at most 64, then the site is purged; no end by time, for a copy from before may outlive any). A request's
  version is the greatest of its site's and those it falls under: versions only go up.
- **Surfaces:** `POST /api/v1/site-cache/purge?host=[&path=]` (admin or the owning
  scoped user) and `?all=1` (admin); CLI `purge <host>` / `purge --all`;
  cfm-admin per-row **Purge** and, for an admin, **Purge all**.
- **Latency:** about 2 s, whatever `SITE_CACHE` says.
- **Disk:** old objects stay until `inactive` (static: 7 d) or the zone's LRU
  (`max_size`, static 10 GB) removes them — unreachable, not served.
- **A purge covers ONE policy key.** The edge keys a request on the
  generation of the policy that matched it. A host that moves back under a
  covering wildcard (its exact policy, or a narrower wildcard, removed) finds
  that wildcard's own cached objects for it again. A purge of the host's
  former exact policy never reached them; only a purge of the wildcard does,
  and a scoped tenant cannot purge an admin's wildcard (unless its scope
  literally holds `*.suffix`, §9). To keep a tenant's purge meaningful, keep
  an exact policy (or an opt-out) rather than removing it.
- **Per-URL purge** is not built (§14). It would have to cover every key
  variant the URL can be stored under: each server IP the vhost answers on ×
  listener scheme × scheme told to the origin (and the micro `sc1` key).

---

## 11. Cache statistics & observability

Per-vhost cache effectiveness for the admin (all vhosts) and a scoped user
(their own), counted by the daemon from the edge's log lines (`cs`: `$upstream_cache_status`; `cy`: why a page was not
asked of the cache; `cw`: a save or an order), `noteSiteCache` in `site_cache_history.go`. Until 2026-12-29 the edge had a
shared dict of counters and pushed it.

### 11.1 Live totals (`site_cache_stats.go`)

- **Counted:** a response with status 200 or 304 that went through a cache
  location — the static-asset locations, and `@cfm_micro_<n>s` (reached only
  while `MICRO_CACHE_ENFORCE = 1`) — for a host with an ARMED policy, under that policy's
  key (the exact host or the matching `*.suffix`, never the raw request Host).
  A non-cacheable 404/3xx MISS is not counted, so a broken asset URL cannot
  depress a vhost's hit ratio.
- **BYPASS** is a counted request that could not use the cache: a static
  asset of an armed policy whose static tier is off (a micro-only vhost shows
  its assets as BYPASS — expected), a cache-location request with an
  `Authorization` header, a panel / service host under an armed wildcard, or
  anything while `SITE_CACHE = 0`. It is **not** the
  §4.1 cookie rails nor any Tier B request-side decline: those requests stay
  in `location /`, which has no `proxy_cache` — the debug stamp (§11.3), `mwhy=` and the history show those.
- In memory since the daemon's start (a config reload keeps them), at most one row per stored policy; the
  rows of keys disarmed since are hidden at once and dropped every 5 minutes.
- The seven statuses + a derived STRICT hit ratio (hit ÷
  (hit+miss+expired+stale+updating+revalidated); BYPASS excluded), per policy
  key, both tiers together. STALE / UPDATING / REVALIDATED are served from cache
  but sit in the denominator, so read the full breakdown.

### 11.2 History (`site_cache_history.go`)

Per tier, people and bots, by the hour for 48 hours and the day for 30, across restarts (§5.4.1).

**The cookies that keep pages out** (`site_cache_cookies.go`): by name, never a value. The edge sends the name as `cn`
(cfm-edge's line, `modules/cfm_log/src/ext.rs`): the one the visitor sent, or the one the page set, also for the answer itself that was then not
stored. A client chooses the names it sends, so an hour or a day keeps 24 and a site's row gives 12, the rest are "other"; with no
room the one seen least goes, so made-up names push each other out. A random part is `*` (`wordpress_logged_in_*`), Complianz'
cookies are one row. `ignorable` decides what the site's tracking-cookie list can do about one, by the same check as a save
(`normalizeTrackingCookieNames`): cfm-admin's button, the CLI and MCP only show it. It offers `siteCacheKnownTracking` only: no list of words tells every app's
session (`fe_typo_user`, `osCsid`), so any other name is for the operator to list by hand. Never a consent cookie the page itself sets.

**Each site's state and next step** (`site_cache_advice.go`, `sites` in the answer; the page, the CLI and MCP only show it). Every site with the
page cache on, by the share of the pages people opened that came from a copy: 40 % works well, 15 % gains some, less is little; under 200 pages nothing
is said. It has numbers of its own (`Opened`, in the hours): people only, each page in one place, over 48 hours at most and only since
the policy last changed, so a step is never proposed on what another policy gave. Requests for no whole page (`fragment`, `path`, `range`, …) do not
count. For a page that was fetched and could not be stored the edge says why (`cy` next to `cs`, since the same release), else a site
that sends `private` would look like one whose copies end too soon,
and so would one whose pages differ by `Cookie` or `User-Agent` (`Vary`: nginx keeps a copy for each, §5.5; `vary-cookie`). The step is the largest cause from 10 % on that somebody can do something about: a cookie, a
session opened for everyone, the site's headers, or copies that end too soon. **Longer copies are proposed in two steps, 5 minutes and 1 hour, never more**
(operator, 2026-12-29), not within a day of a change, and not where the owner's saves empty the pages more often than they end. "No traffic here" is no
request at all, of any status, in a week in which the node counted. Nothing acts on any of it.

**One site** (`?host=`): `causes` in its `sites` row has every reason, worded by the daemon like the step (`siteCacheCauses`), so that with the copies they
are all its pages; `points` has the hours for the chart, bots and script-fetched parts apart. The page's card is `site-cache-site-model.js`, which words numbers and decides nothing.

### 11.3 Surfaces

- **API:** `GET /api/v1/site-cache/stats[?host=]` — scope-filtered
  (`vhostAllowed`). `?host=` resolves a request host as the edge does
  (`StatsKeyFor`: its exact policy, else the most specific wildcard; nothing
  for an opt-out); a scoped caller resolves only to keys its scope holds (an
  in-scope host that resolves to nothing returns `rows: null`).
- **CLI:** `cfm webtop site-cache stats [host]`. **MCP:** `site_cache_stats`
  (and `site_cache_status` for the policies).
- **cfm-admin:** a HIT % column in the policy table and the "Live counts" table
  (§7.3).
- **Debug stamp** `X-CFM-Cache: observe static=on|off micro=<ttl>s[+<old>s]|off gen=<n> …`, only on a request that sends
  `X-CFM-Cache-Debug` from a trusted source (loopback / link-local, the box's
  own IPs, `IGNORE_IPS` / `IGNORE_NETS`), and only on the HTTPS listener
  (:9043; `observe` runs in that server's header filter). The reason
  vocabulary and how to run it: runbook §4.
- **Access log:** `ucache="$upstream_cache_status"` and
  `up=cfm_apache_static|cfm_apache_micro|cfm_apache` on every request
  (`edge_access_tail`).

Counting has no knob.

---

## 12. Config knobs (`[webdetector]` in `detectors.conf`)

| Knob | Default | Meaning |
|---|---|---|
| `SITE_CACHE` | `1` (ON) | node-wide **kill switch** (not an opt-in — the per-vhost store arms vhosts); `0` = no caching, no stamp on this node within ~15 s of saving `detectors.conf`, policies kept. Published via `webdetector_bridge_config.go` → `cfm_bridge_config.lua` (read by `cfm_bridge_cfg.lua`, absent = on), and for static files through the policy file (`edge_cache.go`) |
| `MICRO_CACHE_ENFORCE` | `1` (ON; `0` until 2026-09-23) | Tier B **kill switch**: `1` = an armed, anonymous, cacheable GET/HEAD through the HTTPS `location /` (HTML or not) is served from its micro tier, `0` = a dry run on this node (the debug stamp shows the verdict, nothing is micro-cached, no vhost disarmed). Arming a vhost's micro tier is the opt-in (§5.7 before a new kind of app). Same publication path; the edge reads an absent field as off (fail-safe: the daemon always writes it) |
| `SITE_CACHE_STORE_PATH` | `/var/lib/cfm/webdetector_site_cache.json` | the per-vhost store (§6) |

The defaults are pinned by `webdetector_bridge_config_test.go` (code, the
reference `detectors.conf`, the rendered file) and `cfm_bridge_cfg_test.lua`
(the reader). There is no daemon-side gate: with `SITE_CACHE = 0` the API and
the policies keep working and only `cfm_cache.lua` does not ask. The daemon logs
`cfm_bridge_config.lua written … site_cache=… micro_cache_enforce=…` on every
publish. `GET /api/v1/site-cache/list` (and so `site_cache_status`, the CLI
`list` and the page) returns the published pair as `switches`: recorded after
each successful write of `cfm_bridge_config.lua`
(`webdetector.PublishSiteCacheSwitches`), so it is what the edge was handed,
and absent until the first write. It is package state, not per Engine: a
reload whose webdetector fails to build leaves the old engine serving the
API, and a per-engine copy would then lag the edge. The configured values are
also readable through MCP `detectors_config` and `GET /api/v1/detectors/config`.

Not built (the behaviour is fixed in code instead):
`SITE_CACHE_SCOPED` (self-service is always on, §9),
`SITE_CACHE_STATS` (counting has no switch), `SITE_CACHE_AUTH_COOKIES` (the
built-in list is cfm-edge's; per-vhost `auth_cookies`
extends it).

---

## 13. CI guardrails (turn the lesson into an enforced rule)

`scripts/tests/check_site_cache_config.sh`, wired into `security.yml` and
CLAUDE.md §3. **Its header is the complete, current list of what it checks**;
keep it strict and mutation-test any change. In short:

1. **Bypass-by-default:** every location that names `proxy_cache` carries
   `proxy_cache_bypass $cfm_cache_skip $cfm_req_auth;` and
   `proxy_no_cache $cfm_cache_skip $cfm_cache_non200 $cfm_req_auth …;` —
   unconditional caching can never come back. `$cfm_cache_skip` defaults to
   `"1"` in every server with a cache location, and nothing in the confs may
   write it (only `cfm_cache.lua` does; the guard does not scan other Lua
   modules). Per cache location it also pins buffering on, the whole key, the
   lock and its per-tier timeout, the forwarded-header pins, the only-200 and
   `Authorization` maps, and the Tier A disk rails. Nothing else may write a
   rail variable (header-family writers, named captures, inline Lua).
2. **Set-Cookie / origin-header safety:** `proxy_ignore_headers` never lists
   `Vary`, and lists `Cache-Control` / `Expires` / `X-Accel-Expires` /
   `Set-Cookie` only in a `@cfm_micro_<n>s` location, in the exact form, with
   the replacement rails (`$cfm_cc_nostore`, `$cfm_xae_nocache`,
   `$cfm_sc_unsafe`), the server's one `set $cfm_sc_unsafe "1";` and one
   `header_filter_by_lua_block` calling `micro_setcookie_filter`.
3. **Tier B structure:** the `$cfm_micro_conf` sentinel once in a
   redirect-free, buffering `location /` (with its server-level `""`
   default); `background_update off`, the exact `use_stale` list, one
   `proxy_cache_valid 200 5s` in each tier, no request body, the client-IP /
   geo / hint header pins, the session-token response predicates;
   `lua_shared_dict cfm_cache_uncacheable` exists and every micro `inactive`
   is above its zone's longest lifetime and at most twice that;
   `cfm_cache_keep on` is there once.
4. **Tier parity:** the conf's zones and locations are exactly
   `MICRO_BUCKETS`, and its cache dirs are checked against the daemon's and
   `cfm-cache-dirs.sh`'s lists too. (The conf-to-conf parity went with
   OpenResty on 2026-12-13: one conf.)
5. **Beyond the conf:** `cfm_micro_entry_structure_test.lua` (micro only at
   Step 4); `cfm_cache_test.lua` (what the Lua does with cfm-edge's word); the policy file's fixture
   (`TestEdgeCacheFixture`, regenerate with `-update-edge-parity`; cfm-edge's CI compares its copy); the rules' cases
   (`site_cache_cases.txt`, cfm-edge's); the tracking names a vhost may list against them
   (`TestSiteCacheTrackingNamesAreTheEdges`); the UI parity of §7.3.
6. **Logrotate:** a new `/var/log/cfm/…` cache log
   would need a rotation entry (`check_logrotate_coverage.sh`).

---

### 11.1 Candidates and trials (2026-12-30)

Until then a site without the page cache had no numbers, and which one to turn on was a guess. `site_cache_gain.go` counts two things apart:
- **from the log line, for every site**: pages asked for, and how many of them had their URL asked for less than an hour before. No cookies in
  it, so an upper bound. URLs are kept as hashes with a random seed, in memory, for two hours; the numbers by the hour, for 24, in
  `/var/lib/cfm/site_cache_gain.json.gz`.
- **a trial** (`trial_since` in the policy, `m 1` in the edge's file): cfm-edge judges by the rules and never says yes (`trial` in its place), the Lua asks
  it about the answer too, and both words go in the log line that was there (`mwhy=`, `cy`, `cn`). Judging every site all the time was the
  alternative: it costs each request a question for numbers nobody reads.

**Decided (operator, 2026-12-30): the lifetime stays low.** A longer limit than 24 h was measured (two nodes, 8 days: 24 h serves 71 and 80 % of people's
repeatable pages, 7 days 89 and 87 %) and turned down: old pages are what an owner notices, and WordPress' form codes end in 12 to 24 h. The gain is in going from
seconds to an hour (18 to 38 %, 30 to 59 %), and in turning it on for more sites. The size limits (5 MB, 10 MB) refused under 60 requests
in a day on 8 nodes: they stay.

## 14. As shipped, decisions, open items

**As shipped (Sep–Oct 2026, small PRs):** (1) store + API + CLI + scope;
(2) bridge feed + `cfm_cache.lua`, observe-only stamp; (3) Tier A — 3a the
`SITE_CACHE` kill switch, 3b static caching (decisions below), 3c stats (§11);
(4) Tier B with the §4 rails as a dry run, enforce on by default from
2026-09-23 after §5.7 passed; (5) the cfm-admin page + recipes; (6) purge as a
generation bump (wall-clock ms later, §6); then a hardening sweep
(request-identity rails, cache dirs, the control plane, the stats bound,
guard gaps, parity tests), the disk rails and remembered-uncacheable / WAF
rows, and tracking-cookie storage + the 90 s / 120 s buckets.

**Tier A decisions (3b) — do not reopen without a reason:**

- **Response buffering must be on in a cache location.** nginx writes to
  `proxy_cache` only on the buffered path; the static location used to run
  `proxy_buffering off`, which made Tier A a **silent no-op** (never a HIT,
  invisible to `nginx -t` and the Lua tests). The guard fails a `proxy_cache`
  location with buffering off. `proxy_request_buffering` stays off (large
  uploads still stream). Because buffering is location-level, unarmed vhosts'
  static assets buffer too (transparent for small assets; a large image may
  spill to temp like any buffered response). Large media / archives use a
  separate streaming location.
- **Only 200 is stored.** `proxy_cache_valid 404 1m` was dropped: on an atomic
  deploy a transiently missing asset would stick as a cached 404.
- **Encoding relies on the origin's `Vary: Accept-Encoding`.** The key omits
  `Accept-Encoding` (nginx honours `Vary`; mod_deflate and LiteSpeed set it
  on a compressed answer). Keying it would fragment the cache 3× for correct
  origins. What `Vary` does not cover: LiteSpeed sends the identity body
  WITHOUT `Vary` to a request that accepts no compression, and that copy was
  stored and served to everyone; the encoding rail (`$cfm_cache_no_ae`, §4
  table) stores nothing fetched for such a request. Residual, accepted: an
  origin that compresses without `Vary` could serve compressed bytes to a
  client that did not ask.
- **One shared 10g zone.** css/js/fonts and large images share `cfm_static`,
  so large-image traffic can LRU-evict small assets. Accepted; the 10 MB
  `$cfm_cache_too_big` cap (§5.1) limits it.
- **`use_stale updating error timeout` serves stale during origin trouble**
  (deliberate): a file changed while the origin is unhealthy is served stale
  until it recovers or the operator purges.
- **The §4.1 request-cookie allowlist is NOT enforced at Tier A** (decision,
  not oversight). Static assets are public by nature (the standard CDN
  stance), and the response-side rails catch the per-user cases in practice
  (a `Set-Cookie` or `Cache-Control: private|no-store|no-cache` response is
  never stored). **Residual (narrow, accepted):** a static-extension URL an
  origin renders per-user with **neither** `Set-Cookie` **nor** a private
  `Cache-Control` would be cached and served cross-user on an armed vhost.
  cfm-edge's `NATIVE-FLOW.md` says the same. If something like that got
  cached, turning the tier off and on again starts a fresh generation (§6).

**Open (not built):**

- Origin-keepalive HIT/MISS check on a live edge (§5.5 item 2).
- Bypass on `Vary: Cookie` (§5.5 item 3).
- Per-URL purge (§10).
- A per-host "inherit" row (a host follows a wildcard's tiers under its own
  generation), so a tenant can purge per host under an admin wildcard (§10).
- A per-vhost fill budget to bound disk write rate (§5.1).
- Static TTL buckets / a forced static TTL (§5.4).
- Keying on the value of a short list of preference cookies instead of
  bypassing them (§4 residuals).
- Durable / historical stats (hourly buckets, per-tier split, bytes saved)
  and the `whats_wrong` "armed but ~0 hits" signal (§11.2).
- Rendering the `cache.zones` totals on the lua-stats dashboard (§11.1).
- **Tracking parameters out of the key** — [decided, not now] (operator
  2026-12-18). The idea, after CloudLinux's MAx Cache, which keys a
  WordPress page on an allowlist of normalised query parameters: every key
  carries the whole `$request_uri`, and the micro tier stores pages with a
  query (only `doing_wp_cron` and `_envelope` are refused,
  `micro_args_blocked`). So `utm_*`, `fbclid`, `gclid` and the like could
  make a campaign visitor a MISS on a page everyone else hits.

  **Measured 2026-12-18:** every micro-armed vhost on earth, orion, rigel,
  titan and virgo (`up=cfm_apache_micro` lines of the last rotated and the
  live access log, 9.6–46.6 h per node, 435k micro requests):

  | | share of MISS + EXPIRED (413k) |
  |---|---|
  | no query | 74 % |
  | only tracking parameters | 0.4 % (1,718; 1,276 of them on titan) |
  | tracking and other parameters | 0.6 % |
  | other queries (shop facets: `filter_*`, `query_type_*`, `color`, `per_page`, …) | 25 % |

  At most 330 of those requests (0.08 % of the micro requests) found the
  same path without a query cached within the vhost's TTL, so dropping the
  parameters would have turned at most that many into HITs. This is an
  upper bound: the estimate ignores the key's scheme and destination
  address. So it is not built.

  What keeps the micro HIT ratio low (5.2 % overall; for browser user
  agents 0.7–19 % per node, highest on virgo and orion) is not the key:
  - **bots:** ~63 % of the MISSes carry a crawler or bot user agent (a
    rough regex; 40–83 % per node), walking the long tail one URL at a
    time, far apart compared with a TTL of minutes;
  - **facets:** the permutations of shop filters, which no normalisation
    joins.

  **Reopen when** the cache is wanted to take load off the origin under a
  bot wave on a vhost that has it armed (the cache is opt-in, off by
  default). A wave that repeats URLs with campaign or random tracking
  parameters would then collapse onto cached copies. The design notes for
  that day:
  - the parameters leave the upstream request too: a page that echoes them
    would otherwise be stored with the first visitor's values and served to
    everyone;
  - the raw query is edited as bytes, never decoded and re-encoded, the
    rule `strip_cdn_bust_arg` already follows (CLAUDE.md §6);
  - only listed names go. MAx Cache's other half, keying only on allowed
    parameters, needs the application's knowledge, which the edge does not
    have;
  - `?ver=` is never on the list (Tier A);
  - `check_site_cache_config.sh` (§13) already refuses a writer of an
    `$arg_*` variable, so the edit goes through the raw request line;
  - the list gets a parity fixture like the other rails (§7).
- **A longer TTL for crawlers** (idea, from the same measurement). Crawlers
  already have their own keyspace (`gc<gen>|…`, §5.3), and a copy a few
  minutes old does them no harm. A longer lifetime for that class would serve
  the bot share of the MISSes above from the cache. This is the cache's
  part of `docs/ROADMAP.md` §9f "Load-aware protection: shed the bots, not
  the people": under origin pressure, bots are served older copies before
  any person is slowed down. Measure the crawler re-visit interval per URL
  first. A crawler that never asks for a URL twice gains nothing from a
  longer TTL.
- **State-changing GETs in the micro location** (to check). The same logs
  show micro MISSes for URLs with `_wpnonce` (~5.5k on orion), WooCommerce
  `remove_item` (titan) and YITH `add_to_wishlist`. They were MISSes, and
  the response rails (a session cookie, a Set-Cookie) probably keep them
  out of the store; this was not checked. A HIT on such a URL would mean the
  action never reached the origin. Check whether any can be stored, and if
  so, refuse them in `micro_args_blocked`, as `doing_wp_cron` already is.

Each edge-affecting PR runs `docs/challenge-waf-release-checklist.md`; each
runtime PR adds a `CHANGELOG.md [Unreleased]` entry.

---

## 15. Files (as built)

- **Daemon** (`internal/webdetector/`): `site_cache.go` (store, model,
  validation, `PolicyFeed`, `StatsKeyFor`), `site_cache_api_handlers.go` (API,
  audit, `switches`), `site_cache_stats.go` (live stats, prune),
  `cli_site_cache.go` (+ the `cli.go` dispatch), `edge_cache.go` (the policy file),
  `site_cache_history.go`, `site_cache_autopurge.go`, `site_cache_purge.go`, `engine.go`, `http_api.go`
  (routes, `SharedAPIPrefixes`), `webdetector_config.go`. Elsewhere:
  `internal/detectors/webdetector_bridge_config.go` (the two switches) and
  `webdetector_register.go` (`SITE_CACHE_STORE_PATH`),
  `internal/sslcollector/token.go` (bridge-config fields),
  `internal/mcpserver/status_reads.go` (MCP tools, registered in `tools.go`),
  `cmd/cfm/site_cache_dirs.go` (cache dirs on every start).
- **Edge:** cfm-edge (`modules/cfm_cache`, `modules/ngx_cfm/src/cache.rs`; its `NATIVE-CACHE.md`);
  `configs/lua/cfm_cache.lua` (gates, marks, stamp), `cfm_tables.lua` (trusted debug sources), `cfm_bridge_cfg.lua`,
  `cfm.lua` (the micro entries), cfm-edge's line (`cs`, `cy`, `cw`). The conf: zones, the marks' shared dict, the rail
  maps, the static-asset and `@cfm_micro_<n>s` locations, the `location /` sentinel, the HTTPS header
  filter, the log-phase hook.
- **UI:** `internal/webui/static/webdetector/site-cache/index.html`,
  `assets/webdet/pages/site-cache.js`, `feature-site-cache.js` (loads, saves, the
  editor), `feature-site-cache-overview.js` + `site-cache-overview-model.js` (the list, the switches, the tools),
  `feature-site-cache-site.js` + `site-cache-site-model.js` (one site's numbers), `site-cache-model.js`, `site-cache-recipes.js`, plus `nav.js` / `core.js`
  hooks.
- **Install:** `scripts/cfm-cache-dirs.sh` (deb postinst, rpm `%post`, both
  installers); `configs/detectors.conf` (`[webdetector]` knobs).
- **Tests:** Go `site_cache*_test.go`, `edge_cache_test.go`,
  `cli_site_cache_test.go`, `webdetector_bridge_config_test.go`,
  `token_test.go`, `site_cache_dirs_test.go`; Lua `cfm_cache_test.lua`,
  `cfm_cache_load_test.lua`, `cfm_micro_entry_structure_test.lua`,
  `cfm_log_cache_test.lua`, `cfm_bridge_cfg_test.lua`; JS `site-cache-model.test.js`,
  `site-cache-recipes.test.js`; fixtures `site_cache_cases.txt`, `site_cache.policy`, `site_cache.hosts`,
  `site_cache_ui_parity.txt`; CI `check_site_cache_config.sh` (§13); cfm-edge's crate tests, `tests/t/cfm_cache.t`,
  `tests/cfm-conf.sh`.

---

## 16. References

- Templates this design reuses: `http3_overrides_store.go` (store mechanics),
  `challenge_access_api_handlers.go` + `vhost_filter.go` / `authz.go` (scoped
  writes), `webdetector/challenge-access/` + `challenge-access-recipes.js`
  (page and recipe catalog).
- `cfm.lua` decision flow (Steps 0a1 / 2b / 4); `cfm_purge.lua` (per-IP purge
  only).
- Docs: `site-cache-runbook.md`, `endpoint_scope_inventory.md`,
  `proxy-performance.md` (origin keepalive), `challenge-waf-release-checklist.md`.
