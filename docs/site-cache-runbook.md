# Site Cache — operator runbook

How to run per-vhost edge caching on a node: arm a vhost, check that it is
served from cache, read the stats, purge, turn the micro-cache on, and pull
the switch when something goes wrong. The design and the safety argument live
in [`site-cache-design.md`](site-cache-design.md). This page is the as-built
operating view.

## 1. What it is

Two tiers, both off for every vhost until one is armed:

| Tier | What is cached | Where | TTL |
|---|---|---|---|
| **A: static** | Files ending in `.css .js .map .woff .woff2 .ttf .eot .png .jpg .jpeg .gif .webp .ico`, on :9080 and :9043 | the static-asset locations, zone `cfm_static` (10 GB, `inactive=7d`) | the origin's `Cache-Control` / `Expires`, **1 h fallback**. The stored static recipe and TTL are labels only. |
| **B: micro** | Anonymous GET/HEAD responses through the HTTPS `location /`: HTML pages, but also anything else served there (REST JSON, feeds, svg…). It runs on the plain-allow path, after the WAF, challenge and bridge decisions. | internal `@cfm_micro_<n>s` locations, one zone per bucket | the vhost's micro TTL snapped to 5 / 10 / 30 / 60 / 90 / 120 / 300 s (empty = 5 s, above 300 s = 300 s; a stored 1 s or 2 s, buckets until 2026-11-20, runs as 5 s). The origin's cache headers are ignored except for their "do not store" signals. |

Tier B serves an armed vhost's anonymous pages from cache while
`MICRO_CACHE_ENFORCE = 1`, the default since 2026-09-23. At `0` it is a dry
run on the whole node: it only reports what it would cache.

Caching is bypass-by-default. What is never cached, whatever a policy says
(`site-cache-design.md` §4 has the full list), differs by tier:

- **Both tiers:**
  - a request with an `Authorization` header;
  - a response with `Set-Cookie`, or with `Cache-Control: private` / `no-store`
    (Tier B exception: a response whose cookies are ALL tracking cookies —
    Meta `_fbp`, `_fbc`; Google `_ga`, `_ga_<ID>`, `_gid`, `_gat`,
    `_gcl_au/aw/dc/gb/gf/ha/gs`; TikTok `_ttp`, `ttclid`, `ttcsid`,
    `ttcsid_<code>`; Pinterest `_pin_unauth`, `_epik`, `_derived_epik`;
    Microsoft UET `_uetsid`, `_uetvid`, `_uetmsclkid`; plus the vhost's own
    `tracking_cookies`
    — is stored, and those cookies are removed from every micro response. The
    pixel / tag sets them again in the browser; the cost is shorter-lived
    cookies on Safari and a pixel `eventID` shared within one TTL, which a
    shop that relies on server-side Conversions API deduplication should
    know before arming micro);
  - a non-200 response;
  - a response fetched for a request that accepts neither `br` nor `gzip`
    (a bot, `curl`): it is served, never stored, because the origin may
    answer it uncompressed without `Vary`;
  - panel and webmail hosts;
  - methods other than GET/HEAD;
  - script paths (`.php` and the like, so `wp-login.php` too; Tier A's
    extension list never matches one).
- **Tier B only:** anything else that marks the request as belonging to one
  visitor:
  - session cookies;
  - credential headers;
  - partial-page requests;
  - the admin and transfer paths (`/wp-admin`, `/administrator/`, `/admin/`,
    `/sysadmin/`, `/acctxfer`, cPanel's proxy-subdomain paths).

  A login page at a path that is neither (`/login`, `/user/login`) is
  eligible for the micro-cache when the request is anonymous, and is stored
  unless its response sets a cookie or says private / no-store. The pages behind the login are
  not, as long as their session cookie is on the auth list (built in, or added
  with `--auth-cookies`).

  **Tier A does not read request cookies, and looks at the path only for its
  extension.** A `.css` under `/wp-admin/` requested with a login cookie is
  cached like any other asset. Tier A relies on the origin's response headers
  for anything per-user.

## 2. Knobs (`[webdetector]` in `/etc/cfm/detectors.conf`)

| Knob | Default | Effect |
|---|---|---|
| `SITE_CACHE` | `1` | The node-wide kill switch. It is not an opt-in: the per-vhost store arms vhosts. `0` stops caching and stamping on this node within about 15 s (static files: 7 s), and leaves every policy as it is. |
| `MICRO_CACHE_ENFORCE` | `1` | The Tier B kill switch (the default was `0` until 2026-09-23). `1` serves armed, anonymous, cacheable responses from the micro tier; `0` is a dry run on this node, and leaves every policy as it is. Arming a vhost's micro tier is the opt-in (§7). |
| `SITE_CACHE_STORE_PATH` | `/var/lib/cfm/webdetector_site_cache.json` | The per-vhost policy store (file mode 0600). |

To change a switch, edit and save `detectors.conf`; nothing needs reloading.
- The daemon notices the change by itself within about 5 s and rewrites
  `/var/lib/cfm/lua/cfm_bridge_config.lua`. The edge re-reads that file within
  about 10 s more, with no proxy reload.
- `systemctl reload cfm` is not needed for this: it restarts the daemon.

To see the current values, use:
- `cfm webtop site-cache list`, the cfm-admin Site cache page, or the MCP tool
  `site_cache_status`: each shows the switches as the edge was last handed
  them (the list API's `switches`, which a scoped cPanel user sees too). The
  daemon records them each time it writes `cfm_bridge_config.lua`, so a save
  it could not apply (the file write failed) still shows the old pair.
- the MCP tool `detectors_config` with `merged=true`, or
  `GET /api/v1/detectors/config?view=merged`, for the effective values
  (`detectors.conf` plus any `detectors.d/*.conf` overlay). A key that is not
  set anywhere has its default: `SITE_CACHE` 1, `MICRO_CACHE_ENFORCE` 1.
- `cfm_bridge_config.lua` itself, or the daemon's
  `cfm_bridge_config.lua written … site_cache=… micro_cache_enforce=…` log line,
  for what the edge was handed.

`site_cache_stats` does not report the switches.

## 3. Arming a vhost

Three ways to manage policies:
- the cfm-admin **Site cache** page (Policy): one row and one step for each site; a click on a site has its switches
  ("Files" is Tier A, "Pages" Tier B) and, under Advanced, every setting below. Tools has the recipes, the debug-stamp command for one
  URL and the counts;
- the admin CLI `cfm webtop site-cache …` (alias `cache`), which can also set
  a custom micro TTL (5 s to 24 h) and the static TTL label;
- the API at `/api/v1/site-cache/*`.

A scoped cPanel token manages its own vhosts through the page or the API.
Purge all is admin only. A site's owner or a reseller turns **Files** on freely, and **Pages** only after the site was on trial for a
day (§7a), or where they were on before; the daemon refuses it otherwise. An admin needs no trial.
A policy whose Pages were turned off carries a mark for this (`pages_tried`) that an older daemon cannot read: after a downgrade such a site
caches nothing, its static files included, until the upgrade.

```bash
cfm webtop site-cache set shop.example --static static_lean            # Tier A
cfm webtop site-cache set shop.example --micro micro_safe --micro-ttl 5s   # Tier B (5 s; any up to 24h)
cfm webtop site-cache set '*.example.com' --static static_lean          # every sub-host (not example.com itself)
cfm webtop site-cache off tenant.example.com    # opt-out: never cached, even under the armed wildcard
cfm webtop site-cache remove tenant.example.com # delete the policy (the host follows the wildcard again)
cfm webtop site-cache list
cfm webtop site-cache get <host>
```

- `set` changes only the flags you pass.
- Turning the static tier on, or re-enabling micro, starts the vhost from an
  empty cache (a new generation).
- The micro TTL comes only from `--micro-ttl`. A recipe name does not set it.
- `--strict-cookies` (micro only) bypasses on any cookie that is not on the
  ignore list (analytics, TCF consent, `cfm_*`, and every tracking cookie the
  response side strips: the built-in list and the vhost's own).
- `--auth-cookies a,b` adds app-specific session cookie names to the built-in
  list.
- `--tracking-cookies a,b*` (micro only) adds analytics cookies the origin sets
  on every page (Microsoft Clarity `_clck,_clsk`, Hotjar `_hjSessionUser_*`,
  …) to the built-in tracking list: such a page is stored and the cookies are
  stripped from every micro response. Exact names, or `name*` for a prefix
  (at least 3 characters). A name that looks like a session, login, cart or
  CSRF cookie is refused, and the edge ignores any NAME an entry matches that
  its session rules, the same session words or the vhost's `--auth-cookies`
  match (`_app*` covers `_app_id`, never `_app_login` or `_app_token`). Changing the list starts the vhost
  from an empty cache (a new generation). `--no-tracking-cookies` clears it.
  The cfm-admin editor and the micro recipes have the same list as a menu.
- **Complianz' consent banner needs nothing.** A visitor who answered it (`cmplz_*` cookies) gets stored pages as anyone
  does. The site is not told of the answer when a page is fetched to be stored, so each copy is the page of a
  visitor who did not answer, and nobody gets a page made by another's consent; the plugin does the rest in the browser. What
  that costs: content that the *site* gives by the answer (the plugin's `[cmplz-consent-area]`) stays blocked in the
  page, for those who agreed too. For such a site `--auth-cookies 'cmplz_*'` (the option replaces the list): then they pass by the
  cache (`auth:cmplz_…` in WHY NOT). An answer that *sets* a `cmplz_*` cookie is never stored. The other consent
  plugins' cookies (Cookie Notice, CookieYes, Moove) keep a page out as before.
- **`--ignore-recently-viewed`** (off by default, one site at a time, micro only). WooCommerce's "Recently viewed products"
  widget has every product page set `woocommerce_recently_viewed`, so none can be stored. With this they can. The site is
  never sent the cookie when a page is fetched to be stored, and the edge takes it out of the answer, so nobody gets another
  visitor's list. **The price:** the widget is empty in stored pages, and products seen on them do not go on the visitor's list,
  which anything else that reads the cookie misses too; ask the owner first. Only that exact
  name: a login, a session or a cart next to it keeps the page out as ever. Changing it starts the site's pages from an empty cache.
  The daemon refuses it where the running cfm-edge does not know of it; after a downgrade such a cfm-edge caches nothing for the
  site, and an older daemon cannot read its policy: turn it off first. It can be set during a trial, which then counts such pages as copies.
- WHMCS' cookies (`WHMCS<random>`, its session) are on the built-in session list since the cfm-edge released with this; for an
  older one, put the install's own name on `--auth-cookies`.
  Such a name on a site's tracking cookies is taken off at the daemon's start, and that site's cache starts over.
- A change reaches the edge in about 2 s, also while `SITE_CACHE = 0`: the daemon writes
  `/var/lib/cfm/site-cache.policy` and cfm-edge reads it itself.

Every set, remove and purge, including refused ones, writes a
`[site_cache] action=… host=… result=… actor=admin|scoped:<vhosts> remote=…`
line to `cfm.log`.

## 4. Is it working? Checking one URL

**The debug stamp.** Run this on the box itself, against the edge's HTTPS
listener and the vhost's IP (port 443 on loopback reaches the origin, not the
edge):

```bash
curl -sk -o /dev/null -D - -H 'X-CFM-Cache-Debug: 1' -H 'Accept-Encoding: gzip, br' \
  --resolve shop.example:9043:<vhost-ip> 'https://shop.example:9043/some/path'
```

Keep the `Accept-Encoding` header: like a browser's, it lets the response be
stored. Without it (curl's default) nothing the origin compresses is ever
stored for the request, so repeated runs show `status=MISS` and never `HIT`
(the encoding rail, §1).

The edge answers only for trusted sources: the box, its own IPs,
`IGNORE_IPS` / `IGNORE_NETS`. It stamps:

```
X-CFM-Cache: observe static=<on|off> micro=<off|<lifetime>s[+<old copy>s]> gen=<n> [status=<HIT|MISS|BYPASS|…>] [store=yes|store=no:<why>] [microcache=would/<n>s | microcache=bypass:<reason>]
X-CFM-Cache: not-reported
```

**"I turned micro on and it stays MISS."** One debug request answers it: on a
micro fetch (`status=MISS` / `EXPIRED`) the stamp says whether nginx stores the
answer, `store=yes`, or why not, `store=no:<why>`. The next requests for that
URL show the same reason as `microcache=bypass:uncacheable:<why>` (and the
access log as `mwhy="uncacheable:<why>"`, for any visitor) while the
remembered mark lasts. `<why>` is one of:

| `<why>` | The origin's answer |
|---|---|
| `setcookie:<name>` | sets a cookie that is not a tracking one: the first such cookie's NAME (never its value; one over 27 letters is cut and ends in `.` once remembered). An analytics cookie here (e.g. `setcookie:_clck`) can go on the vhost's tracking cookies (§3); a session cookie means the page really is per visitor |
| `setcookie:_` | a `Set-Cookie` line the edge cannot read (no `=`, several cookies joined by `,`) |
| `not-reported` | cfm-edge said nothing (`edge_health` `native-cache`) |
| `cache-control` | `Cache-Control: private` / `no-store` / `no-cache` / `s-maxage=0` (often a PHP `session_start()`) |
| `x-accel-expires` | `X-Accel-Expires: 0` or `@<time>` |
| `status:<code>` | not a 200 (a redirect, a 404, …); `status:_` when the site was tried more than once |
| `vary` | `Vary: *` or a `Vary` over 128 bytes |
| `session-header` | a `Cart-Token` / `woocommerce-session` header |
| `x-accel-buffering` | `X-Accel-Buffering: no` (nginx streams it) |
| `too-big` | over 5 MB |

- An opt-out row (`off <host>`) under a broader armed wildcard shows both tiers `off`.
- `not-reported`: cfm-edge has no policies (`edge_health` `native-cache` says why), and nothing is cached.
- **No header at all** means one of these:
  - `SITE_CACHE = 0`;
  - the request did not come from a trusted source;
  - the host has no policy (none of its own and no covering wildcard);
  - the host is opted out and no armed wildcard covers it. The daemon leaves such
    a row out, since there is nothing to opt out of;
  - it went to the :9080 listener (the stamp is HTTPS only).

- `status=` is the nginx cache verdict for a request that went through a cache
  location.
- `microcache=` is Tier B's request-side verdict for a micro-armed vhost. It
  reports the verdict even in dry run.
- Reasons:

  | Reason | Why the request is not micro-cached |
  |---|---|
  | `method` | not GET/HEAD |
  | `authorization` | the request carries `Authorization` |
  | `range` | a `Range` request |
  | `event-stream` | `Accept: text/event-stream` |
  | `fragment` | a partial-page request (X-Requested-With, HX-Request …) |
  | `credential-header` | Cart-Token, X-WP-Nonce, X-Api-Key … |
  | `path` | an admin, script or transfer path, or a `?doing_wp_cron` / `?_envelope` query |
  | `panel` | a panel or webmail host |
  | `auth:<cookie>` | a session cookie |
  | `strict:<cookie>` | strict mode, and the cookie is not on the ignore list |
  | `cookie-size` | a `Cookie` header over 8 KB |
  | `uncacheable[:<why>]` | the page recently could not be stored; `<why>` names the reason (below) |
  | `location` | not the HTTPS `location /` (stamp only) |

- A request from the box skips cfm.lua (Step 0a). For HTML the stamp therefore
  shows the would-verdict only.

**The access log.** For real traffic, the served verdict is in the edge's main
access log:
- the fields are `ucache="$upstream_cache_status"` (quoted, e.g. `ucache="HIT"`)
  and `up=cfm_apache_static | cfm_apache_micro | cfm_apache`;
- `mwhy="…"` (last field) says why a request on a micro-armed vhost was NOT
  micro-cached: one of the reasons in the table above, e.g.
  `mwhy="auth:wordpress_logged_in_<hash>"` for a visitor still carrying a
  session cookie. Three reasons come from cfm.lua, for a request allowed
  before micro is ever asked: `clearance` (a visitor holding a valid
  `cfm_clearance` cookie, on an edge conf older than 2026-11-24 only: since,
  the fast path is a micro entry and gives micro's own reasons), `waf` (a logonly WAF hit other than rule 337 or 531 alone, or an uninspected request) and
  `self-ip` (the node's own addresses, and `IGNORE_IPS` / `IGNORE_NETS`), and `cdn` for a CDN of the bypass list
  (QUIC.cloud), which is never micro-cached. So does `websocket`: a WebSocket
  handshake always goes to the origin. A crawler of the bypass list
  (Googlebot, Bingbot, Applebot, …) on a micro-armed vhost IS micro-cached,
  in its own keyspace (`up=cfm_apache_micro`; its entries never reach a
  visitor; `site-cache stats` counts its HITs with the visitors'). It carries a cookie's NAME only, never its value, with
  anything outside `[A-Za-z0-9_.:-]` as `_`. `-` for every other request: a
  micro-served one, a vhost without micro, a static asset, the panel
  listeners. (cfm_cache.micro_gate sets `$cfm_micro_why`; the log reads it
  through a map on `$cfm_upstream`, so a server that never declares it, the
  panel listeners, logs `-` without an "uninitialized variable" warning.)
  An edge conf older than this field just has no `mwhy=`;
- cfm-edge writes `/var/log/cfm-edge/access.log`. (`access.cfm.log` holds only challenge and
  block lines.)
- the same lines are available through the MCP tool `edge_access_tail`.

`ucache="-"` with `up=cfm_apache` means the request never reached a cache
location. That is normal for HTML while Tier B is in dry run or declines it.

## 5. Reading the stats

**One site:** cfm-admin → Site cache → "Find a site". Any part of the name finds it ("enautilia" finds `e-nautilia.gr`), and every
name in the page's lists opens it too; the address (`?site=<host>`) can be sent to somebody. In front: the next step, the switches and what it gives. Folded below:

- **what it gives:** people served a copy, the site's time and the data saved, hits and misses of people, bots and static files, by the
  hour or the day, over 24 hours to 30 days;
- **why the other pages were no copy:** every reason with its share, the largest first, and what to do about it (a `Vary` header, a
  cookie by name, the site's own `private`, copies that ended). A cookie that CFM does not know has a button too, "It is of statistics: ignore it": press it only
  when you are sure (§3). A login's, a session's or a cart's never has one. These are whole pages that people opened, over 48 hours at most and only since the policy last
  changed, so the share differs a little from the one above;
- **for a site without the page cache:** the most it could give, or what its trial says (§7a). The data is "not all measured yet" for a day after
  the upgrade, and for a trial that began before it.

In a shell: `cfm webtop site-cache history <host>`. By MCP: `site_cache_history` and `site_cache_candidates` with `host`.

```bash
cfm webtop site-cache stats [host]      # also: MCP site_cache_stats, GET /api/v1/site-cache/stats
```

- **Where the numbers come from.** The daemon counts the edge's log lines as they arrive, for the
  vhosts armed at that moment, with both tiers in one row.
- **When they reset.** They run since the daemon started (a save of `detectors.conf` keeps them). By the
  hour and across restarts: `site-cache history`.
- **What is counted.** A 200 or 304 response that went through a cache
  location: the static-asset locations, and the micro locations while
  `MICRO_CACHE_ENFORCE = 1`. HTML that Tier B declines, or that it only
  evaluates in dry run, is **not counted**. Use the debug stamp for those.
- **BYPASS** is a counted request that could not use the cache. That is
  usually one of these:
  - a static asset of an armed vhost whose static tier is off (a micro-only
    vhost shows its assets as BYPASS, which is expected);
  - a request with an `Authorization` header;
  - a panel or webmail host under an armed wildcard;
  - any request while `SITE_CACHE = 0`.
- **MISS includes clients that accept no compression.** A request that
  accepts neither `br` nor `gzip` (a crawler or scanner without
  `Accept-Encoding`, `curl`) is a MISS for anything the origin compresses,
  and its response is never stored (the encoding rail). A vhost that such
  traffic hits hard shows a lower hit ratio without anything being wrong.
- **The hit ratio** is strict: HIT ÷ (everything except BYPASS). STALE,
  UPDATING and REVALIDATED are served from cache but sit in the denominator,
  so read the breakdown too. The CLI table shows HIT, MISS, EXPIRED, STALE and
  BYPASS; UPDATING and REVALIDATED are in the API and MCP JSON.
- **Near-zero HIT with high MISS/EXPIRED** means the origin is not sending
  cacheable responses (e.g. `private`, `no-store`, a session `Set-Cookie` —
  a PHP session started for every visitor, `PHPSESSID` with `no-store`, is the
  common one), or the
  location is misconfigured.
- **By tier:** `site-cache history`.
- **What next?** The same command, and cfm-admin's "Need a look", say of each site whether it gains and what could be done:
  copies that live longer (a "Keep them 5 min" button: 5 minutes, then 1 hour), a cookie to ignore, a plugin that opens a session for everyone, or a site that
  nobody asked for here in a week. It reads the pages people opened over the last 48 hours, only since the policy last changed, and waits a day after a change or a purge by hand. In
  the first 30 days after the upgrade the totals over 7 and 30 days still count what scripts fetched as pages, and show less than there was.
- **Which cookies keep the pages out:** `site-cache history <host>`, or cfm-admin's Site cache page under Tools, "Cookies in
  the way", by name (never a value; `*` is a random part, "other" what had no room). "The visitor sent it": such a request is not
  asked of the cache. "The page set it": the answer is not stored. Next to a known one of ads or statistics
  the page has a button that adds it to the vhost's tracking cookies, and the cache starts over. Any other name may be a login: find
  out what it is, then list it by hand (§3). A request counts under the first such
  cookie in it, so another may show once one is ignored.

## 5a. Longer lifetimes: presets, old copy, auto-purge

```bash
cfm webtop site-cache set shop.example --preset normal     # 5 min, old copy up to 1 h, auto-purge on a save
cfm webtop site-cache set shop.example --micro-ttl 10m --micro-stale 30m --auto-purge orders
cfm webtop site-cache history shop.example --hours 48      # people / bots, what it saved, why not
```

| Preset | TTL | Old copy after it | Auto-purge |
|---|---|---|---|
| `safe` | 60 s | none | off |
| `normal` | 5 min | 1 h | saves |
| `shop` | 5 min | 1 h | orders (saves too) |
| `long` | 1 h | 6 h | saves |

- **How old can a page be?** The two times together: what auto-purge does not see (cron, imports, the
  command line, `admin-ajax.php`, apps other than WordPress) shows only then, or after a purge.
- Check one save: change a page, then `history` shows one more auto-purge, and an anonymous request the change.
- A vhost that existed before 2026-12-29 has none of this until someone sets it.
- `x` and `www.x` are one policy unless both have one.

## 6. Purge

```bash
cfm webtop site-cache purge shop.example    # one policy key (a wildcard purges all its sub-hosts)
cfm webtop site-cache purge shop.example /news/        # one path, with any query
cfm webtop site-cache purge shop.example '/shop/*'     # all that starts with it (quote the *)
cfm webtop site-cache purge --all           # every vhost (admin only)
```

- A purge issues a new **generation**, which is part of every cache key, so
  the old objects become unreachable.
- It is at the edge in about 2 s, also while `SITE_CACHE = 0`.
- **A path** is as the browser asks for it (a URL works too); its query does not count.
  `/news` and `/news/` are two paths. The front page is `/`, and `/*` is the whole site. A purge
  of a path takes that page and nothing that also shows its content (a home page, a category): purge
  those too, or the site.
- Another micro TTL purges too: a stored page keeps the one it was stored with.
- Old objects stay on disk until they age out (`inactive`) or LRU evicts them.
- A purge covers one policy key. A host that goes back under a covering
  wildcard serves the wildcard's objects; purge the wildcard to clear those.
- A purge needs the policy to exist: after `remove`, a purge of that host
  returns 404. Purge first. A policy added again later starts on a new
  generation anyway.

## 7. Arming Tier B on a vhost

`MICRO_CACHE_ENFORCE = 1` is the default, so arming a vhost's micro tier
serves its anonymous pages from cache at once. What keeps a logged-in page out
of the cache is the cookie rail, so for a kind of app this node has not
micro-cached before (a shop, a membership site, anything with its own session
cookie), find its session cookies first:

1. Arm it strict: `cfm webtop site-cache set <host> --micro micro_safe
   --micro-ttl 5s --strict-cookies`. Any cookie not on the ignore list
   (analytics, consent, `cfm_*`) now bypasses, so no visitor holding a session
   is served from cache while you check.
2. Log in to the app in a browser and read its cookies. From the box, send each
   one on its own with the debug stamp (§4) on a logged-in page and a cart
   page (`-H 'Cookie: <name>=<value>'`):
   - `bypass:auth:<name>`: the rail knows it as a session cookie;
   - `bypass:strict:<name>`: it bypasses only because of strict mode. If it is
     a session cookie, add it with `--auth-cookies`, then check it again;
   - no bypass reason: an analytics or consent cookie on the ignore list.
3. When every session cookie shows `auth:`, drop strict
   (`--no-strict-cookies`), or keep it for this vhost (less cache, nothing to
   maintain).
4. From an outside client, run steps 5–7 of the on-box checklist in
   `site-cache-design.md` §5.7: anonymous MISS then HIT, a logged-in visitor
   never served a cached page, anonymous HITs again after logout. Check that
   access-log lines with `ucache="HIT"` and `up=cfm_apache_micro` show up.

The debug stamp works whatever `MICRO_CACHE_ENFORCE` says; steps 4's MISS/HIT
checks need it at `1`. `MICRO_CACHE_ENFORCE = 0` is the node-wide dry run: it
stops the micro tier on every vhost of this node, not only the one you check.

To roll back one vhost, `cfm webtop site-cache set <host> --micro off`; the
whole node, `MICRO_CACHE_ENFORCE = 0` (dry run again within about 15 s). If
anything wrong was cached, also purge the affected vhost, or `purge --all`.

## 7a. Which site next: candidates and trials

```bash
cfm webtop site-cache candidates            # or cfm-admin, "Worth a trial" and Tools; MCP site_cache_candidates
cfm webtop site-cache trial shop.example    # judge its pages, store none
cfm webtop site-cache trial shop.example off
```

- **The list** has every site without the page cache (opted-out ones aside), over the last 24 hours, by the server time that copies up to 1 h
  old would save. It is an **upper bound**: a page counts when its URL was asked for less than an hour before. The log line
  has no cookies in it, so a site that opens a session for every visitor looks as good as any.
- **A trial** gives the real number. cfm-edge judges each page as if the page cache were on (its cookies, its headers, the site's
  answer) and says no to every one, so nothing is stored and nothing changes for a visitor. After a day or two it says how many pages would have
  been copies, which cookies kept the others out, and how many more there could be at most if the site stopped giving everyone a
  `PHPSESSID`, the recently-viewed cookie or one of statistics. A login's or a cart's is never counted so.
- What a trial does not see: a request without `Accept-Encoding` (never stored), and the pages that a save would have emptied. A cookie
  that the site sets only for who agreed to Complianz' banner keeps a page out of a trial, and not out of the cache, which hides the answer. It counts
  nothing while `SITE_CACHE` or `MICRO_CACHE_ENFORCE` is 0.
- The server's own requests count in neither, nor do those from `IGNORE_IPS` / `IGNORE_NETS`: the edge never gives them a copy. So **your own visits from the office may not
  show in a trial**. A plugin that preloads its cache (WP Rocket) asks for every page from the server's address, as a browser. Until 2026-12-31 such requests counted, and the
  site looked better on the list and worse on a trial than it is. A trial that ran then is put right by itself, the list within a day; where a cron job
  warms the site with `curl` or `wget`, start the trial again.
- The usual find is `PHPSESSID` set on every page. **Never ignore it**: find what opens the session. On the fleet that was PixelYourSite in most
  cases (its settings can turn its session off) and one shop platform. `woocommerce_recently_viewed` comes from WooCommerce's
  "Recently viewed" widget, on product pages: the site can ignore it (`--ignore-recently-viewed`, §3).
- Turning the page cache on ends the trial and keeps the cookie lists. Ending the trial of a site that had no policy leaves none, and
  cookie lists set meanwhile go with it.
- **cfm-edge first.** The daemon starts no trial with one that does not know of them. After a downgrade, though, one from before 2026-12-30 does not know the policy file's line for a trial and caches nothing for that site, its static files included. A daemon from before then (a
  downgrade) cannot read the policy of a site on trial either, with the same result: end the trials first.
- A site is tried by the name that has its policy (`x` or `www.x`); a host that a wildcard's policy covers needs a policy of its own first.
- How long: up to 1 hour (preset `long`) is enough for nearly every site. A longer one gains more on paper, but a WordPress page holds
  one-time codes for its forms that end after 12 to 24 hours, and an old page is what a visitor notices.

## 8. Incident: something wrong is being served

Keep this order.

1. Set `SITE_CACHE = 0` in `detectors.conf` and save. Caching stops on the
   node within about 15 s (of static files about 7 s), and no policy is lost.
2. Run `cfm webtop site-cache purge --all`.
3. Set `SITE_CACHE = 1` and save.

No reload is needed since 2026-12-29: cfm-edge reads the purge whatever the switch says. The old objects are
unreachable about 2 s after step 2.

For one bad vhost, you don't need the switch:
1. `purge <host>` first. After a `remove`, a purge returns 404.
2. Then `off <host>` if it should stay uncached.
3. Both are at the edge in about 2 s.

If the bad objects were stored under a covering wildcard's key, purge the
wildcard too (§6).

## 9. Timing at a glance

| Change | Reaches the edge |
|---|---|
| `SITE_CACHE` / `MICRO_CACHE_ENFORCE` (save `detectors.conf`) | ~15 s (~5 s for the daemon, then ~10 s for the edge; static files ~2 s), no reload |
| Policy set / off / remove / purge | ~2 s |
| Stats | as the requests are logged |

## 10. Disk and housekeeping

- **Where the caches live.** Under `/var/cache/nginx`: `cfm_static` (10 GB,
  `inactive=7d`) and `cfm_micro_{60,300,3600,86400}s` (2 to 3 GB at most each; a page is in the first its lifetime fits). The retired `cfm_micro_{1,2,5,10,30,90,120}s` dirs of an older install are left in place (no conf uses them; `rm -rf` them once every edge runs the new conf). Downgrading cfm below 2026-11-20 needs the older edge conf back too (the package deploys it when its `-t` passes): the older Lua still routes a stored 1 s / 2 s or empty micro TTL to `@cfm_micro_1s`, which the new conf no longer has (a 500 for that vhost's anonymous visitors). The same holds below 2026-12-29 (`@cfm_micro_5s` to `_120s`).
  The daemon creates them on start and the installers and packages create them
  before any `-t`, owned `root:cfm`.
- **Disk rails.** They bound how much the cache can write; they do not make
  a fill impossible.
  - Every zone has `min_free=2g`: while the filesystem holding
    `/var/cache/nginx` has less than 2 GB free, nginx's cache manager evicts.
    It checks about every 10 s, so a fast fill can dip below the floor for
    that long before eviction starts.
  - On a filesystem that stays under 2 GB free, Site Cache is effectively
    off: every object is evicted within ~10 s of being stored, stats show
    mostly MISS, and nothing is logged. Free space on `/var` is the first
    thing to check when an armed vhost never HITs.
  - Tier A stores a URL only on its second request (`proxy_cache_min_uses 2`:
    a one-off random query string never reaches the disk), so an asset is a
    MISS twice and a HIT from the third request; a purge (§6) costs one extra
    origin fetch per asset.
  - Tier A never stores a response that declares a `Content-Length` of 10 MB
    or more. A response without one (an origin compressing on the fly, e.g.
    cPanel "Optimize Website", sends it chunked) is not capped.
  - Tier B never stores one of **5 MB** or more (`$cfm_micro_too_big`): a
    dynamic download that reaches `location /` (a PHP-served zip, PDF or
    export) is served, not stored, and its key is remembered as uncacheable,
    so the next requests go to the origin direct. A chunked one (no
    `Content-Length`) is not capped; the zone's `max_size` bounds it.
- **Retired cache dirs.** Nothing creates these any more, and the current
  confs name none of them, so they are safe to delete:
  - `/var/cache/nginx/cfm_micro`, from before the per-bucket zones;
  - `/var/cache/angie/cfm_static` and `/var/cache/angie/cfm_micro`, from older
    Angie installs.

  Check first that no live conf still names one:
  ```bash
  grep -rnE 'cache/nginx/cfm_micro([^_]|$)|cache/angie/cfm_' /etc/cfm-edge 2>/dev/null  # expect nothing
  rm -rf /var/cache/nginx/cfm_micro /var/cache/angie/cfm_static /var/cache/angie/cfm_micro
  ```

## 11. Known limits (as built)

- Static TTL and recipe are labels. Tier A follows the origin's headers with a
  1 h fallback.
- `site-cache stats` is a live view since the daemon's start, and each row mixes both tiers;
  `site-cache history` is by tier and kept 30 days.
- `site_cache_stats` doesn't show the switch state (`SITE_CACHE`,
  `MICRO_CACHE_ENFORCE`). `site_cache_status`, the CLI `list` and the cfm-admin
  page (admin and scoped) do (§2).
- A cleared visitor (holding a `cfm_clearance` cookie) is micro-cached like
  any visitor (Step 2b is a micro entry since 2026-11-24; each gets their own
  cookie back, HIT included). Only on an edge conf older than that, which
  has no `$cfm_edge_sc`, does it still go to the origin (`mwhy="clearance"`).

## 12. `ignore long locked inactive cache entry` in the edge error log

```
[alert] 3244856#0: ignore long locked inactive cache entry 28c271c527a89cfb0d06fcd2f531066f, count:1
```

nginx's cache manager writes this (`ngx_http_file_cache_expire`) when an
entry has gone a zone's `inactive` time without a new request while some
request still holds it (`count` > 0). It does not delete the entry: it moves
it to the head of the zone's queue and checks again one `inactive` later. So
one held entry gives one line per `inactive` for as long as it is held. The
hex is the md5 of the entry's `proxy_cache_key`.

**Usually it is a slow origin, not a fault.** A micro request that misses holds
its entry for the whole origin fetch. The micro locations inherit
`proxy_read_timeout 600s`, but their zones' `inactive` is 60-390 s (§10), so
every micro MISS whose origin answers later than its zone's `inactive` writes
the line, once per `inactive`, until the answer arrives. Then the count drops
and the entry ages out as usual. A distributed crawl of a shop's filter URLs
(each one a MISS) against a throttled account (CloudLinux LVE faults, 503)
writes thousands of these in a few minutes. The cache is not harmed: nothing
is served stale or blocked because of it, and the entries are released. The
harm is the slow origin itself.

**A real leak looks different.** A worker killed while it held entries (`exited
on signal` in the same log) leaves them locked for good. The same key then
repeats every `inactive` for hours, through reloads (a reload keeps the
shared zone), until a restart or a hot binary upgrade makes a new zone. A
purge does not stop the lines: it moves the vhost to a new key, and the old
entry stays held.

Tell them apart by how often each key repeats. A request holds an entry for
for about `proxy_read_timeout` (600 s) at most (longer only if the origin
or the client trickles bytes slower than the timeouts), so a slow-origin key repeats at
most about 600 / `inactive` + 1 times: 6 in the 60 s zone, 2 in the 300 s zone, 1 in the others.

```bash
L=/var/log/cfm-edge/error.log
# Repeats per key: under the bound above, it is a slow origin.
grep -a 'long locked inactive' $L | grep -o 'entry [0-9a-f]*' | sort | uniq -c | sort -rn | head
# A worker that died, which a leak needs:
grep -ac 'exited on signal' $L
# The vhosts whose micro MISSes took 60 s or more (the bursts' hours should match):
grep -a 'ucache="MISS"' /var/log/cfm-edge/access.log | awk '{h="";r=0;for(i=1;i<=NF;i++){if($i~/^host=/)h=substr($i,6);if($i~/^rt=/)r=substr($i,4)+0} if(r>=60)print h}' | sort | uniq -c | sort -rn | head
```

To map one key to its URL, hash the micro key for a candidate URL from the
access log and compare: `printf '%s' 'g<gen>|sc1|<server_addr>|https|https://<host><uri>' | md5sum`.
`<server_addr>` is the address in the access log's `dst=` without the port.
Read `<gen>` from the `KEY:` line of any stored file of the same vhost
(`grep -ar 'https://<host>/' /var/cache/nginx/cfm_micro_60s | grep -a KEY: | head -1`).
It is `t<n>` for a visitor and `ct<n>` for a crawler. A held key usually has
no file on disk, because its fetch has not finished.

**In a fleet check** this line is not an incident on its own. It is one when
a key repeats past the bound above, or when it comes with `exited on signal`.
Otherwise report it as the vhost whose origin is slow (the third command)
and look at that account (LVE faults, the clients behind the MISSes).

Don't silence it by raising a micro zone's `inactive`:
`check_site_cache_config.sh` keeps it within twice the zone's longest lifetime (design §5.4). Raising it
would let a stale page be served longer on a failing origin (design, the
`use_stale` row).

Measured on orion, 2026-12-17 01:27-01:34: 1326 lines and 386 keys. 381 of
the keys were mydigit.gr's `cfm_micro_5s` MISSes, mostly WooCommerce filter
URLs from 371 client addresses. The origin answered in 60-402 s while the
account was at its LVE CPU, memory and process limits. No key repeated more
than 10 times (the bound is 11), and no worker had died. Every burst since
2026-12-10, the oldest log on the node, has the same pattern.
