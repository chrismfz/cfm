package mcpserver

// status_reads.go — small read-only "is X healthy / configured?" MCP tools that
// each wrap one existing admin /api/v1 status endpoint (the "minor read wins"
// group). Pure passthroughs via dispatchJSON: no logic, no new endpoints.

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func registerClamStatus(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "clam_status",
		Description: "ClamAV on-upload scanner health (box-wide): whether scanning is enabled, the effective scan scope/mode (archives-gate vs full, async vs inline, inline dry-run), the circuit-breaker state (open? since when? consecutive failures, last OK/last error), the work queue geometry (len/cap), and lifetime counters (scanned OK, scan errors, breaker-skips, queue drops, scope-skips, signatures ignored, inline blocks / dry-run hits). Answers 'is upload scanning actually running, or has clamd gone away / tripped the breaker / filled the queue?'. Not per-vhost — host-level daemon status.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/clam/health", nil)
	})
}

func registerNotifierStatus(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "notifier_status",
		Description: "Alert-notifier runtime status: which channels are configured/enabled (Slack/email/webhook/…) and the delivery runtime state — so you can answer 'are CFM's alerts actually going out, or is a channel disabled/misconfigured?'. The companion to the alerting you see on Slack/mail: if an incident happened but no alert arrived, check here. Read-only; secrets (tokens/webhook URLs) are not returned.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/notifier/status", nil)
	})
}

func registerHTTP3Status(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "http3_status",
		Description: "HTTP/3 (QUIC) opt-in status: the list of vhosts that have HTTP/3 enabled at the edge (the rest serve HTTP/1.1+2 only). Answers 'is HTTP/3 on for this site?' and 'which hosts opted in?'. Read-only view of the same opt-in list the `cfm` HTTP/3 CLI and the Vhost-controls UI manage.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/http3/list", nil)
	})
}

func registerSiteCacheStatus(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "site_cache_status",
		Description: "Site Cache per-vhost policies: per stored vhost (exact host or `*.suffix` wildcard), the static/micro tier + recipe/TTL, enabled or not, and the current purge generation. Answers 'is caching on for this site, and how?'. Caching is bypass-by-default. A vhost is cached when its own entry has a tier enabled, or — with NO entry of its own — when the most specific `*.suffix` wildcard in this list that covers it has one; an entry (exact or wildcard) with both tiers off is an explicit opt-out, never cached even under a broader armed wildcard. Two node knobs override this list: `[webdetector] SITE_CACHE = 0` turns ALL Site Cache off, and `MICRO_CACHE_ENFORCE = 0` (the default is 1) makes the micro tier a dry run that caches nothing — so a micro-only vhost is NOT cached then. Hosts under `unloadable` have a stored policy this daemon build cannot read (e.g. after a downgrade, or a host this version no longer accepts): they are treated as opted out, never cached. What the fields do at the edge: the static tier caches static assets with the origin's Cache-Control/Expires (1h fallback) — its stored recipe and TTL are labels only; the micro tier's TTL is any from 5s to 24h (empty = 5s; the recipe name does not set it) and applies only to HTTPS requests on the plain-allow path (a visitor holding a challenge-clearance cookie is not micro-cached); strict_cookies / auth_cookies / tracking_cookies are micro-tier settings (tracking_cookies: the vhost's extra analytics cookies whose Set-Cookie does not stop a page from being micro-cached — the edge strips them; Meta, Google, TikTok, Pinterest and Microsoft UET ids are built in). `purged` lists the paths purged apart from their site, each with its version. micro.stale: how long after the TTL a visitor gets the old copy at once while a new one is fetched; auto_purge: the site's pages go when its owner saves (saves) or an order comes in too (orders); page_generation: their own version since. trial_since: its pages are on trial (judged, none stored; see site_cache_candidates). A row of x covers www.x too, and the other way, unless that name has a row, or a wildcard, of its own. `switches` is the node knob state as the edge was last handed it: `site_cache` (SITE_CACHE) and `micro_cache_enforce` (MICRO_CACHE_ENFORCE), recorded each time the daemon writes /var/lib/cfm/lua/cfm_bridge_config.lua (its log line `cfm_bridge_config.lua written … site_cache=… micro_cache_enforce=…`); absent until that first write, or from an older daemon, whose configured knobs the `detectors_config` tool ([webdetector] section) shows. Read-only view of the same policy list the `cfm webtop site-cache` CLI manages.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/site-cache/list", nil)
	})
}

type siteCacheHistoryInput struct {
	Host  string `json:"host,omitempty" jsonschema:"one site (either of its www. / bare names); adds its points over time. Omit for every site"`
	Hours int    `json:"hours,omitempty" jsonschema:"how far back, 1 to 720 (default 24); by the hour up to 48, by the UTC day above"`
}

func registerSiteCacheHistory(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "site_cache_history",
		Description: "What the Site Cache GAVE each site over the last hours or days (kept 30 days, across restarts), the micro tier (`pages`) and the static tier apart. `people` and `bots` (by user agent: a bot that says it is a browser counts as people): `copy` a good copy, `old` an old copy given while a new one was fetched, `fetched` the site answered, `passed` a page the cache was not asked for, with `why` (auth = a login, session or cart cookie; uncacheable/setcookie = the page sets a cookie; …). `people_copy_pct` is copies of all the pages people asked for; `bytes` what the copies held; `saved_seconds` the copies times what a fetch of the same site took in the same window (null: nothing to tell from); `auto_purges` how often the owner's saves emptied its pages. `cookies` names the cookies that kept pages out, the most first (names only, a random part is `*`; `cookies_other` the pages of the rest): `how` auth or strict = the visitor sent it, set = the page set it; `ignore` = the entry for the site's tracking_cookies that would let such pages in (only if it is of ads or statistics), `listed` = it is there already, `why_not` = why it cannot be. Answers 'is the cache worth it for this site, and what keeps it from more?'. `sites`: every site with the page cache on, those without traffic too: `state` (good, some, little; few = too few pages to tell; quiet = nobody asked for it here in a week; off = switched off on this node), `step` and `say` = what could be done next, for `pct` % of the pages people opened (`copies` of `pages` over the last `hours`, at most 48 and only since the policy changed; no API, admin or script requests); a proposal for the operator, nothing acts on it. With `host`: `policy` (whose policy decides it, empty = none), `points` by the hour or day, and in `sites` `causes` = why ALL its pages that were no copy were none, the most first, each with `say` (anew = no copy yet or it had ended, vary-* = the site's Vary header, cookie = one by name; `list` = the tracking_cookies entry of one CFM does not know, for a person to decide, never proposed): start there for 'what is wrong with the cache of this site?'. The live counters are site_cache_stats. Read-only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in siteCacheHistoryInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		if h := strings.TrimSpace(in.Host); h != "" {
			q.Set("host", h)
		}
		if in.Hours > 0 {
			q.Set("hours", strconv.Itoa(in.Hours))
		}
		return dispatchJSON(ctx, d, "/api/v1/site-cache/history", q)
	})
}

type siteCacheCandidatesInput struct {
	Host string `json:"host,omitempty" jsonschema:"limit to one site (e.g. shop.example.com), also one too small for the list; omit for the sites that would gain most"`
}

func registerSiteCacheCandidates(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "site_cache_candidates",
		Description: "The sites WITHOUT a page cache (micro tier) that would gain most from it, over up to 24 hours (`hours`: how many there are numbers of), by the server time copies would save, and the sites on TRIAL first. `people` / `bots` pages asked for (without the server's own requests, such as a cache preload, and those of IGNORE_IPS / IGNORE_NETS), `people_could` / `bots_could` how many could have been copies up to 1 h old: an UPPER BOUND, because the log line has no cookies in it (a site that opens a session for every visitor gains nothing until that ends). `logged_in`: pages of people who used the site's admin; `avg_ms` what a page takes; `saved_bytes` what the copies would have held (null: not all measured). `trial`: cfm-edge judged each page by the real rules and stored none, so these are real: `copies`, `first` (the fetch of a copy), `cookie` (kept out by one), `other`, of people; `freed` = at most so many copies more if the site stopped giving everyone a PHPSESSID, WooCommerce's recently-viewed cookie or one of statistics (never a login's or a cart's); `why` and `cookies` name what kept pages out (names only; how auth/strict = the visitor sent it, set = the page set it). Answers 'which sites should get the page cache, and what stands in the way?'. Read-only: a trial is started with `cfm webtop site-cache trial` or in cfm-admin.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in siteCacheCandidatesInput) (*mcp.CallToolResult, any, error) {
		var q url.Values
		if h := strings.TrimSpace(in.Host); h != "" {
			q = url.Values{"host": {h}}
		}
		return dispatchJSON(ctx, d, "/api/v1/site-cache/candidates", q)
	})
}

type siteCacheStatsInput struct {
	Host string `json:"host,omitempty" jsonschema:"limit to one request host (e.g. www.myip.gr), resolved to the policy key the edge counts it under; omit for every reported vhost"`
}

func registerSiteCacheStats(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "site_cache_stats",
		Description: "Site Cache EFFECTIVENESS per vhost: HIT / MISS / EXPIRED / STALE / UPDATING / REVALIDATED / BYPASS counts and a derived STRICT hit ratio (hit / cacheable, BYPASS excluded), counted from the edge's log lines, ONLY for currently-ARMED vhosts, since the daemon started (site_cache_history has them by the hour and across restarts). Answers 'is this armed vhost actually served from cache?'. What is counted: a 200/304 response that went through a cache location — the static-asset locations, and the micro locations while MICRO_CACHE_ENFORCE = 1 — both tiers in one row. A request the micro tier declines (a session cookie, an admin path, …) or only evaluates in dry-run never reaches a cache location, so it is NOT counted (the X-CFM-Cache debug stamp shows why). BYPASS is a counted request that could not use the cache: mostly a static asset of an armed vhost whose static tier is off (a micro-only vhost shows its assets as BYPASS — expected), a request with an Authorization header, a panel/webmail host under an armed wildcard, or anything while SITE_CACHE = 0. Read the full breakdown, not just the ratio: STALE/UPDATING/REVALIDATED are also served from cache but sit in the denominator, so the strict ratio understates a vhost that leans on stale-while-revalidate. A request accepting neither br nor gzip (a crawler or scanner without Accept-Encoding, curl) is a MISS for anything the origin compresses and is never stored (the encoding rail), so such traffic lowers the ratio by design. A vhost with near-zero HIT *and* high MISS/EXPIRED means the origin isn't returning cacheable responses (or a caching misconfig — e.g. the buffering/no-store class). Pass `host` to drill into one: it resolves as the edge does — the host's own exact policy first, else the most specific `*.suffix` wildcard covering it; an opted-out host (or one under an opted-out wildcard) returns nothing, and a scoped caller only resolves to keys its scope holds. Read-only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in siteCacheStatsInput) (*mcp.CallToolResult, any, error) {
		var q url.Values
		if h := strings.TrimSpace(in.Host); h != "" {
			q = url.Values{"host": {h}}
		}
		return dispatchJSON(ctx, d, "/api/v1/site-cache/stats", q)
	})
}

func registerMailRuntime(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mail_runtime",
		Description: "SMTP/spamd runtime SATURATION — the 'mail is up but wedged' signal the queue summary can't see. Reports current inbound SMTP sessions vs Exim's smtp_accept_max, and active spamd scanner children vs --max-children, each as current/max → utilisation% → a saturation class (ok/warn/critical), plus the worst of the two. Answers 'why is submission (587) timing out even though Exim and spamd are running?' — e.g. spamd saturated (10/10 children) backing up SMTP sessions until Exim hits its connection cap. A cap that can't be read from config shows 'unknown' (never a false 'ok'). Host-level, read-only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/mail/runtime", nil)
	})
}
