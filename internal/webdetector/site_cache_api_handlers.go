// internal/webdetector/site_cache_api_handlers.go
//
// HTTP handlers for the Site Cache per-vhost CRUD API (see site_cache.go and
// docs/site-cache-design.md).
//
// Security model — identical to the http3 / challenge-access handlers:
//   - Admin token / loopback → vhostScopeFromContext returns nil → full access.
//   - Scoped token (cPanel plugin) → allowlist map; a write's target host must
//     be inside the token's allowlist (scopeAllowsVhosts), and list results are
//     filtered to the caller's own hosts. A scoped cPanel user gets the SAME
//     power as an admin over their OWN vhosts (any recipe, custom TTL, OFF,
//     per-host purge) — but never another tenant's host. Purge-all is
//     admin-only.
//
// Endpoints:
//   GET  /api/v1/site-cache/list                 — policies (scope-filtered), plus
//                                                  `unloadable`: hosts whose stored
//                                                  policy this build cannot load, and
//                                                  `switches`: the node's SITE_CACHE /
//                                                  MICRO_CACHE_ENFORCE as last handed
//                                                  to the edge (to every caller)
//   GET  /api/v1/site-cache/get?host=            — one vhost's policy
//   POST /api/v1/site-cache/set                  — merge-upsert (body = SiteCachePatch);
//                                                  both tiers off = an explicit opt-out
//                                                  (also under a broader armed wildcard)
//   POST /api/v1/site-cache/remove?host=         — DELETE a vhost's policy (the host
//                                                  then follows a covering *.suffix)
//   POST /api/v1/site-cache/purge?host=[&path=] | ?all=1 — bump generation (all=admin);
//                                                  path: one path, or /start/*
//   GET  /api/v1/site-cache/stats[?host=]        — per-vhost cache verdict counts
//                                                  (site_cache_stats.go)
//   GET  /api/v1/site-cache/history[?host=][&hours=] — what the cache gave, 30 days
//                                                  (site_cache_history.go)
//   GET  /api/v1/site-cache/candidates[?host=]   — the sites without a page cache that would gain
//                                                  most, and the trials (site_cache_gain.go)

package webdetector

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"

	"cfm/internal/logging"
)

type siteCacheListResponse struct {
	Rows []SiteCacheEntry `json:"rows"`
	// Unloadable lists the hosts of stored policies this build cannot load (a
	// newer build's recipe or field after a downgrade, or a host this version
	// no longer accepts) that have no row in Rows: the edge treats each as
	// OPTED OUT (never cached), not as "no entry". Scope-filtered like Rows.
	Unloadable []string `json:"unloadable,omitempty"`
	// Switches is this node's SITE_CACHE and MICRO_CACHE_ENFORCE as the edge
	// was last handed them. They are node-wide settings, not another tenant's
	// data, so a scoped caller gets them too: without them its page cannot
	// tell a dry-run micro tier from a live one. Absent until this daemon has
	// written them (PublishSiteCacheSwitches).
	Switches *SiteCacheSwitches `json:"switches,omitempty"`
}

// SiteCacheSwitches is the pair of [webdetector] knobs that override every
// per-vhost policy on this node.
type SiteCacheSwitches struct {
	// SiteCache false: this node caches nothing. The Lua does not ask about a page, and the edge's
	// policy file says no for static files (edge_cache.go).
	SiteCache bool `json:"site_cache"`
	// MicroCacheEnforce false: the micro tier is a dry run on this node,
	// nothing is stored (the default is true).
	MicroCacheEnforce bool `json:"micro_cache_enforce"`
}

// publishedSiteCacheSwitches is what the detectors manager last wrote to the
// edge's cfm_bridge_config.lua. It is package-level, not per Engine, because
// the manager writes that file before the detectors are built: a reload whose
// webdetector fails to build leaves the OLD engine answering the API, and a
// copy on it would report the old pair while the edge runs the new one.
var publishedSiteCacheSwitches atomic.Pointer[SiteCacheSwitches]

// PublishSiteCacheSwitches records the pair the edge was just handed. The
// manager calls it after each successful cfm_bridge_config.lua write, so a
// failed write keeps the last pair the edge really has.
func PublishSiteCacheSwitches(sw SiteCacheSwitches) {
	publishedSiteCacheSwitches.Store(&sw)
}

type siteCacheResultResponse struct {
	// A pointer so an error response carries no entry at all (omitempty is a
	// no-op on a struct value, which used to marshal a zero entry beside the
	// error).
	Entry *SiteCacheEntry `json:"entry,omitempty"`
	Error string          `json:"error,omitempty"`
}

// scopeFilterSiteCache returns only the policies a scoped token may see/manage
// (host inside the token allowlist). nil scope (admin/loopback) returns all.
func scopeFilterSiteCache(entries []SiteCacheEntry, r *http.Request) []SiteCacheEntry {
	scope := vhostScopeFromContext(r.Context())
	if scope == nil {
		return entries
	}
	out := make([]SiteCacheEntry, 0, len(entries))
	for _, e := range entries {
		if vhostAllowed(strings.ToLower(e.Host), scope) {
			out = append(out, e)
		}
	}
	return out
}

// GET /api/v1/site-cache/list
func (e *Engine) handleSiteCacheList(w http.ResponseWriter, r *http.Request) {
	if e == nil {
		writeJSON(w, http.StatusOK, siteCacheListResponse{Rows: nil})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	var unloadable []string
	scope := vhostScopeFromContext(r.Context())
	for _, h := range e.SiteCacheFrozenHosts() {
		if vhostAllowed(h, scope) {
			unloadable = append(unloadable, h)
		}
	}
	writeJSON(w, http.StatusOK, siteCacheListResponse{
		Rows:       scopeFilterSiteCache(e.SiteCacheList(), r),
		Unloadable: unloadable,
		Switches:   publishedSiteCacheSwitches.Load(),
	})
}

// GET /api/v1/site-cache/get?host=<host>
func (e *Engine) handleSiteCacheGet(w http.ResponseWriter, r *http.Request) {
	if e == nil {
		writeJSON(w, http.StatusNotFound, siteCacheResultResponse{Error: "engine unavailable"})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, siteCacheResultResponse{Error: "missing host"})
		return
	}
	if !scopeAllowsVhosts(r, []string{host}) {
		writeJSON(w, http.StatusForbidden, siteCacheResultResponse{Error: "host not in scope"})
		return
	}
	host = e.siteCacheOwnerFor(r, host)
	entry, ok := e.SiteCacheGet(host)
	if !ok {
		writeJSON(w, http.StatusNotFound, siteCacheResultResponse{Error: e.siteCacheNoPolicyMsg(host)})
		return
	}
	writeJSON(w, http.StatusOK, siteCacheResultResponse{Entry: &entry})
}

// POST /api/v1/site-cache/set  (merge-upsert; host carried in the JSON body)
//
// The body is a SiteCachePatch: only the fields present are changed, the rest
// of the stored policy is kept. So `{"host":"x","micro":{"ttl":"30s"}}` retunes
// one TTL without touching the static tier or the cookie settings. A NEW host
// must enable a tier, or turn BOTH off explicitly (an opt-out — see Apply).
// Clearing takes an explicit value: `"strict_cookies":false`, `"ignore_recently_viewed":false`,
// `"auth_cookies":[]`, `"tracking_cookies":[]`, `"ttl":""`. A SiteCacheEntry as returned by get is
// accepted too, but its omitempty fields drop exactly those values, so posting
// an edited entry back cannot clear them (it keeps them — the safe direction);
// and it always carries both tiers' "enabled", so for a NEW host with both
// false it creates an opt-out.
// generation / created_at / scope_hosts / pages_tried in a body are ignored: server-managed.
//
// A scoped token may turn the page cache on only after the site was on trial for a day (or had it on before):
// siteCacheScopedPages. The static files, a trial, and every change while it is on need nothing.
func (e *Engine) handleSiteCacheSet(w http.ResponseWriter, r *http.Request) {
	if e == nil {
		writeJSON(w, http.StatusServiceUnavailable, siteCacheResultResponse{Error: "engine unavailable"})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	var req SiteCachePatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleBodyBytes)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, siteCacheResultResponse{Error: "invalid json: " + err.Error()})
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		writeJSON(w, http.StatusBadRequest, siteCacheResultResponse{Error: "missing host"})
		return
	}
	// Scope check before any write: the target host must be in the token scope.
	if !scopeAllowsVhosts(r, []string{host}) {
		logSiteCacheAudit(r, "set", host, "denied", "host not in scope")
		writeJSON(w, http.StatusForbidden, siteCacheResultResponse{Error: "host not in scope"})
		return
	}
	// WHO first enabled it (audit) comes from the token, never the body: a
	// scoped caller creating the policy is recorded as scope_hosts=[host], an
	// admin as nothing (see SiteCacheEntry.ScopeHosts).
	scoped := vhostScopeFromContext(r.Context()) != nil
	entry, err := e.SiteCacheApply(req, scoped)
	if err != nil {
		logSiteCacheAudit(r, "set", host, "rejected", err.Error())
		writeJSON(w, http.StatusBadRequest, siteCacheResultResponse{Error: err.Error()})
		return
	}
	logSiteCacheAudit(r, "set", entry.Host, "ok", siteCacheAuditState(entry))
	writeJSON(w, http.StatusOK, siteCacheResultResponse{Entry: &entry})
}

// POST /api/v1/site-cache/remove?host=<host>
//
// DELETES the vhost's policy. With no entry the host is uncached — unless an
// armed "*.suffix" wildcard covers it, which then applies (its cache for the
// host included). To keep a host uncached under a wildcard, set BOTH tiers off
// instead: that stored opt-out is what the CLI's `off` does.
func (e *Engine) handleSiteCacheRemove(w http.ResponseWriter, r *http.Request) {
	if e == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "engine unavailable"})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}
	if !scopeAllowsVhosts(r, []string{host}) {
		logSiteCacheAudit(r, "remove", host, "denied", "host not in scope")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}
	if !e.SiteCacheRemove(host) {
		logSiteCacheAudit(r, "remove", host, "notfound", "")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no cache policy for host"})
		return
	}
	logSiteCacheAudit(r, "remove", siteCacheCanonHost(host), "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// POST /api/v1/site-cache/purge?host=<host>   (per-vhost; admin or owning scoped)
// POST /api/v1/site-cache/purge?host=<host>&path=</a/page | /a/* | a URL of the vhost>
// POST /api/v1/site-cache/purge?all=1         (global; admin only)
func (e *Engine) handleSiteCachePurge(w http.ResponseWriter, r *http.Request) {
	if e == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "engine unavailable"})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if isTruthyParam(r.URL.Query().Get("all")) {
		// Global purge spans every tenant → admin only.
		if !IsAdminRequest(r) {
			logSiteCacheAudit(r, "purge-all", "*", "denied", "admin only")
		}
		if !RequireAdmin(w, r) {
			return
		}
		n := e.SiteCachePurgeAll()
		logSiteCacheAudit(r, "purge-all", "*", "ok", fmt.Sprintf("purged=%d", n))
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "purged": n})
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host (or all=1)"})
		return
	}
	if !scopeAllowsVhosts(r, []string{host}) {
		logSiteCacheAudit(r, "purge", host, "denied", "host not in scope")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}
	host = e.siteCacheOwnerFor(r, host)
	// (present but empty is a mistake, not the whole site)
	if q := r.URL.Query(); q.Has("path") {
		path, all, err := siteCachePurgePath(host, q.Get("path"))
		if err != nil {
			logSiteCacheAudit(r, "purge", host, "rejected", "path: "+err.Error())
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path: " + err.Error()})
			return
		}
		if !all {
			entry, ok := e.SiteCachePurgePath(host, path)
			if !ok {
				logSiteCacheAudit(r, "purge", host, "notfound", "")
				writeJSON(w, http.StatusNotFound, map[string]string{"error": e.siteCacheNoPolicyMsg(host)})
				return
			}
			gen, what := entry.Generation, "" // too many paths: the site was purged
			if n := len(entry.Purged); n > 0 {
				gen, what = entry.Purged[n-1].Generation, path
			}
			logSiteCacheAudit(r, "purge", entry.Host, "ok", fmt.Sprintf("gen=%d path=%s", gen, siteCacheAuditClip(cmp.Or(what, "(all)"), 200)))
			writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "generation": gen, "path": what})
			return
		}
	}
	entry, ok := e.SiteCachePurge(host)
	if !ok {
		logSiteCacheAudit(r, "purge", host, "notfound", "")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": e.siteCacheNoPolicyMsg(host)})
		return
	}
	logSiteCacheAudit(r, "purge", entry.Host, "ok", fmt.Sprintf("gen=%d", entry.Generation))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "generation": entry.Generation})
}

// logSiteCacheAudit writes the Site Cache lifecycle trail to cfm.log: every
// authenticated set / remove / purge / purge-all that names a host (or all) —
// including those refused for scope, admin-only or validation — with WHO
// (admin, or the scoped token's vhosts), from where and what resulted. Not
// logged: unauthenticated calls (no identity to record) and bodies that fail
// before naming a host (invalid JSON, no host). result=notfound is also what
// a failed save of a remove/purge reports (the store logs the failure itself). A policy decides what the edge caches, a scoped
// tenant may change its own, and an opt-out or an edit of a `*.x` pattern a
// token's scope holds changes what an admin wildcard does, so each change
// must be reconstructable afterwards (the exclude/clam precedent). The CLI
// goes through this API, and the MCP tools only read, so the handlers are the
// single choke point. result: ok | notfound | rejected | denied.
func logSiteCacheAudit(r *http.Request, action, host, result, detail string) {
	logging.Logf("%s", formatSiteCacheAudit(r, action, host, result, detail))
}

// formatSiteCacheAudit renders the audit line (split out for tests).
func formatSiteCacheAudit(r *http.Request, action, host, result, detail string) string {
	actor := "admin"
	if scope := vhostScopeFromContext(r.Context()); scope != nil {
		hosts := make([]string, 0, len(scope))
		for h := range scope {
			// a scope host is admin-minted, but keep it one field anyway
			hosts = append(hosts, strings.Map(func(r rune) rune {
				if r <= ' ' || r == '"' || r == 0x7f {
					return '_'
				}
				return r
			}, h))
		}
		sort.Strings(hosts)
		actor = "scoped:" + strings.Join(clipHosts(hosts), ",")
	}
	line := fmt.Sprintf("[site_cache] action=%s host=%q result=%s actor=%s remote=%s", action, siteCacheAuditClip(host, 256), result, actor, r.RemoteAddr)
	if detail != "" {
		line += fmt.Sprintf(" detail=%q", siteCacheAuditClip(detail, 512))
	}
	return line
}

// siteCacheAuditClip bounds a caller-supplied audit field: a request can carry
// a host of up to the header limit (~1 MiB), and a scoped token may repeat it.
func siteCacheAuditClip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("…(+%d bytes)", len(s)-max)
}

// siteCacheOwnerFor: the host whose policy decides host, when that is its site's other
// name (www.x and x) and the caller may act on that one too.
func (e *Engine) siteCacheOwnerFor(r *http.Request, host string) string {
	if h := siteCacheCanonHost(host); h != "" && e.siteCache != nil {
		if o := e.siteCache.Owner(h); o != h && scopeAllowsVhosts(r, []string{o}) {
			return o
		}
	}
	return host
}

// siteCacheAuditState summarises a stored policy for the audit line.
func siteCacheAuditState(e SiteCacheEntry) string {
	tier := func(t SiteCacheTier) string {
		if !t.Enabled {
			return "off"
		}
		s := t.Recipe
		if t.TTL != "" {
			s += "/" + t.TTL
		}
		if t.Stale != "" {
			s += "+" + t.Stale
		}
		return s
	}
	micro := tier(e.Micro)
	if e.TrialSince != nil {
		micro = "trial"
	}
	return fmt.Sprintf("static=%s micro=%s strict_cookies=%t auth_cookies=%d tracking_cookies=%d ignore_recently_viewed=%t auto_purge=%s gen=%d",
		tier(e.Static), micro, e.StrictCookies, len(e.AuthCookies), len(e.TrackingCookies), e.IgnoreViewed, cmp.Or(e.AutoPurge, "off"), e.Generation)
}

// siteCacheNoPolicyMsg explains a 404 for host: plainly "no policy", or — when
// the host's stored policy is one this build cannot load — why it has none.
// Callers have already scope-checked host.
func (e *Engine) siteCacheNoPolicyMsg(host string) string {
	if h := siteCacheCanonHost(host); h != "" && e.siteCache != nil {
		if o := e.siteCache.Owner(h); o != h {
			return "no cache policy of its own: " + h + " is covered by the policy of " + o
		}
	}
	if h := siteCacheCanonHost(host); h != "" {
		for _, f := range e.SiteCacheFrozenHosts() {
			if f != h {
				continue
			}
			if siteCacheHostError(h) != nil {
				// `off` would be rejected (an invalid host for a new policy),
				// and a newer build would not read it either.
				return siteCacheUnloadableMsg + "; its host is not valid in this version: remove it"
			}
			return siteCacheUnloadableMsg + "; remove it, turn it off (which replaces it), or — if a newer version wrote it — upgrade"
		}
	}
	return "no cache policy for host"
}

// isTruthyParam treats 1/true/yes/on (case-insensitive) as true.
func isTruthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
