// internal/webdetector/http_api.go
package webdetector

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SharedAPIPrefixes is the canonical list of top-level /api/v1/<group>/
// prefixes the shared apiserver must proxy to the engine mux
// (internal/detectors/webdetector_register.go mounts exactly these behind
// webdetRoutesProxy). The engine's routes and this list MUST move together:
// a route under a prefix missing here is registered on the engine mux but
// unreachable through the shared apiserver — the request falls through to
// the webui catch-all and callers get the dashboard HTML instead of JSON
// (how the /api/v1/clam/ group shipped broken).
// TestRegisterHTTP_SharedPrefixCoverage enforces the pairing.
func SharedAPIPrefixes() []string {
	return []string{
		"/api/v1/webdet/",
		"/api/v1/challenge/",
		"/api/v1/waf/",
		"/api/v1/cpanel/",
		"/api/v1/http3/",
		"/api/v1/clam/",
		"/api/v1/site-cache/",
	}
}

type apiRoute struct {
	path    string
	handler http.HandlerFunc
}

// apiRoutes is the single source of truth for the engine's HTTP surface —
// RegisterHTTP registers exactly this table, and the prefix-coverage test
// walks it. Add new endpoints here, never with a bare mux.HandleFunc.
func (e *Engine) apiRoutes() []apiRoute {
	return []apiRoute{
		{"/api/v1/webdet/top-short", e.handleTopShort},
		// aliases (compat)
		{"/api/v1/webdet/top", e.handleTopShort},
		{"/api/v1/webdet/suspicious", e.handleSuspicious},
		{"/api/v1/webdet/drilldown", e.handleDrilldown},
		{"/api/v1/webdet/hot-ips", e.handleHotIPs},
		{"/api/v1/webdet/long-top", e.handleLongTop},
		{"/api/v1/webdet/ip-short", e.handleIPShort},
		{"/api/v1/webdet/ip-drilldown", e.handleIPDrilldown},
		{"/api/v1/webdet/access-recent", e.handleAccessRecent},
		{"/api/v1/webdet/auth-corpus", e.handleAuthCorpus},
		{"/api/v1/webdet/analyze-ip", e.handleAnalyzeIP},
		{"/api/v1/webdet/force-unblock-ip", e.handleForceUnblockIP},
		{"/api/v1/webdet/edge-ban", e.handleEdgeBan},
		{"/api/v1/webdet/analyze-host", e.handleAnalyzeHost},
		{"/api/v1/webdet/host-access-history", e.handleHostAccessHistory},
		{"/api/v1/webdet/summary", e.handleWebdetSummary},
		{"/api/v1/webdet/ingest-source", e.handleIngestSource},
		{"/api/v1/webdet/vhosts", e.handleWebdetVhosts},
		{"/api/v1/webdet/vhost-profile", e.handleVhostProfile}, // one host: every setting that applies and why (admin)
		{"/api/v1/webdet/rules", e.handleWebdetRulesList},
		{"/api/v1/webdet/rules/get", e.handleWebdetRulesGet},
		{"/api/v1/webdet/rules/add", e.handleWebdetRulesAdd},
		{"/api/v1/webdet/rules/update", e.handleWebdetRulesUpdate},
		{"/api/v1/webdet/rules/remove", e.handleWebdetRulesRemove},
		{"/api/v1/webdet/rules/simulate", e.handleWebdetRulesSimulate},
		{"/api/v1/webdet/rules/export", e.handleWebdetRulesExport},
		{"/api/v1/webdet/rules/import", e.handleWebdetRulesImport},

		// Bot-top control surface (box-wide, UA-keyed).
		{"/api/v1/webdet/ua-top", e.handleUATop},
		{"/api/v1/webdet/ua-drill", e.handleUADrill},
		{"/api/v1/webdet/ua-emergency", e.handleUAEmergency},
		// Traffic mix: who the traffic is and what it costs the origin (24 h, labels only).
		{"/api/v1/webdet/traffic-mix", e.handleTrafficMix},
		{"/api/v1/webdet/edge-outcomes", e.handleEdgeOutcomes},

		// History API
		{"/api/v1/webdet/history/events", e.handleHistoryEvents},
		{"/api/v1/webdet/history/summary", e.handleHistorySummary},
		{"/api/v1/webdet/history/stats", e.handleHistoryStats},
		{"/api/v1/webdet/history/challenge-outcomes", e.handleHistoryChallengeOutcomes},
		{"/api/v1/webdet/history/waf-by-rule", e.handleHistoryWAFByRule},
		{"/api/v1/webdet/history/vhost-overview", e.handleHistoryVhostOverview},
		{"/api/v1/webdet/history/prune", e.handleHistoryPrune},
		{"/api/v1/webdet/history/truncate", e.handleHistoryTruncate},

		// Challenge JSON API
		{"/api/v1/challenge/summary", e.handleChallengeSummary},
		{"/api/v1/challenge/vhosts", e.handleChallengeVhosts},
		{"/api/v1/challenge/vhost", e.handleChallengeVhost}, // ?host=
		{"/api/v1/challenge/ips", e.handleChallengeIPs},
		{"/api/v1/challenge/ip", e.handleChallengeIP},                           // ?ip=
		{"/api/v1/challenge/ip/add", requirePOST(e.handleChallengeIPAdd)},       // manual per-IP challenge (Web Traffic page), admin-only
		{"/api/v1/challenge/ip/remove", requirePOST(e.handleChallengeIPRemove)}, // lift it, admin-only
		{"/api/v1/challenge/events", e.handleChallengeEvents},
		{"/api/v1/challenge/groups", e.handleChallengeGroups},    // G0 groups, display only, admin-only
		{"/api/v1/webdet/asn_rep", e.handleAsnRep},               // per-ASN outcome counts (asn_rep.go), admin-only
		{"/api/v1/webdet/challenge_flow", e.handleChallengeFlow}, // per-mechanism hourly counts (challenge_flow.go), admin-only
		{"/api/v1/challenge/group", e.handleChallengeGroup},      // ?id=, admin-only
		{"/api/v1/challenge/vhost/add", requirePOST(e.handleChallengeVhostAdd)},
		{"/api/v1/challenge/vhost/remove", requirePOST(e.handleChallengeVhostRemove)},
		{"/api/v1/challenge/vhost/lockdown", requirePOST(e.handleChallengeVhostLockdown)}, // lockdown on/off on an armed manual challenge (no client exemption)
		{"/api/v1/challenge/vhost/status", e.handleChallengeVhostStatus},
		{"/api/v1/challenge/vhost/active", e.handleChallengeVhostActive},              // scoped: the caller's own vhosts under a challenge, in one call
		{"/api/v1/challenge/vhost/attack", requirePOST(e.handleChallengeVhostAttack)}, // ?host=&on=1|0[&ttl=] (under-attack override; on arms the challenge too)
		{"/api/v1/challenge/exclude/list", e.handleChallengeExcludeList},
		{"/api/v1/challenge/exclude/add", requirePOST(e.handleChallengeExcludeAdd)},
		{"/api/v1/challenge/exclude/remove", requirePOST(e.handleChallengeExcludeRemove)},
		// Challenge Access-Control (challenge exemption allow-list; see challenge_access.go)
		{"/api/v1/challenge/access", e.handleChallengeAccessList},
		{"/api/v1/challenge/access/get", e.handleChallengeAccessGet},
		{"/api/v1/challenge/access/add", requirePOST(e.handleChallengeAccessAdd)},
		{"/api/v1/challenge/access/update", requirePOST(e.handleChallengeAccessUpdate)},
		{"/api/v1/challenge/access/remove", requirePOST(e.handleChallengeAccessRemove)},
		{"/api/v1/challenge/access/simulate", e.handleChallengeAccessSimulate},
		{"/api/v1/waf/exclude/list", e.handleWAFExcludeList},
		{"/api/v1/waf/exclude/add", requirePOST(e.handleWAFExcludeAdd)},
		{"/api/v1/waf/exclude/remove", requirePOST(e.handleWAFExcludeRemove)},
		{"/api/v1/clam/override/list", e.handleClamOverrideList},
		{"/api/v1/clam/override/add", requirePOST(e.handleClamOverrideAdd)},
		{"/api/v1/clam/override/remove", requirePOST(e.handleClamOverrideRemove)},
		{"/api/v1/clam/mode/list", e.handleClamModeList},
		{"/api/v1/clam/mode/add", requirePOST(e.handleClamModeAdd)},
		{"/api/v1/clam/mode/remove", requirePOST(e.handleClamModeRemove)},
		{"/api/v1/clam/sigignore/list", e.handleClamSigIgnoreList},
		{"/api/v1/clam/sigignore/add", requirePOST(e.handleClamSigIgnoreAdd)},
		{"/api/v1/clam/sigignore/remove", requirePOST(e.handleClamSigIgnoreRemove)},
		{"/api/v1/clam/health", e.handleClamHealth},
		{"/api/v1/clam/daily", e.handleClamDaily}, // per-day upload-scan counters (scoped: own vhosts' cells only)
		{"/api/v1/http3/list", e.handleHTTP3List},
		{"/api/v1/http3/enable", requirePOST(e.handleHTTP3Enable)},
		{"/api/v1/http3/disable", requirePOST(e.handleHTTP3Disable)},
		// Site Cache (per-vhost edge caching opt-in; see site_cache.go)
		{"/api/v1/site-cache/list", e.handleSiteCacheList},
		{"/api/v1/site-cache/get", e.handleSiteCacheGet},
		{"/api/v1/site-cache/set", requirePOST(e.handleSiteCacheSet)},
		{"/api/v1/site-cache/remove", requirePOST(e.handleSiteCacheRemove)},
		{"/api/v1/site-cache/purge", requirePOST(e.handleSiteCachePurge)},
		{"/api/v1/site-cache/stats", e.handleSiteCacheStats},
		{"/api/v1/site-cache/history", e.handleSiteCacheHistory},
		{"/api/v1/site-cache/candidates", e.handleSiteCacheCandidates},
		{"/api/v1/waf/engine/summary", e.handleWAFEngineSummary},
		{"/api/v1/waf/engine/counts", e.handleWAFEngineCounts}, // the summary's two totals alone, counted in SQL
		{"/api/v1/waf/rules", e.handleWAFRules},
		{"/api/v1/waf/hit-rates", e.handleWAFHitRates},
		{"/api/v1/cpanel/user-info", e.handleCpanelUserInfo},
	}
}

// RegisterHTTP wires all webdetector + challenge endpoints onto the provided mux.
func (e *Engine) RegisterHTTP(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	for _, rt := range e.apiRoutes() {
		h := rt.handler
		if _, ok := selfAuthenticatingRoutes[rt.path]; !ok {
			h = requireIdentity(h)
		}
		mux.HandleFunc(rt.path, h)
	}
}

// selfAuthenticatingRoutes are the engine routes whose handler authenticates
// the caller itself: the cPanel plugin's actor-assertion lookup.
var selfAuthenticatingRoutes = map[string]struct{}{
	"/api/v1/cpanel/user-info": {},
}

// requireIdentity refuses a request the auth middleware did not mark admin or
// scoped. Many handlers read "no vhost scope in the context" as the operator's
// view, so the route table checks the identity itself rather than relying on
// every way into the mux being gated upstream.
func requireIdentity(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !RequireScopedOrAdmin(w, r) {
			return
		}
		h(w, r)
	}
}

// requirePOST wraps a state-changing handler so only POST reaches it. A non-POST
// request is rejected with 405 + Allow: POST before the handler parses params or
// touches state (authentication is still applied mux-wide by the apiserver
// first). Mutating control-plane endpoints must be POST so the session-CSRF
// boundary (which correctly treats GET/HEAD as safe) actually covers them — a GET
// mutator would change state outside that boundary. Applied in the apiRoutes table
// so the method policy lives with the route (audit R03). Read endpoints stay
// unwrapped.
//
// This is the canonical place to declare a mutator's method. A few older mutators
// keep a handler-local method check instead — force-unblock checks auth before
// method, and ua-emergency serves BOTH GET (list) and POST (mutate) — so hoisting
// them here would change their auth/response ordering; they are intentionally left
// as-is. New mutators should use requirePOST in the table.
func requirePOST(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type webdetSummary struct {
	Now            time.Time `json:"now"`
	WindowSec      float64   `json:"window_sec"`
	LongHorizonSec float64   `json:"long_horizon_sec"`
}

func (e *Engine) handleWebdetSummary(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	resp := webdetSummary{
		Now:            time.Now(),
		WindowSec:      e.cfg.Window.Seconds(),
		LongHorizonSec: e.cfg.LongHorizon().Seconds(),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (e *Engine) handleIngestSource(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, e.IngestSourceState())
}

// topShortResponse τυλίγει τα rows μαζί με config-based μεταδεδομένα
// για να μπορεί το CLI να δείχνει short window + long horizon.
type topShortResponse struct {
	WindowSec      float64    `json:"window_sec"`
	LongHorizonSec float64    `json:"long_horizon_sec"`
	Rows           []ShortRow `json:"rows"`
}

// ipShortResponse: IP-level short window (δεν έχει long horizon ακόμη).

type ipShortResponse struct {
	WindowSec      float64     `json:"window_sec"`
	LongHorizonSec float64     `json:"long_horizon_sec"`
	Short          []IPSignals `json:"short"`
	Long           []IPSignals `json:"long,omitempty"`
}

func (e *Engine) handleTopShort(w http.ResponseWriter, r *http.Request) {
	if err := validateScopedVhostQuery(r, "vhosts"); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "vhosts not in scope"})
		return
	}

	// honour optional ?limit=N; keep backward compatibility with ?top=N
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	} else if v := r.URL.Query().Get("top"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}

	// A vhost filter (a scoped caller's, or ?vhosts=) applies before the
	// limit: the caller gets up to limit of its own rows, and the row count
	// says nothing about where its hosts rank among everyone else's.
	filter := parseVhostFilter(r)
	rows := e.topShortOf(limit, filter)
	rows = decorateDCFracShort(decorateCostShort(decorateFacetShort(decorateShadowShort(decorateSolverFarmShort(rows)))))
	rows = decorateAnomalyShort(r, rows)

	resp := topShortResponse{
		WindowSec:      e.cfg.Window.Seconds(),
		LongHorizonSec: e.cfg.LongHorizon().Seconds(),
		Rows:           rows,
	}

	writeJSON(w, http.StatusOK, resp)
}

// ipShortMemo keeps the last IPShort for the handlers. The WebDetector page
// asks for ip-short and hot-ips together every few seconds, and both are that
// one walk over every address in the window.
type ipShortMemo struct {
	mu    sync.Mutex
	limit int
	at    time.Time
	rows  []IPSignals
}

const ipShortTTL = 2 * time.Second

// ipShortShared is IPShort, at most ipShortTTL old; callers that come while it
// is made wait for it. The rows are shared: read only. Admin handlers only
// (it covers every vhost).
func (e *Engine) ipShortShared(limit int) []IPSignals {
	if limit <= 0 || limit > 500 {
		return e.IPShort(limit) // no page asks for this many, and it is not held in memory
	}
	m := &e.ipShortKept
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil || m.limit != limit || time.Since(m.at) >= ipShortTTL {
		m.rows = slices.Clone(e.IPShort(limit)) // a copy: the slice it cuts holds every address of the window
		m.limit, m.at = limit, time.Now()
	}
	return m.rows
}

// handleIPShort: επιστρέφει IPSignals από το short window με optional ?limit=
func (e *Engine) handleIPShort(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	rowsShort := e.ipShortShared(limit)
	rowsLong := e.IPLong(limit)
	resp := ipShortResponse{
		WindowSec:      e.cfg.Window.Seconds(),
		LongHorizonSec: e.cfg.LongHorizon().Seconds(),
		Short:          rowsShort,
		Long:           rowsLong,
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleDrilldown, handleSuspicious κτλ μένουν όπως ήταν.

func (e *Engine) handleSuspicious(w http.ResponseWriter, r *http.Request) {
	if err := validateScopedVhostQuery(r, "vhosts"); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "vhosts not in scope"})
		return
	}

	// ?limit=N (1..suspiciousMaxLimit; default 50): the Vhost page picker and
	// Vhost controls ask for the whole list to mark every suspicious host.
	limit := 50
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
		limit = min(n, suspiciousMaxLimit)
	}
	minScore := e.cfg.MinScore
	if minScore <= 0 {
		// The same default the config fills in ([webdetector] MIN_SCORE);
		// this once fell back to 0.50 and listed rows the config default hid.
		minScore = DefaultMinScore
	}
	writeJSON(w, http.StatusOK, e.suspiciousRows(r, limit, minScore))
}

// suspiciousMaxLimit caps /webdet/suspicious?limit=.
const suspiciousMaxLimit = 500

// suspiciousRows is the long-window top list for r: the vhost filter applies
// before the limit (see handleTopShort).
func (e *Engine) suspiciousRows(r *http.Request, limit int, minScore float64) []SuspiciousRow {
	filter := parseVhostFilter(r)
	rows := applySuspiciousFilter(e.longwin.SuspiciousTop(limitUnlessFiltered(limit, filter), minScore), filter)
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	rows = decorateDCFracSuspicious(decorateCostSuspicious(decorateFacetSuspicious(decorateShadowSuspicious(decorateSolverFarmSuspicious(rows)))))
	return decorateAnomalySuspicious(r, rows)
}

// limitUnlessFiltered is limit, or 0 (no limit) when a vhost filter will
// narrow the rows afterwards.
func limitUnlessFiltered(limit int, filter map[string]struct{}) int {
	if filter != nil {
		return 0
	}
	return limit
}

// longTopResponse: scored long-window rows χωρίς minScore threshold.
type longTopResponse struct {
	LongHorizonSec float64         `json:"long_horizon_sec"`
	Rows           []SuspiciousRow `json:"rows"`
}

// handleLongTop επιστρέφει ΟΛΑ τα hosts από το long window, scored,
// ταξινομημένα by score desc, χωρίς minScore filter.
func (e *Engine) handleLongTop(w http.ResponseWriter, r *http.Request) {
	if err := validateScopedVhostQuery(r, "vhosts"); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "vhosts not in scope"})
		return
	}

	// optional ?limit=N (default 50)
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}

	rows := e.suspiciousRows(r, limit, 0)
	resp := longTopResponse{
		LongHorizonSec: e.cfg.LongHorizon().Seconds(),
		Rows:           rows,
	}
	writeJSON(w, http.StatusOK, resp)
}

// internal/webdetector/http_api.go
// Replace the handleDrilldown function with this version that honours ?top=N

func (e *Engine) handleDrilldown(w http.ResponseWriter, r *http.Request) {
	if err := validateScopedVhostQuery(r, "host"); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}

	host := r.URL.Query().Get("host")
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}

	if !vhostAllowed(host, parseVhostFilter(r)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}

	// ?top=N lets callers (e.g. the live dashboard) request more than the default 10
	topN := 10
	if v := r.URL.Query().Get("top"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
			topN = n
		}
	}

	d := e.HostDetail(host, topN)
	now := time.Now()
	resp := map[string]interface{}{"short": d}
	if lr, ok := e.longwin.One(host); ok {
		resp["long"] = lr
	}
	// Under-Attack Mode (I1): carry the escalation state (and, when escalated,
	// the since) so the CLI drilldown and MCP host_drilldown surface it without a
	// second fetch. Single-sourced via deriveVhostState; normalizeHost keeps the
	// attack-tracker lookup in lock-step with how the state helper keys it.
	resp["state"] = e.deriveVhostStateForHost(host, now)
	if on, since, _ := e.VhostAttackState(normalizeHost(host)); on && !since.IsZero() {
		resp["attack_since"] = since
	}
	writeJSON(w, http.StatusOK, resp)
}

func (e *Engine) handleHotIPs(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	rows := hotIPRows(e.ipShortShared(limit))
	writeJSON(w, http.StatusOK, rows)
}

// handleIPDrilldown: short-window drilldown per IP.
func (e *Engine) handleIPDrilldown(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing ip"})
		return
	}
	d := e.IPDetail(ip)
	writeJSON(w, http.StatusOK, d)
}

// handleAnalyzeIP: offline log scan για μία IP.
func (e *Engine) handleAnalyzeIP(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing ip"})
		return
	}
	var maxLines int64
	if v := r.URL.Query().Get("max_lines"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			maxLines = n
		}
	}
	last, err := parseAnalyzeLast(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid last duration"})
		return
	}
	res, err := e.AnalyzeIPWithOptions(ip, AnalyzeOptions{MaxLines: maxLines, Last: last})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func parseAnalyzeLast(r *http.Request) (time.Duration, error) {
	v := strings.TrimSpace(r.URL.Query().Get("last"))
	if v == "" {
		return 0, nil
	}
	return time.ParseDuration(v)
}

// handleAnalyzeHost: offline log scan για ένα vhost.
func (e *Engine) handleAnalyzeHost(w http.ResponseWriter, r *http.Request) {
	if err := validateScopedVhostQuery(r, "host"); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}

	host := r.URL.Query().Get("host")
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}
	// Guard 2: scoped tokens may only analyze their own vhosts.
	if !vhostAllowed(strings.ToLower(host), vhostScopeFromContext(r.Context())) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in scope"})
		return
	}
	var maxLines int64
	if v := r.URL.Query().Get("max_lines"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			maxLines = n
		}
	}
	last, err := parseAnalyzeLast(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid last duration"})
		return
	}
	res, err := e.AnalyzeHostWithOptions(host, AnalyzeOptions{MaxLines: maxLines, Last: last})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}
