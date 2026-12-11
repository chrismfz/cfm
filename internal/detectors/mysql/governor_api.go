// internal/detectors/mysql/governor_api.go
package mysql

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// RegisterHTTP registers all MySQL governor API routes onto an existing mux.
// Call this from main.go's apiserver — no new port needed.
//
// Route map:
//
//	Admin-only (Guard 3):
//	  /api/v1/mysql/state        — full snapshot
//	  /api/v1/mysql/processlist  — connection list with per-user breakdown
//	  /api/v1/mysql/top          — compact top-N view (used by mysqltop CLI)
//	  /api/v1/mysql/locks        — lock graph
//	  /api/v1/mysql/kills        — recent kill ring
//	  /api/v1/mysql/history      — long-window per-user history
//	  /api/v1/mysql/history/events    — durable event rows (sqlite/mysql history table)
//	  /api/v1/mysql/history/summary   — aggregate history counters
//	  /api/v1/mysql/history/prune     — retention pruning
//	  /api/v1/mysql/history/truncate  — delete all durable history
//	  /api/v1/mysql/history/timeline  — timeline-style event stream
//	  /api/v1/mysql/cpu          — per-user CPU / query deltas
//	  /api/v1/mysql/status       — server-wide SHOW GLOBAL STATUS rates + short series
//	  /api/v1/mysql/digests      — top statement digests of the last minute, every schema
//
//	Scoped-token endpoints (Guard 2: scoped or admin, via scopedMySQLFilterHandler):
//	  /api/v1/mysql/user-summary  — filtered snapshot (user= / db= params)
//	  /api/v1/mysql/user-kills    — filtered kill history
//	  /api/v1/mysql/user-history  — filtered long-window history
//	  /api/v1/mysql/user-kill     — POST: KILL one in-scope connection/query
//	  /api/v1/mysql/user-digests  — top statement digests of the caller's own schemas
func (g *Governor) RegisterHTTP(mux *http.ServeMux) {
	g.RegisterHTTPAdmin(mux)
	g.RegisterHTTPScoped(mux)
}

// RegisterHTTPAdmin registers global/admin-only MySQL governor routes.
func (g *Governor) RegisterHTTPAdmin(mux *http.ServeMux) {
	// ── existing admin endpoints ─────────────────────────────────────────────
	mux.HandleFunc("/api/v1/mysql/state", g.handleState)
	mux.HandleFunc("/api/v1/mysql/processlist", g.handleProcesslist)
	mux.HandleFunc("/api/v1/mysql/top", g.handleTop)
	mux.HandleFunc("/api/v1/mysql/locks", g.handleLocks)
	mux.HandleFunc("/api/v1/mysql/kills", g.handleKills)
	mux.HandleFunc("/api/v1/mysql/history", g.handleHistory)
	mux.HandleFunc("/api/v1/mysql/history/events", g.handleHistoryEvents)
	mux.HandleFunc("/api/v1/mysql/history/summary", g.handleHistorySummary)
	mux.HandleFunc("/api/v1/mysql/history/prune", g.handleHistoryPrune)
	mux.HandleFunc("/api/v1/mysql/history/truncate", g.handleHistoryTruncate)
	mux.HandleFunc("/api/v1/mysql/history/timeline", g.handleHistoryTimeline)
	mux.HandleFunc("/api/v1/mysql/cpu", g.handleCPU)
	mux.HandleFunc("/api/v1/mysql/status", g.handleStatus)
	mux.HandleFunc("/api/v1/mysql/digests", g.handleDigests)
}

// RegisterHTTPScoped registers user/db-filtered MySQL governor routes that are
// safe for scoped tokens because the query is always constrained to the
// caller's own users/databases.
func (g *Governor) RegisterHTTPScoped(mux *http.ServeMux) {
	// ── per-user/per-db filtered endpoints ──────────────────────────────────
	// These are exposed to scoped (per-cPanel-user) tokens at Guard 2: the
	// apiserver wraps them in scopedMySQLFilterHandler, which derives and
	// validates the user/db filter from the token's vhost/db scope (admin
	// tokens pass through unfiltered). There is no handler-level admin check.
	//
	// user-kill is the one WRITE here: a scoped caller may KILL only a process
	// whose (user, db) is within their scope (enforced in handleUserKill via
	// userDBMatch); admin callers may kill any process.
	mux.HandleFunc("/api/v1/mysql/user-summary", g.handleUserSummary)
	mux.HandleFunc("/api/v1/mysql/user-kills", g.handleUserKills)
	mux.HandleFunc("/api/v1/mysql/user-history", g.handleUserHistory)
	mux.HandleFunc("/api/v1/mysql/user-kill", g.handleUserKill)
	mux.HandleFunc("/api/v1/mysql/user-digests", g.handleUserDigests)
}

// ── existing admin handlers (unchanged) ──────────────────────────────────────

func (g *Governor) handleState(w http.ResponseWriter, r *http.Request) {
	writeGovernorJSON(w, http.StatusOK, g.State())
}

func (g *Governor) handleProcesslist(w http.ResponseWriter, r *http.Request) {
	s := g.State()
	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":       s.Ts,
		"running":  s.Running,
		"per_user": s.PerUser,
		"conn": map[string]any{
			"total":    s.TotalConn,
			"active":   s.ActiveConn,
			"sleeping": s.SleepConn,
			"locked":   s.LockedConn,
			"max":      s.MaxConn,
			"pct":      s.ConnPct,
		},
	})
}

func (g *Governor) handleTop(w http.ResponseWriter, r *http.Request) {
	s := g.State()
	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":       s.Ts,
		"flavor":   s.Flavor,
		"per_user": s.PerUser,
		"conn_pct": s.ConnPct,
		"total":    s.TotalConn,
		"max":      s.MaxConn,
		"mode":     s.Mode,
	})
}

func (g *Governor) handleLocks(w http.ResponseWriter, r *http.Request) {
	s := g.State()
	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":          s.Ts,
		"lock_graph":  s.LockGraph,
		"locked_conn": s.LockedConn,
	})
}

func (g *Governor) handleKills(w http.ResponseWriter, r *http.Request) {
	s := g.State()
	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":    s.Ts,
		"kills": s.RecentKills,
		"mode":  s.Mode,
	})
}

// handleHistory returns per-user aggregated connection stats over a rolling window.
//
// Query params:
//
//	window — duration string: 1h (default), 6h, 24h, 30m, etc.
//	top    — int: how many users to return (default 20, 0 = all)
//
// Example:  GET /api/v1/mysql/history?window=6h&top=10
func (g *Governor) handleHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	window := 1 * time.Hour
	if ws := q.Get("window"); ws != "" {
		if d, err := time.ParseDuration(ws); err == nil && d > 0 {
			window = d
		}
	}
	if window > 24*time.Hour {
		window = 24 * time.Hour
	}

	topN := 20
	if ts := q.Get("top"); ts != "" {
		if n, err := strconv.Atoi(ts); err == nil {
			topN = n
		}
	}

	stats := g.TopUserHistory(window, topN)
	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":           time.Now(),
		"window":       window.String(),
		"sample_count": g.HistorySampleCount(),
		"users":        stats,
	})
}

// handleCPU returns the most recent per-user CPU / query-count deltas.
//
// Response flags explained:
//
//	perf_schema_ok   — performance_schema is ON and the summary table is readable
//	perf_has_cpu     — SUM_CPU_TIME column exists (MySQL 8+, Path A)
//	perf_cpu_active  — SUM_CPU_TIME / CPU_TIME is actually being populated
//	userstat_ok      — MariaDB userstat=ON and USER_STATISTICS is readable (Path B)
//	userstat_off     — MariaDB detected but userstat=OFF (Path C with hint)
//
// Example:  GET /api/v1/mysql/cpu
func (g *Governor) handleCPU(w http.ResponseWriter, r *http.Request) {
	deltas := g.PerfDeltas()
	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":              time.Now(),
		"perf_schema_ok":  g.perfSchemaOK.Load(),
		"perf_has_cpu":    g.perfHasCPU.Load(),
		"perf_cpu_active": g.perfCPUActive.Load(),
		"userstat_ok":     g.userstatsOK.Load(),
		"userstat_off":    g.userstatsOff.Load(),
		"users":           deltas,
	})
}

// handleStatus returns the server-wide SHOW GLOBAL STATUS rates the poll loop
// computed (QPS, statement mix, slow queries, bytes, buffer pool hit ratio)
// and the last samples for a trend. Reading it never queries the database:
// the governor reads the status once per poll tick, whoever is watching.
//
// Query params:
//
//	n — how many samples of the series to return (default all kept, ~10 min)
//
// Admin-only (server-global numbers). "current" is null while the last read
// failed; "error" then says why.
//
// Example:  GET /api/v1/mysql/status?n=60
func (g *Governor) handleStatus(w http.ResponseWriter, r *http.Request) {
	n := 0
	if v := strings.TrimSpace(r.URL.Query().Get("n")); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 0 {
			writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ?n= (non-negative integer)"})
			return
		}
		n = parsed
	}
	now := time.Now()
	cur := g.State().Global
	errText := g.globalStatus.lastErr()
	// Never serve an old sample as current: when the poll has failed since
	// (MySQL down: poll() stops before the status read), or the sample is
	// older than a few ticks for any reason, current is null with a reason.
	if cur != nil && errText != "" {
		cur = nil
	}
	if cur != nil && g.cfg.PollEvery > 0 && now.Sub(cur.Ts) > globalStatusStaleAfter*g.cfg.PollEvery {
		errText = fmt.Sprintf("stale: last sample %s ago", now.Sub(cur.Ts).Round(time.Second))
		cur = nil
	}
	resp := map[string]any{
		"ts":       now,
		"poll_sec": g.cfg.PollEvery.Seconds(),
		"current":  cur,
		"series":   g.globalStatus.seriesTail(n),
	}
	if errText != "" {
		resp["error"] = errText
	}
	writeGovernorJSON(w, http.StatusOK, resp)
}

func (g *Governor) handleHistoryEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := g.QueryHistoryEvents(
		r.URL.Query().Get("user"),
		r.URL.Query().Get("db"),
		r.URL.Query().Get("type"),
		limit,
	)
	if err != nil {
		writeGovernorJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeGovernorJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

func (g *Governor) handleHistorySummary(w http.ResponseWriter, r *http.Request) {
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	res, err := g.SummarizeHistory(hours)
	if err != nil {
		writeGovernorJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeGovernorJSON(w, http.StatusOK, res)
}

func (g *Governor) handleHistoryPrune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGovernorJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	n, err := g.PruneHistory(days)
	if err != nil {
		writeGovernorJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if days <= 0 {
		days = historyRetentionDaysDefault
	}
	writeGovernorJSON(w, http.StatusOK, map[string]any{"rows_deleted": n, "days": days})
}

func (g *Governor) handleHistoryTruncate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGovernorJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if r.URL.Query().Get("confirm") != "yes" {
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "missing confirm=yes"})
		return
	}
	n, err := g.TruncateHistory()
	if err != nil {
		writeGovernorJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeGovernorJSON(w, http.StatusOK, map[string]any{"rows_deleted": n})
}

func (g *Governor) handleHistoryTimeline(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := g.QueryHistoryEvents(
		r.URL.Query().Get("user"),
		r.URL.Query().Get("db"),
		r.URL.Query().Get("type"),
		limit,
	)
	if err != nil {
		writeGovernorJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeGovernorJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

// ── per-user / per-db filtered handlers ──────────────────────────────────────
//
// All three handlers share the same query-param convention:
//
//	?user=chris                 — single MySQL username
//	?user=chris_db,chris_db2    — comma-separated list
//	?user=chris_db&user=chris2  — repeated params (both forms work together)
//	?user=chris*                — wildcard (filepath.Match rules)
//	?db=chris_db1               — filter by database name instead of / in addition to user
//	?user=chris&db=chris_db     — user AND db filter (intersection)
//
// Params accept up to 32 values each to prevent abuse.
// Empty user= / db= params are rejected with 400.
//
// Privacy note: query text (Process.Info) and kill Query field are ALWAYS
// stripped from responses returned by these endpoints.  An end-user calling
// via a scoped token should never see the raw SQL of other co-existing connections
// (even their own, to avoid leaking credentials embedded in query strings).

// handleUserSummary returns a scoped snapshot of the governor state filtered
// to the requested MySQL users and/or database names.
//
// Guard level: Guard 2 (scoped or admin) — enforced at registration by
// scopedMySQLFilterHandler, which derives/validates the user/db filter from
// the token's vhost/db scope.
//
// Example:
//
//	GET /api/v1/mysql/user-summary?user=chris_wp&user=chris_shop
//	GET /api/v1/mysql/user-summary?db=chris_wp
//	GET /api/v1/mysql/user-summary?user=chris*
func (g *Governor) handleUserSummary(w http.ResponseWriter, r *http.Request) {
	users, dbs, ok := parseUserDBParams(w, r)
	if !ok {
		return
	}

	s := g.State()
	f := filterGovernorState(s, users, dbs)

	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":       f.Ts,
		"flavor":   f.Flavor,
		"mode":     f.Mode,
		"filter":   map[string]any{"users": users, "dbs": dbs},
		"per_user": f.PerUser,
		"conn": map[string]any{
			"total":    f.TotalConn,
			"active":   f.ActiveConn,
			"sleeping": f.SleepConn,
			"locked":   f.LockedConn,
			// MaxConn and ConnPct are server-global — not meaningful
			// when scoped to a single cPanel user.  Omit to avoid confusion.
		},
		// Running processes are included but query text is stripped (privacy).
		// The plugin can show "3 active queries" without exposing SQL.
		"running":     f.Running,
		"lock_graph":  f.LockGraph,
		"perf_deltas": f.PerfDeltas,
	})
}

// handleUserKills returns the recent kill ring filtered to the requested
// MySQL users and/or database names.  Query text is stripped.
//
// Guard level: Guard 2 (scoped or admin) — enforced at registration by
// scopedMySQLFilterHandler, which derives/validates the user/db filter from
// the token's vhost/db scope.
//
// Example:
//
//	GET /api/v1/mysql/user-kills?user=chris_wp
//	GET /api/v1/mysql/user-kills?db=chris_wp,chris_shop
func (g *Governor) handleUserKills(w http.ResponseWriter, r *http.Request) {
	users, dbs, ok := parseUserDBParams(w, r)
	if !ok {
		return
	}

	s := g.State()
	f := filterGovernorState(s, users, dbs)

	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":     f.Ts,
		"mode":   f.Mode,
		"filter": map[string]any{"users": users, "dbs": dbs},
		"kills":  f.RecentKills,
	})
}

// handleUserHistory returns long-window per-user history stats filtered to
// the requested MySQL users and/or database names.
//
// Query params (in addition to user= / db=):
//
//	window — duration string: 1h (default), 6h, 24h, 30m, etc. (max 24h)
//	top    — max results per filter match (default 0 = all)
//
// Guard level: Guard 2 (scoped or admin) — enforced at registration by
// scopedMySQLFilterHandler, which derives/validates the user/db filter from
// the token's vhost/db scope.
//
// Example:
//
//	GET /api/v1/mysql/user-history?user=chris_wp&window=6h
//	GET /api/v1/mysql/user-history?user=chris*&window=1h&top=5
func (g *Governor) handleUserHistory(w http.ResponseWriter, r *http.Request) {
	users, dbs, ok := parseUserDBParams(w, r)
	if !ok {
		return
	}

	q := r.URL.Query()

	window := 1 * time.Hour
	if ws := q.Get("window"); ws != "" {
		if d, err := time.ParseDuration(ws); err == nil && d > 0 {
			window = d
		}
	}
	if window > 24*time.Hour {
		window = 24 * time.Hour
	}

	topN := 0 // 0 = all matches
	if ts := q.Get("top"); ts != "" {
		if n, err := strconv.Atoi(ts); err == nil && n > 0 {
			topN = n
		}
	}

	// Fetch full history, then filter by the requested user patterns.
	// TopUserHistory already sorts by peak connections desc.
	all := g.TopUserHistory(window, 0)
	var filtered []UserHistoryStat
	for _, u := range all {
		if userDBMatch(u.User, "", users, dbs) {
			filtered = append(filtered, u)
			if topN > 0 && len(filtered) >= topN {
				break
			}
		}
	}

	writeGovernorJSON(w, http.StatusOK, map[string]any{
		"ts":           time.Now(),
		"window":       window.String(),
		"sample_count": g.HistorySampleCount(),
		"filter":       map[string]any{"users": users, "dbs": dbs},
		"users":        filtered,
	})
}

// ── filter helpers ────────────────────────────────────────────────────────────

// parseUserDBParams extracts and validates ?user= and ?db= query params.
// Both params accept comma-separated values and/or repeated keys.
// Returns (users, dbs, ok); writes a JSON error and returns ok=false on
// any validation failure so callers can just `if !ok { return }`.
// handleUserKill terminates a single MySQL connection/query by id, restricted
// to the caller's own users/databases.
//
//	POST /api/v1/mysql/user-kill?id=<pid>&type=query|connection[&expect_user=<user>][&expect_min_time=<sec>][&expect_info=<hash>]
//
// Guard level: Guard 2 (scoped or admin) — registered behind
// scopedMySQLFilterHandler, which injects/validates the caller's user/db
// filter. A scoped caller may only kill a process whose (user, db) is within
// their scope; an admin caller (no filter present) may kill any process.
//
// type=query (default) issues KILL QUERY (statement dies, connection survives);
// type=connection issues KILL (drops the connection).
// expect_user=<user> refuses (409) when the id now belongs to another user;
// expect_min_time=<sec> when its statement TIME is below what the caller saw;
// expect_info=<hash> when its statement text is not the one the caller saw
// (statementHash of the Info it read from /state).
func (g *Governor) handleUserKill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGovernorJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed (use POST)"})
		return
	}

	idStr := strings.TrimSpace(r.URL.Query().Get("id"))
	pid, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || pid <= 0 {
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or invalid ?id= (connection id)"})
		return
	}

	killQuery := true // default: KILL QUERY (statement only, connection survives)
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type"))) {
	case "", "query":
		killQuery = true
	case "connection", "conn":
		killQuery = false
	default:
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ?type= (use query|connection)"})
		return
	}

	// Scope: a scoped caller has user=/db= injected by scopedMySQLFilterHandler;
	// an admin caller has neither and may target any process.
	users := parseMultiParam(r, "user")
	dbs := parseMultiParam(r, "db")
	scoped := len(users) > 0 || len(dbs) > 0

	// Resolve the target. Prefer a LIVE processlist lookup (authoritative) so
	// the scope check below and the KILL act on the same row — no TOCTOU window
	// where a pid is reused between the periodic snapshot and the kill. Fall
	// back to the snapshot only when there is no DB handle (e.g. unit tests).
	var target Process
	var found bool
	if g.db != nil {
		var lookupErr error
		target, found, lookupErr = g.liveProcess(r.Context(), pid)
		if lookupErr != nil {
			writeGovernorJSON(w, http.StatusInternalServerError, map[string]string{"error": "processlist lookup failed: " + lookupErr.Error()})
			return
		}
	} else {
		for _, p := range g.State().Processes {
			if p.ID == pid {
				target, found = p, true
				break
			}
		}
	}
	if !found {
		writeGovernorJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found (it may have already ended)"})
		return
	}

	if scoped && !userDBMatch(target.User, target.DB, users, dbs) {
		writeGovernorJSON(w, http.StatusForbidden, map[string]string{"error": "connection is outside your scope"})
		return
	}

	// What the caller (cfm mysqltop) saw, checked against the live row after
	// the scope check (a scoped caller learns nothing about out-of-scope
	// connections). expect_user: the id now belongs to another user (MySQL
	// user names are case-sensitive). expect_min_time: the statement's TIME
	// is lower than the caller saw, so another statement started since the
	// screen refreshed. Either way refuse (409) rather than kill something
	// the operator did not look at.
	if eu := r.URL.Query().Get("expect_user"); eu != "" && eu != target.User {
		writeGovernorJSON(w, http.StatusConflict, map[string]string{"error": "connection id now belongs to another user; refresh and retry"})
		return
	}
	if et := strings.TrimSpace(r.URL.Query().Get("expect_min_time")); et != "" {
		seen, err := strconv.ParseInt(et, 10, 64)
		if err != nil || seen < 0 {
			writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ?expect_min_time= (seconds)"})
			return
		}
		if target.TimeSec < seen {
			writeGovernorJSON(w, http.StatusConflict, map[string]string{"error": "the connection is running another statement now; refresh and retry"})
			return
		}
	}
	// expect_info: the statement text itself. expect_min_time alone lets a
	// short statement through (seen at 0-2 s, a new one of the same user on
	// the same id is soon as old); the text catches that unless it is the
	// very same statement again.
	if ei := strings.TrimSpace(r.URL.Query().Get("expect_info")); ei != "" && !strings.EqualFold(ei, statementHash(target.Info)) {
		writeGovernorJSON(w, http.StatusConflict, map[string]string{"error": "the connection is running another statement now; refresh and retry"})
		return
	}

	kr := g.ManualKill(r.Context(), target, killQuery, "manual kill via API")

	status := http.StatusOK
	if kr.Result != "OK" {
		status = http.StatusInternalServerError
	}
	writeGovernorJSON(w, status, map[string]any{
		"ok":     kr.Result == "OK",
		"id":     kr.PID,
		"action": kr.Action,
		"user":   kr.User,
		"db":     kr.DB,
		"result": kr.Result,
	})
}

func parseUserDBParams(w http.ResponseWriter, r *http.Request) (users, dbs []string, ok bool) {
	users = parseMultiParam(r, "user")
	dbs = parseMultiParam(r, "db")

	if len(users) == 0 && len(dbs) == 0 {
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{
			"error": "at least one ?user= or ?db= parameter is required",
		})
		return nil, nil, false
	}
	// Reject obviously invalid values to prevent abuse.
	const maxParams = 32
	if len(users) > maxParams || len(dbs) > maxParams {
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{
			"error": "too many filter values (max 32 each)",
		})
		return nil, nil, false
	}
	return users, dbs, true
}

// parseMultiParam reads all values for a query param key, splitting on commas.
// Supports both ?user=a,b and ?user=a&user=b (and combinations).
// Values are lowercased and deduplicated; empty strings are skipped.
func parseMultiParam(r *http.Request, key string) []string {
	raw := r.URL.Query()[key]
	seen := map[string]struct{}{}
	var out []string
	for _, v := range raw {
		for _, part := range strings.Split(v, ",") {
			s := strings.TrimSpace(strings.ToLower(part))
			if s == "" {
				continue
			}
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// userDBMatch reports whether a (user, db) pair satisfies at least one pattern
// in the users slice OR at least one pattern in the dbs slice.
//
// Pattern matching uses filepath.Match rules so * and ? work as wildcards.
// A non-empty users list and a non-empty dbs list are treated as OR (not AND)
// — if either matches, the row is included.  This mirrors how cPanel presents
// database ownership: a user may own several DBs with different name prefixes.
//
// Comparison is case-insensitive (both sides are lowercased in parseMultiParam).
func userDBMatch(user, db string, users, dbs []string) bool {
	u := strings.ToLower(user)
	d := strings.ToLower(db)

	for _, pat := range users {
		if matched, err := filepath.Match(pat, u); err == nil && matched {
			return true
		}
		// exact fallback (filepath.Match requires the string to contain no
		// path separators, which MySQL usernames never do — just being safe)
		if !strings.ContainsAny(pat, "*?") && pat == u {
			return true
		}
	}
	for _, pat := range dbs {
		if d == "" {
			continue // process has no active DB selected
		}
		if matched, err := filepath.Match(pat, d); err == nil && matched {
			return true
		}
		if !strings.ContainsAny(pat, "*?") && pat == d {
			return true
		}
	}
	return false
}

// filterGovernorState returns a new GovernorState containing only the data
// for processes / users / kills that match the given user or db patterns.
//
// Server-level connection totals (TotalConn, ActiveConn, etc.) are
// recomputed from the filtered PerUser slice so the response is internally
// consistent.
//
// Privacy: Process.Info (query text) and KillRecord.Query are ALWAYS stripped
// from the returned state.  These endpoints are intended for scoped plugin
// use where the end-user should see counts and timings, not raw SQL.
func filterGovernorState(s GovernorState, users, dbs []string) GovernorState {
	return filterGovernorStateText(s, users, dbs, false)
}

// filterGovernorStateText is filterGovernorState with a choice about query
// text. Only the admin's own terminal (mysqltop --user/--db, which read the
// unfiltered /state) passes keepText=true; every scoped handler goes through
// filterGovernorState, which strips it.
func filterGovernorStateText(s GovernorState, users, dbs []string, keepText bool) GovernorState {
	out := GovernorState{
		Ts:      s.Ts,
		Flavor:  s.Flavor,
		Mode:    s.Mode,
		MaxConn: s.MaxConn, // server-global, keep for context
	}

	// ── PerUser ──────────────────────────────────────────────────────────────
	for _, u := range s.PerUser {
		if userDBMatch(u.User, "", users, dbs) {
			out.PerUser = append(out.PerUser, u)
			out.TotalConn += u.Total
			out.ActiveConn += u.Active
			out.SleepConn += u.Sleeping
			out.LockedConn += u.Locked
		}
	}
	if out.MaxConn > 0 {
		out.ConnPct = float64(out.TotalConn) / float64(out.MaxConn) * 100
	}

	// ── Running processes — query text stripped ───────────────────────────────
	for _, p := range s.Running {
		if userDBMatch(p.User, p.DB, users, dbs) {
			safe := p
			if !keepText {
				safe.Info = "" // strip query text — privacy
			}
			out.Running = append(out.Running, safe)
		}
	}

	// ── Lock graph — the caller's own blocker and the caller's own waiters ────
	// Every waiter is filtered on its own user/db, never inherited from the
	// blocker: the graph is a heuristic that groups by DB name alone, so a
	// blocker's group can hold other accounts' connections (all DB-less
	// connections on the server share one group). A group left with none of
	// the caller's waiters is dropped. Query text is stripped throughout.
	for _, lg := range s.LockGraph {
		if !userDBMatch(lg.Blocker.User, lg.Blocker.DB, users, dbs) {
			continue
		}
		safeLG := LockGroup{Blocker: lg.Blocker}
		if !keepText {
			safeLG.Blocker.Info = "" // strip
		}
		for _, w := range lg.Waiters {
			if !userDBMatch(w.User, w.DB, users, dbs) {
				continue
			}
			sw := w
			if !keepText {
				sw.Info = "" // strip
			}
			safeLG.Waiters = append(safeLG.Waiters, sw)
		}
		if len(safeLG.Waiters) == 0 {
			continue
		}
		out.LockGraph = append(out.LockGraph, safeLG)
	}

	// ── Recent kills — query text stripped ───────────────────────────────────
	for _, k := range s.RecentKills {
		if userDBMatch(k.User, k.DB, users, dbs) {
			safe := k
			if !keepText {
				safe.Query = "" // strip query text — privacy
			}
			out.RecentKills = append(out.RecentKills, safe)
		}
	}

	// ── CPU / perf deltas ────────────────────────────────────────────────────
	for _, d := range s.PerfDeltas {
		if userDBMatch(d.User, "", users, dbs) {
			out.PerfDeltas = append(out.PerfDeltas, d)
		}
	}

	return out
}

// ── shared JSON writer ────────────────────────────────────────────────────────

func writeGovernorJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Source", "cfm-mysql-governor")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// statementHash is the short hash of a statement's text that user-kill's
// expect_info compares. The text is first put through a JSON round trip, the
// way the caller received it from /state: encoding/json turns each invalid
// UTF-8 byte into U+FFFD, so a statement carrying binary bytes would never
// match its raw self. The round trip is a no-op on text that already made it
// (valid UTF-8), so both sides can apply it.
func statementHash(info string) string {
	if b, err := json.Marshal(info); err == nil {
		var back string
		if json.Unmarshal(b, &back) == nil {
			info = back
		}
	}
	sum := sha256.Sum256([]byte(info))
	return hex.EncodeToString(sum[:8])
}
