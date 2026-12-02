package webdetector

import (
	"net/http"
	"strconv"
	"strings"

	"cfm/internal/clam"
)

// clamDailyResponse is the per-day upload-scan counter (internal/clam
// DailyStore) for the ClamAV page's "scans per day" chart and tiles.
type clamDailyResponse struct {
	Available     bool          `json:"available"`      // a daily store is installed (the daemon's)
	RetentionDays int           `json:"retention_days"` // how far back the store keeps
	Days          []clam.DayRow `json:"days"`           // oldest first; days with nothing counted are absent
}

// GET /api/v1/clam/daily?days=N[&host=<vhost>][&by_host=1]
//
// Scoped or admin. An admin sees every host (the `(other)` fold and the
// `(none)` key included); `host` narrows to one. A scoped caller sees only the
// cells of hosts inside its vhost scope (vhostAllowed, as the history API):
// its totals are the sum of its own vhosts, never the node's; a `host` outside
// the scope is 403, and the fold keys are never in a scope. `days` is clamped
// to the retention (90; default 30).
func (e *Engine) handleClamDaily(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(q.Get("host")), "."))
	scope := vhostScopeFromContext(r.Context())
	if !IsAdminRequest(r) && host != "" && !vhostAllowed(host, scope) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not in token scope"})
		return
	}
	days, _ := strconv.Atoi(q.Get("days"))
	if days <= 0 {
		days = 30
	}
	byHost := q.Get("by_host") == "1" || strings.EqualFold(q.Get("by_host"), "true")

	keep := func(h string) bool {
		if host != "" && h != host {
			return false
		}
		if IsAdminRequest(r) {
			return true
		}
		// Fail closed: a scoped caller with an empty scope keeps nothing.
		return scope != nil && vhostAllowed(h, scope)
	}

	resp := clamDailyResponse{RetentionDays: clam.DailyRetentionDays(), Days: []clam.DayRow{}}
	if s := clam.DailyDefault(); s != nil {
		resp.Available = true
		if rows := s.Snapshot(days, keep, byHost); rows != nil {
			resp.Days = rows
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
