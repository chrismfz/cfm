package webdetector

import (
	"net/http"
	"strconv"
	"time"
)

// handleChallengeGroups lists the live challenge groups (G0.1, display only;
// challenge_groups.go): GET /api/v1/challenge/groups[?limit=N]. Admin/loopback
// only: a group's members are clients of every tenant (Guard 3, as
// challenge/ips).
func (e *Engine) handleChallengeGroups(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	now := time.Now().UTC()
	writeJSON(w, http.StatusOK, map[string]any{
		"groups":     challengeGroups.List(now, limit),
		"candidates": challengeGroups.Candidates(),
		"rules": map[string]any{
			"min_rejects": groupMinRejects, "min_nets": groupMinNets,
			"ttl": groupTTL.String(), "key": "tls_fp|tells(no no_input)|m/d|scr|fnt|cvh|tz_region",
			"people_like": "an estimate from client-reported readings: real input (the input rescue's bar, or touch) or a path none of the group's rejects used",
		},
	})
}

// handleChallengeGroup returns one live group with its member clients:
// GET /api/v1/challenge/group?id=<id>. Admin/loopback only (as groups).
func (e *Engine) handleChallengeGroup(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id"})
		return
	}
	g, ok := challengeGroups.Get(id, time.Now().UTC())
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no live group with that id"})
		return
	}
	writeJSON(w, http.StatusOK, g)
}
