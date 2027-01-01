package apiserver

// edge_stats_endpoint.go — GET /api/v1/system/edge-stats?window=1h&points=180 (read-only, admin-only: every site's requests and clients):
// what the edge and the daemon do right now and did in the window (docs/edge-stats.md, webdetector/edge_stats.go).

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	webdet "cfm/internal/webdetector"
)

func handleSystemEdgeStats(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
	}
	if r.Method != http.MethodGet {
		fail(http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	window := time.Hour
	if v := strings.TrimSpace(r.URL.Query().Get("window")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 5*time.Minute || d > 24*time.Hour {
			fail(http.StatusBadRequest, "window is 5m to 24h")
			return
		}
		window = d
	}
	points := 0
	if v := strings.TrimSpace(r.URL.Query().Get("points")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 180 {
			fail(http.StatusBadRequest, "points is 1 to 180")
			return
		}
		points = n
	}
	_ = json.NewEncoder(w).Encode(webdet.EdgeStatsNow(r.Context(), window, points))
}
