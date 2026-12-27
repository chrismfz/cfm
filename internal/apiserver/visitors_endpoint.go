package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cfm/internal/visitors"
	webdet "cfm/internal/webdetector"
)

const (
	visitorsDefaultMinutes = 60
	// visitorsMaxMinutes: inside the daemon a read stays small (~200 MB of log
	// on the busiest node); `cfm visitors` reads days in its own process.
	visitorsMaxMinutes = 6 * 60
	// A third of the CLI's limits: this memory is the daemon's.
	visitorsMaxGroups  = 60000
	visitorsMaxMembers = 500000
)

// visitorsTimeout is under cfm-web's 20 s node_call (a var for the test).
var visitorsTimeout = 15 * time.Second

// visitorsSlot: one read at a time per node.
var visitorsSlot = make(chan struct{}, 1)

// handleSystemVisitors groups the client ledger's visits by what the clients
// have in common, people and farm side by side
// (GET /api/v1/system/visitors?by=ja4,asn&where=host=example.com&minutes=60&top=25&sort=farm;
// where repeats; internal/visitors). Read-only and admin-only: every vhost's
// visitors, their addresses, and operator policy (the groups, the arms). Backs
// the MCP visitor_patterns tool. No ledger is available:false, never an empty
// answer.
func handleSystemVisitors(w http.ResponseWriter, r *http.Request) {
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
	v := r.URL.Query()
	num := func(key string, def, most int) (int, error) {
		s := strings.TrimSpace(v.Get(key))
		if s == "" {
			return def, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > most {
			return 0, fmt.Errorf("%s=%s: want 1 to %d", key, s, most)
		}
		return n, nil
	}
	minutes, err := num("minutes", visitorsDefaultMinutes, visitorsMaxMinutes)
	if err != nil {
		fail(http.StatusBadRequest, err.Error()+" (cfm visitors --last reads more, on the node)")
		return
	}
	top, err := num("top", 0, visitors.MaxTop)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	q := visitors.Query{By: visitors.SplitBy(v.Get("by")), Top: top, SortBy: strings.ToLower(strings.TrimSpace(v.Get("sort"))),
		MaxGroups: visitorsMaxGroups, MaxMembers: visitorsMaxMembers, Since: time.Now().Add(-time.Duration(minutes) * time.Minute)}
	for _, s := range v["where"] {
		f, err := visitors.ParseFilter(s)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		q.Where = append(q.Where, f)
	}
	if _, err := visitors.NewSummarizer(q); err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	select {
	case visitorsSlot <- struct{}{}:
		defer func() { <-visitorsSlot }()
	default:
		w.Header().Set("Retry-After", "10")
		fail(http.StatusTooManyRequests, "visitors: a read is already running on this node, retry shortly")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), visitorsTimeout)
	defer cancel()
	s, err := visitors.Run(ctx, q)
	switch {
	case errors.Is(err, visitors.ErrNoLog):
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "schema": "system.visitors.v1", "available": false, "note": err.Error()})
	case errors.Is(err, context.DeadlineExceeded):
		fail(http.StatusGatewayTimeout, fmt.Sprintf("the read took over %s: ask for fewer minutes, or run cfm visitors on the node", visitorsTimeout))
	case err != nil:
		fail(http.StatusBadGateway, err.Error())
	default:
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "schema": "system.visitors.v1", "available": true, "minutes": minutes, "summary": s})
	}
}
