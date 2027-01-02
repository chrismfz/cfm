package apiserver

// wp_sweep_endpoint.go — the nightly WordPress sweep (docs/wp-sweep.md):
//
//	GET  /api/v1/system/wp-sweep      its last state, open findings, and on
//	                                  request the sites and their plugins
//	POST /api/v1/system/wp-sweep/run  start one now
//
// Every site of every tenant, its administrators' logins included: admin
// only. `cfm wp` and the MCP wp_sweep tool read it.

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	webdet "cfm/internal/webdetector"
	"cfm/internal/wpsweep"
)

const (
	wpSweepSchemaV1     = "wp.sweep.v1"
	wpSweepDefaultLimit = 200
)

// Vars so tests serve a fixture.
var (
	wpSweepCurrent = wpsweep.Current
	wpSweepRunNow  = wpsweep.RunNow
)

func wpSweepError(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// handleSystemWPSweep: account= narrows the findings and lists that
// account's sites; sites=1 lists every site, each with its plugins and
// administrators; plugins=1 every plugin with its site
// count; plugin=<slug> the sites that hold it, below=<version> only older
// (or unreadable) versions; limit= bounds the listed rows (default 200, 0 =
// all), rows_total says how many there are.
func handleSystemWPSweep(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		wpSweepError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	limit := wpSweepDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			wpSweepError(w, http.StatusBadRequest, "limit must be a number >= 0 (0 = all)")
			return
		}
		limit = n
	}
	sites, ok1 := auditBoolParam(r, "sites", false)
	plugins, ok2 := auditBoolParam(r, "plugins", false)
	if !ok1 || !ok2 {
		wpSweepError(w, http.StatusBadRequest, "sites and plugins take 0 or 1")
		return
	}
	acct, slug, below := strings.TrimSpace(q.Get("account")), strings.TrimSpace(q.Get("plugin")), strings.TrimSpace(q.Get("below"))
	if below != "" && slug == "" {
		wpSweepError(w, http.StatusBadRequest, "below needs plugin")
		return
	}

	v := wpSweepCurrent()
	resp := wpsweep.Response{SchemaVersion: wpSweepSchemaV1, GeneratedAt: time.Now().UTC(), Enabled: v.Enabled, Hour: v.Hour,
		Running: v.Running, Done: v.Done, Total: v.Total, LastError: v.LastError, Partial: map[string]string{}, Findings: []wpsweep.Finding{}}
	if v.Running {
		resp.RunningSince = &v.StartedAt
	}
	st := v.State
	if st == nil {
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	resp.SweptAt, resp.BaselineAt = &st.FinishedAt, &st.BaselineAt
	resp.TookSec = int(st.FinishedAt.Sub(st.StartedAt).Seconds())
	resp.CodeError = st.CodeError
	for u, why := range st.Partial {
		if acct == "" || u == acct {
			resp.Partial[u] = why
		}
	}
	resp.Summary = st.Summarize()
	for _, f := range st.Findings {
		if acct == "" || f.Account == acct {
			resp.Findings = append(resp.Findings, f)
		}
	}
	cut := func(n int) int {
		resp.RowsTotal = n
		if limit > 0 && n > limit {
			return limit
		}
		return n
	}
	switch {
	case slug != "":
		rows := st.FindPlugin(slug, below)
		resp.PluginSites = append([]wpsweep.PluginRow{}, rows[:cut(len(rows))]...)
	case plugins:
		rows := st.CountPlugins()
		resp.Plugins = append([]wpsweep.PluginCount{}, rows[:cut(len(rows))]...)
	case sites || acct != "":
		rows := []wpsweep.Install{}
		for _, in := range st.Installs {
			if acct == "" || in.Account == acct {
				rows = append(rows, in)
			}
		}
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Account < rows[j].Account })
		resp.Sites = rows[:cut(len(rows))]
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func handleSystemWPSweepRun(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		wpSweepError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch err := wpSweepRunNow(); {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "started": true})
	case errors.Is(err, wpsweep.ErrOff), errors.Is(err, wpsweep.ErrRunning):
		wpSweepError(w, http.StatusConflict, err.Error())
	default:
		wpSweepError(w, http.StatusInternalServerError, err.Error())
	}
}
