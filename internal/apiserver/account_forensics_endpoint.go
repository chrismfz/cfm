package apiserver

// account_forensics_endpoint.go — GET /api/v1/system/account-forensics:
// read-only compromise triage of one cPanel account (WordPress installs,
// administrators, implants, snippets, crontab). Backs the MCP
// `account_forensics` tool; design in docs/account-forensics.md.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"cfm/internal/acctforensics"
	"cfm/internal/persistaudit"
	mysqlpkg "cfm/internal/detectors/mysql"
	webdet "cfm/internal/webdetector"
)

// accountForensicsScanner is a var so tests can point it at a fixture home.
// Every query runs on one connection whose session is read-only: the scanner
// only SELECTs, and the server then refuses a write even if a query were
// ever wrong.
var accountForensicsScanner = &acctforensics.Scanner{
	OpenDB:      openAccountForensicsDB,
	SessionInit: "SET SESSION TRANSACTION READ ONLY",
	// A server-side limit per statement (MariaDB seconds, MySQL ms; each
	// server ignores the other's), so a query the scan gave up on stops. It
	// sits under the scanner's 2 s client timeout: the server's error keeps
	// the one connection usable, a client-side cancel closes it and fails
	// every later query. (MySQL 5.7.4-5.7.7 read max_statement_time in ms;
	// long EOL.)
	SessionLimits: []string{"SET SESSION max_statement_time = 1.5", "SET SESSION max_execution_time = 1500"},
	// The account's SSH keys and its key / cron changes, from the daemon's
	// persistence audit (docs/persistence-audit.md).
	Persistence: persistaudit.Current,
}

// accountForensicsSlots bounds concurrent scans (each walks a whole home as
// root): a retry storm or a node="all" fan-out gets 429, not N parallel walks.
var accountForensicsSlots = make(chan struct{}, 2)

// openAccountForensicsDB opens the daemon's MySQL handle within ctx. The
// credential probe pings each source with its own 5 s timeout, which would
// push a hung server past cfm-web's 20 s node_call; on ctx expiry the scan
// goes on without the database and the late handle is closed when it lands.
func openAccountForensicsDB(ctx context.Context) (*sql.DB, error) {
	type res struct {
		db  *sql.DB
		err error
	}
	ch := make(chan res, 1)
	go func() {
		db, err := mysqlpkg.OpenAutoDB()
		ch <- res{db, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		r.db.SetMaxOpenConns(1)
		return r.db, nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.db != nil {
				r.db.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func handleSystemAccountForensics(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	select {
	case accountForensicsSlots <- struct{}{}:
		defer func() { <-accountForensicsSlots }()
	default:
		w.Header().Set("Retry-After", "15")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "account forensics: scans already running on this node, retry shortly"})
		return
	}
	q := r.URL.Query()
	days := 0
	if v := strings.TrimSpace(q.Get("days")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "days must be a positive integer"})
			return
		}
		days = n
	}
	rep, err := accountForensicsScanner.Scan(r.Context(), acctforensics.Options{
		User: strings.TrimSpace(q.Get("user")),
		Days: days,
	})
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, acctforensics.ErrInvalidUser), errors.Is(err, acctforensics.ErrNotAccount):
			status = http.StatusBadRequest
		case errors.Is(err, acctforensics.ErrUnknownUser):
			status = http.StatusNotFound
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(rep)
}
