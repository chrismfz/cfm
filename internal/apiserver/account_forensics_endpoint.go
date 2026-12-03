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
	mysqlpkg "cfm/internal/detectors/mysql"
	webdet "cfm/internal/webdetector"
)

// accountForensicsScanner is a var so tests can point it at a fixture home.
var accountForensicsScanner = &acctforensics.Scanner{OpenDB: openAccountForensicsDB}

// openAccountForensicsDB opens the daemon's MySQL handle on ONE connection
// whose session is read-only: the scanner only SELECTs, and the server then
// refuses a write even if a query were ever wrong.
func openAccountForensicsDB(ctx context.Context) (*sql.DB, error) {
	db, err := mysqlpkg.OpenAutoDB()
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err := db.ExecContext(ctx, "SET SESSION TRANSACTION READ ONLY"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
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
