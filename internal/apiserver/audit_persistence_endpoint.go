package apiserver

// audit_persistence_endpoint.go — GET /api/v1/audit/persistence: the
// persistence audit of this node (docs/persistence-audit.md): every
// authorized_keys file and its keys, every crontab and its lines, and the
// change log. Admin only (webdet.RequireAdmin): host-wide, and a cron line
// can carry a password. `cfm audit` reads it.

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"cfm/internal/persistaudit"
	webdet "cfm/internal/webdetector"
)

const auditPersistenceSchemaV1 = "audit.persistence.v1"

const (
	auditChangesDefault = 200
	auditChangesMax     = 5000
)

type auditPersistenceSummary struct {
	KeyFiles        int `json:"key_files"`
	Keys            int `json:"keys"`
	FlaggedKeys     int `json:"flagged_keys"`
	CronFiles       int `json:"cron_files"`
	CronEntries     int `json:"cron_entries"`
	FlaggedCron     int `json:"flagged_cron_entries"`
	Changes         int `json:"changes"`
	ChangesReturned int `json:"changes_returned"`
}

type auditPersistenceResponse struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	// Enabled: the audit runs (PERSIST_AUDIT).
	Enabled         bool   `json:"enabled"`
	IntervalSeconds int    `json:"interval_seconds"`
	Account         string `json:"account,omitempty"`
	// BaselineAt is the first scan on this node: changes before it are not
	// known. Null before the first scan.
	BaselineAt *time.Time `json:"baseline_at"`
	ScannedAt  *time.Time `json:"scanned_at"`
	// AgeSeconds is how old the inventory is; -1 when there is none.
	AgeSeconds          int64                   `json:"age_seconds"`
	LastAttempt         *time.Time              `json:"last_attempt"`
	LastError           string                  `json:"last_error,omitempty"`
	AuthorizedKeysFiles []string                `json:"authorized_keys_files"`
	AuthorizedKeysFrom  string                  `json:"authorized_keys_from,omitempty"`
	Summary             auditPersistenceSummary `json:"summary"`
	SSHFiles            []persistaudit.KeyFile  `json:"ssh_files"`
	CronFiles           []persistaudit.CronFile `json:"cron_files"`
	// Changes, newest first.
	Changes    []persistaudit.Change `json:"changes"`
	UnreadDirs []string              `json:"unread_dirs"`
	// MissingHomes are passwd homes that were not there at the scan (an
	// unmounted /home2): their files keep their last-known content.
	MissingHomes []string `json:"missing_homes"`
	Errors       []string `json:"errors"`
}

var persistAuditCurrent = persistaudit.Current

// handleAuditPersistence serves the persistence audit. Query: account=<user>
// keeps that account's files and changes; changes=<n> (default 200, max
// 5000) bounds the change log returned.
func handleAuditPersistence(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	limit := auditChangesDefault
	if v := r.URL.Query().Get("changes"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, `{"error":"changes must be a number >= 0"}`, http.StatusBadRequest)
			return
		}
		limit = min(n, auditChangesMax)
	}
	acct := strings.TrimSpace(r.URL.Query().Get("account"))

	now := time.Now().UTC()
	v := persistAuditCurrent()
	resp := auditPersistenceResponse{
		SchemaVersion:       auditPersistenceSchemaV1,
		GeneratedAt:         now,
		Enabled:             v.Enabled,
		IntervalSeconds:     int(persistaudit.Interval / time.Second),
		Account:             acct,
		AgeSeconds:          -1,
		LastError:           v.LastError,
		AuthorizedKeysFiles: []string{},
		SSHFiles:            []persistaudit.KeyFile{},
		CronFiles:           []persistaudit.CronFile{},
		Changes:             []persistaudit.Change{},
		UnreadDirs:          []string{},
		MissingHomes:        []string{},
		Errors:              []string{},
	}
	if !v.LastAttempt.IsZero() {
		t := v.LastAttempt
		resp.LastAttempt = &t
	}
	if !v.BaselineAt.IsZero() {
		t := v.BaselineAt
		resp.BaselineAt = &t
	}
	// ownPaths: the account's files, a shared home's included, so its
	// changes are found by path as well as by the account they name.
	ownPaths := map[string]bool{}
	if s := v.Snapshot; s != nil {
		t := s.ScannedAt
		resp.ScannedAt = &t
		resp.AgeSeconds = int64(now.Sub(t).Seconds())
		resp.AuthorizedKeysFiles = append(resp.AuthorizedKeysFiles, s.AuthorizedKeysFiles...)
		resp.AuthorizedKeysFrom = s.AuthorizedKeysFrom
		resp.UnreadDirs = append(resp.UnreadDirs, s.UnreadDirs...)
		resp.MissingHomes = append(resp.MissingHomes, s.MissingHomes...)
		resp.Errors = append(resp.Errors, s.Errors...)
		for _, f := range s.SSHFiles {
			if acct != "" && f.Account != acct && !slices.Contains(f.AlsoAccounts, acct) {
				continue
			}
			ownPaths[f.Path] = true
			resp.SSHFiles = append(resp.SSHFiles, f)
			resp.Summary.Keys += len(f.Keys)
			for _, k := range f.Keys {
				if len(k.Flags) > 0 || len(f.Flags) > 0 {
					resp.Summary.FlaggedKeys++
				}
			}
		}
		for _, f := range s.CronFiles {
			if acct != "" && f.Account != acct {
				continue
			}
			resp.CronFiles = append(resp.CronFiles, f)
			resp.Summary.CronEntries += len(f.Entries)
			for _, e := range f.Entries {
				if len(e.Flags) > 0 || len(f.Flags) > 0 {
					resp.Summary.FlaggedCron++
				}
			}
		}
	}
	for i := len(v.Changes) - 1; i >= 0; i-- {
		c := v.Changes[i]
		if acct != "" && c.Account != acct && !ownPaths[c.Path] {
			continue
		}
		resp.Summary.Changes++
		if len(resp.Changes) < limit {
			resp.Changes = append(resp.Changes, c)
		}
	}
	resp.Summary.KeyFiles = len(resp.SSHFiles)
	resp.Summary.CronFiles = len(resp.CronFiles)
	resp.Summary.ChangesReturned = len(resp.Changes)
	_ = json.NewEncoder(w).Encode(resp)
}
