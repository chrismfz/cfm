package mcpserver

// whats_wrong_persistence.go — the persistence audit in whats_wrong
// (docs/persistence-audit.md): an SSH key or cron line planted or changed
// with a flag (or a key added for root) in the last 24 h, and an audit that
// is failing, stuck or partial (an empty change list from an audit that is
// not running is not "nothing planted").

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"cfm/internal/persistaudit"
)

const (
	// wwPersistWindow: how long a published change stays a finding. The
	// audit records, nobody acknowledges, so it ages out.
	wwPersistWindow = 24 * time.Hour
	// wwPersistAccountCap: accounts named one by one; the rest are one
	// finding.
	wwPersistAccountCap = 5
	// wwPersistStaleScans: an inventory older than this many scans means
	// the auditor is stuck.
	wwPersistStaleScans = 3
)

// persistenceSectionQuery asks only for what whats_wrong reads: the
// published changes, no inventory.
func persistenceSectionQuery() url.Values {
	return url.Values{"published": {"1"}, "inventory": {"0"}, "changes": {"1000"}}
}

func evalPersistence(body json.RawMessage, sources map[string]string) []finding {
	var r struct {
		Enabled         bool                  `json:"enabled"`
		GeneratedAt     time.Time             `json:"generated_at"`
		IntervalSeconds int                   `json:"interval_seconds"`
		ScannedAt       *time.Time            `json:"scanned_at"`
		LastAttempt     *time.Time            `json:"last_attempt"`
		LastError       string                `json:"last_error"`
		AuthorizedFrom  string                `json:"authorized_keys_from"`
		Changes         []persistaudit.Change `json:"changes"`
		UnreadDirs      []string              `json:"unread_dirs"`
		MissingHomes    []string              `json:"missing_account_homes"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		sources["persistence"] = "error: " + err.Error()
		return nil
	}
	if !r.Enabled {
		sources["persistence"] = "unavailable" // PERSIST_AUDIT = 0
		return nil
	}
	var fs []finding
	audit := func(sev, title, detail string) {
		fs = append(fs, finding{sev, "persistence", title, detail, "persistence_audit", nil})
	}
	switch {
	case r.LastError != "":
		audit(sevWarning, "persistence audit failing (SSH keys / crontabs not checked)",
			"the last scan failed: "+r.LastError+"; the inventory and the change log are as of the last good scan")
	case r.ScannedAt == nil:
		sources["persistence"] = "degraded: no scan has finished yet"
	case r.LastAttempt == nil:
		// The inventory is the one stored before this daemon started: its
		// first scan has not finished (age says nothing yet).
		sources["persistence"] = "degraded: the first scan since the daemon started has not finished"
	case r.IntervalSeconds > 0 && !r.GeneratedAt.IsZero() &&
		r.GeneratedAt.Sub(*r.LastAttempt) > time.Duration(wwPersistStaleScans*r.IntervalSeconds)*time.Second:
		audit(sevWarning, "persistence audit stuck (SSH keys / crontabs not checked)",
			fmt.Sprintf("the last scan ended %s ago (it runs every %ds): a scan may be hung on a home", r.GeneratedAt.Sub(*r.LastAttempt).Round(time.Second), r.IntervalSeconds))
	}
	var partial []string
	if len(r.MissingHomes) > 0 {
		partial = append(partial, fmt.Sprintf("%d home(s) missing (%s)", len(r.MissingHomes), capJoin(r.MissingHomes, 3)))
	}
	if len(r.UnreadDirs) > 0 {
		partial = append(partial, fmt.Sprintf("%d directory(ies) not listed (%s)", len(r.UnreadDirs), capJoin(r.UnreadDirs, 3)))
	}
	if r.ScannedAt != nil && r.AuthorizedFrom != "" && !strings.HasPrefix(r.AuthorizedFrom, "sshd -T") {
		partial = append(partial, "sshd's AuthorizedKeysFile not read (OpenSSH's default used)")
	}
	if len(partial) > 0 {
		audit(sevInfo, "persistence audit partial: what it cannot read keeps its last-known content",
			strings.Join(partial, "; "))
	}

	// The published changes of the window, one finding per account.
	now := r.GeneratedAt
	if now.IsZero() {
		now = time.Now()
	}
	type acct struct {
		name  string
		sev   string
		n     int
		first persistaudit.Change // its worst, newest
	}
	by := map[string]*acct{}
	var order []*acct
	for _, c := range r.Changes { // newest first
		sev := c.Severity
		if sev != sevCritical && sev != sevWarning {
			continue
		}
		if c.At.IsZero() || now.Sub(c.At) > wwPersistWindow {
			continue
		}
		a := by[c.Account]
		if a == nil {
			a = &acct{name: c.Account, sev: sev, first: c}
			by[c.Account] = a
			order = append(order, a)
		}
		a.n++
		if sev == sevCritical && a.sev != sevCritical {
			a.sev, a.first = sev, c
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i].sev == sevCritical && order[j].sev != sevCritical })
	for i, a := range order {
		if i == wwPersistAccountCap {
			rest := order[i:]
			names := make([]string, 0, len(rest))
			n, sev := 0, sevWarning
			for _, x := range rest {
				names = append(names, x.name)
				n += x.n
				if x.sev == sevCritical {
					sev = sevCritical
				}
			}
			fs = append(fs, finding{sev, "persistence",
				fmt.Sprintf("SSH keys / cron lines planted or changed on %d more accounts", len(rest)),
				fmt.Sprintf("%d flagged change(s) in the last 24 h: %s", n, capJoin(names, 10)),
				"persistence_audit", map[string]any{"flagged": true, "changes_only": true}})
			break
		}
		title := "SSH key or cron line planted or changed (persistence)"
		if a.sev == sevCritical {
			title = "known-bad SSH key or suspicious cron line planted (persistence)"
		}
		detail := persistaudit.Describe(a.first)
		if a.n > 1 {
			detail = fmt.Sprintf("%d flagged changes in the last 24 h; worst: %s", a.n, detail)
		}
		fs = append(fs, finding{a.sev, "persistence", title, detail,
			"persistence_audit", map[string]any{"account": a.name, "flagged": true}})
	}
	return fs
}

func capJoin(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:n], ", ") + fmt.Sprintf(" and %d more", len(list)-n)
}
