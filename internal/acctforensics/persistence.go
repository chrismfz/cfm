package acctforensics

// persistence.go — the persistence audit's view of the account
// (docs/persistence-audit.md): the SSH keys it logs in with now, and the
// keys and cron lines added or changed in the window, each with when it
// happened. It is read from the daemon's auditor (no new scan); the crontab
// itself is read above (Crontab), live.

import (
	"fmt"
	"slices"
	"time"

	"cfm/internal/persistaudit"
)

// Persistence is the account in the persistence audit.
type Persistence struct {
	// Enabled: the audit runs (PERSIST_AUDIT); false = nothing below.
	Enabled    bool       `json:"enabled"`
	BaselineAt *time.Time `json:"baseline_at"`
	ScannedAt  *time.Time `json:"scanned_at"`
	LastError  string     `json:"last_error,omitempty"`
	// KeyFiles are the authorized_keys files the account logs in with (a
	// shared home's included), as of the last scan.
	KeyFiles []persistaudit.KeyFile `json:"key_files"`
	// Changes are the account's key, cron and file changes in the window,
	// newest first (at most listCap); ChangesInWindow counts them all.
	Changes         []persistaudit.Change `json:"changes"`
	ChangesInWindow int                   `json:"changes_in_window"`
	// HomeMissing: the account's home was not there at the last scan.
	HomeMissing bool     `json:"home_missing,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// persistFindingCap bounds the findings one kind adds (the rest are said in
// one more line).
const persistFindingCap = 10

func (s *Scanner) readPersistence(name, home string, rep *Report) *Persistence {
	if s.Persistence == nil {
		return nil
	}
	v := s.Persistence()
	p := &Persistence{Enabled: v.Enabled, LastError: v.LastError, KeyFiles: []persistaudit.KeyFile{}, Changes: []persistaudit.Change{}}
	if !v.Enabled {
		p.Notes = append(p.Notes, "the persistence audit is off on this node (PERSIST_AUDIT = 0): SSH keys and their history were not checked")
		return p
	}
	if !v.BaselineAt.IsZero() {
		t := v.BaselineAt
		p.BaselineAt = &t
		if t.After(rep.Since) {
			p.Notes = append(p.Notes, "the audit's baseline is "+t.Format(time.RFC3339)+": a change before it is not known (the keys and lines it found are listed, not dated)")
		}
	}
	snap := v.Snapshot
	if snap == nil {
		p.Notes = append(p.Notes, "the persistence audit has not finished a scan yet")
		return p
	}
	t := snap.ScannedAt
	p.ScannedAt = &t
	own := map[string]bool{}
	for _, f := range snap.SSHFiles {
		if f.Account == name || slices.Contains(f.AlsoAccounts, name) {
			own[f.Path] = true
			p.KeyFiles = append(p.KeyFiles, f)
		}
	}
	p.HomeMissing = slices.Contains(snap.MissingHomes, home)
	if p.HomeMissing {
		p.Notes = append(p.Notes, "the home was missing at the audit's last scan: its files are as last read")
	}
	for i := len(v.Changes) - 1; i >= 0; i-- {
		c := v.Changes[i]
		if (c.Account != name && !own[c.Path]) || c.At.Before(rep.Since) {
			continue
		}
		p.ChangesInWindow++
		if len(p.Changes) < listCap {
			p.Changes = append(p.Changes, c)
		}
	}
	return p
}

// addPersistenceFindings: a key that carries a warning or critical flag
// now; a change the audit published (flagged, or a key added for root) in
// the window; any other key or cron line added in the window.
func addPersistenceFindings(rep *Report) {
	p := rep.Persistence
	if p == nil {
		return
	}
	add := func(sev, kind, format string, a ...any) {
		rep.Findings = append(rep.Findings, Finding{Severity: sev, Kind: kind, Detail: fmt.Sprintf(format, a...)})
	}
	if p.Enabled && p.LastError != "" {
		add("info", "persistence_audit_failing", "the persistence audit's last scan failed (%s): keys and changes are as of the last good scan", p.LastError)
	}
	for _, f := range p.KeyFiles {
		switch {
		case f.Unread && f.Symlink != "":
			add("medium", "ssh_keys_not_read", "%s is a symlink to %s: its keys were not read (sshd may still read them)", f.Path, f.Symlink)
		case f.Unread || f.Error != "":
			add("medium", "ssh_keys_not_read", "%s could not be read (%s): its keys are as last read", f.Path, f.Error)
		}
	}
	n := 0
	for _, f := range p.KeyFiles {
		for _, k := range f.Keys {
			lv := persistaudit.FlagLevel(append(append([]string{}, k.Flags...), f.Flags...))
			if lv != "critical" && lv != "warning" {
				continue
			}
			if n++; n > persistFindingCap {
				continue
			}
			sev := "medium"
			if lv == "critical" {
				sev = "high"
			}
			add(sev, "ssh_key_flagged", "%s line %d: %s %s %q flags=%v", f.Path, k.Line, k.Type, k.Fingerprint, k.Comment, append(append([]string{}, k.Flags...), f.Flags...))
		}
	}
	if n > persistFindingCap {
		add("medium", "ssh_key_flagged", "%d more flagged keys (see persistence.key_files)", n-persistFindingCap)
	}
	var flagged, keys, lines int
	for _, c := range p.Changes {
		switch {
		case c.Severity == "critical" || c.Severity == "warning":
			if flagged++; flagged <= persistFindingCap {
				add("high", "persistence_change", "%s", persistaudit.Describe(c))
			}
		case c.Action == persistaudit.ActionAdded && c.Subject == persistaudit.SubjectSSHKey:
			if keys++; keys <= persistFindingCap {
				add("medium", "ssh_key_added", "%s", persistaudit.Describe(c))
			}
		case c.Action == persistaudit.ActionAdded && c.Subject == persistaudit.SubjectCronEntry:
			if lines++; lines <= persistFindingCap {
				add("medium", "cron_line_added", "%s", persistaudit.Describe(c))
			}
		}
	}
	for _, x := range []struct {
		n         int
		sev, kind string
	}{{flagged, "high", "persistence_change"}, {keys, "medium", "ssh_key_added"}, {lines, "medium", "cron_line_added"}} {
		if x.n > persistFindingCap {
			add(x.sev, x.kind, "%d more in the window (see persistence.changes)", x.n-persistFindingCap)
		}
	}
	if p.ChangesInWindow > len(p.Changes) {
		rep.Notes = append(rep.Notes, fmt.Sprintf("persistence: %d changes in the window, the newest %d listed and judged", p.ChangesInWindow, len(p.Changes)))
	}
}
