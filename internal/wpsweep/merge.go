package wpsweep

// merge.go — one sweep's reads against the stored state: what is found,
// what is new, what is gone. No I/O.

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/acctforensics"
	"cfm/internal/persistaudit"
)

// The reads a finding can come from.
const (
	partCode    = "db_code"
	partAdmins  = "admins"
	partPlugins = "plugins"
)

// accountRead is one account's read.
type accountRead struct {
	user string
	rep  *acctforensics.SweepReport
	err  error
}

// nodeRead is everything one sweep read.
type nodeRead struct {
	started, finished time.Time
	accounts          []accountRead
	code              []acctforensics.DBCode
	codeErr           error
}

func adminSet(db, prefix string) string { return db + "|" + prefix }
func adminKey(set string, a Admin) string {
	return set + "|" + strconv.FormatInt(a.ID, 10) + "|" + a.Login
}
func installKey(account, path string) string { return account + "|" + path }

// merge builds the next state. prev is nil on the node's first sweep.
func merge(prev *State, r nodeRead) *State {
	next := &State{Version: 1, StartedAt: r.started, FinishedAt: r.finished, BaselineAt: r.finished,
		Accounts: len(r.accounts), Partial: map[string]string{}, Installs: []Install{}}
	old := map[string]Install{}
	oldBy := map[string][]Install{}
	oldFind := map[string]Finding{}
	// knownAdmins: the administrators of every site (by its tables) whose
	// list an earlier sweep read; only there can one be new.
	knownAdmins := map[string]map[string]bool{}
	if prev != nil {
		next.BaselineAt, next.Night, next.Tries = prev.BaselineAt, prev.Night, prev.Tries
		for _, in := range prev.Installs {
			old[installKey(in.Account, in.Path)] = in
			oldBy[in.Account] = append(oldBy[in.Account], in)
			if !in.AdminsAt.IsZero() {
				set := adminSet(in.DB, in.Prefix)
				if knownAdmins[set] == nil {
					knownAdmins[set] = map[string]bool{}
				}
				for _, a := range in.Admins {
					knownAdmins[set][adminKey(set, a)] = true
				}
			}
		}
		for _, f := range prev.Findings {
			oldFind[f.Key] = f
		}
	}

	found := map[string]Finding{}
	add := func(f Finding) {
		f.Text = persistaudit.Printable(f.Text)
		f.FirstSeen, f.LastSeen, f.Baseline = r.finished, r.finished, prev == nil
		if o, ok := oldFind[f.Key]; ok {
			f.FirstSeen, f.Baseline, f.Alerted, f.Written = o.FirstSeen, o.Baseline, o.Alerted, o.Written
			// It never gets milder while it is open (an administrator is
			// new once); worse, it is told again.
			switch {
			case sevRank(o.Severity) > sevRank(f.Severity):
				f.Severity = o.Severity
			case sevRank(o.Severity) < sevRank(f.Severity):
				f.Alerted, f.Written = false, false
			}
		}
		if have, ok := found[f.Key]; !ok || sevRank(have.Severity) < sevRank(f.Severity) {
			found[f.Key] = f
		}
	}
	// carry keeps the open findings of a read that did not happen.
	carry := func(match func(Finding) bool) {
		for k, f := range oldFind {
			if _, ok := found[k]; !ok && match(f) {
				found[k] = f
			}
		}
	}

	owner := map[string]string{}
	for _, ar := range r.accounts {
		if ar.err != nil {
			next.Partial[ar.user] = ar.err.Error()
			next.Installs = append(next.Installs, oldBy[ar.user]...)
			carry(func(f Finding) bool { return f.Account == ar.user && f.Part != partCode })
			continue
		}
		for _, db := range ar.rep.Databases {
			owner[db] = ar.user
		}
		seen := map[string]bool{}
		for _, si := range ar.rep.Installs {
			seen[si.Path] = true
			o, had := old[installKey(ar.user, si.Path)]
			in := Install{Account: ar.user, Path: si.Path, WPVersion: si.WPVersion, DB: si.DB, Prefix: si.Prefix,
				SiteURL: si.SiteURL, SeenAt: r.finished, DBError: si.DBError}
			if in.SiteURL == "" {
				in.SiteURL = o.SiteURL
			}
			if in.DB == "" {
				// Its wp-config.php was not read: the administrators kept
				// below are still those of this database.
				in.DB, in.Prefix = o.DB, o.Prefix
			}
			takePlugins(&in, si, o, r.finished)
			for _, h := range si.Implants {
				add(Finding{Key: "file|" + h.Path, Type: EventBackdoor, Severity: sevCritical, Account: ar.user, Path: si.Path,
					Part: partPlugins, Text: h.Path + ": " + h.Why})
			}
			if !si.PluginsRead {
				carry(func(f Finding) bool { return f.Account == ar.user && f.Path == si.Path && f.Part == partPlugins })
			}
			if si.AdminsRead {
				in.AdminsAt = r.finished
				set := adminSet(in.DB, in.Prefix)
				known := knownAdmins[set]
				for _, a := range si.Admins {
					ad := Admin{ID: a.ID, Login: a.Login, Registered: a.Registered, Flags: keepFlags(a.Flags)}
					in.Admins = append(in.Admins, ad)
					key := "admin|" + adminKey(set, ad)
					was, open := oldFind[key]
					isNew := known != nil && !known[adminKey(set, ad)]
					if sev := adminSeverity(ad.Flags, isNew, open); sev != "" {
						add(Finding{Key: key, Type: EventAdmin, Severity: sev, Account: ar.user, Path: si.Path,
							Part: partAdmins, Text: adminText(ad, in, isNew)})
					} else if open && !si.DuplicatesRead {
						// What it was reported for may be the flag that could
						// not be read this time.
						was.LastSeen = r.finished
						found[key] = was
					}
				}
			} else {
				if had {
					in.AdminsAt, in.Admins = o.AdminsAt, o.Admins
				}
				carry(func(f Finding) bool { return f.Account == ar.user && f.Path == si.Path && f.Part == partAdmins })
			}
			next.Installs = append(next.Installs, in)
		}
		if ar.rep.Partial != "" {
			next.Partial[ar.user] = ar.rep.Partial
			for _, in := range oldBy[ar.user] {
				if !seen[in.Path] {
					next.Installs = append(next.Installs, in)
				}
			}
			carry(func(f Finding) bool { return f.Account == ar.user && f.Part != partCode && !seen[f.Path] })
		}
	}

	for _, in := range next.Installs {
		if _, ok := owner[in.DB]; !ok && in.DB != "" {
			owner[in.DB] = in.Account
		}
	}
	for _, c := range r.code {
		acct := owner[c.DB]
		if acct == "" {
			acct, _, _ = strings.Cut(c.DB, "_")
		}
		// The creation time is part of it: one put back after a cleanup is
		// a new finding.
		add(Finding{Key: strings.Join([]string{"code", c.Kind, c.DB, c.Name, c.Created}, "|"), Type: EventBackdoor,
			Severity: c.Severity, Account: acct, Part: partCode, Text: c.Describe()})
	}
	if r.codeErr != nil {
		next.CodeError = r.codeErr.Error()
		carry(func(f Finding) bool { return f.Part == partCode })
	}

	next.Findings = make([]Finding, 0, len(found))
	for _, f := range found {
		next.Findings = append(next.Findings, f)
	}
	sortFindings(next.Findings)
	sort.Slice(next.Installs, func(i, j int) bool {
		a, b := next.Installs[i], next.Installs[j]
		if a.Account != b.Account {
			return a.Account < b.Account
		}
		return a.Path < b.Path
	})
	return next
}

func takePlugins(in *Install, si *acctforensics.SweepInstall, o Install, at time.Time) {
	in.Plugins = []Plugin{}
	if !si.PluginsRead && !o.PluginsAt.IsZero() {
		in.PluginsAt, in.Plugins = o.PluginsAt, o.Plugins
		return
	}
	for _, p := range si.Plugins {
		pl := Plugin{Slug: p.Slug, Version: p.Version}
		if si.ActiveRead {
			v := p.Active
			pl.Active = &v
		}
		in.Plugins = append(in.Plugins, pl)
	}
	if si.PluginsRead {
		in.PluginsAt = at
	}
}

// keepFlags drops the one that only says "recent" (the sweep knows what is
// new from its own earlier read).
func keepFlags(flags []string) []string {
	var out []string
	for _, f := range flags {
		if f != "registered_in_window" {
			out = append(out, f)
		}
	}
	return out
}

// adminSeverity is what an administrator is reported as ("" for not).
//
// Measured on seven nodes, 2027-01-02, ~2,580 sites: 7 administrators have
// no e-mail address (WordPress asks for one; a row written by hand or by a
// trigger leaves it empty), so that alone is worth a look. A role
// WordPress did not write is in ~100 databases, most of them old
// migrations: it counts only for an administrator that is new.
func adminSeverity(flags []string, isNew, open bool) string {
	odd := slices.Contains(flags, "no_email") || slices.Contains(flags, "duplicate_login")
	badRole := slices.Contains(flags, "caps_not_written_by_wordpress")
	switch {
	case odd && isNew:
		return sevCritical
	case odd, badRole && isNew, badRole && open:
		return sevWarning
	}
	return ""
}

func adminText(a Admin, in Install, isNew bool) string {
	site := in.SiteURL
	if site == "" {
		site = in.Path
	}
	s := "administrator"
	if isNew {
		s = "new administrator"
	}
	why := make([]string, 0, len(a.Flags))
	for _, f := range a.Flags {
		switch f {
		case "no_email":
			why = append(why, "no e-mail address")
		case "duplicate_login":
			why = append(why, "a login another user has too")
		case "caps_not_written_by_wordpress":
			why = append(why, "a role WordPress did not write")
		case "has_application_password":
			why = append(why, "has an application password")
		}
	}
	return fmt.Sprintf("%s %q (id %d, registered %s) on %s, database %s: %s", s, a.Login, a.ID, a.Registered, site, in.DB, strings.Join(why, ", "))
}

func sortFindings(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if a, b := sevRank(fs[i].Severity), sevRank(fs[j].Severity); a != b {
			return a > b
		}
		if !fs[i].FirstSeen.Equal(fs[j].FirstSeen) {
			return fs[i].FirstSeen.After(fs[j].FirstSeen)
		}
		return fs[i].Key < fs[j].Key
	})
}

// gone are prev's findings that next no longer has.
func gone(prev, next *State) []Finding {
	if prev == nil {
		return nil
	}
	have := map[string]bool{}
	for _, f := range next.Findings {
		have[f.Key] = true
	}
	var out []Finding
	for _, f := range prev.Findings {
		if !have[f.Key] {
			out = append(out, f)
		}
	}
	return out
}
