// Package wpsweep is the nightly WordPress sweep (docs/wp-sweep.md): once a
// night, one light read of every hosting account and every database of the
// node, for what a hacked WordPress keeps after its cleanup (a trigger that
// makes an administrator, an administrator nobody made) and, from the same
// pass, which plugin in which version every site holds.
//
// It reports. Nothing is removed, changed or blocked, no customer code runs,
// and a part that could not be read keeps its last known content: unknown
// is never clean. The reading itself is internal/acctforensics.
package wpsweep

import "time"

// detection_history event types (at most 32 characters: cfm-web ingests
// them).
const (
	// EventBackdoor: code in a database that writes to WordPress's users, or
	// a file with an implant's name.
	EventBackdoor = "wp_backdoor"
	// EventAdmin: an administrator that looks planted.
	EventAdmin = "wp_admin_suspect"
)

// AlertKind / AlertSection name the sweep to the notifier (notify.conf
// overrides, docs/alerts.md).
const (
	AlertKind    = "WP/SWEEP"
	AlertSection = "wpsweep"
)

const (
	sevCritical = "critical"
	sevWarning  = "warning"
)

func sevRank(s string) int {
	switch s {
	case sevCritical:
		return 2
	case sevWarning:
		return 1
	}
	return 0
}

// Plugin is one plugin on a site's disk.
type Plugin struct {
	Slug string `json:"slug"`
	// Version is "" when the plugin has no header that could be read.
	Version string `json:"version,omitempty"`
	// Active is null when the site's database was not read.
	Active *bool `json:"active"`
}

// Admin is one administrator. The e-mail address itself is not kept.
type Admin struct {
	ID         int64    `json:"id"`
	Login      string   `json:"login"`
	Registered string   `json:"registered,omitempty"`
	Flags      []string `json:"flags,omitempty"`
}

// Install is one WordPress site.
type Install struct {
	Account   string `json:"account"`
	Path      string `json:"path"`
	SiteURL   string `json:"siteurl,omitempty"`
	WPVersion string `json:"wp_version,omitempty"`
	DB        string `json:"db,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	// SeenAt is the last sweep that found it.
	SeenAt time.Time `json:"seen_at"`
	// AdminsAt / PluginsAt: when each list was last read whole (zero:
	// never; an empty list then means unknown).
	AdminsAt  time.Time `json:"admins_at"`
	Admins    []Admin   `json:"admins"`
	PluginsAt time.Time `json:"plugins_at"`
	Plugins   []Plugin  `json:"plugins"`
	// DBError says why the last sweep did not read its database.
	DBError string `json:"db_error,omitempty"`
}

// Finding is one thing to look at. It stays open until a sweep that read its
// place no longer finds it.
type Finding struct {
	Key       string    `json:"key"`
	Type      string    `json:"type"` // EventBackdoor | EventAdmin
	Severity  string    `json:"severity"`
	Account   string    `json:"account,omitempty"`
	Path      string    `json:"path,omitempty"` // the install; "" for a database's own code
	Text      string    `json:"text"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// Baseline: it was there at the node's first sweep.
	Baseline bool `json:"baseline,omitempty"`
	// Alerted / Written: handed to the notifier / to detection_history.
	Alerted bool `json:"alerted,omitempty"`
	Written bool `json:"written,omitempty"`
	// part is which read shows it (carried when that read failed).
	Part string `json:"part"`
}

// State is what the sweep keeps on disk.
type State struct {
	Version    int       `json:"version"`
	BaselineAt time.Time `json:"baseline_at"`
	// StartedAt / FinishedAt are the last completed sweep's.
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Accounts   int       `json:"accounts"`
	// Partial: accounts not read to their end, and why.
	Partial map[string]string `json:"partial,omitempty"`
	// CodeError: the databases' triggers, events and routines were not all
	// read.
	CodeError string    `json:"code_error,omitempty"`
	Installs  []Install `json:"installs"`
	Findings  []Finding `json:"findings"`
	// Night and Tries bound the scheduled attempts of one night across
	// restarts.
	Night string `json:"night,omitempty"`
	Tries int    `json:"tries,omitempty"`
}
