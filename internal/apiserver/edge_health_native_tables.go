package apiserver

// Check R: the edge tables (`native-tables`; cfm-edge NATIVE-TABLES.md): does
// the edge have the daemon's edge bans, client denies, lockdowns, clearances taken
// back, fingerprint policies, user-agent rules, clients left alone and throttles? cfm-edge answers them from the
// daemon's file and nothing is behind it: without it a banned client behind a
// CDN passes.

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"cfm/internal/edgenative"
	"cfm/internal/edgetables"
)

// edgeHealthTables reads the daemon's file (a seam for tests).
var edgeHealthTables = func() (*edgetables.Tables, bool, error) {
	return edgetables.Newest(edgetables.Path, edgetables.SparePath)
}

const (
	// The daemon writes the file every minute, and more often when a list changes.
	tablesFileOld = 150 * time.Second
	// cfm-edge looks at it every second: a file this old it has.
	tablesBehind = 10 * time.Second
	tablesLost   = "no edge ban, client deny, lockdown, fingerprint policy or user-agent rule acts at the edge"
)

func nativeTablesFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-tables"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its tables: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	if st.Native == nil || st.Native.Tables == nil {
		return sev.add(check, "crit", "this cfm-edge cannot read the edge tables: "+tablesLost, map[string]any{"measured": false}, "upgrade cfm-edge")
	}
	n := st.Native.Tables
	ev := map[string]any{"native": n, "measured": true}
	switch {
	case n.State == "off":
		return sev.add(check, "crit", "the edge's config does not have cfm_tables: "+tablesLost, ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case n.State != "on":
		return sev.add(check, "crit", "cfm-edge's part of the edge tables did not start (state "+n.State+"): "+tablesLost, ev, "\"cfm_tables\" in the edge's error log")
	case n.Loaded == nil:
		why := "no reason given"
		if n.Trouble != nil {
			why = *n.Trouble
		}
		return sev.add(check, "crit", "cfm-edge has none of the edge tables loaded ("+why+"): "+tablesLost, ev, "cfm edge tables")
	}
	s := st.TablesSeen
	if s == nil || s.Native == nil {
		return sev.add(check, "unknown", "the workers run a Lua from before 2026-12-29, which has the lists its own way", ev, "reload cfm-edge")
	}
	ev["seen"] = s
	if !*s.Native {
		return sev.add(check, "crit", "this cfm-edge does not answer for all of the edge tables: "+tablesLost, ev, "upgrade cfm-edge")
	}
	file, spare, err := edgeHealthTables()
	if err != nil {
		return sev.add(check, "warn", "the daemon's file of edge tables is not usable: "+err.Error()+"; the edge goes on with the last one", ev, "cfm edge tables")
	}
	ev["file_written"] = file.Written
	if age := now.Sub(time.Unix(file.Written, 0)); age > tablesFileOld {
		return sev.add(check, "warn", fmt.Sprintf("the daemon last wrote the edge tables %s ago, and it does so every minute: an unban or a new ban does not reach the edge", age.Round(time.Second)), ev, "\"[edge-tables]\" in the daemon's log")
	}
	// (a file of this moment: the edge was asked before it, or has not looked yet)
	if late := time.Duration(file.Written-n.Loaded.Written) * time.Second; late > 0 && now.Sub(time.Unix(file.Written, 0)) > tablesBehind {
		why := ""
		if n.Trouble != nil {
			why = ": " + *n.Trouble
		}
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge's copy of the edge tables is %s older than the daemon's file%s", late, why), ev, "\"cfm_tables\" in the edge's error log")
	}
	// A list that is off, or that no cfm-web has given yet, is no list on purpose.
	on := func(h *edgetables.Head) bool { return h != nil && h.Mode != edgetables.Off }
	var denies, policies *edgetables.Head
	if file.Denies != nil {
		denies = &file.Denies.Head
	}
	if file.Policies != nil {
		policies = &file.Policies.Head
	}
	var parts, none []string
	for _, l := range []struct {
		name string
		c    edgenative.TablesCount
		due  bool
	}{{"edge bans", s.Ban, true}, {"denies", s.Deny, on(denies)}, {"lockdowns", s.Lockdown, true}, {"clearances taken back", s.Revoked, true}, {"fingerprints", s.FP, on(policies)}, {"user agents", s.UA, true}} {
		parts = append(parts, fmt.Sprintf("%s %d", l.name, l.c.Yes))
		if l.due && l.c.None > 0 && now.Unix()-cmp.Or(l.c.NoneAt, s.NoneAt) < 3600 {
			none = append(none, l.name)
		}
	}
	if a := st.AddrSeen; a != nil {
		ev["addresses"] = a
	}
	line := "requests an entry applied to since the edge's start: " + strings.Join(parts, ", ")
	if s.Throttle.Yes > 0 {
		line += fmt.Sprintf(", throttled %d", s.Throttle.Yes)
	}
	a := st.AddrSeen
	if a != nil && a.Agree+a.Differ+a.Once > 0 {
		line += fmt.Sprintf("; clients left alone and counters' keys, against the Lua's: %d the same, %d not, %d not for a moment", a.Agree, a.Differ, a.Once)
	}
	if denies == nil || policies == nil {
		line += "; no client or fingerprint policies yet: the daemon has had no list from cfm-web"
	}
	if spare {
		return sev.add(check, "warn", "the daemon cannot write "+edgetables.Path+" and uses "+edgetables.SparePath+", which the edge reads; "+line, ev, "\"[edge-tables]\" in the daemon's log; is the disk full?")
	}
	if len(none) > 0 {
		return sev.add(check, "warn", "in the last hour cfm-edge was asked about a list it did not have ("+strings.Join(none, ", ")+"): nothing of it acted; "+line, ev, "cfm edge tables")
	}
	if a != nil && a.Differ > 0 && now.Unix()-a.DifferAt < 86400 {
		return sev.add(check, "warn", "cfm-edge and the Lua, which decides, do not agree on an address; "+line, ev, "\"[cfm_selfip]\" in the edge's error log")
	}
	if s.Addr && now.Unix()-s.Throttle.NoneAt < 3600 {
		return sev.add(check, "warn", "in the last hour cfm-edge did not count a request of a rule that throttles (the Lua did); "+line, ev, "is `cfm_throttle on;` in /etc/cfm-edge/nginx.conf? If not: /usr/share/cfm/scripts/package-proxy-config-deploy.sh, then reload cfm-edge")
	}
	if s.Addr && (file.Alone == nil || file.Proxies == nil) {
		return sev.add(check, "warn", "the daemon's file does not have the clients left alone or the trusted proxies: the Lua decides, and there is nothing to compare; "+line, ev, "cfm edge tables; can the daemon read trusted_proxies.conf?")
	}
	return sev.add(check, "ok", line, ev, "")
}
