package apiserver

// Check R: the edge tables (`native-tables`; cfm-edge NATIVE-TABLES.md).
// `cfm edge tables on` makes cfm-edge answer from the daemon's file of edge
// bans, client denies, lockdowns, clearances taken back, fingerprint policies and
// user-agent rules, next to the Lua, which decides; `native on` lets cfm-edge
// decide. cfm_tables.lua counts where the two differ. Off, the default, is no
// finding.

import (
	"context"
	"fmt"
	"time"

	"cfm/internal/edgenative"
	"cfm/internal/edgetables"
)

// edgeHealthTables reads the daemon's file (a seam for tests).
var edgeHealthTables = func() (*edgetables.Tables, error) { return edgetables.Load(edgetables.Path) }

const (
	// The daemon writes the file every minute, and more often when a list changes.
	tablesFileOld = 150 * time.Second
	// cfm-edge looks at it every second: a file this old it has.
	tablesBehind = 10 * time.Second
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
		return sev.add(check, "ok", "this cfm-edge does not answer from the edge tables: the Lua asks the daemon", map[string]any{"measured": false}, "")
	}
	n := st.Native.Tables
	ev := map[string]any{"native": n, "measured": n.State != "off"}
	switch {
	case n.State == "off":
		return sev.add(check, "ok", "off (cfm edge tables on): the Lua asks the daemon for each list", ev, "")
	case n.State != "on":
		return sev.add(check, "warn", "cfm-edge's part of the edge tables did not start (state "+n.State+"); the Lua decides", ev, "\"cfm_tables\" in the edge's error log")
	case n.Loaded == nil:
		why := "no reason given"
		if n.Trouble != nil {
			why = *n.Trouble
		}
		return sev.add(check, "warn", "cfm-edge has none of the edge tables loaded ("+why+"); the Lua decides", ev, "cfm edge tables")
	}
	file, err := edgeHealthTables()
	if err != nil {
		return sev.add(check, "warn", "the daemon's file of edge tables is not usable: "+err.Error(), ev, "cfm edge tables")
	}
	ev["file_written"] = file.Written
	if age := now.Sub(time.Unix(file.Written, 0)); age > tablesFileOld {
		return sev.add(check, "warn", fmt.Sprintf("the daemon last wrote the edge tables %s ago, and it does so every minute", age.Round(time.Second)), ev, "\"[edge-tables]\" in the daemon's log")
	}
	// (a file of this moment: the edge was asked before it, or has not looked yet)
	if late := time.Duration(file.Written-n.Loaded.Written) * time.Second; late > 0 && now.Sub(time.Unix(file.Written, 0)) > tablesBehind {
		why := ""
		if n.Trouble != nil {
			why = ": " + *n.Trouble
		}
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge's copy of the edge tables is %s older than the daemon's file%s", late, why), ev, "\"cfm_tables\" in the edge's error log")
	}
	s := st.TablesSeen
	if s == nil {
		return sev.add(check, "unknown", "cfm-edge has the edge tables, and the edge's Lua does not compare them (an older one)", ev, "reload cfm-edge")
	}
	ev["seen"] = s
	line, none := "", int64(0)
	for _, l := range []struct {
		name string
		c    edgenative.TablesCount
	}{{"edge bans", s.Ban}, {"denies", s.Deny}, {"lockdowns", s.Lockdown}, {"clearances taken back", s.Revoked}, {"fingerprints", s.FP}, {"user agents", s.UA}} {
		if line != "" {
			line += "; "
		}
		line += fmt.Sprintf("%s %d both, %d neither, %d differ", l.name, l.c.Yes, l.c.Neither, l.c.Differ)
		none += l.c.None
	}
	who := "shadow, the Lua decides"
	if s.By == "native" {
		who = "cfm-edge decides, the Lua is behind it"
	}
	if now.Unix()-s.DifferAt < 86400 {
		return sev.add(check, "warn", "in the last 24 h cfm-edge's answer from the edge tables was not the Lua's, for 15 s or more ("+who+"): "+line, ev, "\"kind=native_tables\" in the edge's error log")
	}
	if none > 0 {
		line += fmt.Sprintf("; %d times cfm-edge had no such list", none)
	}
	return sev.add(check, "ok", who+": "+line, ev, "")
}
