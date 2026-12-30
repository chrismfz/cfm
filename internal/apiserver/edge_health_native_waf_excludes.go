package apiserver

// Check U: what is excluded from the WAF (`native-waf-excludes`; cfm-edge NATIVE-WAF-EXCLUDES.md). Does the daemon have
// its own list, does cfm-edge have the daemon's file, and does it say the same as the edge's Lua, which decides (X1)?

import (
	"context"
	"fmt"
	"time"

	webdet "cfm/internal/webdetector"
)

// Seams for tests: why the daemon's list is not the one on disk, and its file for cfm-edge.
var (
	edgeHealthExcludesTrouble = webdet.WAFExcludesTrouble
	edgeHealthExcludesFile    = webdet.EdgeWAFExcludesFile
)

// The daemon writes the file every minute, and cfm-edge looks every second.
const (
	excludesFileOld   = 3 * time.Minute
	excludesEdgeLate  = 10
	excludesNoneStart = 100 // a few unanswered requests at a reload are no fault
)

func nativeWAFExcludesFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-waf-excludes"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"measured": true}
	if unread, err := edgeHealthExcludesTrouble(); err != nil {
		ev["error"] = err.Error()
		if unread {
			return sev.add(check, "critical", "the daemon's list of WAF excludes is not known: "+err.Error()+". None may be in force, and no new one is taken", ev,
				"repair the file (a copy of it, or [] for none), then restart the daemon")
		}
		return sev.add(check, "warn", "WAF excludes: "+err.Error()+". A restart of the daemon undoes it", ev, "free the disk, then add or remove any exclude: the whole list is saved")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot ask the edge about the WAF's excludes: "+err.Error(), ev, "")
	}
	if st.Native == nil || st.Native.WAFExcludes == nil {
		ev["measured"] = false
		return sev.add(check, "ok", "this cfm-edge does not read the WAF's excludes itself: the edge's Lua does", ev, "")
	}
	n := st.Native.WAFExcludes
	ev["native"], ev["seen"] = n, st.ExcludesSeen
	why := ""
	if n.Trouble != nil {
		why = ": " + *n.Trouble
	}
	const lua = " (the edge's Lua decides, by a list of its own)"
	switch {
	case n.State == "off":
		return sev.add(check, "warn", "the edge's config does not have cfm_waf_excludes"+lua, ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case n.State != "on":
		return sev.add(check, "warn", "cfm-edge's list of WAF excludes did not start (state "+n.State+")"+lua, ev, "\"cfm_waf_excludes\" in the edge's error log")
	case n.Loaded == nil:
		return sev.add(check, "warn", "cfm-edge has no list of WAF excludes loaded"+why+lua, ev, "\"[exclude]\" in the daemon's log")
	case n.Panics > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge fell over on %d questions about the WAF's excludes in the worker that was asked%s", n.Panics, lua), ev, "\"cfm_waf_excludes\" in the edge's error log")
	}
	seq, written, err := edgeHealthExcludesFile()
	if err != nil {
		return sev.add(check, "warn", "the daemon's file of WAF excludes is not usable: "+err.Error()+"; cfm-edge goes on with the last one"+lua, ev, "\"[exclude]\" in the daemon's log")
	}
	ev["file_seq"], ev["file_written"] = seq, written
	if age := now.Unix() - written; age > int64(excludesFileOld/time.Second) {
		return sev.add(check, "warn", fmt.Sprintf("the daemon has not written its WAF excludes for cfm-edge for %d minutes%s", age/60, lua), ev, "\"[exclude]\" in the daemon's log")
	} else if seq != n.Loaded.Seq && age > excludesEdgeLate {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge has the WAF excludes %d and the daemon wrote %d: a change did not reach it%s%s", n.Loaded.Seq, seq, why, lua), ev, "\"cfm_waf_excludes\" in the edge's error log")
	}
	if n.Loaded.LeftOut > 0 {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge cannot read %d of the WAF's excludes: a daemon newer than it%s", n.Loaded.LeftOut, lua), ev, "upgrade cfm-edge")
	}
	s := st.ExcludesSeen
	switch {
	case s == nil:
		return sev.add(check, "ok", "cfm-edge has the daemon's WAF excludes; the edge's Lua is from before the comparison", ev, "")
	case s.Differ > 0 && now.Unix()-s.DifferAt < 86400:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge and the edge's Lua differed on %d requests about what is excluded from the WAF%s", s.Differ, lua), ev, "\"kind=waf_excludes_differ\" in the edge's error log")
	case s.None > excludesNoneStart && now.Unix()-s.NoneAt < 3600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge said nothing of %d requests about the WAF's excludes, some in the last hour%s", s.None, lua), ev, "\"cfm_waf_excludes\" in the edge's error log")
	}
	return sev.add(check, "ok", fmt.Sprintf("cfm-edge has the daemon's %d WAF excludes and says the same as the edge's Lua: %d requests with something excluded, %d with nothing",
		n.Loaded.All+n.Loaded.Critical+n.Loaded.Rules, s.All+s.Critical+s.Rules, s.Neither), ev, "")
}
