package apiserver

// Check U: what is excluded from the WAF (`native-waf-excludes`; cfm-edge NATIVE-WAF-EXCLUDES.md). Does the daemon have
// its own list, and does cfm-edge, which decides, have the daemon's file? Without one every rule runs on every site, and
// behind a change an exclude that was taken back goes on.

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
			return sev.add(check, "critical", "the daemon's list of WAF excludes is not known: "+err.Error()+". The edge goes on with what it has, and no new exclude is taken", ev,
				"repair the file (a copy of it, or [] for none), then restart the daemon")
		}
		return sev.add(check, "warn", "WAF excludes: "+err.Error()+". It is tried again every 10 seconds, and lost if the daemon ends before", ev, "free the disk")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot ask the edge about the WAF's excludes: "+err.Error(), ev, "")
	}
	// Until cfm-edge is reloaded after an upgrade, a Lua from before decides, by a list of its own.
	level, all, late := "critical", ": every WAF rule runs on every site, also where one is excluded", ": what was changed since then does not count"
	if s := st.ExcludesSeen; s == nil || s.By != "native" {
		const lua = " (the edge still runs an older Lua, which decides by a list of its own)"
		level, all, late = "warn", lua, lua
	}
	if st.Native == nil || st.Native.WAFExcludes == nil {
		ev["measured"] = false
		return sev.add(check, level, "this cfm-edge does not read the WAF's excludes"+all, ev, "upgrade cfm-edge")
	}
	n := st.Native.WAFExcludes
	ev["native"], ev["seen"] = n, st.ExcludesSeen
	why := ""
	if n.Trouble != nil {
		why = ": " + *n.Trouble
	}
	const edgeLog, daemonLog = "\"cfm_waf_excludes\" in the edge's error log", "\"[exclude]\" in the daemon's log"
	switch {
	case n.State == "off":
		return sev.add(check, level, "the edge's config does not have cfm_waf_excludes"+all, ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case n.State != "on":
		return sev.add(check, level, "cfm-edge's list of WAF excludes did not start (state "+n.State+")"+all, ev, edgeLog)
	case n.Loaded == nil:
		return sev.add(check, level, "cfm-edge has no list of WAF excludes"+why+all, ev, daemonLog)
	case n.Trouble != nil:
		return sev.add(check, level, "cfm-edge does not take the daemon's file of WAF excludes"+why+"; it goes on with the last one"+late, ev, edgeLog)
	}
	f, err := edgeHealthExcludesFile()
	if err != nil {
		return sev.add(check, level, "the daemon's file of WAF excludes is not usable: "+err.Error()+"; cfm-edge goes on with the last one"+late, ev, daemonLog)
	}
	ev["file"] = f
	age := now.Unix() - f.Written
	// a daemon that was away has a file as old as that, until its bridge serves
	young := now.Sub(edgeHealthDaemonStart) < 30*time.Second
	const old = int64(excludesFileOld / time.Second)
	seen := st.ExcludesSeen
	switch {
	case age < -60:
		return sev.add(check, "warn", "the daemon's file of WAF excludes has a time in the future: a clock went back", ev, "the daemon writes it anew within a minute; else restart it")
	case !young && age > old:
		return sev.add(check, level, fmt.Sprintf("the daemon has not written its WAF excludes for cfm-edge for %d minutes%s", age/60, late), ev, daemonLog)
	case f.Seq != n.Loaded.Seq && now.Unix()-f.Changed > excludesEdgeLate:
		return sev.add(check, level, fmt.Sprintf("cfm-edge has the WAF excludes %d and the daemon wrote %d: a change did not reach it%s", n.Loaded.Seq, f.Seq, late), ev, edgeLog)
	case !young && f.Written-n.Loaded.Written > old:
		return sev.add(check, level, fmt.Sprintf("cfm-edge has not read the daemon's WAF excludes for %d minutes%s", (f.Written-n.Loaded.Written)/60, late), ev, edgeLog)
	case f.Left > 0:
		return sev.add(check, "warn", fmt.Sprintf("%d WAF excludes do not count: too many or too large, or no entry that the daemon can write for cfm-edge", f.Left), ev, "\"do not go to cfm-edge\" in the daemon's log names them")
	case n.Loaded.LeftOut > 0:
		return sev.add(check, "warn", fmt.Sprintf("%d WAF excludes do not count: this cfm-edge cannot read them, a daemon newer than it", n.Loaded.LeftOut), ev, "upgrade cfm-edge")
	case seen != nil && seen.None+seen.Failed > excludesNoneStart && now.Unix()-seen.NoneAt < 3600 && seen.All+seen.Critical+seen.Rules+seen.Neither == 0:
		return sev.add(check, level, fmt.Sprintf("cfm-edge has the list and answered none of %d requests%s", seen.None+seen.Failed, all), ev, "\"kind=waf_excludes_unknown\" and "+edgeLog)
	case seen != nil && seen.None+seen.Failed > excludesNoneStart && now.Unix()-seen.NoneAt < 3600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge did not say what is excluded for %d requests, some in the last hour: every WAF rule ran for them", seen.None+seen.Failed), ev, "\"kind=waf_excludes_unknown\" and "+edgeLog)
	case n.Panics > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge fell over on %d questions about the WAF's excludes in the worker that was asked: every WAF rule ran for those requests", n.Panics), ev, edgeLog)
	}
	entries := n.Loaded.All + n.Loaded.Critical + n.Loaded.Rules + n.Loaded.Modes
	if level != "critical" {
		return sev.add(check, "ok", fmt.Sprintf("cfm-edge has the daemon's %d WAF excludes; the edge still runs an older Lua, which decides by a list of its own", entries), ev, "")
	}
	return sev.add(check, "ok", fmt.Sprintf("cfm-edge has the daemon's %d WAF excludes: %d requests with something excluded, %d with nothing",
		entries, seen.All+seen.Critical+seen.Rules, seen.Neither), ev, "")
}
