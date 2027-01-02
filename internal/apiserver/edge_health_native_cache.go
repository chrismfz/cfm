package apiserver

// Check S: the Site Cache's rules (`native-cache`; cfm-edge NATIVE-CACHE.md): does cfm-edge
// have them and the daemon's policies? They are its alone: without them nothing is cached. And what follows for an answer by them
// (cfm-edge NATIVE-FLOW.md, step 6): does cfm-edge do the same as cfm_cache.lua, by host ($cfm_cache_answers in cfm-edge.conf)?

import (
	"context"
	"fmt"
	"time"

	webdet "cfm/internal/webdetector"
)

// edgeHealthCachePolicy reads the daemon's file (a seam for tests).
var edgeHealthCachePolicy = webdet.EdgeCachePolicyFile

// A few unanswered requests at a reload are no fault.
const noneAtStart = 1000

func nativeCacheFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-cache"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its Site Cache rules: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	s := st.CacheSeen
	if s == nil {
		return sev.add(check, "unknown", "the workers run a Lua from before cfm-edge had Site Cache rules", map[string]any{"measured": false}, "reload cfm-edge")
	}
	ev := map[string]any{"seen": s, "measured": true}
	if s.Page != nil {
		return sev.add(check, "warn", "the workers run a Lua from before this release: they get no policies from the daemon any more", ev, "reload cfm-edge")
	}
	if !s.Native || st.Native == nil || st.Native.Cache == nil {
		return sev.add(check, "warn", "this cfm-edge has no Site Cache rules: nothing is cached", ev, "upgrade cfm-edge")
	}
	n := st.Native.Cache
	ev["native"] = n
	switch {
	case n.State == "off":
		return sev.add(check, "warn", "the edge's config does not have cfm_cache_policy: nothing is cached", ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case n.State != "on":
		return sev.add(check, "warn", "cfm-edge's part of the Site Cache did not start (state "+n.State+"): nothing is cached", ev, "\"cfm_cache_policy\" in the edge's error log")
	case n.Loaded == nil:
		why := "no reason given"
		if n.Trouble != nil {
			why = *n.Trouble
		}
		return sev.add(check, "warn", "cfm-edge has no Site Cache policies loaded ("+why+"): nothing is cached", ev, "\"[site-cache]\" in the daemon's log")
	}
	seq, written, err := edgeHealthCachePolicy()
	if err != nil {
		return sev.add(check, "warn", "the daemon's file of Site Cache policies is not usable: "+err.Error()+"; cfm-edge goes on with the last one", ev, "\"[site-cache]\" in the daemon's log")
	}
	ev["file_seq"], ev["file_written"] = seq, written
	// (cfm-edge looks at the file every second)
	if seq != n.Loaded.Seq && now.Unix()-written > 10 {
		why := ""
		if n.Trouble != nil {
			why = ": " + *n.Trouble
		}
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge has the Site Cache policies %d and the daemon wrote %d: a purge or a policy did not reach it%s", n.Loaded.Seq, seq, why), ev, "\"cfm_cache_policy\" in the edge's error log")
	}
	// (a worker just started may be asked before it has read the file)
	if s.None > noneAtStart && now.Unix()-s.NoneAt < 3600 {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge said nothing of %d requests since the edge's start, some in the last hour: they were not cached", s.None), ev, "\"cfm_cache_policy\" in the edge's error log")
	}
	line := "cfm-edge decides, by the daemon's policies"
	a := st.Native.Answers
	if a == nil || a.State != "on" {
		return sev.add(check, "ok", line, ev, "")
	}
	ev["answers"] = a
	if a.Same+a.Differ > 0 {
		line += fmt.Sprintf("; of %d answers that cfm_cache.lua looked at it would have done the same with %d", a.Same+a.Differ, a.Same)
	}
	if a.Done() > 0 {
		line += fmt.Sprintf("; it did %d answers itself (%d from a copy, %d that could be stored, %d that could not, %d of sites on trial)", a.Done(), a.Copies, a.Storable, a.KeptOut, a.Trials)
	}
	lately := func(at int64) bool { return now.Unix()-at < 3600 }
	switch {
	case a.Failed > 0 && lately(a.FailedAt):
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed on %d answers of sites with the page cache on: their visitors had them, and none was stored; ", a.Failed)+line, ev, "\"cfm_cache_answers\" in the edge's error log")
	case a.Differ > 0 && lately(a.DifferAt):
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have done something else than cfm_cache.lua with %d answers of sites with the page cache on; ", a.Differ)+line, ev,
			"\"answer_differ\" in the edge's error log names what differs; turn no host on in /etc/cfm-edge/cfm-answers.conf")
	case a.None > noneAtStart && lately(a.NoneAt):
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge had no policies for %d answers of sites with the page cache on: they were not stored; ", a.None)+line, ev, "\"cfm_cache_policy\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
