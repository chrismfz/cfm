package apiserver

// Check S: the Site Cache's rules (`native-cache`; cfm-edge NATIVE-CACHE.md): does cfm-edge
// have the daemon's policies, and does it say what the Lua says? With SITE_CACHE_NATIVE = 1 it
// decides, and the Lua only where it says nothing.

import (
	"context"
	"fmt"
	"time"

	webdet "cfm/internal/webdetector"
)

// edgeHealthCachePolicy reads the daemon's file (a seam for tests).
var edgeHealthCachePolicy = webdet.EdgeCachePolicyFile

// The Lua asks for the policies once a minute, and compares only while it has fresh ones
// (cfm_cache.lua feed_fresh): another policy this long after the daemon's last change is no
// matter of timing.
const cachePolicyLasts = 10 * 60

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
	by := "the Lua decides"
	if s.Decides {
		by = "cfm-edge decides"
	}
	if !s.Native || st.Native == nil || st.Native.Cache == nil {
		if s.Decides {
			return sev.add(check, "warn", "SITE_CACHE_NATIVE = 1, but this cfm-edge has no Site Cache rules: the Lua decides", ev, "upgrade cfm-edge")
		}
		return sev.add(check, "ok", "this cfm-edge has no Site Cache rules: the Lua decides", ev, "")
	}
	n := st.Native.Cache
	ev["native"] = n
	switch {
	case n.State == "off":
		return sev.add(check, "warn", "the edge's config does not have cfm_cache_policy: the Lua decides about the Site Cache", ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case n.State != "on":
		return sev.add(check, "warn", "cfm-edge's part of the Site Cache did not start (state "+n.State+"): the Lua decides", ev, "\"cfm_cache_policy\" in the edge's error log")
	case n.Loaded == nil:
		why := "no reason given"
		if n.Trouble != nil {
			why = *n.Trouble
		}
		return sev.add(check, "warn", "cfm-edge has no Site Cache policies loaded ("+why+"): the Lua decides", ev, "\"[site-cache]\" in the daemon's log")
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
	line := fmt.Sprintf("%s; compared since the edge's start: pages %d the same, %d not; static files %d, %d; answers %d, %d",
		by, s.Page.Same, s.Page.Differ, s.Asset.Same, s.Asset.Differ, s.Answer.Same, s.Answer.Differ)
	switch {
	case now.Unix()-s.DifferAt < 24*3600:
		return sev.add(check, "warn", "cfm-edge's Site Cache rules said something else than the Lua's in the last 24 h; "+line, ev, "\"native differs\" in the edge's error log says what; keep SITE_CACHE_NATIVE = 0")
	case now.Unix()-s.PolicyAt < 3600 && s.PolicyAt-written > cachePolicyLasts:
		return sev.add(check, "warn", "cfm-edge and the Lua have other policies for a site, long after the last change; "+line, ev, "compare `cfm webtop site-cache list` with /var/lib/cfm/site-cache.policy")
	case now.Unix()-s.NoneAt < 3600:
		return sev.add(check, "warn", "in the last hour cfm-edge said nothing of a request, and the Lua decided; "+line, ev, "\"cfm_cache_policy\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
