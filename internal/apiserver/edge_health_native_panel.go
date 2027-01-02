package apiserver

// Check AC: what becomes of a request to cPanel's ports (`native-panel`; cfm-edge's NATIVE-PANEL.md). cfm-edge says it; CFM's Lua did until 2027-01-02.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/edgenative"
)

var edgeHealthPanelPortsOff = dnat.PanelPortsOff

// nativePanelWords is what a person calls each way to end, in the order the summary has them.
var nativePanelWords = []struct{ why, words string }{
	{"own", "cPanel's API, sign-on and transfers"},
	{"rest", "its other pages"},
	{"challenge", "sent to the challenge"},
	{"cleared", "with a solved one"},
	{"solved", "let in, for they had solved one and came back without a good cookie"},
	{"program", "programs at the front door"},
	{"waf", "refused by the WAF"},
	{"policy", "by a fingerprint's policy"},
	{"decision", "by this daemon's decision"},
	{"bad_login", "for a login that cannot be read"},
	{"daemon_away", "let in while this daemon was away"},
	{"no_secret", "let in without this daemon's secret"},
}

func nativePanelCounts(of map[string]int64) (n int64, text string) {
	var l []string
	known := map[string]bool{"exempt": true, "internal": true}
	for _, w := range nativePanelWords {
		known[w.why] = true
		if of[w.why] > 0 {
			l = append(l, fmt.Sprintf("%s %d", w.words, of[w.why]))
		}
	}
	var other []string
	for why, k := range of {
		n += k
		if !known[why] && k > 0 {
			other = append(other, fmt.Sprintf("%s %d", why, k))
		}
	}
	sort.Strings(other)
	return n, strings.Join(append(l, other...), ", ")
}

func nativePanelFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-panel"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about the panel ports: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	var p *edgenative.Panel
	if st.Native != nil && st.Native.Flow != nil {
		p = st.Native.Flow.Panel
	}
	if p == nil {
		return sev.add(check, "ok", "cPanel's ports do not go through cfm-edge here: no listener of its configuration has cfm_flow panel", map[string]any{"measured": false}, "")
	}
	off := edgeHealthPanelPortsOff()
	ev := map[string]any{"measured": true, "panel": p, "off": off}
	did, how := nativePanelCounts(p.Did)
	line := fmt.Sprintf("since its start cfm-edge decided on %d requests to cPanel's ports", did)
	if how != "" {
		line += " (" + how + ")"
	}
	day, hour := now.Unix()-86400, now.Unix()-3600
	switch {
	case p.Failed > 0 && p.FailedAt > hour:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed on %d requests to cPanel's ports: they went to cPanel without the WAF or the challenge; ", p.Failed)+line, ev,
			"\"cfm-edge failed on a request\" in the edge's error log")
	// (nothing of ours is in the way there, which is what it is for: for as long as something is wrong)
	case len(off) > 0:
		return sev.add(check, "warn", fmt.Sprintf("whoever comes to %s goes straight to cPanel, without the WAF, a ban or the challenge; ", strings.Join(off, ", "))+line, ev,
			"`off` in /etc/cfm-edge/cfm-panel.conf: take the line out and reload the edge once it is not needed any more")
	// (one now and then is the browser's own doing; an edge with an old secret is every one of them)
	case p.Row >= 5 && p.LetInAt > day:
		return sev.add(check, "warn", fmt.Sprintf("%d different browsers or more solved the challenge on cPanel's ports and came back without a good cookie, and since the first of them nobody had one: they were let in to its login; ", p.Row)+line, ev,
			"does the edge have this daemon's secret? /var/lib/cfm/lua/cfm_bridge_token.lua, and \"ngx_cfm: cfm_ask: ... not loaded\" in the edge's error log; \"came back without a good cookie\" there names each")
	case p.Lacked > 20 && p.LackedAt > now.Unix()-600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge left out a check for %d requests to cPanel's ports, for it does not have what it needs; ", p.Lacked)+line, ev,
			"cfm edge tables; /var/lib/cfm/edge-node.policy; the `waf-settings` check")
	case p.Unasked > 0 && p.UnaskedAt > hour:
		return sev.add(check, "warn", fmt.Sprintf("%d visitors of cPanel's front door went on without this daemon's word, for the edge had no connection left to ask: browsers met the challenge all the same; ", p.Unasked)+line, ev,
			"worker_connections, and who holds so many at cPanel's ports")
	}
	return sev.add(check, "ok", line, ev, "")
}
