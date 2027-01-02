package apiserver

// Check AC: a request to cPanel's ports (`native-panel`; cfm-edge's NATIVE-PANEL.md, P2): cfm_panel.lua decides with cfm-edge's answer
// compared, or cfm-edge does, by listener ($cfm_panel_mode in cfm-panel-listeners.conf).

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"cfm/internal/edgenative"
)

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
		return sev.add(check, "ok", "cPanel's ports do not go through cfm-edge here, or cfm_panel.lua decides there and nothing is compared: this cfm-edge or its config does not have cfm_flow panel",
			map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"measured": true, "panel": p}
	same, how := nativePanelCounts(p.Same)
	did, itself := nativePanelCounts(p.Did)
	line := fmt.Sprintf("since the edge's start cfm-edge would have done the same as cfm_panel.lua with %d requests to cPanel's ports", same)
	if how != "" {
		line += " (" + how + ")"
	}
	line += fmt.Sprintf(", and something else with %d", p.Differ+p.Short)
	if did > 0 {
		line += fmt.Sprintf("; it did %d itself (%s)", did, itself)
	}
	day, hour := now.Unix()-86400, now.Unix()-3600
	switch {
	case p.Failed > 0 && p.FailedAt > hour:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed on %d requests to cPanel's ports: where it decides they went to cPanel without the WAF or the challenge, where it is compared nobody was sent anywhere by it; ", p.Failed)+line, ev,
			"\"cfm-edge failed on a request\" in the edge's error log; take the port out of /etc/cfm-edge/cfm-panel.conf and reload the edge: cfm_panel.lua decides again")
	// they are few a day, and one is one too many
	case p.Differ+p.Short > 0 && max(p.DifferAt, p.ShortAt) > day:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have done something else than cfm_panel.lua with %d requests to cPanel's ports; ", p.Differ+p.Short)+line, ev,
			"\"native_differ\" in the edge's error log names what differs; turn no port on in /etc/cfm-edge/cfm-panel.conf. Nobody is sent anywhere by it")
	// (a browser that keeps no cookie is one now and then; an edge with an old secret is all of them)
	case p.LetIn > 20 && p.LetInAt > hour && p.LetIn*3 > p.Same["challenge"]+p.Did["challenge"]:
		return sev.add(check, "warn", fmt.Sprintf("%d visits to cPanel's ports solved the challenge and came back without a good cookie, which is too many for browsers that keep none; they were let in; ", p.LetIn)+line, ev,
			"does the edge have this daemon's secret? /var/lib/cfm/lua/cfm_bridge_token.lua, and \"ngx_cfm: cfm_ask: ... not loaded\" in the edge's error log; \"came back without a good cookie\" there names each")
	// a worker's first requests and the seconds after a change of settings are always among them
	case p.Skipped > 50 && p.SkippedAt > now.Unix()-600 && p.Skipped > same-p.Same["own"]:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge could not compare %d requests to cPanel's ports, more than it did compare: it does not know what this node sets for its WAF; ", p.Skipped)+line, ev,
			"\"kind=waf_request_native\" and \"cfm_waf_config\" in the edge's error log; turn no port on in /etc/cfm-edge/cfm-panel.conf: it would have no WAF")
	case p.Lacked > 20 && p.LackedAt > now.Unix()-600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge left out a check for %d requests to cPanel's ports, for it does not have what it needs; ", p.Lacked)+line, ev,
			"cfm edge tables; /var/lib/cfm/edge-node.policy; \"kind=waf_request_native\" in the edge's error log: a worker that had no request of a site yet does not know the WAF's settings")
	case p.Unasked > 0 && p.UnaskedAt > hour:
		return sev.add(check, "warn", fmt.Sprintf("%d visitors of cPanel's front door went on without this daemon's word, for the edge had no connection left to ask: browsers met the challenge all the same; ", p.Unasked)+line, ev,
			"worker_connections, and who holds so many at cPanel's ports")
	}
	return sev.add(check, "ok", line, ev, "")
}
