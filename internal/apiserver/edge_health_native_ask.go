package apiserver

// Check X: how the edge asks this daemon for its decisions (`native-ask`; cfm-edge's NATIVE-FLOW.md, step 3): cfm-edge itself, or
// cfm_decision.lua with cfm-edge compared, by host ($cfm_ask_mode in cfm-edge.conf).

import (
	"context"
	"fmt"
	"time"
)

func nativeAskFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-ask"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge how it asks the daemon: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	if st.Native == nil || st.Native.Ask == nil || st.Native.Ask.State != "on" {
		return sev.add(check, "ok", "the edge's Lua asks the daemon: this cfm-edge or its config does not have cfm_ask", map[string]any{"measured": false}, "")
	}
	a := st.Native.Ask
	ev := map[string]any{"measured": true, "ask": a}
	unanswered := a.Timeout + a.Connect + a.Broken + a.HTTP
	line := fmt.Sprintf("since the edge's start cfm-edge asked the daemon %d times itself (%d not answered) and had %d answers kept; it was compared with cfm_decision.lua %d times and would have asked the same; it told the daemon %d things (%d not taken)",
		a.Asked, unanswered, a.Copies, a.Same, a.Told+a.Untold, a.Untold)
	switch {
	case a.Differ > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have asked the daemon something else than cfm_decision.lua did %d times; ", a.Differ)+line, ev, "\"ask_differ\" in the edge's error log names the parameters; turn no host on in /etc/cfm-edge/cfm-ask.conf")
	case a.Failed > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed %d times at asking the daemon; ", a.Failed)+line, ev, "\"cfm_ask failed\" in the edge's error log")
	case !a.Token && now.Sub(edgeHealthDaemonStart) > 30*time.Second:
		return sev.add(check, "warn", "cfm-edge has no token to ask the daemon with; "+line, ev, "\"cfm_ask: … not loaded\" in the edge's error log; /var/lib/cfm/lua/cfm_bridge_token.lua")
	case a.Untold >= 20 && a.Untold*10 > a.Told+a.Untold:
		return sev.add(check, "warn", fmt.Sprintf("the daemon did not take %d of the %d things that cfm-edge told it (WAF hits among them: its log, its history and the bans miss them); ", a.Untold, a.Told+a.Untold)+line, ev, "\"the daemon was not told\" in the edge's error log says why")
	case a.Open:
		return sev.add(check, "warn", "cfm-edge leaves the daemon alone just now, for it did not answer 3 times in a row: its part of the checks is left out; "+line, ev, "\"decision breaker\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
