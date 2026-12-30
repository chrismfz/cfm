package apiserver

// Check T: the line the edge reports of each request (`native-log`; cfm-edge NATIVE-LOG.md): does cfm-edge
// make the one that the Lua sends? Nothing is lost while it does not: the Lua's is the one the daemon reads.

import (
	"context"
	"fmt"
	"time"
)

func nativeLogFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-log"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its log line: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	l := st.LogSeen
	if l == nil {
		return sev.add(check, "ok", "nothing compared: this cfm-edge or its Lua does not, or there were too few requests since its start", map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"measured": true, "lines": l}
	line := fmt.Sprintf("cfm-edge's line of a request, against the one the Lua sends: %d the same, %d not", l.Agree, l.Differ)
	if l.Differ > 0 && now.Unix()-l.DifferAt < 86400 {
		return sev.add(check, "warn", line+"; the last one in "+l.What, ev, "\"[log-cfm]\" in the edge's error log")
	}
	if l.Failed > 0 && now.Unix()-l.FailedAt < 86400 {
		return sev.add(check, "unknown", fmt.Sprintf("%s; %d could not be compared", line, l.Failed), ev, "\"[log-cfm]\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
