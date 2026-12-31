package apiserver

// Check T: the line of each request that cfm-edge sends the daemon (`native-log`; cfm-edge NATIVE-LOG.md). The web
// detector lives on it: without it no flood, scan or login attack in the traffic is seen.

import (
	"context"
	"fmt"
	"time"

	webdet "cfm/internal/webdetector"
)

// Seams for tests: when the daemon took its last line or began to listen for one (webdet.LastIngest), and when it started.
var (
	edgeHealthLastLine    = webdet.LastIngest
	edgeHealthDaemonStart = time.Now()
)

func nativeLogFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const (
		check = "native-log"
		blind = "the web detector does not see the traffic"
	)
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its log line: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	if st.Native == nil || st.Native.Log == nil {
		return sev.add(check, "critical", "this cfm-edge cannot send the daemon a line of each request: "+blind, map[string]any{"measured": false}, "upgrade cfm-edge")
	}
	l := st.Native.Log
	ev := map[string]any{"measured": true, "lines": l}
	if l.State != "on" {
		return sev.add(check, "critical", "the edge's config does not have cfm_log: "+blind, ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	}
	day := func(at int64) bool { return at > 0 && now.Unix()-at < 86400 }
	last := edgeHealthLastLine()
	// a daemon that has just started: the edge is on its way to it
	young := now.Sub(edgeHealthDaemonStart) < 30*time.Second
	line := fmt.Sprintf("%d lines sent since the edge's start, %d lost", l.Sent, l.Dropped+l.Failed)
	switch {
	// (this question is a request too, and its line goes in 0.1 s: the one before it went)
	case !young && l.AwayAt > l.SentAt && now.Unix()-l.AwayAt < 60:
		return sev.add(check, "critical", "cfm-edge does not reach the daemon's socket: "+blind+"; "+line, ev, "\"cfm_log\" in the edge's error log; ls -l /run/cfm/ingest.sock")
	case !young && l.SentAt-last.Unix() > 60:
		return sev.add(check, "critical", "cfm-edge sends its lines and the daemon takes none: "+blind+"; "+line, ev, "cfm webtop source; \"[webdetector]\" in the daemon's log")
	case l.Failed > 0 && day(l.FailedAt):
		return sev.add(check, "warn", "cfm-edge could not make the line of some requests; "+line, ev, "\"cfm_log: a panic\" in the edge's error log")
	case l.Dropped > 0 && day(l.DroppedAt):
		return sev.add(check, "warn", "lines were lost in the last day: the daemon was away for long, or took none; "+line, ev, "\"cfm_log\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
