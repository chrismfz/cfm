package apiserver

// Check Y: the sites that offer HTTP/3 (`native-http3`): does cfm-edge, which adds the Alt-Svc header for them, have the
// daemon's list? Never critical: without the header a visitor is on HTTP/2.

import (
	"context"
	"fmt"
	"time"

	webdet "cfm/internal/webdetector"
)

// edgeHealthHTTP3File is a seam for tests.
var edgeHealthHTTP3File = webdet.EdgeHTTP3Policy

func nativeHTTP3Finding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-http3"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about HTTP/3: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	if st.Native == nil || st.Native.HTTP3 == nil {
		return sev.add(check, "warn", "this cfm-edge does not read the sites that offer HTTP/3: none of them does", map[string]any{"measured": false}, "upgrade cfm-edge")
	}
	n := st.Native.HTTP3
	ev := map[string]any{"measured": true, "native": n}
	why := ""
	if n.Trouble != nil {
		why = ": " + *n.Trouble
	}
	const edgeLog, daemonLog = "\"cfm_http3\" in the edge's error log", "\"[http3]\" in the daemon's log"
	switch {
	case n.State == "off" || !n.AltSvc:
		return sev.add(check, "warn", "the edge's config does not have cfm_http3 and cfm_alt_svc: no site offers HTTP/3", ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case n.State != "on":
		return sev.add(check, "warn", "cfm-edge's list of sites with HTTP/3 did not start (state "+n.State+"): no site offers it", ev, edgeLog)
	case n.Loaded == nil:
		return sev.add(check, "warn", "cfm-edge has no list of sites with HTTP/3"+why+": no site offers it", ev, daemonLog)
	}
	f, err := edgeHealthHTTP3File()
	ev["file"] = f
	switch {
	case f.Trouble != "":
		return sev.add(check, "warn", "the daemon's own list of sites with HTTP/3 cannot be read: "+f.Trouble+". cfm-edge goes on with the last one, and none is added or taken off", ev,
			"repair /var/lib/cfm/webdetector_http3_overrides.json (a copy of it, or [] for none), then restart the daemon")
	// (with the spare in use the trouble is that of the first file, and the list is good)
	case n.Trouble != nil && (err != nil || f.Seq != n.Loaded.Seq):
		return sev.add(check, "warn", "cfm-edge does not take the daemon's list of sites with HTTP/3"+why+"; it goes on with the last one", ev, edgeLog)
	case err != nil:
		return sev.add(check, "warn", "the daemon's list of sites with HTTP/3 is not usable: "+err.Error()+"; cfm-edge goes on with the last one", ev, daemonLog)
	case f.Seq != n.Loaded.Seq && now.Unix()-f.Written > 10:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge has the sites with HTTP/3 %d and the daemon wrote %d: a change did not reach it", n.Loaded.Seq, f.Seq), ev, edgeLog)
	case n.Loaded.LeftOut > 0:
		return sev.add(check, "warn", fmt.Sprintf("%d sites do not offer HTTP/3 though they are on the list: this cfm-edge cannot read them", n.Loaded.LeftOut), ev, "cfm webtop http3 list")
	}
	return sev.add(check, "ok", fmt.Sprintf("%d sites offer HTTP/3", n.Loaded.Hosts+n.Loaded.Wild), ev, "")
}
