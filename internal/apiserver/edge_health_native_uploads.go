package apiserver

// Check V: the uploads that cfm-edge hands the daemon for their ClamAV scan (`native-uploads`; docs/clamav.md). Nothing is
// behind it: what it cannot hand over is not scanned.

import (
	"context"
	"fmt"
	"os"
	"time"

	webdet "cfm/internal/webdetector"
)

// edgeHealthUploads: whether uploads are to be scanned at all, and when the daemon last wrote cfm-edge's policy (a seam for tests).
var edgeHealthUploads = func() (bool, time.Time, error) {
	if !webdet.ClamUploadScanOn() {
		return false, time.Time{}, nil
	}
	fi, err := os.Stat(webdet.EdgeUploadsPolicyPath())
	if err != nil {
		return true, time.Time{}, err
	}
	return true, fi.ModTime(), nil
}

// The daemon writes the policy every minute, and cfm-edge hands over nothing by one older than 3.
const uploadsPolicyOld = 3 * time.Minute

func nativeUploadsFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const (
		check = "native-uploads"
		none  = "no upload is scanned at the edge"
	)
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	on, wrote, err := edgeHealthUploads()
	if !on {
		return sev.add(check, "ok", "the scan of uploads is off (CLAMD_ENABLED, CLAMD_NGINX_HOOK_ENABLED)", map[string]any{"measured": false}, "")
	}
	const see = "\"[edge-uploads]\" in the daemon's log; is the disk full?"
	switch {
	case now.Sub(edgeHealthDaemonStart) < 30*time.Second: // the policy is on its way
	case err != nil:
		return sev.add(check, "warn", none+": cfm-edge has no policy to go by: "+err.Error(), map[string]any{"error": err.Error()}, see)
	case now.Sub(wrote) > uploadsPolicyOld:
		return sev.add(check, "warn", fmt.Sprintf("%s: the daemon last wrote cfm-edge's policy %s ago", none, now.Sub(wrote).Round(time.Second)), map[string]any{"policy_written": wrote.Unix()}, see)
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its uploads: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	if st.Native == nil || st.Native.Uploads == nil {
		return sev.add(check, "unknown", "this cfm-edge does not say what became of the uploads", map[string]any{"measured": false}, "upgrade cfm-edge, or reload it")
	}
	u := st.Native.Uploads
	ev := map[string]any{"measured": true, "not_handed_over": u}
	line := fmt.Sprintf("since the edge's start %d uploads could not be handed over, and %d forms came while it had no policy", u.Failed, u.Unknown)
	day := func(at int64) bool { return at > 0 && now.Unix()-at < 86400 }
	switch {
	case u.Failed > 0 && day(u.FailedAt):
		return sev.add(check, "warn", "uploads of the last day were not scanned: "+line, ev, "\"could not be handed over\" in the edge's error log says why (too much waits for the scanner, a full disk)")
	case u.Unknown > 0 && day(u.UnknownAt):
		return sev.add(check, "warn", "uploads of the last day may not have been scanned: "+line, ev, "was the daemon stopped for over 3 minutes? "+see)
	}
	return sev.add(check, "ok", line, ev, "")
}
