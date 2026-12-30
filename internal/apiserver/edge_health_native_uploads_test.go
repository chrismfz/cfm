package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func TestNativeUploadsFinding(t *testing.T) {
	oAsk, oPorts, oUp, oStart := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthUploads, edgeHealthDaemonStart
	t.Cleanup(func() {
		edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthUploads, edgeHealthDaemonStart = oAsk, oPorts, oUp, oStart
	})
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	is := func(failed, failedAgo, unknown, unknownAgo int64) string {
		return fmt.Sprintf(`{"native":{"uploads":{"failed":%d,"failed_at":%d,"unknown":%d,"unknown_at":%d}}}`, failed, now.Unix()-failedAgo, unknown, now.Unix()-unknownAgo)
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		off, young                     bool
		age                            time.Duration
		noFile, askErr                 error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "off", off: true, sev: "ok", text: "is off"},
		{name: "no policy", noFile: errors.New("no such file"), sev: "warn", text: "no policy to go by: no such file"},
		{name: "no policy yet", noFile: errors.New("no such file"), young: true, stats: is(0, 0, 0, 0), sev: "ok", text: "0 uploads"},
		{name: "an old one", age: 4 * time.Minute, sev: "warn", text: "no upload is scanned at the edge: the daemon last wrote cfm-edge's policy 4m0s ago"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{}}`, sev: "unknown", text: "does not say"},
		{name: "good", stats: is(0, 0, 0, 0), age: time.Minute, sev: "ok", text: "0 uploads could not be handed over, and 0 forms"},
		{name: "not handed over", stats: is(3, 60, 1, 60), sev: "warn", text: "were not scanned: since the edge's start 3 uploads"},
		{name: "days ago", stats: is(3, 90000, 1, 90000), sev: "ok", text: "3 uploads"},
		{name: "the daemon was away", stats: is(3, 90000, 1, 60), sev: "warn", text: "may not have been scanned"},
	} {
		edgeHealthDaemonStart = now.Add(-time.Hour)
		if x.young {
			edgeHealthDaemonStart = now.Add(-5 * time.Second)
		}
		edgeHealthUploads = func() (bool, time.Time, error) { return !x.off, now.Add(-x.age), x.noFile }
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.askErr
		}
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeUploadsFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
