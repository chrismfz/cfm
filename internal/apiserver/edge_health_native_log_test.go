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

func TestNativeLogFinding(t *testing.T) {
	oAsk, oPorts, oLast, oStart := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthLastLine, edgeHealthDaemonStart
	t.Cleanup(func() {
		edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthLastLine, edgeHealthDaemonStart = oAsk, oPorts, oLast, oStart
	})
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	log := func(more string) string {
		return fmt.Sprintf(`{"native":{"log":{"state":"on","since":9,"sent":512,"sent_at":%d%s}}}`, now.Unix()-1, more)
	}
	lost := func(what string, ago int64) string {
		return log(fmt.Sprintf(`,"%s":3,"%s_at":%d`, what, what, now.Unix()-ago))
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		err                            error
		deaf                           bool // the daemon took its last line 5 minutes ago
		young                          bool // it started 5 s ago
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", err: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "older", stats: `{"native":{}}`, sev: "critical", text: "cannot send"},
		{name: "nothing reported", stats: `{}`, sev: "critical", text: "cannot send"},
		{name: "off", stats: `{"native":{"log":{"state":"off"}}}`, sev: "critical", text: "does not have cfm_log"},
		{name: "good", stats: log(""), sev: "ok", text: "512 lines sent since the edge's start, 0 lost"},
		{name: "away", stats: log(fmt.Sprintf(`,"away_at":%d`, now.Unix())), sev: "critical", text: "does not reach"},
		{name: "away, just started", stats: log(fmt.Sprintf(`,"away_at":%d`, now.Unix())), young: true, sev: "ok", text: "0 lost"},
		{name: "nothing yet, just started", stats: log(""), deaf: true, young: true, sev: "ok", text: "0 lost"},
		{name: "sent, and not taken", stats: log(""), deaf: true, sev: "critical", text: "the daemon takes none"},
		{name: "it was away", stats: log(fmt.Sprintf(`,"away_at":%d`, now.Unix()-30)), sev: "ok", text: "0 lost"},
		{name: "lost", stats: lost("dropped", 60), sev: "warn", text: "3 lost"},
		{name: "lost, days ago", stats: lost("dropped", 90000), sev: "ok", text: "3 lost"},
		{name: "not made", stats: lost("failed", 60), sev: "warn", text: "could not make"},
	} {
		edgeHealthDaemonStart = now.Add(-time.Hour)
		if x.young {
			edgeHealthDaemonStart = now.Add(-5 * time.Second)
		}
		edgeHealthLastLine = func() time.Time {
			if x.deaf {
				return now.Add(-5 * time.Minute)
			}
			return now.Add(-2 * time.Second)
		}
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.err
		}
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeLogFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
