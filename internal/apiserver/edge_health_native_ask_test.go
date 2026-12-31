package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func TestNativeAskFinding(t *testing.T) {
	oAsk, oPorts, oStart := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthDaemonStart
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthDaemonStart = oAsk, oPorts, oStart })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	is := func(more string) string {
		return `{"native":{"ask":{"state":"on","asked":9,"copies":5,"timeout":1,"connect":1,"same":7` + more + `}}}`
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		young                          bool
		askErr                         error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{}}`, sev: "ok", text: "does not have cfm_ask"},
		{name: "off", stats: `{"native":{"ask":{"state":"off"}}}`, sev: "ok", text: "does not have cfm_ask"},
		{name: "good", stats: is(`,"token":true`), sev: "ok", text: "asked the daemon 9 times itself (2 not answered) and had 5 answers kept; it was compared with cfm_decision.lua 7 times"},
		{name: "a difference", stats: is(`,"token":true,"differ":2,"failed":1`), sev: "warn", text: "something else than cfm_decision.lua did 2 times"},
		{name: "a fault", stats: is(`,"token":true,"failed":1`), sev: "warn", text: "failed 1 times"},
		{name: "no token", stats: is(`,"token":false`), sev: "warn", text: "no token"},
		{name: "no token yet", stats: is(`,"token":false`), young: true, sev: "ok", text: "9 times"},
		{name: "not told", stats: is(`,"token":true,"told":100,"untold":20`), sev: "warn", text: "did not take 20 of the 120 things"},
		{name: "a few not told", stats: is(`,"token":true,"told":1000,"untold":30`), sev: "ok", text: "told the daemon 1030 things (30 not taken)"},
		{name: "left alone", stats: is(`,"token":true,"open":true`), sev: "warn", text: "leaves the daemon alone"},
	} {
		edgeHealthDaemonStart = now.Add(-time.Hour)
		if x.young {
			edgeHealthDaemonStart = now.Add(-5 * time.Second)
		}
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
		f := nativeAskFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
