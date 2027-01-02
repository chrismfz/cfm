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

func TestNativePanelFinding(t *testing.T) {
	oAsk, oPorts, oGuard := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthPanelGuard
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthPanelGuard = oAsk, oPorts, oGuard })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	is := func(more string) string {
		return `{"native":{"flow":{"panel":{"did":{"own":7,"challenge":4,"cleared":1,"exempt":2,"new":1},"page_gone_at":0` + more + `}}}}`
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
		guard                          []string
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "no panel", stats: `{"native":{"flow":{"front":true}}}`, sev: "ok", text: "do not go through cfm-edge here"},
		{name: "good", stats: is(``), sev: "ok",
			text: "cfm-edge decided on 15 requests to cPanel's ports (cPanel's API, sign-on and transfers 7, sent to the challenge 4, with a solved one 1, new 1)"},
		{name: "a cfm-edge that still compares", stats: is(`,"same":{"rest":3},"own":30,"differ":1,"differ_at":1799999000`), sev: "ok", text: "decided on 15 requests"},
		{name: "out of the way", stats: is(``), guard: []string{"straight to the panel: 2083", "older listeners"}, sev: "warn", text: "straight to the panel: 2083; older listeners; since its start"},
		{name: "out of the way, and it failed before", stats: is(`,"failed":3,"failed_at":1799999000`), guard: []string{"x"}, sev: "warn", text: "failed on 3 requests"},
		{name: "a failure", stats: is(`,"failed":3,"failed_at":1799999000`), sev: "warn", text: "failed on 3 requests"},
		{name: "a failure yesterday", stats: is(`,"failed":3,"failed_at":1799900000`), sev: "ok", text: "15 requests"},
		{name: "without the lists", stats: is(`,"lacked":21,"lacked_at":1799999900`), sev: "warn", text: "left out a check for 21 requests"},
		{name: "without them at the start", stats: is(`,"lacked":21,"lacked_at":1799990000`), sev: "ok", text: "15 requests"},
		{name: "no cookie is good", stats: strings.Replace(is(`,"let_in":9,"let_in_at":1799999000,"row":5`), `"challenge":4`, `"challenge":6975`, 1), sev: "warn", text: "5 different browsers or more solved the challenge"},
		{name: "a few, among others", stats: is(`,"let_in":900,"let_in_at":1799999000,"row":4`), sev: "ok", text: "15 requests"},
		{name: "two days ago", stats: is(`,"let_in":9,"let_in_at":1799800000,"row":9`), sev: "ok", text: "15 requests"},
		{name: "no connection", stats: is(`,"unasked":4,"unasked_at":1799999000`), sev: "warn", text: "4 visitors of cPanel's front door"},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.askErr
		}
		edgeHealthPanelGuard = func() []string { return x.guard }
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativePanelFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
