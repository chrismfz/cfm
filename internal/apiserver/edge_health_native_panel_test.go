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
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	is := func(more string) string {
		return `{"native":{"flow":{"panel":{"same":{"own":7,"challenge":4,"cleared":1,"exempt":2,"new":1},"did":{},"own":30,"page_gone_at":0` + more + `}}}}`
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "no panel", stats: `{"native":{"flow":{"front":true}}}`, sev: "ok", text: "does not have cfm_flow panel"},
		{name: "good", stats: is(``), sev: "ok",
			text: "the same as cfm_panel.lua with 15 requests to cPanel's ports (cPanel's API, sign-on and transfers 7, sent to the challenge 4, with a solved one 1, new 1), and something else with 0"},
		{name: "a difference this morning", stats: is(`,"differ":1,"differ_at":1799960000`), sev: "warn", text: "something else than cfm_panel.lua with 1 requests"},
		{name: "one it never asked", stats: is(`,"short":2,"short_at":1799999000`), sev: "warn", text: "something else than cfm_panel.lua with 2 requests"},
		{name: "a difference two days ago", stats: is(`,"differ":1,"differ_at":1799800000`), sev: "ok", text: "and something else with 1"},
		{name: "itself", stats: strings.Replace(is(``), `"did":{}`, `"did":{"rest":5,"waf":1}`, 1), sev: "ok", text: "; it did 6 itself (its other pages 5, refused by the WAF 1)"},
		{name: "a failure", stats: is(`,"failed":3,"failed_at":1799999000`), sev: "warn", text: "failed on 3 requests"},
		{name: "a failure yesterday", stats: is(`,"failed":3,"failed_at":1799900000`), sev: "ok", text: "15 requests"},
		{name: "without the lists", stats: is(`,"lacked":21,"lacked_at":1799999900`), sev: "warn", text: "left out a check for 21 requests"},
		{name: "without them at the start", stats: is(`,"lacked":21,"lacked_at":1799990000`), sev: "ok", text: "15 requests"},
		{name: "no cookie is good", stats: strings.Replace(is(`,"let_in":9,"let_in_at":1799999000,"row":5`), `"challenge":4`, `"challenge":6975`, 1), sev: "warn", text: "5 different browsers or more solved the challenge"},
		{name: "no cookie is good, and a difference", stats: is(`,"differ":1,"differ_at":1799999000,"let_in":9,"let_in_at":1799999000,"row":8`), sev: "warn", text: "8 different browsers"},
		{name: "a few, among others", stats: is(`,"let_in":900,"let_in_at":1799999000,"row":4`), sev: "ok", text: "15 requests"},
		{name: "two days ago", stats: is(`,"let_in":9,"let_in_at":1799800000,"row":9`), sev: "ok", text: "15 requests"},
		{name: "nothing is compared", stats: is(`,"skipped":51,"skipped_at":1799999900`), sev: "warn", text: "could not compare 51 requests"},
		{name: "a worker's first ones", stats: is(`,"skipped":50,"skipped_at":1799999900`), sev: "ok", text: "15 requests"},
		{name: "not any more", stats: is(`,"skipped":500,"skipped_at":1799990000`), sev: "ok", text: "15 requests"},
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
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativePanelFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
