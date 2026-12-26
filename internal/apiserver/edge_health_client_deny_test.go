package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func TestClientDenyFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
		measured                       any
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge", measured: false},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "older Lua", stats: `{}`, sev: "ok", text: "does not report", measured: false},
		{name: "nothing armed", stats: `{"client_deny":{"mode":"log"}}`, sev: "ok", text: "nothing compared yet (0 armed", measured: false},
		{name: "agrees", stats: `{"client_deny":{"mode":"log","entries":1,"ok_at":NOW,"agree_deny":3,"agree_none":9,"unsure":1}}`, sev: "ok", text: "agrees: 3 both deny / 9 neither", measured: true},
		{name: "nobody covered", stats: `{"client_deny":{"mode":"log","entries":1,"ok_at":NOW,"agree_none":9}}`, sev: "ok", text: "no covered client was compared yet", measured: true},
		{name: "only the edge", stats: `{"client_deny":{"mode":"log","agree_none":9,"edge_only":1,"differ_at":NOW}}`, sev: "warn", text: "1 only the edge", measured: true},
		{name: "only the daemon", stats: `{"client_deny":{"mode":"enforce","daemon_only":1,"differ_at":NOW}}`, sev: "warn", text: "1 only the daemon", measured: true},
		{name: "long ago", stats: `{"client_deny":{"mode":"log","agree_deny":9,"daemon_only":1,"differ_at":5}}`, sev: "ok", text: "the edge's answer differed, the last time", measured: true},
		{name: "enforce", stats: `{"client_deny":{"mode":"enforce","entries":2,"ok_at":NOW,"denied":70}}`, sev: "ok", text: "70 refused, 0 asked of the daemon in doubt, 2 armed", measured: false},
		{name: "enforce, none", stats: `{"client_deny":{"mode":"enforce","ok_at":5}}`, sev: "ok", text: "none is armed", measured: false},
		{name: "an ASN, not known", stats: `{"client_deny":{"mode":"enforce","entries":1,"asn_entries":true,"ok_at":NOW}}`, sev: "ok", text: "a deny by ASN is the daemon's alone", measured: false},
		{name: "a country, not known", stats: `{"geo_decides":{"by":"daemon"},"client_deny":{"mode":"enforce","entries":1,"country_entries":true,"ok_at":NOW}}`, sev: "ok", text: "a deny by country is the daemon's alone", measured: false},
		{name: "both, not known", stats: `{"geo_decides":{"by":"daemon"},"client_deny":{"mode":"log","entries":2,"asn_entries":true,"country_entries":true,"ok_at":NOW}}`, sev: "ok", text: "a deny by country or ASN is the daemon's alone", measured: false},
		{name: "a country, known", stats: `{"geo_decides":{"by":"native"},"client_deny":{"mode":"log","entries":1,"country_entries":true,"ok_at":NOW}}`, sev: "ok", text: `not known at the edge)"`, measured: false},
		{name: "an ASN, known", stats: `{"geo_decides":{"by":"native"},"client_deny":{"mode":"log","entries":1,"asn_entries":true,"ok_at":NOW}}`, sev: "ok", text: `not known at the edge)"`, measured: false},
		{name: "not refreshed", stats: `{"client_deny":{"mode":"enforce","entries":1,"ok_at":5,"failed":true}}`, sev: "warn", text: "last confirmed", measured: false},
		{name: "the daemon waits, a list", stats: `{"client_deny":{"mode":"enforce","entries":1,"ok_at":5,"failed":true,"waiting":true}}`, sev: "warn", text: "has not read the policies", measured: false},
		{name: "a lost timer", stats: `{"client_deny":{"mode":"enforce","entries":1,"ok_at":5}}`, sev: "warn", text: "nothing refreshed it", measured: false},
		{name: "a blip", stats: `{"client_deny":{"mode":"enforce","entries":1,"ok_at":NOW,"failed":true}}`, sev: "ok", text: "1 armed", measured: false},
		{name: "no list, no answer", stats: `{"client_deny":{"entries":0,"failed":true}}`, sev: "unknown", text: "last confirmed never", measured: false},
		{name: "an empty list, no answer", stats: `{"client_deny":{"mode":"enforce","ok_at":5,"failed":true}}`, sev: "unknown", text: "last question to the daemon failed", measured: false},
		{name: "no cfm-web", stats: `{"client_deny":{"waiting":true}}`, sev: "ok", text: "not read any policy", measured: false},
		{name: "off", stats: `{"client_deny":{"mode":"off"}}`, sev: "ok", text: "has no list", measured: false},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (edgenative.Stats, error) {
			var st edgenative.Stats
			if x.askErr == nil && x.stats != "" {
				if err := json.Unmarshal([]byte(strings.ReplaceAll(x.stats, "NOW", strconv.FormatInt(time.Now().Unix(), 10))), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.askErr
		}
		engine := x.engine
		if engine == "" {
			engine = "cfm-edge"
		}
		var sev severityTracker
		f := clientDenyFinding(context.Background(), engine, &sev)
		b, _ := json.Marshal(f)
		if f["check"] != "client-deny" || f["severity"] != x.sev || !strings.Contains(string(b), x.text) {
			t.Errorf("%s: %s, want %s with %q", x.name, b, x.sev, x.text)
		}
		if ev, _ := f["evidence"].(map[string]any); ev["measured"] != x.measured {
			t.Errorf("%s: measured %v, want %v", x.name, ev["measured"], x.measured)
		}
	}
}
