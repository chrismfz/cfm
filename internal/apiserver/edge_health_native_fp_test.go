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

func TestNativeFPFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	on := func(counts string) string {
		if !strings.Contains(counts, `"tuple"`) {
			counts = strings.TrimPrefix(counts+`,"tuple":{}`, ",")
		}
		return `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_seen":{` + counts + `}}`
	}
	now, old := time.Now().Unix(), time.Now().Unix()-90000
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
		measured                       any
		tuple                          bool
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge", measured: false},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "no status", stats: `{"not_reported":"nothing to report yet"}`, sev: "unknown", text: "nothing to report yet", measured: false},
		{name: "a cfm-edge without the status", stats: `{"not_reported":"this cfm-edge has no cfm_native_status_v1"}`, sev: "warn", text: "no policy on a fingerprint acts", measured: false},
		{name: "many without", stats: on(`"seen":800,"none":60`), sev: "warn", text: "no fingerprint for many", measured: true},
		{name: "a few without", stats: on(`"seen":100000,"none":300`), sev: "ok", text: "with a fingerprint 100000, without 300", measured: true},
		{name: "lost late", stats: on(`"seen":10000000,"none":350,"none_run":50`), sev: "warn", text: "no fingerprint for many", measured: true},
		{name: "a panel lost late", stats: on(`"panel":90000,"panel_none":60,"panel_none_run":60`), sev: "warn", text: "no fingerprint for many", measured: true},
		{name: "qtp lost late", stats: on(`"seen":90000,"q_seen":90000,"q_none":60,"q_none_run":60`), sev: "warn", text: "no fingerprint for many", measured: true},
		{name: "no qtp", stats: on(`"seen":800,"q_none":50`), sev: "warn", text: "qtp 0, without 50", measured: true},
		{name: "nothing on the panel", stats: on(`"seen":800,"panel":9,"panel_none":50`), sev: "warn", text: "panel ports 9, without 50", measured: true},
		{name: "an older cfm-edge", stats: `{"native":{"v":1}}`, sev: "warn", text: "no policy on a fingerprint acts", measured: false},
		{name: "off", stats: `{"native":{"v":1,"fp":{"state":"off"}}}`, sev: "warn", text: "turned off", measured: false},
		{name: "failed", stats: `{"native":{"v":1,"fp":{"state":"failed"}}}`, sev: "warn", text: "did not start", measured: false},
		{name: "an older Lua", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_compared":{"agree":9}}`, sev: "unknown", text: "does not count", measured: false},
		{name: "a Lua that does not count the tuple", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_seen":{"seen":16}}`, sev: "unknown", text: "does not count", measured: false},
		{name: "a cfm-edge with the JA4 alone", stats: `{"native":{"v":1,"fp":{"state":"on"}},"fp_seen":{"seen":16}}`, sev: "warn", text: "gives the JA4 and no tls_fp", measured: false},
		{name: "nothing yet", stats: on(``), sev: "ok", text: "no connection counted yet", measured: false},
		{name: "all", stats: on(`"seen":160,"panel":4,"q_seen":3`), sev: "ok", text: "with a fingerprint 160, without 0; panel ports 4, without 0; HTTP/3's qtp 3, without 0", measured: true},
		{name: "tuples", stats: on(`"seen":160,"tuple":{"seen":320,"panel_seen":16}`), sev: "ok", text: "requests with a tls_fp 320, without 0; panel ports 16, without 0", measured: true, tuple: true},
		{name: "tuples before a connection", stats: on(`"tuple":{"seen":160}`), sev: "ok", text: "tls_fp 160", measured: false, tuple: true},
		{name: "a request without one", stats: on(fmt.Sprintf(`"seen":160,"tuple":{"seen":9000000,"none":1,"none_at":%d}`, now)), sev: "warn", text: "no fingerprint policy covered them", measured: true, tuple: true},
		{name: "a panel request without one", stats: on(fmt.Sprintf(`"tuple":{"panel_none":1,"none_at":%d}`, now)), sev: "warn", text: "panel ports 0, without 1", measured: false, tuple: true},
		{name: "one long ago", stats: on(fmt.Sprintf(`"seen":160,"tuple":{"seen":16,"none":1,"none_at":%d}`, old)), sev: "ok", text: "tls_fp 16, without 1", measured: true, tuple: true},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (edgenative.Stats, error) {
			var st edgenative.Stats
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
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
		f := nativeFPFinding(context.Background(), engine, &sev)
		b, _ := json.Marshal(f)
		if f["check"] != "native-fp" || f["severity"] != x.sev || !strings.Contains(string(b), x.text) {
			t.Errorf("%s: %s, want %s with %q", x.name, b, x.sev, x.text)
		}
		if ev, _ := f["evidence"].(map[string]any); ev["measured"] != x.measured {
			t.Errorf("%s: measured %v, want %v", x.name, ev["measured"], x.measured)
		}
		if ev, _ := f["evidence"].(map[string]any); (ev["tuple_measured"] == true) != x.tuple {
			t.Errorf("%s: tuple_measured %v, want %v", x.name, ev["tuple_measured"], x.tuple)
		}
	}
}
