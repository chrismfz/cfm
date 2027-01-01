package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func TestNativeFPFinding(t *testing.T) {
	oAsk, oPorts, oBridge := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthBridgeConfigPaths
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthBridgeConfigPaths = oAsk, oPorts, oBridge })
	bridge := filepath.Join(t.TempDir(), "cfm_bridge_config.lua")
	edgeHealthBridgeConfigPaths = []string{bridge}
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	on := func(counts string) string {
		// a live Lua always gives seen; 16 where the case is about the connections
		if !strings.Contains(counts, `"tuple"`) {
			counts = strings.TrimPrefix(counts+`,"tuple":{"seen":16}`, ",")
		}
		return `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_seen":{` + counts + `}}`
	}
	// 4790 connections and no tuple read, with cfm-edge's counts of who did the requests
	flow := func(counts string) string {
		return `{"native":{"v":1,"fp":{"state":"on","tuple":true},"flow":{"front":true,` + counts + `}},"fp_seen":{"seen":4790,"tuple":{"seen":0}}}`
	}
	now, old := time.Now().Unix(), time.Now().Unix()-90000
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
		measured                       any
		tuple, policyOff               bool
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge", measured: false},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "no status", stats: `{"not_reported":"nothing to report yet"}`, sev: "unknown", text: "nothing to report yet", measured: false},
		{name: "a cfm-edge without the status", stats: `{"not_reported":"this cfm-edge has no cfm_native_status_v1"}`, sev: "warn", text: "no policy on a fingerprint acts", measured: false},
		{name: "many without", stats: on(`"seen":800,"none":60`), sev: "warn", text: "no fingerprint for many", measured: true, tuple: true},
		{name: "a few without", stats: on(`"seen":100000,"none":300`), sev: "ok", text: "with a fingerprint 100000, without 300", measured: true, tuple: true},
		{name: "lost late", stats: on(`"seen":10000000,"none":350,"none_run":50`), sev: "warn", text: "no fingerprint for many", measured: true, tuple: true},
		{name: "a panel lost late", stats: on(`"panel":90000,"panel_none":60,"panel_none_run":60`), sev: "warn", text: "no fingerprint for many", measured: true, tuple: true},
		{name: "qtp lost late", stats: on(`"seen":90000,"q_seen":90000,"q_none":60,"q_none_run":60`), sev: "warn", text: "no fingerprint for many", measured: true, tuple: true},
		{name: "no qtp", stats: on(`"seen":800,"q_none":50`), sev: "warn", text: "qtp 0, without 50", measured: true, tuple: true},
		{name: "nothing on the panel", stats: on(`"seen":800,"panel":9,"panel_none":50`), sev: "warn", text: "panel ports 9, without 50", measured: true, tuple: true},
		{name: "an older cfm-edge", stats: `{"native":{"v":1}}`, sev: "warn", text: "no policy on a fingerprint acts", measured: false},
		{name: "off", stats: `{"native":{"v":1,"fp":{"state":"off"}}}`, sev: "warn", text: "turned off", measured: false},
		{name: "failed", stats: `{"native":{"v":1,"fp":{"state":"failed"}}}`, sev: "warn", text: "did not start", measured: false},
		{name: "an older Lua", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_compared":{"agree":9}}`, sev: "unknown", text: "nothing counts them", measured: false},
		{name: "a Lua that does not count the tuple", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_seen":{"seen":16}}`, sev: "unknown", text: "does not count", measured: false},
		{name: "the Lua that compared two tuples", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_seen":{"seen":1600,"tuple":{"same":160,"differ":0,"lua":0,"edge":0,"panel_same":0,"panel_differ":0,"panel_lua":0,"panel_edge":0,"bad_at":0}}}`, sev: "unknown", text: "does not count", measured: false},
		{name: "no tuple read", stats: on(`"seen":1600,"tuple":{"seen":0}`), sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "none read, and cfm-edge did them itself", stats: flow(`"passed":900,"went_on":9000,"get_site":8200,"get_page":400,"get_challenge":300,"get_refused":90,"left_hit":410`), sev: "ok", text: "tls_fp 0", measured: true},
		{name: "none read, and nginx ended many", stats: flow(`"went_on":9000,"get_site":6000,"left_body":10`), sev: "ok", text: "tls_fp 0", measured: true},
		{name: "none read, and it ends no request itself", stats: flow(`"went_on":9000`), sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "none read, and cfm.lua had many of a host that is compared", stats: flow(`"went_on":9000,"get_site":6000,"left_hit":10,"middle_same":3000`), sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "none read, and refused by the first steps", stats: flow(`"bans":9000`), sev: "ok", text: "tls_fp 0", measured: true},
		{name: "none read, and cfm.lua had many", stats: flow(`"went_on":9000,"get_site":7000,"left_body":2000`), sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "none read, and cfm.lua took the first steps too", stats: flow(`"same":9000`), sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "none read, and no host has the first steps", stats: flow(`"went_on":0`), sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "no tuple read, cfm-edge's own first steps", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true},"flow":{"front":true,"went_on":2389,"get_site":2301,"left_body":88}},"fp_seen":{"seen":3297,"tuple":{"seen":0}}}`, sev: "ok", text: "tls_fp 0", measured: true},
		{name: "no tuple read, and no first step", stats: `{"native":{"v":1,"fp":{"state":"on","tuple":true},"flow":{"front":true}},"fp_seen":{"seen":3297,"tuple":{"seen":0}}}`, sev: "unknown", text: "read its tls_fp", measured: true},
		{name: "no tuple read yet", stats: on(`"seen":160,"tuple":{"seen":0}`), sev: "ok", text: "tls_fp 0", measured: true},
		{name: "none read with FP_POLICY = 0", stats: on(`"seen":1600,"tuple":{"seen":0}`), policyOff: true, sev: "ok", text: "tls_fp 0", measured: true},
		{name: "a cfm-edge with the JA4 alone", stats: `{"native":{"v":1,"fp":{"state":"on"}},"fp_seen":{"seen":16}}`, sev: "warn", text: "gives the JA4 and no tls_fp", measured: false},
		{name: "nothing yet", stats: on(`"tuple":{"seen":0}`), sev: "ok", text: "no connection counted yet", measured: false},
		{name: "all", stats: on(`"seen":160,"panel":4,"q_seen":3`), sev: "ok", text: "with a fingerprint 160, without 0; panel ports 4, without 0; HTTP/3's qtp 3, without 0", measured: true, tuple: true},
		{name: "tuples", stats: on(`"seen":160,"tuple":{"seen":320,"panel_seen":16}`), sev: "ok", text: "requests with a tls_fp 320, without 0; panel ports 16, without 0", measured: true, tuple: true},
		{name: "tuples before a connection", stats: on(`"tuple":{"seen":160}`), sev: "ok", text: "tls_fp 160", measured: false, tuple: true},
		{name: "a request without one", stats: on(fmt.Sprintf(`"seen":160,"tuple":{"seen":9000000,"none":1,"none_at":%d}`, now)), sev: "warn", text: "no fingerprint policy covered them", measured: true, tuple: true},
		{name: "a panel request without one", stats: on(fmt.Sprintf(`"tuple":{"seen":0,"panel_none":1,"none_at":%d}`, now)), sev: "warn", text: "panel ports 0, without 1", measured: false, tuple: true},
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
		if err := os.WriteFile(bridge, []byte(fmt.Sprintf("return {\n  fp_policy = %v,\n}\n", !x.policyOff)), 0o600); err != nil {
			t.Fatal(err)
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

// The connections with the client's SYN and without (edgenative.SYN): in the
// line, and a warning when many come without.
func TestNativeFPFindingSYN(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	edgeHealthGeoAsk = func(context.Context, int) (edgenative.Stats, error) {
		var st edgenative.Stats
		err := json.Unmarshal([]byte(`{"native":{"v":1,"fp":{"state":"on","tuple":true}},"fp_seen":{"seen":160,"tuple":{"seen":160}}}`), &st)
		return st, err
	}
	see := func(n int, syn bool) {
		for range n {
			edgenative.SYN.See(syn, true)
		}
	}
	for _, x := range []struct {
		n         int
		syn       bool
		sev, text string
	}{
		{100, true, "ok", "connections with the client's SYN "},
		{49, false, "ok", "without 49"},
		{1, false, "warn", "without the client's SYN"},
		{2000, true, "ok", "without 50"},
	} {
		see(x.n, x.syn)
		var sev severityTracker
		f := nativeFPFinding(context.Background(), "cfm-edge", &sev)
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%d %v: %v %v, want %s with %q", x.n, x.syn, f["severity"], f["summary"], x.sev, x.text)
		}
	}
}
