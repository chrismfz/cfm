package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"cfm/internal/edgenative"
)

func TestNativeFPFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	on := func(counts string) string {
		return `{"native":{"v":1,"fp":{"state":"on"}},"fp_compared":{` + counts + `}}`
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
		measured                       any
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge", measured: false},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "no status", stats: `{"not_reported":"nothing to report yet"}`, sev: "unknown", text: "nothing to report yet", measured: false},
		{name: "a cfm-edge without the status", stats: `{"not_reported":"this cfm-edge has no cfm_native_status_v1"}`, sev: "ok", text: "computes no fingerprints", measured: false},
		{name: "a silent Lua", stats: on(`"native_only":50`), sev: "warn", text: "the Lua has no fingerprint", measured: false},
		{name: "a silent Lua, later", stats: on(`"agree":800,"native_only":60`), sev: "warn", text: "the Lua has no fingerprint", measured: true},
		{name: "a few lost by the Lua", stats: on(`"agree":100000,"native_only":300`), sev: "ok", text: "are the Lua's", measured: true},
		{name: "no qtp of the Lua's", stats: on(`"agree":800,"q_native_only":50`), sev: "warn", text: "the Lua has no fingerprint", measured: true},
		{name: "nothing on the panel", stats: on(`"agree":800,"panel":9,"panel_none":50`), sev: "warn", text: "of the panel ports", measured: true},
		{name: "an older cfm-edge", stats: `{"native":{"v":1}}`, sev: "ok", text: "computes no fingerprints", measured: false},
		{name: "off", stats: `{"native":{"v":1,"fp":{"state":"off"}}}`, sev: "ok", text: "turned off", measured: false},
		{name: "failed", stats: `{"native":{"v":1,"fp":{"state":"failed"}}}`, sev: "warn", text: "did not start", measured: false},
		{name: "an older Lua", stats: `{"native":{"v":1,"fp":{"state":"on"}}}`, sev: "unknown", text: "does not compare", measured: false},
		{name: "nothing yet", stats: on(`"neither":2,"native_only":1,"panel":4`), sev: "ok", text: "nothing compared yet", measured: false},
		{name: "the same", stats: on(`"agree":160,"native_only":1,"neither":2,"q_agree":3`), sev: "ok", text: "160 the same / 0 differ / 0 only the Lua / 1 only the edge / 2 neither; HTTP/3's qtp 3 /", measured: true},
		{name: "differ", stats: on(`"agree":160,"differ":1,"bad_at":1766620800`), sev: "warn", text: "1 differ", measured: true},
		{name: "only the Lua", stats: on(`"agree":160,"lua_only":1`), sev: "warn", text: "1 only the Lua", measured: true},
		{name: "qtp differs", stats: on(`"agree":160,"q_differ":1`), sev: "warn", text: "qtp 0 / 1 /", measured: true},
		{name: "qtp only the Lua", stats: on(`"agree":160,"q_lua_only":1`), sev: "warn", text: "qtp 0 / 0 / 1", measured: true},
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
	}
}
