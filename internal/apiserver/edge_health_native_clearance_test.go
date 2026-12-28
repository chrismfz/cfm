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

func TestNativeClearanceFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Now().Unix()
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
		measured                       any
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge", measured: false},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older Lua, no counts", stats: `{"native":{"v":1}}`, sev: "unknown", text: "a Lua from before", measured: false},
		{name: "an older Lua, its own counts", stats: `{"clearance":{"since":9,"same":70,"mint":60,"decides":"native"}}`, sev: "unknown", text: "a Lua from before", measured: false},
		{name: "a cfm-edge without it", stats: `{"clearance":{"available":false}}`, sev: "warn", text: "the running cfm-edge cannot check", measured: false},
		{name: "nothing yet", stats: `{"clearance":{"available":true}}`, sev: "ok", text: "no clearance cookie read yet", measured: false},
		{name: "taken and refused", stats: `{"clearance":{"available":true,"since":9,"ok":70,"panel_ok":6,"expired":2,"bad_sig":1,"scope_mismatch":3,"made":60}}`, sev: "ok", text: "taken 70 (panel ports 6), refused 6 (expired 2, not signed by us 1", measured: true},
		{name: "only refused", stats: `{"clearance":{"available":true,"since":9,"bad_sig":1}}`, sev: "ok", text: "taken 0", measured: true},
		{name: "one not made", stats: fmt.Sprintf(`{"clearance":{"available":true,"since":9,"ok":70,"not_made":1,"not_made_at":%d}}`, now), sev: "warn", text: "did not make", measured: true},
		{name: "the guard on", stats: `{"native":{"clear":{"guard":true}},"clearance":{"available":true,"since":9,"ok":1}}`, sev: "ok", text: "cfm-edge keeps a site", measured: true},
		{name: "the guard off", stats: fmt.Sprintf(`{"native":{"clear":{"guard":false}},"clearance":{"available":true,"since":9,"ok":1,"setcookie_lua":3,"setcookie_lua_at":%d}}`, now), sev: "ok", text: "the Lua keeps a site", measured: true},
		{name: "past the guard", stats: fmt.Sprintf(`{"native":{"clear":{"guard":true}},"clearance":{"available":true,"since":9,"ok":1,"setcookie_lua":3,"setcookie_lua_at":%d}}`, now), sev: "warn", text: "got past cfm-edge's cfm_clear_guard", measured: true},
		{name: "past it, long ago", stats: fmt.Sprintf(`{"native":{"clear":{"guard":true}},"clearance":{"available":true,"since":9,"ok":1,"setcookie_lua":3,"setcookie_lua_at":%d}}`, now-90000), sev: "ok", text: "taken 1", measured: true},
		{name: "long ago", stats: fmt.Sprintf(`{"clearance":{"available":true,"since":9,"ok":70,"not_made":1,"not_made_at":%d}}`, now-90000), sev: "ok", text: "not made 1", measured: true},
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
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeClearanceFinding(context.Background(), x.engine, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
		if ev, _ := f["evidence"].(map[string]any); x.measured != nil && ev["measured"] != x.measured {
			t.Errorf("%s: measured %v", x.name, ev["measured"])
		}
	}
}
