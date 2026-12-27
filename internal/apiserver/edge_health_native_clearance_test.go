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
		{name: "an older cfm-edge", stats: `{"native":{"v":1}}`, sev: "ok", text: "the Lua alone", measured: false},
		{name: "nothing yet", stats: `{"clearance":{}}`, sev: "ok", text: "no clearance cookie read yet", measured: false},
		{name: "alike", stats: `{"clearance":{"since":9,"same":70,"panel_same":6,"reason":2,"mint":60}}`, sev: "ok", text: "read alike by the Lua and cfm-edge 70 (panel ports 6), refused by both for different reasons 2", measured: true},
		{name: "one alone", stats: fmt.Sprintf(`{"clearance":{"since":9,"same":70,"differ":1,"differ_at":%d}}`, now), sev: "warn", text: "taken by one alone 1", measured: true},
		{name: "a new one refused", stats: fmt.Sprintf(`{"clearance":{"since":9,"same":70,"mint_bad":1,"mint_bad_at":%d}}`, now), sev: "warn", text: "taken by both 0 (panel ports 0), not 1", measured: true},
		{name: "cfm-edge decides", stats: `{"clearance":{"since":9,"same":70,"decides":"native"}}`, sev: "ok", text: "cfm-edge decides, the Lua behind it; ", measured: true},
		{name: "the Lua decides", stats: `{"clearance":{"since":9,"same":70,"decides":"lua"}}`, sev: "ok", text: "the Lua decides; ", measured: true},
		{name: "nothing yet, native", stats: `{"clearance":{"decides":"native"}}`, sev: "ok", text: "read yet (cfm-edge decides", measured: false},
		{name: "rewritten", stats: `{"clearance":{"since":9,"odd":3}}`, sev: "ok", text: "rewritten by their holder 3", measured: true},
		{name: "a comparison that fails", stats: fmt.Sprintf(`{"clearance":{"since":9,"error":4,"error_at":%d}}`, now), sev: "warn", text: "failed 4 times", measured: false},
		{name: "long ago", stats: fmt.Sprintf(`{"clearance":{"since":9,"same":70,"differ":1,"differ_at":%d}}`, now-90000), sev: "ok", text: "taken by one alone 1", measured: true},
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
