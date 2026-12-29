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

func TestNativeCacheFinding(t *testing.T) {
	oAsk, oPorts, oFile := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthCachePolicy
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthCachePolicy = oAsk, oPorts, oFile })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	on := func(seq int, trouble, seen string) string {
		return fmt.Sprintf(`{"native":{"cache":{"state":"on","loaded":{"seq":%d,"written":5,"at":1},"trouble":%s}},"cache_seen":{"native":true%s}}`, seq, trouble, seen)
	}
	at := func(name string, ago int64) string {
		return fmt.Sprintf(`,"%s_at":%d,"page":{"same":4}`, name, now.Unix()-ago)
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		written                        int64 // the daemon's file, seconds ago
		askErr, fileErr                error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older Lua", stats: `{"native":{"v":1}}`, sev: "unknown", text: "a Lua from before"},
		{name: "an older cfm-edge", stats: `{"native":{"v":1},"cache_seen":{"native":false}}`, sev: "ok", text: "the Lua decides"},
		{name: "and it should decide", stats: `{"native":{"v":1},"cache_seen":{"native":false,"decides":true}}`, sev: "warn", text: "SITE_CACHE_NATIVE = 1, but"},
		{name: "off", stats: `{"native":{"cache":{"state":"off"}},"cache_seen":{"native":true}}`, sev: "warn", text: "does not have cfm_cache_policy"},
		{name: "not started", stats: `{"native":{"cache":{"state":"failed"}},"cache_seen":{"native":true}}`, sev: "warn", text: "did not start"},
		{name: "nothing loaded", stats: `{"native":{"cache":{"state":"on","loaded":null,"trouble":"no such file"}},"cache_seen":{"native":true}}`, sev: "warn", text: "(no such file)"},
		{name: "no file", stats: on(3, "null", ""), fileErr: errors.New("gone"), sev: "warn", text: "not usable: gone"},
		{name: "behind", stats: on(2, `"damaged"`, ""), written: 60, sev: "warn", text: "policies 2 and the daemon wrote 3: a purge or a policy did not reach it: damaged"},
		{name: "changed this moment", stats: on(2, "null", ""), written: 2, sev: "ok", text: "the Lua decides"},
		{name: "good", stats: on(3, "null", `,"decides":true,"page":{"same":9,"differ":0},"answer":{"same":2}`), written: 60, sev: "ok", text: "cfm-edge decides; compared since the edge's start: pages 9 the same, 0 not; static files 0, 0; answers 2, 0"},
		{name: "a difference", stats: on(3, "null", at("differ", 3600)), written: 60, sev: "warn", text: "something else than the Lua's"},
		{name: "a difference long ago", stats: on(3, "null", at("differ", 90000)), written: 60, sev: "ok", text: "pages 4"},
		{name: "another policy after a change", stats: on(3, "null", at("policy", 30)), written: 60, sev: "ok", text: "pages 4"},
		{name: "another policy that lasts", stats: on(3, "null", at("policy", 30)), written: 5000, sev: "warn", text: "other policies for a site"},
		{name: "not reported", stats: on(3, "null", at("none", 30)), written: 60, sev: "warn", text: "said nothing"},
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
		edgeHealthCachePolicy = func() (uint64, int64, error) { return 3, now.Unix() - x.written, x.fileErr }
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeCacheFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
