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
	// the answers' counts next to it
	answers := func(a string) string {
		return strings.Replace(on(3, "null", ""), `"trouble":null}`, `"trouble":null},"answers":{"state":"on",`+fmt.Sprintf(a, now.Unix()-30)+`}`, 1)
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		written                        int64 // the daemon's file, seconds ago
		askErr, fileErr                error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older Lua", stats: `{"native":{"v":1}}`, sev: "unknown", text: "a Lua from before"},
		{name: "an older cfm-edge", stats: `{"native":{"v":1},"cache_seen":{"native":false}}`, sev: "warn", text: "no Site Cache rules: nothing is cached"},
		{name: "the last release's Lua", stats: on(3, "null", `,"decides":true,"page":{"same":4,"none":0}`), written: 60, sev: "warn", text: "a Lua from before this release"},
		{name: "off", stats: `{"native":{"cache":{"state":"off"}},"cache_seen":{"native":true}}`, sev: "warn", text: "does not have cfm_cache_policy"},
		{name: "not started", stats: `{"native":{"cache":{"state":"failed"}},"cache_seen":{"native":true}}`, sev: "warn", text: "did not start"},
		{name: "nothing loaded", stats: `{"native":{"cache":{"state":"on","loaded":null,"trouble":"no such file"}},"cache_seen":{"native":true}}`, sev: "warn", text: "(no such file)"},
		{name: "no file", stats: on(3, "null", ""), fileErr: errors.New("gone"), sev: "warn", text: "not usable: gone"},
		{name: "behind", stats: on(2, `"damaged"`, ""), written: 60, sev: "warn", text: "policies 2 and the daemon wrote 3: a purge or a policy did not reach it: damaged"},
		{name: "changed this moment", stats: on(2, "null", ""), written: 2, sev: "ok", text: "cfm-edge decides"},
		{name: "good", stats: on(3, "null", `,"none":0`), written: 60, sev: "ok", text: "cfm-edge decides"},
		{name: "a reload", stats: on(3, "null", fmt.Sprintf(`,"none":40,"none_at":%d`, now.Unix()-30)), written: 60, sev: "ok", text: "cfm-edge decides"},
		{name: "not reported", stats: on(3, "null", fmt.Sprintf(`,"none":5000,"none_at":%d`, now.Unix()-30)), written: 60, sev: "warn", text: "said nothing of 5000 requests"},
		{name: "long ago", stats: on(3, "null", fmt.Sprintf(`,"none":5000,"none_at":%d`, now.Unix()-9000)), written: 60, sev: "ok", text: "cfm-edge decides"},
		{name: "a config without the variable", stats: strings.Replace(on(3, "null", ""), `"trouble":null}`, `"trouble":null},"answers":{"state":"off"}`, 1), written: 60, sev: "ok", text: "by the daemon's policies"},
		{name: "answers compared", stats: answers(`"same":40,"differ":0,"differ_at":%d`), written: 60, sev: "ok", text: "of 40 answers that cfm_cache.lua looked at it would have done the same with 40"},
		{name: "answers its own", stats: answers(`"storable":3,"kept_out":4,"copies":5,"trials":1,"none":7,"none_at":%d`), written: 60, sev: "ok", text: "it did 13 answers itself (5 from a copy, 3 that could be stored, 4 that could not, 1 of sites on trial)"},
		{name: "another answer", stats: answers(`"same":40,"differ":1,"differ_at":%d`), written: 60, sev: "warn", text: "something else than cfm_cache.lua with 1 answers"},
		{name: "another answer, long ago", stats: answers(`"same":40,"differ":1,"differ_at":5,"none_at":%d`), written: 60, sev: "ok", text: "of 41 answers"},
		{name: "a fault", stats: answers(`"differ":1,"failed":2,"failed_at":%[1]d,"differ_at":%[1]d`), written: 60, sev: "warn", text: "failed on 2 answers"},
		{name: "no policies for them", stats: answers(`"none":5000,"none_at":%d`), written: 60, sev: "warn", text: "no policies for 5000 answers"},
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
