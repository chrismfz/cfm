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
	"cfm/internal/edgetables"
)

func TestNativeTablesFinding(t *testing.T) {
	oAsk, oPorts, oFile := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthTables
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthTables = oAsk, oPorts, oFile })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	on := func(written int64, trouble, rest string) string {
		return fmt.Sprintf(`{"native":{"tables":{"state":"on","loaded":{"seq":3,"written":%d,"at":1},"trouble":%s},"flow":{"static":true}}%s}`, written, trouble, rest)
	}
	seen := `,"tables_seen":{"native":true,"addr":true,"since":9,"ban":{"yes":7},"deny":{"unsure":1}}`
	missing := func(ago int64) string {
		return fmt.Sprintf(`,"tables_seen":{"native":true,"addr":true,"since":9,"none_at":%d,"fp":{"none":3}}`, now.Unix()-ago)
	}
	for _, x := range []struct {
		name, engine, stats, sev, text        string
		written                               int64 // the daemon's file
		spare, noPolicies, noAddrs, noProxies bool
		policies                              *edgetables.Policies // nil: enforced
		askErr, fileErr                       error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{"v":1}}`, sev: "critical", text: "cannot read the edge tables: no edge ban"},
		{name: "off", stats: `{"native":{"tables":{"state":"off"}}}`, sev: "critical", text: "config does not have cfm_tables"},
		{name: "not started", stats: `{"native":{"tables":{"state":"failed"}}}`, sev: "critical", text: "did not start"},
		{name: "nothing loaded", stats: `{"native":{"tables":{"state":"on","loaded":null,"trouble":"no such file"}}}`, sev: "critical", text: "(no such file)"},
		{name: "an older Lua", stats: on(now.Unix()-5, "null", `,"tables_seen":{"by":"native"}`), written: now.Unix() - 5, sev: "unknown", text: "a Lua from before"},
		{name: "not all functions", stats: on(now.Unix()-5, "null", `,"tables_seen":{"native":false}`), written: now.Unix() - 5, sev: "critical", text: "does not answer for all"},
		{name: "no file", stats: on(now.Unix(), "null", seen), fileErr: errors.New("gone"), sev: "warn", text: "not usable: gone"},
		{name: "an old file", stats: on(now.Unix()-200, "null", seen), written: now.Unix() - 200, sev: "warn", text: "3m20s ago"},
		{name: "behind", stats: on(now.Unix()-60, `"damaged"`, seen), written: now.Unix() - 20, sev: "warn", text: "40s older than the daemon's file: damaged"},
		{name: "renewed this moment", stats: on(now.Unix()-60, "null", seen), written: now.Unix(), sev: "ok", text: "edge bans 7,"},
		{name: "good", stats: on(now.Unix()-5, "null", seen), written: now.Unix() - 4, sev: "ok", text: "edge bans 7, denies 0, lockdowns 0,"},
		{name: "no cfm_flow", stats: strings.Replace(on(now.Unix()-5, "null", seen), `"static":true`, `"static":false`, 1), written: now.Unix() - 4, sev: "warn", text: "the edge's config does not have cfm_flow"},
		{name: "an older cfm-edge without it", stats: strings.Replace(on(now.Unix()-5, "null", seen), `,"flow":{"static":true}`, "", 1), written: now.Unix() - 4, sev: "warn", text: "this cfm-edge does not have cfm_flow"},
		{name: "it failed on a static file", stats: strings.Replace(on(now.Unix()-5, "null", seen), `"static":true`, `"static":true,"failed":4`, 1), written: now.Unix() - 4, sev: "warn", text: "failed on 4 requests for static files"},
		{name: "a ban at a static file", stats: strings.Replace(on(now.Unix()-5, "null", seen), `"static":true`, `"static":true,"refused":2,"would_refuse":1`, 1), written: now.Unix() - 4, sev: "ok", text: "edge bans of static files 3"},
		{name: "it does not know addresses", stats: on(now.Unix()-5, "null", `,"tables_seen":{"native":true,"since":9}`), written: now.Unix() - 4, sev: "critical", text: "does not know the clients left alone"},
		{name: "throttles not counted", stats: on(now.Unix()-5, "null", fmt.Sprintf(`,"tables_seen":{"native":true,"addr":true,"since":9,"none_at":5,"throttle":{"none":3,"none_at":%d}}`, now.Unix()-60)), written: now.Unix() - 4, sev: "warn", text: "did not count a request of a rule that throttles, and let it pass"},
		{name: "a throttle long ago, another list now", stats: on(now.Unix()-5, "null", fmt.Sprintf(`,"tables_seen":{"native":true,"addr":true,"since":9,"none_at":%d,"throttle":{"none":3,"none_at":5}}`, now.Unix()-60)), written: now.Unix() - 4, sev: "ok", text: "edge bans 0"},
		{name: "no list of addresses", stats: on(now.Unix()-5, "null", `,"tables_seen":{"native":true,"addr":true,"since":9}`), noAddrs: true, written: now.Unix() - 4, sev: "critical", text: "does not have the clients left alone"},
		{name: "no trusted proxies", stats: on(now.Unix()-5, "null", `,"tables_seen":{"native":true,"addr":true,"since":9}`), noProxies: true, written: now.Unix() - 4, sev: "warn", text: "does not have the trusted proxies"},
		{name: "throttles", stats: on(now.Unix()-5, "null", `,"tables_seen":{"native":true,"addr":true,"since":9,"throttle":{"yes":5}}`), written: now.Unix() - 4, sev: "ok", text: "throttled 5"},
		{name: "the spare", stats: on(now.Unix()-5, "null", seen), written: now.Unix() - 4, spare: true, sev: "warn", text: "cannot write"},
		{name: "a list it does not have", stats: on(now.Unix()-5, "null", missing(60)), written: now.Unix() - 4, sev: "warn", text: "(fingerprints)"},
		{name: "off on purpose", stats: on(now.Unix()-5, "null", missing(60)), written: now.Unix() - 4, policies: &edgetables.Policies{}, sev: "ok", text: "fingerprints 0, user agents 0"},
		{name: "no cfm-web yet", stats: on(now.Unix()-5, "null", missing(60)), written: now.Unix() - 4, noPolicies: true, sev: "ok", text: "no client or fingerprint policies yet"},
		{name: "not any more", stats: on(now.Unix()-5, "null", missing(7200)), written: now.Unix() - 4, sev: "ok", text: "fingerprints 0"},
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
		edgeHealthTables = func() (*edgetables.Tables, bool, error) {
			tb := &edgetables.Tables{Written: x.written, Denies: &edgetables.Denies{Head: edgetables.Head{Mode: edgetables.Enforce}}, Policies: x.policies}
			if x.policies == nil && !x.noPolicies {
				tb.Policies = &edgetables.Policies{Head: edgetables.Head{Mode: edgetables.Enforce}}
			}
			if !x.noAddrs {
				tb.Alone, tb.Proxies = &edgetables.Nets{}, &edgetables.Nets{}
			}
			if x.noProxies {
				tb.Proxies = nil
			}
			return tb, x.spare, x.fileErr
		}
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeTablesFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
