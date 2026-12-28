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
		return fmt.Sprintf(`{"native":{"tables":{"state":"on","loaded":{"seq":3,"written":%d,"at":1},"trouble":%s}}%s}`, written, trouble, rest)
	}
	seen := `,"tables_seen":{"since":9,"ban":{"yes":7,"neither":640,"once":2},"deny":{"none":1}}`
	for _, x := range []struct {
		name, engine, stats, sev, text string
		written                        int64 // the daemon's file
		askErr, fileErr                error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{"v":1}}`, sev: "ok", text: "does not answer from"},
		{name: "off", stats: `{"native":{"tables":{"state":"off"}}}`, sev: "ok", text: "off (cfm edge tables on)"},
		{name: "not started", stats: `{"native":{"tables":{"state":"failed"}}}`, sev: "warn", text: "did not start"},
		{name: "nothing loaded", stats: `{"native":{"tables":{"state":"on","loaded":null,"trouble":"no such file"}}}`, sev: "warn", text: "(no such file)"},
		{name: "no file", stats: on(now.Unix(), "null", seen), fileErr: errors.New("gone"), sev: "warn", text: "not usable: gone"},
		{name: "an old file", stats: on(now.Unix()-200, "null", seen), written: now.Unix() - 200, sev: "warn", text: "3m20s ago"},
		{name: "behind", stats: on(now.Unix()-60, `"damaged"`, seen), written: now.Unix() - 20, sev: "warn", text: "40s older than the daemon's file: damaged"},
		{name: "renewed this moment", stats: on(now.Unix()-60, "null", seen), written: now.Unix(), sev: "ok", text: "edge bans 7 both"},
		{name: "an older Lua", stats: on(now.Unix()-5, "null", ""), written: now.Unix() - 5, sev: "unknown", text: "does not compare"},
		{name: "good", stats: on(now.Unix()-5, "null", seen), written: now.Unix() - 4, sev: "ok", text: "edge bans 7 both, 640 neither, 0 differ; denies 0 both, 0 neither, 0 differ; lockdowns"},
		{name: "cfm-edge decides", stats: on(now.Unix()-5, "null", `,"tables_seen":{"by":"native","since":9,"fp":{"yes":4}}`), written: now.Unix() - 4, sev: "ok", text: "cfm-edge decides, the Lua is behind it: edge bans"},
		{name: "a list it does not have", stats: on(now.Unix()-5, "null", seen), written: now.Unix() - 4, sev: "ok", text: "1 times cfm-edge had no such list"},
		{name: "differ", stats: on(now.Unix()-5, "null", fmt.Sprintf(`,"tables_seen":{"since":9,"differ_at":%d,"ban":{"differ":3}}`, now.Unix()-100)), written: now.Unix() - 4, sev: "warn", text: "edge bans 0 both, 0 neither, 3 differ"},
		{name: "differed long ago", stats: on(now.Unix()-5, "null", fmt.Sprintf(`,"tables_seen":{"since":9,"differ_at":%d,"ban":{"differ":3}}`, now.Unix()-90000)), written: now.Unix() - 4, sev: "ok", text: "3 differ"},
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
		edgeHealthTables = func() (*edgetables.Tables, error) {
			return &edgetables.Tables{Written: x.written}, x.fileErr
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
