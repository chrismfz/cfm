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

func TestNativeWAFJudgeFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	seen := func(differ, ago int64) string {
		return fmt.Sprintf(`{"judge_seen":{"since":9,"agree":64,"differ":%d,"differ_at":%d,"what":"order:404"}}`, differ, now.Unix()-ago)
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		err                            error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", err: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "older", stats: `{}`, sev: "ok", text: "nothing compared"},
		{name: "the same", stats: seen(0, 0), sev: "ok", text: "64 the same, 0 not"},
		{name: "not", stats: seen(3, 60), sev: "warn", text: "3 not; the last one in order:404"},
		{name: "not compared", stats: fmt.Sprintf(`{"judge_seen":{"since":9,"failed":7,"failed_at":%d}}`, now.Unix()-60), sev: "unknown", text: "7 could not be compared"},
		{name: "switched off since", stats: `{"judge_seen":{"off":"WAF_JUDGE","since":9,"agree":64}}`, sev: "ok", text: "nothing is compared: WAF_JUDGE = lua"},
		{name: "own settings", stats: `{"judge_seen":{"off":"own_settings"}}`, sev: "ok", text: "settings of its own"},
		{name: "an old count", stats: fmt.Sprintf(`{"judge_seen":{"since":9,"agree":64,"at":%d}}`, now.Unix()-3*86400), sev: "ok", text: "3 days old"},
		{name: "native", stats: fmt.Sprintf(`{"judge_seen":{"by":"native","since":9,"decided":512,"differ":3,"differ_at":%d}}`, now.Unix()-60), sev: "ok", text: "cfm-edge decides what the WAF does with a hit: 512 requests"},
		{name: "native, some without", stats: fmt.Sprintf(`{"judge_seen":{"by":"native","since":9,"decided":512,"undecided":2,"undecided_at":%d}}`, now.Unix()-60), sev: "warn", text: "for 2 it had no verdict"},
		{name: "native, what a comparison lacked", stats: fmt.Sprintf(`{"judge_seen":{"by":"native","since":9,"decided":512,"failed":2,"failed_at":%d}}`, now.Unix()-60), sev: "ok", text: "cfm-edge decides"},
		{name: "native on an older one", stats: `{"judge_seen":{"by":"lua","older":true,"since":9,"agree":64}}`, sev: "warn", text: "this cfm-edge cannot decide"},
		{name: "days ago", stats: seen(3, 90000), sev: "ok", text: "3 not"},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.err
		}
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeWAFJudgeFinding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
