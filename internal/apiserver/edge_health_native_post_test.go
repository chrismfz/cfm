package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"cfm/internal/edgenative"
)

func TestNativePostFinding(t *testing.T) {
	oAsk, oPorts := edgeHealthGeoAsk, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts = oAsk, oPorts })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	is := func(more string) string {
		return `{"native":{"post":{"state":"on","kept":9,"waiting":2,"back":3,"same":4` + more + `}}}`
	}
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr                         error
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{}}`, sev: "ok", text: "does not have cfm_post"},
		{name: "off", stats: `{"native":{"post":{"state":"off"}}}`, sev: "ok", text: "does not have cfm_post"},
		{name: "good", stats: is(""), sev: "ok", text: "kept 9 challenged POSTs (2 wait now) and put 3 back itself; cfm.lua put 4 back"},
		{name: "a difference", stats: is(`,"differ":2,"failed":1`), sev: "warn", text: "something else back than cfm.lua did 2 times"},
		{name: "a fault", stats: is(`,"failed":1`), sev: "warn", text: "failed 1 times"},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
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
		f := nativePostFinding(context.Background(), x.engine, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
