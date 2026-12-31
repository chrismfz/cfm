package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
	webdet "cfm/internal/webdetector"
)

func TestNativeHTTP3Finding(t *testing.T) {
	oAsk, oPorts, oFile := edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthHTTP3File
	t.Cleanup(func() { edgeHealthGeoAsk, edgeHealthCertPorts, edgeHealthHTTP3File = oAsk, oPorts, oFile })
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	now := time.Unix(1_800_000_000, 0)
	is := func(l string) string {
		return `{"native":{"http3":{"state":"on","alt_svc":true,"loaded":` + l + `}}}`
	}
	const good = `{"seq":4,"written":1799990000,"hosts":2,"wild":1,"left_out":0}`
	for _, x := range []struct {
		name, engine, stats, sev, text string
		askErr, fileErr                error
		file                           webdet.EdgeHTTP3
	}{
		{name: "another edge", engine: "nginx", sev: "ok", text: "no cfm-edge"},
		{name: "no answer", askErr: errors.New("refused"), sev: "unknown", text: "refused"},
		{name: "an older cfm-edge", stats: `{"native":{}}`, sev: "warn", text: "does not read"},
		{name: "not in the config", stats: `{"native":{"http3":{"state":"off","alt_svc":false}}}`, sev: "warn", text: "does not have cfm_http3"},
		{name: "a list and no header", stats: strings.Replace(is(good), "true", "false", 1), sev: "warn", text: "does not have cfm_http3"},
		{name: "it did not start", stats: strings.Replace(is("null"), `"on"`, `"failed"`, 1), sev: "warn", text: "did not start"},
		{name: "no list", stats: strings.Replace(is("null"), `"alt_svc"`, `"trouble":"no file","alt_svc"`, 1), sev: "warn", text: "no list of sites with HTTP/3: no file: no site"},
		{name: "a refused one", stats: strings.Replace(is(good), `"alt_svc"`, `"trouble":"damaged","alt_svc"`, 1), file: webdet.EdgeHTTP3{Seq: 5, Written: 1799999999}, sev: "warn", text: "damaged; it goes on"},
		{name: "the spare in use", stats: strings.Replace(is(good), `"alt_svc"`, `"trouble":"no file","alt_svc"`, 1), file: webdet.EdgeHTTP3{Seq: 4}, sev: "ok", text: "3 sites"},
		{name: "a store that cannot be read", stats: is(good), file: webdet.EdgeHTTP3{Seq: 4, Trouble: "cut short"}, sev: "warn", text: "cannot be read: cut short"},
		{name: "good", stats: is(good), file: webdet.EdgeHTTP3{Seq: 4, Written: 1799990000}, sev: "ok", text: "3 sites offer HTTP/3"},
		{name: "none", stats: is(`{"seq":1,"hosts":0}`), file: webdet.EdgeHTTP3{Seq: 1}, sev: "ok", text: "0 sites offer"},
		{name: "a file nobody can read", stats: is(good), fileErr: errors.New("gone"), sev: "warn", text: "gone"},
		{name: "just changed", stats: is(good), file: webdet.EdgeHTTP3{Seq: 5, Written: 1799999995}, sev: "ok", text: "3 sites"},
		{name: "behind", stats: is(good), file: webdet.EdgeHTTP3{Seq: 5, Written: 1799999900}, sev: "warn", text: "has the sites with HTTP/3 4 and the daemon wrote 5"},
		{name: "lines it cannot read", stats: is(strings.Replace(good, `"left_out":0`, `"left_out":2`, 1)), file: webdet.EdgeHTTP3{Seq: 4}, sev: "warn", text: "2 sites do not offer"},
	} {
		edgeHealthGeoAsk = func(context.Context, int) (st edgenative.Stats, err error) {
			if x.stats != "" {
				if err := json.Unmarshal([]byte(x.stats), &st); err != nil {
					t.Fatal(err)
				}
			}
			return st, x.askErr
		}
		edgeHealthHTTP3File = func() (webdet.EdgeHTTP3, error) { return x.file, x.fileErr }
		if x.engine == "" {
			x.engine = "cfm-edge"
		}
		f := nativeHTTP3Finding(context.Background(), x.engine, now, &severityTracker{})
		if f["severity"] != x.sev || !strings.Contains(f["summary"].(string), x.text) {
			t.Errorf("%s: %v %v", x.name, f["severity"], f["summary"])
		}
	}
}
