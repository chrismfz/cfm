package apiserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgewaf"
)

const wafNativeFile = `{"version":1,"rules":[{"id":416},{"id":10044},{"id":402,"engine_min":2}]}`

// wafNativeWorld stubs Check M's inputs: the drop-in, the rules file, and a
// worker of an engine 1 that runs what is for it.
func wafNativeWorld(t *testing.T) (st *edgeNativeWAFState, rules string) {
	t.Helper()
	dir := t.TempDir()
	oDrop, oAsk, oPorts := edgeHealthWAFDropIn, edgeHealthEdgeNativeWAF, edgeHealthCertPorts
	t.Cleanup(func() { edgeHealthWAFDropIn, edgeHealthEdgeNativeWAF, edgeHealthCertPorts = oDrop, oAsk, oPorts })
	edgeHealthWAFDropIn = filepath.Join(dir, "cfm-waf.conf")
	rules = filepath.Join(dir, "cfm-waf.rules")
	for p, s := range map[string]string{edgeHealthWAFDropIn: "# x\ncfm_waf_rules " + rules + ";\n", rules: wafNativeFile} {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st = &edgeNativeWAFState{state: "ok", engine: 1, loaded: map[int]bool{416: true, 10044: true}}
	edgeHealthEdgeNativeWAF = func(_ context.Context, _ int, set string, ids []int) (edgeNativeWAFState, error) {
		want, _ := edgewaf.Parse([]byte(wafNativeFile))
		if set != want.Set() || edgewaf.IDs(ids) != "416,10044,402" {
			t.Errorf("asked for set %s ids %v", set, ids)
		}
		return *st, nil
	}
	return st, rules
}

func runM(now time.Time) map[string]any {
	sev := severityTracker{}
	return nativeWAFRulesFinding(context.Background(), "cfm-edge", now, &sev)
}

func wantM(t *testing.T, name string, f map[string]any, sev, text string) {
	t.Helper()
	if f["check"] != "waf-native-rules" || f["severity"] != sev || !strings.Contains(f["summary"].(string), text) {
		t.Errorf("%s: got %v %q, want %s %q", name, f["severity"], f["summary"], sev, text)
	}
}

func TestWAFNativeRules(t *testing.T) {
	late := time.Now().Add(edgeHealthReloadGrace + time.Minute)
	st, rules := wafNativeWorld(t)
	f := runM(late)
	wantM(t, "engine 1, 402 for engine 2", f, "ok", "(2 of 3); for a newer cfm-edge, so its engine does not run them: 402")

	st.engine = 2
	wantM(t, "engine 2 without 402", runM(late), "warn", "left out rules it should run: 402")
	st.loaded[402] = true
	wantM(t, "engine 2, all", runM(late), "ok", "(3 of 3)")
	// the engine had no answer, for a reason of ours
	st.silent = map[string]int{"body": 19, "request": 19}
	f = runM(late)
	wantM(t, "a few around a reload", f, "ok", "(3 of 3); no answer in this hour and the last for 19 requests")
	if f["evidence"].(map[string]any)["no_answer"] == nil {
		t.Errorf("a few: evidence %v", f["evidence"])
	}
	st.silent = map[string]int{"body": 20, "rules": 1}
	f = runM(late)
	wantM(t, "bodies", f, "warn", "20 bodies it said nothing of")
	wantM(t, "rules", f, "warn", "for 1 requests with rules it did not report, and for 20 bodies")
	st.silent = map[string]int{"judge": 1}
	wantM(t, "the judge fell over", runM(late), "warn", "for 1 requests on which the engine's judge fell over")
	st.silent = map[string]int{"verdict": 19}
	wantM(t, "a few without a verdict", runM(late), "ok", "19 requests without a verdict")
	st.silent = map[string]int{"verdict": 20, "rules": 1}
	wantM(t, "no verdict", runM(late), "critical", "20 requests without a verdict, which passed uninspected")
	// counts and kinds of another version
	st.silent, st.silentBad = map[string]int{"new": 5000}, true
	f = runM(late)
	wantM(t, "cannot be read", f, "unknown", "cannot be read")
	if s, _ := f["evidence"].(map[string]any)["no_answer"].(map[string]int); s["new"] != 5000 {
		t.Errorf("a kind this does not know: evidence %v", f["evidence"])
	}
	st.silent, st.silentBad = nil, false
	f = runM(late)
	wantM(t, "a Lua that does not count", f, "ok", "(3 of 3)")
	if f["evidence"].(map[string]any)["no_answer"] != "not reported" {
		t.Errorf("not reported: evidence %v", f["evidence"])
	}
	st.silent = map[string]int{"judge": 9}
	delete(st.loaded, 402)
	f = runM(late)
	wantM(t, "a rule left out, and no answers", f, "warn", "left out rules it should run: 402")
	wantM(t, "a rule left out, and no answers", f, "warn", "9 requests on which the engine's judge fell over")
	st.silent = nil
	st.engine = 1
	delete(st.loaded, 402)
	delete(st.loaded, 416)
	wantM(t, "416 left out", runM(late), "warn", "left out rules it should run: 416")

	// none of the file's rules: a load that is pending, then one that is not
	st.loaded = nil
	f = runM(time.Now())
	wantM(t, "just installed", f, "ok", "not compared yet")
	if f["evidence"].(map[string]any)["measured"] != false {
		t.Errorf("just installed: evidence %v", f["evidence"])
	}
	wantM(t, "none, and it does not say of another version", runM(late), "critical", "no WAF rule runs")
	st.other = 2
	wantM(t, "another version", runM(late), "warn", "still decide by another version of the file")
	st.other = 0

	st.state = "none"
	wantM(t, "no engine", runM(late), "critical", "no native WAF engine")
	st.state = ""
	wantM(t, "an old config", runM(late), "unknown", "does not report")
	st.state, st.engine = "ok", 0
	wantM(t, "no version", runM(late), "unknown", "does not report")

	edgeHealthEdgeNativeWAF = func(context.Context, int, string, []int) (edgeNativeWAFState, error) {
		return edgeNativeWAFState{}, errors.New("refused")
	}
	wantM(t, "no answer", runM(late), "unknown", "cannot ask")

	if err := os.WriteFile(rules, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantM(t, "a broken file", runM(late), "warn", "CFM cannot tell which rules")
	if err := os.Remove(rules); err != nil {
		t.Fatal(err)
	}
	wantM(t, "no file", runM(late), "warn", "the next reload loads no rule")
}

func TestWAFNativeRules_OnlyNewer(t *testing.T) {
	_, rules := wafNativeWorld(t)
	if err := os.WriteFile(rules, []byte(`{"rules":[{"id":402,"engine_min":2}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	edgeHealthEdgeNativeWAF = func(context.Context, int, string, []int) (edgeNativeWAFState, error) {
		return edgeNativeWAFState{state: "ok", engine: 1}, nil
	}
	wantM(t, "nothing for engine 1", runM(time.Now()), "critical", "runs nothing")
	if err := os.WriteFile(rules, []byte(`{"rules":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	wantM(t, "an empty file", runM(time.Now()), "critical", "holds no rule")
}

func TestWAFNativeRules_OffOrNoEdge(t *testing.T) {
	wafNativeWorld(t)
	edgeHealthEdgeNativeWAF = func(context.Context, int, string, []int) (edgeNativeWAFState, error) {
		t.Error("the edge was asked")
		return edgeNativeWAFState{}, nil
	}
	sev := severityTracker{}
	wantM(t, "no edge", nativeWAFRulesFinding(context.Background(), "", time.Now(), &sev), "ok", "no cfm-edge")
	if err := os.WriteFile(edgeHealthWAFDropIn, []byte("# cfm_waf_rules /x;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantM(t, "a comment", runM(time.Now()), "critical", "is off")
	if err := os.WriteFile(edgeHealthWAFDropIn, []byte("cfm_waf_rules /x /y;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantM(t, "a directive it cannot read", runM(time.Now()), "unknown", "cannot tell from")
	if err := os.Remove(edgeHealthWAFDropIn); err != nil {
		t.Fatal(err)
	}
	wantM(t, "no drop-in", runM(time.Now()), "critical", "is off")
	// a drop-in that cannot be read is unknown, never off
	if err := os.Mkdir(edgeHealthWAFDropIn, 0o755); err != nil {
		t.Fatal(err)
	}
	wantM(t, "unreadable", runM(time.Now()), "unknown", "cannot read")
}

func TestReadEdgeNativeWAFState(t *testing.T) {
	body, status := "", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// undecoded, as the Lua reads it
		if r.URL.Path != "/__ssl_debug" || r.URL.RawQuery != "waf_set=0123456789ab&waf_ids=416,402" {
			t.Errorf("asked %s", r.URL)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ask := func() (edgeNativeWAFState, error) {
		return readEdgeNativeWAFState(context.Background(), port, "0123456789ab", []int{416, 402})
	}
	body = "ready=1\nversion=v1\nnative=ok\nwaf=ok\nwaf_engine=1\nwaf_loaded=416\n"
	if st, err := ask(); err != nil || st.state != "ok" || st.engine != 1 || !st.loaded[416] || st.loaded[402] {
		t.Errorf("%+v %v", st, err)
	}
	if st, _ := ask(); st.silent != nil {
		t.Errorf("not reported: %v", st.silent)
	}
	body = "waf=ok\nwaf_engine=1\nwaf_loaded=416\nwaf_silent=body:3,rules:12,new:4\n"
	if st, err := ask(); err != nil || st.silentBad || len(st.silent) != 3 || st.silent["body"] != 3 || st.silent["rules"] != 12 {
		t.Errorf("silent: %+v %v", st, err)
	}
	body = "waf=ok\nwaf_engine=1\nwaf_loaded=416\nwaf_silent=body:3,rules:1e+15,x y:4\n"
	if st, err := ask(); err != nil || !st.silentBad || len(st.silent) != 1 || st.silent["body"] != 3 {
		t.Errorf("counts it cannot read: %+v %v", st, err)
	}
	body = "ready=1\nversion=v1\nwaf=ok\nwaf_engine=1\nwaf_loaded=\nwaf_other=3\nwaf_silent=-\n"
	if st, err := ask(); err != nil || st.state != "ok" || st.other != 3 || len(st.loaded) != 0 || st.silent == nil || len(st.silent) != 0 || st.silentBad {
		t.Errorf("none loaded: %+v %v", st, err)
	}
	body = "ready=1\nversion=v1\n"
	if st, err := ask(); err != nil || st.state != "" {
		t.Errorf("an old config: %+v %v", st, err)
	}
	status = 403
	if _, err := ask(); err == nil {
		t.Error("a 403 is not an answer")
	}
}
