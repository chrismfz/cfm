package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgecerts"
	"cfm/internal/sslcollector"
)

// nativeWorld stubs Check L's inputs: the index (v1, changed an hour ago),
// the snapshot and the native store, all healthy unless a case changes one.
func nativeWorld(t *testing.T, now time.Time) (nat *edgeNativeCertState, snap *[3]any) {
	t.Helper()
	restore := stubServedCertHealthy(t)
	t.Cleanup(restore)
	w := healthyCertWorld(t, now)
	edgeHealthCertIndex = func() (sslcollector.IndexView, bool) { return w.view, true }
	nat = &edgeNativeCertState{state: "ok", version: "v1", generation: 7, own: "on"}
	snap = &[3]any{"v1", true, true}
	edgeHealthEdgeNativeCert = func(context.Context, int) (edgeNativeCertState, error) { return *nat, nil }
	edgeHealthSnapshotVersion = func() (string, bool, bool) {
		return snap[0].(string), snap[1].(bool), snap[2].(bool)
	}
	return nat, snap
}

func runL(now time.Time) map[string]any {
	sev := severityTracker{}
	return nativeCertFreshFinding(context.Background(), "cfm-edge", now, &sev)
}

func TestNativeFresh_SameVersionIsOK(t *testing.T) {
	now := time.Now()
	nativeWorld(t, now)
	f := runL(now)
	if f["severity"] != "ok" || f["check"] != "certs-native-fresh" {
		t.Fatalf("got %v", f)
	}
	if f["evidence"].(map[string]any)["native_generation"] != uint64(7) {
		t.Fatalf("evidence: %v", f["evidence"])
	}
}

func TestNativeFresh_BehindAWrittenVersionIsCriticalAfterTheThreshold(t *testing.T) {
	now := time.Now()
	nat, _ := nativeWorld(t, now)
	nat.version = "v0"
	// the index changed an hour ago (healthyCertWorld): past the threshold
	f := runL(now)
	if f["severity"] != "critical" || f["evidence"].(map[string]any)["native_behind"] != true {
		t.Fatalf("got %v", f)
	}
	if !strings.Contains(f["summary"].(string), "v0") {
		t.Fatalf("summary: %v", f["summary"])
	}
	// within the threshold: not compared yet
	f = runL(now.Add(-time.Hour + edgeHealthCertBehind/2))
	if f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("within the threshold: %v", f)
	}
}

func TestNativeFresh_AnUnwrittenVersionIsNotTheStores(t *testing.T) {
	now := time.Now()
	nat, snap := nativeWorld(t, now)
	nat.version = "v0"
	snap[0] = "v0"
	f := runL(now)
	if f["severity"] != "warn" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("got %v", f)
	}
	if !strings.Contains(f["summary"].(string), "has not written") || !strings.Contains(f["summary"].(string), "not served until it is written") {
		t.Fatalf("summary: %v", f["summary"])
	}
	// a moment after the index changed a write is on its way
	if f := runL(now.Add(-time.Hour + edgeHealthCertBehind/2)); f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("a moment: %v", f)
	}
	// a held snapshot has a version of its own: warn (many names were lost),
	// and behind when the store does not take it
	held := "held-" + strings.Repeat("0a", 32)
	nat.version, snap[0] = held, held
	oW := edgeHealthSnapshotWritten
	defer func() { edgeHealthSnapshotWritten = oW }()
	edgeHealthSnapshotWritten = func() time.Time { return now.Add(-time.Minute) }
	if f := runL(now); f["severity"] != "warn" || !strings.Contains(f["summary"].(string), "lost many names") || f["evidence"].(map[string]any)["measured"] != nil {
		t.Fatalf("held: %v", f)
	}
	nat.version = "v0"
	if f := runL(now); f["evidence"].(map[string]any)["measured"] != false || f["evidence"].(map[string]any)["native_behind"] != nil {
		t.Fatalf("held, store on another: %v", f)
	}
	edgeHealthSnapshotWritten = func() time.Time { return now.Add(-edgeHealthCertBehind) }
	if f := runL(now); f["severity"] != "critical" || f["evidence"].(map[string]any)["native_behind"] != true {
		t.Fatalf("held, store behind: %v", f)
	}
	// an unreadable snapshot is unknown, never ok
	snap[2] = false
	if f := runL(now); f["severity"] != "unknown" {
		t.Fatalf("unreadable snapshot: %v", f)
	}
}

func TestNativeFresh_StatesThatCompareNothing(t *testing.T) {
	now := time.Now()
	for _, c := range []struct{ state, sev string }{
		{"", "unknown"}, {"none", "unknown"}, {"notconf", "warn"}, {"empty", "warn"},
		{"bad", "warn"}, {"busy", "warn"}, {"error", "unknown"},
		{"ok", "warn"}, // loaded, but it does not say own=on
	} {
		nat, _ := nativeWorld(t, now)
		nat.state, nat.own = c.state, ""
		if f := runL(now); f["severity"] != c.sev {
			t.Errorf("native=%q: got %v, want %s", c.state, f["severity"], c.sev)
		}
	}
}

func TestNativeFresh_NoEdge(t *testing.T) {
	now := time.Now()
	nativeWorld(t, now)
	sev := severityTracker{}
	if f := nativeCertFreshFinding(context.Background(), "", now, &sev); f["severity"] != "ok" {
		t.Fatalf("no edge: %v", f)
	}
	edgeHealthEdgeNativeCert = func(context.Context, int) (edgeNativeCertState, error) {
		return edgeNativeCertState{}, errors.New("refused")
	}
	if f := runL(now); f["severity"] != "unknown" {
		t.Fatalf("unreachable: %v", f)
	}
}

func TestReadEdgeNativeCertState_ParsesTheEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__ssl_debug" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "ready=1\nversion=abc\nnative=ok\nnative_version=abc\nnative_gen=42\nnative_callback=on\nnative_own=on\nnative_aside=1\n")
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	st, err := readEdgeNativeCertState(context.Background(), port)
	if err != nil || st.state != "ok" || st.version != "abc" || st.generation != 42 || st.own != "on" || st.aside != 1 {
		t.Fatalf("got %+v %v", st, err)
	}
	// an older config: no native lines at all
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ready=1\nversion=abc\n")
	}))
	defer srv2.Close()
	port2, _ := strconv.Atoi(srv2.URL[strings.LastIndex(srv2.URL, ":")+1:])
	st, err = readEdgeNativeCertState(context.Background(), port2)
	if err != nil || st.state != "" {
		t.Fatalf("older config: %+v %v", st, err)
	}
	// a hostile value is cut to "-"
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "native=ok\nnative_version=\x1b[31mred\n")
	}))
	defer srv3.Close()
	port3, _ := strconv.Atoi(srv3.URL[strings.LastIndex(srv3.URL, ":")+1:])
	if st, _ := readEdgeNativeCertState(context.Background(), port3); st.version != "-" {
		t.Fatalf("hostile version kept: %q", st.version)
	}
}

// heldA is a version of the shrink guard's form.
var heldA = "held-" + strings.Repeat("a", 64)

// A hold that ended just now: an old index, a new file.
func TestNativeFresh_AFileJustReplaced(t *testing.T) {
	now := time.Now()
	replaced := edgeHealthSnapshotReplaced
	t.Cleanup(func() { edgeHealthSnapshotReplaced = replaced })
	nat, _ := nativeWorld(t, now)
	nat.version = heldA
	edgeHealthSnapshotReplaced = func() time.Time { return now.Add(-2 * time.Second) }
	if f := runL(now); f["severity"] != "ok" || !strings.Contains(f["summary"].(string), "wrote it 2s ago") {
		t.Errorf("just written: %v", f)
	}
	edgeHealthSnapshotReplaced = func() time.Time { return now.Add(-edgeHealthCertBehind) }
	if f := runL(now); f["severity"] != "critical" {
		t.Errorf("written and not taken: %v", f)
	}
}

// Check J: the shrink guard's snapshot has a version of its own, which the
// edge reports. It holds every name of the index.
func TestServedCert_AHeldSnapshotIsNotBehind(t *testing.T) {
	now := time.Now()
	t.Cleanup(stubServedCertHealthy(t))
	snap := heldA
	edgeHealthSnapshotVersion = func() (string, bool, bool) { return snap, true, true }
	edgeHealthEdgeCertVersion = func(context.Context, int) (bool, string, error) { return true, heldA, nil }
	if f := runJ(now); f["severity"] != "ok" || f["evidence"].(map[string]any)["edge_behind"] != nil {
		t.Errorf("held: %v", f)
	}
	snap = "held-" + strings.Repeat("b", 64) // an older one than the file's: behind
	if f := runJ(now); f["evidence"].(map[string]any)["edge_behind"] != true {
		t.Errorf("another held one: %v", f)
	}
	replaced := edgeHealthSnapshotReplaced
	t.Cleanup(func() { edgeHealthSnapshotReplaced = replaced })
	edgeHealthSnapshotReplaced = func() time.Time { return now.Add(-2 * time.Second) }
	snap = "v1" // the hold ended, 2 s ago
	if f := runJ(now); f["severity"] != "ok" || f["evidence"].(map[string]any)["edge_behind"] != nil {
		t.Errorf("the hold just ended: %v", f)
	}
}

// Nothing stands behind the store, so what it cannot do nobody does.
func TestNativeFresh_Own(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name, own, state, native string
		aside                    int
		sev, want, next          string
	}{
		{"well", "on", "ok", "v1", 0, "ok", "holds the daemon's version", ""},
		{"breaker", "breaker", "ok", "v1", 0, "critical", "more than one pair", "restart cfm-edge"},
		{"empty", "empty", "empty", "", 0, "critical", "cannot serve this node (empty)", "2026.12.25-1.195219"},
		{"damaged", "damaged", "bad", "", 0, "critical", "(damaged)", "2026.12.25-1.195219"},
		{"empty, not yet said", "on", "empty", "", 0, "warn", "no other stands behind it", "few seconds"},
		{"not loaded", "on", "notconf", "", 0, "warn", "workers", "reload the edge"},
		{"a pair aside", "on", "ok", "v1", 1, "critical", "1 certificate pair(s) set aside", "sni="},
		{"no slot", "on", "busy", "", 0, "warn", "without a reader slot", "each run asks one worker"},
		{"behind", "on", "ok", "v0", 0, "critical", "are not served", "cfm_certs_shadow"},
	} {
		nat, _ := nativeWorld(t, now)
		nat.own, nat.state, nat.version, nat.aside = c.own, c.state, c.native, c.aside
		f := runL(now)
		next, _ := f["next"].(string)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) || !strings.Contains(next, c.next) {
			t.Errorf("%s: %v", c.name, f)
		}
		if f["evidence"].(map[string]any)["native_own"] != c.own {
			t.Errorf("%s: evidence %v", c.name, f["evidence"])
		}
		if strings.Contains(strings.ReplaceAll(next, edgecerts.WayBack, ""), "cfm edge certs") {
			t.Errorf("%s: names a switch that is gone: %q", c.name, next)
		}
	}
}

// /__ssl_debug's 503 is an answer only with own=on's own line in it.
func TestSslDebug503(t *testing.T) {
	body := "ready=1\nversion=abc\nprobe_503=1\nnative=empty\nnative_own=empty\nnative_aside=2\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	st, err := readEdgeNativeCertState(context.Background(), port)
	if err != nil || st.own != "empty" || st.aside != 2 {
		t.Errorf("got %+v %v", st, err)
	}
	if ready, ver, err := readEdgeCertVersion(context.Background(), port); err != nil || !ready || ver != "abc" {
		t.Errorf("version: %v %q %v", ready, ver, err)
	}
	body = "<html>503</html>"
	if _, err := readEdgeNativeCertState(context.Background(), port); err == nil {
		t.Error("another 503 was read as an answer")
	}
	if _, _, err := readEdgeCertVersion(context.Background(), port); err == nil {
		t.Error("another 503 was read as a version")
	}
}
