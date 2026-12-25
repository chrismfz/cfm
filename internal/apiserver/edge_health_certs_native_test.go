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

	"cfm/internal/sslcollector"
)

// nativeWorld stubs Check L's inputs: the index (v1, changed an hour ago),
// the snapshot and the native store, all healthy unless a case changes one.
func nativeWorld(t *testing.T, now time.Time) (nat *edgeNativeCertState, snap *[3]any, drop *bool) {
	t.Helper()
	restore := stubServedCertHealthy(t)
	t.Cleanup(restore)
	w := healthyCertWorld(t, now)
	edgeHealthCertIndex = func() (sslcollector.IndexView, bool) { return w.view, true }
	nat = &edgeNativeCertState{state: "ok", version: "v1", generation: 7}
	snap = &[3]any{"v1", true, true}
	drop = new(bool)
	*drop = true
	edgeHealthEdgeNativeCert = func(context.Context, int) (edgeNativeCertState, error) { return *nat, nil }
	edgeHealthSnapshotVersion = func() (string, bool, bool) {
		return snap[0].(string), snap[1].(bool), snap[2].(bool)
	}
	edgeHealthCertsDropIn = func() bool { return *drop }
	oShipped := edgeHealthCertsShipped
	t.Cleanup(func() { edgeHealthCertsShipped = oShipped })
	edgeHealthCertsShipped = func() bool { return false }
	return nat, snap, drop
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

func TestNativeFresh_BehindAWrittenVersionWarnsAfterTheThreshold(t *testing.T) {
	now := time.Now()
	nat, _, _ := nativeWorld(t, now)
	nat.version = "v0"
	// the index changed an hour ago (healthyCertWorld): past the threshold
	f := runL(now)
	if f["severity"] != "warn" || f["evidence"].(map[string]any)["native_behind"] != true {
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
	nat, snap, _ := nativeWorld(t, now)
	nat.version = "v0"
	snap[0] = "v0"
	f := runL(now)
	if f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("got %v", f)
	}
	if !strings.Contains(f["summary"].(string), "has not written") {
		t.Fatalf("summary: %v", f["summary"])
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
	if f := runL(now); f["severity"] != "warn" || f["evidence"].(map[string]any)["native_behind"] != true {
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
		{"", "unknown"}, {"none", "unknown"}, {"notconf", "warn"}, {"empty", "unknown"},
		{"bad", "warn"}, {"busy", "unknown"}, {"error", "unknown"},
	} {
		nat, _, _ := nativeWorld(t, now)
		nat.state = c.state
		if f := runL(now); f["severity"] != c.sev {
			t.Errorf("native=%q: got %v, want %s", c.state, f["severity"], c.sev)
		}
	}
}

func TestNativeFresh_OffOrNoEdge(t *testing.T) {
	now := time.Now()
	_, _, drop := nativeWorld(t, now)
	*drop = false
	if f := runL(now); f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("no drop-in: %v", f)
	}
	sev := severityTracker{}
	if f := nativeCertFreshFinding(context.Background(), "", now, &sev); f["severity"] != "ok" {
		t.Fatalf("no edge: %v", f)
	}
	*drop = true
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
		fmt.Fprint(w, "ready=1\nversion=abc\nnative=ok\nnative_version=abc\nnative_gen=42\nnative_callback=open\nlua_store=woken:breaker\n")
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	st, err := readEdgeNativeCertState(context.Background(), port)
	if err != nil || st.state != "ok" || st.version != "abc" || st.generation != 42 || st.luaStore != "woken:breaker" {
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

// phase 4a: an open breaker is a warn with every version equal; on and off
// are evidence only.
func TestNativeFresh_TheCallbacksBreaker(t *testing.T) {
	now := time.Now()
	nat, _, _ := nativeWorld(t, now)
	for _, c := range []struct{ state, sev string }{{"on", "ok"}, {"off", "ok"}, {"open", "warn"}} {
		nat.callback = c.state
		f := runL(now)
		if f["severity"] != c.sev || f["evidence"].(map[string]any)["native_callback"] != c.state {
			t.Errorf("%s: %v", c.state, f)
		}
		if c.sev == "warn" && !strings.Contains(f["next"].(string), "cfm edge certs native off") {
			t.Errorf("next: %v", f["next"])
		}
	}
}

// heldA is a version of the shrink guard's form.
var heldA = "held-" + strings.Repeat("a", 64)

// phase 4b (alone=on): the Lua's store sleeps, so a store that does not hold
// what it should costs new certificates now.
func TestNativeFresh_TheLuaStoreSleeps(t *testing.T) {
	now := time.Now()
	written, replaced := edgeHealthSnapshotWritten, edgeHealthSnapshotReplaced
	t.Cleanup(func() { edgeHealthSnapshotWritten, edgeHealthSnapshotReplaced = written, replaced })
	for _, c := range []struct {
		name, lua, state, native, snap string
		at                             time.Time
		sev, want                      string
	}{
		{"holds it", "asleep", "ok", "v1", "v1", now, "ok", "holds the daemon's version"},
		{"woken", "woken:breaker", "ok", "v1", "v1", now, "warn", "woken:breaker"},
		{"behind", "asleep", "ok", "v0", "v1", now, "critical", "are not served"},
		{"behind, awake Lua", "", "ok", "v0", "v1", now, "warn", "The Lua serves"},
		{"behind, a moment", "asleep", "ok", "v0", "v1", now.Add(-time.Hour + edgeHealthCertBehind/2), "ok", "not compared yet"},
		{"not written", "asleep", "ok", "v0", "v0", now, "warn", "not served until it is written"},
		{"not written, a moment", "asleep", "ok", "v0", "v0", now.Add(-time.Hour + edgeHealthCertBehind/2), "ok", "not compared"},
		{"not written, awake Lua", "", "ok", "v0", "v0", now, "ok", "not compared"},
		{"empty", "asleep", "empty", "", "v1", now, "warn", "self-signed"},
		{"held, not taken", "asleep", "ok", "v0", heldA, now, "critical", "over"},
	} {
		nat, snap, _ := nativeWorld(t, now)
		edgeHealthSnapshotWritten = func() time.Time { return time.Time{} }
		nat.luaStore, nat.state, nat.version, snap[0] = c.lua, c.state, c.native, c.snap
		f := runL(c.at)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) {
			t.Errorf("%s: %v", c.name, f)
		}
	}
	// a hold that ended just now: an old index, a new file
	nat, snap, _ := nativeWorld(t, now)
	nat.luaStore, nat.version, snap[0] = "asleep", heldA, "v1"
	edgeHealthSnapshotReplaced = func() time.Time { return now.Add(-2 * time.Second) }
	if f := runL(now); f["severity"] != "ok" || !strings.Contains(f["summary"].(string), "wrote it 2s ago") {
		t.Errorf("just written: %v", f)
	}
	edgeHealthSnapshotReplaced = func() time.Time { return now.Add(-edgeHealthCertBehind) }
	if f := runL(now); f["severity"] != "critical" {
		t.Errorf("written and not taken: %v", f)
	}
	// a worker without a reader slot
	nat.state, nat.version, nat.luaStore = "busy", "", "woken:no_slot"
	if f := runL(now); f["severity"] != "warn" || !strings.Contains(f["summary"].(string), "no_slot") {
		t.Errorf("no slot: %v", f)
	}
}

// Check J: the shrink guard's snapshot has a version of its own, which the
// edge reports while the Lua's store sleeps. It holds every name of the index.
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

// phase 4c (own=on): no Lua behind the native store, so what it cannot do
// nobody does.
func TestNativeFresh_Own(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name, own, state, native, callback string
		aside                              int
		sev, want, next                    string
	}{
		{"well", "on", "ok", "v1", "on", 0, "ok", "holds the daemon's version", ""},
		{"breaker", "breaker", "ok", "v1", "open", 0, "critical", "more than one pair", "own off"},
		{"empty", "empty", "empty", "", "on", 0, "critical", "cannot serve this node (own=on, empty)", "own off"},
		{"damaged", "damaged", "bad", "", "on", 0, "critical", "(own=on, damaged)", "own off"},
		{"empty, not yet said", "on", "empty", "", "on", 0, "warn", "no other store stands behind it", "few seconds"},
		{"not loaded", "on", "notconf", "", "on", 0, "warn", "workers", "reload the edge"},
		{"a pair aside", "on", "ok", "v1", "on", 1, "critical", "1 certificate pair(s) set aside", "sni="},
		{"no slot", "on", "busy", "", "on", 0, "warn", "without a reader slot", "each run asks one worker"},
		{"behind", "on", "ok", "v0", "on", 0, "critical", "are not served", "own off"},
	} {
		nat, _, _ := nativeWorld(t, now)
		nat.luaStore, nat.own, nat.state, nat.version, nat.callback, nat.aside = "asleep", c.own, c.state, c.native, c.callback, c.aside
		f := runL(now)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) || c.next != "" && !strings.Contains(f["next"].(string), c.next) {
			t.Errorf("%s: %v", c.name, f)
		}
		if f["evidence"].(map[string]any)["native_own"] != c.own {
			t.Errorf("%s: evidence %v", c.name, f["evidence"])
		}
		// step B: the same verdict, no native_lua_store line, no switch named
		nat.luaStore = ""
		edgeHealthCertsShipped = func() bool { return true }
		f = runL(now)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) {
			t.Errorf("%s, shipped: %v", c.name, f)
		}
		if next, _ := f["next"].(string); strings.Contains(next, "cfm edge certs") || strings.Contains(next, "native off") {
			t.Errorf("%s, shipped: names a switch: %q", c.name, next)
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
	if err != nil || st.own != "empty" || st.aside != 2 || !st.probe503 {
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
