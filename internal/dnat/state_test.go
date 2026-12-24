package dnat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPersistAndLoadIntentWeb(t *testing.T) {
	dir := t.TempDir()
	orig := webDNATIntentPath
	webDNATIntentPath = filepath.Join(dir, "dnat_enabled")
	t.Cleanup(func() { webDNATIntentPath = orig })

	if _, present := LoadIntent(ScopeWeb); present {
		t.Fatalf("expected no intent file initially")
	}

	if err := PersistIntent(ScopeWeb, true); err != nil {
		t.Fatalf("persist ON: %v", err)
	}
	enabled, present := LoadIntent(ScopeWeb)
	if !present || !enabled {
		t.Fatalf("expected ON intent, got enabled=%v present=%v", enabled, present)
	}

	if err := PersistIntent(ScopeWeb, false); err != nil {
		t.Fatalf("persist OFF: %v", err)
	}
	enabled, present = LoadIntent(ScopeWeb)
	if !present || enabled {
		t.Fatalf("expected OFF intent, got enabled=%v present=%v", enabled, present)
	}

	b, err := os.ReadFile(webDNATIntentPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.TrimSpace(string(b)) != "0" {
		t.Fatalf("unexpected file content %q", string(b))
	}
}

func TestPersistAndLoadIntentCPanel(t *testing.T) {
	dir := t.TempDir()
	orig := panelChallengeEnabledStatePath
	panelChallengeEnabledStatePath = filepath.Join(dir, "panel_challenge_enabled")
	panelChallengeModeStatePath = panelChallengeEnabledStatePath
	t.Cleanup(func() {
		panelChallengeEnabledStatePath = orig
		panelChallengeModeStatePath = orig
	})

	if err := PersistIntent(ScopeCPanel, true); err != nil {
		t.Fatalf("persist ON: %v", err)
	}
	enabled, present := LoadIntent(ScopeCPanel)
	if !present || !enabled {
		t.Fatalf("expected ON intent, got enabled=%v present=%v", enabled, present)
	}
}

func TestPanelStartupPriorityPreference(t *testing.T) {
	dir := t.TempDir()
	orig := panelDNATPriorityPath
	panelDNATPriorityPath = filepath.Join(dir, "dnat_panel_priority")
	t.Cleanup(func() { panelDNATPriorityPath = orig })

	// No file, no env → default -101.
	if _, ok := LoadPanelPriority(); ok {
		t.Fatalf("expected LoadPanelPriority absent initially")
	}
	t.Setenv("NFT_PANEL_DNAT_PRIORITY", "")
	if got := PanelStartupPriority(); got != defaultPanelDNATPriority {
		t.Fatalf("default: got %d want %d", got, defaultPanelDNATPriority)
	}

	// Env override with a negative value must be honored (getenvInt
	// would have rejected it as <=0). This is the bug we are guarding
	// against — the original code silently fell back to -101.
	t.Setenv("NFT_PANEL_DNAT_PRIORITY", "-99")
	if got := PanelStartupPriority(); got != -99 {
		t.Fatalf("env override: got %d want -99", got)
	}

	// Persisted state must win over env override (it represents the
	// operator's last explicit CLI choice).
	if err := PersistPanelPriority(-99); err != nil {
		t.Fatalf("persist: %v", err)
	}
	t.Setenv("NFT_PANEL_DNAT_PRIORITY", "-101")
	if got := PanelStartupPriority(); got != -99 {
		t.Fatalf("persisted wins: got %d want -99", got)
	}
	n, ok := LoadPanelPriority()
	if !ok || n != -99 {
		t.Fatalf("LoadPanelPriority: got (%d,%v) want (-99,true)", n, ok)
	}
}

func TestProbeEdgeHealthyOK(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != edgeHealthPath {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ready=1\nversion=test\n"))
	}))
	t.Cleanup(plain.Close)
	tls1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	t.Cleanup(tls1.Close)

	plainPort := mustHostPort(t, plain.URL)
	tlsPort := mustHostPort(t, tls1.URL)

	ports := []EdgePort{
		{Port: plainPort, TLS: false, Healthz: true},
		{Port: tlsPort, TLS: true, Healthz: true},
	}
	ok, reason := probeEdgeHealthy(context.Background(), ScopeWeb, ports)
	if !ok {
		t.Fatalf("expected probe ok, got reason=%q", reason)
	}
	if pr := GetLastProbe(ScopeWeb); !pr.OK {
		t.Fatalf("expected last probe ok, got %+v", pr)
	}
}

func TestProbeEdgeHealthyHTTPStatusFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	t.Cleanup(srv.Close)
	port := mustHostPort(t, srv.URL)

	ok, reason := probeEdgeHealthy(context.Background(), ScopeWeb, []EdgePort{
		{Port: port, TLS: false, Healthz: true},
	})
	if ok {
		t.Fatalf("expected probe fail")
	}
	if !strings.Contains(reason, "status=500") {
		t.Fatalf("expected reason to mention status=500, got %q", reason)
	}
}

func TestProbeEdgeHealthyTCPFail(t *testing.T) {
	ok, reason := probeEdgeHealthy(context.Background(), ScopeWeb, []EdgePort{
		{Port: 1, TLS: false, Healthz: true},
	})
	if ok {
		t.Fatalf("expected probe fail")
	}
	if !strings.HasPrefix(reason, "tcp:") {
		t.Fatalf("expected reason to start with tcp:, got %q", reason)
	}
}

func TestLogTransitionRecordsLast(t *testing.T) {
	transitionMu.Lock()
	transitions = map[DNATScope]LastTransition{}
	transitionMu.Unlock()

	LogTransition(ScopeWeb, "ON", "manual", "")
	lt := GetLastTransition(ScopeWeb)
	if lt.State != "ON" || lt.Action != "manual" {
		t.Fatalf("unexpected last transition: %+v", lt)
	}
	if lt.At.IsZero() {
		t.Fatalf("expected non-zero timestamp")
	}

	LogTransition(ScopeWeb, "OFF", "failsafe-off", "tcp:127.0.0.1:9080 err=refused")
	lt = GetLastTransition(ScopeWeb)
	if lt.State != "OFF" || lt.Action != "failsafe-off" || !strings.Contains(lt.Reason, "refused") {
		t.Fatalf("unexpected last transition: %+v", lt)
	}
}

func mustHostPort(t *testing.T, url string) int {
	t.Helper()
	url = strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	parts := strings.Split(url, ":")
	if len(parts) != 2 {
		t.Fatalf("unexpected URL %q", url)
	}
	p, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("port parse: %v", err)
	}
	return p
}


// own=on (phase 4c): the edge's 503 names why, and a wrong certificate on
// every name fails a probe the edge itself passes.
func TestProbeEdgeHealthy_CertificateStore(t *testing.T) {
	status, body := 503, "ready=1\nversion=-\nprobe_503=1\nnative=empty\nnative_own=empty\nnative_aside=0\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	ports := []EdgePort{{Port: port, Healthz: true}}
	t.Cleanup(func() { SetServedCertsWrong("") })
	if ok, r := probeEdgeHealthy(context.Background(), ScopeWeb, ports); ok || !strings.HasSuffix(r, "status=503 native_own=empty") {
		t.Errorf("503: %v %q", ok, r)
	}
	body = "native_own=\x1b[31m\n"
	if ok, r := probeEdgeHealthy(context.Background(), ScopeWeb, ports); ok || !strings.HasSuffix(r, "status=503") {
		t.Errorf("another body: %v %q", ok, r)
	}
	status = 200
	SetServedCertsWrong("served certificates: all wrong")
	if ok, r := probeEdgeHealthy(context.Background(), ScopeWeb, ports); ok || r != "served certificates: all wrong" {
		t.Errorf("wrong certificates: %v %q", ok, r)
	}
	// a daemon restart: the memory is gone, the file is not
	servedCertsWrong.Store(nil)
	if r := LoadServedCertsWrong(); r != "served certificates: all wrong" || ServedCertsWrong() != r {
		t.Errorf("after a restart: %q", r)
	}
	SetServedCertsWrong("")
	if r := LoadServedCertsWrong(); r != "" {
		t.Errorf("cleared, and still on disk: %q", r)
	}
	if ok, r := probeEdgeHealthy(context.Background(), ScopeWeb, ports); !ok {
		t.Errorf("cleared: %q", r)
	}
}
