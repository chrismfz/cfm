package dnat

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"cfm/internal/firewall"
)

type onBackend struct {
	firewall.Backend
	on, panelOn int
}

func (b *onBackend) DNATOn(string, string, int, int) error   { b.on++; return nil }
func (b *onBackend) DNATStatus(string, string) (bool, error) { return b.on > 0, nil }
func (b *onBackend) ListChainText(string, string, string) (string, error) {
	return "", errors.New("not in this test")
}
func (b *onBackend) PanelDNATOn(int) error { b.panelOn++; return nil }

func stubEdgeStore(t *testing.T, answers ...string) *int {
	t.Helper()
	oU, oW, oP := edgeStoreUnfit, edgeStoreWait, edgeStorePoll
	t.Cleanup(func() { edgeStoreUnfit, edgeStoreWait, edgeStorePoll = oU, oW, oP })
	edgeStoreWait, edgeStorePoll = 40*time.Millisecond, 5*time.Millisecond
	n := 0
	edgeStoreUnfit = func(int) string {
		a := answers[min(n, len(answers)-1)]
		n++
		return a
	}
	return &n
}

// A new node from nothing: no DNAT before the first certificate is loaded.
func TestDNATOnWaitsForTheCertificateStore(t *testing.T) {
	orig := webDNATIntentPath
	webDNATIntentPath = t.TempDir() + "/dnat_enabled"
	t.Cleanup(func() { webDNATIntentPath = orig })
	oldOut, oldErr := os.Stdout, os.Stderr
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = null, null
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr; null.Close() }()

	be := &onBackend{}
	stubEdgeStore(t, " native_own=empty")
	if rc := RunCLI([]string{"on"}, be); rc != 1 || be.on != 0 {
		t.Fatalf("an edge without a certificate: rc=%d DNATOn calls=%d", rc, be.on)
	}
	if on, present := LoadIntent(ScopeWeb); !present || !on {
		t.Fatalf("the intent must be kept for the failsafe: on=%v present=%v", on, present)
	}
	oPaths, oState, oDet, oExec := panelListenerChallengeConfigPaths, panelChallengeModeStatePath, panelListenerServiceDetector, execCommand
	defer func() {
		panelListenerChallengeConfigPaths, panelChallengeModeStatePath, panelListenerServiceDetector, execCommand = oPaths, oState, oDet, oExec
	}()
	panelListenerChallengeConfigPaths = nil
	panelChallengeModeStatePath = t.TempDir() + "/panel"
	panelListenerServiceDetector = func() string { return "cfm-edge" }
	execCommand = func(string, ...string) *exec.Cmd { return exec.Command("true") }
	if rc := RunCLI([]string{"cpanel", "on", "--priority", "-150"}, be); rc != 1 || be.panelOn != 0 {
		t.Fatalf("panel: rc=%d PanelDNATOn calls=%d", rc, be.panelOn)
	}
	if !loadPersistedPanelChallengeEnabled() || PanelStartupPriority() != -150 {
		t.Fatalf("panel: must be remembered with its priority, got %v %d", loadPersistedPanelChallengeEnabled(), PanelStartupPriority())
	}
	// loaded while it waits
	stubEdgeStore(t, " native_own=empty", " native_own=empty", "")
	if rc := RunCLI([]string{"on"}, be); rc != 0 || be.on != 1 {
		t.Fatalf("a store that loads in time: rc=%d calls=%d", rc, be.on)
	}
}

func TestReadEdgeStoreUnfit(t *testing.T) {
	status, body := 200, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{503, "ready=0\nversion=-\nprobe_503=1\nnative=empty\nnative_own=empty\nnative_aside=0\n", " native_own=empty"},
		{200, "ready=1\nnative=ok\nnative_own=on\n", ""},
		{200, "native_own=empty\n", ""}, // the status is the edge's word
		{503, "upstream down\n", ""},    // another 503: the failsafe's job
		{502, "native_own=empty\n", ""},
	} {
		status, body = tc.status, tc.body
		if got := readEdgeStoreUnfit(port); got != tc.want {
			t.Errorf("%d %q: %q, want %q", tc.status, tc.body, got, tc.want)
		}
	}
	srv.Close()
	if got := readEdgeStoreUnfit(port); got != "" {
		t.Errorf("no edge: %q", got)
	}
}
