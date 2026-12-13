package dnat

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/edgeengine"
	"cfm/internal/systemdunit"
)

func TestReloadPanelListenerService_PrimaryFailureDoesNotStartInactivePeer(t *testing.T) {
	origExec := execCommand
	origDetect := panelListenerServiceDetector
	t.Cleanup(func() {
		execCommand = origExec
		panelListenerServiceDetector = origDetect
	})

	withSecondEdgeProfile(t)
	panelListenerServiceDetector = func() string { return "cfm-edge" }
	var calls []string
	execCommand = func(name string, args ...string) *exec.Cmd {
		call := strings.TrimSpace(name + " " + strings.Join(args, " "))
		calls = append(calls, call)
		if strings.Contains(call, "edge2") {
			// This would succeed if the implementation incorrectly crossed over.
			return exec.Command("sh", "-c", "exit 0")
		}
		return exec.Command("sh", "-c", "exit 1")
	}

	err := reloadPanelListenerService()
	if err == nil {
		t.Fatal("expected the cfm-edge reload failure to be returned")
	}
	for _, call := range calls {
		if strings.Contains(call, "edge2") {
			t.Fatalf("must not start/reload inactive peer after cfm-edge failure, got %v", calls)
		}
	}
	if len(calls) != 2 {
		t.Fatalf("expected only the two cfm-edge reload candidates, got %v", calls)
	}
}

// virgo, 2026-11-23: a reload the edge refused fell through to
// `systemctl restart`, which stops the live edge (and, with a config the edge
// refuses, leaves it down while the web DNAT still points at it). A failed
// reload must be the error, never a restart.
func TestReloadPanelListenerService_FailedReloadNeverRestarts(t *testing.T) {
	origExec := execCommand
	origDetect := panelListenerServiceDetector
	t.Cleanup(func() {
		execCommand = origExec
		panelListenerServiceDetector = origDetect
	})
	for _, engine := range edgeengine.Names() {
		panelListenerServiceDetector = func() string { return engine }
		var calls []string
		execCommand = func(name string, args ...string) *exec.Cmd {
			call := strings.TrimSpace(name + " " + strings.Join(args, " "))
			calls = append(calls, call)
			if strings.Contains(call, "restart") || strings.Contains(call, "stop") || strings.Contains(call, "start") {
				return exec.Command("sh", "-c", "exit 0") // would "work" if tried
			}
			return exec.Command("sh", "-c", "exit 1") // the reload is refused
		}
		if err := reloadPanelListenerService(); err == nil {
			t.Fatalf("%s: a refused reload must be returned as an error", engine)
		}
		for _, call := range calls {
			if strings.Contains(call, "restart") || strings.Contains(call, " stop") || strings.Contains(call, " start") {
				t.Fatalf("%s: a failed reload must never restart/stop/start the edge, got %v", engine, calls)
			}
		}
	}
}

func TestReloadPanelListenerService_NoAuthoritativeServiceFailsWithoutGuessing(t *testing.T) {
	origExec := execCommand
	origDetect := panelListenerServiceDetector
	t.Cleanup(func() {
		execCommand = origExec
		panelListenerServiceDetector = origDetect
	})

	panelListenerServiceDetector = func() string { return "" }
	var calls []string
	execCommand = func(name string, args ...string) *exec.Cmd {
		calls = append(calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
		return exec.Command("sh", "-c", "exit 0")
	}

	err := reloadPanelListenerService()
	if err == nil {
		t.Fatal("expected unknown edge service to fail rather than start an edge arbitrarily")
	}
	if !strings.Contains(err.Error(), "no authoritative edge service ("+edgeengine.NameList()+")") {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected no reload commands when service is unknown, got %v", calls)
	}
}

func TestReloadPanelListenerService_AmbiguousActiveServicesReturnsClearError(t *testing.T) {
	origDetect := panelListenerServiceDetector
	t.Cleanup(func() { panelListenerServiceDetector = origDetect })
	panelListenerServiceDetector = func() string { return panelListenerServiceAmbiguous }

	err := reloadPanelListenerService()
	if err == nil {
		t.Fatalf("expected ambiguous listener service error")
	}
	if !strings.Contains(err.Error(), "ambiguous active panel listener services") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func writePanelListenerTestConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func withPanelServiceDetectionTest(t *testing.T, states map[string]systemdunit.Status, systemdAvailable bool, process string, paths []string) {
	t.Helper()
	origProbe := panelSystemdUnitProbe
	origProc := panelListenerProcessDetector
	origPaths := panelListenerChallengeConfigPaths
	panelSystemdUnitProbe = func(unit string) (systemdunit.Status, bool) {
		if !systemdAvailable {
			return systemdunit.Status{}, false
		}
		if st, ok := states[unit]; ok {
			return st, true
		}
		return systemdunit.Status{ActiveState: "inactive", EnabledState: "disabled"}, true
	}
	panelListenerProcessDetector = func() string { return process }
	panelListenerChallengeConfigPaths = paths
	t.Cleanup(func() {
		panelSystemdUnitProbe = origProbe
		panelListenerProcessDetector = origProc
		panelListenerChallengeConfigPaths = origPaths
	})
}

func TestDetectActivePanelListenerService_BothActiveIsAmbiguous(t *testing.T) {
	withSecondEdgeProfile(t)
	withPanelServiceDetectionTest(t, map[string]systemdunit.Status{
		"cfm-edge.service": {Active: true, Enabled: false, ActiveState: "active", EnabledState: "disabled"},
		"edge2.service":    {Active: true, Enabled: true, ActiveState: "active", EnabledState: "enabled"},
	}, true, "", nil)

	if got := detectActivePanelListenerService(); got != panelListenerServiceAmbiguous {
		t.Fatalf("service=%q, want ambiguous sentinel", got)
	}
}

func TestDetectActivePanelListenerService_BothActiveEnabledIsAmbiguous(t *testing.T) {
	withSecondEdgeProfile(t)
	withPanelServiceDetectionTest(t, map[string]systemdunit.Status{
		"cfm-edge.service": {Active: true, Enabled: true, ActiveState: "active", EnabledState: "enabled"},
		"edge2.service":    {Active: true, Enabled: true, ActiveState: "active", EnabledState: "enabled"},
	}, true, "", nil)

	if got := detectActivePanelListenerService(); got != panelListenerServiceAmbiguous {
		t.Fatalf("service=%q, want ambiguous sentinel", got)
	}
}

// cfm-edge alone is an ordinary edge to the resolver.
func TestDetectActivePanelListenerService_CfmEdgeActive(t *testing.T) {
	withPanelServiceDetectionTest(t, map[string]systemdunit.Status{
		"cfm-edge.service": {Active: true, Enabled: true, ActiveState: "active", EnabledState: "enabled"},
	}, true, "", nil)

	if got := detectActivePanelListenerService(); got != "cfm-edge" {
		t.Fatalf("service=%q, want cfm-edge", got)
	}
}

func TestDetectActivePanelListenerService_NoActiveUsesUniqueEnabledIntent(t *testing.T) {
	withPanelServiceDetectionTest(t, map[string]systemdunit.Status{
		"cfm-edge.service": {Active: false, Enabled: true, ActiveState: "inactive", EnabledState: "enabled"},
	}, true, "", nil)

	if got := detectActivePanelListenerService(); got != "cfm-edge" {
		t.Fatalf("service=%q, want enabled cfm-edge as intended edge", got)
	}
}

func TestDetectActivePanelListenerService_NoActiveDoesNotGuessFromConfig(t *testing.T) {
	tmp := t.TempDir()
	edgePath := filepath.Join(tmp, "etc/cfm-edge/cfm-panel-listeners.conf")
	writePanelListenerTestConfig(t, edgePath, `server { access_by_lua_file /var/lib/cfm/lua/cfm_panel.lua; }`)
	withPanelServiceDetectionTest(t, map[string]systemdunit.Status{}, true, "", []string{edgePath})

	if got := detectActivePanelListenerService(); got != "" {
		t.Fatalf("service=%q, want none instead of stale-config guess", got)
	}
}

func TestDetectActivePanelListenerService_NoSystemdFallsBackToProcess(t *testing.T) {
	withPanelServiceDetectionTest(t, nil, false, "cfm-edge", nil)
	if got := detectActivePanelListenerService(); got != "cfm-edge" {
		t.Fatalf("service=%q, want cfm-edge process fallback", got)
	}
}

// `service <edge> reload` working after `systemctl reload` failed is a reload
// done: the old loop compared c[2] ("reload") with the service and reported it
// failed.
func TestReloadPanelListenerService_ServiceReloadFallbackCounts(t *testing.T) {
	origExec := execCommand
	origDetect := panelListenerServiceDetector
	t.Cleanup(func() {
		execCommand = origExec
		panelListenerServiceDetector = origDetect
	})
	panelListenerServiceDetector = func() string { return "cfm-edge" }
	execCommand = func(name string, args ...string) *exec.Cmd {
		if name == "service" {
			return exec.Command("sh", "-c", "exit 0")
		}
		return exec.Command("sh", "-c", "exit 1")
	}
	if err := reloadPanelListenerService(); err != nil {
		t.Fatalf("a working `service cfm-edge reload` must count as the reload: %v", err)
	}
}

// A stopped (only enabled) edge cannot reload: the error says so, and nothing
// starts it.
func TestReloadPanelListenerService_StoppedEdgeSaysNotRunning(t *testing.T) {
	origExec := execCommand
	origDetect := panelListenerServiceDetector
	origProbe := panelSystemdUnitProbe
	origProc := panelListenerProcessDetector
	t.Cleanup(func() {
		execCommand = origExec
		panelListenerServiceDetector = origDetect
		panelSystemdUnitProbe = origProbe
		panelListenerProcessDetector = origProc
	})
	panelListenerServiceDetector = func() string { return "cfm-edge" }
	panelSystemdUnitProbe = func(string) (systemdunit.Status, bool) { return systemdunit.Status{}, true }
	panelListenerProcessDetector = func() string { return "" }
	execCommand = func(name string, args ...string) *exec.Cmd { return exec.Command("sh", "-c", "exit 1") }
	err := reloadPanelListenerService()
	if err == nil || !strings.Contains(err.Error(), "cfm-edge is not running") {
		t.Fatalf("want a not-running error, got %v", err)
	}
}

// withSecondEdgeProfile adds a fake second edge engine for the test, so the
// "more than one edge" rules (CLAUDE.md §5: count with > 1) stay covered now
// that cfm-edge is the only real engine.
func withSecondEdgeProfile(t *testing.T) {
	t.Helper()
	orig := edgeengine.Profiles
	edgeengine.Profiles = append(append([]edgeengine.Profile(nil), orig...), edgeengine.Profile{
		Name:            "edge2",
		Binaries:        []string{"/nonexistent/edge2"},
		Commands:        []string{"edge2"},
		ConfDir:         "/nonexistent/edge2/conf",
		PathMarker:      "/nonexistent/edge2/",
		MainConf:        "/nonexistent/edge2/conf/nginx.conf",
		LogDir:          "/nonexistent/edge2/logs",
		ConfigHookPaths: []string{"/nonexistent/edge2/conf/trusted_proxies.conf"},
		ProcessAliases:  []string{"edge2"},
	})
	t.Cleanup(func() { edgeengine.Profiles = orig })
}
