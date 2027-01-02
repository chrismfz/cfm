package dnat

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func withPanelListenerService(t *testing.T, service string, paths []string) {
	t.Helper()
	oldDetector := panelListenerServiceDetector
	oldPaths := panelListenerChallengeConfigPaths
	t.Cleanup(func() {
		panelListenerServiceDetector = oldDetector
		panelListenerChallengeConfigPaths = oldPaths
	})
	panelListenerServiceDetector = func() string { return service }
	if paths != nil {
		panelListenerChallengeConfigPaths = paths
	}
}

func TestOrderedPanelListenerConfigPathsPrefersOnlyActiveService(t *testing.T) {
	edgeConf := "/etc/cfm-edge/cfm-panel-listeners.conf"
	fallback := "configs/cfm-panel-listeners.conf.in"
	paths := []string{edgeConf, fallback}

	cases := []struct {
		name string
		svc  string
		want []string
	}{
		{"cfm-edge active", "cfm-edge", []string{edgeConf}},
		{"ambiguous has no authoritative config", panelListenerServiceAmbiguous, nil},
		{"no service keeps only neutral fallback", "", []string{fallback}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withPanelListenerService(t, tc.svc, paths)
			got := orderedPanelListenerConfigPaths()
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The live edge's own listeners are read, and no other engine's: also where it has none.
func TestPanelGuardIsTheLiveEdges(t *testing.T) {
	withSecondEdgeProfile(t)
	tmp := t.TempDir()
	edgeConf := tmp + "/etc/cfm-edge/cfm-panel-listeners.conf"
	otherConf := tmp + "/nonexistent/edge2/conf/cfm-panel-listeners.conf"
	if err := os.MkdirAll(filepath.Dir(edgeConf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edgeConf, []byte("cfm_flow panel 2083 $cfm_panel_mode;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(edgeConf), "cfm-panel.conf"), []byte("12083 off;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withPanelListenerService(t, "edge2", []string{edgeConf, otherConf})
	if g := panelGuardFromPaths(orderedPanelListenerConfigPaths()); g.Path != "" || len(PanelGuardWarnings()) != 0 {
		t.Fatalf("edge2 active, without a configuration: %+v", g)
	}
	withPanelListenerService(t, "cfm-edge", []string{edgeConf, otherConf})
	if got := PanelGuardWarnings(); len(got) != 1 || !strings.HasPrefix(got[0], "straight to the panel, without the WAF, a ban or the challenge: 2083 (") {
		t.Fatalf("cfm-edge active: %v", got)
	}
}
