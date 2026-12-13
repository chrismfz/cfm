package edgelog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/edgeengine"
)

// The suite does not depend on which edge (if any) runs on the test host.
func TestMain(m *testing.M) {
	activeLogDir = func() string { return "" }
	os.Exit(m.Run())
}

// writeAt writes a log file with the given mtime.
func writeAt(t *testing.T, path string, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("2026/12/06 21:00:00 [warn] line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// earth, 2026-12-06: a cPanel ea-nginx origin writes /var/log/nginx/error.log
// as often as cfm-edge writes its own, so mtime alone flipped the default
// between them. With the active engine known, its log comes first even when
// the other one is fresher.
func TestAvailableFrom_ActiveEngineLogFirst(t *testing.T) {
	root := t.TempDir()
	edge := filepath.Join(root, "cfm-edge", "error.log")
	origin := filepath.Join(root, "nginx", "error.log")
	stale := filepath.Join(root, "openresty", "error.log")
	writeAt(t, edge, time.Unix(1_800_000_000, 0))
	writeAt(t, origin, time.Unix(1_800_000_100, 0)) // fresher than the edge's
	writeAt(t, stale, time.Unix(1_700_000_000, 0))

	old := activeLogDir
	defer func() { activeLogDir = old }()

	activeLogDir = func() string { return filepath.Dir(edge) }
	got := availableFrom([]string{stale, edge, origin})
	want := []string{edge, origin, stale}
	if len(got) != len(want) {
		t.Fatalf("availableFrom = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("availableFrom = %v, want %v (active engine first, then by mtime)", got, want)
		}
	}

	// Active engine unknown: mtime alone, as before.
	activeLogDir = func() string { return "" }
	got = availableFrom([]string{stale, edge, origin})
	if got[0] != origin || got[1] != edge || got[2] != stale {
		t.Fatalf("no active engine: availableFrom = %v, want mtime order", got)
	}

	// An active engine whose log does not exist yet: the others by mtime.
	activeLogDir = func() string { return filepath.Join(root, "angie") }
	got = availableFrom([]string{stale, edge, origin})
	if got[0] != origin {
		t.Fatalf("absent active log: availableFrom = %v, want mtime order", got)
	}
}

func TestProbeActiveLogDir_ExactlyOneActive(t *testing.T) {
	origRun, origLook := edgeengine.SystemctlRunner, edgeengine.LookPath
	t.Cleanup(func() { edgeengine.SystemctlRunner, edgeengine.LookPath = origRun, origLook })
	edgeengine.LookPath = func(string) (string, error) { return "/bin/systemctl", nil }
	// cfm-edge is the only engine: a fake second one keeps the "two active =
	// unknown" rule covered (code counts engines with > 1).
	origProfiles := edgeengine.Profiles
	t.Cleanup(func() { edgeengine.Profiles = origProfiles })
	edgeengine.Profiles = append(append([]edgeengine.Profile(nil), origProfiles...), edgeengine.Profile{
		Name: "edge2", LogDir: "/nonexistent/edge2/logs",
	})
	names := edgeengine.Names()
	if len(names) < 2 {
		t.Fatalf("need at least two engines, have %v", names)
	}
	run := func(active ...string) func(context.Context, ...string) error {
		return func(_ context.Context, args ...string) error {
			unit := args[len(args)-1]
			for _, a := range active {
				if a == unit {
					return nil
				}
			}
			return errors.New("inactive")
		}
	}
	one := names[len(names)-1]
	p, _ := edgeengine.Lookup(one)
	cases := []struct {
		name   string
		active []string
		want   string
	}{
		{"one active", []string{one}, p.LogDir},
		{"none active", nil, ""},
		{"two active", []string{names[0], one}, ""},
	}
	for _, tc := range cases {
		edgeengine.SystemctlRunner = run(tc.active...)
		if got := probeActiveLogDir(); got != tc.want {
			t.Errorf("%s: probeActiveLogDir() = %q, want %q", tc.name, got, tc.want)
		}
	}
	edgeengine.SystemctlRunner = run(one)
	edgeengine.LookPath = func(string) (string, error) { return "", errors.New("no systemctl") }
	if got := probeActiveLogDir(); got != "" {
		t.Errorf("no systemctl: probeActiveLogDir() = %q, want \"\"", got)
	}
}
