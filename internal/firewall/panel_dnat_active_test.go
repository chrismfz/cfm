package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// panelRoots has the two panels' directories be there or not for one test.
func panelRoots(t *testing.T, cpanel, directAdmin bool) {
	t.Helper()
	dir := t.TempDir()
	c, d := filepath.Join(dir, "cpanel"), filepath.Join(dir, "directadmin")
	for p, is := range map[string]bool{c: cpanel, d: directAdmin} {
		if is {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(SetPanelRootsForTest(c, d))
}

// DirectAdmin's port goes only where cPanel is there and DirectAdmin is not.
func TestActivePanelDNATMappings(t *testing.T) {
	for _, tc := range []struct {
		name                string
		cpanel, directAdmin bool
		want                bool
	}{
		{"cPanel alone", true, false, false},
		{"both", true, true, true},
		{"DirectAdmin alone", false, true, true},
		{"neither is found", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			panelRoots(t, tc.cpanel, tc.directAdmin)
			active, all := ActivePanelDNATMappings(), PanelDNATMappings()
			has := false
			for _, m := range active {
				has = has || m.From == 2222
			}
			if has != tc.want {
				t.Fatalf("2222 is redirected: %v, want %v", has, tc.want)
			}
			if want := len(all); tc.want && len(active) != want || !tc.want && len(active) != want-1 {
				t.Fatalf("%d of %d ports are redirected", len(active), want)
			}
		})
	}
}

// In doubt the port stays: a path that cannot be read does not say that there is no DirectAdmin.
func TestActivePanelDNATMappings_Unreadable(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetPanelRootsForTest(dir, filepath.Join(file, "directadmin"))) // ENOTDIR
	if got, want := len(ActivePanelDNATMappings()), len(PanelDNATMappings()); got != want {
		t.Fatalf("%d of %d ports are redirected", got, want)
	}
}

// Only a port with a panel behind it can be asked whether it answers.
func TestServedPanelDNATMappings(t *testing.T) {
	for _, tc := range []struct {
		cpanel, directAdmin bool
		want                int
	}{{true, false, 6}, {true, true, 7}, {false, true, 1}, {false, false, 0}} {
		panelRoots(t, tc.cpanel, tc.directAdmin)
		if got := ServedPanelDNATMappings(); len(got) != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

// An accept an older CFM opened for the port is taken away, every other one
// keeps its handle, and the state does not name a port that is not redirected.
func TestEnsurePanelDNATAccepts_InactivePortIsClosed(t *testing.T) {
	c := newFakeInputChain("counter drop")
	if _, err := EnsurePanelDNATAccepts(c.ops()); err != nil {
		t.Fatal(err)
	}
	before, _ := c.list()
	if !strings.Contains(before, "dport 12222") {
		t.Fatalf("the port was not open to begin with:\n%s", before)
	}
	panelRoots(t, true, false)
	c.cmds = nil
	changes, err := EnsurePanelDNATAccepts(c.ops())
	if err != nil {
		t.Fatal(err)
	}
	after, _ := c.list()
	var want []string
	for _, l := range strings.Split(before, "\n") {
		if !strings.Contains(l, "12222") {
			want = append(want, l)
		}
	}
	if after != strings.Join(want, "\n") {
		t.Fatalf("before:\n%s\nafter:\n%s", before, after)
	}
	if len(changes) != 1 || !strings.Contains(changes[0], "2222->12222") {
		t.Fatalf("changes: %q", changes)
	}
	if _, ok := PanelDNATAcceptState(c.ops())[12222]; ok {
		t.Fatal("the state names a port that is not redirected")
	}
	// again: nothing left to do
	if changes, err := EnsurePanelDNATAccepts(c.ops()); err != nil || len(changes) != 0 {
		t.Fatalf("a second run changed %q (%v)", changes, err)
	}
}
