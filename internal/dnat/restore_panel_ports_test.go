package dnat

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/firewall"
)

// panelPortsBackend has a live panel redirect for `ports`.
type panelPortsBackend struct {
	firewall.Backend
	ports     []int
	statusErr error
	ons       []int
	accepts   int
	onErr     error
	offs      int
	during    func() // while it is installed
	failFirst int    // status reads that fail
	off       bool   // no redirect
	onReads   int    // > 0: it is there for so many reads, then gone
	removed   int    // the accepts were
}

func (b *panelPortsBackend) PanelDNATOff() error { b.offs++; return nil }

func (b *panelPortsBackend) RemovePanelDNATAccepts() ([]string, error) { b.removed++; return nil, nil }

func (b *panelPortsBackend) PanelDNATStatus() (bool, string, error) {
	if b.failFirst > 0 {
		b.failFirst--
		return false, "", fmt.Errorf("nft: timeout")
	}
	if b.onReads > 0 {
		if b.onReads--; b.onReads == 0 {
			b.off = true
		}
	} else if b.off {
		return false, "", nil
	}
	var s strings.Builder
	s.WriteString("table inet cfm_panel_redirect {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat - 1; policy accept;\n\t\tiif \"lo\" accept\n")
	for _, p := range b.ports {
		fmt.Fprintf(&s, "\t\ttcp dport %d dnat to :%d\n", p, p+10000)
	}
	s.WriteString("\t}\n}\n")
	return true, s.String(), b.statusErr
}

func (b *panelPortsBackend) PanelDNATOn(priority int) error {
	b.ons = append(b.ons, priority)
	if b.during != nil {
		b.during()
	}
	return b.onErr
}

func (b *panelPortsBackend) EnsurePanelDNATAccepts() ([]string, error) {
	b.accepts++
	return nil, nil
}

func TestRestoreOnStartup_ReappliesThePanelPorts(t *testing.T) {
	dir := t.TempDir()
	cpanel, da := filepath.Join(dir, "cpanel"), filepath.Join(dir, "directadmin")
	if err := os.Mkdir(cpanel, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(firewall.SetPanelRootsForTest(cpanel, da))
	orig := panelChallengeEnabledStatePath
	panelChallengeEnabledStatePath = filepath.Join(dir, "intent")
	t.Cleanup(func() { panelChallengeEnabledStatePath = orig })
	if err := PersistIntent(ScopeCPanel, true); err != nil {
		t.Fatal(err)
	}

	six := []int{2082, 2083, 2086, 2087, 2095, 2096}
	seven := append(append([]int{}, six...), 2222)
	for _, tc := range []struct {
		name string
		b    *panelPortsBackend
		want int
	}{
		{"an older CFM's seven", &panelPortsBackend{ports: seven}, 1},
		{"as they should be", &panelPortsBackend{ports: six}, 0},
		{"nothing readable", &panelPortsBackend{}, 0},
		{"the read fails", &panelPortsBackend{ports: seven, statusErr: fmt.Errorf("busy")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.b.statusErr != nil {
				reapplyPanelPortsIfChanged(tc.b) // (the restore itself would wait for the edge)
			} else {
				RestoreOnStartup(context.Background(), ScopeCPanel, tc.b)
			}
			if len(tc.b.ons) != tc.want || tc.b.accepts != tc.want {
				t.Fatalf("installed %d times, accepts %d times, want %d", len(tc.b.ons), tc.b.accepts, tc.want)
			}
			if tc.want == 1 && tc.b.ons[0] != PanelStartupPriority() {
				t.Fatalf("installed at priority %d, want the saved %d", tc.b.ons[0], PanelStartupPriority())
			}
		})
	}

	// DirectAdmin was installed meanwhile
	if err := os.Mkdir(da, 0o755); err != nil {
		t.Fatal(err)
	}
	b := &panelPortsBackend{ports: six}
	RestoreOnStartup(context.Background(), ScopeCPanel, b)
	if len(b.ons) != 1 {
		t.Fatal("DirectAdmin's port was not added")
	}

	// the first read fails (nft is slow at a start): the next one still compares
	t.Setenv("HTTP_PORT", "1")
	t.Setenv("HTTPS_PORT", "1")
	t.Setenv("CFM_DNAT_STARTUP_STEP_MS", "10")
	b = &panelPortsBackend{ports: six, failFirst: 1}
	RestoreOnStartup(context.Background(), ScopeCPanel, b)
	if len(b.ons) != 1 {
		t.Fatal("after a read that failed the ports were not compared")
	}

	// the redirect is gone by the time it is looked at again: an off that has not written its intent yet
	b = &panelPortsBackend{ports: six, onReads: 1}
	reapplyPanelPortsIfChanged(b)
	if len(b.ons) != 0 {
		t.Fatal("re-applied although the redirect was taken away meanwhile")
	}

	// switched off while it is re-applied: it stays off
	b = &panelPortsBackend{ports: six, during: func() { _ = PersistIntent(ScopeCPanel, false) }}
	RestoreOnStartup(context.Background(), ScopeCPanel, b)
	if len(b.ons) != 1 || b.offs != 1 || b.removed != 1 {
		t.Fatalf("installed %d times, taken away %d times, its accepts %d times", len(b.ons), b.offs, b.removed)
	}
	// and right before
	b = &panelPortsBackend{ports: six}
	reapplyPanelPortsIfChanged(b)
	if len(b.ons) != 0 {
		t.Fatal("re-applied although it is switched off")
	}
}
