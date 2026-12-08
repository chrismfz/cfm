package selfip

import (
	"errors"
	"testing"
)

// A failed interface read keeps the addresses last read: read as "no
// addresses", it emptied self_v4/self_v6 and the never-ban-self guards, and
// the daemon re-reads every minute (firewall.SelfSetSyncer).
func TestRefreshKeepsTheLastAddressesOnAFailedRead(t *testing.T) {
	orig := collect
	t.Cleanup(func() { collect = orig })

	collect = func() (map[string]struct{}, error) {
		return map[string]struct{}{"192.0.2.200": {}}, nil
	}
	r := New()
	if err := r.Refresh(); err != nil {
		t.Fatal(err)
	}
	collect = func() (map[string]struct{}, error) { return nil, errors.New("too many open files") }
	if err := r.Refresh(); err == nil {
		t.Fatal("a failed read returned no error")
	}
	if !r.Contains("192.0.2.200") {
		t.Fatal("a failed read dropped the server's own address")
	}
	if got := r.LocalIPs(); len(got) != 1 || got[0] != "192.0.2.200" {
		t.Fatalf("LocalIPs after a failed read = %v", got)
	}

	collect = func() (map[string]struct{}, error) { return map[string]struct{}{}, nil }
	if err := r.Refresh(); err != nil || r.Contains("192.0.2.200") {
		t.Fatal("a good read that lost the address did not apply")
	}
}
