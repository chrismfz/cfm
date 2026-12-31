package core

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestSelfIPSetRetainsLastSnapshotOnEnumerationFailure(t *testing.T) {
	selfMu.Lock()
	originalInterfaces := interfaces
	originalSet := selfSet
	originalRefresh := selfRefresh
	selfSet = map[string]struct{}{"192.0.2.10": {}}
	selfRefresh = time.Time{}
	interfaces = func() ([]net.Interface, error) { return nil, errors.New("temporary failure") }
	selfMu.Unlock()
	t.Cleanup(func() {
		selfMu.Lock()
		interfaces = originalInterfaces
		selfSet = originalSet
		selfRefresh = originalRefresh
		selfMu.Unlock()
	})

	if _, ok := SelfIPSet()["192.0.2.10"]; !ok {
		t.Fatal("transient interface error discarded the last self-IP snapshot")
	}
}

func TestSelfIPSetRetainsLastSnapshotOnAddressFailure(t *testing.T) {
	selfMu.Lock()
	originalInterfaces := interfaces
	originalAddresses := addresses
	originalSet := selfSet
	originalRefresh := selfRefresh
	selfSet = map[string]struct{}{"192.0.2.11": {}}
	selfRefresh = time.Time{}
	interfaces = func() ([]net.Interface, error) { return []net.Interface{{Index: 1}}, nil }
	addresses = func(net.Interface) ([]net.Addr, error) { return nil, errors.New("temporary failure") }
	selfMu.Unlock()
	t.Cleanup(func() {
		selfMu.Lock()
		interfaces = originalInterfaces
		addresses = originalAddresses
		selfSet = originalSet
		selfRefresh = originalRefresh
		selfMu.Unlock()
	})

	if _, ok := SelfIPSet()["192.0.2.11"]; !ok {
		t.Fatal("transient address error discarded the last self-IP snapshot")
	}
}

// Only the node's own addresses are its own: not a neighbour in the same
// subnet, the subnet's own address, nor a stranger.
func TestIsSelfIPIsExact(t *testing.T) {
	t.Cleanup(SetSelfAddrsForTest("192.0.2.77/24", "192.0.2.78/32", "2001:db8:1:2::77/64"))
	for ip, want := range map[string]bool{
		"192.0.2.77":             true,
		"192.0.2.78":             true,
		"::ffff:192.0.2.77":      true, // v4-mapped
		"2001:db8:1:2::77":       true,
		"2001:0DB8:1:2:0:0:0:77": true, // another spelling
		"192.0.2.10":             false,
		"192.0.2.0":              false,
		"2001:db8:1:2::10":       false,
		"2001:db8:1:2::":         false,
		"203.0.113.9":            false,
		"2001:db8:9:9::1":        false,
		"":                       false,
		"not an address":         false,
	} {
		if got := IsSelfIP(ip); got != want {
			t.Errorf("IsSelfIP(%q) = %v, want %v", ip, got, want)
		}
	}
}
