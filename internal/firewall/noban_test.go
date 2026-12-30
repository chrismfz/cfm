package firewall

import (
	"errors"
	"net"
	"testing"
	"time"

	"cfm/internal/proxyipfilter"
)

// An address on the ignore list is refused by both automatic L7 bans; its
// neighbour in the same /64 is banned alone, never with the /64.
func TestClientBansSkipANoBanFeed(t *testing.T) {
	proxyipfilter.ResetForTest()
	ResetCountKeyCache()
	t.Cleanup(func() { proxyipfilter.ResetForTest(); ResetCountKeyCache() })
	proxyipfilter.PrepareNoBanFeed("MYNOBAN", []string{"192.0.2.10"}, []string{"2001:db8:1:2::7"}).Publish()

	f := newNetFake()
	for _, a := range []string{"192.0.2.10", "2001:db8:1:2::7"} {
		ip := net.ParseIP(a)
		if elem, _, err := ExtendClientBlock(f, ip, time.Hour); !errors.Is(err, ErrNoBan) || elem != "" {
			t.Errorf("ExtendClientBlock(%s) = %q, %v", a, elem, err)
		}
		if elem, err := BlockClientPermanent(f, ip, "test"); !errors.Is(err, ErrNoBan) || elem != "" {
			t.Errorf("BlockClientPermanent(%s) = %q, %v", a, elem, err)
		}
	}
	if len(f.left) != 0 || len(f.writes) != 0 {
		t.Fatalf("banned: hosts %v, writes %v", f.left, f.writes)
	}

	if elem, _, err := ExtendClientBlock(f, net.ParseIP("2001:db8:1:2::9"), time.Hour); err != nil || elem != "2001:db8:1:2::9" {
		t.Errorf("neighbour: %q, %v; want the address alone", elem, err)
	}
	if elem, _, err := ExtendClientBlock(f, net.ParseIP("2001:db8:1:3::9"), time.Hour); err != nil || elem != "2001:db8:1:3::/64" {
		t.Errorf("another /64: %q, %v", elem, err)
	}
	if elem, _, err := ExtendClientBlock(f, net.ParseIP("192.0.2.11"), time.Hour); err != nil || elem != "192.0.2.11" {
		t.Errorf("unlisted: %q, %v", elem, err)
	}
}
