package edgealone

import (
	"fmt"
	"net"
	"testing"
)

func cidr(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLists(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	if _, ok := Alone(); ok {
		t.Error("known before anything was")
	}
	SetOwn([]string{"192.0.2.1", "2001:DB8::1", "::ffff:192.0.2.2", "fe80::1%eth0", "x", "192.0.2.1"})
	if _, ok := Alone(); ok {
		t.Error("known without IGNORE")
	}
	v := Version()
	SetIgnore(Prefixes([]string{"198.51.100.7"}, []*net.IPNet{cidr(t, "10.1.2.3/8"), cidr(t, "2001:db8:1::/48"), nil}))
	got, ok := Alone()
	if want := "[192.0.2.1/32 192.0.2.2/32 2001:db8::1/128 fe80::1/128 10.0.0.0/8 198.51.100.7/32 2001:db8:1::/48]"; !ok || fmt.Sprint(got) != want {
		t.Errorf("%v %v", got, ok)
	}
	if Version() == v {
		t.Error("a change that does not show")
	}
	v = Version()
	SetOwn([]string{"2001:db8::1", "192.0.2.2", "192.0.2.1", "fe80::1"})
	if Version() != v {
		t.Error("the same addresses are a change")
	}
	SetIgnore(nil) // none is a list too
	if got, ok := Alone(); !ok || len(got) != 4 || Version() == v {
		t.Errorf("%v %v", got, ok)
	}
	SetProxies(nil)
	if _, ok := Proxies(); ok {
		t.Error("an unread file is an empty list")
	}
	SetProxies([]*net.IPNet{cidr(t, "173.245.48.0/20")})
	SetProxies(nil)
	if got, ok := Proxies(); !ok || fmt.Sprint(got) != "[173.245.48.0/20]" {
		t.Errorf("%v %v", got, ok)
	}
}

func TestPrefixesLeavesOut(t *testing.T) {
	mapped := &net.IPNet{IP: net.ParseIP("::ffff:192.0.2.0"), Mask: net.CIDRMask(120, 128)}
	wide := &net.IPNet{IP: net.ParseIP("::ffff:0.0.0.0"), Mask: net.CIDRMask(90, 128)}
	holes := &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.IPv4Mask(255, 0, 255, 0)}
	if got := fmt.Sprint(Prefixes(nil, []*net.IPNet{mapped, wide, holes})); got != "[192.0.2.0/24]" {
		t.Error(got)
	}
}
