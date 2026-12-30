package detectors

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"cfm/internal/edgealone"
)

func TestIPIgnoreCanonicalizesExactIPv6(t *testing.T) {
	ig := newIPIgnoreFromGlobal(KV{"IGNORE_IPS": "2001:0db8:0:0:0:0:0:1"})
	if ig == nil || !ig.ShouldIgnore("2001:db8::1") {
		t.Fatal("equivalent IPv6 representation did not match IGNORE_IPS")
	}
}

// The edge leaves the same clients alone. No IGNORE_* at all is an empty list, not an unknown one.
func TestIPIgnoreShareWithEdge(t *testing.T) {
	t.Cleanup(edgealone.Reset)
	for _, c := range []struct {
		global KV
		want   string
	}{
		{KV{}, "[]"},
		{KV{"IGNORE_IPS": "192.0.2.7, 2001:0db8::1", "IGNORE_NETS": "10.1.2.3/8 2001:db8:1::/48"},
			"[10.0.0.0/8 192.0.2.7/32 2001:db8::1/128 2001:db8:1::/48]"},
	} {
		edgealone.Reset()
		edgealone.SetOwn(nil)
		newIPIgnoreFromGlobal(c.global).ShareWithEdge()
		if got, ok := edgealone.Alone(); !ok || fmt.Sprint(got) != c.want {
			t.Errorf("%v: %v %v, want %s", c.global, got, ok, c.want)
		}
	}
}

func TestIPIgnoreOverlapsPrefix(t *testing.T) {
	ig := newIPIgnoreFromGlobal(KV{
		"IGNORE_IPS":  "203.0.113.9, 2001:db8:1:2::77",
		"IGNORE_NETS": "2001:db8:9::/48, 198.51.100.0/24, 2001:db8:5:6:8000::/65",
	})
	for p, want := range map[string]bool{
		"2001:db8:1:2::/64": true,  // an ignored address inside
		"2001:db8:1:3::/64": false, // next door
		"2001:db8:9:4::/64": true,  // inside an ignored /48
		"2001:db8:5:6::/64": true,  // holds an ignored /65
		"2001:db8:7::/64":   false,
	} {
		if got := ig.OverlapsPrefix(netip.MustParsePrefix(p)); got != want {
			t.Errorf("OverlapsPrefix(%s) = %v, want %v", p, got, want)
		}
	}
	var nilIG *IPIgnore
	if nilIG.OverlapsPrefix(netip.MustParsePrefix("2001:db8:1:2::/64")) {
		t.Error("a nil ignore list overlaps nothing")
	}
}

// What the edge is told (edgealone, the edge tables) is what ShouldIgnore ignores.
func TestIgnorePrefixes(t *testing.T) {
	ig := newIPIgnoreFromGlobal(KV{"IGNORE_IPS": "192.0.2.7, 2001:DB8::0:7 ; nope", "IGNORE_NETS": "10.1.2.3/8 2001:db8:1::/48 bad/9"})
	nets := ig.prefixes()
	for ip, want := range map[string]bool{"192.0.2.7": true, "192.0.2.8": false, "2001:db8::7": true, "10.255.0.1": true, "::ffff:10.0.0.1": true, "11.0.0.1": false, "2001:db8:1:2::3": true, "2001:db8:2::": false} {
		a := netip.MustParseAddr(ip).Unmap()
		in := slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
		if in != want || ig.ShouldIgnore(ip) != want {
			t.Errorf("%s: %v, the daemon %v", ip, in, ig.ShouldIgnore(ip))
		}
	}
	if (*IPIgnore)(nil).prefixes() != nil {
		t.Error("nothing ignored is a list of nothing")
	}
}
