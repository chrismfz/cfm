package proxyipfilter

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// An IGNORE feed names its addresses, and is neither an allow (it must not
// cancel a block, a CHALLENGE list or open anything) nor a block source.
func TestNoBanFeed(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	PrepareNoBanFeed("MYNOBAN", []string{"192.0.2.10", "198.51.100.0/24"}, []string{"2001:db8:1::/48", "2001:db8:2::7"}).Publish()

	for ip, want := range map[string]string{
		"192.0.2.10": "[feed:MYNOBAN]", "::ffff:192.0.2.10": "[feed:MYNOBAN]", "198.51.100.200": "[feed:MYNOBAN]",
		"2001:db8:1:5::1": "[feed:MYNOBAN]", "2001:db8:2::7": "[feed:MYNOBAN]",
		"192.0.2.11": "[]", "2001:db8:2::8": "[]", "x": "[]", "": "[]",
	} {
		if got := fmt.Sprint(NoBan(ip)); got != want {
			t.Errorf("NoBan(%q) = %v, want %v", ip, got, want)
		}
	}
	if a := Allows("192.0.2.10"); a != nil {
		t.Errorf("an IGNORE feed is an allow source: %v", a)
	}
	if v := Check("192.0.2.10"); v.Listed() {
		t.Errorf("an IGNORE feed is a block source: %+v", v)
	}

	// Another list still applies to it.
	SetFeed("MYBLOCK", false, []string{"192.0.2.10"}, nil)
	PrepareChallengeFeed("TOR", []string{"192.0.2.10"}, nil).Publish()
	if v := Check("192.0.2.10"); !v.Enforce || len(v.Allows) != 0 {
		t.Errorf("NOBAN cancelled a BLOCK feed: %+v", v)
	}
	if v := CheckChallenge("192.0.2.10"); !v.Enforce {
		t.Errorf("NOBAN cancelled a CHALLENGE feed: %+v", v)
	}
	DropFeed("MYNOBAN")
	if NoBan("192.0.2.10") != nil {
		t.Error("a dropped feed still answers")
	}
}

func TestNoBanOverlaps(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	if NoBanOverlaps(netip.MustParsePrefix("::/0")) || NoBanOverlaps(netip.Prefix{}) {
		t.Fatal("an empty list overlaps")
	}
	PrepareNoBanFeed("N", []string{"192.0.2.10", "198.51.100.0/24"},
		[]string{"2001:db8:1::/48", "2001:db8:2:3::7", "2001:db8:9:9:8000::/65"}).Publish()
	for p, want := range map[string]bool{
		"2001:db8:1:5::/64": true, // inside a listed net
		"2001:db8:2:3::/64": true, // holds a listed host
		"2001:db8:9:9::/64": true, // holds a listed net
		"2001:db8:2:4::/64": false,
		"2001:db8:0:0::/64": false,
		"2001:db8:9:8::/64": false,
		"2001:db8::/32":     true,
		"192.0.2.0/24":      true,
		"192.0.2.0/29":      false,
		"198.51.100.128/25": true,
		"198.51.101.0/24":   false,
		"198.51.0.0/16":     true,
	} {
		if got := NoBanOverlaps(netip.MustParsePrefix(p)); got != want {
			t.Errorf("NoBanOverlaps(%s) = %v, want %v", p, got, want)
		}
	}
}

// A cfm.ignore entry leaves when its time ends, without another save.
func TestIgnoreFileEntryEnds(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	at := time.Unix(1_800_000_000, 0)
	setClock(func() time.Time { return at })
	SetIgnoreFile([]IgnoreEntry{{Elem: "192.0.2.1", Until: at.Add(time.Minute)}, {Elem: "192.0.2.2"}})
	refreshIgnoreFile()
	if NoBan("192.0.2.1") == nil || NoBan("192.0.2.2") == nil {
		t.Fatal("not in force")
	}
	at = at.Add(time.Minute)
	refreshIgnoreFile()
	if NoBan("192.0.2.1") != nil || NoBan("192.0.2.2") == nil {
		t.Fatalf("after its end: %v %v", NoBan("192.0.2.1"), NoBan("192.0.2.2"))
	}
	SetIgnoreFile(nil)
	if NoBan("192.0.2.2") != nil {
		t.Fatal("an emptied file still answers")
	}
}

// An unblocked client is on the ignore list until its grace ends: an IPv6 one
// as its /64, as it is banned. A later unblock starts it over.
func TestGraceUnblocked(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	at := time.Unix(1_800_000_000, 0)
	setClock(func() time.Time { return at })
	GraceUnblocked()
	GraceUnblocked(nil, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), net.ParseIP("2001:db8:1:2::7"))

	for ip, want := range map[string]string{
		"192.0.2.1": "[unblock grace]", "192.0.2.3": "[]",
		"2001:db8:1:2::7": "[unblock grace]", "2001:db8:1:2:ffff::1": "[unblock grace]", "2001:db8:1:3::7": "[]",
	} {
		if got := fmt.Sprint(NoBan(ip)); got != want {
			t.Errorf("NoBan(%s) = %s, want %s", ip, got, want)
		}
	}
	if NoBanOverlaps(netip.MustParsePrefix("2001:db8:1:2::/64")) {
		t.Error("the grace guards its /64: its counters would go per address")
	}
	if Allows("192.0.2.1") != nil {
		t.Error("the grace is an allow: it would open every port")
	}

	at = at.Add(UnblockGrace / 2)
	GraceUnblocked(net.ParseIP("192.0.2.2"))
	at = at.Add(UnblockGrace / 2)
	refreshGrace()
	if NoBan("192.0.2.1") != nil || NoBan("2001:db8:1:2::7") != nil {
		t.Error("still there after its end")
	}
	if NoBan("192.0.2.2") == nil {
		t.Error("the second unblock did not start it over")
	}
	SetIgnoreFile([]IgnoreEntry{{Elem: "192.0.2.9"}})
	if NoBan("192.0.2.2") == nil {
		t.Error("a save of cfm.ignore ended it")
	}
	at = at.Add(UnblockGrace)
	refreshGrace()
	if NoBan("192.0.2.2") != nil || NoBan("192.0.2.9") == nil {
		t.Errorf("at the end: %v %v", NoBan("192.0.2.2"), NoBan("192.0.2.9"))
	}
}
