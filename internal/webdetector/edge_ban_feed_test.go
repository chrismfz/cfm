package webdetector

import (
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/edgeban"
	"cfm/internal/edgetables"
	"cfm/internal/firewall"
)

// edgeLists is what the edge tables would say now, with nothing known before.
func edgeLists(b *NginxBridge) *edgetables.Tables {
	return b.collectEdgeTables(b.edgeTablesMark(), nil, time.Now())
}

// What the edge holds follows the store: a ban, an unban, an expiry, IGNORE_IPS,
// the mode and the switch; each moves the mark that makes the file be written.
func TestEdgeBanList(t *testing.T) {
	s := installEdgeBans(t, "34.153.214.160", "203.0.113.5")
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	mark := b.edgeTablesMark()
	step := func(name string, moved bool, want map[string]int64) {
		t.Helper()
		m := b.edgeTablesMark()
		if (m != mark) != moved {
			t.Errorf("%s: the mark moved %v, want %v", name, m != mark, moved)
		}
		mark = m
		if got := edgeLists(b).Bans.Until; !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	step("at first", false, map[string]int64{"34.153.214.160": 0, "203.0.113.5": 0})
	b.SetBypassFunc(func(ip string) bool { return ip == "203.0.113.5" }) // IGNORE_IPS
	step("IGNORE_IPS", true, map[string]int64{"34.153.214.160": 0})
	hour, short := time.Hour, 1100*time.Millisecond
	s.Add(net.ParseIP("198.51.100.7"), &hour, "manual", true)
	until := edgeLists(b).Bans.Until["198.51.100.7"]
	if d := time.Until(time.Unix(until, 0)); d < 59*time.Minute || d > time.Hour {
		t.Errorf("an hour's ban lasts %v", d)
	}
	s.Remove("34.153.214.160")
	step("a ban and an unban", true, map[string]int64{"198.51.100.7": until})
	s.Add(net.ParseIP("198.51.100.9"), &short, "manual", true)
	time.Sleep(short)
	step("one that ended", true, map[string]int64{"198.51.100.7": until})
	step("nothing new", false, map[string]int64{"198.51.100.7": until})

	edgeban.SetEdgeMode("log")
	defer edgeban.SetEdgeMode("")
	step("log", true, map[string]int64{"198.51.100.7": until})
	if m := edgeLists(b).Bans.Mode; m != edgetables.Log {
		t.Errorf("mode %v", m)
	}
	edgeban.SetEnabled(false)
	step("EDGE_BAN = 0", true, map[string]int64{})
	edgeban.SetEnabled(true)
}

// Over the bound the longest bans stay: permanent ones, then the latest to end.
func TestEdgeBanListBound(t *testing.T) {
	s := installEdgeBans(t, "192.0.2.1")
	for ip, d := range map[string]time.Duration{"192.0.2.2": time.Hour, "192.0.2.3": 3 * time.Hour, "192.0.2.4": 2 * time.Hour} {
		s.Add(net.ParseIP(ip), &d, "manual", true)
	}
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	got, left := b.edgeBanCurrent(2)
	if _, ok := got["192.0.2.3"]; len(got) != 2 || left != 2 || !ok {
		t.Errorf("%v, %d left out", got, left)
	}
}

// A store that has not reconciled (a daemon start) knows nothing either way: no
// list, so the file keeps what it had.
func TestEdgeBanNotReady(t *testing.T) {
	edgeban.SetDefault(edgeban.New(""))
	t.Cleanup(func() { edgeban.SetDefault(nil) })
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	if l := edgeLists(b).Bans; l != nil {
		t.Fatalf("%+v", l)
	}
}

// The status counts the bans in the file the edge answers from.
func TestEdgeBanStatus(t *testing.T) {
	installEdgeBans(t, "34.153.214.160")
	b, write := edgeTablesBridge(t)
	if st := b.EdgeBanStatus(); st.Published != 0 || st.Store != 1 {
		t.Errorf("before the file: %+v", st)
	}
	write()
	st := b.EdgeBanStatus()
	if st.Published != 1 || !st.Ready || st.Mode != "enforce" {
		t.Fatalf("status %+v", st)
	}
	if b.Status().EdgeBan.Published != 1 {
		t.Error("the bridge status carries the edge-ban status")
	}
}

// A store cleared after failed nft reads (the table gone after `cfm
// disable`) knows its bans are not enforced: the edge's list is emptied, not
// kept as for a daemon start.
func TestEdgeBanClearedEmptiesTheEdge(t *testing.T) {
	s := installEdgeBans(t, "34.153.214.160")
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	s.Clear()
	if l := edgeLists(b).Bans; l == nil || len(l.Until) != 0 {
		t.Fatalf("%+v, want an empty list", l)
	}
	if st := b.EdgeBanStatus(); !st.Cleared || st.Ready {
		t.Errorf("status %+v, want cleared and not ready", st)
	}
}

// An IPv6 client /64 ban reaches the edge as its /64 key, unless a check the
// firewall registered (IGNORE_IPS / IGNORE_NETS, the trusted proxies, the
// allows) refuses that /64: the address-based bypass cannot read a prefix.
func TestEdgeBanFeedSkipsAnExemptedSlash64(t *testing.T) {
	s := edgeban.New(filepath.Join(t.TempDir(), "edgeban.json"))
	s.AddElem("2001:db8:1:2::/64", nil, "waf_security", false)
	s.AddElem("2001:db8:3:4::/64", nil, "waf_security", false)
	s.Reconcile(edgeban.Snapshot{Blocks: []firewall.SetElementTimed{{Elem: "2001:db8:1:2::/64"}, {Elem: "2001:db8:3:4::/64"}}, ReadAt: time.Now().Add(time.Second)})
	edgeban.SetDefault(s)
	t.Cleanup(func() { edgeban.SetDefault(nil) })
	firewall.SetClientNetExempt("ignore", func(p netip.Prefix) bool { return p.String() == "2001:db8:3:4::/64" })
	t.Cleanup(func() { firewall.SetClientNetExempt("ignore", nil) })

	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	if got := edgeLists(b).Bans.Until; !maps.Equal(got, map[string]int64{"2001:db8:1:2::/64": 0}) {
		t.Fatalf("%v, want the /64 that is not exempted", got)
	}
}
