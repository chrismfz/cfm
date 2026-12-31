package webdetector

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/firewall"
)

// The node's own addresses, a neighbour in the same subnet and a stranger, in
// IPv4 and IPv6. Only the own ones are spared.
var (
	ownAddrs     = []string{"192.0.2.77", "2001:db8:1:2::77"}
	foreignAddrs = []string{"192.0.2.10", "2001:db8:1:2::10", "203.0.113.9", "2001:db8:9:9::1"}
)

func setOwnAddrs(t *testing.T) {
	t.Helper()
	t.Cleanup(core.SetSelfAddrsForTest("192.0.2.77/24", "2001:db8:1:2::77/64"))
	// As on a node: the /64 that holds the node is counted per address.
	firewall.SetClientNetExempt("own-test", func(p netip.Prefix) bool { return p.String() == "2001:db8:1:2::/64" })
	t.Cleanup(func() { firewall.SetClientNetExempt("own-test", nil) })
	prev := banGoodBot
	banGoodBot = newBanGoodBot()
	banGoodBot.verify = func(string, string) (string, bool) { return "", true }
	t.Cleanup(func() { banGoodBot = prev })
}

func wantOnlyForeign(t *testing.T, got map[string]string) {
	t.Helper()
	for _, ip := range ownAddrs {
		if _, ok := got[ip]; ok {
			t.Errorf("own address %s emitted", ip)
		}
	}
	for _, ip := range foreignAddrs {
		if _, ok := got[ip]; !ok {
			t.Errorf("%s not emitted (got %v)", ip, got)
		}
	}
}

func TestEmitIPBlocksSparesOnlyTheOwnAddresses(t *testing.T) {
	setOwnAddrs(t)
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, IP404Count: 3})
	e.banPTRFn = func(string) (string, bool) { return "", true }
	now := float64(time.Now().Unix())
	for i := 0; i < 5; i++ {
		for _, ip := range append(append([]string(nil), ownAddrs...), foreignAddrs...) {
			e.ingest(LogRec{TS: now, IP: ip, Host: "example.com", Method: "get", URI: fmt.Sprintf("/missing-%d", i), Status: 404, UA: "ua"}, "raw")
		}
	}
	out := make(chan core.Alert, 32)
	e.emitIPBlocks(time.Now(), out)
	wantOnlyForeign(t, drainKeys(out))
}

func TestEmitIPChallengesSparesOnlyTheOwnAddresses(t *testing.T) {
	setOwnAddrs(t)
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, ChallengeIPNoUAMin: 3})
	now := float64(time.Now().Unix())
	for i := 0; i < 5; i++ {
		for _, ip := range append(append([]string(nil), ownAddrs...), foreignAddrs...) {
			e.ingest(LogRec{TS: now + float64(i), IP: ip, Host: "example.com", Method: "get", URI: "/x", Status: 404}, "raw")
		}
	}
	out := make(chan core.Alert, 64)
	e.emitIPChallenges(time.Now(), out)
	wantOnlyForeign(t, drainKeys(out))
}

// Where the /64 is counted as one client (no guard has been read), a
// challenge of its busiest address never fans out to the node's own.
func TestEmitIPBlocksFanOutSkipsTheOwnAddress(t *testing.T) {
	setOwnAddrs(t)
	firewall.SetClientNetExempt("own-test", nil)
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock: "/nonexistent/cfm_own_test.sock",
		IPScoreRules:  []IPScoreRule{{Action: "challenge", MinScore: 0.01}}})
	e.banPTRFn = func(string) (string, bool) { return "", true }
	const own, busy, other = "2001:db8:1:2::77", "2001:db8:1:2::10", "2001:db8:1:2::11"
	now := float64(time.Now().Unix())
	for i := 0; i < 3000; i++ {
		e.ingest(LogRec{TS: now, IP: busy, Host: "shop.example", Method: "get", URI: "/", Status: 200}, "raw")
		if i%2 == 0 {
			e.ingest(LogRec{TS: now, IP: own, Host: "shop.example", Method: "get", URI: "/", Status: 200}, "raw")
			e.ingest(LogRec{TS: now, IP: other, Host: "shop.example", Method: "get", URI: "/", Status: 200}, "raw")
		}
	}
	e.emitIPBlocks(time.Now(), make(chan core.Alert, 16))
	e.nginxBridge.mu.Lock()
	defer e.nginxBridge.mu.Unlock()
	for ip, want := range map[string]bool{busy: true, other: true, own: false} {
		if _, got := e.nginxBridge.ipState[ip]; got != want {
			t.Errorf("%s challenged = %v, want %v", ip, got, want)
		}
	}
}
