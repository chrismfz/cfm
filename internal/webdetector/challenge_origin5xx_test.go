package webdetector

import (
	"fmt"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/proxyipfilter"
)

func TestOrigin5xxFailing(t *testing.T) {
	cases := []struct {
		o    origin5xx
		want bool
	}{
		{origin5xx{}, false},
		{origin5xx{total: 100}, false},
		// half the vhost's answers are 5xx: failing, even for one client
		{origin5xx{total: 30, c5xx: 30, clients: 1}, true},
		{origin5xx{total: 100, c5xx: 50, clients: 1}, true},
		{origin5xx{total: 100, c5xx: 49, clients: 1}, false},
		// a fifth, to two clients or more: failing
		{origin5xx{total: 100, c5xx: 20, clients: 2}, true},
		{origin5xx{total: 100, c5xx: 19, clients: 5}, false},
		// a fifth to one client: that client, not the origin
		{origin5xx{total: 100, c5xx: 30, clients: 1}, false},
	}
	for _, c := range cases {
		if got := c.o.failing(); got != c.want {
			t.Errorf("%+v.failing() = %v, want %v", c.o, got, c.want)
		}
	}
}

func origin5xxTestEngine() *Engine {
	return NewEngine(Config{
		Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock:          "/nonexistent/cfm_origin5xx_test.sock",
		ChallengeIPErrRatioMin: 0.4,
		ChallengeIP5xxRPSMin:   0.1, // 30 in 120 s = 0.25/s
		ChallengeIP4xxRPSMin:   1,   // out of the way
	})
}

func emitPerIP(e *Engine) map[string]string {
	out := make(chan core.Alert, 256)
	e.emitIPChallenges(time.Now(), out)
	close(out)
	got := map[string]string{}
	for a := range out {
		if string(a.Kind) == "WEB/CHALLENGE" {
			got[a.Key] = a.Extra["rule"]
		}
	}
	return got
}

// 2026-12-08: mars's Apache was down, the edge answered 502 to every request
// for controller.myip.gr, and the fleet nodes polling its API were challenged
// under CHALLENGE_ERR_RATIO. One client alone on the vhost, or several.
func TestOriginDown_5xxNotHeldAgainstClients(t *testing.T) {
	for _, clients := range []int{1, 3} {
		t.Run(fmt.Sprintf("clients=%d", clients), func(t *testing.T) {
			e := origin5xxTestEngine()
			now := float64(time.Now().Unix())
			for c := 0; c < clients; c++ {
				ip := fmt.Sprintf("203.0.113.%d", 10+c)
				for i := 0; i < 30; i++ {
					e.ingest(LogRec{TS: now, IP: ip, Host: "controller.example", Method: "get",
						URI: "/api/zones/agent", Status: 502, Bytes: 150, UA: "agent/1.0",
						Upstream: true, UpstreamName: "cfm_apache"}, "raw")
				}
			}
			if got := emitPerIP(e); len(got) != 0 {
				t.Fatalf("clients of a vhost whose origin is down were challenged: %v", got)
			}
		})
	}
}

// A healthy, busy vhost: a client that alone draws 5xx is still challenged.
func TestHealthyOrigin_Lone5xxClientStillCounts(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	for c := 0; c < 20; c++ {
		for i := 0; i < 10; i++ {
			e.ingest(LogRec{TS: now, IP: fmt.Sprintf("198.51.100.%d", 10+c), Host: "shop.example",
				Method: "get", URI: fmt.Sprintf("/p/%d", i), Status: 200, Bytes: 5000, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	const probe = "203.0.113.50"
	for i := 0; i < 30; i++ {
		e.ingest(LogRec{TS: now, IP: probe, Host: "shop.example", Method: "post",
			URI: "/crash.php", Status: 500, Bytes: 100, UA: "x",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
	got := emitPerIP(e)
	if got[probe] != "CHALLENGE_RPS_5XX" {
		t.Fatalf("a lone client drawing 5xx from a healthy origin must still be challenged: %v", got)
	}
	if len(got) != 1 {
		t.Fatalf("only the probe should be challenged: %v", got)
	}
}

// A failing origin hides only the 5xx: a scanner's 404s still count, with the
// 502s it drew left in its total.
func TestOriginDown_4xxStillCount(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	const scanner, visitor = "203.0.113.60", "203.0.113.61"
	for i := 0; i < 20; i++ {
		e.ingest(LogRec{TS: now, IP: scanner, Host: "site.example", Method: "get",
			URI: fmt.Sprintf("/wp-%d.php", i), Status: 404, Bytes: 100, UA: "x",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
	for i := 0; i < 30; i++ {
		ips := []string{visitor}
		if i < 10 {
			ips = append(ips, scanner)
		}
		for _, ip := range ips {
			e.ingest(LogRec{TS: now, IP: ip, Host: "site.example", Method: "get",
				URI: "/", Status: 502, Bytes: 100, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	got := emitPerIP(e)
	if got[scanner] != "CHALLENGE_ERR_RATIO" {
		t.Fatalf("the scanner's 404s must still count: %v", got)
	}
	if _, ok := got[visitor]; ok {
		t.Fatalf("a visitor who only drew the failing origin's 502s was challenged: %v", got)
	}
}

// An address on an nft allow source (here the fleet allow feed) is never
// challenged by the per-IP triggers, and gets no challenge_issued record.
func TestAllowListedClientNotChallenged(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	const node, other = "157.90.128.246", "203.0.113.70"
	proxyipfilter.SetFeed("MYALLOW", true, []string{node}, nil)

	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	for i := 0; i < 30; i++ {
		for _, ip := range []string{node, other} {
			e.ingest(LogRec{TS: now, IP: ip, Host: "api.example", Method: "get",
				URI: fmt.Sprintf("/api/x/%d", i), Status: 404, Bytes: 100, UA: "agent/1.0",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	got := emitPerIP(e)
	if r, ok := got[node]; ok {
		t.Fatalf("an allow-listed fleet node was challenged (%s)", r)
	}
	if got[other] != "CHALLENGE_ERR_RATIO" {
		t.Fatalf("the same traffic from an address not on the list must be challenged: %v", got)
	}
	if e.chalAPI != nil {
		if _, ok := e.chalAPI.GetIP(node); ok {
			t.Fatalf("an allow-listed client got a challenge_issued record")
		}
	}
	if why := e.challengeSkip(node, "api.example", "", "CHALLENGE_ERR_RATIO"); why != "allow:feed:MYALLOW" {
		t.Fatalf("challengeSkip(node) = %q", why)
	}
}
