package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/firewall"
)

func TestReSolveCountsOtherPoWs(t *testing.T) {
	reSolves.reset()
	t.Cleanup(reSolves.reset)
	t0 := time.Now()
	if n := reSolves.note("h.gr", "198.51.100.1", "pow1", t0); n != 0 {
		t.Fatalf("first: %d", n)
	}
	// The same PoW again (the ask, then its click) is not another solve.
	if n := reSolves.note("h.gr", "198.51.100.1", "pow1", t0.Add(time.Second)); n != 0 {
		t.Fatalf("same PoW: %d", n)
	}
	if n := reSolves.note("h.gr", "198.51.100.1", "pow2", t0.Add(7*time.Second)); n != 1 {
		t.Fatalf("second PoW: %d", n)
	}
	if n := reSolves.note("h.gr", "198.51.100.1", "pow3", t0.Add(time.Minute)); n != 2 {
		t.Fatalf("third PoW: %d", n)
	}
	clients, resolvers := reSolves.hostStats("h.gr", t0.Add(2*time.Minute))
	if clients != 1 || resolvers != 1 {
		t.Fatalf("stats: %d clients, %d resolvers", clients, resolvers)
	}
	// Another vhost, another client, and after the window: counted apart.
	if n := reSolves.note("other.gr", "198.51.100.1", "pow4", t0.Add(time.Minute)); n != 0 {
		t.Fatalf("other vhost: %d", n)
	}
	if n := reSolves.note("h.gr", "198.51.100.1", "pow5", t0.Add(reSolveWindow+2*time.Minute)); n != 0 {
		t.Fatalf("after the window: %d", n)
	}
	// Two addresses in one /64 are one client.
	reSolves.note("v6.gr", "2001:db8:1:2::1", "a", t0)
	if n := reSolves.note("v6.gr", "2001:db8:1:2::2", "b", t0); n != 1 {
		t.Fatalf("/64: %d", n)
	}
	s := ChallengeSolve{ReSolve: 2}
	if s.ReSolveSuffix() != " re_solve=2" || (ChallengeSolve{}).ReSolveSuffix() != "" {
		t.Fatal("suffix")
	}
}

func TestReSolveCaps(t *testing.T) {
	reSolves.reset()
	t.Cleanup(reSolves.reset)
	t0 := time.Now()
	for i := 0; i < reSolveMaxPerHost+5; i++ {
		reSolves.note("full.gr", fmt.Sprintf("10.%d.%d.1", i/256, i%256), "p", t0)
	}
	reSolves.mu.Lock()
	n, total := len(reSolves.hosts["full.gr"]), reSolves.total
	reSolves.mu.Unlock()
	if n != reSolveMaxPerHost || total != n {
		t.Fatalf("held %d, total %d", n, total)
	}
	later := t0.Add(reSolveWindow + 2*time.Minute)
	reSolves.note("full.gr", "192.0.2.1", "q", later)
	reSolves.mu.Lock()
	n, total = len(reSolves.hosts["full.gr"]), reSolves.total
	reSolves.mu.Unlock()
	if n != 1 || total != 1 {
		t.Fatalf("after the sweep: held %d, total %d", n, total)
	}
	// A client's PoW list stays bounded.
	for i := 0; i < 40; i++ {
		reSolves.note("toks.gr", "192.0.2.2", strings.Repeat("x", i+1), later)
	}
	reSolves.mu.Lock()
	toks := len(reSolves.hosts["toks.gr"])
	l := len(reSolves.hosts["toks.gr"][firewall.CountKey("192.0.2.2")])
	reSolves.mu.Unlock()
	if toks != 1 || l != reSolveMaxToks {
		t.Fatalf("toks: %d clients, %d PoWs", toks, l)
	}
}

// Through the verify handler: a second PoW from the client on the vhost
// carries re_solve=1.
func TestVerify_ReSolve(t *testing.T) {
	base, capt := startVerifyServer(t)
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	const ip, host = "203.0.113.140", "rs.example.gr"
	body := `{"v":1,"wd":false,"ptr":9,"tch":0,"key":0,"mv":240,"hc":8,"dm":8}`
	for i := 0; i < 2; i++ {
		post := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
		if resp := post(body, nil); resp.StatusCode != 303 {
			t.Fatalf("solve %d: %d", i, resp.StatusCode)
		}
	}
	if solved, _ := capt.counts(); solved != 2 || capt.solved[0].ReSolve != 0 || capt.solved[1].ReSolve != 1 {
		t.Fatalf("re_solve: %d solves, %d then %d", solved, capt.solved[0].ReSolve, capt.solved[1].ReSolve)
	}
}
