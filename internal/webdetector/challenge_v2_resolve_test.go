package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/firewall"
)

func TestReSolveCountsClearances(t *testing.T) {
	reSolves.reset()
	t.Cleanup(reSolves.reset)
	t0 := time.Now()
	if n, _ := reSolves.count("h.gr", "198.51.100.1", t0); n != 0 {
		t.Fatalf("first: %d", n)
	}
	reSolves.record("h.gr", "198.51.100.1", t0)
	reSolves.record("h.gr", "198.51.100.1", t0.Add(7*time.Second))
	if n, _ := reSolves.count("h.gr", "198.51.100.1", t0.Add(time.Minute)); n != 2 {
		t.Fatalf("after two clearances: %d", n)
	}
	reSolves.record("h.gr", "198.51.100.1", t0.Add(time.Minute))
	if clients, resolvers := reSolves.hostStats("h.gr", t0.Add(2*time.Minute)); clients != 1 || resolvers != 1 {
		t.Fatalf("stats: %d clients, %d resolvers", clients, resolvers)
	}
	// Another vhost is counted apart; the window ends.
	if n, _ := reSolves.count("other.gr", "198.51.100.1", t0.Add(time.Minute)); n != 0 {
		t.Fatalf("other vhost: %d", n)
	}
	if n, _ := reSolves.count("h.gr", "198.51.100.1", t0.Add(reSolveWindow+2*time.Minute)); n != 0 {
		t.Fatalf("after the window: %d", n)
	}
	// Two addresses in one /64 are one client.
	reSolves.record("v6.gr", "2001:db8:1:2::1", t0)
	if n, same := reSolves.count("v6.gr", "2001:db8:1:2::2", t0); n != 1 || same != 0 {
		t.Fatalf("/64: %d, same %d", n, same)
	}
	if n, same := reSolves.count("v6.gr", "2001:db8:1:2::1", t0); n != 1 || same != 1 {
		t.Fatalf("/64 same address: %d, same %d", n, same)
	}
	s := ChallengeSolve{ReSolve: 2, ReSolveSame: 2}
	if s.ReSolveSuffix() != " re_solve=2" || (ChallengeSolve{}).ReSolveSuffix() != "" {
		t.Fatal("suffix")
	}
	s6 := ChallengeSolve{ReSolve: 2, ReSolveSame: 0, ReSolveV6: true}
	if s6.ReSolveSuffix() != " re_solve=2 re_solve_same=0" {
		t.Fatalf("v6 suffix: %q", s6.ReSolveSuffix())
	}
}

func TestReSolveCaps(t *testing.T) {
	reSolves.reset()
	t.Cleanup(reSolves.reset)
	t0 := time.Now()
	for i := 0; i < reSolveMaxPerHost+5; i++ {
		reSolves.record("full.gr", fmt.Sprintf("10.%d.%d.1", i/256, i%256), t0)
	}
	reSolves.mu.Lock()
	n, total := len(reSolves.hosts["full.gr"]), reSolves.total
	reSolves.mu.Unlock()
	if n != reSolveMaxPerHost || total != n {
		t.Fatalf("held %d, total %d", n, total)
	}
	later := t0.Add(reSolveWindow + 2*time.Minute)
	reSolves.record("full.gr", "192.0.2.1", later)
	reSolves.mu.Lock()
	n, total = len(reSolves.hosts["full.gr"]), reSolves.total
	reSolves.mu.Unlock()
	if n != 1 || total != 1 {
		t.Fatalf("after the sweep: held %d, total %d", n, total)
	}
	// A client's clearance list stays bounded.
	for i := 0; i < 40; i++ {
		reSolves.record("toks.gr", "192.0.2.2", later.Add(time.Duration(i)*time.Second))
	}
	reSolves.mu.Lock()
	l := len(reSolves.hosts["toks.gr"][firewall.CountKey("192.0.2.2")])
	reSolves.mu.Unlock()
	if l != reSolveMaxToks {
		t.Fatalf("clearances held: %d", l)
	}
}

// Through the verify handler: the client's second clearance on the vhost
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
	if line := capt.solved[1].SolvedLine(); !strings.Contains(line, " re_solve=1") || strings.Contains(line, "re_solve_same") {
		t.Fatalf("solved line: %s", line)
	}
}
