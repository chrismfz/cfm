package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAskClkShare(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	if s, skip := askClkSuffix("h.gr", t0); s != "" || skip {
		t.Fatalf("empty: %q", s)
	}
	// 30 asks; 9 clicked (30 %), each from its own /16.
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("%d.0.113.7", 11+i)
		askClicks.noteAsk("h.gr", ip, t0)
		if i < 9 {
			askClicks.noteClick("h.gr", ip, t0.Add(time.Minute))
		}
	}
	// Before the token's life nothing is settled, clicked or not.
	if _, n := askClicks.share("h.gr", t0.Add(2*time.Minute)); n != 0 {
		t.Fatalf("early: %d settled", n)
	}
	now := t0.Add(confirmTokenTTL + time.Second)
	if s, skip := askClkSuffix("h.gr", now); s != " ask_clk=30/30 would_skip_clk=1" || !skip {
		t.Fatalf("settled: %q", s)
	}
	// The same share from one /16 is not enough for the skip (C6), even
	// with each click from its own /24.
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("198.18.%d.7", i)
		askClicks.noteAsk("pool.gr", ip, t0)
		if i < 9 {
			askClicks.noteClick("pool.gr", ip, t0.Add(time.Minute))
		}
	}
	if s, skip := askClkSuffix("pool.gr", now); s != " ask_clk=30/30" || skip {
		t.Fatalf("one network: %q skip=%v", s, skip)
	}
	// A click on a vhost with no ask for the client counts nothing.
	askClicks.noteClick("other.gr", "203.0.113.1", now)
	if _, n := askClicks.share("other.gr", now); n != 0 {
		t.Fatal("a click without an ask counted")
	}
	// The window ends.
	if _, n := askClicks.share("h.gr", t0.Add(askClkWindow)); n != 0 {
		t.Fatalf("after the window: %d", n)
	}
}

func TestAskClkFarmShapeNoSkip(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	for i := 0; i < 40; i++ {
		askClicks.noteAsk("farm.gr", fmt.Sprintf("198.51.100.%d", i), t0)
	}
	askClicks.noteClick("farm.gr", "198.51.100.3", t0)
	s, skip := askClkSuffix("farm.gr", t0.Add(10*time.Minute))
	if s != " ask_clk=2/40" || strings.Contains(s, "would_skip") || skip {
		t.Fatalf("farm: %q", s)
	}
}

func TestConfirmLine_AskClk(t *testing.T) {
	s := ChallengeSolve{IP: "203.0.113.5", Host: "h.gr", URI: "/", Scope: "web", ConfirmByAsk: true,
		AskClk: " ask_clk=42/310 would_skip_clk=1", HumanityScored: true, WouldAsk: "hw", AskCtx: "farm"}
	if l := s.ConfirmLine(); !strings.Contains(l, " confirm=would_ask ask_clk=42/310 would_skip_clk=1 would_ask=hw ask_ctx=farm") {
		t.Fatalf("line %q", l)
	}
}

// A re-ask never restarts a client's ask: a client asked again every four
// minutes, never clicking, is settled five minutes after its first ask.
func TestAskClkReaskKeepsFirst(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	for m := 0; m <= 12; m += 4 {
		askClicks.noteAsk("h.gr", "198.51.100.1", t0.Add(time.Duration(m)*time.Minute))
	}
	if pct, n := askClicks.share("h.gr", t0.Add(13*time.Minute)); pct != 0 || n != 1 {
		t.Fatalf("re-asked: %d/%d", pct, n)
	}
	// Two addresses in one IPv6 /64 are one client.
	askClicks.noteAsk("v6.gr", "2001:db8:1:2::1", t0)
	askClicks.noteAsk("v6.gr", "2001:db8:1:2::2", t0)
	if _, n := askClicks.share("v6.gr", t0.Add(6*time.Minute)); n != 1 {
		t.Fatalf("/64: %d clients", n)
	}
}

// A full vhost drops its expired entries before refusing a new ask.
func TestAskClkCapsAndSweep(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	for i := 0; i < askClkMaxPerHost; i++ {
		askClicks.noteAsk("full.gr", fmt.Sprintf("10.%d.%d.1", i/256, i%256), t0)
	}
	askClicks.noteAsk("full.gr", "192.0.2.1", t0)
	if _, n := askClicks.share("full.gr", t0.Add(6*time.Minute)); n != askClkMaxPerHost {
		t.Fatalf("full: %d", n)
	}
	later := t0.Add(askClkWindow + time.Minute)
	askClicks.noteAsk("full.gr", "192.0.2.1", later)
	if _, n := askClicks.share("full.gr", later.Add(6*time.Minute)); n != 1 {
		t.Fatalf("after the sweep: %d", n)
	}
	askClicks.mu.Lock()
	total := askClicks.total
	askClicks.mu.Unlock()
	if total != 1 {
		t.Fatalf("total %d", total)
	}
}

// The total cap refuses new asks while every entry is live, and frees the
// slots of expired ones; total always equals the entries held.
func TestAskClkTotalCap(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	check := func(step string) {
		askClicks.mu.Lock()
		defer askClicks.mu.Unlock()
		n := 0
		for _, m := range askClicks.hosts {
			n += len(m)
		}
		if n != askClicks.total {
			t.Fatalf("%s: total %d, entries %d", step, askClicks.total, n)
		}
	}
	for i := 0; i < askClkMaxTotal; i++ {
		askClicks.noteAsk(fmt.Sprintf("h%d.gr", i/askClkMaxPerHost), fmt.Sprintf("10.%d.%d.%d", i/65536, i/256%256, i%256), t0)
	}
	check("filled")
	askClicks.noteAsk("new.gr", "192.0.2.9", t0.Add(time.Minute))
	if _, n := askClicks.share("new.gr", t0.Add(7*time.Minute)); n != 0 {
		t.Fatal("an ask over the cap was kept")
	}
	check("refused")
	later := t0.Add(askClkWindow + 2*time.Second)
	askClicks.noteAsk("new.gr", "192.0.2.9", later)
	check("after the sweep")
	if _, n := askClicks.share("new.gr", later.Add(6*time.Minute)); n != 1 {
		t.Fatal("not kept after the sweep")
	}
	// An expired key on a vhost that is not full is overwritten in place.
	askClicks.noteAsk("new.gr", "192.0.2.9", later.Add(askClkWindow))
	check("overwrite")
}

func TestAskClkNet(t *testing.T) {
	for ip, want := range map[string]string{
		"1.2.3.4":        "1.2.0.0/16",
		"1.2.200.4":      "1.2.0.0/16",
		"::ffff:1.2.3.4": "1.2.0.0/16",
		"2001:db8:1::1":  "2001:db8::/32",
		"bad":            "",
	} {
		if got := askClkNet(ip); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
}
