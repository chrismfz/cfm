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
	if s := askClkSuffix("h.gr", t0); s != "" {
		t.Fatalf("empty: %q", s)
	}
	// 30 asks; 9 clicked (30 %).
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		askClicks.noteAsk("h.gr", ip, t0)
		if i < 9 {
			askClicks.noteClick("h.gr", ip, t0.Add(time.Minute))
		}
	}
	// Before the token's life: only the clicked ones are settled.
	if pct, n := askClicks.share("h.gr", t0.Add(2*time.Minute)); pct != 100 || n != 9 {
		t.Fatalf("early: %d/%d", pct, n)
	}
	now := t0.Add(confirmTokenTTL + time.Second)
	if s := askClkSuffix("h.gr", now); s != " ask_clk=30/30 would_skip_clk=1" {
		t.Fatalf("settled: %q", s)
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
	s := askClkSuffix("farm.gr", t0.Add(10*time.Minute))
	if s != " ask_clk=2/40" || strings.Contains(s, "would_skip") {
		t.Fatalf("farm: %q", s)
	}
}

func TestConfirmLine_AskClk(t *testing.T) {
	s := ChallengeSolve{IP: "203.0.113.5", Host: "h.gr", URI: "/", Scope: "web", ConfirmByAsk: true, AskClk: " ask_clk=42/310 would_skip_clk=1"}
	if l := s.ConfirmLine(); !strings.Contains(l, " confirm=would_ask ask_clk=42/310 would_skip_clk=1") {
		t.Fatalf("line %q", l)
	}
}
