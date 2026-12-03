package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestVhostProfileLine(t *testing.T) {
	reSolves.reset()
	askClicks.reset()
	t.Cleanup(func() { reSolves.reset(); askClicks.reset() })
	now := time.Now()
	for i := 0; i < 3; i++ {
		reSolves.record("shop.gr", "198.51.100.9", now.Add(time.Duration(i)*time.Second))
	}
	reSolves.record("shop.gr", "198.51.100.10", now)
	e := &Engine{}
	row := SuspiciousRow{Host: "shop.gr", UniqueIPs: 120, RPS: 1.5, Score: 0.52, Reasons: []string{"scanner_like_path_diversity"},
		BotRatio: 0.1, UADiversity: 0.09, PathDiversity: 0.47, PostRatio: 0.02, ErrRatio: 0.18}
	l := e.vhostProfileLine("shop.gr", row, now.Add(time.Minute))
	for _, want := range []string{
		"signal=vhost_profile host=shop.gr uniq=120 rps=1.50 score=0.52 reasons=scanner_like_path_diversity chal=none trigger=-",
		" dc=- bot=0.10 uad=0.09 pathd=0.47 post=0.02 err=0.18 farm=0 outl=- facet=- cost=- ",
		" clients=2 resolvers=1 ask_clk=-",
	} {
		if !strings.Contains(l, want) {
			t.Fatalf("missing %q in %q", want, l)
		}
	}
}

// The emit is gated on ABUSE_SHADOW and throttled to one pass per interval.
func TestVhostProfileEmitGateAndThrottle(t *testing.T) {
	resetVhostProfileForTest()
	t.Cleanup(resetVhostProfileForTest)
	var lines []string
	orig := vhostProfileLog
	vhostProfileLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { vhostProfileLog = orig })
	now := time.Now()
	(&Engine{}).emitAbuseShadowVhostProfile(now)
	vhostProfileMu.Lock()
	ran := !vhostProfileLastRun.IsZero()
	vhostProfileMu.Unlock()
	if ran || len(lines) != 0 {
		t.Fatal("ran with ABUSE_SHADOW off")
	}
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	e.emitAbuseShadowVhostProfile(now)
	vhostProfileMu.Lock()
	first := vhostProfileLastRun
	vhostProfileMu.Unlock()
	if first.IsZero() {
		t.Fatal("did not run")
	}
	e.emitAbuseShadowVhostProfile(now.Add(time.Minute))
	vhostProfileMu.Lock()
	again := vhostProfileLastRun
	vhostProfileMu.Unlock()
	if !again.Equal(first) {
		t.Fatal("not throttled")
	}
	if len(lines) != 0 {
		t.Fatalf("lines with no traffic: %v", lines)
	}
}

// With traffic: only vhosts at 50+ addresses, busiest first, at most
// vhostProfileMaxLines, and a Host that would forge fields is skipped.
func TestVhostProfileEmitSelection(t *testing.T) {
	resetVhostProfileForTest()
	t.Cleanup(resetVhostProfileForTest)
	var lines []string
	orig := vhostProfileLog
	vhostProfileLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { vhostProfileLog = orig })
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	now := time.Now()
	snap := map[string]MiniMetrics{
		"small.gr": {RPSTotal: 1, UniqueIPs: 49},
		"mid.gr":   {RPSTotal: 1, UniqueIPs: 60},
		"big.gr":   {RPSTotal: 1, UniqueIPs: 300},
		"bad host": {RPSTotal: 1, UniqueIPs: 500},
		"x=1.gr":   {RPSTotal: 1, UniqueIPs: 500},
	}
	for i := 0; i < vhostProfileMaxLines+5; i++ {
		snap[fmt.Sprintf("fill%02d.gr", i)] = MiniMetrics{RPSTotal: 1, UniqueIPs: 100}
	}
	e.longwin.Tick(now, snap)
	e.emitAbuseShadowVhostProfile(now)
	if len(lines) != vhostProfileMaxLines {
		t.Fatalf("%d lines", len(lines))
	}
	if !strings.Contains(lines[0], " host=big.gr ") {
		t.Fatalf("busiest first: %s", lines[0])
	}
	for _, l := range lines {
		for _, bad := range []string{"host=small.gr", "host=mid.gr", "host=bad", "host=x=1"} {
			if strings.Contains(l, bad+" ") {
				t.Fatalf("unexpected %s in %s", bad, l)
			}
		}
	}
}
