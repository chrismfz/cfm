package webdetector

import (
	"path/filepath"
	"testing"
	"time"
)

// An unclicked ask is written once, after the latest token expired; a clicked
// one never; the row carries the first ask's address and readings.
func TestAskMissed(t *testing.T) {
	askClicks.reset()
	resetAskMissForTest()
	t.Cleanup(func() { askClicks.reset(); resetAskMissForTest() })
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := &Engine{history: hs}
	t0 := time.Now()
	askClicks.noteAskWith("miss.gr", "192.0.2.1", "auto+dc", "hs_add", t0)
	askClicks.noteAskWith("click.gr", "192.0.2.2", "farm", "hw", t0)
	askClicks.noteClick("click.gr", "192.0.2.2", t0.Add(time.Minute))
	// A re-ask 4 minutes in: the latest token decides.
	askClicks.noteAskWith("miss.gr", "192.0.2.1", "auto", "hw", t0.Add(4*time.Minute))

	e.emitAskMissed(t0.Add(confirmTokenTTL + time.Minute)) // 6 min: the re-ask's token is live
	resetAskMissForTest()
	e.emitAskMissed(t0.Add(4*time.Minute + confirmTokenTTL + time.Second))
	resetAskMissForTest()
	e.emitAskMissed(t0.Add(20 * time.Minute)) // never twice

	evs, err := hs.QueryEvents("", "", "challenge_ask_missed", 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("rows: %v (err %v)", evs, err)
	}
	ev := evs[0]
	if ev.Host != "miss.gr" || ev.IP != "192.0.2.1" || ev.Payload["v2_ask_ctx"] != "auto+dc" || ev.Payload["v2_would_ask"] != "hs_add" {
		t.Fatalf("row: %+v", ev)
	}
	if at, _ := ev.Payload["asked_at"].(float64); int64(at) != t0.Unix() {
		t.Fatalf("asked_at %v", ev.Payload["asked_at"])
	}
}

// Passes are spaced and capped.
func TestAskMissedThrottleAndCap(t *testing.T) {
	askClicks.reset()
	resetAskMissForTest()
	t.Cleanup(func() { askClicks.reset(); resetAskMissForTest() })
	t0 := time.Now()
	for i := 0; i < askMissMaxPerPass+10; i++ {
		askClicks.noteAsk("cap.gr", "10.0."+itoa(i/256)+"."+itoa(i%256), t0)
	}
	now := t0.Add(confirmTokenTTL)
	if n := len(askClicks.drainMissed(now, askMissMaxPerPass)); n != askMissMaxPerPass {
		t.Fatalf("first drain %d", n)
	}
	if n := len(askClicks.drainMissed(now, askMissMaxPerPass)); n != 10 {
		t.Fatalf("second drain %d", n)
	}
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := &Engine{history: hs}
	askClicks.noteAsk("late.gr", "192.0.2.9", t0)
	first := now.Add(-10 * time.Second)
	e.emitAskMissed(first) // not due yet; starts the spacing
	e.emitAskMissed(now)   // due, but within askMissEvery of the last pass
	if evs, _ := hs.QueryEvents("late.gr", "", "challenge_ask_missed", 5); len(evs) != 0 {
		t.Fatalf("throttle: %d rows", len(evs))
	}
	e.emitAskMissed(first.Add(askMissEvery))
	if evs, _ := hs.QueryEvents("late.gr", "", "challenge_ask_missed", 5); len(evs) != 1 {
		t.Fatalf("after the spacing: %d rows", len(evs))
	}
}
