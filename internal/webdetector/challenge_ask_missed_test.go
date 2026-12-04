package webdetector

import (
	"net/http"
	"net/http/httptest"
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
	if evs, _ := hs.QueryEvents("", "", "challenge_ask_missed", 10); len(evs) != 0 {
		t.Fatalf("written while the re-ask's token lives: %d", len(evs))
	}
	resetAskMissForTest()
	e.emitAskMissed(t0.Add(4*time.Minute + confirmTokenTTL + askMissGrace + time.Second))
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
	now := t0.Add(confirmTokenTTL + askMissGrace)
	if n := len(askClicks.drainMissed(now, askMissMaxPerPass)); n != askMissMaxPerPass {
		t.Fatalf("first drain %d", n)
	}
	if n := len(askClicks.drainMissed(now, askMissMaxPerPass+10)); n != 10 {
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

// A client asked again and again past its window gets a row per window; a
// click on a re-ask's token past the first ask's window is still a click.
func TestAskMissedAcrossWindows(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	rows := 0
	for m := 0; m <= 120; m += 4 { // asked every 4 minutes for 2 hours, never clicked
		at := t0.Add(time.Duration(m) * time.Minute)
		askClicks.noteAskWith("farm.gr", "192.0.2.1", "farm", "hw", at)
		rows += len(askClicks.drainMissed(at.Add(time.Second), askMissMaxPerPass))
	}
	rows += len(askClicks.drainMissed(t0.Add(130*time.Minute), askMissMaxPerPass))
	if rows != 4 { // one per 30-minute window: first asks at 0, 32, 64, 96 minutes
		t.Fatalf("rows over 2 hours: %d", rows)
	}

	askClicks.reset()
	askClicks.noteAskWith("late.gr", "192.0.2.2", "auto", "hs_add", t0)
	askClicks.noteAskWith("late.gr", "192.0.2.2", "auto", "hs_add", t0.Add(27*time.Minute))
	// A sweep past the window keeps the entry while the re-ask's token
	// lives, so the click after it still lands.
	askClicks.mu.Lock()
	askClicks.sweepLocked(t0.Add(30*time.Minute+30*time.Second), true)
	askClicks.mu.Unlock()
	askClicks.noteClick("late.gr", "192.0.2.2", t0.Add(31*time.Minute))
	if got := askClicks.drainMissed(t0.Add(40*time.Minute), askMissMaxPerPass); len(got) != 0 {
		t.Fatalf("a clicked client got a row: %+v", got)
	}
	// An unclicked one swept past its window still gets its row.
	askClicks.noteAskWith("swept.gr", "192.0.2.3", "auto", "hw", t0)
	askClicks.mu.Lock()
	askClicks.sweepLocked(t0.Add(31*time.Minute), true)
	askClicks.mu.Unlock()
	if got := askClicks.drainMissed(t0.Add(32*time.Minute), askMissMaxPerPass); len(got) != 1 || got[0].host != "swept.gr" {
		t.Fatalf("swept entry: %+v", got)
	}
}

// The row as a scoped caller reads it: the ask's readings are the operator's
// arm and go; the row, its address and asked_at stay. An admin keeps all.
func TestAskMissedScopedRedaction(t *testing.T) {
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
	askClicks.noteAskWith("shop.example.com", "192.0.2.1", "auto+dc", "hs_add", t0)
	e.emitAskMissed(t0.Add(confirmTokenTTL + askMissGrace))
	evs, err := hs.QueryEvents("", "", "challenge_ask_missed", 5)
	if err != nil || len(evs) != 1 {
		t.Fatalf("rows: %v %v", evs, err)
	}
	admin := []HistoryEvent{evs[0]}
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(adminCtx()), admin)
	if admin[0].Payload["v2_ask_ctx"] != "auto+dc" || admin[0].Payload["v2_would_ask"] != "hs_add" {
		t.Fatalf("admin lost the readings: %v", admin[0].Payload)
	}
	evs, _ = hs.QueryEvents("", "", "challenge_ask_missed", 5)
	rows := []HistoryEvent{evs[0]}
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(scopedCtx("shop.example.com")), rows)
	for k := range rows[0].Payload {
		if len(k) >= 2 && k[:2] == "v2" {
			t.Errorf("%s crossed the scoped boundary", k)
		}
	}
	if _, ok := rows[0].Payload["asked_at"]; !ok || rows[0].IP != "192.0.2.1" {
		t.Fatalf("scoped row: %+v", rows[0])
	}
}

// Past the hour's budget the misses are counted, not written.
func TestAskMissedHourBudget(t *testing.T) {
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
	for i := 0; i < 20; i++ {
		askClicks.noteAsk("budget.gr", "10.2.0."+itoa(i), t0)
	}
	now := t0.Add(confirmTokenTTL + askMissGrace)
	askMissMu.Lock()
	askMissHour, askMissWritten = now.Unix()/3600, askMissHourBudget-5
	askMissMu.Unlock()
	e.emitAskMissed(now)
	if evs, _ := hs.QueryEvents("budget.gr", "", "challenge_ask_missed", 50); len(evs) != 5 {
		t.Fatalf("rows under the budget: %d", len(evs))
	}
	// The rest were drained (counted), not kept for later.
	if n := len(askClicks.drainMissed(now, askMissMaxPerPass)); n != 0 {
		t.Fatalf("left in the ledger: %d", n)
	}
}

// Asked again after its window on a full vhost: one row for the window that
// ended, not one from the retire and another from the sweep, whether the
// ended window's last token expired or still lives.
func TestAskMissedNoDuplicateAtFullHost(t *testing.T) {
	for _, reask := range []time.Duration{0, 27 * time.Minute} {
		askMissedNoDuplicateAtFullHost(t, reask)
	}
}

func askMissedNoDuplicateAtFullHost(t *testing.T, reask time.Duration) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	t0 := time.Now()
	askClicks.noteAskWith("full.gr", "192.0.2.1", "auto", "hw", t0)
	if reask > 0 {
		askClicks.noteAskWith("full.gr", "192.0.2.1", "auto", "hw", t0.Add(reask))
	}
	late := t0.Add(30*time.Minute + 10*time.Second)
	for i := 0; i < askClkMaxPerHost-1; i++ { // live entries fill the vhost
		// 30 s before: the ledger's once-a-minute sweep does not run again at
		// late, so the rollover itself must drop the ended entry.
		askClicks.noteAsk("full.gr", "10.3."+itoa(i/256)+"."+itoa(i%256), late.Add(-30*time.Second))
	}
	askClicks.noteAskWith("full.gr", "192.0.2.1", "auto", "hw", late)
	got := askClicks.drainMissed(late.Add(time.Second), askMissPendingMax)
	n := 0
	for _, m := range got {
		if m.ip == "192.0.2.1" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("re-ask at %v: rows for the ended window: %d", reask, n)
	}
}

// pending is bounded, and a pass takes at most its limit from it.
func TestAskMissedPendingBounds(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	askClicks.mu.Lock()
	for i := 0; i < askMissPendingMax+10; i++ {
		askClicks.retireLocked("p.gr", askClkEntry{ip: "10.4.0.1"})
	}
	held := len(askClicks.pending)
	askClicks.mu.Unlock()
	if held != askMissPendingMax {
		t.Fatalf("pending held %d", held)
	}
	if n := len(askClicks.drainMissed(time.Now(), askMissMaxPerPass)); n != askMissMaxPerPass {
		t.Fatalf("a pass took %d", n)
	}
	askClicks.mu.Lock()
	left := len(askClicks.pending)
	askClicks.mu.Unlock()
	if left != askMissPendingMax-askMissMaxPerPass {
		t.Fatalf("pending left %d", left)
	}
}

// Misses a full pending list drops are counted for the log line.
func TestAskMissedPendingDroppedCounted(t *testing.T) {
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	askClicks.mu.Lock()
	for i := 0; i < askMissPendingMax+7; i++ {
		askClicks.retireLocked("p.gr", askClkEntry{ip: "10.4.0.1"})
	}
	askClicks.mu.Unlock()
	if _, dropped := askClicks.drainMissedCounted(time.Now(), 1); dropped != 7 {
		t.Fatalf("dropped %d", dropped)
	}
	if _, dropped := askClicks.drainMissedCounted(time.Now(), 1); dropped != 0 {
		t.Fatalf("not reset: %d", dropped)
	}
}

// A miss already written is never retired into another row: not when the
// client is asked again after its window, not when a sweep drops it.
func TestAskMissedWrittenNotRetiredAgain(t *testing.T) {
	for _, viaSweep := range []bool{false, true} {
		askClicks.reset()
		t0 := time.Now()
		askClicks.noteAskWith("w.gr", "192.0.2.1", "auto", "hw", t0)
		rows := len(askClicks.drainMissed(t0.Add(7*time.Minute), askMissMaxPerPass))
		if viaSweep {
			askClicks.mu.Lock()
			askClicks.sweepLocked(t0.Add(31*time.Minute), true)
			askClicks.mu.Unlock()
		} else {
			askClicks.noteAskWith("w.gr", "192.0.2.1", "auto", "hw", t0.Add(31*time.Minute))
		}
		for _, m := range askClicks.drainMissed(t0.Add(32*time.Minute), askMissMaxPerPass) {
			if m.at.Equal(t0) {
				rows++
			}
		}
		if rows != 1 {
			t.Fatalf("sweep=%v: rows for the first window: %d", viaSweep, rows)
		}
	}
	askClicks.reset()
}

// The hour budget starts again at the next clock hour.
func TestAskMissedHourBudgetResets(t *testing.T) {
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
	askClicks.noteAsk("hr.gr", "192.0.2.7", t0)
	now := t0.Add(confirmTokenTTL + askMissGrace)
	askMissMu.Lock()
	askMissHour, askMissWritten = now.Unix()/3600-1, askMissHourBudget // last hour spent
	askMissMu.Unlock()
	e.emitAskMissed(now)
	if evs, _ := hs.QueryEvents("hr.gr", "", "challenge_ask_missed", 5); len(evs) != 1 {
		t.Fatalf("rows in a new hour: %d", len(evs))
	}
}
