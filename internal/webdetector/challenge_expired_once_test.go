package webdetector

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func newExpirySweepTestEngine(t *testing.T) *Engine {
	t.Helper()
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.jsonl"), 30, time.Hour, 0)
	if err != nil {
		t.Fatalf("NewHistoryStore: %v", err)
	}
	return &Engine{
		history:         hs,
		chalAPI:         NewChallengeAPIStore(1000),
		chalExpiredSeen: make(map[string]time.Time),
	}
}

func expiredRows(t *testing.T, e *Engine) []HistoryEvent {
	t.Helper()
	rows, err := e.history.QueryEvents("", "", "challenge_expired_unsolved", 5000)
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	return rows
}

// setIPExpiry moves a store row's expiry, as if its TTL had lapsed earlier.
func setIPExpiry(e *Engine, ip string, at time.Time) {
	e.chalAPI.mu.Lock()
	e.chalAPI.ips[ip].ExpiresAt = at
	e.chalAPI.mu.Unlock()
}

// An expired per-IP challenge that lives past the emit-map prune horizon must
// be reported exactly once. Before the fix nothing removed the row from the
// store and pruneEmitMaps dropped its seen-key every horizon (~20 min), so the
// same expiry was re-reported on every prune (avglb, 2026-12-15: ~161 rows
// every 20 minutes, the same (ip, host, expires_at) each time).
func TestExpiredIPChallenge_ReportedOnceAcrossPruneHorizons(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	e.chalAPI.RecordIPChallenge("203.0.113.7", "shop.example.gr", "CHALLENGE_PATHS", "/wp-login.php", "GET", 404, 10*time.Minute)

	t0 := time.Now()
	setIPExpiry(e, "203.0.113.7", t0.Add(-time.Minute))

	// Six hours of sweeps every minute, with the emit-map prune running every
	// 20 minutes as the tick loop does.
	for i := 0; i < 6*60; i++ {
		now := t0.Add(time.Duration(i) * time.Minute)
		if i%20 == 0 {
			e.pruneEmitMaps(now)
		}
		e.expireOldChallengesAt(now)
	}

	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d challenge_expired_unsolved rows, want exactly 1", len(rows))
	}
	if _, ok := e.chalAPI.GetIP("203.0.113.7"); ok {
		t.Fatalf("expired row still in the store after the retention")
	}
	if len(e.chalExpiredSeen) != 0 {
		t.Fatalf("seen map kept %d keys for rows that are gone", len(e.chalExpiredSeen))
	}
}

// The row stays visible for chalExpiredRetention after its expiry, then goes.
func TestExpiredIPChallenge_RowKeptForRetentionThenDropped(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	e.chalAPI.RecordIPChallenge("203.0.113.8", "shop.example.gr", "CHALLENGE_NO_UA", "/", "GET", 200, 10*time.Minute)
	exp := time.Now().Add(-time.Minute)
	setIPExpiry(e, "203.0.113.8", exp)

	e.expireOldChallengesAt(exp.Add(chalExpiredRetention - time.Second))
	if _, ok := e.chalAPI.GetIP("203.0.113.8"); !ok {
		t.Fatalf("row dropped before the retention")
	}
	e.expireOldChallengesAt(exp.Add(chalExpiredRetention + time.Second))
	if _, ok := e.chalAPI.GetIP("203.0.113.8"); ok {
		t.Fatalf("row kept after the retention")
	}
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// A challenge re-armed after it expired is a new challenge: its own expiry is
// reported again (once), and the store keeps the re-armed row.
func TestExpiredIPChallenge_RearmedExpiryReportedAgain(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.9"
	e.chalAPI.RecordIPChallenge(ip, "shop.example.gr", "CHALLENGE_ERR_RATIO", "/", "GET", 404, 10*time.Minute)
	t0 := time.Now()
	setIPExpiry(e, ip, t0.Add(-time.Minute))
	e.expireOldChallengesAt(t0)
	e.expireOldChallengesAt(t0.Add(time.Minute))

	// Re-armed: live again, no report, seen-key cleared.
	e.chalAPI.RecordIPChallenge(ip, "shop.example.gr", "CHALLENGE_ERR_RATIO", "/", "GET", 404, 10*time.Minute)
	e.expireOldChallengesAt(t0.Add(2 * time.Minute))
	if len(e.chalExpiredSeen) != 0 {
		t.Fatalf("seen-key kept for a re-armed (live) row")
	}
	// Expires again with another ExpiresAt.
	setIPExpiry(e, ip, t0.Add(3*time.Minute))
	e.expireOldChallengesAt(t0.Add(4 * time.Minute))
	e.expireOldChallengesAt(t0.Add(5 * time.Minute))

	if rows := expiredRows(t, e); len(rows) != 2 {
		t.Fatalf("got %d rows, want 2 (one per expiry)", len(rows))
	}
}

// ForgetExpiredIP never drops a row re-armed after the sweep read it.
func TestChallengeAPIStore_ForgetExpiredIPKeepsARearmedRow(t *testing.T) {
	s := NewChallengeAPIStore(10)
	s.RecordIPChallenge("198.51.100.1", "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, time.Minute)
	old := time.Now().Add(-2 * time.Hour)
	s.mu.Lock()
	s.ips["198.51.100.1"].ExpiresAt = old
	s.mu.Unlock()
	read := s.ExpiredIPChallenges(time.Now())
	if len(read) != 1 {
		t.Fatalf("ExpiredIPChallenges = %d rows, want 1", len(read))
	}
	s.RecordIPChallenge("198.51.100.1", "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, time.Minute)
	if s.ForgetExpiredIP("198.51.100.1", read[0].ExpiresAt) {
		t.Fatalf("ForgetExpiredIP dropped a re-armed row")
	}
	if _, ok := s.GetIP("198.51.100.1"); !ok {
		t.Fatalf("re-armed row is gone")
	}
}

// ExpiredIPChallenges is uncapped (ListIPs' 2000 cap, newest first, hid the
// oldest rows from the sweep), and a solve-only row ages out.
func TestChallengeAPIStore_ExpiredUncappedAndIdlePruned(t *testing.T) {
	s := NewChallengeAPIStore(10)
	past := time.Now().Add(-time.Minute)
	s.mu.Lock()
	for i := 0; i < 2500; i++ {
		ip := "10.0." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256)
		s.ips[ip] = &ChallengeIPState{IP: ip, State: "challenge", ExpiresAt: past, LastSeen: past}
	}
	s.ips["192.0.2.1"] = &ChallengeIPState{IP: "192.0.2.1", Solves: 1, LastSeen: time.Now().Add(-25 * time.Hour)}
	s.ips["192.0.2.2"] = &ChallengeIPState{IP: "192.0.2.2", Solves: 1, LastSeen: time.Now()}
	s.mu.Unlock()

	if got := len(s.ExpiredIPChallenges(time.Now())); got != 2500 {
		t.Fatalf("ExpiredIPChallenges = %d, want 2500", got)
	}
	if n := s.PruneIdleIPs(time.Now().Add(-chalIdleRetention)); n != 1 {
		t.Fatalf("PruneIdleIPs dropped %d, want 1", n)
	}
	if _, ok := s.GetIP("192.0.2.2"); !ok {
		t.Fatalf("a recent solve-only row was pruned")
	}
}

// A solve on another host rewrites the row's Host (RecordSolved) but not its
// expiry: that is the same expiry, never a second report.
func TestExpiredIPChallenge_SolveOnAnotherHostIsNotANewExpiry(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.10"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	t0 := time.Now()
	setIPExpiry(e, ip, t0.Add(-time.Minute))
	e.expireOldChallengesAt(t0)
	e.chalAPI.RecordSolved(ip, "b.gr", "/", "web", 16, 0)
	e.expireOldChallengesAt(t0.Add(time.Minute))
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	e.expireOldChallengesAt(t0.Add(2 * time.Minute))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// The sweep reads every expired row: with more than ListIPs' old 2000 cap,
// each one is reported once and then dropped.
func TestExpiredIPChallenge_SweepIsUncapped(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	t0 := time.Now()
	past := t0.Add(-2 * chalExpiredRetention)
	e.chalAPI.mu.Lock()
	for i := 0; i < 2500; i++ {
		ip := "10.1." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256)
		// LastSeen spread so the oldest would sort past a 2000 cap.
		e.chalAPI.ips[ip] = &ChallengeIPState{IP: ip, State: "challenge", Host: "a.gr",
			ExpiresAt: past, LastSeen: past.Add(time.Duration(i) * time.Second)}
	}
	e.chalAPI.mu.Unlock()
	e.expireOldChallengesAt(t0) // ONE sweep: a capped read would leave 500
	if rows := expiredRows(t, e); len(rows) != 2500 {
		t.Fatalf("got %d rows, want 2500", len(rows))
	}
	if n := len(e.chalAPI.ListIPs("", "all", 5000)); n != 0 {
		t.Fatalf("%d expired rows left in the store", n)
	}
}

// A per-IP challenge the IP solved did not "expire unsolved": RecordSolved
// never moves the row out of State=="challenge", so before the solve was
// compared with the issue time every solved challenge was reported expired
// once its TTL lapsed. The row still ages out.
func TestExpiredIPChallenge_SolvedThenExpiredIsNotReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.20"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	exp := time.Now().Add(time.Millisecond) // lapses after the solve
	setIPExpiry(e, ip, exp)

	e.expireOldChallengesAt(exp.Add(time.Minute))
	e.expireOldChallengesAt(exp.Add(chalExpiredRetention + time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows for a solved challenge, want 0", len(rows))
	}
	if _, ok := e.chalAPI.GetIP(ip); ok {
		t.Fatalf("solved, expired row kept after the retention")
	}
}

// Solved, then challenged again once the solved challenge lapsed: the new
// challenge going unsolved is reported.
func TestExpiredIPChallenge_ReChallengeAfterSolveIsReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.21"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	t0 := time.Now().Add(time.Millisecond)
	setIPExpiry(e, ip, t0) // the solved challenge lapses after the solve
	time.Sleep(2 * time.Millisecond)
	e.expireOldChallengesAt(time.Now())
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	exp := time.Now().Add(time.Second)
	setIPExpiry(e, ip, exp)
	e.expireOldChallengesAt(exp.Add(time.Minute))
	e.expireOldChallengesAt(exp.Add(2 * time.Minute))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1 (the second, unsolved challenge)", len(rows))
	}
}

// A web solve ends the live challenge (the edge released the IP on every
// host), so a rule that fires again starts a new one: unanswered, it is
// reported once.
func TestExpiredIPChallenge_RefreshAfterSolveIsANewChallenge(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.23"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	first, _ := e.chalAPI.GetIP(ip)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	time.Sleep(2 * time.Millisecond)
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	again, _ := e.chalAPI.GetIP(ip)
	if !again.IssuedAt.After(first.IssuedAt) {
		t.Fatalf("a challenge after a web solve kept IssuedAt %v", again.IssuedAt)
	}
	exp := time.Now().Add(-time.Minute)
	setIPExpiry(e, ip, exp)
	e.expireOldChallengesAt(exp.Add(time.Minute))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// A panel-port solve (scope panel:<port>) does not release the web per-IP
// decision, so it does not answer the web challenge: its expiry is reported.
func TestExpiredIPChallenge_PanelSolveDoesNotAnswerWebChallenge(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.24"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "panel:2083", 16, 0)
	exp := time.Now().Add(-time.Minute)
	setIPExpiry(e, ip, exp)
	e.expireOldChallengesAt(exp.Add(time.Minute))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// A solve after the challenge lapsed does not answer it.
func TestExpiredIPChallenge_SolveAfterLapseIsReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.25"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	exp := time.Now().Add(-time.Second)
	setIPExpiry(e, ip, exp)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	e.expireOldChallengesAt(time.Now())
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// A per-IP challenge covers every host: a solve on another host answers it.
func TestExpiredIPChallenge_SolveOnOtherHostIsNotReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	ip := "203.0.113.22"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_NO_UA", "/", "GET", 200, 10*time.Minute)
	e.chalAPI.RecordSolved(ip, "b.gr", "/", "web", 16, 0)
	exp := time.Now().Add(time.Millisecond) // lapses after the solve
	setIPExpiry(e, ip, exp)
	e.expireOldChallengesAt(exp.Add(time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows, want 0", len(rows))
	}
}

// A refresh of a live, unsolved challenge keeps its issue time, so a solve
// between two refreshes still answers it.
func TestRecordIPChallenge_RefreshKeepsIssuedAt(t *testing.T) {
	s := NewChallengeAPIStore(10)
	ip := "198.51.100.30"
	s.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute)
	first, _ := s.GetIP(ip)
	time.Sleep(2 * time.Millisecond)
	if s.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, 10*time.Minute) {
		t.Fatalf("a refresh of a live challenge reported as new")
	}
	again, _ := s.GetIP(ip)
	if !again.IssuedAt.Equal(first.IssuedAt) {
		t.Fatalf("refresh moved IssuedAt: %v -> %v", first.IssuedAt, again.IssuedAt)
	}
}
