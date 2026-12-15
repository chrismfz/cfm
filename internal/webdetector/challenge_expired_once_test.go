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

// fakeStoreClock drives the store's clock (nowFn) so an issue, a solve and a
// refresh are ordered exactly, with no sleeps.
type fakeStoreClock struct{ t time.Time }

func (c *fakeStoreClock) now() time.Time       { return c.t }
func (c *fakeStoreClock) step(d time.Duration) { c.t = c.t.Add(d) }
func withFakeClock(e *Engine) *fakeStoreClock {
	c := &fakeStoreClock{t: time.Now().Truncate(time.Second)}
	e.chalAPI.nowFn = c.now
	return c
}

const chalTTL = 10 * time.Minute

// A per-IP challenge the IP solved did not "expire unsolved": RecordSolved
// never moves the row out of State=="challenge", so before the solve was
// compared with the issue time every solved challenge was reported expired
// once its TTL lapsed. The row still ages out.
func TestExpiredIPChallenge_SolvedThenExpiredIsNotReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	ip := "203.0.113.20"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)

	e.expireOldChallengesAt(c.t.Add(chalTTL))
	e.expireOldChallengesAt(c.t.Add(chalTTL + chalExpiredRetention + time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows for a solved challenge, want 0", len(rows))
	}
	if _, ok := e.chalAPI.GetIP(ip); ok {
		t.Fatalf("solved, expired row kept after the retention")
	}
}

// Solved, then challenged again once the solved challenge lapsed: the new
// challenge going unsolved is reported (once), whatever the rule.
func TestExpiredIPChallenge_ReChallengeAfterSolveIsReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	ip := "203.0.113.21"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_UNIQPATHS_IP", "/", "GET", 404, chalTTL)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	c.step(chalTTL) // the solved challenge lapsed
	e.expireOldChallengesAt(c.t)
	c.step(time.Minute)
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_UNIQPATHS_IP", "/", "GET", 404, chalTTL)
	e.expireOldChallengesAt(c.t.Add(chalTTL + time.Minute))
	e.expireOldChallengesAt(c.t.Add(chalTTL + 2*time.Minute))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1 (the second, unsolved challenge)", len(rows))
	}
}

// bridgeRevoke records a revocation the way the sink's malpath / manual
// paths do (revokeClearanceLocked under b.mu), with the Engine's hook wired.
func bridgeRevoke(b *NginxBridge, ip string, until time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.revokeClearanceLocked(ip, until, time.Now())
}

func newRevokeBridge(e *Engine) *NginxBridge {
	b := NewNginxBridge("/tmp/cfm-test-revoke.sock", "tok", time.Minute, time.Minute)
	b.onClearanceRevoked = e.chalAPI.RestartSolvedChallenge
	return b
}

// A revocation the bridge newly records puts the challenge back in front of a
// client that had solved (the edge stops honouring its cookie): a new
// challenge, reported once if it goes unanswered.
func TestExpiredIPChallenge_NewRevocationAfterSolveIsANewChallenge(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	b := newRevokeBridge(e)
	ip := "203.0.113.23"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_UNIQPATHS_IP", "/", "GET", 404, chalTTL)
	first, _ := e.chalAPI.GetIP(ip)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	// The IP stays flagged: detector refreshes keep the row live past the
	// sink's 30m cooldown, then malpath re-arms and the bridge revokes.
	for i := 0; i < 7; i++ {
		c.step(5 * time.Minute)
		e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_UNIQPATHS_IP", "/", "GET", 404, chalTTL)
	}
	if mid, _ := e.chalAPI.GetIP(ip); !mid.IssuedAt.Equal(first.IssuedAt) {
		t.Fatalf("a refresh of the live, solved row moved IssuedAt")
	}
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	if !bridgeRevoke(b, ip, time.Now().Add(chalTTL)) {
		t.Fatalf("revocation not recorded")
	}
	again, _ := e.chalAPI.GetIP(ip)
	if !again.IssuedAt.After(first.IssuedAt) {
		t.Fatalf("a new revocation after a web solve kept IssuedAt %v", again.IssuedAt)
	}
	e.expireOldChallengesAt(c.t.Add(chalTTL + time.Minute))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// Inside the sink's CHALLENGE_COOLDOWN a malpath re-fire is suppressed: the
// detector re-records the row, but nothing revokes or pushes, so the cleared
// client never sees it and the answered challenge is not reported.
func TestExpiredIPChallenge_MalpathRefireWithoutRevocationIsNotReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	ip := "203.0.113.27"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	for i := 0; i < 6; i++ {
		c.step(5 * time.Second)
		e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	}
	e.expireOldChallengesAt(c.t.Add(chalTTL + time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows, want 0", len(rows))
	}
}

// An extension of a revocation already live changes nothing the client
// faces, and a revocation the full list refuses is never recorded: neither
// restarts the challenge.
func TestExpiredIPChallenge_ExtendedOrRefusedRevocationDoesNotRestart(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	b := newRevokeBridge(e)
	ip := "203.0.113.28"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	bridgeRevoke(b, ip, time.Now().Add(chalTTL)) // the first push's revocation, before the solve
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	c.step(5 * time.Second)
	bridgeRevoke(b, ip, time.Now().Add(2*chalTTL)) // still live: an extension

	full := "203.0.113.29"
	e.chalAPI.RecordIPChallenge(full, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	e.chalAPI.RecordSolved(full, "a.gr", "/", "web", 16, 0)
	before, _ := e.chalAPI.GetIP(full)
	c.step(5 * time.Second) // a wrong restart would now stamp a later IssuedAt
	b.mu.Lock()
	for i := 0; len(b.clrRevoked) < clearanceRevokeMax; i++ {
		b.clrRevoked["10.9."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256)] = time.Now().Add(time.Hour)
	}
	b.mu.Unlock()
	if bridgeRevoke(b, full, time.Now().Add(chalTTL)) {
		t.Fatalf("a full revocation list recorded one more")
	}
	if after, _ := e.chalAPI.GetIP(full); !after.IssuedAt.Equal(before.IssuedAt) {
		t.Fatalf("a refused revocation restarted IssuedAt: %v -> %v", before.IssuedAt, after.IssuedAt)
	}

	e.expireOldChallengesAt(c.t.Add(chalTTL + time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows, want 0", len(rows))
	}
}

// An operator's manual per-IP challenge of an hour on a solved detector row
// with minutes left: the restart raises the row's expiry to the revocation's
// end, so a solve 20 minutes later answers it and nothing is reported.
func TestExpiredIPChallenge_ManualRevocationExtendsTheRow(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	b := newRevokeBridge(e)
	ip := "203.0.113.30"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_UNIQPATHS_IP", "/", "GET", 404, chalTTL)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	c.step(7 * time.Minute) // minutes left on the detector row
	until := c.t.Add(time.Hour)
	b.mu.Lock()
	b.revokeClearanceLocked(ip, until, c.t)
	b.mu.Unlock()
	if row, _ := e.chalAPI.GetIP(ip); !row.ExpiresAt.Equal(until) {
		t.Fatalf("ExpiresAt = %v, want the revocation's end %v", row.ExpiresAt, until)
	}
	e.expireOldChallengesAt(c.t.Add(10 * time.Minute)) // the detector's expiry has passed
	c.step(20 * time.Minute)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	e.expireOldChallengesAt(until.Add(time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows, want 0", len(rows))
	}
}

// The detector re-records a flagged IP on its 5 s emit gate, but a cleared
// client never sees such a refresh (cfm.lua Step 2b) unless the bridge revokes
// its clearance: the challenge it answered is not reported, for the same rule
// or another one.
func TestExpiredIPChallenge_NonRevokingRefreshAfterSolveIsNotReported(t *testing.T) {
	for _, second := range []string{"CHALLENGE_UNIQPATHS_IP", "CHALLENGE_NO_UA"} {
		t.Run(second, func(t *testing.T) {
			e := newExpirySweepTestEngine(t)
			c := withFakeClock(e)
			ip := "203.0.113.26"
			e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_UNIQPATHS_IP", "/", "GET", 404, chalTTL)
			c.step(8 * time.Second)
			e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
			for i := 0; i < 6; i++ { // the 5 s re-fire, for 30 s
				c.step(5 * time.Second)
				e.chalAPI.RecordIPChallenge(ip, "a.gr", second, "/", "GET", 404, chalTTL)
			}
			e.expireOldChallengesAt(c.t.Add(chalTTL + time.Minute))
			e.expireOldChallengesAt(c.t.Add(chalTTL + 2*time.Minute))
			if rows := expiredRows(t, e); len(rows) != 0 {
				t.Fatalf("got %d rows, want 0", len(rows))
			}
		})
	}
}

// A panel-port solve (scope panel:<port>) does not release the web per-IP
// decision, so it does not answer the web challenge: its expiry is reported.
func TestExpiredIPChallenge_PanelSolveDoesNotAnswerWebChallenge(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	ip := "203.0.113.24"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "panel:2083", 16, 0)
	e.expireOldChallengesAt(c.t.Add(chalTTL))
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// A solve after the challenge lapsed does not answer it.
func TestExpiredIPChallenge_SolveAfterLapseIsReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	ip := "203.0.113.25"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	c.step(chalTTL + time.Second)
	e.chalAPI.RecordSolved(ip, "a.gr", "/", "web", 16, 0)
	e.expireOldChallengesAt(c.t)
	if rows := expiredRows(t, e); len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

// A per-IP challenge covers every host: a solve on another host answers it.
func TestExpiredIPChallenge_SolveOnOtherHostIsNotReported(t *testing.T) {
	e := newExpirySweepTestEngine(t)
	c := withFakeClock(e)
	ip := "203.0.113.22"
	e.chalAPI.RecordIPChallenge(ip, "a.gr", "CHALLENGE_NO_UA", "/", "GET", 200, chalTTL)
	c.step(8 * time.Second)
	e.chalAPI.RecordSolved(ip, "b.gr", "/", "web", 16, 0)
	e.expireOldChallengesAt(c.t.Add(chalTTL + time.Minute))
	if rows := expiredRows(t, e); len(rows) != 0 {
		t.Fatalf("got %d rows, want 0", len(rows))
	}
}

// A refresh of a live, unsolved challenge keeps its issue time, so a solve
// between two refreshes still answers it.
func TestRecordIPChallenge_RefreshKeepsIssuedAt(t *testing.T) {
	s := NewChallengeAPIStore(10)
	c := &fakeStoreClock{t: time.Now().Truncate(time.Second)}
	s.nowFn = c.now
	ip := "198.51.100.30"
	s.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL)
	first, _ := s.GetIP(ip)
	c.step(5 * time.Second)
	if s.RecordIPChallenge(ip, "a.gr", "CHALLENGE_PATHS", "/", "GET", 404, chalTTL) {
		t.Fatalf("a refresh of a live challenge reported as new")
	}
	again, _ := s.GetIP(ip)
	if !again.IssuedAt.Equal(first.IssuedAt) {
		t.Fatalf("refresh moved IssuedAt: %v -> %v", first.IssuedAt, again.IssuedAt)
	}
}

// The Engine wires the bridge's new-revocation hook to its challenge store.
func TestNewEngine_WiresClearanceRevokedHook(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
	if e.nginxBridge == nil || e.nginxBridge.onClearanceRevoked == nil {
		t.Fatalf("NewEngine left the bridge's onClearanceRevoked unset")
	}
}
