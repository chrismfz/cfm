package webdetector

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestArmLedger_RearmStreakAndWouldHold(t *testing.T) {
	l := newArmLedger()
	t0 := time.Unix(1_800_000_000, 0)
	hold := 25 * time.Minute
	row := SuspiciousRow{Score: 0.7, UniqueIPs: 160}

	info := l.openArm("a.gr", "uniqip_on", row, hold, 1, t0)
	if info.streak != 0 || info.gap != 0 || info.wouldHold != hold {
		t.Fatalf("first arm: %+v", info)
	}
	if _, ok := l.closeArm("a.gr", t0.Add(30*time.Minute)); !ok {
		t.Fatal("close: no arm")
	}
	// Re-armed 20 minutes after the lift: same episode, hold doubled.
	info = l.openArm("a.gr", "uniqip_on", row, hold, 1, t0.Add(50*time.Minute))
	if info.streak != 1 || info.gap != 20*time.Minute || info.wouldHold != 50*time.Minute {
		t.Fatalf("re-arm: %+v", info)
	}
	l.closeArm("a.gr", t0.Add(80*time.Minute))
	info = l.openArm("a.gr", "uniqip_on", row, hold, 1, t0.Add(90*time.Minute))
	if info.streak != 2 || info.wouldHold != 100*time.Minute {
		t.Fatalf("second re-arm: %+v", info)
	}
	// The doubled hold is capped.
	for i := 0; i < 6; i++ {
		at := t0.Add(time.Duration(100+20*i) * time.Minute)
		l.closeArm("a.gr", at)
		info = l.openArm("a.gr", "uniqip_on", row, hold, 1, at.Add(time.Minute))
	}
	if info.wouldHold != armWouldHoldMax {
		t.Fatalf("would_hold not capped: %s", info.wouldHold)
	}
	// A re-arm past the window starts a new episode.
	l.closeArm("a.gr", t0.Add(5*time.Hour))
	info = l.openArm("a.gr", "uniqip_on", row, hold, 1, t0.Add(7*time.Hour))
	if info.streak != 0 || info.gap != 0 {
		t.Fatalf("new episode: %+v", info)
	}
}

func TestArmLedger_BooksChallengesAndVerifies(t *testing.T) {
	l := newArmLedger()
	now := time.Unix(1_800_000_000, 0)
	l.openArm("shop.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)
	l.openArm("www.news.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)

	// An apex arm takes its www. host's requests; a www. arm takes only its own.
	l.noteChallenged("www.shop.gr", "192.0.2.1", "mozilla/5.0 chrome")
	l.noteChallenged("shop.gr", "192.0.2.1", "mozilla/5.0 chrome") // same client
	l.noteChallenged("shop.gr", "192.0.2.2", "googlebot/2.1")
	l.noteChallenged("news.gr", "192.0.2.3", "mozilla/5.0")  // no apex arm
	l.noteChallenged("other.gr", "192.0.2.4", "mozilla/5.0") // no arm
	l.noteChallenged("www.news.gr", "2001:db8::1", "mozilla/5.0")
	l.noteChallenged("www.news.gr", "2001:db8::2", "mozilla/5.0") // same /64

	l.noteVerify("WWW.SHOP.GR", "192.0.2.1", armVerifySolved)
	l.noteVerify("shop.gr", "192.0.2.1", armVerifySolved) // once per client
	l.noteVerify("shop.gr", "192.0.2.9", armVerifyReject)
	l.noteVerify("shop.gr", "192.0.2.9", armVerifyAsk)
	l.noteVerify("shop.gr", "192.0.2.9", armVerifyClick)

	a, ok := l.closeArm("shop.gr", now.Add(time.Minute))
	if !ok {
		t.Fatal("no shop arm")
	}
	browser, solved := armBrowserSolved(a)
	if len(a.chal) != 2 || browser != 1 || solved != 1 || a.rejects != 1 || a.asks != 1 || a.clicks != 1 {
		t.Fatalf("shop arm: chal=%v browser=%d solved=%d r=%d a=%d c=%d", a.chal, browser, solved, a.rejects, a.asks, a.clicks)
	}
	n, _ := l.closeArm("www.news.gr", now.Add(time.Minute))
	if n == nil || len(n.chal) != 1 {
		t.Fatalf("news arm: %+v", n)
	}
	if _, ok := l.closeArm("news.gr", now); ok {
		t.Fatal("a request with no arm opened one")
	}
}

func TestArmLedger_ClientCap(t *testing.T) {
	l := newArmLedger()
	now := time.Unix(1_800_000_000, 0)
	l.openArm("a.gr", "uniqip_max", SuspiciousRow{}, time.Minute, 1, now)
	l.mu.Lock()
	for i := 0; i < armLedgerMaxClients; i++ {
		l.open["a.gr"].chal[string(rune(i))] = false
	}
	l.mu.Unlock()
	l.noteChallenged("a.gr", "198.51.100.7", "mozilla/5.0")
	a, _ := l.closeArm("a.gr", now)
	if !a.chalCapped || len(a.chal) != armLedgerMaxClients {
		t.Fatalf("cap: capped=%v n=%d", a.chalCapped, len(a.chal))
	}
}

func TestArmLedger_WouldLiftHumansOnce(t *testing.T) {
	l := newArmLedger()
	now := time.Unix(1_800_000_000, 0)
	l.openArm("news.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)
	l.openArm("farm.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)
	for i := 0; i < 40; i++ {
		ip := "192.0.2." + itoaTest(i)
		l.noteChallenged("news.gr", ip, "mozilla/5.0")
		l.noteChallenged("farm.gr", ip, "mozilla/5.0")
		if i < 12 { // 30 %
			l.noteVerify("news.gr", ip, armVerifySolved)
		}
		if i < 2 {
			l.noteVerify("farm.gr", ip, armVerifySolved)
		}
	}
	// Bot-UA clients do not count as browsers challenged.
	for i := 0; i < 100; i++ {
		l.noteChallenged("farm.gr", "198.51.100."+itoaTest(i), "python-requests/2")
	}
	hits := l.checkHumans(now.Add(5 * time.Minute))
	if len(hits) != 1 || hits[0].host != "news.gr" || hits[0].browser != 40 || hits[0].solved != 12 {
		t.Fatalf("humans: %+v", hits)
	}
	if again := l.checkHumans(now.Add(6 * time.Minute)); len(again) != 0 {
		t.Fatalf("logged twice: %+v", again)
	}
}

func TestArmLedger_MarkCooledOnce(t *testing.T) {
	l := newArmLedger()
	now := time.Unix(1_800_000_000, 0)
	if _, first := l.markCooled("a.gr", now); first {
		t.Fatal("cooled with no arm")
	}
	l.openArm("a.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)
	since, first := l.markCooled("a.gr", now.Add(7*time.Minute))
	if !first || since != 7*time.Minute {
		t.Fatalf("first cooled: %s %v", since, first)
	}
	if _, first = l.markCooled("a.gr", now.Add(9*time.Minute)); first {
		t.Fatal("cooled twice")
	}
}

func TestArmLedger_LostToKeepsHeldAndOwn(t *testing.T) {
	l := newArmLedger()
	now := time.Unix(1_800_000_000, 0)
	l.openArm("old.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)
	l.openArm("held.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 1, now)
	l.openArm("mine.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 2, now)
	lost := l.lostTo(2, map[string]bool{"held.gr": true}, now)
	if len(lost) != 1 || lost[0].host != "old.gr" {
		t.Fatalf("lost: %+v", lost)
	}
	if _, ok := l.closeArm("held.gr", now); !ok {
		t.Fatal("a held arm was dropped")
	}
	// The lost arm's lift counts for the re-arm streak.
	if info := l.openArm("old.gr", "uniqip_on", SuspiciousRow{}, time.Minute, 2, now.Add(time.Minute)); info.streak != 1 {
		t.Fatalf("streak after a lost arm: %+v", info)
	}
}

func TestVhostContra(t *testing.T) {
	base := vpReadings{ok: true, ips: 300, clients: 300, staticPct: 30, uaTopPct: 5, netTopPct: 3, asnTopPct: 20, dcAllPct: 2,
		oneshotPct: 20, oneshotN: 250, noassetPct: 10, noassetN: 80}
	cases := []struct {
		name string
		mod  func(r *vpReadings)
		want string
	}{
		{"readers", func(r *vpReadings) {}, "-"},
		{"one-UA one-shot farm", func(r *vpReadings) { r.oneshotPct, r.uaTopPct = 85, 60 }, "oneshot+ua_top"},
		{"cloud one-shot farm", func(r *vpReadings) { r.oneshotPct, r.asnTopPct, r.dcAllPct = 90, 70, 75 }, "oneshot+dc_asn"},
		{"datacenter alone never", func(r *vpReadings) { r.asnTopPct, r.dcAllPct = 90, 90 }, "-"},
		{"one UA alone never", func(r *vpReadings) { r.uaTopPct = 95 }, "-"},
		{"behaviour alone never", func(r *vpReadings) { r.oneshotPct, r.noassetPct = 95, 95 }, "-"},
		{"behind a CDN no behaviour tell", func(r *vpReadings) { r.staticPct, r.oneshotPct, r.uaTopPct = 0, 95, 80 }, "-"},
		{"too few clients", func(r *vpReadings) { r.ips, r.clients, r.oneshotPct, r.uaTopPct = 300, 50, 95, 80 }, "-"},
		{"bot-UA set capped: no size", func(r *vpReadings) { r.botCapped, r.oneshotPct, r.uaTopPct = true, 95, 80 }, "-"},
		{"noasset + one /24", func(r *vpReadings) { r.noassetPct, r.netTopPct = 80, 30 }, "noasset+net_top"},
		{"too few noasset clients", func(r *vpReadings) { r.noassetPct, r.noassetN, r.netTopPct = 90, 5, 30 }, "-"},
		{"not measured", func(r *vpReadings) { *r = vpReadings{} }, "-"},
	}
	for _, c := range cases {
		r := base
		c.mod(&r)
		if got := vhostContra(r); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestVhostShort_OneshotCounts(t *testing.T) {
	v := &vhostShort{shapeOn: true,
		ipsDyn:    map[string]int{"192.0.2.1": 1, "192.0.2.2": 1, "192.0.2.3": 4, "2001:db8::1": 1, "2001:db8::2": 1},
		ipsStatic: map[string]int{"192.0.2.2": 3},
	}
	// Clients: .1 one-shot, .2 has assets, .3 several pages, the /64 two
	// requests in all (not one-shot).
	pct, n := v.oneshotCounts()
	if n != 4 || pct != 25 {
		t.Fatalf("oneshot: %d%% of %d", pct, n)
	}
	if pct, _ := (&vhostShort{}).oneshotCounts(); pct != -1 {
		t.Fatalf("unmeasured: %d", pct)
	}
}

func TestArmOutcomeAndRestartHistory(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	now := time.Now()

	// Engine 1 arms two hosts and lifts one.
	e1 := &Engine{history: hs, vhostUnderAttack: map[string]bool{}}
	e1.vhostUnderAttack["a.gr"] = true
	e1.vhostUnderAttack["b.gr"] = true
	info, pl := e1.armOpened("a.gr", "score_on", SuspiciousRow{Score: 0.72, UniqueIPs: 70, ExemptFrac: 0.6, BotRatioNC: 0.1, ScoreNC: 0.41, NCKnown: true}, 25*time.Minute, now)
	if info.nc != " exempt=60 bot_nc=0.10 score_nc=0.41" { // P3 shadow, for auto_on_ctx
		t.Fatalf("arm nc %q", info.nc)
	}
	if sh, _ := pl["shadow"].(map[string]interface{}); pl["trigger"] != "score_on" || sh["would_skip"] != "score_only" || pl["thresholds"] == nil {
		t.Fatalf("auto_on payload: %v", pl)
	}
	e1.armOpened("b.gr", "uniqip_on", SuspiciousRow{UniqueIPs: 160}, 25*time.Minute, now)
	vhostArms.noteChallenged("a.gr", "192.0.2.1", "mozilla/5.0")
	vhostArms.noteVerify("a.gr", "192.0.2.1", armVerifySolved)
	e1.armClosed("a.gr", "cooled", now.Add(30*time.Minute))

	rows, _ := hs.QueryEvents("a.gr", "", "challenge_vhost_arm_outcome", 10)
	if len(rows) != 1 || rows[0].Reason != "cooled" {
		t.Fatalf("outcome rows: %+v", rows)
	}
	if p := rows[0].Payload; p["challenged"] != float64(1) || p["solved"] != float64(1) || p["trigger"] != "score_on" {
		t.Fatalf("outcome payload: %v", p)
	}

	// Engine 2 (a detectors.conf save) does not hold b.gr: auto_lost.
	e2 := &Engine{history: hs, vhostUnderAttack: map[string]bool{}}
	vhostArms.mu.Lock()
	vhostArms.restoredHistory = true // same process
	vhostArms.mu.Unlock()
	e2.armTick(now.Add(31*time.Minute), true)
	rows, _ = hs.QueryEvents("b.gr", "", "challenge_vhost_arm_outcome", 10)
	if len(rows) != 1 || rows[0].Reason != "engine_rebuilt" {
		t.Fatalf("engine_rebuilt rows: %+v", rows)
	}

	// A new process: the history store shows c.gr armed and never lifted.
	// Ledger auto_on rows carry the shadow payload (lp); a row without it
	// predates the ledger and is never taken for an open arm.
	vhostArms.reset()
	lp := func() map[string]interface{} {
		return map[string]interface{}{"shadow": map[string]interface{}{"streak": 0}}
	}
	// Several pages: the reader must walk them down to the lookback's floor.
	armHistoryScan = 2
	t.Cleanup(func() { armHistoryScan = 2000 })
	hs.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "c.gr",
		Payload: map[string]interface{}{"trigger": "uniqip_max", "shadow": map[string]interface{}{"streak": 2}}})
	// Armed and closed in the same second: the later row (higher id) wins.
	hs.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "e.gr", Payload: lp()})
	hs.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_arm_outcome", Host: "e.gr", Reason: "cooled"})
	// A sustained arm, still inside the day's lookback.
	hs.Append(HistoryEvent{TsUnix: now.Add(-20 * time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "f.gr", Payload: lp()})
	// Before the ledger: armed, never closed (a suppression lift or a lost
	// arm wrote no row then). Not reported.
	hs.Append(HistoryEvent{TsUnix: now.Add(-2 * time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "pre.gr"})
	hs.Append(HistoryEvent{TsUnix: now.Add(-3 * time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "d.gr", Payload: lp()})
	hs.Append(HistoryEvent{TsUnix: now.Add(-2 * time.Hour).Unix(), Type: "challenge_vhost_auto_off", Host: "d.gr"})
	hs.Append(HistoryEvent{TsUnix: now.Add(-time.Hour).Unix(), Type: "challenge_vhost_auto_on", Host: "held.gr", Payload: lp()})
	e3 := &Engine{history: hs, vhostUnderAttack: map[string]bool{"held.gr": true}}
	e3.armTick(now, true)
	for host, want := range map[string]int{"c.gr": 1, "d.gr": 0, "held.gr": 0, "f.gr": 1, "pre.gr": 0} {
		rows, _ := hs.QueryEvents(host, "", "challenge_vhost_arm_outcome", 10)
		if len(rows) != want || (want == 1 && rows[0].Reason != "daemon_restart") {
			t.Fatalf("%s restart rows: %+v", host, rows)
		}
	}
	if rows, _ := hs.QueryEvents("e.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 1 || rows[0].Reason != "cooled" {
		t.Fatalf("e.gr: a same-second close must win, rows: %+v", rows)
	}
	if rows, _ := hs.QueryEvents("c.gr", "", "challenge_vhost_arm_outcome", 10); rows[0].Payload["trigger"] != "uniqip_max" {
		t.Fatalf("c.gr: trigger not recovered: %v", rows[0].Payload)
	}
	// The loss counts as a lift: a re-arm continues the streak.
	if info := vhostArms.openArm("c.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, 9, now.Add(5*time.Minute)); info.streak != 3 {
		t.Fatalf("c.gr re-arm streak = %d, want 3", info.streak)
	}
	vhostArms.closeArm("c.gr", now.Add(6*time.Minute))
	// Once per process.
	e4 := &Engine{history: hs, vhostUnderAttack: map[string]bool{}}
	e4.armTick(now, true)
	if rows, _ := hs.QueryEvents("c.gr", "", "challenge_vhost_arm_outcome", 10); len(rows) != 1 {
		t.Fatalf("restart read twice: %d rows", len(rows))
	}
}

func itoaTest(i int) string { return strconv.Itoa(i) }

// The arm ledger's thresholds, shadow readings and on_ctx are operator
// policy: a scoped caller never sees them, an admin does
// (scopedRedactedPayloadKeys, docs/endpoint_scope_inventory.md).
func TestArmLedgerPayload_RedactedForScopedCallers(t *testing.T) {
	rows := func() []HistoryEvent {
		return []HistoryEvent{
			{Type: "challenge_vhost_auto_on", Host: "shop.example.com", Payload: map[string]interface{}{
				"trigger":    "uniqip_on",
				"thresholds": map[string]interface{}{"uniq_on": 150},
				"shadow":     map[string]interface{}{"would_hold": 3600},
			}},
			{Type: "challenge_vhost_arm_outcome", Host: "shop.example.com", Payload: map[string]interface{}{
				"trigger": "uniqip_on", "challenged": 40,
				"on_ctx": "contra=oneshot+ua_top",
				"shadow": map[string]interface{}{"would_lift_cooled_sec": 600,
					// P8 S0: the segments a targeted arm would have challenged.
					"would_target": "clients=200/200 normal=40 segs=asn:AS55967:96:96 cover=100 excess=95 fallback=- why=- top=asn:AS55967:96:96"},
			}},
		}
	}
	scoped := rows()
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(scopedCtx("shop.example.com")), scoped)
	for _, r := range scoped {
		for _, k := range []string{"thresholds", "shadow", "on_ctx"} {
			if _, ok := r.Payload[k]; ok {
				t.Errorf("%s: %s must not cross the scoped boundary", r.Type, k)
			}
		}
		if r.Payload["trigger"] != "uniqip_on" {
			t.Errorf("%s: trigger is the row's own reason and stays", r.Type)
		}
	}
	if scoped[1].Payload["challenged"] != 40 {
		t.Errorf("the tenant's own counts stay")
	}
	admin := rows()
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(adminCtx()), admin)
	if admin[0].Payload["thresholds"] == nil || admin[1].Payload["on_ctx"] == nil {
		t.Errorf("admin keeps the arm ledger's readings")
	}
	if sh, _ := admin[1].Payload["shadow"].(map[string]interface{}); sh["would_target"] == nil {
		t.Errorf("admin keeps shadow.would_target")
	}
}

// A host that could forge key=value fields in the ledger's lines is never
// booked.
func TestArmHostOK(t *testing.T) {
	for _, h := range []string{"x.gr off_reason=cooled", "a=b", "a\tb", `a"b`, ""} {
		if armHostOK(h) {
			t.Errorf("armHostOK(%q) = true", h)
		}
	}
	if !armHostOK("shop.example.gr") {
		t.Errorf("a plain host must be booked")
	}
}

// The size gate counts clients: a /64 is one client, a bot-UA address none.
func TestVhostShort_BrowserClients(t *testing.T) {
	v := &vhostShort{ips: map[string]int{
		"2001:db8:1:1::1": 1, "2001:db8:1:1::2": 1, "2001:db8:1:1::3": 1, // one /64
		"2001:db8:1:2::1": 1,
		"192.0.2.1":       1, "192.0.2.2": 1,
		"198.51.100.9": 1, // bot UA
	}, botIPs: map[string]struct{}{"198.51.100.9": {}}}
	if got := v.browserClients(); got != 4 {
		t.Fatalf("browserClients = %d, want 4", got)
	}
	if len(v.keys) != 6 {
		t.Fatalf("CountKey memo holds %d addresses, want the 6 browser ones", len(v.keys))
	}
}

// The humans counters stay in step whatever the order: a solve booked
// before its challenge, and a browser client that later sends a bot UA.
func TestArmLedger_IncrementalBrowserCounters(t *testing.T) {
	l := newArmLedger()
	now := time.Unix(1_800_000_000, 0)
	l.openArm("a.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, now)
	l.noteVerify("a.gr", "192.0.2.1", armVerifySolved) // before its challenge
	l.noteChallenged("a.gr", "192.0.2.1", "mozilla/5.0")
	l.noteChallenged("a.gr", "192.0.2.2", "mozilla/5.0")
	l.noteVerify("a.gr", "192.0.2.2", armVerifySolved)
	l.noteChallenged("a.gr", "192.0.2.3", "mozilla/5.0")
	l.noteChallenged("a.gr", "192.0.2.4", "curl/8.0")
	l.noteVerify("a.gr", "192.0.2.4", armVerifySolved)
	l.noteChallenged("a.gr", "192.0.2.2", "python-requests/2.31") // flips to bot
	a := l.open["a.gr"]
	if b, sv := armBrowserSolved(a); b != 2 || sv != 1 {
		t.Fatalf("browser/solved = %d/%d, want 2/1", b, sv)
	}
	b, sv := 0, 0
	for k, bot := range a.chal {
		if !bot {
			b++
			if _, ok := a.solved[k]; ok {
				sv++
			}
		}
	}
	if b != a.browser || sv != a.browserSolved {
		t.Fatalf("counters %d/%d drifted from the sets %d/%d", a.browser, a.browserSolved, b, sv)
	}
}

func TestArmAud(t *testing.T) {
	for _, c := range []struct {
		cc   map[string]int
		want string
		ok   bool
	}{
		{nil, "-", false},
		{map[string]int{"GR": 39, "DE": 1, "CN": 1}, "GR:95/41", true},
		{map[string]int{"US": 21, "BR": 5, "VN": 4, "CO": 4, "EC": 4, "AR": 10}, "US:44/48", false}, // deli-sweet's farm
		{map[string]int{"GR": 7}, "GR:100/7", false},                                                // too few solvers
		{map[string]int{"GR": 6, "IL": 4}, "GR:60/10", true},                                        // the bar itself
	} {
		got, ok := armAud(c.cc)
		if got != c.want || ok != c.ok {
			t.Errorf("armAud(%v) = %q %v, want %q %v", c.cc, got, ok, c.want, c.ok)
		}
	}
}

// would_lift humans carries the aud reading, and a re-arm after an arm whose
// people solved from one country skips P4's backoff; after a solving farm
// (solvers spread over countries) the backoff stays.
func TestArmLedger_AudAndBackoffSkip(t *testing.T) {
	l := newArmLedger()
	t0 := time.Unix(1_800_000_000, 0)
	hold := 25 * time.Minute
	arm := func(host string, ccOf func(i int) string, at time.Time) armHumansHit {
		t.Helper()
		l.openArm(host, "uniqip_on", SuspiciousRow{}, hold, 1, at)
		for i := 0; i < 40; i++ {
			ip := "192.0.2." + itoaTest(i)
			l.noteChallenged(host, ip, "mozilla/5.0")
			if i < 15 {
				l.noteSolved(host, ip, ccOf(i))
			}
		}
		hits := l.checkHumans(at.Add(5 * time.Minute))
		if len(hits) != 1 {
			t.Fatalf("%s: humans hits %+v", host, hits)
		}
		l.closeArm(host, at.Add(25*time.Minute))
		return hits[0]
	}
	people := arm("readers.gr", func(i int) string {
		if i == 0 {
			return "de"
		}
		return "GR"
	}, t0)
	if people.aud != "GR:93/15" || !people.audOK {
		t.Fatalf("people aud: %+v", people)
	}
	farmCC := []string{"US", "BR", "CO", "VN", "EC"}
	farm := arm("farm.gr", func(i int) string { return farmCC[i%len(farmCC)] }, t0)
	if farm.audOK {
		t.Fatalf("a solving farm spread over countries must not pass aud: %+v", farm)
	}

	again := t0.Add(40 * time.Minute) // within armRearmWindow of the lifts
	if info := l.openArm("readers.gr", "uniqip_on", SuspiciousRow{}, hold, 1, again); info.streak != 1 || !info.backoffSkipped || info.wouldHold != hold {
		t.Fatalf("people re-arm: %+v (want streak 1, backoff skipped, hold %s)", info, hold)
	}
	if info := l.openArm("farm.gr", "uniqip_on", SuspiciousRow{}, hold, 1, again); info.backoffSkipped || info.wouldHold != 2*hold {
		t.Fatalf("farm re-arm: %+v (want the backoff)", info)
	}
	// Unknown or malformed countries are left out.
	l.noteSolved("readers.gr", "198.51.100.1", "")
	l.noteSolved("readers.gr", "198.51.100.2", "??")
	if a := l.open["readers.gr"]; len(a.solverCC) != 0 {
		t.Fatalf("unknown countries booked: %v", a.solverCC)
	}
}

// The arm_outcome history row carries the aud readings under shadow (so a
// scoped caller loses them with the rest of the shadow readings).
func TestArmOutcome_CarriesAud(t *testing.T) {
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := &Engine{history: hs, vhostUnderAttack: map[string]bool{}}
	now := time.Now()
	e.armOpened("aud.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	for i := 0; i < 40; i++ {
		ip := "192.0.2." + itoaTest(i)
		vhostArms.noteChallenged("aud.gr", ip, "mozilla/5.0")
		if i < 12 {
			vhostArms.noteSolved("aud.gr", ip, "GR")
		}
		if i >= 10 && i < 20 { // 2 of them solve too; each retries twice
			vhostArms.noteVerify("aud.gr", ip, armVerifyReject)
			vhostArms.noteVerify("aud.gr", ip, armVerifyReject)
		}
		if i >= 30 {
			vhostArms.noteVerify("aud.gr", ip, armVerifyAsk)
		}
	}
	vhostArms.checkHumans(now.Add(5 * time.Minute))
	e.armClosed("aud.gr", "cooled", now.Add(25*time.Minute))
	rows, _ := hs.QueryEvents("aud.gr", "", "challenge_vhost_arm_outcome", 10)
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	sh, _ := rows[0].Payload["shadow"].(map[string]interface{})
	if sh["aud"] != "GR:100/12" || sh["humans_aud"] != "GR:100/12" || sh["humans_aud_ok"] != true {
		t.Fatalf("shadow: %v", sh)
	}
	if _, flat := rows[0].Payload["aud"]; flat {
		t.Fatalf("aud must sit under shadow, not at the top")
	}
	if sh["arm_farm"] != false { // f = 8 + 10 = 18 against 12 solved
		t.Fatalf("arm_farm: %v", sh["arm_farm"])
	}
	// Clients, not events: 20 rejects from 10 clients, 8 of them never solved.
	p := rows[0].Payload
	if p["rejects"] != float64(20) || p["rejected_clients"] != float64(10) || p["rejected_unsolved"] != float64(8) || p["asked_clients"] != float64(10) {
		t.Fatalf("client counts: rejects=%v rejected_clients=%v rejected_unsolved=%v asked_clients=%v",
			p["rejects"], p["rejected_clients"], p["rejected_unsolved"], p["asked_clients"])
	}
}

// The backoff's doubling starts over after an arm people solved (the streak
// still counts), and a rebuild keeps the humans flag like a lift does.
func TestArmLedger_BackoffStepsAfterPeople(t *testing.T) {
	l := newArmLedger()
	t0 := time.Unix(1_800_000_000, 0)
	hold := 25 * time.Minute
	people := func(host string, at time.Time) {
		t.Helper()
		for i := 0; i < 40; i++ {
			ip := "192.0.2." + itoaTest(i)
			l.noteChallenged(host, ip, "mozilla/5.0")
			if i < 15 {
				l.noteSolved(host, ip, "GR")
			}
		}
		if hits := l.checkHumans(at); len(hits) != 1 || !hits[0].audOK {
			t.Fatalf("%s: humans %+v", host, hits)
		}
	}
	// people, then an unflagged re-arm, then another re-arm.
	l.openArm("a.gr", "uniqip_on", SuspiciousRow{}, hold, 1, t0)
	people("a.gr", t0.Add(5*time.Minute))
	l.closeArm("a.gr", t0.Add(25*time.Minute))
	i2 := l.openArm("a.gr", "uniqip_on", SuspiciousRow{}, hold, 1, t0.Add(30*time.Minute))
	l.closeArm("a.gr", t0.Add(55*time.Minute)) // nobody solved: not flagged
	i3 := l.openArm("a.gr", "uniqip_on", SuspiciousRow{}, hold, 1, t0.Add(60*time.Minute))
	if i2.streak != 1 || !i2.backoffSkipped || i2.wouldHold != hold {
		t.Fatalf("re-arm after people: %+v", i2)
	}
	if i3.streak != 2 || i3.backoffSkipped || i3.wouldHold != 2*hold {
		t.Fatalf("second re-arm: %+v (want streak 2, one doubling)", i3)
	}

	// A rebuild (lostTo) keeps the humans flag.
	l.openArm("b.gr", "uniqip_on", SuspiciousRow{}, hold, 1, t0)
	people("b.gr", t0.Add(5*time.Minute))
	if lost := l.lostTo(2, nil, t0.Add(10*time.Minute)); len(lost) != 2 {
		t.Fatalf("lostTo: %d", len(lost))
	}
	if i := l.openArm("b.gr", "uniqip_on", SuspiciousRow{}, hold, 2, t0.Add(20*time.Minute)); !i.backoffSkipped || i.wouldHold != hold {
		t.Fatalf("re-arm after a rebuild of a people arm: %+v", i)
	}
}

// armFarmCrowd books a crowd that reads arm_farm: 40 challenged browser
// clients, 10 rejected, none solved.
func armFarmCrowd(t *testing.T, l *armLedger, host string) {
	t.Helper()
	for i := 0; i < 40; i++ {
		ip := "198.51.100." + itoaTest(i)
		l.noteChallenged(host, ip, "mozilla/5.0")
		if i < 10 {
			l.noteVerifyCC(host, ip, armVerifyReject, "")
		}
	}
}

// The farm backoff shadow: a re-arm within armFarmRearmWindow of a farm
// arm's lift doubles would_hold_farm per farm step (the 60 min window saw
// none of these), says whether the last arm held that long would still
// have been on, and starts over after an arm that was not a farm.
func TestArmLedger_FarmBackoffShadow(t *testing.T) {
	l := newArmLedger()
	t0 := time.Unix(1_800_000_000, 0)
	hold := 25 * time.Minute
	row := SuspiciousRow{}
	// a farm wave every 2 h, each arm lifted after 26 min
	info := l.openArm("f.gr", "uniqip_on", row, hold, 1, t0)
	if info.farmSteps != 0 || info.farmGap != 0 || info.wouldHoldFarm != hold || info.farmCovered != -1 {
		t.Fatalf("first arm: %+v", info)
	}
	wantHold := []time.Duration{50 * time.Minute, 100 * time.Minute, 200 * time.Minute, armWouldHoldMax, armWouldHoldMax}
	wantCovered := []int{0, 0, 0, 1, 1} // held 25, 50, 100 min: no; 200 min, 4 h: yes
	at := t0
	for i := range wantHold {
		armFarmCrowd(t, l, "f.gr")
		l.closeArm("f.gr", at.Add(26*time.Minute))
		at = at.Add(2 * time.Hour)
		info = l.openArm("f.gr", "uniqip_on", row, hold, 1, at)
		if info.streak != 0 || info.wouldHold != hold {
			t.Fatalf("wave %d: the 60 min backoff read it: %+v", i, info)
		}
		if info.farmSteps != i+1 || info.farmGap != 94*time.Minute || info.wouldHoldFarm != wantHold[i] || info.farmCovered != wantCovered[i] {
			t.Fatalf("wave %d: %+v (want steps %d hold %s covered %d)", i, info, i+1, wantHold[i], wantCovered[i])
		}
	}
	// an arm that was not a farm (nobody challenged): the next re-arm
	// starts over
	l.closeArm("f.gr", at.Add(26*time.Minute))
	info = l.openArm("f.gr", "uniqip_on", row, hold, 1, at.Add(time.Hour))
	if info.farmSteps != 0 || info.farmGap != 0 || info.wouldHoldFarm != hold || info.farmCovered != -1 {
		t.Fatalf("after a non-farm arm: %+v", info)
	}
	// a farm re-arm past the window starts over too
	armFarmCrowd(t, l, "f.gr")
	l.closeArm("f.gr", at.Add(2*time.Hour))
	info = l.openArm("f.gr", "uniqip_on", row, hold, 1, at.Add(2*time.Hour+armFarmRearmWindow))
	if info.farmSteps != 0 || info.farmCovered != -1 {
		t.Fatalf("past the window: %+v", info)
	}
	// a rehydrated farm arm's hold is not known: its lift reads farm with
	// the streak started over (a restart forgets it) and covered is not
	// reported
	l2 := newArmLedger()
	l2.lifts["r.gr"] = armLift{at: t0, farm: true, farmHolds: true, armOn: t0.Add(-30 * time.Minute)}
	if info := l2.openArm("r.gr", "uniqip_on", row, hold, 1, t0.Add(time.Hour)); info.farmSteps != 1 || info.farmCovered != -1 || info.wouldHoldFarm != 50*time.Minute {
		t.Fatalf("after a rehydrated farm arm: %+v", info)
	}
}
