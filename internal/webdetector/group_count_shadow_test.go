package webdetector

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

func groupCountOn(t *testing.T) {
	t.Helper()
	challengeGroupNotes.resetForTest()
	ConfigureChallengeGroupArm(true)
	t.Cleanup(func() {
		challengeGroupNotes.resetForTest()
		ConfigureChallengeGroupArm(false)
	})
}

func holdByGroup(ip, host string, at time.Time) {
	challengeGroupNotes.put(challengeV2MarkKey(ip, host), "0a0504d1d1", at)
}

// A client is left out only while all its requests were held.
func TestUniqNoGroup_WhoIsLeftOut(t *testing.T) {
	groupCountOn(t)
	const host, ua = "shop.gr", "mozilla/5.0 (windows nt 10.0; win64; x64) chrome/146.0"
	now := time.Now()
	req := func(ip, method, uri string, status int, up string) LogRec {
		return LogRec{TS: float64(now.Unix()), IP: ip, Host: host, Method: method, URI: uri, Status: status, UA: ua, UpstreamName: up, Upstream: true}
	}
	chal := func(ip string) LogRec { return req(ip, "get", "/p/1", 303, "cfm_challenge") }
	page := func(ip string) LogRec { return req(ip, "get", "/p/1", 200, "cfm_apache") }
	const ip = "203.0.113.9"
	for _, c := range []struct {
		name string
		mark bool
		recs []LogRec
		want int
	}{
		{"held", true, []LogRec{chal(ip), chal(ip)}, 0},
		{"held, its challenge page and verify", true, []LogRec{chal(ip), req(ip, "get", "/__cfm_challenge?next=%2Fp%2F1", 200, "cfm_own"), req(ip, "post", "/__cfm_verify", 403, "cfm_own")}, 0},
		{"held, a static file", true, []LogRec{chal(ip), req(ip, "get", "/a.css?v=1", 200, "cfm_apache")}, 0},
		{"held, a WAF block", true, []LogRec{chal(ip), req(ip, "get", "/x", 403, "cfm_block")}, 0},
		{"got a page (solved)", true, []LogRec{chal(ip), page(ip)}, 1},
		{"a form POST passed", true, []LogRec{chal(ip), req(ip, "post", "/contact", 200, "cfm_apache")}, 1},
		{"a page from the cache", true, []LogRec{chal(ip), {TS: float64(now.Unix()), IP: ip, Host: host, Method: "get", URI: "/p/1", Status: 200, UA: ua, UpstreamName: "cfm_apache"}}, 1},
		{"a real page next to its own requests", true, []LogRec{chal(ip), page(ip), req(ip, "get", "/__cfm_challenge?next=%2Fp%2F1", 200, "cfm_own")}, 1},
		{"a POST the vhost arm stopped", true, []LogRec{chal(ip), req(ip, "post", "/contact", 303, "cfm_challenge_resume")}, 1},
		{"an XHR the vhost arm stopped", true, []LogRec{chal(ip), req(ip, "get", "/wp-json/x", 303, "cfm_challenge")}, 1},
		{"JSON from the site", true, []LogRec{chal(ip), req(ip, "get", "/api/a.json", 200, "cfm_apache")}, 1},
		{"no upstream name", true, []LogRec{req(ip, "get", "/p/1", 303, "")}, 1},
		{"no upstream name, as the edge writes it", true, []LogRec{req(ip, "get", "/p/1", 200, "-")}, 1},
		{"a panel page", true, []LogRec{req(ip, "get", "/login", 200, "cfm_panel_origin")}, 1},
		{"challenged by the vhost only", false, []LogRec{chal(ip)}, 1},
		{"ipv6, one held of two in a /64", true, []LogRec{chal(ip), chal("2001:db8::1"), chal("2001:db8::2")}, 1},
	} {
		challengeGroupNotes.resetForTest()
		if c.mark {
			holdByGroup(ip, host, now)
			holdByGroup("2001:db8::1", host, now)
			holdByGroup(ip, "other.gr", now)
		}
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
		for _, r := range append(c.recs, page("79.129.88.1")) {
			e.ingest(r, "raw")
		}
		m := e.snapshotMini(now)[host]
		if m.UniqNoGroup != c.want+1 {
			t.Errorf("%s: %d, want %d", c.name, m.UniqNoGroup, c.want+1)
		}
	}

	// a mark of another vhost, an expired one, the switch off: counted
	challengeGroupNotes.resetForTest()
	holdByGroup(ip, "other.gr", now)
	if groupHeldRequest(chal(ip), host, now) {
		t.Error("held on another vhost")
	}
	holdByGroup(ip, host, now.Add(-challengeV2MarkTTL-time.Second))
	if groupHeldRequest(chal(ip), host, now) {
		t.Error("expired mark")
	}
	holdByGroup(ip, host, now)
	if !groupHeldRequest(chal(ip), host, now) {
		t.Error("setup: a live mark")
	}
	ConfigureChallengeGroupArm(false)
	if groupHeldRequest(chal(ip), host, now) {
		t.Error("G3 off")
	}
}

// An exempt client is left out once, with or without own requests, and a WAF
// observation of a held client does not make it count.
func TestUniqNoGroup_ExemptAndWAF(t *testing.T) {
	ips := map[string]int{"1.1.1.1": 3, "2.2.2.2": 4, "3.3.3.3": 2, "4.4.4.4": 1}
	exempt := map[string]int{"1.1.1.1": 3, "3.3.3.3": 1}
	held := map[string]int{"2.2.2.2": 3}
	own := &ownTally{ips: map[string]int{"2.2.2.2": 1, "3.3.3.3": 1}, exIPs: map[string]int{"3.3.3.3": 1}}
	// 1 exempt; 2 held + own; 3 one site request; 4 a visitor
	if n := uniqNoGroup(ips, exempt, held, own); n != 2 {
		t.Fatalf("%d, want 2", n)
	}
	if n := uniqNoGroup(ips, exempt, held, nil); n != 3 {
		t.Fatalf("no own tally: %d, want 3", n)
	}

	groupCountOn(t)
	const host, ip = "shop.gr", "203.0.113.9"
	now := time.Now()
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
	holdByGroup(ip, host, now)
	for _, r := range []LogRec{
		{IP: ip, Method: "get", URI: "/p/1", Status: 303, UpstreamName: "cfm_challenge"},
		{IP: "79.129.88.1", Method: "get", URI: "/", Status: 200, UpstreamName: "cfm_apache", Upstream: true},
	} {
		r.TS, r.Host = float64(now.Unix()), host
		e.ingest(r, "raw")
	}
	e.InjectObserved(ip, host, "/x", "GET", 403, "WAF_TEST", 0, "ua")
	if m := e.snapshotMini(now)[host]; m.UniqueIPs != 2 || m.UniqNoGroup != 1 {
		t.Fatalf("a held client's WAF hit: %d of %d, want 1 of 2", m.UniqNoGroup, m.UniqueIPs)
	}

	// the bucket keeps the largest reading, first or not
	b := &bucket{}
	for _, n := range []int{3, 9, 5} {
		b.add(MiniMetrics{UniqNoGroup: n}, 1)
	}
	if b.UniqNoGroup != 9 {
		t.Errorf("bucket: %d, want 9", b.UniqNoGroup)
	}
}

func TestGroupRuleField(t *testing.T) {
	groupCountOn(t)
	row := SuspiciousRow{UniqueIPs: 300, Score: 0.9, OwnKnown: true, NoOwnKnown: true, UniqNoOwn: 200, ScoreNoOwn: 0.9, UniqNoGroup: 149}
	for _, c := range []struct {
		name string
		set  func(*Engine, *SuspiciousRow)
		want string
	}{
		{"the held clients made the arm", func(*Engine, *SuspiciousRow) {}, " uniq_no_group=149 group_rule=skip"},
		{"armed without them", func(_ *Engine, r *SuspiciousRow) { r.UniqNoGroup = 150 }, " uniq_no_group=150 group_rule=arm"},
		{"the score can arm", func(e *Engine, _ *SuspiciousRow) { e.cfg.ChallengeSuspiciousScoreArm = true }, " uniq_no_group=149 group_rule=arm"},
		{"the score can arm, but not under the RPS floor", func(e *Engine, _ *SuspiciousRow) {
			e.cfg.ChallengeSuspiciousScoreArm, e.cfg.ChallengeSuspiciousMinRPSEnforce, e.cfg.ChallengeSuspiciousMinRPS = true, true, 5
		}, " uniq_no_group=149 group_rule=skip"},
		{"COUNT_OWN=1", func(e *Engine, _ *SuspiciousRow) { e.cfg.ChallengeSuspiciousCountOwn = true }, " uniq_no_group=- group_rule=-"},
		{"no reading", func(_ *Engine, r *SuspiciousRow) { r.NoOwnKnown = false }, " uniq_no_group=- group_rule=-"},
		{"G3 off", func(*Engine, *SuspiciousRow) { ConfigureChallengeGroupArm(false) }, " uniq_no_group=- group_rule=-"},
	} {
		ConfigureChallengeGroupArm(true)
		e, r := ownHoldEngine(), row
		c.set(e, &r)
		if got := e.groupRuleField(r); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The real tick: the count changes no arm and no lift, and the lines say
// what it would have done (one would_lift_group a holddown).
func TestEmitIPChallenges_NoGroupIsShadow(t *testing.T) {
	groupCountOn(t)
	e, p := p4TickEngine(t)
	c := ownHoldEngine().cfg
	e.cfg.ChallengeSuspiciousUniqIPOn, e.cfg.ChallengeSuspiciousUniqIPOff, e.cfg.ChallengeSuspiciousUniqIPMax = c.ChallengeSuspiciousUniqIPOn, c.ChallengeSuspiciousUniqIPOff, c.ChallengeSuspiciousUniqIPMax
	e.cfg.ChallengeSuspiciousHolddown = 10 * time.Minute
	now := time.Now()
	e.longwin = NewLongWindow(10*time.Minute, time.Minute, fixedScorer{0.1})
	snap := map[string]MiniMetrics{
		"cold.gr":  {RPSTotal: 10, UniqueIPs: 200, UniqNoGroup: 40},
		"over.gr":  {RPSTotal: 10, UniqueIPs: 300, UniqNoGroup: 40},  // over the hard cap
		"warm.gr":  {RPSTotal: 10, UniqueIPs: 130, UniqNoGroup: 40},  // over UNIQIP_OFF
		"crowd.gr": {RPSTotal: 10, UniqueIPs: 300, UniqNoGroup: 121}, // still over the lift bar
		"young.gr": {RPSTotal: 10, UniqueIPs: 200, UniqNoGroup: 40},  // inside the holddown
		"cool.gr":  {RPSTotal: 10, UniqueIPs: 20, UniqNoGroup: 7},    // lifts
	}
	e.longwin.Tick(now, snap)
	for h, ago := range map[string]time.Duration{"over.gr": 11, "warm.gr": 11, "crowd.gr": 11, "young.gr": 1, "cool.gr": 11} {
		e.vhostUnderAttack[h], e.vhostLastChange[h] = true, now.Add(-ago*time.Minute)
	}
	// the own-only line's throttle is another line's: it holds back nothing here
	e.vhostMu.Lock()
	e.shouldLogVhostSuppressLocked("ownonly:warm.gr", now, 0)
	e.vhostMu.Unlock()
	for i := 0; i < 3; i++ {
		e.emitIPChallenges(now.Add(time.Duration(i)*time.Second), make(chan core.Alert, 256))
	}
	for h := range snap {
		if e.vhostUnderAttack[h] == (h == "cool.gr") {
			t.Errorf("%s armed=%v: the shadow decided", h, e.vhostUnderAttack[h])
		}
	}
	b, _ := os.ReadFile(p)
	count := map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		for h := range snap {
			if !strings.Contains(l, fmt.Sprintf("%q", h)) {
				continue
			}
			if strings.Contains(l, `"would_lift_group"`) {
				count[h]++
			}
			if h == "cool.gr" && strings.Contains(l, `"auto_off"`) && strings.Contains(l, `"uniq_no_group"`) {
				count[h]++
			}
			if h == "cold.gr" && strings.Contains(l, `"auto_on"`) && strings.Contains(l, `"group_rule":"skip"`) && strings.Contains(l, `"uniq_no_group"`) {
				count[h]++
			}
		}
	}
	if fmt.Sprint(count) != "map[cold.gr:1 cool.gr:1 over.gr:1 warm.gr:1]" {
		t.Fatalf("lines %v\n%s", count, b)
	}
}
