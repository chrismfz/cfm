package webdetector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"cfm/internal/tlsfp"
)

const shadowFPRaw = "1|TLSv1.3|TLS_AES_256_GCM_SHA384|X25519:prime256v1:secp384r1|h2|HTTP/2.0|"

// withGroupStore swaps in a fresh store, snapshot and limiter for one test.
func withGroupStore(t *testing.T) *challengeGroupStore {
	t.Helper()
	prevStore, prevLog, prevLine := challengeGroups, preLog, preLogLine
	challengeGroups = newChallengeGroupStore()
	preLog = &preLogLimiter{last: map[string]time.Time{}}
	preSnap.Store(nil)
	ConfigureChallengeGroupShadow(true)
	t.Cleanup(func() {
		challengeGroups, preLog, preLogLine = prevStore, prevLog, prevLine
		preSnap.Store(nil)
		ConfigureChallengeGroupShadow(true)
	})
	return challengeGroups
}

// a live group of farm A whose tls_fp is shadowFPRaw's id
func seedShadowGroup(t *testing.T, st *challengeGroupStore, now time.Time) (string, ChallengeSolve) {
	t.Helper()
	p, ok := tlsfp.Parse(shadowFPRaw)
	if !ok {
		t.Fatal("fixture tuple does not parse")
	}
	var s ChallengeSolve
	for i := 0; i < 25; i++ {
		s = farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.TLSFP = p.ID
		st.noteReject(groupObsOf(s, nil, now))
	}
	g := st.List(now, 0)
	if len(g) != 1 {
		t.Fatalf("no group seeded")
	}
	return g[0].ID, s
}

// G1a: a solve whose key is a live group carries would_group=<id> on its
// line; another key, a candidate or the switch off carries none.
func TestWouldGroup_OnTheLines(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	id, s := seedShadowGroup(t, st, now)
	s.WouldGroup = wouldGroupOf(s)
	if s.WouldGroup != id {
		t.Fatalf("would_group %q want %q", s.WouldGroup, id)
	}
	for name, line := range map[string]string{"reject": s.RejectLine(), "solved": s.SolvedLine(), "confirm": s.ConfirmLine()} {
		if !strings.Contains(line, " would_group="+id) {
			t.Errorf("%s line lacks would_group: %q", name, line)
		}
	}
	other := s
	other.Scr = "1x1"
	if g := wouldGroupOf(other); g != "" {
		t.Fatalf("another key matched %q", g)
	}
	ConfigureChallengeGroupShadow(false)
	if g := wouldGroupOf(s); g != "" {
		t.Fatalf("switch off still matched %q", g)
	}
}

// G1b: a request with the group's tls_fp, device, host and path family
// writes one would_group_pre line per client and group per window; any
// part different, no fp, or the switch off writes none.
func TestWouldGroupPre_Match(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	id, s := seedShadowGroup(t, st, now)
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	ua := s.UA
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/3338-zeno", "q=x", ua, shadowFPRaw, now)
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/3338-zeno", "q=y", ua, shadowFPRaw, now) // same client: limited
	if len(lines) != 1 || !strings.Contains(lines[0], "would_group_pre="+id) || !strings.Contains(lines[0], "ip=203.0.113.1") {
		t.Fatalf("pre lines: %q", lines)
	}
	for name, c := range map[string][6]string{
		"other path": {"203.0.113.2", "shop.example.gr", "/contact", "", ua, shadowFPRaw},
		"other host": {"203.0.113.3", "other.gr", "/3338-zeno", "q=x", ua, shadowFPRaw},
		"mobile UA":  {"203.0.113.4", "shop.example.gr", "/3338-zeno", "q=x", "Mozilla/5.0 (iPhone) Mobile", shadowFPRaw},
		"no fp":      {"203.0.113.5", "shop.example.gr", "/3338-zeno", "q=x", ua, ""},
		"other fp":   {"203.0.113.6", "shop.example.gr", "/3338-zeno", "q=x", ua, "1|TLSv1.2"},
		"garbage fp": {"203.0.113.7", "shop.example.gr", "/3338-zeno", "q=x", ua, "not a tuple"},
	} {
		lines = nil
		noteGroupPreMatch(c[0], c[1], c[2], c[3], c[4], c[5], now)
		if len(lines) != 0 {
			t.Errorf("%s matched: %q", name, lines)
		}
	}
	lines = nil
	ConfigureChallengeGroupShadow(false)
	noteGroupPreMatch("203.0.113.8", "shop.example.gr", "/3338-zeno", "q=x", ua, shadowFPRaw, now)
	if len(lines) != 0 {
		t.Fatalf("switch off wrote %q", lines)
	}
	ConfigureChallengeGroupShadow(true)
	// the window passes: the same client writes again
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/3338-zeno", "q=x", ua, shadowFPRaw, now.Add(groupPreLogEvery+time.Second))
	if len(lines) != 1 {
		t.Fatalf("after the window: %q", lines)
	}
}

// A group that rotates paths matches on the host alone; a group without a
// tls_fp is never in the pre snapshot; the snapshot is rebuilt only after
// groupPreRefresh.
func TestWouldGroupPre_DiverseAndRefresh(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	p, _ := tlsfp.Parse(shadowFPRaw)
	var s ChallengeSolve
	for i := 0; i < 40; i++ {
		s = farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.TLSFP = p.ID
		s.URI = fmt.Sprintf("/slug-%d", i)
		st.noteReject(groupObsOf(s, nil, now))
	}
	for i := 0; i < 25; i++ { // a group with no tls_fp
		x := farmSolve(fmt.Sprintf("192.0.%d.7", i), "Europe/Berlin")
		x.TLSFP = ""
		st.noteReject(groupObsOf(x, nil, now))
	}
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/never-seen", "", s.UA, shadowFPRaw, now)
	if len(lines) != 1 {
		t.Fatalf("rotating group must match on the host: %q", lines)
	}
	snap := preSnapshotNow(now)
	if len(snap.idx) != 1 {
		t.Fatalf("the no-fp group entered the snapshot: %d keys", len(snap.idx))
	}
	// a new group after the snapshot: not seen until the refresh
	for i := 0; i < 25; i++ {
		y := farmSolve(fmt.Sprintf("10.1.%d.7", i), "Asia/Tokyo")
		y.TLSFP = p.ID
		y.Host = "late.gr"
		st.noteReject(groupObsOf(y, nil, now))
	}
	if preSnapshotNow(now.Add(time.Second)) != snap {
		t.Fatal("rebuilt before groupPreRefresh")
	}
	if got := preSnapshotNow(now.Add(groupPreRefresh + time.Second)); len(got.idx) != 2 {
		t.Fatalf("refresh: %d keys", len(got.idx))
	}
}

// The bridge decision hands the request's fp= to the pre match.
func TestHandleDecision_WouldGroupPre(t *testing.T) {
	resetFPPolicies(t)
	st := withGroupStore(t)
	now := time.Now().UTC()
	id, s := seedShadowGroup(t, st, now)
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	v := url.Values{"ip": {"203.0.113.50"}, "host": {"shop.example.gr"}, "uri": {"/3338-zeno"}, "qs": {"q=1"},
		"method": {"GET"}, "ua": {s.UA}, "fp": {shadowFPRaw}}
	rr := httptest.NewRecorder()
	hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+v.Encode(), nil)
	hr.Header.Set("X-CFM-Token", "tok")
	b.handleDecision(rr, hr)
	if len(lines) != 1 || !strings.Contains(lines[0], "would_group_pre="+id) {
		t.Fatalf("decision did not reach the pre match: %q", lines)
	}
}

// A group built from percent-encoded (Greek) paths matches the decision's
// decoded $uri; the families agree on both sides.
func TestWouldGroupPre_EncodedPaths(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	p, _ := tlsfp.Parse(shadowFPRaw)
	var s ChallengeSolve
	for i := 0; i < 25; i++ {
		s = farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.TLSFP = p.ID
		s.URI = "/%CE%B5%CE%BD%CE%B4%CF%85%CF%83%CE%B7?q=" + fmt.Sprint(i) // /ενδυση?q=
		st.noteReject(groupObsOf(s, nil, now))
	}
	if got, want := pathFamily("/%CE%B5%CE%BD%CE%B4%CF%85%CF%83%CE%B7?q=1"), familyOf("/ενδυση", "q=1"); got != want {
		t.Fatalf("families differ: %q vs %q", got, want)
	}
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/ενδυση", "q=x", s.UA, shadowFPRaw, now)
	if len(lines) != 1 {
		t.Fatalf("a decoded Greek path did not match: %q", lines)
	}
}

// The node-wide budget: past groupPreLogPerMin lines in a minute the rest
// are counted, and the next minute writes one suppressed= line.
func TestWouldGroupPre_Budget(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC().Truncate(time.Minute)
	_, s := seedShadowGroup(t, st, now)
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	for i := 0; i < groupPreLogPerMin+5; i++ {
		noteGroupPreMatch(fmt.Sprintf("10.%d.%d.1", i/256, i%256), "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, now)
	}
	if len(lines) != groupPreLogPerMin {
		t.Fatalf("lines %d want %d", len(lines), groupPreLogPerMin)
	}
	lines = nil
	noteGroupPreMatch("10.200.0.1", "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, now.Add(time.Minute))
	if len(lines) != 2 || !strings.Contains(lines[0], "would_group_pre_suppressed=5") ||
		!strings.Contains(lines[0], " min="+now.Format(time.RFC3339)) {
		t.Fatalf("next minute: %q", lines)
	}
	// a client the budget refused was never written, so it is not silenced
	lines = nil
	last := groupPreLogPerMin + 4
	noteGroupPreMatch(fmt.Sprintf("10.%d.%d.1", last/256, last%256), "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, now.Add(time.Minute))
	if len(lines) != 1 {
		t.Fatalf("a refused client stayed silent: %q", lines)
	}
}

// A full limiter map that a sweep cannot thin starts over instead of
// sweeping on every line.
func TestPreLogLimiter_FullMapStartsOver(t *testing.T) {
	l := &preLogLimiter{last: map[string]time.Time{}}
	now := time.Now()
	for i := 0; i < groupPreLogMax; i++ {
		l.last[fmt.Sprintf("c%d|g", i)] = now
	}
	l.record("new", []string{"g"}, now)
	if len(l.last) != 1 {
		t.Fatalf("full live map not reset: %d entries", len(l.last))
	}
	if got := l.fresh("new", []string{"g", "h"}, now); len(got) != 1 || got[0] != "h" {
		t.Fatalf("fresh after record: %v", got)
	}
}

// G1a end to end through the real verify handler: rejects from enough
// networks make a group (noteChallengeGroupReject, after each line), and the
// next reject of the same key carries would_group=<id>; the earlier ones,
// written while the key was only a candidate, carry none.
func TestVerify_WouldGroupOnTheRejectPath(t *testing.T) {
	st := withGroupStore(t)
	base, capt := startVerifyServer(t)
	const (
		host = "shop.example.com"
		ua   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		body = `{"v":1,"wd":true,"ptr":0,"tch":0,"key":0}`
	)
	n := groupMinRejects + 1
	for i := 0; i < n; i++ {
		ip := fmt.Sprintf("198.51.%d.9", i)
		MarkChallengeV2(ip, host)
		resp := postVerify(t, base, ip, host, ua, body)
		if resp.Header.Get("X-CFM-V2") != "reject" {
			t.Fatalf("verify %d: X-CFM-V2=%q, want reject", i, resp.Header.Get("X-CFM-V2"))
		}
	}
	g := st.List(time.Now().UTC(), 0)
	if len(g) != 1 {
		t.Fatalf("groups after %d rejects: %d, want 1", n, len(g))
	}
	_, rejects := capt.counts()
	if rejects != n {
		t.Fatalf("rejects %d want %d", rejects, n)
	}
	if w := capt.rejects[0].WouldGroup; w != "" {
		t.Errorf("first reject (a candidate key) carried would_group=%q", w)
	}
	if w := capt.rejects[n-1].WouldGroup; w != g[0].ID {
		t.Errorf("reject after the group formed: would_group=%q want %q", w, g[0].ID)
	}
}

// Every line the verify handler writes (and the solved hook it hands the
// solve to) is preceded by the would_group assignment: a new outcome path
// without it would silently drop G1a from its lines.
func TestVerify_EveryOutcomeLineSetsWouldGroup(t *testing.T) {
	src, err := os.ReadFile("challenge_server.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")
	writer := regexp.MustCompile(`solve\.(Confirm|Reject|Solved)Line\(\)|challengeSolvedHook\(solve\)`)
	sites := 0
	for i, l := range lines {
		if !writer.MatchString(l) || strings.Contains(l, "func (s ChallengeSolve)") {
			continue
		}
		sites++
		ok := false
		for j := i - 1; j >= 0 && j >= i-8; j-- {
			if strings.Contains(lines[j], "solve.WouldGroup = wouldGroupOf(solve)") {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("challenge_server.go:%d writes an outcome without would_group set just before: %s", i+1, strings.TrimSpace(l))
		}
	}
	if sites < 6 {
		t.Fatalf("found %d outcome writers, want at least 6 (3 confirm, reject, solved line, solved hook)", sites)
	}
}

// A solve that was never scored has no key: no would_group, whatever the store.
func TestWouldGroup_NotScoredIsNotTagged(t *testing.T) {
	st := withGroupStore(t)
	_, s := seedShadowGroup(t, st, time.Now().UTC())
	s.HumanityScored = false
	if g := wouldGroupOf(s); g != "" {
		t.Fatalf("unscored solve tagged %q", g)
	}
}

// Two groups with the same tls_fp, device and host but different paths: a
// client listed under one is still listed under the other in the same
// window (the limiter is per group, not per pre-key).
func TestWouldGroupPre_PerGroupLimiter(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	idA, s := seedShadowGroup(t, st, now)
	for i := 0; i < 25; i++ {
		b := farmSolve(fmt.Sprintf("192.0.%d.7", i), "Europe/Berlin")
		b.TLSFP, b.URI = s.TLSFP, "/other-page?x="+b.IP
		st.noteReject(groupObsOf(b, nil, now))
	}
	var idB string
	for _, g := range st.List(now, 0) {
		if g.ID != idA {
			idB = g.ID
		}
	}
	if idB == "" {
		t.Fatal("second group not formed")
	}
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, now)
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/other-page", "x=1", s.UA, shadowFPRaw, now)
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/other-page", "x=2", s.UA, shadowFPRaw, now) // B again: limited
	if len(lines) != 2 || !strings.Contains(lines[0], "would_group_pre="+idA+" ") || !strings.Contains(lines[1], "would_group_pre="+idB+" ") {
		t.Fatalf("pre lines: %q", lines)
	}
}

// G1b with the JA4 (shadow): the line carries the client's JA4 and JA4N, and
// would_group_pre_ja4n= names only the matched groups whose reject JA4Ns
// hold the client's (at groupPreJA4MinPct % or more). JA4N, not JA4: a
// resumed handshake (another JA4, the same JA4N) of the farm's stack still
// matches; an unknown JA4N matches none.
func TestWouldGroupPre_JA4N(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	p, _ := tlsfp.Parse(shadowFPRaw)
	const farmJA4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"
	const farmResumed = "t13d1517h2_8daaf6152771_b6f405a00624" // JA4N = farmJA4
	const rareJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	var s ChallengeSolve
	for i := 0; i < 40; i++ {
		s = farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.TLSFP = p.ID
		s.JA4, s.JA4N = farmJA4, farmJA4
		if i == 0 {
			s.JA4, s.JA4N = rareJA4, rareJA4 // 1 of 40: under the share
		}
		st.noteReject(groupObsOf(s, nil, now))
	}
	id := st.List(now, 0)[0].ID
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	tuple := func(ja4, ja4n string) string { return shadowFPRaw + "|" + ja4 + "|" + ja4n }
	if p2, ok := tlsfp.Parse(tuple(farmResumed, farmJA4)); !ok || p2.ID != p.ID || p2.JA4 != farmResumed || p2.JA4N != farmJA4 {
		t.Fatalf("fixture: the tuple parses to %+v", p2)
	}
	noteGroupPreMatch("203.0.113.1", "shop.example.gr", "/3338-zeno", "q=x", s.UA, tuple(farmJA4, farmJA4), now)
	noteGroupPreMatch("203.0.113.2", "shop.example.gr", "/3338-zeno", "q=x", s.UA, tuple(farmResumed, farmJA4), now)
	noteGroupPreMatch("203.0.113.3", "shop.example.gr", "/3338-zeno", "q=x", s.UA, tuple(rareJA4, rareJA4), now)
	noteGroupPreMatch("203.0.113.4", "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, now)
	if len(lines) != 4 {
		t.Fatalf("lines: %q", lines)
	}
	for i, want := range []bool{true, true, false, false} {
		if got := strings.Contains(lines[i], " would_group_pre_ja4n="+id); got != want {
			t.Errorf("line %d: would_group_pre_ja4n %v, want %v: %q", i, got, want, lines[i])
		}
		if !strings.Contains(lines[i], "would_group_pre="+id) {
			t.Errorf("line %d: the tls_fp match changed: %q", i, lines[i])
		}
	}
	if !strings.Contains(lines[1], " ja4="+farmResumed+" ja4n="+farmJA4) {
		t.Errorf("the resumed line: %q", lines[1])
	}
	if !strings.Contains(lines[3], " ja4=- ja4n=-") {
		t.Errorf("the unknown line: %q", lines[3])
	}
}

func TestPreGroupJA4s(t *testing.T) {
	got := preGroupJA4s(map[string]int{"a": 90, "b": 9, "c": 1, "-": 500})
	if len(got) != 1 || !got["a"] {
		t.Fatalf("got %v", got)
	}
	if got := preGroupJA4s(map[string]int{"-": 3}); got != nil {
		t.Fatalf("unknown only: %v", got)
	}
	if got := preGroupJA4s(map[string]int{"a": 10, "b": 90}); !got["a"] || !got["b"] {
		t.Fatalf("10 %% is in: %v", got)
	}
}

// G1c: the line carries the client's c_relay= / c_syn_mis= from the edge's
// rtt= / tcp=, and would_group_pre_stack= lists the matched groups whose
// rejects carry a stack tell the client shows too. An unknown reading never
// matches; a group without a tell never lists.
func TestWouldGroupPre_Stack(t *testing.T) {
	const (
		relayRTT  = "900000/60000/9000/0"
		directRTT = "20000/15000/3000/0"
		winSYN    = "64240_2-1-3-1-1-4_1460_8/128/d" // the Linux UA's mismatch
		linuxSYN  = "64240_2-4-8-1-3_1460_7/64/d"
	)
	st := withGroupStore(t)
	now := time.Now().UTC()
	p, _ := tlsfp.Parse(shadowFPRaw)
	var s ChallengeSolve
	for i := 0; i < 25; i++ {
		s = farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.TLSFP, s.TLSRTT, s.TCPFP = p.ID, relayRTT, winSYN
		st.noteReject(groupObsOf(s, nil, now))
	}
	g := st.List(now, 0)
	if len(g) != 1 {
		t.Fatal("no group seeded")
	}
	id := g[0].ID
	var lines []string
	preLogLine = func(l string) { lines = append(lines, l) }
	for name, c := range map[string]struct{ ip, rtt, tcp, want, stack string }{
		"relay and mismatch": {"203.0.113.1", relayRTT, winSYN, " c_relay=1 c_syn_mis=1", id},
		"mismatch only":      {"203.0.113.2", directRTT, winSYN, " c_relay=0 c_syn_mis=1", id},
		"relay only":         {"203.0.113.3", relayRTT, linuxSYN, " c_relay=1 c_syn_mis=0", id},
		"neither":            {"203.0.113.4", directRTT, linuxSYN, " c_relay=0 c_syn_mis=0", ""},
		"not reported":       {"203.0.113.5", "", "", " c_relay=- c_syn_mis=-", ""},
		"no TCP figure":      {"203.0.113.6", "900000/-/-/-", "", " c_relay=- c_syn_mis=-", ""},
		"unknown SYN":        {"203.0.113.7", "", "65535_2-4-8_1460_6/64/d", " c_relay=- c_syn_mis=-", ""},
		"malformed values":   {"203.0.113.8", "900000/60000/9000/0&x=1", "64240_2-1-3-1-1-4_1460_8/128/d x", " c_relay=- c_syn_mis=-", ""},
	} {
		lines = nil
		noteGroupPreStack(c.ip, "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, c.rtt, c.tcp, now)
		if len(lines) != 1 || !strings.Contains(lines[0], "would_group_pre="+id) || !strings.Contains(lines[0], c.want) {
			t.Errorf("%s: %q", name, lines)
			continue
		}
		has := strings.Contains(lines[0], " would_group_pre_stack="+id)
		if has != (c.stack != "") {
			t.Errorf("%s: stack match %v: %q", name, has, lines[0])
		}
	}

	// a UA naming no OS: the SYN is known, the mismatch is not
	lines = nil
	noteGroupPreStack("203.0.113.10", "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, "", winSYN, now)
	noteGroupPreStack("203.0.113.11", "shop.example.gr", "/3338-zeno", "q=x", "curl/8.5.0", shadowFPRaw, "", winSYN, now)
	if len(lines) != 2 || !strings.Contains(lines[0], " c_syn_mis=1") || !strings.Contains(lines[1], " c_syn_mis=-") ||
		strings.Contains(lines[1], "would_group_pre_stack=") {
		t.Fatalf("a UA naming no OS: %q", lines)
	}

	// a group with the relay tell only: a client with a SYN mismatch alone
	// does not list it, a relay does (the tells never cross)
	stR := withGroupStore(t)
	for i := 0; i < 25; i++ {
		r := farmSolve(fmt.Sprintf("198.51.%d.8", i), "America/Chicago")
		r.TLSFP, r.TLSRTT, r.TCPFP = p.ID, relayRTT, linuxSYN
		stR.noteReject(groupObsOf(r, nil, now))
	}
	gr := stR.List(now, 0)
	if len(gr) != 1 || gr[0].Stack == nil || gr[0].Stack.SynMis.N == 0 || gr[0].Stack.SynMis.Pct != 0 {
		t.Fatalf("relay-only group: %+v", gr)
	}
	lines = nil
	noteGroupPreStack("203.0.113.12", "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, directRTT, winSYN, now)
	noteGroupPreStack("203.0.113.13", "shop.example.gr", "/3338-zeno", "q=x", s.UA, shadowFPRaw, relayRTT, linuxSYN, now)
	if len(lines) != 2 || strings.Contains(lines[0], "would_group_pre_stack=") || !strings.Contains(lines[1], " would_group_pre_stack="+gr[0].ID) {
		t.Fatalf("relay-only group: %q", lines)
	}

	// a group with no stack tell (its rejects carried no reading) never lists
	st2 := withGroupStore(t)
	id2, s2 := seedShadowGroup(t, st2, now)
	lines = nil
	noteGroupPreStack("203.0.113.9", "shop.example.gr", "/3338-zeno", "q=x", s2.UA, shadowFPRaw, relayRTT, winSYN, now)
	if len(lines) != 1 || !strings.Contains(lines[0], "would_group_pre="+id2) || strings.Contains(lines[0], "would_group_pre_stack=") {
		t.Fatalf("a tell-less group: %q", lines)
	}
}

func TestStackTell(t *testing.T) {
	for _, c := range []struct {
		hit, known int
		want       bool
	}{{5, 10, true}, {4, 10, false}, {9, 9, false}, {0, 0, false}, {30, 40, true}} {
		if got := stackTell(c.hit, c.known); got != c.want {
			t.Errorf("stackTell(%d, %d) = %v", c.hit, c.known, got)
		}
	}
}
