package webdetector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	if len(lines) != 2 || !strings.Contains(lines[0], "would_group_pre_suppressed=5") {
		t.Fatalf("next minute: %q", lines)
	}
}
