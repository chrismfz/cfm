package webdetector

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// refJoinTest turns the join on with a fixed ASN table and captures lines.
func refJoinTest(t *testing.T, asn map[string]uint) *[]string {
	t.Helper()
	resetResourcesForTest()
	var lines []string
	oldLog := refJoinLog
	refJoinLog = func(l string) { lines = append(lines, l) }
	ConfigureRefJoin(true, func(ip string) uint { return asn[ip] })
	t.Cleanup(func() {
		refJoinLog = oldLog
		ConfigureRefJoin(false, nil)
		resetResourcesForTest()
	})
	return &lines
}

func refJoinSolveFor(ip, cookie string, asn uint) ChallengeSolve {
	sig := pageSigFor(ip, cookie)
	return ChallengeSolve{IP: ip, Host: "mail.example.gr", TLSFP: "c28caa00", Scope: "web",
		pageSig: sig, Ref: pageRef(sig), ASN: asn}
}

// The farm's order: verify first, the stylesheet from another network a
// second later; and the other order: the fetch first.
func TestRefJoin_BothOrders(t *testing.T) {
	lines := refJoinTest(t, map[string]uint{"203.0.113.5": 100, "198.51.100.7": 200, "192.0.2.9": 300})
	now := time.Now()
	s := refJoinSolveFor("203.0.113.5", "c1", 100)
	refJoins.noteSolve(s, false, true, now)
	if len(*lines) != 0 {
		t.Fatalf("a solve alone wrote %v", *lines)
	}
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now.Add(1200*time.Millisecond))
	want := "[abuse-shadow] signal=ref_join host=mail.example.gr ref=" + s.Ref + " ip=203.0.113.5 asn=100 fp=c28caa00 input=0 result=solved away_ip=198.51.100.7 away_asn=200 kind=css lag_ms=1200"
	if len(*lines) != 1 || (*lines)[0] != want {
		t.Fatalf("got  %v\nwant %s", *lines, want)
	}
	// Once per page: a second foreign fetch writes nothing.
	refJoins.noteFetch(s.pageSig, resFont, "192.0.2.9", now.Add(2*time.Second))
	if len(*lines) != 1 {
		t.Fatalf("a second line: %v", *lines)
	}

	// Fetch first, then a rejected verify with input.
	s2 := refJoinSolveFor("203.0.113.6", "c2", 0)
	refJoins.noteFetch(s2.pageSig, resFont, "198.51.100.7", now)
	refJoins.noteSolve(s2, true, false, now.Add(500*time.Millisecond))
	if len(*lines) != 2 || !strings.Contains((*lines)[1], " asn=- fp=c28caa00 input=1 result=v2_reject away_ip=198.51.100.7 away_asn=200 kind=font lag_ms=-500") {
		t.Fatalf("fetch first: %v", *lines)
	}
}

// Never a join: the same /24 (a NAT pool), another /24 in the same ASN (a
// load-balanced egress), another address family, or, with an ASN unknown,
// the same /16; the solving address itself.
func TestRefJoin_SameNetworkNeverJoins(t *testing.T) {
	lines := refJoinTest(t, map[string]uint{"84.205.214.10": 35506, "84.205.214.31": 35506, "84.205.99.1": 35506,
		"10.1.2.3": 0, "10.1.9.9": 0, "2001:db8::1": 0})
	now := time.Now()
	s := refJoinSolveFor("84.205.214.10", "c1", 35506)
	refJoins.noteSolve(s, true, true, now)
	for _, ip := range []string{"84.205.214.10", "84.205.214.31", "84.205.99.1", "2001:db8::1"} {
		refJoins.noteFetch(s.pageSig, resCSS, ip, now)
	}
	s2 := refJoinSolveFor("10.1.2.3", "c2", 0)
	refJoins.noteSolve(s2, false, true, now)
	refJoins.noteFetch(s2.pageSig, resCSS, "10.1.9.9", now)
	if len(*lines) != 0 {
		t.Fatalf("a join inside one network: %v", *lines)
	}
	// Unknown ASNs and another /16: a join.
	refJoins.noteFetch(s2.pageSig, resBG, "10.2.0.1", now)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " away_ip=10.2.0.1 away_asn=- kind=bg ") {
		t.Fatalf("another /16: %v", *lines)
	}
}

// Off, a panel scope, a malformed signature or an empty address: nothing.
func TestRefJoin_Gates(t *testing.T) {
	lines := refJoinTest(t, nil)
	now := time.Now()
	s := refJoinSolveFor("203.0.113.5", "c1", 0)
	ConfigureRefJoin(false, nil)
	refJoins.noteSolve(s, false, true, now)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	ConfigureRefJoin(true, nil)
	p := s
	p.Scope = "panel:2083"
	refJoins.noteSolve(p, false, true, now)
	bad := s
	bad.pageSig = "short"
	refJoins.noteSolve(bad, false, true, now)
	refJoins.noteFetch("short", resCSS, "198.51.100.7", now)
	refJoins.noteFetch(s.pageSig, resCSS, "", now)
	if len(*lines) != 0 {
		t.Fatalf("gated: %v", *lines)
	}
	// A confirm re-post of the same page keeps the first solve.
	refJoins.noteSolve(s, false, false, now)
	refJoins.noteSolve(s, true, true, now)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " input=0 result=v2_reject ") {
		t.Fatalf("first solve kept: %v", *lines)
	}
}

// Bounds: a full ledger tracks no new signature and says so on the next
// line; an expired entry makes room; at most refJoinMaxFetches fetchers.
func TestRefJoin_Bounds(t *testing.T) {
	lines := refJoinTest(t, nil)
	now := time.Now()
	refJoins.mu.Lock()
	refJoins.m = make(map[[16]byte]*refJoinEntry)
	for i := 0; i < refJoinMaxEntries; i++ {
		var k [16]byte
		k[0], k[1], k[2] = byte(i), byte(i>>8), byte(i>>16)
		refJoins.m[k] = &refJoinEntry{exp: now.Add(time.Minute)}
	}
	refJoins.mu.Unlock()
	s := refJoinSolveFor("203.0.113.5", "c1", 0)
	refJoins.noteSolve(s, false, true, now)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	if len(*lines) != 0 {
		t.Fatalf("tracked past the bound: %v", *lines)
	}
	later := now.Add(2 * time.Minute)
	refJoins.noteSolve(s, false, true, later)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", later)
	if len(*lines) != 1 || !strings.HasSuffix((*lines)[0], " dropped=2") {
		t.Fatalf("after the sweep: %v", *lines)
	}

	resetResourcesForTest()
	s2 := refJoinSolveFor("203.0.113.6", "c2", 0)
	for _, ip := range []string{"203.0.113.6", "203.0.113.7", "203.0.113.8", "203.0.113.9", "198.51.100.7"} {
		refJoins.noteFetch(s2.pageSig, resCSS, ip, now)
	}
	refJoins.mu.Lock()
	n := len(refJoins.m[resPageTrackKey(s2.pageSig)].fetches)
	refJoins.mu.Unlock()
	if n != refJoinMaxFetches {
		t.Fatalf("fetchers kept %d", n)
	}
}

// Through serveResource: a fetch carrying the page's signature reaches the
// join.
func TestRefJoin_ThroughServeResource(t *testing.T) {
	lines := refJoinTest(t, nil)
	s := refJoinSolveFor("203.0.113.5", "c1", 0)
	refJoins.noteSolve(s, false, true, time.Now())
	r := pixelReq(http.MethodGet, resCSSLinkURL(s.pageSig), "198.51.100.7", "")
	serveResource(httptest.NewRecorder(), r, resCSS)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " away_ip=198.51.100.7 ") {
		t.Fatalf("lines %v", *lines)
	}
}

// End to end: a real verify, then the page's stylesheet from another
// network a moment later.
func TestVerify_RefJoinEndToEnd(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, _ := startVerifyServer(t)
	lines := refJoinTest(t, nil)
	const ip, cookie = "203.0.113.91", "joincookie91"
	if r := postVerifyCookie(t, base, verifyPath, ip, "join.example.gr", pixelTestUA, `{"v":1,"ptr":0,"tch":0,"key":0}`, cookie, nil); r.StatusCode >= 400 {
		t.Fatalf("verify: %d", r.StatusCode)
	}
	sig := pageSigFor(ip, cookie)
	req, _ := http.NewRequest(http.MethodGet, base+resCSSLinkURL(sig), nil)
	req.Header.Set("User-Agent", pixelTestUA)
	req.Header.Set("X-Real-IP", "198.51.100.91")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "host=join.example.gr ref="+sig[:refLen]+" ip="+ip+" ") ||
		!strings.Contains((*lines)[0], " input=0 result=solved away_ip=198.51.100.91 ") {
		t.Fatalf("lines %v", *lines)
	}
}
