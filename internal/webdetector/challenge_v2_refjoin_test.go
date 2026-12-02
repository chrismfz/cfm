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

// inSig is a humanity report with (true) or without trusted input.
func inSig(input bool) *humanitySignals {
	n := 0
	if input {
		n = 3
	}
	return &humanitySignals{PTR: &n}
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
	refJoins.noteSolve(&s, inSig(false), true, now)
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
	refJoins.noteSolve(&s2, inSig(true), false, now.Add(500*time.Millisecond))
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
	refJoins.noteSolve(&s, inSig(true), true, now)
	for _, ip := range []string{"84.205.214.10", "84.205.214.31", "84.205.99.1", "2001:db8::1"} {
		refJoins.noteFetch(s.pageSig, resCSS, ip, now)
	}
	s2 := refJoinSolveFor("10.1.2.3", "c2", 0)
	refJoins.noteSolve(&s2, inSig(false), true, now)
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
	refJoins.noteSolve(&s, inSig(false), true, now)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	ConfigureRefJoin(true, nil)
	p := s
	p.Scope = "panel:2083"
	refJoins.noteSolve(&p, inSig(false), true, now)
	bad := s
	bad.pageSig = "short"
	refJoins.noteSolve(&bad, inSig(false), true, now)
	refJoins.noteFetch("short", resCSS, "198.51.100.7", now)
	refJoins.noteFetch(s.pageSig, resCSS, "", now)
	if len(*lines) != 0 {
		t.Fatalf("gated: %v", *lines)
	}
	// One solve per page: a reject, then a pass of the same page replaces
	// it (the line says how the visitor ended); a later reject does not.
	refJoins.noteSolve(&s, inSig(false), false, now)
	refJoins.noteSolve(&s, inSig(true), true, now)
	refJoins.noteSolve(&s, inSig(false), false, now)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " input=1 result=solved ") {
		t.Fatalf("the pass is kept: %v", *lines)
	}
}

// Bounds: a full ledger tracks no new fetch and says so in a state=full
// line at most once a minute; an expired entry makes room; at most
// refJoinMaxFetches fetches, one per network.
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
	// A fetch for a new page is dropped, and said once a minute.
	s := refJoinSolveFor("203.0.113.5", "c1", 0)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.8", now)
	if len(*lines) != 1 || (*lines)[0] != "[abuse-shadow] signal=ref_join state=full dropped=1 max=65536" {
		t.Fatalf("full line: %v", *lines)
	}
	*lines = nil
	later := now.Add(2 * time.Minute)
	refJoins.noteSolve(&s, inSig(false), true, later)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", later)
	if len(*lines) != 2 || (*lines)[0] != "[abuse-shadow] signal=ref_join state=full dropped=1 max=65536" ||
		!strings.Contains((*lines)[1], " away_ip=198.51.100.7 ") {
		t.Fatalf("after the sweep: %v", *lines)
	}

	resetResourcesForTest()
	s2 := refJoinSolveFor("203.0.113.6", "c2", 0)
	for _, ip := range []string{"203.0.113.6", "198.51.100.7", "192.0.2.9", "10.0.0.1", "172.16.0.1"} {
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
	refJoins.noteSolve(&s, inSig(false), true, time.Now())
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

// IPv6: the same /48 never joins, another /48 with an ASN on each side
// does, and with an ASN unknown another /32 is needed; an IPv4-mapped
// solve address reads as IPv4. A NAT pool filling the fetch slots keeps
// room for a fetch from another network, and the ASN is read only for a
// fetch from another network.
func TestRefJoin_NetworksAndLookups(t *testing.T) {
	calls := map[string]int{}
	asn := map[string]uint{"2001:db8:1::1": 10, "2001:db8:2::1": 20, "2a00:1::1": 0, "2001:db8:1:5::9": 10}
	lines := refJoinTest(t, nil)
	ConfigureRefJoin(true, func(ip string) uint { calls[ip]++; return asn[ip] })
	now := time.Now()

	s := refJoinSolveFor("2001:db8:1::1", "c6", 10)
	refJoins.noteSolve(&s, inSig(false), true, now)
	refJoins.noteFetch(s.pageSig, resCSS, "2001:db8:1:5::9", now)
	if len(*lines) != 0 || calls["2001:db8:1:5::9"] != 0 {
		t.Fatalf("same /48: %v %v", *lines, calls)
	}
	refJoins.noteFetch(s.pageSig, resCSS, "2001:db8:2::1", now)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], " away_ip=2001:db8:2::1 away_asn=20 ") {
		t.Fatalf("another /48 and ASN: %v", *lines)
	}

	u := refJoinSolveFor("2001:db8:3::1", "c7", 0)
	refJoins.noteSolve(&u, inSig(false), true, now)
	refJoins.noteFetch(u.pageSig, resCSS, "2001:db8:4::1", now) // another /48, same /32, ASN unknown
	if len(*lines) != 1 {
		t.Fatalf("same /32 with an unknown ASN joined: %v", *lines)
	}
	refJoins.noteFetch(u.pageSig, resCSS, "2a00:1::1", now)
	if len(*lines) != 2 {
		t.Fatalf("another /32: %v", *lines)
	}

	m := refJoinSolveFor("::ffff:203.0.113.5", "c8", 0)
	refJoins.noteSolve(&m, inSig(false), true, now)
	refJoins.noteFetch(m.pageSig, resCSS, "203.0.113.77", now) // same /24 once unmapped
	if len(*lines) != 2 {
		t.Fatalf("an IPv4-mapped solve: %v", *lines)
	}

	// Before the solve: a pool inside one /24 takes one slot, so a fetch
	// from elsewhere is kept and joins when the solve comes.
	v := refJoinSolveFor("84.205.214.10", "c9", 0)
	for _, ip := range []string{"84.205.214.3", "84.205.214.9", "84.205.214.14", "84.205.214.31", "84.205.214.40", "198.51.100.7"} {
		refJoins.noteFetch(v.pageSig, resCSS, ip, now)
	}
	refJoins.noteSolve(&v, inSig(false), true, now)
	if len(*lines) != 3 || !strings.Contains((*lines)[2], " away_ip=198.51.100.7 ") {
		t.Fatalf("pool then elsewhere: %v", *lines)
	}
}
