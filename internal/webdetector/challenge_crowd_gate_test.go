package webdetector

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	crowdUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	crowdHst  = "shop.gr"
	crowdUser = "203.0.113.9"
)

type crowdRig struct {
	b     *NginxBridge
	lines *[]string
	now   time.Time
}

// newCrowdRig opens an episode of dvUA (crowdUA as logged) on shop.gr, with
// visitors that loaded files, and returns a bridge with the switch on.
func newCrowdRig(t *testing.T, visitors int) crowdRig {
	t.Helper()
	resetFPPolicies(t)
	oldDV, oldFiles, oldLog, oldRep := distributedVhost, crowdFiles, crowdArmLog, asnRep
	distributedVhost, crowdFiles, crowdArmLog, asnRep = dvWarmed(), newCrowdFiles(), newPreLogLimiter("crowd_challenge"), newAsnRepStore()
	challengeCrowdNotes.resetForTest()
	lines := &[]string{}
	oldLine := preLogLine
	preLogLine = func(l string) { *lines = append(*lines, l) }
	ConfigureDistributedVhostShadow(true)
	ConfigureChallengeCrowdArm(true)
	t.Cleanup(func() {
		distributedVhost, crowdFiles, crowdArmLog, asnRep, preLogLine = oldDV, oldFiles, oldLog, oldRep, oldLine
		challengeCrowdNotes.resetForTest()
		ConfigureChallengeCrowdArm(false)
	})
	now := time.Now()
	for i := 0; i < visitors; i++ {
		crowdLoad(fmt.Sprintf("192.0.2.%d", i), crowdHst, dvUA2, crowdMinFiles, now.Add(-2*time.Hour))
	}
	dvCrowd(distributedVhost, 0, 60, dvUA, now.Add(-time.Minute))
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.chalExcludeASNFn = func(string) uint32 { return 64500 }
	return crowdRig{b, lines, now}
}

// crowdLoad has a client load n files of host.
func crowdLoad(ip, host, ua string, n int, at time.Time) {
	for i := 0; i < n; i++ {
		crowdFiles.observe(tmOrigin(ip, host, "get", fmt.Sprintf("/a%d.css?v=1", i), ua, 200, 0), host, true, at)
	}
}

func (r crowdRig) decide(ip string, set ...string) (ipA, vhA string) {
	v := url.Values{"ip": {ip}, "host": {crowdHst}, "uri": {"/shop/x"}, "qs": {"filter_a=1"}, "method": {"GET"}, "ua": {crowdUA}, "country": {"US"}}
	for i := 0; i+1 < len(set); i += 2 {
		v.Set(set[i], set[i+1])
	}
	rr := httptest.NewRecorder()
	hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+v.Encode(), nil)
	hr.Header.Set("X-CFM-Token", "tok")
	r.b.handleDecision(rr, hr)
	var m map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &m)
	ipA, _ = m["ip_action"].(string)
	vhA, _ = m["vhost_action"].(string)
	return ipA, vhA
}

func (r crowdRig) last() string {
	if len(*r.lines) == 0 {
		return ""
	}
	return (*r.lines)[len(*r.lines)-1]
}

// Only the crowd's own exact UA on its own vhost, only for pages, only with
// the switch on.
func TestCrowdChallenge_OnlyTheCrowd(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors)
	if ipA, vhA := r.decide(crowdUser); ipA != "allow" || vhA != "challenge" {
		t.Fatalf("a client of the crowd: %s / %s", ipA, vhA)
	}
	if l := r.last(); !strings.HasPrefix(l, "[challenge] crowd_challenge="+crowdUAHash(dvUA)+" ip="+crowdUser+" host=shop.gr ") || !strings.HasSuffix(l, " cc=US asn=64500") {
		t.Errorf("line %q", l)
	}
	for name, set := range map[string][]string{
		"another browser":     {"ua", strings.Replace(crowdUA, "142", "143", 1)},
		"no browser":          {"ua", ""},
		"another vhost":       {"host", "other.gr"},
		"the www name":        {"host", "www.shop.gr"},
		"a POST":              {"method", "POST"},
		"a file":              {"uri", "/x.css"},
		"an XHR endpoint":     {"uri", "/wp-admin/admin-ajax.php"},
		"robots.txt":          {"uri", "/robots.txt", "qs", ""},
		"behind Cloudflare":   {"px", "1"},
		"a panel port":        {"scope", "panel:2083"},
		"a payment's webhook": {"uri", "/", "qs", "wc-api=wc_gateway_x", "method", "POST"},
	} {
		if _, vhA := r.decide(crowdUser, set...); vhA != "allow" {
			t.Errorf("%s: %s", name, vhA)
		}
	}
	if _, vhA := r.decide(crowdUser, "host", "SHOP.gr:443"); vhA != "challenge" {
		t.Error("the host's case or port hid the crowd")
	}
	ConfigureChallengeCrowdArm(false)
	n := len(*r.lines)
	if _, vhA := r.decide("203.0.113.10"); vhA != "allow" || len(*r.lines) != n {
		t.Error("the switch off still acts or writes")
	}
}

func TestCrowdChallenge_Spared(t *testing.T) {
	spared := func(r crowdRig, ip, why string, set ...string) {
		t.Helper()
		_, vhA := r.decide(ip, set...)
		if vhA != "allow" || !strings.HasSuffix(r.last(), " why="+why) || !strings.Contains(r.last(), "crowd_spared=") {
			t.Errorf("%s: %s, line %q", why, vhA, r.last())
		}
		if _, ok := challengeCrowdNotes.get(challengeV2MarkKey(ip, crowdHst), time.Now()); ok {
			t.Errorf("%s: a spared client got a note", why)
		}
	}
	r := newCrowdRig(t, crowdMinVisitors)
	// a visitor wearing the crowd's browser
	crowdLoad("198.51.100.1", crowdHst, dvUA, crowdMinFiles, r.now.Add(-50*time.Minute))
	spared(r, "198.51.100.1", "loaded_files")
	crowdLoad("198.51.100.2", crowdHst, dvUA, crowdMinFiles-1, r.now)
	if _, vhA := r.decide("198.51.100.2"); vhA != "challenge" {
		t.Error("two files made a visitor")
	}
	crowdLoad("198.51.100.3", crowdHst, dvUA, crowdMinFiles, r.now.Add(-61*time.Minute))
	if _, vhA := r.decide("198.51.100.3"); vhA != "challenge" {
		t.Error("files of over an hour ago still spare")
	}
	crowdLoad("198.51.100.4", "other.gr", dvUA, crowdMinFiles, r.now)
	if _, vhA := r.decide("198.51.100.4"); vhA != "challenge" {
		t.Error("another vhost's files spare here")
	}
	crowdLoad("2001:db8:1:2::1", crowdHst, dvUA, crowdMinFiles, r.now)
	spared(r, "2001:db8:1:2:ffff::9", "loaded_files")

	r.b.chalExcludeASNFn = func(string) uint32 { return 0 }
	spared(r, "203.0.113.20", "no_asn")
	r.b.chalExcludeASNFn = func(string) uint32 { return 15169 }
	spared(r, "203.0.113.21", "relay_net")
	r.b.chalExcludeASNFn = func(string) uint32 { return 64501 }
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(64501, "ISP", fmt.Sprintf("192.0.2.%d", i), asnPeople, time.Now())
		asnRep.note(64501, "ISP", fmt.Sprintf("192.0.2.%d", i), asnStrong, time.Now())
	}
	spared(r, "203.0.113.22", "clean_asn")
	r.b.chalExcludeASNFn = func(string) uint32 { return 64500 }
	r.b.HostChallengeExcluded = func(h string) bool { return h == crowdHst }
	spared(r, "203.0.113.23", "vhost_excluded")
	r.b.HostChallengeExcluded = nil
	crowdFiles.hosts[crowdHst].full = r.now.Unix()
	spared(r, "203.0.113.24", "unknown")
	if _, vhA := r.decide("198.51.100.2"); vhA != "challenge" {
		t.Error("a full table hid what is known of a kept client")
	}
}

// Where nobody is seen loading files, "loads nothing" proves nothing: a site
// whose files live on another name, a daemon that just started.
func TestCrowdChallenge_NeedsVisitors(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors-1)
	if _, vhA := r.decide(crowdUser); vhA != "allow" || !strings.HasSuffix(r.last(), " why=no_visitors") {
		t.Fatalf("%s %q", vhA, r.last())
	}
	// the same client again is no fifth visitor, an old one neither
	crowdLoad("192.0.2.0", crowdHst, dvUA2, 9, r.now)
	crowdLoad("192.0.2.200", crowdHst, dvUA2, crowdMinFiles, r.now.Add(-25*time.Hour))
	if _, vhA := r.decide(crowdUser); vhA != "allow" {
		t.Error("four visitors were enough")
	}
	crowdLoad("192.0.2.201", crowdHst, dvUA2, crowdMinFiles, r.now)
	if _, vhA := r.decide(crowdUser); vhA != "challenge" {
		t.Error("five visitors are not enough")
	}
	delete(crowdFiles.hosts, crowdHst)
	if _, vhA := r.decide("203.0.113.30"); vhA != "allow" {
		t.Error("a vhost nothing is known of was challenged")
	}
}

// What is no visitor's file: an error, a bot, a client behind a proxy, a page,
// an API's JSON.
func TestCrowdFiles_WhatCounts(t *testing.T) {
	now := time.Now()
	for name, mut := range map[string]func(*LogRec){
		"404":      func(r *LogRec) { r.Status = 404 },
		"302":      func(r *LogRec) { r.Status = 302 },
		"proxied":  func(r *LogRec) { r.Proxied = true },
		"bypass":   func(r *LogRec) { r.Bypass = true },
		"bot":      func(r *LogRec) { r.UA = "mozilla/5.0 (compatible; googlebot/2.1)" },
		"page":     func(r *LogRec) { r.URI = "/shop/" },
		"json":     func(r *LogRec) { r.URI = "/x.json" },
		"no addr":  func(r *LogRec) { r.IP = "" },
		"edge own": func(r *LogRec) { r.URI = "/__cfm_challenge" },
	} {
		s := newCrowdFiles()
		rec := tmOrigin("192.0.2.1", crowdHst, "get", "/a.css", dvUA, 200, 0)
		mut(&rec)
		s.observe(rec, crowdHst, true, now)
		if h := s.hosts[crowdHst]; h != nil && len(h.clients) != 0 {
			t.Errorf("%s was counted", name)
		}
	}
	s := newCrowdFiles()
	s.observe(tmOrigin("192.0.2.1", crowdHst, "get", "/a.css", dvUA, 304, 0), crowdHst, true, now)
	s.observe(tmOrigin("192.0.2.1", crowdHst, "get", "/a.css", dvUA, 200, 0), crowdHst, false, now)
	if h := s.hosts[crowdHst]; h == nil || len(h.clients) != 1 || h.clients[maphashOf(s, "192.0.2.1")].files != 1 {
		t.Error("a 304 is a file, a non-browser's is not")
	}
	// a clock ahead does not hold a client longer
	s.observe(tmOrigin("192.0.2.2", crowdHst, "get", "/a.css", dvUA, 200, 0), crowdHst, true, now.Add(48*time.Hour))
	if at := s.hosts[crowdHst].clients[maphashOf(s, "192.0.2.2")].at; at > time.Now().Unix() {
		t.Error("a future time was kept")
	}
}

// It ends with the episode, and every way an episode closes ends it.
func TestCrowdChallenge_Ends(t *testing.T) {
	now := time.Now()
	key := dvKey{crowdHst, dvUA}
	open := func() *distributedVhostT {
		d := dvWarmed()
		dvCrowd(d, 0, 60, dvUA, now.Add(-time.Minute))
		if !d.crowded(crowdHst, crowdUA, now) {
			t.Fatal("no crowd")
		}
		return d
	}
	d := open()
	if d.crowded(crowdHst, crowdUA, now.Add(dvHold+time.Minute)) {
		t.Error("open past its hold with no flush")
	}
	d.flush(now.Add(dvHold + time.Minute))
	if len(*d.open.Load()) != 0 || d.entries[key].openUntil != nil {
		t.Error("published after off")
	}
	dvCrowd(d, 100, 60, dvUA, now.Add(time.Second))
	d = open()
	d.mu.Lock()
	d.drop(key)
	d.mu.Unlock()
	if d.crowded(crowdHst, crowdUA, now) {
		t.Error("open after a drop")
	}
	d = open()
	d.reset()
	if d.crowded(crowdHst, crowdUA, now) {
		t.Error("open after a reset")
	}
	// while it goes on, the published end follows
	d = open()
	before := (*d.open.Load())[key].Load()
	dvCrowd(d, 200, 60, dvUA, now.Add(-30*time.Second))
	if after := (*d.open.Load())[key].Load(); after < before || after != d.entries[key].until.Unix() {
		t.Errorf("end %d after %d, the entry's %d", after, before, d.entries[key].until.Unix())
	}
}

// What lifts a vhost challenge lifts it, and a block stays a block.
func TestCrowdChallenge_LiftedLikeAVhostChallenge(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors)
	allow := func(name, ip string) {
		t.Helper()
		if _, vhA := r.decide(ip); vhA != "allow" {
			t.Errorf("%s: %s", name, vhA)
		}
		if _, ok := challengeCrowdNotes.get(challengeV2MarkKey(ip, crowdHst), time.Now()); ok {
			t.Errorf("%s: noted as challenged", name)
		}
	}
	r.b.ChallengeAccessExempt = func(in ChallengeAccessInput, _ func() uint32) bool { return in.IP == "203.0.113.40" }
	allow("access control", "203.0.113.40")
	r.b.hostBypassFunc = func(string) bool { return true }
	allow("host bypass", "203.0.113.41")
	r.b.hostBypassFunc = nil
	r.b.mu.Lock()
	r.b.okState[okStateKey{IP: "203.0.113.42", Host: crowdHst, Scope: "web"}] = time.Now().Add(time.Minute)
	r.b.ipState["203.0.113.43"] = bridgeIPEntry{Action: "block", Expires: time.Now().Add(time.Minute)}
	r.b.mu.Unlock()
	r.b.cfg.OkIPTTL = time.Minute
	allow("a solve", "203.0.113.42")
	n := len(*r.lines)
	if ipA, _ := r.decide("203.0.113.43"); ipA != "block" || len(*r.lines) != n {
		t.Error("a blocked client was softened or logged")
	}
}

// The outcome names it, is no unsolicited solve, and is not booked in the ASN
// reputation unless the whole vhost was challenged too.
func TestCrowdChallenge_Verify(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors)
	base, capt := startVerifyServerWithBridge(t, r.b)
	r.decide("203.0.113.50")
	r.decide("203.0.113.51")
	postVerify(t, base, "203.0.113.50", crowdHst, unsolUA, unsolFailing)
	if resp := postVerify(t, base, "203.0.113.51", crowdHst, unsolUA, unsolClean); !hasClearanceCookie(resp) {
		t.Errorf("status %d: a clean solve got no cookie", resp.StatusCode)
	}
	if _, rejects := capt.counts(); rejects != 1 || capt.rejects[0].V2Grain != v2GrainAll || capt.rejects[0].SrcValue() != "crowd" {
		t.Fatalf("rejects %+v", capt.rejects)
	}
	if n := len(asnRep.asns); n != 0 {
		t.Errorf("%d ASNs booked", n)
	}
	r.b.ChallengeVhostWithReason(crowdHst, time.Hour, "manual")
	postVerify(t, base, "203.0.113.50", crowdHst, unsolUA, unsolFailing)
	if len(asnRep.asns) != 1 {
		t.Error("not booked with the vhost armed too")
	}
	for src, want := range map[string]bool{"crowd": true, "group:a": true, "group:a,crowd": true, "vhost:manual,crowd": false, "crowdx": false} {
		if got := (ChallengeSolve{Scope: "web", Src: strings.Split(src, ",")}).onlyTargetedSrc(); got != want {
			t.Errorf("%s: %v", src, got)
		}
	}
}

// Every table is bounded, and what found no room is unknown, not a stranger.
func TestCrowdFiles_Bounds(t *testing.T) {
	now := time.Now()
	s := newCrowdFiles()
	add := func(i int, host string, at time.Time) {
		s.observe(tmOrigin(dvIP(i), host, "get", "/a.css", dvUA, 200, 0), host, true, at)
	}
	for i := 0; i < crowdMaxClients+50; i++ {
		add(i, "a.gr", now)
	}
	if n := len(s.hosts["a.gr"].clients); n != crowdMaxClients || s.kept != n {
		t.Fatalf("%d clients, kept %d", n, s.kept)
	}
	if why := s.spares("a.gr", "203.0.113.1", now); why != "unknown" {
		t.Errorf("why %q", why)
	}
	// an hour later the old ones make room, and the vhost is known again
	s.swept = 0
	s.mu.Lock()
	s.sweep(now.Add(2 * time.Hour).Unix())
	s.mu.Unlock()
	if s.kept != 0 || s.spares("a.gr", "203.0.113.1", now.Add(2*time.Hour)) != "no_visitors" {
		t.Errorf("kept %d", s.kept)
	}
	s = newCrowdFiles()
	s.kept = crowdBudget
	add(1, "a.gr", now)
	if len(s.hosts["a.gr"].clients) != 0 || s.spares("a.gr", "203.0.113.1", now) != "unknown" {
		t.Error("the node's budget is not a bound")
	}
	s = newCrowdFiles()
	for i := 0; i < crowdMaxHosts+10; i++ {
		add(1, fmt.Sprintf("h%d.gr", i), now)
	}
	if len(s.hosts) != crowdMaxHosts || s.spares("new.gr", "203.0.113.1", now) != "unknown" {
		t.Errorf("%d vhosts", len(s.hosts))
	}
	// a day unseen forgets a vhost
	s.swept = 0
	s.mu.Lock()
	s.sweep(now.Add(25 * time.Hour).Unix())
	s.mu.Unlock()
	if len(s.hosts) != 0 || s.kept != 0 {
		t.Errorf("%d vhosts, kept %d", len(s.hosts), s.kept)
	}
	// the latest visitors are the ones kept
	h := &crowdHost{visitors: map[uint64]int64{}}
	for i := int64(1); i <= 20; i++ {
		h.visit(uint64(i), i)
	}
	if h.visit(99, 2); len(h.visitors) != crowdMinVisitors || h.visitors[20] != 20 || h.visitors[16] != 16 {
		t.Errorf("visitors %v", h.visitors)
	}
}

// Decisions, ingest and the flush at once (go test -race).
func TestCrowdChallenge_Concurrent(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors)
	e := &Engine{}
	e.cfg.AbuseShadow = true
	oldLog := distributedVhostLog
	distributedVhostLog = func(string) {}
	defer func() { distributedVhostLog = oldLog }()
	preLogLine = func(string) {}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ip := dvIP(g<<12 | i)
				r.decide(ip)
				distributedVhost.observe(dvRec(ip, "/p", dvUA), crowdHst, true, time.Now())
				crowdLoad(ip, crowdHst, dvUA, 1, time.Now())
				if i%50 == 0 {
					e.flushDistributedVhost(time.Now())
					e.flushCrowdFiles(time.Now())
				}
			}
		}()
	}
	wg.Wait()
	e.cfg.AbuseShadow = false
	e.flushDistributedVhost(time.Now())
	e.flushCrowdFiles(time.Now())
	if _, vhA := r.decide(crowdUser); vhA != "allow" || len(crowdFiles.hosts) != 0 {
		t.Error("ABUSE_SHADOW off and still challenged")
	}
}

func TestCrowdUAHash(t *testing.T) {
	if a, b := crowdUAHash(crowdUA), crowdUAHash(dvUA); a != b || len(a) != 8 || crowdUAHash("") == a {
		t.Errorf("%q %q", a, b)
	}
}

func BenchmarkCrowded(b *testing.B) {
	d := dvWarmed()
	now := time.Now()
	dvCrowd(d, 0, 60, dvUA, now.Add(-time.Minute))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		d.crowded("other.gr", crowdUA, now)
	}
}

func maphashOf(s *crowdFilesT, ip string) uint64 { return maphash.String(s.seed, ip) }
