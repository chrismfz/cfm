package webdetector

import (
	"encoding/json"
	"fmt"
	"math/bits"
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
	withFlow(t)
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
		crowdVisit(fmt.Sprintf("192.0.2.%d", i), crowdHst, crowdMinFiles, now.Add(-2*time.Hour))
	}
	crowdOf(distributedVhost, 60, 1<<8, now.Add(-time.Minute))
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.chalExcludeASNFn = func(string) uint32 { return 64500 }
	return crowdRig{b, lines, now}
}

// crowdOf sends a page from each of n addresses, step apart, one a second.
func crowdOf(d *distributedVhostT, n, step int, at time.Time) {
	for i := 0; i < n; i++ {
		d.observe(dvRec(dvIP(i*step), fmt.Sprintf("/p/%d", i), dvUA), crowdHst, true, at.Add(time.Duration(i)*time.Second))
	}
}

// crowdLoad has a client load n files of host, each with a bit of its own.
func crowdLoad(ip, host, ua string, n int, at time.Time) {
	crowdLoadIn(crowdFiles, ip, host, ua, n, at)
}

func crowdLoadIn(s *crowdFilesT, ip, host, ua string, n int, at time.Time) {
	seen := map[uint64]bool{}
	for i := 0; len(seen) < n; i++ {
		path := fmt.Sprintf("/a%d.css", i)
		if bit := crowdFileBit(path); !seen[bit] {
			seen[bit] = true
			s.observe(tmOrigin(ip, host, "get", path+"?v=1", ua, 200, 0), host, true, at, nil)
		}
	}
}

// crowdVisit is a page and n files of a client on a clean ASN.
func crowdVisit(ip, host string, n int, at time.Time) {
	crowdFiles.observe(tmOrigin(ip, host, "get", "/", dvUA2, 200, 0), host, true, at, func(string) bool { return true })
	crowdLoad(ip, host, dvUA2, n, at)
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
		if !challengeFlow.booked(srcCrowd, flowSpared, crowdHst, ip, time.Now()) {
			t.Errorf("%s: not in the challenge flow", why)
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
	// a vhost challenged as a whole challenges a spared client too: no line
	r.b.ChallengeVhostWithReason(crowdHst, time.Minute, "manual")
	crowdLoad("198.51.100.9", crowdHst, dvUA, crowdMinFiles, r.now) // no line of its own yet
	n := len(*r.lines)
	if _, vhA := r.decide("198.51.100.9"); vhA != "challenge" || len(*r.lines) != n || challengeFlow.booked(srcCrowd, flowSpared, crowdHst, "198.51.100.9", time.Now()) {
		t.Errorf("under a manual arm: %s, line %q", vhA, r.last())
	}
	r.b.mu.Lock()
	delete(r.b.vhState, crowdHst)
	r.b.mu.Unlock()
	crowdFiles.hosts[crowdHst].full = r.now.Unix()
	spared(r, "203.0.113.24", "unknown")
	if _, vhA := r.decide("198.51.100.2"); vhA != "challenge" {
		t.Error("a full table hid what is known of a kept client")
	}
}

// Where visitors load nothing, "loads nothing" proves nothing: a site whose
// files live on another name, a daemon that just started.
func TestCrowdChallenge_NeedsVisitors(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors-1)
	n := 60
	decide := func() string {
		n++
		_, vhA := r.decide(fmt.Sprintf("203.0.113.%d", n))
		return vhA
	}
	if decide() != "allow" || !strings.HasSuffix(r.last(), " why=no_visitors") {
		t.Fatalf("%q", r.last())
	}
	// no fifth visitor: the same one again, one of over a day ago, one that
	// loaded files with no page, one of another network, two files
	crowdVisit("192.0.2.0", crowdHst, crowdMinFiles, r.now)
	crowdVisit("192.0.2.200", crowdHst, crowdMinFiles, r.now.Add(-25*time.Hour))
	crowdLoad("192.0.2.202", crowdHst, dvUA2, crowdMinFiles, r.now)
	crowdFiles.observe(tmOrigin("192.0.2.203", crowdHst, "get", "/", dvUA2, 200, 0), crowdHst, true, r.now, func(string) bool { return false })
	crowdLoad("192.0.2.203", crowdHst, dvUA2, crowdMinFiles, r.now)
	crowdVisit("192.0.2.204", crowdHst, crowdMinFiles-1, r.now)
	if decide() != "allow" {
		t.Error("four visitors were enough")
	}
	// files first, the page after: a visitor all the same
	crowdLoad("192.0.2.201", crowdHst, dvUA2, crowdMinFiles, r.now)
	crowdVisit("192.0.2.201", crowdHst, 0, r.now)
	if decide() != "challenge" {
		t.Error("five visitors are not enough")
	}
	// a few browse (an editor, the site's own staff), most load nothing here
	for i := 0; i < 20; i++ {
		crowdVisit(fmt.Sprintf("198.51.100.%d", i), crowdHst, 1, r.now)
	}
	if decide() != "allow" || !strings.HasSuffix(r.last(), " why=no_visitors") {
		t.Error("a CDN site's visitors were challenged")
	}
	// of 60 and more a quarter is enough, of up to 20 half, of 40 three eighths
	for _, c := range []struct {
		people, files int
		want          string
	}{{60, 15, "challenge"}, {60, 14, "allow"}, {90, 23, "challenge"}, {40, 15, "challenge"}, {40, 14, "allow"},
		{20, 10, "challenge"}, {20, 9, "allow"}, {10, 5, "challenge"}, {11, 5, "allow"}, {8, 4, "allow"}} {
		crowdFiles.reset()
		for i := 0; i < c.people; i++ {
			files := 0
			if i < c.files {
				files = crowdMinFiles
			}
			crowdVisit(fmt.Sprintf("198.51.100.%d", i), crowdHst, files, r.now)
		}
		if got := decide(); got != c.want {
			t.Errorf("%d of %d: %s", c.files, c.people, got)
		}
	}
	// staff in the back office, and visitors that met a challenge, say nothing
	crowdFiles.reset()
	yes := func(string) bool { return true }
	for i := 0; i < 9; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		for _, u := range []string{"/wp-login.php", "/wp-admin/edit.php", "/wp-admin/load-styles.css", "/wp-admin/b.css", "/wp-admin/c.js", "/shop/administrator/"} {
			crowdFiles.observe(tmOrigin(ip, crowdHst, "get", u, dvUA2, 200, 0), crowdHst, true, r.now, yes)
		}
		rec := tmOrigin(ip, crowdHst, "get", "/shop/", dvUA2, 200, 0)
		rec.UpstreamName = "cfm_challenge"
		crowdFiles.observe(rec, crowdHst, true, r.now, yes)
	}
	if h := crowdFiles.hosts[crowdHst]; h != nil && len(h.people)+len(h.clients) != 0 {
		t.Errorf("%d people, %d clients from the back office and the challenge", len(h.people), len(h.clients))
	}
	if decide() != "allow" {
		t.Error("a vhost nothing is known of was challenged")
	}
	// a person stays one while it comes back, over a day
	crowdVisit("192.0.2.50", crowdHst, 0, r.now.Add(-30*time.Hour))
	crowdVisit("192.0.2.50", crowdHst, 0, r.now)
	if p := crowdFiles.hosts[crowdHst].people[crowdKeyOf("192.0.2.50")]; p.at != r.now.Unix() {
		t.Error("a person who came back was not renewed")
	}
}

// Thirty addresses of one block, or thirty browsers that load an image script
// from here, are no crowd to act on.
func TestCrowdChallenge_NeedsNetworks(t *testing.T) {
	now := time.Now()
	d := dvWarmed()
	crowdOf(d, 60, 1, now.Add(-time.Minute))
	if e := d.entries[dvKey{crowdHst, dvUA}]; e.since.IsZero() {
		t.Fatal("the reading itself changed")
	}
	if d.crowded(crowdHst, crowdUA, now) {
		t.Error("one /24 is a crowd")
	}
	d = dvWarmed()
	for i := 0; i < 60; i++ {
		d.observe(dvRec(fmt.Sprintf("2001:db8:%x::1", i), "/p", dvUA), crowdHst, true, now.Add(-time.Minute))
	}
	if d.crowded(crowdHst, crowdUA, now) {
		t.Error("one IPv6 /32 is a crowd")
	}
	for accept, want := range map[byte]bool{'s': false, 'o': false, 'n': false, 'h': true, 0: true} {
		d = dvWarmed()
		for i := 0; i < 60; i++ {
			rec := dvRec(dvIP(i<<8), "/thumb.php?src=1", dvUA)
			rec.Accept = accept
			d.observe(rec, crowdHst, true, now.Add(time.Duration(i-60)*time.Second))
		}
		if got := d.crowded(crowdHst, crowdUA, now); got != want {
			t.Errorf("accept %q: crowded %v", accept, got)
		}
	}
	for a, b := range map[string]string{"192.0.2.1": "192.0.2.0/24", "::ffff:192.0.2.1": "192.0.2.0/24", "2001:db8:1::1": "2001:db8::/32", "x": ""} {
		if got := crowdNet(a); got != b {
			t.Errorf("%s: %q", a, got)
		}
	}
}

// What is no visitor's file: an error, a bot, a client behind a proxy, a page,
// an API's JSON, the same file again.
func TestCrowdFiles_WhatCounts(t *testing.T) {
	now := time.Now()
	for name, mut := range map[string]func(*LogRec){
		"404":      func(r *LogRec) { r.Status = 404 },
		"302":      func(r *LogRec) { r.Status = 302 },
		"HEAD":     func(r *LogRec) { r.Method = "head" },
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
		s.observe(rec, crowdHst, true, now, nil)
		if h := s.hosts[crowdHst]; h != nil && len(h.clients) != 0 {
			t.Errorf("%s was counted", name)
		}
	}
	s := newCrowdFiles()
	for i := 0; i < 9; i++ {
		s.observe(tmOrigin("192.0.2.1", crowdHst, "get", "/a.avif", dvUA, 304, 0), crowdHst, true, now, nil)
	}
	s.observe(tmOrigin("192.0.2.1", crowdHst, "get", "/b.css", dvUA, 200, 0), crowdHst, false, now, nil)
	h := s.hosts[crowdHst]
	if h == nil || len(h.clients) != 1 || bits.OnesCount64(h.clients[crowdKeyOf("192.0.2.1")].mask) != 1 {
		t.Error("a 304 is a file once, a non-browser's is not")
	}
	// a clock ahead does not hold a client longer
	s.observe(tmOrigin("192.0.2.2", crowdHst, "get", "/a.css", dvUA, 200, 0), crowdHst, true, now.Add(48*time.Hour), nil)
	if at := h.clients[crowdKeyOf("192.0.2.2")].at; at > time.Now().Unix() {
		t.Error("a future time was kept")
	}
	// the ASN is asked for a page of a client not known as a person, only
	asked := 0
	ask := func(string) bool { asked++; return true }
	for i := 0; i < 3; i++ {
		s.observe(tmOrigin("192.0.2.3", crowdHst, "get", "/", dvUA, 200, 0), crowdHst, true, now, ask)
	}
	s.observe(tmOrigin("192.0.2.4", crowdHst, "get", "/a.css", dvUA, 200, 0), crowdHst, true, now, ask)
	s.observe(tmOrigin("192.0.2.5", crowdHst, "get", "/", dvUA, 302, 0), crowdHst, true, now, ask)
	if asked != 1 || len(h.people) != 1 {
		t.Errorf("asked %d, people %d", asked, len(h.people))
	}
}

// A visitor whose files are cached stays one while the pages go on.
func TestCrowdFiles_PagesKeepAVisitor(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors)
	page := func(ip string, at time.Time) {
		crowdFiles.observe(tmOrigin(ip, crowdHst, "get", "/x/", dvUA, 200, 0), crowdHst, true, at, nil)
	}
	crowdLoad("198.51.100.1", crowdHst, dvUA, crowdMinFiles, r.now.Add(-100*time.Minute))
	page("198.51.100.1", r.now.Add(-50*time.Minute))
	if _, vhA := r.decide("198.51.100.1"); vhA != "allow" {
		t.Error("challenged in the middle of a visit")
	}
	// an XHR, a POST, a back office page or a challenge keeps it, and earns nothing
	for i, mut := range []func(*LogRec){
		func(r *LogRec) { r.Method, r.URI = "post", "/wp-admin/admin-ajax.php" },
		func(r *LogRec) { r.URI = "/wp-json/x" },
		func(r *LogRec) { r.URI = "/wp-admin/edit.php" },
		func(r *LogRec) { r.Status = 404 },
	} {
		ip, other := fmt.Sprintf("198.51.100.%d", 10+i), fmt.Sprintf("198.51.100.%d", 20+i)
		crowdLoad(ip, crowdHst, dvUA, crowdMinFiles, r.now.Add(-100*time.Minute))
		for _, c := range []string{ip, other} {
			rec := tmOrigin(c, crowdHst, "get", "/x/", dvUA, 200, 0)
			mut(&rec)
			crowdFiles.observe(rec, crowdHst, true, r.now.Add(-50*time.Minute), nil)
		}
		if _, vhA := r.decide(ip); vhA != "allow" {
			t.Errorf("%d: challenged in the middle of a visit", i)
		}
		if _, vhA := r.decide(other); vhA != "challenge" {
			t.Errorf("%d: earned the exemption", i)
		}
	}
	// over an hour away it starts over, and pages alone bring nothing back
	crowdLoad("198.51.100.2", crowdHst, dvUA, crowdMinFiles, r.now.Add(-100*time.Minute))
	page("198.51.100.2", r.now.Add(-30*time.Minute))
	if _, vhA := r.decide("198.51.100.2"); vhA != "challenge" {
		t.Error("a page revived an old visitor")
	}
	crowdLoad("198.51.100.2", crowdHst, dvUA, 1, r.now)
	if _, vhA := r.decide("198.51.100.2"); vhA != "challenge" {
		t.Error("one file revived the old ones")
	}
	// files keep it too
	crowdLoad("198.51.100.3", crowdHst, dvUA, crowdMinFiles, r.now.Add(-100*time.Minute))
	crowdLoad("198.51.100.3", crowdHst, dvUA, 1, r.now.Add(-50*time.Minute))
	if _, vhA := r.decide("198.51.100.3"); vhA != "allow" {
		t.Error("a later file did not keep the visitor")
	}
}

// It ends with the episode, and every way an episode closes ends it.
func TestCrowdChallenge_Ends(t *testing.T) {
	now := time.Now()
	key := dvKey{crowdHst, dvUA}
	open := func() *distributedVhostT {
		d := dvWarmed()
		crowdOf(d, 60, 1<<8, now.Add(-time.Minute))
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
	crowdOf(d, 60, 3<<8, now.Add(-30*time.Second))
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
	n := len(*r.lines)
	allow("a solve", "203.0.113.42")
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
	one := func(i int, host string) {
		s.observe(tmOrigin(dvIP(i), host, "get", "/a.css", dvUA, 200, 0), host, true, now, nil)
	}
	// one-file passers give way: a flood of them blinds nobody
	crowdLoadIn(s, "192.0.2.1", "a.gr", dvUA, crowdMinFiles, now)
	for i := 0; i < crowdMaxClients+50; i++ {
		one(i, "a.gr")
	}
	h := s.hosts["a.gr"]
	if n := len(h.clients); n > crowdMaxClients || s.kept != n || s.spares("a.gr", "192.0.2.1", now) != "loaded_files" || s.spares("a.gr", "203.0.113.1", now) == "unknown" {
		t.Fatalf("%d clients, kept %d", n, s.kept)
	}
	for i := 0; len(h.clients) < crowdMaxClients || h.full == 0; i++ {
		c := uint64(i)*2654435761 + 1
		if _, ok := h.clients[c]; !ok && len(h.clients) < crowdMaxClients {
			s.kept++
			h.clients[c] = crowdClient{mask: 7, at: now.Unix()}
			continue
		}
		for c, v := range h.clients {
			v.mask = 7
			h.clients[c] = v
		}
		one(1<<20, "a.gr")
	}
	if len(h.clients) != crowdMaxClients || s.spares("a.gr", "203.0.113.1", now) != "unknown" {
		t.Errorf("%d clients, %q", len(h.clients), s.spares("a.gr", "203.0.113.1", now))
	}
	if s.spares("a.gr", "203.0.113.1", now.Add(2*time.Minute)) == "unknown" {
		t.Error("a refused client blinds the vhost for long")
	}
	s = newCrowdFiles()
	s.kept = crowdBudget
	one(1, "a.gr")
	if len(s.hosts["a.gr"].clients) != 0 || s.spares("a.gr", "203.0.113.1", now) != "unknown" {
		t.Error("the node's budget is not a bound")
	}
	// one-file passers give way to the node's budget too
	s = newCrowdFiles()
	one(1, "passer.gr")
	crowdLoadIn(s, "192.0.2.1", "real.gr", dvUA, crowdMinFiles, now)
	s.dropped, s.kept = 0, crowdBudget
	one(2, "real.gr")
	if len(s.hosts["passer.gr"].clients) != 0 || len(s.hosts["real.gr"].clients) != 2 || s.spares("real.gr", "203.0.113.1", now) == "unknown" {
		t.Error("passers held the node's budget")
	}
	// invented names give way to real ones
	s = newCrowdFiles()
	crowdLoadIn(s, "192.0.2.1", "real.gr", dvUA, crowdMinFiles, now)
	one(2, "real.gr")
	one(3, "small.gr")
	one(4, "small.gr")
	for i := 0; i < crowdMaxHosts+10; i++ {
		one(1, fmt.Sprintf("h%d.gr", i))
	}
	kept := 0
	for _, h := range s.hosts {
		kept += len(h.clients)
	}
	if len(s.hosts) > crowdMaxHosts || s.hosts["real.gr"] == nil || s.hosts["small.gr"] == nil || s.hosts[fmt.Sprintf("h%d.gr", crowdMaxHosts+9)] == nil || s.kept != kept {
		t.Errorf("%d vhosts, kept %d of %d", len(s.hosts), s.kept, kept)
	}
	// the latest people are the ones kept
	for i := 0; i < crowdMaxPeople+5; i++ {
		s.observe(tmOrigin(dvIP(i), "real.gr", "get", "/", dvUA, 200, 0), "real.gr", true, now.Add(time.Duration(i-1000)*time.Second), func(string) bool { return true })
	}
	h = s.hosts["real.gr"]
	if _, last := h.people[crowdKeyOf(dvIP(crowdMaxPeople+4))]; !last || len(h.people) > crowdMaxPeople || len(h.people) < crowdMaxPeople/2 {
		t.Errorf("%d people, the last kept %v", len(h.people), last)
	}
	if _, first := h.people[crowdKeyOf(dvIP(0))]; first {
		t.Error("the oldest was kept")
	}
	// the tick forgets: clients in an hour, people in a day
	old := crowdFiles
	defer func() { crowdFiles = old }()
	crowdFiles = s
	e := &Engine{}
	e.cfg.AbuseShadow = true
	e.flushCrowdFiles(now.Add(2 * time.Hour))
	if s.kept != 0 || len(s.hosts) != 1 || len(h.people) == 0 {
		t.Errorf("after 2 h: kept %d, %d vhosts, %d people", s.kept, len(s.hosts), len(h.people))
	}
	e.flushCrowdFiles(now.Add(25 * time.Hour))
	if len(s.hosts) != 0 {
		t.Errorf("after a day: %d vhosts", len(s.hosts))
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

// The ingest asks the bridge's ASN of a page's client.
func TestCrowdChallenge_Wiring(t *testing.T) {
	newCrowdRig(t, 0)
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(64501, "ISP", fmt.Sprintf("192.0.2.%d", i), asnPeople, time.Now())
		asnRep.note(64501, "ISP", fmt.Sprintf("192.0.2.%d", i), asnStrong, time.Now())
	}
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, OpenRestySock: "/nonexistent/cfm_crowd_test.sock"})
	e.nginxBridge.chalExcludeASNFn = func(ip string) uint32 {
		if ip == "198.51.100.1" {
			return 64501
		}
		return 64500
	}
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		r := dvRec(ip, "/", dvUA)
		r.TS = float64(time.Now().Unix())
		e.ingest(r, "raw")
	}
	h := crowdFiles.hosts[crowdHst]
	if h == nil || len(h.people) != 1 {
		t.Fatalf("people %v", h)
	}
	if _, ok := h.people[crowdKeyOf("198.51.100.1")]; !ok {
		t.Error("the wrong one")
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
	crowdOf(d, 60, 1<<8, now.Add(-time.Minute))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		d.crowded("other.gr", crowdUA, now)
	}
}

func crowdKeyOf(ip string) uint64 { k, _ := packClientKey(ip); return k }

// With the reading off the switch does nothing, and the flow says so.
func TestCrowdChallenge_FlowState(t *testing.T) {
	t.Cleanup(func() { ConfigureDistributedVhostShadow(true); ConfigureChallengeCrowdArm(false) })
	for _, c := range []struct {
		arm, reading bool
		want         string
	}{{true, true, "on"}, {false, true, "log"}, {true, false, "off"}} {
		ConfigureChallengeCrowdArm(c.arm)
		ConfigureDistributedVhostShadow(c.reading)
		for _, m := range flowMechanisms() {
			if m.ID == srcCrowd && m.State != c.want {
				t.Errorf("arm %v, reading %v: %q, want %q", c.arm, c.reading, m.State, c.want)
			}
		}
	}
}
