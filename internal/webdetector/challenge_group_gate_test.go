package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich"
	"cfm/internal/tlsfp"
)

const (
	gateRelay    = "900000/60000/9000/0"
	gateDirect   = "20000/15000/3000/0"
	// the older layout, as the edge sends it; CFM reads it in its own
	gateWinSYN   = "64240_2-1-3-1-1-4_1460_8/128/d" // the Linux UA's mismatch
	gateLinuxSYN = "64240_2-4-8-1-3_1460_7/64/d"
	gateHost     = "shop.example.gr"
)

type gateRig struct {
	b     *NginxBridge
	ua    string
	id    string
	lines *[]string
}

// newGateRig seeds one live group on gateHost, its rejects carrying groupRTT
// and groupSYN, and returns a bridge with the switch on.
func newGateRig(t *testing.T, groupRTT, groupSYN string) gateRig {
	t.Helper()
	resetFPPolicies(t)
	st := withGroupStore(t)
	now := time.Now().UTC()
	p, _ := tlsfp.Parse(shadowFPRaw)
	var s ChallengeSolve
	for i := 0; i < 25; i++ {
		s = farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.TLSFP, s.TLSRTT, s.TCPFP = p.ID, groupRTT, groupSYN
		st.noteReject(groupObsOf(s, nil, now))
	}
	g := st.List(now, 0)
	if len(g) != 1 {
		t.Fatal("no group seeded")
	}
	lines := &[]string{}
	preLogLine = func(l string) { *lines = append(*lines, l) }
	oldLog := groupArmLog
	groupArmLog = newPreLogLimiter("group_challenge")
	challengeGroupNotes.resetForTest()
	ConfigureChallengeGroupArm(true)
	t.Cleanup(func() {
		groupArmLog = oldLog
		challengeGroupNotes.resetForTest()
		ConfigureChallengeGroupArm(false)
	})
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.chalExcludeASNFn = func(string) uint32 { return 64500 }
	return gateRig{b: b, ua: s.UA, id: g[0].ID, lines: lines}
}

func (r gateRig) decide(ip, rtt, tcp string, set ...string) (ipA, vhA string) {
	v := url.Values{"ip": {ip}, "host": {gateHost}, "uri": {"/3338-zeno"}, "qs": {"q=x"}, "method": {"GET"},
		"ua": {r.ua}, "country": {"US"}, "fp": {shadowFPRaw}, "rtt": {rtt}, "tcp": {tcp}}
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

func (r gateRig) with(field string) []string {
	var out []string
	for _, l := range *r.lines {
		if strings.Contains(l, " "+field+"=") {
			out = append(out, l)
		}
	}
	return out
}

// Only both tells on a matched group challenge, on an unarmed vhost; one
// tell, an unknown one, another path, the panel scope and the switch off
// change nothing.
func TestGroupChallenge_BothTellsOnly(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	n := 0
	for _, c := range []struct {
		name, rtt, tcp, want string
		set                  []string
	}{
		{"both", gateRelay, gateWinSYN, "challenge", nil},
		{"relay only", gateRelay, gateLinuxSYN, "allow", nil},
		{"mismatch only", gateDirect, gateWinSYN, "allow", nil},
		{"mismatch, relay unknown", "", gateWinSYN, "allow", nil},
		{"relay, SYN unknown", gateRelay, "", "allow", nil},
		{"neither", gateDirect, gateLinuxSYN, "allow", nil},
		{"another path", gateRelay, gateWinSYN, "allow", []string{"uri", "/elsewhere"}},
		{"another vhost", gateRelay, gateWinSYN, "allow", []string{"host", "other.gr"}},
		{"no fingerprint", gateRelay, gateWinSYN, "allow", []string{"fp", ""}},
		{"panel scope", gateRelay, gateWinSYN, "allow", []string{"scope", "panel:2083"}},
		{"explicit web scope", gateRelay, gateWinSYN, "challenge", []string{"scope", "web"}},
	} {
		n++
		ipA, vhA := r.decide(fmt.Sprintf("203.0.113.%d", n), c.rtt, c.tcp, c.set...)
		if ipA != "allow" || vhA != c.want {
			t.Errorf("%s: ip=%s vh=%s, want vh=%s", c.name, ipA, vhA, c.want)
		}
	}
	got := r.with("group_challenge")
	if len(got) != 2 || !strings.Contains(got[0], "group_challenge="+r.id+" ip=203.0.113.1 host="+gateHost+" path=") ||
		!strings.HasSuffix(got[0], " cc=US asn=64500") {
		t.Errorf("lines %q", got)
	}
	ConfigureChallengeGroupArm(false)
	if _, vhA := r.decide("203.0.113.90", gateRelay, gateWinSYN); vhA != "allow" {
		t.Error("challenged with the switch off")
	}
	ConfigureChallengeGroupArm(true)
	ConfigureChallengeGroupShadow(false)
	t.Cleanup(func() { ConfigureChallengeGroupShadow(true) })
	if _, vhA := r.decide("203.0.113.91", gateRelay, gateWinSYN); vhA != "allow" {
		t.Error("challenged with the groups' shadow off")
	}
}

// The group must carry a tell itself; one is enough (the read's rule).
func TestGroupChallenge_TheGroupNeedsATell(t *testing.T) {
	r := newGateRig(t, gateDirect, gateLinuxSYN)
	if _, vhA := r.decide("203.0.113.1", gateRelay, gateWinSYN); vhA != "allow" {
		t.Error("challenged on a group with no stack tell")
	}
	r = newGateRig(t, gateRelay, gateLinuxSYN)
	if _, vhA := r.decide("203.0.113.1", gateRelay, gateWinSYN); vhA != "challenge" {
		t.Error("a group with one tell did not challenge a client with both")
	}
}

// A relay network, no ASN and an excluded vhost are left out, and say so.
func TestGroupChallenge_Spared(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	asn := uint32(15169)
	r.b.chalExcludeASNFn = func(string) uint32 { return asn }
	excluded := false
	r.b.HostChallengeExcluded = func(h string) bool { return excluded && h == gateHost }
	step := func(ip, want, why string) {
		t.Helper()
		*r.lines = nil
		if _, vhA := r.decide(ip, gateRelay, gateWinSYN); vhA != want {
			t.Errorf("%s: vh=%s, want %s", why, vhA, want)
		}
		got := r.with("group_spared")
		if why == "" {
			if len(got) != 0 {
				t.Errorf("spared: %q", got)
			}
			return
		}
		if len(got) != 1 || !strings.HasSuffix(got[0], " why="+why) || len(r.with("group_challenge")) != 0 {
			t.Errorf("%s: %q", why, *r.lines)
		}
		if _, ok := challengeGroupNotes.get(challengeV2MarkKey(ip, gateHost), time.Now()); ok {
			t.Errorf("%s: a spared client is noted as challenged", why)
		}
	}
	step("203.0.113.1", "allow", "relay_net")
	for i, n := range []uint32{13335, 36183, 54113} {
		asn = n
		step(fmt.Sprintf("203.0.113.%d", 11+i), "allow", "relay_net")
	}
	asn = 396982 // Google's cloud is anyone's
	step("203.0.113.15", "challenge", "")
	asn = 0
	step("203.0.113.2", "allow", "no_asn")
	asn, excluded = 64500, true
	step("203.0.113.3", "allow", "vhost_excluded")
	excluded = false
	step("203.0.113.3", "challenge", "") // the same client, once it is not
	// the vhost's own challenge is not lifted for a spared client
	asn = 15169
	r.b.mu.Lock()
	r.b.vhState[gateHost] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: "manual"}
	r.b.mu.Unlock()
	step("203.0.113.4", "challenge", "relay_net")
	// a solved or a blocked client writes no spared line
	r.b.cfg.OkIPTTL = time.Minute
	r.b.mu.Lock()
	r.b.okState[okStateKey{IP: "203.0.113.5", Host: gateHost, Scope: "web"}] = time.Now().Add(time.Minute)
	r.b.ipState["203.0.113.6"] = bridgeIPEntry{Action: "block", Expires: time.Now().Add(time.Minute)}
	r.b.mu.Unlock()
	*r.lines = nil
	r.decide("203.0.113.5", gateRelay, gateWinSYN)
	r.decide("203.0.113.6", gateRelay, gateWinSYN)
	if got := r.with("group_spared"); len(got) != 0 {
		t.Errorf("solved / blocked: %q", got)
	}
}

// What lifts a vhost challenge lifts it; a lifted request writes no line and
// no note; a per-IP block stays one.
func TestGroupChallenge_LiftedLikeAVhostChallenge(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	r.b.cfg.OkIPTTL = time.Minute
	quiet := func(name, ip, wantIP string, set ...string) {
		t.Helper()
		*r.lines = nil
		ipA, vhA := r.decide(ip, gateRelay, gateWinSYN, set...)
		if ipA != wantIP || (wantIP != "block" && vhA != "allow") {
			t.Errorf("%s: ip=%s vh=%s", name, ipA, vhA)
		}
		if got := r.with("group_challenge"); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
		if _, ok := challengeGroupNotes.get(challengeV2MarkKey(ip, gateHost), time.Now()); ok {
			t.Errorf("%s: noted", name)
		}
	}
	r.b.mu.Lock()
	r.b.okState[okStateKey{IP: "203.0.113.1", Host: gateHost, Scope: "web"}] = time.Now().Add(time.Minute)
	r.b.ipState["203.0.113.2"] = bridgeIPEntry{Action: "block", Expires: time.Now().Add(time.Minute)}
	r.b.mu.Unlock()
	quiet("solved", "203.0.113.1", "allow")
	quiet("per-IP block", "203.0.113.2", "block")

	r.b.ChallengeAccessExempt = func(in ChallengeAccessInput, _ func() uint32) bool { return in.IP == "203.0.113.3" }
	quiet("access entry", "203.0.113.3", "allow")
	r.b.ChalExcludeHot = func(ip, _, _ string, _, _ func() string, _ string) (string, string, bool) {
		return "skip", "r", ip == "203.0.113.4"
	}
	quiet("exclude file", "203.0.113.4", "allow")
	r.b.hostBypassFunc = func(string) bool { return true }
	quiet("host bypass", "203.0.113.5", "allow")
	r.b.hostBypassFunc = nil
	if _, vhA := r.decide("203.0.113.6", gateRelay, gateWinSYN); vhA != "challenge" {
		t.Error("control: not challenged")
	}
}

// The segment arm spares a clean ASN, never a client the group challenge
// covers.
func TestGroupChallenge_SegmentArmNeverSpares(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	oldRep := asnRep
	asnRep = newAsnRepStore()
	t.Cleanup(func() { asnRep = oldRep; ConfigureChallengeVhostSegment(false) })
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(64500, "ISP", fmt.Sprintf("192.0.2.%d", i), asnPeople, time.Now())
		asnRep.note(64500, "ISP", fmt.Sprintf("192.0.2.%d", i), asnStrong, time.Now())
	}
	ConfigureChallengeVhostSegment(true)
	r.b.AutoArmOnly = func(string) bool { return true }
	r.b.mu.Lock()
	r.b.vhState[gateHost] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: "suspicious_vhost"}
	r.b.mu.Unlock()
	if _, vhA := r.decide("203.0.113.1", gateRelay, gateWinSYN); vhA != "challenge" {
		t.Error("the segment arm spared a group client")
	}
	if _, vhA := r.decide("203.0.113.2", gateDirect, gateLinuxSYN); vhA != "allow" {
		t.Error("control: a clean ASN's other client was not spared")
	}
}

// The solve names the group in src=, so it is not read as unsolicited, for
// this (ip, host) only; the line is written once per client and vhost in ten
// minutes while every request is challenged.
func TestGroupChallenge_SrcAndThrottle(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	for i := 0; i < 3; i++ {
		if _, vhA := r.decide("203.0.113.1", gateRelay, gateWinSYN); vhA != "challenge" {
			t.Fatal("not challenged")
		}
	}
	if got := r.with("group_challenge"); len(got) != 1 {
		t.Errorf("%d lines, want 1", len(got))
	}
	if src := r.b.challengeSources("", "203.0.113.1", gateHost, "US", 64500); !slices.Equal(src, []string{"group:" + r.id}) {
		t.Errorf("src %q", src)
	}
	if src := r.b.challengeSources("", "203.0.113.1", "other.gr", "US", 64500); len(src) != 0 {
		t.Errorf("another vhost: src %q", src)
	}
	if src := r.b.challengeSources("", "203.0.113.2", gateHost, "US", 64500); len(src) != 0 {
		t.Errorf("another client: src %q", src)
	}
}

// Pages only: a POST, an XHR endpoint, a static file and a crawler file of a
// path-rotating group are left alone.
func TestGroupArmPage(t *testing.T) {
	for _, c := range []struct {
		method, uri, qs string
		want            bool
	}{
		{"GET", "/shop/", "", true},
		{"GET", "/shop/", "filter=1", true},
		{"HEAD", "/", "", true},
		{"GET", "/index.php", "route=product", true},
		{"POST", "/shop/", "", false},
		{"PUT", "/shop/", "", false},
		{"", "/shop/", "", false},
		{"GET", "/", "wc-ajax=get_refreshed_fragments", false},
		{"GET", "/wp-admin/admin-ajax.php", "action=x", false},
		{"GET", "/wp-json/wp/v2/posts", "", false},
		{"GET", "/style.css", "ver=1", false},
		{"GET", "/robots.txt", "", false},
		{"GET", "/wp-json", "", false},
		{"GET", "/index.php", "route=common/cart/info", false},
		{"GET", "/index.php", "option=com_ajax&format=json", false},
		{"GET", "/module/cart/ajax", "", false},
		{"GET", "/graphql", "query=x", false},
		{"GET", "/api/v1/items", "", false},
		{"GET", "/feed/", "", false},
		{"GET", "/img/A.JPG", "", false},
		{"GET", "/img/a.avif", "", false},
		{"GET", "/apiary/feedback", "", true},
		{"GET", "/sitemap.xml", "", false},
	} {
		if got := groupArmPage(c.method, c.uri, c.qs); got != c.want {
			t.Errorf("%s %s?%s = %v", c.method, c.uri, c.qs, got)
		}
	}
	r := newGateRig(t, gateRelay, gateWinSYN)
	if _, vhA := r.decide("203.0.113.1", gateRelay, gateWinSYN, "method", "POST"); vhA != "allow" || len(r.with("group_challenge")) != 0 {
		t.Error("a POST on the group's path was challenged")
	}
}

// The other lifts of a vhost challenge: a verified crawler, whose lift a
// lockdown withdraws.
func TestGroupChallenge_GoodBotAndLockdown(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	const bot = "203.0.113.1"
	r.b.enr = stubPageEnricher{bot: enrich.Result{ASN: 64500, PTR: "crawl-1.googlebot.com"}}
	r.b.goodBotExempt = true
	r.b.goodBot.mu.Lock()
	r.b.goodBot.cache[bot] = goodBotIPVerdict{name: "google", until: time.Now().Add(time.Hour)}
	r.b.goodBot.mu.Unlock()
	if _, vhA := r.decide(bot, gateRelay, gateWinSYN); vhA != "allow" {
		t.Error("a verified crawler was challenged")
	}
	r.b.setVhostLockdowns(map[string]time.Time{gateHost: time.Now().Add(time.Minute)})
	if _, vhA := r.decide(bot, gateRelay, gateWinSYN); vhA != "challenge" {
		t.Error("a lockdown kept the crawler's lift")
	}
}

// The engine wires the Challenge excludes.
func TestGroupChallenge_EngineWiresTheExcludes(t *testing.T) {
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute})
	if e.nginxBridge == nil || e.nginxBridge.HostChallengeExcluded == nil {
		t.Fatal("HostChallengeExcluded is not wired")
	}
	if e.nginxBridge.HostChallengeExcluded("shop.gr") {
		t.Fatal("excluded before it was")
	}
	if !e.challengeExcludes.Add("host", "shop.gr", map[string]struct{}{"shop.gr": {}}) {
		t.Fatal("exclude not added")
	}
	if !e.nginxBridge.HostChallengeExcluded("shop.gr") {
		t.Error("the hook does not read the Challenge excludes")
	}
}

// End to end: a failing solve of a client only the group challenge covered is
// a reject under the all grain (backoff, the button), never the unsolicited
// withhold, and its note lives as long as a rung mark; neither it nor a clean one is booked
// in the ASN reputation. With another source it is.
func TestGroupChallenge_Verify(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	oldRep := asnRep
	t.Cleanup(func() { asnRep = oldRep })
	asnRep = newAsnRepStore()
	base, capt := startVerifyServerWithBridge(t, r.b)
	r.decide("203.0.113.50", gateRelay, gateWinSYN)
	r.decide("203.0.113.51", gateRelay, gateWinSYN)
	exp := challengeGroupNotes.m[challengeV2MarkKey("203.0.113.50", gateHost)]
	if left := time.Until(exp); left < challengeV2MarkTTL-time.Minute {
		t.Errorf("the note lives %v", left)
	}
	resp := postVerify(t, base, "203.0.113.50", gateHost, unsolUA, unsolFailing)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-CFM-V2") != "reject" {
		t.Errorf("status %d v2 %q, want a reject", resp.StatusCode, resp.Header.Get("X-CFM-V2"))
	}
	if resp = postVerify(t, base, "203.0.113.51", gateHost, unsolUA, unsolClean); !hasClearanceCookie(resp) {
		t.Errorf("status %d: a clean solve got no cookie", resp.StatusCode)
	}
	if _, rejects := capt.counts(); rejects != 1 || capt.rejects[0].V2Grain != v2GrainAll || capt.rejects[0].SrcValue() != "group:"+r.id {
		t.Fatalf("rejects %+v", capt.rejects)
	}
	if n := len(asnRep.asns); n != 0 {
		t.Errorf("%d ASNs booked from the group challenge alone", n)
	}
	r.b.ChallengeVhostWithReason(gateHost, time.Hour, "manual")
	postVerify(t, base, "203.0.113.50", gateHost, unsolUA, unsolFailing)
	if n := len(asnRep.asns); n != 1 {
		t.Errorf("%d ASNs booked with the vhost armed too, want 1", n)
	}
}

// The line's cap, its throttle per vhost, and the first of several groups.
func TestGroupArmLines(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	now := time.Now().Truncate(time.Minute)
	for i := 0; i < groupPreLogPerMin+7; i++ {
		logGroupArm("group_challenge", []string{"a"}, fmt.Sprintf("10.0.%d.%d", i/250, i%250), gateHost, "/", "", "", 1, "", now)
	}
	if got := len(r.with("group_challenge")); got != groupPreLogPerMin {
		t.Errorf("%d lines in a minute, want %d", got, groupPreLogPerMin)
	}
	now = now.Add(time.Minute)
	logGroupArm("group_challenge", []string{"a"}, "10.9.0.1", "a.gr", "/", "", "", 1, "", now)
	logGroupArm("group_challenge", []string{"a"}, "10.9.0.1", "b.gr", "/", "", "", 1, "", now)
	logGroupArm("group_challenge", []string{"a"}, "10.9.0.1", "a.gr", "/", "", "", 1, "", now)
	if got := len(r.with("group_challenge")) - groupPreLogPerMin; got != 2 {
		t.Errorf("%d lines for one client on two vhosts, want 2", got)
	}
	if got := r.with("group_challenge_suppressed"); len(got) != 1 || !strings.Contains(got[0], "_suppressed=7 ") {
		t.Errorf("suppressed %q", got)
	}
	if challengeGroupNotes.maxKeys < 50000 {
		t.Errorf("note cap %d: a flood would turn its rejects into unsolicited withholds", challengeGroupNotes.maxKeys)
	}
	if (ChallengeSolve{Scope: "panel:2083", Src: []string{"group:a"}}).onlyGroupSrc() {
		t.Error("a panel solve read as the group challenge's")
	}
	if got := sortedIDs([]string{"b", "a"}); got[0] != "a" {
		t.Errorf("ids %q", got)
	}
}
