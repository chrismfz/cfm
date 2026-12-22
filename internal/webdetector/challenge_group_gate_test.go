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

	"cfm/internal/tlsfp"
)

const (
	gateRelay    = "900000/60000/9000/0"
	gateDirect   = "20000/15000/3000/0"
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
		!strings.HasSuffix(got[0], " asn=64500") {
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

// Google's network, no ASN and an excluded vhost are left out, and say so.
func TestGroupChallenge_Spared(t *testing.T) {
	r := newGateRig(t, gateRelay, gateWinSYN)
	asn := uint32(asnGoogle)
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
	step("203.0.113.1", "allow", "google")
	asn = 0
	step("203.0.113.2", "allow", "no_asn")
	asn, excluded = 64500, true
	step("203.0.113.3", "allow", "vhost_excluded")
	excluded = false
	step("203.0.113.3", "challenge", "") // the same client, once it is not
	// the vhost's own challenge is not lifted for a spared client
	asn = asnGoogle
	r.b.mu.Lock()
	r.b.vhState[gateHost] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: "manual"}
	r.b.mu.Unlock()
	step("203.0.113.4", "challenge", "google")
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
