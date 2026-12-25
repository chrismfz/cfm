package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func withFleetClean(t *testing.T) {
	t.Helper()
	old := fleetClean.Load()
	fleetClean.Store(nil)
	t.Cleanup(func() { fleetClean.Store(old) })
}

func TestFleetReadsClean(t *testing.T) {
	withFleetClean(t)
	now := time.Now()
	check := func(name string, asn uint, at time.Time, clean, known bool) {
		t.Helper()
		if c, k := fleetReadsClean(asn, at); c != clean || k != known {
			t.Errorf("%s: %v %v, want %v %v", name, c, k, clean, known)
		}
	}
	check("no list", 6799, now, false, false)
	SetFleetCleanASNs([]uint{6799, 0}, now)
	check("on the list", 6799, now, true, true)
	check("not on it", 3257, now, false, true)
	check("no ASN", 0, now, false, false)
	check("a clock behind cfm-web's", 6799, now.Add(-time.Hour), true, true)
	check("too old", 6799, now.Add(fleetCleanMaxAge+time.Second), false, false)
	SetFleetCleanASNs(nil, now)
	check("an empty list is a reading", 6799, now, false, true)
}

func TestFleetCleanOnTheVerifyLines(t *testing.T) {
	resetAsnRep(t)
	withFleetClean(t)
	now := time.Now()
	read := func(mod func(*ChallengeSolve)) string {
		s := ChallengeSolve{HumanityScored: true, Scope: "web", V2Grain: v2GrainVhost, V2Via: "auto:suspicious_vhost", ASN: 6799}
		mod(&s)
		s.readSeg(now)
		return s.SegSuffix()
	}
	same := func(*ChallengeSolve) {}
	if got := read(same); got != " seg=out_new" {
		t.Errorf("no list: %q", got)
	}
	SetFleetCleanASNs([]uint{6799}, now)
	if got := read(same); got != " seg=out_new fleet_clean=1" {
		t.Errorf("on the list: %q", got)
	}
	if got := read(func(s *ChallengeSolve) { s.ASN = 3257 }); got != " seg=out_new fleet_clean=0" {
		t.Errorf("not on it: %q", got)
	}
	if got := read(func(s *ChallengeSolve) { s.V2Via = "manual" }); got != "" {
		t.Errorf("a manual arm carries neither: %q", got)
	}
}

// seg_fleet: who the fleet's list would spare on top of the node's own
// reading, under an automatic arm; the answer stays the challenge.
func TestHandleDecision_FleetCleanIsShadow(t *testing.T) {
	resetFPPolicies(t)
	resetAsnRep(t)
	withFleetClean(t)
	t.Cleanup(func() {
		ConfigureChallengeVhostSegment(false)
		vhostArms.reset()
	})
	vhostArms.reset()
	now := time.Now()
	const host, ownASN, fleetASN, farmASN = "shop.gr", 64501, 64502, 64500
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(ownASN, "ISP", "192.0.2."+strconv.Itoa(i), asnPeople, now)
		asnRep.note(ownASN, "ISP", "192.0.2."+strconv.Itoa(i), asnStrong, now)
	}
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	autoOnly := true
	b.AutoArmOnly = func(string) bool { return autoOnly }
	b.chalExcludeASNFn = func(ip string) uint32 {
		switch {
		case strings.HasPrefix(ip, "198.51.100.1"):
			return ownASN
		case strings.HasPrefix(ip, "198.51.100.2"):
			return fleetASN
		case strings.HasPrefix(ip, "198.51.100.3"):
			return farmASN
		}
		return 0
	}
	vhostArms.openArm(host, "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, now)
	reason, scope := "suspicious_vhost", ""
	decide := func(ip string) string {
		b.mu.Lock()
		b.vhState[host] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: reason}
		b.mu.Unlock()
		v := url.Values{"ip": {ip}, "host": {host}, "uri": {"/"}, "method": {"GET"}, "ua": {"Mozilla/5.0 Chrome/140.0"}, "country": {"US"}}
		if scope != "" {
			v.Set("scope", scope)
		}
		rr := httptest.NewRecorder()
		hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+v.Encode(), nil)
		hr.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, hr)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return m["vhost_action"].(string)
	}
	counted := func() int {
		vhostArms.mu.Lock()
		defer vhostArms.mu.Unlock()
		return len(vhostArms.open[host].segFleet)
	}
	step := func(name, ip, action string, n int) {
		t.Helper()
		if got := decide(ip); got != action || counted() != n {
			t.Errorf("%s: %s, %d counted; want %s, %d", name, got, counted(), action, n)
		}
	}
	step("no list", "198.51.100.20", "challenge", 0)
	SetFleetCleanASNs([]uint{fleetASN, ownASN}, now)
	step("the node's own clean ASN is not counted, switch off", "198.51.100.10", "challenge", 0)
	step("a fleet-clean ASN, switch off", "198.51.100.20", "challenge", 1)
	ConfigureChallengeVhostSegment(true)
	step("spared by the node's own reading", "198.51.100.11", "allow", 1)
	step("a fleet-clean ASN, switch on: still challenged", "198.51.100.21", "challenge", 2)
	step("the same client once", "198.51.100.21", "challenge", 2)
	step("an ASN on no list", "198.51.100.30", "challenge", 2)
	step("no ASN", "198.51.100.90", "challenge", 2)
	reason = "manual"
	step("a manual arm", "198.51.100.22", "challenge", 2)
	reason, autoOnly = "suspicious_vhost", false
	step("a relabelled arm", "198.51.100.23", "challenge", 2)
	autoOnly = true
	b.setVhostLockdowns(map[string]time.Time{host: time.Now().Add(time.Minute)})
	step("lockdown", "198.51.100.24", "challenge", 2)
	b.setVhostLockdowns(nil)
	b.mu.Lock()
	b.ipState["198.51.100.25"] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Minute)}
	b.mu.Unlock()
	step("challenged per IP anyway", "198.51.100.25", "challenge", 2)
	scope = "panel:2083"
	step("a panel port", "198.51.100.26", "challenge", 2)
}

func TestSegFleetField(t *testing.T) {
	withFleetClean(t)
	now := time.Now()
	a := &armRecord{}
	if got := segFleetField(a, now); got != "-" {
		t.Errorf("no list: %q", got)
	}
	SetFleetCleanASNs(nil, now)
	if got := segFleetField(a, now); got != "0" {
		t.Errorf("a list, nobody: %q", got)
	}
	a.segFleet = addArmClient(nil, "192.0.2.1")
	if got := segFleetField(a, now.Add(2*fleetCleanMaxAge)); got != "1" {
		t.Errorf("booked before the list went stale: %q", got)
	}
}
