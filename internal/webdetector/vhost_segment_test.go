package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// The segment arm (CHALLENGE_VHOST_SEGMENT): under an automatic vhost arm a
// client of a known, not suspect ASN meets the vhost unarmed; a suspect ASN,
// no ASN, a manual or relabelled arm, a lockdown or the switch off keep the
// whole-vhost challenge; a per-IP challenge is never lifted; a spared client
// is counted on the arm.
func TestHandleDecision_SegmentArm(t *testing.T) {
	resetFPPolicies(t)
	flow := withFlow(t)
	oldRep := asnRep
	asnRep = newAsnRepStore()
	t.Cleanup(func() {
		asnRep = oldRep
		ConfigureChallengeVhostSegment(false)
		vhostArms.reset()
	})
	vhostArms.reset()
	now := time.Now()
	const farmASN, peopleASN = 64500, 64501
	for i := 0; i < 30; i++ {
		asnRep.note(farmASN, "Farm", "203.0.113."+strconv.Itoa(i), asnFarm, now)
	}
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(peopleASN, "ISP", "192.0.2."+strconv.Itoa(i), asnPeople, now)
		asnRep.note(peopleASN, "ISP", "192.0.2."+strconv.Itoa(i), asnStrong, now)
	}
	const thinASN = 64502
	asnRep.note(thinASN, "Thin", "192.0.2.200", asnPeople, now)
	if sus, _ := asnRep.suspect(farmASN, now); !sus {
		t.Fatal("precondition: the farm ASN reads suspect")
	}

	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	autoOnly := true
	b.AutoArmOnly = func(string) bool { return autoOnly }
	asnOf := map[string]uint32{"198.51.100.1": farmASN, "198.51.100.2": peopleASN, "198.51.100.3": 0, "198.51.100.4": 64999,
		"198.51.100.5": thinASN, "198.51.100.6": peopleASN, "198.51.100.7": peopleASN}
	b.chalExcludeASNFn = func(ip string) uint32 { return asnOf[ip] }
	const host = "shop.gr"
	vhostArms.openArm(host, "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, now)
	reason := "suspicious_vhost"
	scope := ""
	decide := func(ip string) map[string]any {
		b.mu.Lock()
		b.vhState[host] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(time.Minute), Reason: reason}
		b.mu.Unlock()
		v := url.Values{"ip": {ip}, "host": {host}, "uri": {"/"}, "method": {"GET"},
			"ua": {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0"}, "country": {"US"}}
		if scope != "" {
			v.Set("scope", scope)
		}
		rr := httptest.NewRecorder()
		hr := httptest.NewRequest(http.MethodGet, "/nginx/decision?"+v.Encode(), nil)
		hr.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, hr)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return m
	}
	want := func(name, ip, ipA, vhA string) {
		t.Helper()
		got := decide(ip)
		if got["ip_action"] != ipA || got["vhost_action"] != vhA {
			t.Fatalf("%s: ip=%v vh=%v, want ip=%s vh=%s", name, got["ip_action"], got["vhost_action"], ipA, vhA)
		}
	}
	want("switch off", "198.51.100.2", "allow", "challenge")
	ConfigureChallengeVhostSegment(true)
	want("suspect ASN", "198.51.100.1", "allow", "challenge")
	want("not suspect ASN", "198.51.100.2", "allow", "allow")
	if n := flowAt(flow, "segment", "host", host).Spared; n != 1 {
		t.Errorf("the challenge flow counts %d spared, want 1", n)
	}
	want("an ASN never seen: unknown, challenged", "198.51.100.4", "allow", "challenge")
	want("an ASN with too few people: challenged", "198.51.100.5", "allow", "challenge")
	want("no ASN: unknown, challenged", "198.51.100.3", "allow", "challenge")
	reason = "manual"
	want("a manual entry", "198.51.100.2", "allow", "challenge")
	reason = "suspicious_vhost"
	autoOnly = false
	want("a relabelled manual arm / under attack", "198.51.100.2", "allow", "challenge")
	autoOnly = true
	b.setVhostLockdowns(map[string]time.Time{host: time.Now().Add(time.Minute)})
	want("lockdown", "198.51.100.2", "allow", "challenge")
	b.setVhostLockdowns(nil)
	b.mu.Lock()
	b.ipState["198.51.100.2"] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Minute)}
	b.mu.Unlock()
	want("a per-IP challenge stays", "198.51.100.2", "challenge", "allow")
	b.mu.Lock()
	b.ipState["198.51.100.6"] = bridgeIPEntry{Action: "block", Expires: time.Now().Add(time.Minute)}
	b.mu.Unlock()
	want("a per-IP block stays", "198.51.100.6", "block", "allow")
	scope = "panel:2083"
	want("panel scope", "198.51.100.7", "allow", "challenge")
	scope = ""

	vhostArms.mu.Lock()
	n := len(vhostArms.open[host].segSpared)
	vhostArms.mu.Unlock()
	if n != 1 { // 198.51.100.2 only: .6 met a block, .7 the panel, the rest were challenged
		t.Fatalf("seg_spared = %d, want 1", n)
	}
}
