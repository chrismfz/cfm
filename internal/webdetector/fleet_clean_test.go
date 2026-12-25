package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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
	check("a clock behind cfm-web's", 6799, now.Add(-30*time.Minute), true, true)
	check("a build time far ahead of this clock", 6799, now.Add(-fleetCleanMaxSkew-time.Minute), false, false)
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
	const host, ownASN, fleetASN, farmASN, susASN = "shop.gr", 64501, 64502, 64500, 64503
	for i := 0; i < 30; i++ {
		asnRep.note(susASN, "Suspect here", "203.0.113."+strconv.Itoa(i), asnFarm, now)
	}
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
		case strings.HasPrefix(ip, "198.51.100.4"):
			return susASN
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
	SetFleetCleanASNs([]uint{fleetASN, ownASN, susASN}, now)
	step("the node's own clean ASN is not counted, switch off", "198.51.100.10", "challenge", 0)
	step("a fleet-clean ASN, switch off", "198.51.100.20", "challenge", 1)
	ConfigureChallengeVhostSegment(true)
	step("spared by the node's own reading", "198.51.100.11", "allow", 1)
	step("a fleet-clean ASN, switch on: still challenged", "198.51.100.21", "challenge", 2)
	step("the same client once", "198.51.100.21", "challenge", 2)
	step("an ASN on no list", "198.51.100.30", "challenge", 2)
	step("on the list, but suspect on this node", "198.51.100.40", "challenge", 2)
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
	field := func(name string, at time.Time, want string) {
		t.Helper()
		if got := segFleetField(a, at); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	field("no list", now, "-")
	SetFleetCleanASNs(nil, now)
	field("the list came during the arm, nobody booked", now, "-")
	a.fleetAtOn = true
	field("a list all along, nobody", now, "0")
	field("it went stale during the arm, nobody", now.Add(2*fleetCleanMaxAge), "-")
	a.segFleet = addArmClient(nil, "192.0.2.1")
	field("a list all along", now, "1")
	field("it went stale during the arm", now.Add(2*fleetCleanMaxAge), "1+")
	a.fleetAtOn = false
	field("the list came during the arm", now, "1+")
}

// openArm notes the list, the arm_outcome row carries the count, and the log
// line and every verify line take theirs from the readers above.
func TestSegFleet_Wiring(t *testing.T) {
	withFleetClean(t)
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)
	e := newTickTestEngine(t)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e.history = hs
	now := time.Now()
	SetFleetCleanASNs([]uint{6799}, now)
	vhostArms.openArm("shop.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, now)
	vhostArms.noteSegFleet("shop.gr", "192.0.2.1")
	vhostArms.mu.Lock()
	a := vhostArms.open["shop.gr"]
	vhostArms.mu.Unlock()
	e.writeArmOutcome(a, "cooled", now)
	rows, _ := hs.QueryEvents("shop.gr", "", "challenge_vhost_arm_outcome", 10)
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	if sh, _ := rows[0].Payload["shadow"].(map[string]any); sh["seg_fleet"] != "1" {
		t.Errorf("the row's shadow: %+v", rows[0].Payload["shadow"])
	}

	src, err := os.ReadFile("vhost_arm_ledger.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "seg_fleet=%s\",") || !strings.Contains(string(src), "segSparedField(a), segFleetField(a, now))") {
		t.Error("the arm_outcome line no longer ends with seg_fleet=")
	}
	src, err = os.ReadFile("challenge_server.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "solve.readSeg(verifyAt)"); n != 5 || strings.Contains(string(src), "segReading(") {
		t.Errorf("%d verify outcomes read seg= and fleet_clean= together, want 5", n)
	}
}
