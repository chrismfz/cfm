package webdetector

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/enrich"
)

// outcomeRig is a verify server with every store and listener an outcome
// reaches replaced or watched, so a scenario's whole effect reads as one line.
type outcomeRig struct {
	t      *testing.T
	base   string
	bridge *NginxBridge
	flow   *flowStore
	groups *challengeGroupStore

	mu     sync.Mutex
	heard  []string         // hooks and streams, in the order they were called
	solves []ChallengeSolve // what the solved hook got
}

const outcomeRuleID = "r_outcome_test"

func newOutcomeRig(t *testing.T, cc string, asn uint) *outcomeRig {
	t.Helper()
	r := &outcomeRig{t: t, bridge: NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)}
	r.flow, r.groups = withFlow(t), withGroupStore(t)
	flowAsks.resetForTest()
	challengeGroupNotes.resetForTest()
	t.Cleanup(challengeGroupNotes.resetForTest)
	resetAsnRep(t)
	prevArms := vhostArms
	vhostArms = newArmLedger()
	t.Cleanup(func() { vhostArms = prevArms })
	fa := formArms
	fa.outMu.Lock()
	fa.out[outcomeRuleID] = newFormArmOut("test", time.Now(), 0, false)
	fa.outMu.Unlock()
	t.Cleanup(func() { fa.outMu.Lock(); delete(fa.out, outcomeRuleID); fa.outMu.Unlock() })
	withheldOnce.resetForTest()
	confirmAsked.resetForTest()
	ResetChallengeSolveSubscribers()
	SubscribeChallengeSolveEvents(r.listen("solve-stream"))
	SubscribeChallengeWithheldEvents(r.listen("withheld-stream"))
	t.Cleanup(func() {
		ResetChallengeSolveSubscribers()
		withheldOnce.resetForTest()
		confirmAsked.resetForTest()
	})
	withConfirm(t, "manual", "GR,CY", manualOn())
	SetUnderAttackConfirmState(manualOn(), r.listen("under-attack-rate"))
	r.base, _ = startVerifyServerWithBridge(t, r.bridge)
	SetChallengeSolvedHook(r.listen("solved-hook"))
	SetChallengeV2RejectHook(r.listen("reject-hook"))
	setSolveEnricher(t, func(string) enrich.Result {
		return enrich.Result{CountryISO: cc, ASN: asn, ASNName: "Test ISP"}
	})
	return r
}

func (r *outcomeRig) listen(name string) func(ChallengeSolve) {
	return func(s ChallengeSolve) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.heard = append(r.heard, name)
		if name == "solved-hook" {
			r.solves = append(r.solves, s)
		}
	}
}

// wafChallenged puts ip under a WAF challenge, so its solve answers one.
func (r *outcomeRig) wafChallenged(ip string) {
	r.bridge.mu.Lock()
	r.bridge.ipState[ip] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Hour), WAFRuleID: 401}
	r.bridge.mu.Unlock()
}

// askByJoin makes the would_ask ask due for a no-input solve on host.
func (r *outcomeRig) askByJoin(host string) {
	resetResourcesForTest()
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, time.Now())
	}
	ConfigureChallengeV2ConfirmAsk(true)
	r.t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); resetResourcesForTest() })
}

// booked is what every store holds now, for one client on one vhost.
func (r *outcomeRig) booked(ip, host string, asn uint) string {
	var out []string
	add := func(name string, kv ...interface{}) {
		var f []string
		for i := 0; i+1 < len(kv); i += 2 {
			if n := fmt.Sprint(kv[i+1]); n != "0" {
				f = append(f, fmt.Sprintf("%v=%s", kv[i], n))
			}
		}
		if len(f) > 0 {
			out = append(out, name+"("+strings.Join(f, " ")+")")
		}
	}
	vhostArms.mu.Lock()
	if a := vhostArms.armForLocked(normalizeHost(host)); a != nil {
		add("arm", "solved", len(a.solved), "rejects", a.rejects, "asks", a.asks, "clicks", a.clicks)
	}
	vhostArms.mu.Unlock()
	f := flowAt(r.flow, "all", "total", "")
	add("flow", "rejected", f.Rejected, "strong", f.Strong, "weak", f.Weak, "asked", f.Asked, "clicked", f.Clicked)
	asnRep.mu.Lock()
	if rec := asnRep.asns[asn]; rec != nil {
		d := rec.Days[len(rec.Days)-1]
		add("asn", "people", d.People, "strong", d.Strong, "farm", d.Farm, "early", d.Early)
	}
	asnRep.mu.Unlock()
	formArms.outMu.Lock()
	if o := formArms.out[outcomeRuleID]; o != nil {
		add("form", "input", o.solvedIn, "noinput", o.solvedNo, "rejected", o.rejected)
	}
	formArms.outMu.Unlock()
	rejects, solves := 0, 0
	r.groups.mu.Lock()
	for _, e := range r.groups.keys {
		rejects += e.Rejects
		for _, s := range e.Solvers {
			solves += s.N
		}
	}
	r.groups.mu.Unlock()
	add("group", "rejects", rejects, "solves", solves)
	n, _ := reSolves.count(host, ip, time.Now().Add(time.Second))
	add("re_solve", "n", n)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.heard) > 0 {
		out = append(out, "heard["+strings.Join(r.heard, " ")+"]")
	}
	return strings.Join(out, " ")
}

const (
	outcomeNoInput = `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`
	outcomeInput   = `{"v":1,"wd":false,"ptr":9,"tch":0,"key":0,"mv":240,"hc":8,"dm":32,"ow":1440,"oh":900}`
	// a failing score that real input rescues: fallbackFailing's profile, moved
	outcomeRescued = `{"v":1,"wd":false,"glr":"ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)","ow":1920,"oh":1080,"ptr":40,"tch":0,"key":0,"mv":900,"hc":8}`
	outcomeCertain = `{"v":1,"wd":true,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8}`
)

// Which store books which outcome, and under which condition, through the real
// verify. The strings were recorded on the code before bookOutcome
// (challenge_outcome.go) existed, when the handler called each store at each
// outcome by hand: a difference here is a behaviour change.
func TestVerify_OutcomeBooking(t *testing.T) {
	const asn = 64500
	panel := map[string]string{"X-CFM-Panel-Port": "2083", "X-Forwarded-Port": "2083"}
	click := func(tok string) map[string]string {
		return map[string]string{confirmHeader: tok, clickHeader: "1"}
	}
	cases := []struct {
		name string
		cc   string
		rule bool // the form arm's rule challenged the client
		run  func(r *outcomeRig, ip, host string)
		want string
	}{
		{"solve with input", "US", true, func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, confirmUA, outcomeInput)
		}, "arm(solved=1) flow(strong=1) asn(people=1 strong=1) form(input=1) re_solve(n=1) heard[solve-stream solved-hook]"},
		{"solve without input", "US", true, func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, confirmUA, outcomeNoInput)
		}, "arm(solved=1) flow(weak=1) form(noinput=1) re_solve(n=1) heard[solve-stream solved-hook]"},
		{"solve with no payload at all", "US", true, func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, confirmUA, "")
		}, "arm(solved=1) flow(weak=1) form(noinput=1) re_solve(n=1) heard[solve-stream solved-hook]"},
		{"reject, challenged", "US", true, func(r *outcomeRig, ip, host string) {
			r.wafChallenged(ip)
			postVerify(r.t, r.base, ip, host, linuxChromeUA, fallbackFailing)
		}, "arm(rejects=1) flow(rejected=1) asn(farm=1) form(rejected=1) group(rejects=1) heard[reject-hook]"},
		{"reject, unsolicited (withheld)", "US", false, func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, linuxChromeUA, fallbackFailing)
		}, "arm(rejects=1) flow(rejected=1) asn(farm=1) group(rejects=1) heard[reject-hook withheld-stream]"},
		{"reject, then a rescued solve of the same key", "US", true, func(r *outcomeRig, ip, host string) {
			r.wafChallenged(ip)
			postVerify(r.t, r.base, ip, host, linuxChromeUA, fallbackFailing)
			postVerify(r.t, r.base, ip, host, linuxChromeUA, outcomeRescued)
		}, "arm(solved=1 rejects=1) flow(rejected=1 strong=1) asn(people=1 strong=1 farm=1) form(input=1 rejected=1) group(rejects=1 solves=1) re_solve(n=1) heard[reject-hook solve-stream solved-hook]"},
		{"fallback ask", "GR", true, func(r *outcomeRig, ip, host string) {
			r.wafChallenged(ip)
			verifyPoster(r.t, r.base, ip, host, linuxChromeUA, time.Now().UTC())(fallbackFailing, nil)
		}, "arm(asks=1) flow(asked=1)"},
		{"fallback ask, asked again, then the click", "GR", true, func(r *outcomeRig, ip, host string) {
			r.wafChallenged(ip)
			post := verifyPoster(r.t, r.base, ip, host, linuxChromeUA, time.Now().UTC())
			tok := post(fallbackFailing, nil).Header.Get(confirmHeader)
			post(fallbackFailing, map[string]string{confirmHeader: tok})
			post(fallbackFailing, click(tok))
		}, "arm(solved=1 asks=1 clicks=1) flow(weak=1 asked=1 clicked=1) form(noinput=1) re_solve(n=1) heard[solve-stream solved-hook]"},
		{"under-attack ask", "US", true, func(r *outcomeRig, ip, host string) {
			SetUnderAttackConfirmState(manualOn(host), r.listen("under-attack-rate"))
			verifyPoster(r.t, r.base, ip, host, confirmUA, time.Now().UTC())(outcomeNoInput, nil)
		}, "arm(asks=1) flow(asked=1) heard[under-attack-rate]"},
		{"under-attack ask, then the click", "US", true, func(r *outcomeRig, ip, host string) {
			SetUnderAttackConfirmState(manualOn(host), r.listen("under-attack-rate"))
			post := verifyPoster(r.t, r.base, ip, host, confirmUA, time.Now().UTC())
			tok := post(outcomeNoInput, nil).Header.Get(confirmHeader)
			post(outcomeInput, click(tok))
		}, "arm(solved=1 asks=1 clicks=1) flow(strong=1 asked=1 clicked=1) asn(people=1 strong=1) form(input=1) re_solve(n=1) heard[under-attack-rate solve-stream solved-hook]"},
		{"would_ask ask", "US", true, func(r *outcomeRig, ip, host string) {
			r.askByJoin(host)
			verifyPoster(r.t, r.base, ip, host, confirmUA, time.Now().UTC())(outcomeNoInput, nil)
		}, "arm(asks=1) flow(asked=1) heard[under-attack-rate withheld-stream]"},
		{"would_ask ask, then the click", "US", true, func(r *outcomeRig, ip, host string) {
			r.askByJoin(host)
			post := verifyPoster(r.t, r.base, ip, host, confirmUA, time.Now().UTC())
			tok := post(outcomeNoInput, nil).Header.Get(confirmHeader)
			post(outcomeInput, click(tok))
		}, "arm(solved=1 asks=1 clicks=1) flow(strong=1 asked=1 clicked=1) asn(people=1 strong=1) form(input=1) re_solve(n=1) heard[under-attack-rate withheld-stream solve-stream solved-hook]"},
		{"group challenge only: reject", "US", false, func(r *outcomeRig, ip, host string) {
			challengeGroupNotes.put(challengeV2MarkKey(ip, host), "g1", time.Now())
			postVerify(r.t, r.base, ip, host, linuxChromeUA, fallbackFailing)
		}, "arm(rejects=1) flow(rejected=1) group(rejects=1) heard[reject-hook]"},
		{"group challenge only: solve", "US", false, func(r *outcomeRig, ip, host string) {
			challengeGroupNotes.put(challengeV2MarkKey(ip, host), "g1", time.Now())
			postVerify(r.t, r.base, ip, host, confirmUA, outcomeInput)
		}, "arm(solved=1) flow(strong=1) re_solve(n=1) heard[solve-stream solved-hook]"},
		{"panel solve", "US", true, func(r *outcomeRig, ip, host string) {
			postVerifyHdr(r.t, r.base, ip, host, confirmUA, outcomeInput, panel)
		}, "asn(people=1 strong=1) heard[solve-stream solved-hook]"},
		{"panel reject", "US", true, func(r *outcomeRig, ip, host string) {
			postVerifyHdr(r.t, r.base, ip, host, confirmUA, outcomeCertain, panel)
		}, "asn(farm=1) group(rejects=1) heard[reject-hook]"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newOutcomeRig(t, c.cc, asn)
			ip, host := fmt.Sprintf("198.51.100.%d", 130+i), fmt.Sprintf("outcome%d.example.gr", i)
			vhostArms.openArm(host, "uniqip_on", SuspiciousRow{}, time.Minute, 1, time.Now())
			if c.rule {
				noteRuleChallenge(ip, host, outcomeRuleID)
			}
			c.run(r, ip, host)
			if got := r.booked(ip, host, asn); got != c.want {
				t.Errorf("booked\n got %s\nwant %s", got, c.want)
			}
		})
	}
}

// The seg= / fleet_clean= and would_group readings are taken before the outcome
// is counted: they say what was known when the client arrived.
func TestBookOutcome_ReadsBeforeItCounts(t *testing.T) {
	r := newOutcomeRig(t, "US", 64501)
	now := time.Now()
	for i := 0; i < asnCleanMinPeople-1; i++ {
		asnRep.note(64501, "Test ISP", fmt.Sprintf("192.0.2.%d", i+1), asnStrong, now)
	}
	challengeV2.mu.RLock()
	prev := challengeV2.hostTier
	challengeV2.mu.RUnlock()
	SetChallengeV2HostTier(func(string) (bool, string) { return true, "auto:suspicious_vhost" })
	t.Cleanup(func() { SetChallengeV2HostTier(prev) })
	postVerify(t, r.base, "198.51.100.180", "seg.example.gr", confirmUA, outcomeInput)
	postVerify(t, r.base, "198.51.100.181", "seg.example.gr", confirmUA, outcomeInput)
	if len(r.solves) != 2 || r.solves[0].Seg != "out_new" || r.solves[1].Seg != "out_asn" {
		t.Fatalf("seg of the solve that makes the ASN clean, and of the next: %+v", r.solves)
	}
}

// The handler books an outcome only through bookOutcome: a store, hook, stream
// or line called from challenge_server.go would run on some outcomes and not
// on others, or read after it counted.
func TestVerifyHandler_BooksOnlyThroughBookOutcome(t *testing.T) {
	src, err := os.ReadFile("challenge_server.go")
	if err != nil {
		t.Fatal(err)
	}
	var code strings.Builder
	for _, l := range strings.Split(string(src), "\n") {
		if i := strings.Index(l, "//"); i >= 0 {
			l = l[:i]
		}
		code.WriteString(l + "\n")
	}
	body := code.String()
	direct := regexp.MustCompile(`solve\.(Confirm|Reject|Solved)Line\(|challengeSolvedHook\(|challengeV2RejectHook\(|publishChallenge\w+\(|recordConfirmAsked\(|` +
		`vhostArms\.|noteFlowVerify\(|noteChallengeGroup\w+\(|noteFormArmVerify\(|reSolves\.record\(|wouldGroupOf\(|readSeg\(|segReading\(|clientLedger\.|asnRep\.`)
	got := direct.FindAllString(body, -1)
	// logVerifyReject's one: a verify that failed before it was scored.
	if len(got) != 1 || got[0] != "asnRep." {
		t.Errorf("booked by hand in the verify handler: %v", got)
	}
	if n := strings.Count(body, "bookOutcome("); n != 5 {
		t.Errorf("%d bookOutcome calls, want 5 (three asks, the reject, the solve)", n)
	}
}
