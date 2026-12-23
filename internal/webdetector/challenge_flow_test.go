package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich"
)

func withFlow(t *testing.T) *flowStore {
	t.Helper()
	prev, path := challengeFlow, ChallengeFlowPath
	challengeFlow, ChallengeFlowPath = newFlowStore(), filepath.Join(t.TempDir(), "challenge_flow.json")
	t.Cleanup(func() { challengeFlow, ChallengeFlowPath = prev, path })
	return challengeFlow
}

// flowAt reads one row of the last n hours added up (zero when absent).
func flowAt(s *flowStore, m, d, v string) FlowRow {
	for _, r := range sumFlow(s.snapshot(flowHours), 1<<20) {
		if r.M == m && r.D == d && r.V == v {
			return r
		}
	}
	return FlowRow{}
}

func flowC(host, ip string) flowClient {
	return flowClient{host: host, ip: ip, cc: "SG", asn: 45102, asnName: "Alibaba"}
}

// A client counts once an hour per vhost, mechanism and outcome; a
// "family:id" counts under its family once, with total and host rows only.
func TestFlow_CountsClientsOnce(t *testing.T) {
	s := withFlow(t)
	now := time.Now()
	for i := 0; i < 3; i++ {
		s.note([]string{flowAll, "group:aa", "group:bb"}, flowMet, flowC("a.gr", "2001:db8:1:1::"+fmt.Sprint(i+1)), now) // one /64
	}
	s.note([]string{flowAll, "group:aa"}, flowMet, flowC("b.gr", "192.0.2.1"), now)
	s.note([]string{flowAll, "group:aa"}, flowRejected, flowC("a.gr", "2001:db8:1:1::9"), now)
	for _, c := range []struct {
		m, d, v       string
		met, rejected uint32
	}{
		{"all", "total", "", 2, 1}, {"all", "host", "a.gr", 1, 1}, {"all", "cc", "SG", 2, 1}, {"all", "asn", "45102", 2, 1},
		{"group", "total", "", 2, 1}, {"group:aa", "total", "", 2, 1}, {"group:bb", "host", "a.gr", 1, 0},
		{"group:aa", "cc", "SG", 0, 0}, {"group:aa", "asn", "45102", 0, 0},
	} {
		if r := flowAt(s, c.m, c.d, c.v); r.Met != c.met || r.Rejected != c.rejected {
			t.Errorf("%s/%s/%s: met=%d rejected=%d, want %d/%d", c.m, c.d, c.v, r.Met, r.Rejected, c.met, c.rejected)
		}
	}
	if n := flowAt(s, "all", "asn", "45102").N; n != "Alibaba" {
		t.Errorf("asn name = %q", n)
	}
	s.note([]string{flowAll}, flowMet, flowClient{host: "c.gr", ip: "192.0.2.9"}, now)
	if flowAt(s, "all", "cc", "-").Met != 1 || flowAt(s, "all", "asn", "-").Met != 1 {
		t.Error("a client with no country or ASN was dropped")
	}
}

// Hours: only this one and the last take a count, the next counts the client
// again, old ones leave, and an hour nothing counted is absent, not zero.
func TestFlow_Hours(t *testing.T) {
	s := withFlow(t)
	base := time.Unix(1_800_000_000/3600*3600+60, 0)
	now := base
	s.clock = func() time.Time { return now }
	c := flowC("a.gr", "192.0.2.1")
	s.note([]string{flowAll}, flowMet, c, base.Add(-3*time.Hour)) // a backlog line
	s.note([]string{flowAll}, flowMet, c, base.Add(2*time.Hour))  // a clock ahead
	if h := s.snapshot(flowHours); len(h) != 1 || len(h[0].Rows) != 0 || !h[0].Partial || !h[0].Open {
		t.Fatalf("snapshot = %+v, want the open, partial, empty first hour", h)
	}
	s.note([]string{flowAll}, flowMet, c, base)
	now = base.Add(3 * time.Hour)
	s.note([]string{flowAll}, flowMet, c, now)
	s.note([]string{flowAll}, flowMet, c, now.Add(-time.Hour))
	h := s.snapshot(flowHours)
	if len(h) != 3 || flowAt(s, "all", "total", "").Met != 3 {
		t.Fatalf("hours=%d met=%d, want 3 and 3 (the hour between is absent)", len(h), flowAt(s, "all", "total", "").Met)
	}
	if h[1].Partial || h[2].Partial || len(s.snapshot(1)) != 1 {
		t.Errorf("partial: %v %v; last hour alone: %d", h[1].Partial, h[2].Partial, len(s.snapshot(1)))
	}
	now = base.Add((flowHours + 1) * time.Hour)
	s.note([]string{flowAll}, flowMet, c, now)
	if len(s.hours) != 3 {
		t.Errorf("kept %d hours, want the 2 in the window and this one", len(s.hours))
	}
}

// Past the row cap a new value goes under (other): the totals stay right.
func TestFlow_FoldsPastTheCap(t *testing.T) {
	s := withFlow(t)
	now, n := time.Now(), flowMaxRows+500
	for i := 0; i < n; i++ {
		s.note([]string{flowAll}, flowMet, flowC(fmt.Sprintf("h%d.gr", i), "192.0.2.1"), now)
	}
	h := s.snapshot(1)[0]
	var hosts uint32
	for _, r := range h.Rows {
		if r.M == "all" && r.D == "host" {
			hosts += r.Met
		}
	}
	if len(h.Rows) > flowMaxRows+4 || h.Folded == 0 || flowAt(s, "all", "total", "").Met != uint32(n) || hosts != uint32(n) {
		t.Fatalf("rows=%d folded=%d total=%d hosts=%d, want at most %d rows and %d clients in both", len(h.Rows), h.Folded, flowAt(s, "all", "total", "").Met, hosts, flowMaxRows+4, n)
	}
}

// A restart keeps the hours, marks the ones it cut and adds what was counted
// meanwhile; nothing is saved before the file was read.
func TestFlow_SaveRestore(t *testing.T) {
	s := withFlow(t)
	base := time.Now().Truncate(time.Hour).Add(time.Minute)
	now := base.Add(-2 * time.Hour)
	s.clock = func() time.Time { return now }
	s.note([]string{flowAll, "waf:401"}, flowMet, flowC("a.gr", "192.0.2.1"), now)
	now = base
	s.note([]string{flowAll}, flowStrong, flowC("a.gr", "192.0.2.1"), now)
	if err := SaveChallengeFlow(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ChallengeFlowPath); !os.IsNotExist(err) {
		t.Fatalf("saved before the load: %v", err)
	}
	s.loaded.Store(true)
	if err := SaveChallengeFlow(); err != nil {
		t.Fatal(err)
	}
	challengeFlow = newFlowStore()
	challengeFlow.note([]string{flowAll}, flowStrong, flowC("a.gr", "192.0.2.2"), time.Now())
	if n, err := LoadChallengeFlow(); err != nil || n != 2 {
		t.Fatalf("restored %d hours, %v; want 2", n, err)
	}
	if flowAt(challengeFlow, "waf:401", "host", "a.gr").Met != 1 || flowAt(challengeFlow, "all", "total", "").Strong != 2 {
		t.Errorf("rows after the restart: %+v", sumFlow(challengeFlow.snapshot(flowHours), 99))
	}
	if h := challengeFlow.snapshot(flowHours); !h[len(h)-1].Partial {
		t.Error("the hour of the restart is not partial")
	}
	_ = os.WriteFile(ChallengeFlowPath, []byte("{"), 0o600)
	challengeFlow = newFlowStore()
	if _, err := LoadChallengeFlow(); err == nil || !challengeFlow.loaded.Load() {
		t.Error("a corrupt file must be an error, and replaced by the next save")
	}
}

// Through the real verify: a reject, a solve and an ask land under what
// covered the client and what decided; a panel port is not counted.
func TestFlow_Verify(t *testing.T) {
	s := withFlow(t)
	bridge := NewNginxBridge("", "", time.Hour, time.Minute)
	bridge.mu.Lock()
	bridge.ipState["198.51.100.71"] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Hour), WAFRuleID: 401}
	bridge.mu.Unlock()
	base, _ := startVerifyServerWithBridge(t, bridge)
	setSolveEnricher(t, func(string) enrich.Result {
		return enrich.Result{CountryISO: "SG", ASN: 45102, ASNName: "Alibaba"}
	})
	hdr := map[string]string{tlsFingerprintHeader: osLieTuple(t)}
	post := func(ip, body string) {
		verifyPoster(t, base, ip, "shop.example.gr", winChromeUA, time.Now().UTC())(body, hdr)
	}
	withOSLie(t, true)
	post("198.51.100.71", osLieFarm) // WAF-covered, refused by os_lie
	post("198.51.100.72", osLieMove) // nothing covers it; passes by its input
	ConfigureChallengeV2OSLie(false)
	post("198.51.100.73", osLieFarm) // the shadow
	for _, c := range []struct {
		m    string
		want FlowRow
	}{
		{"all", FlowRow{Rejected: 1, Strong: 2}},
		{"waf", FlowRow{Rejected: 1}}, {"waf:401", FlowRow{Rejected: 1}},
		{"unsolicited", FlowRow{Strong: 2}},
		{"os_lie", FlowRow{Rejected: 1, Strong: 1, Would: 1}},
	} {
		got := flowAt(s, c.m, "total", "")
		got.M, got.D = "", ""
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.m, got, c.want)
		}
	}
	p := ChallengeSolve{Host: "shop.example.gr", IP: "198.51.100.74", Scope: "panel:2083", SrcResolved: true}
	noteFlowVerify(&p, flowRejected, time.Now())
	if flowAt(s, "all", "total", "").Rejected != 1 {
		t.Error("a panel port's verify was counted")
	}
}

func TestFlow_AskNames(t *testing.T) {
	for want, s := range map[string]ChallengeSolve{
		"ask:fallback":     {ConfirmFallback: true, ConfirmArm: "tls"},
		"ask:policy":       {ConfirmArm: "geo"},
		"ask:group":        {ConfirmByAsk: true, AskBy: "group+ua_stack"},
		"ask:ordinary":     {ConfirmByAsk: true},
		"ask:under_attack": {},
	} {
		if got := flowAskOf(&s); got != want {
			t.Errorf("flowAskOf(%+v) = %s, want %s", s, got, want)
		}
	}
}

// The ingest: a request the edge answered with the challenge is met under the
// sources that cover the client; one with none known is tried again.
func TestFlow_MetFromTheIngest(t *testing.T) {
	s := withFlow(t)
	e, _ := newStep3Engine(t)
	resetChallengeV2Marks(t)
	line := func(up string) {
		e.ingest(LogRec{TS: float64(time.Now().Unix()), IP: "198.51.100.80", Host: "Shop.Example.gr", Method: "GET", URI: "/", Status: 302, UpstreamName: up}, "")
	}
	line("cfm_apache")
	if r := flowAt(s, "all", "total", ""); r.Met != 0 {
		t.Fatal("a request that reached the site was counted as met")
	}
	line("cfm_challenge")
	if a, g := flowAt(s, "all", "host", "shop.example.gr"), flowAt(s, "rule", "total", ""); a.Met != 1 || g.Met != 0 {
		t.Fatalf("all=%d rule=%d, want 1/0", a.Met, g.Met)
	}
	noteRuleChallenge("198.51.100.80", "shop.example.gr", "r_flow")
	t.Cleanup(func() {
		challengeRuleNotes.mu.Lock()
		delete(challengeRuleNotes.m, challengeV2MarkKey("198.51.100.80", "shop.example.gr"))
		challengeRuleNotes.mu.Unlock()
	})
	line("cfm_challenge")
	line("cfm_challenge_resume")
	if a, g := flowAt(s, "all", "total", ""), flowAt(s, "rule:r_flow", "host", "shop.example.gr"); a.Met != 1 || g.Met != 1 {
		t.Fatalf("all=%d rule:r_flow=%d, want 1/1", a.Met, g.Met)
	}
}

func TestFlow_FormArmIsNotARule(t *testing.T) {
	formArms.outMu.Lock()
	formArms.out["r_auto"] = newFormArmOut("x", time.Now(), 0, false)
	formArms.outMu.Unlock()
	t.Cleanup(func() { formArms.outMu.Lock(); delete(formArms.out, "r_auto"); formArms.outMu.Unlock() })
	if got := strings.Join(flowSources([]string{"rule:r_auto", "rule:r_mine", "vhost:manual"}, true), " "); got != "all form:r_auto rule:r_mine vhost:manual" {
		t.Errorf("sources = %s", got)
	}
}

func TestFlow_AdminOnly(t *testing.T) {
	s := withFlow(t)
	s.note([]string{flowAll, "vhost:manual"}, flowMet, flowC("a.gr", "192.0.2.1"), time.Now())
	_, mux := newStep3Engine(t)
	const path = "/api/v1/webdet/challenge_flow"
	if rr := get(mux, scopedCtx("a.gr"), path); rr.Code != http.StatusForbidden {
		t.Fatalf("scoped: expected 403, got %d", rr.Code)
	}
	var got struct {
		Mechanisms []FlowMechanism
		Hours      []FlowHour
		Rows       []FlowRow
	}
	rr := get(mux, adminCtx(), path)
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || len(got.Hours) != 1 || len(got.Hours[0].Rows) != 10 || got.Rows != nil {
		t.Fatalf("hourly: %v %+v", err, got)
	}
	known := map[string]bool{}
	for _, m := range got.Mechanisms {
		known[m.ID] = true
		if m.State != "on" && m.State != "log" && m.State != "off" || m.Label == "" || m.What == "" {
			t.Errorf("mechanism %+v", m)
		}
	}
	for _, m := range []string{flowAll, srcWAF, srcIP, srcVhost, srcRule, srcGroup, srcFP, srcGeo, srcList, flowForm, flowUnsolicited, flowAsk, flowSegment, tellNameOSLie} {
		if !known[m] {
			t.Errorf("%s is booked but not in flowMechanisms", m)
		}
	}
	got.Hours = nil
	rr = get(mux, adminCtx(), path+"?hours=99&sum=1&top=1")
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || len(got.Rows) != 10 || len(got.Hours[0].Rows) != 0 {
		t.Fatalf("summed: %v %+v", err, got)
	}
}
