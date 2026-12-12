package webdetector

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/enrich"
	"cfm/internal/firewall"
)

func TestAskCtxQualifies(t *testing.T) {
	for ctx, want := range map[string]bool{
		"": false, "dc": false, "orph": false, "orph+dc": false,
		"auto": true, "farm": true, "join": true, "auto+dc": true, "farm+orph": true, "join+orph+dc": true,
	} {
		if got := askCtxQualifies(ctx); got != want {
			t.Errorf("%q: %v, want %v", ctx, got, want)
		}
	}
}

func TestConfirmAskRequired(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false) })
	base := ChallengeSolve{Scope: "web", WouldAsk: "hw", AskCtx: "farm"}
	if !confirmAskRequired(base) {
		t.Fatal("armed, a member and a farm vhost: not asked")
	}
	for name, s := range map[string]ChallengeSolve{
		"no member":       {Scope: "web", AskCtx: "farm"},
		"orph only":       {Scope: "web", WouldAsk: "hw", AskCtx: "orph+dc"},
		"no context":      {Scope: "web", WouldAsk: "hw+hs_add"},
		"panel":           {Scope: "panel:2083", WouldAsk: "hw", AskCtx: "auto"},
		"already clicked": {Scope: "web", WouldAsk: "hw", AskCtx: "auto", V2Confirm: confirmClicked},
		"key-only":        {Scope: "web", WouldAsk: "hw", AskCtx: "auto", WouldAskKeyOnly: true},
	} {
		if confirmAskRequired(s) {
			t.Errorf("%s: asked", name)
		}
	}
	ConfigureChallengeV2ConfirmAsk(false)
	if confirmAskRequired(base) {
		t.Fatal("off: asked")
	}
}

// C2 and C7 (2026-12-04): a key-only solve is asked, and re_solve asks as a
// member, each only with its own switch on.
func TestConfirmAskRequired_KeyAndReSolve(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskRules(false, false, false) })
	key := ChallengeSolve{Scope: "web", WouldAsk: "hw", AskCtx: "auto", WouldAskKeyOnly: true}
	rs := ChallengeSolve{Scope: "web", WouldAsk: "re_solve", AskCtx: "farm"}
	rsAnd := ChallengeSolve{Scope: "web", WouldAsk: "re_solve+hs_mid", AskCtx: "farm"}

	ConfigureChallengeV2AskRules(false, false, false)
	if confirmAskRequired(key) || confirmAskRequired(rs) {
		t.Fatal("switches off: asked")
	}
	if !confirmAskRequired(rsAnd) {
		t.Fatal("another member asks whatever re_solve's switch says")
	}
	ConfigureChallengeV2AskRules(true, false, false)
	if !confirmAskRequired(key) || confirmAskRequired(rs) {
		t.Fatal("ASK_KEY on: the key-only solve must be asked, re_solve alone not")
	}
	ConfigureChallengeV2AskRules(false, true, false)
	if confirmAskRequired(key) || !confirmAskRequired(rs) {
		t.Fatal("ASK_RESOLVE on: re_solve alone must ask, the key-only solve not")
	}
	// The vhost must still be suspect.
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAsk: "re_solve", AskCtx: "orph+dc"}) {
		t.Fatal("re_solve asked on a vhost that is not suspect")
	}
	ConfigureChallengeV2ConfirmAsk(false)
	if confirmAskRequired(rs) || confirmAskRequired(key) {
		t.Fatal("CONFIRM_ASK off: asked")
	}
}

func TestWouldAskReSolveMember(t *testing.T) {
	for name, c := range map[string]struct {
		s    ChallengeSolve
		want bool
	}{
		"v4 one":            {ChallengeSolve{ReSolve: 1}, false},
		"v4 two":            {ChallengeSolve{ReSolve: 2}, true},
		"v4 many":           {ChallengeSolve{ReSolve: 7}, true},
		"v6 two, same addr": {ChallengeSolve{ReSolve: 2, ReSolveSame: 2, ReSolveV6: true}, true},
		"v6 /64 rotation":   {ChallengeSolve{ReSolve: 5, ReSolveSame: 1, ReSolveV6: true}, false},
	} {
		if got := wouldAskReSolve(&c.s); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	found := false
	for _, m := range wouldAskMembers {
		found = found || m.name == wouldAskReSolveMember
	}
	if !found {
		t.Fatal("re_solve is not a would_ask member")
	}
}

// C6 (CHALLENGE_V2_ASK_CLK_SKIP): on a vhost whose asks are clicked, the
// solve the rule would ask clears instead, with ask_skip=clk on its line;
// with the switch off it is asked.
func TestVerify_AskClkSkipClears(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A."}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	askClicks.reset()
	reSolves.reset()
	t.Cleanup(func() { askClicks.reset(); reSolves.reset() })
	const host = "clk.example.gr"
	now := time.Now()
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, now)
	}
	// 30 settled asks, 12 clicked (40 %).
	t0 := now.Add(-(confirmTokenTTL + time.Minute))
	for i := 0; i < 30; i++ {
		ip := strconv.Itoa(11+i) + ".51.100.7"
		askClicks.noteAsk(host, ip, t0)
		if i < 12 {
			askClicks.noteClick(host, ip, t0.Add(time.Second))
		}
	}
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskRules(false, false, true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskRules(false, false, false) })
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`

	post := verifyPoster(t, base, "203.0.113.130", host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("skip on: status %d, want 303", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 1 {
		t.Fatalf("skip on: %d solves published, want 1", solved)
	}
	if capt.solved[0].WouldAsk == "" ||
		capt.solved[0].AskSkip != "clk ask_clk=40/30 would_skip_clk=1" ||
		!strings.HasSuffix(capt.solved[0].CorpusSuffix(), " ask_skip=clk ask_clk=40/30 would_skip_clk=1") {
		t.Fatalf("skipped solve: would_ask %q ask_skip %q", capt.solved[0].WouldAsk, capt.solved[0].AskSkip)
	}
	// A skipped solve is no ask: the ledger did not grow.
	if _, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); n != 30 {
		t.Fatalf("ledger after a skip: %d asks", n)
	}

	ConfigureChallengeV2AskRules(false, false, false)
	var (
		wmu      sync.Mutex
		withheld []ChallengeSolve
	)
	SubscribeChallengeWithheldEvents(func(s ChallengeSolve) { wmu.Lock(); withheld = append(withheld, s); wmu.Unlock() })
	withheldOnce.resetForTest()
	confirmAsked.resetForTest()
	t.Cleanup(func() {
		ResetChallengeSolveSubscribers()
		withheldOnce.resetForTest()
		confirmAsked.resetForTest()
	})
	post = verifyPoster(t, base, "203.0.113.131", host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) == "" {
		t.Fatalf("skip off: status %d, want 403 + a token", resp.StatusCode)
	}
	// The ask's confirm line carries the share (and the would-skip flag).
	wmu.Lock()
	defer wmu.Unlock()
	if len(withheld) != 1 {
		t.Fatalf("asked solve: %d withheld, want 1", len(withheld))
	}
	if withheld[0].AskClk != " ask_clk=40/30 would_skip_clk=1" ||
		!strings.Contains(withheld[0].ConfirmLine(), " confirm=would_ask ask_by=ordinary ask_clk=40/30 would_skip_clk=1") {
		t.Fatalf("asked solve: ask_clk %q", withheld[0].AskClk)
	}
}

// A verified good bot is never asked by the would_ask rule.
func TestVerify_ConfirmAskSkipsAVerifiedGoodBot(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{CountryISO: "US", ASN: 15169, ASNName: "Google LLC", PTR: "crawl-66-249-66-1.googlebot.com"}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	const ip, host = "66.249.66.1", "botask.example.gr"
	now := time.Now()
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, now)
	}
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false) })
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`
	// Unverified: asked.
	if resp := verifyPoster(t, base, "203.0.113.150", host, confirmUA, time.Now().UTC())(body, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("not a bot: status %d, want 403 (asked)", resp.StatusCode)
	}
	SetChallengeV2GoodBot(func(_ context.Context, gip, _ string) (string, string) {
		if gip == ip {
			return "googlebot", ""
		}
		return "", ""
	})
	t.Cleanup(func() { SetChallengeV2GoodBot(nil) })
	if resp := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())(body, nil); resp.StatusCode != http.StatusSeeOther || resp.Header.Get(confirmHeader) != "" {
		t.Fatalf("verified good bot: status %d, want 303 with no confirm", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 1 || capt.solved[0].WouldAsk == "" {
		t.Fatalf("good bot: %d solves", solved)
	}
}

func TestConfirmLine_ByAsk(t *testing.T) {
	s := ChallengeSolve{IP: "203.0.113.5", Host: "h.gr", URI: "/", Scope: "web", ConfirmByAsk: true,
		HumanityScored: true, WouldConfirm: "hw", WouldAsk: "hw+res_join", AskCtx: "join+orph", Ref: "AbCd1234"}
	l := s.ConfirmLine()
	if !strings.Contains(l, " scope=web confirm=would_ask") || !strings.HasSuffix(l, s.CorpusSuffix()+" ref=AbCd1234") ||
		!strings.Contains(l, " would_confirm=hw would_ask=hw+res_join ask_ctx=join+orph") {
		t.Fatalf("line %q", l)
	}
}

// res_join fires on a join completed at the verify; join qualifies a vhost
// from refJoinCtxMin distinct solving clients with a join in 10 minutes.
func TestWouldAskResJoinAndJoinCtx(t *testing.T) {
	resetResourcesForTest()
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	t.Cleanup(func() { resetResourcesForTest(); ResetSolverFarmMarks(); ResetDCFracShadowMarks() })
	zero := 0
	noIn := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	s := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "joined.gr", refJoined: true}
	s.observeWouldAsk(noIn, true)
	if s.WouldAsk != "res_join" || s.AskCtx != "" {
		t.Fatalf("member: %q ctx %q", s.WouldAsk, s.AskCtx)
	}
	now := time.Now()
	for _, c := range []string{"a", "b"} {
		refJoinHosts.note("joined.gr", c, now)
	}
	s.observeWouldAsk(noIn, true)
	if s.AskCtx != "" {
		t.Fatalf("two clients qualified: %q", s.AskCtx)
	}
	refJoinHosts.note("joined.gr", "c", now)
	s.observeWouldAsk(noIn, true)
	if s.AskCtx != "join" {
		t.Fatalf("three clients: %q", s.AskCtx)
	}
}

// A join written from serveResource counts its solving client for the
// vhost's join context; noteSolve says whether it joined at the verify.
func TestRefJoinFeedsJoinCtx(t *testing.T) {
	lines := refJoinTest(t, nil)
	now := time.Now()
	s := refJoinSolveFor("203.0.113.5", "c1", 0)
	refJoins.noteFetch(s.pageSig, resCSS, "198.51.100.7", now)
	if !refJoins.noteSolve(&s, inSig(false), true, now) || len(*lines) != 1 {
		t.Fatalf("a join before the verify: %v", *lines)
	}
	// A re-verify of the same page (a retry after the ask) stays joined
	// for its own client, with no second line.
	if !refJoins.noteSolve(&s, inSig(false), true, now) || len(*lines) != 1 {
		t.Fatalf("retry: lines %v", *lines)
	}
	other := s
	other.IP = "203.0.113.99"
	if refJoins.noteSolve(&other, inSig(false), true, now) {
		t.Fatal("another client on the same signature: joined")
	}
	// The same /24 again never counts twice; another /24 does.
	w := refJoinSolveFor("203.0.113.9", "c3", 0)
	refJoins.noteFetch(w.pageSig, resCSS, "198.51.100.9", now)
	refJoins.noteSolve(&w, inSig(false), true, now)
	if n := refJoinHosts.count("mail.example.gr", now); n != 1 {
		t.Fatalf("one /24: %d", n)
	}
	// A rejected or input-bearing solve's join does not count.
	rj := refJoinSolveFor("192.0.2.5", "c4", 0)
	refJoins.noteFetch(rj.pageSig, resCSS, "198.51.100.10", now)
	refJoins.noteSolve(&rj, inSig(false), false, now)
	in := refJoinSolveFor("100.64.3.5", "c5", 0)
	refJoins.noteFetch(in.pageSig, resCSS, "198.51.100.11", now)
	refJoins.noteSolve(&in, inSig(true), true, now)
	if n := refJoinHosts.count("mail.example.gr", now); n != 1 {
		t.Fatalf("reject / input counted: %d", n)
	}
	u := refJoinSolveFor("198.18.7.6", "c2", 0)
	if refJoins.noteSolve(&u, inSig(false), true, now) {
		t.Fatal("no fetch yet: joined")
	}
	refJoins.noteFetch(u.pageSig, resCSS, "198.51.100.8", now)
	if n := refJoinHosts.count("mail.example.gr", now); n != 2 {
		t.Fatalf("join clients %d, want 2", n)
	}
}

// End to end: armed, a vhost with join context and a desktop no-input
// solve (would_confirm=hw) is asked; the click passes; off, it passes at
// once.
func TestVerify_ConfirmAskThenClickPasses(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A."}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	const ip, host = "203.0.113.120", "ask.example.gr"
	now := time.Now()
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, now)
	}
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`

	// Off (the kill switch): the same solve passes.
	ConfigureChallengeV2ConfirmAsk(false)
	post := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("off: status %d, want 303", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 1 || capt.solved[0].WouldAsk == "" || capt.solved[0].AskCtx != "join" {
		t.Fatalf("off: the solve's would_ask %q ctx %q", capt.solved[0].WouldAsk, capt.solved[0].AskCtx)
	}

	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false) })
	var (
		wmu      sync.Mutex
		withheld []ChallengeSolve
	)
	SubscribeChallengeWithheldEvents(func(s ChallengeSolve) { wmu.Lock(); withheld = append(withheld, s); wmu.Unlock() })
	withheldOnce.resetForTest()
	confirmAsked.resetForTest()
	t.Cleanup(func() {
		ResetChallengeSolveSubscribers()
		withheldOnce.resetForTest()
		confirmAsked.resetForTest()
	})
	post = verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
	resp := post(body, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("armed: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	if solved, _ := capt.counts(); solved != 1 {
		t.Fatal("an asked solve was published")
	}
	// The asked solve reached the withheld stream (the evidence readers).
	wmu.Lock()
	if len(withheld) != 1 || withheld[0].IP != ip || !withheld[0].ConfirmByAsk {
		t.Fatalf("withheld stream: %d", len(withheld))
	}
	// ask_miss: the ledger keeps the ask's address, context and members
	// (the challenge_ask_missed row's).
	askClicks.mu.Lock()
	ae := askClicks.hosts[host][firewall.CountKey(ip)]
	askClicks.mu.Unlock()
	if ae.ip != ip || ae.ctx != withheld[0].AskCtx || ae.members != withheld[0].WouldAsk || ae.ctx == "" || ae.members == "" {
		t.Fatalf("ask_miss ledger entry: %+v (solve ctx %q would_ask %q)", ae, withheld[0].AskCtx, withheld[0].WouldAsk)
	}
	wmu.Unlock()
	// re_solve: an ask is no clearance, so nothing is recorded for it.
	if n, _ := reSolves.count(host, ip, time.Now()); n != 1 {
		t.Fatalf("re_solve after the ask: %d (only the first, unasked pass)", n)
	}
	// No click: asked again with the same token.
	if resp := post(body, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) != tok {
		t.Fatalf("re-post without a click: %d", resp.StatusCode)
	}
	// No token (a reload): asked again.
	if resp := post(body, nil); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) == "" {
		t.Fatalf("re-post without the token: %d", resp.StatusCode)
	}
	// The click passes.
	resp = post(`{"v":1,"wd":false,"ptr":4,"tch":0,"key":0,"mv":120,"hc":8,"dm":32,"ow":1440,"oh":900}`, map[string]string{confirmHeader: tok, clickHeader: "1"})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("click: status %d, want 303", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 2 || capt.solved[1].V2Confirm != confirmClicked || capt.solved[1].WouldAsk != "" {
		t.Fatalf("the clicked solve: confirm %q would_ask %q", capt.solved[1].V2Confirm, capt.solved[1].WouldAsk)
	}
	if n, _ := reSolves.count(host, ip, time.Now()); n != 2 {
		t.Fatalf("re_solve after the click: %d", n)
	}
	// ask_clk: the ask and its click are in the vhost's ledger.
	if pct, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); pct != 100 || n != 1 {
		t.Fatalf("ask_clk ledger: %d/%d", pct, n)
	}
	// The click is not folded again by the per-solve evidence readers.
	if !capt.solved[1].askEchoed || capt.solved[0].askEchoed {
		t.Fatalf("askEchoed: clicked %v, unasked %v", capt.solved[1].askEchoed, capt.solved[0].askEchoed)
	}

	// A solve with input is never asked.
	post = verifyPoster(t, base, "203.0.113.121", host, confirmUA, time.Now().UTC())
	if resp := post(`{"v":1,"wd":false,"ptr":9,"tch":0,"key":0,"mv":240,"hc":8,"dm":32}`, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("input: status %d", resp.StatusCode)
	}
}

// The ref join switched off empties the join context with its ledger.
func TestConfigureRefJoinOffClearsJoinCtx(t *testing.T) {
	t.Cleanup(resetResourcesForTest)
	refJoinHosts.note("off.example.gr", "a", time.Now())
	ConfigureRefJoin(false, nil)
	if n := refJoinHosts.count("off.example.gr", time.Now()); n != 0 {
		t.Fatalf("after off: %d clients", n)
	}
}

// A solve echoed by its ask is skipped by the challenge score; the same
// solve unechoed is scored.
func TestAskEchoedSkipsPerSolveFolds(t *testing.T) {
	ResetChallengeScoreMarks()
	ResetSolverFarmMarks()
	t.Cleanup(func() { ResetChallengeScoreMarks(); ResetSolverFarmMarks() })
	MarkSolverFarmFingerprint("c28caa00", time.Minute)
	e := &Engine{cfg: Config{AbuseShadow: true}}
	scored := func(ip string) bool {
		challengeScoreMarks.mu.Lock()
		defer challengeScoreMarks.mu.Unlock()
		_, ok := challengeScoreMarks.ips[ip]
		return ok
	}
	e.RecordChallengeScoreSolve(ChallengeSolve{IP: "203.0.113.77", Host: "h.gr", TLSFP: "c28caa00", askEchoed: true})
	if scored("203.0.113.77") {
		t.Fatal("an echoed click was scored")
	}
	e.RecordChallengeScoreSolve(ChallengeSolve{IP: "203.0.113.78", Host: "h.gr", TLSFP: "c28caa00"})
	if !scored("203.0.113.78") {
		t.Fatal("the control solve was not scored")
	}
}

// Only the click of the same PoW is echoed, once; an ask the withheld
// stream dropped is not remembered.
func TestConfirmAskEchoedKeyedOnThePoW(t *testing.T) {
	ResetChallengeSolveSubscribers()
	confirmAsked.resetForTest()
	withheldOnce.resetForTest()
	t.Cleanup(func() { confirmAsked.resetForTest(); withheldOnce.resetForTest(); ResetChallengeSolveSubscribers() })
	noteConfirmAsked("203.0.113.5", "h.gr", "pow1")
	if confirmAskEchoed("203.0.113.5", "h.gr", "pow2") {
		t.Fatal("another PoW echoed")
	}
	if !confirmAskEchoed("203.0.113.5", "h.gr", "pow1") || confirmAskEchoed("203.0.113.5", "h.gr", "pow1") {
		t.Fatal("the same PoW: not echoed once")
	}
	s := ChallengeSolve{IP: "203.0.113.6", Host: "h.gr"}
	if publishChallengeWithheldEvent(s) {
		t.Fatal("no subscriber: reported delivered")
	}
	SubscribeChallengeWithheldEvents(func(ChallengeSolve) {})
	if !publishChallengeWithheldEvent(s) || publishChallengeWithheldEvent(s) {
		t.Fatal("delivered once, then the hourly dedup")
	}
}

// C2: a key-only solve is asked, and its re-post must carry the button's
// click: the same key event the ask already saw does not pass it.
func TestVerify_AskKeyOnlyNeedsTheClick(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A."}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	const ip, host = "203.0.113.140", "key.example.gr"
	now := time.Now()
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, now)
	}
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskRules(true, false, false)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskRules(false, false, false) })
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":1,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`

	post := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
	resp := post(body, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("key-only under ASK_KEY: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	// The token and the same key event, no click: asked again, same token.
	if resp := post(body, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) != tok {
		t.Fatalf("key-only re-post without the click: %d", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 0 {
		t.Fatal("a key-only re-post without the click cleared")
	}
	// The click passes.
	if resp := post(body, map[string]string{confirmHeader: tok, clickHeader: "1"}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("click: status %d, want 303", resp.StatusCode)
	}

	// ASK_KEY off: the key-only solve is not asked (as before C2).
	ConfigureChallengeV2AskRules(false, false, false)
	post = verifyPoster(t, base, "203.0.113.141", host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ASK_KEY off: status %d, want 303", resp.StatusCode)
	}
}

// CHALLENGE_V2_ASK_PTR1: a ptr1 solve is asked only with the switch on
// (shadow by default), still needs a member and a suspect vhost, and its
// re-post passes only with the button's click.
func TestConfirmAskRequired_Ptr1(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskPtr1(false) })
	p1 := ChallengeSolve{Scope: "web", WouldAsk: "hs_add", AskCtx: "auto", WouldAskPtr1: true}
	ConfigureChallengeV2AskPtr1(false)
	if confirmAskRequired(p1) {
		t.Fatal("ASK_PTR1 off (the default): a ptr1 solve was asked")
	}
	ConfigureChallengeV2AskPtr1(true)
	if !confirmAskRequired(p1) {
		t.Fatal("ASK_PTR1 on: the ptr1 solve must be asked")
	}
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAsk: "hs_add", AskCtx: "orph", WouldAskPtr1: true}) {
		t.Fatal("ASK_PTR1 on: asked on a vhost that is not suspect")
	}
	if confirmAskRequired(ChallengeSolve{Scope: "web", AskCtx: "auto", WouldAskPtr1: true}) {
		t.Fatal("ASK_PTR1 on: asked with no member")
	}
}

func TestVerify_AskPtr1NeedsTheClick(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A."}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	askClicks.reset()
	t.Cleanup(askClicks.reset)
	const ip, host = "203.0.113.150", "ptr1.example.gr"
	now := time.Now()
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, now)
	}
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskPtr1(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskPtr1(false) })
	body := `{"v":1,"wd":false,"ptr":1,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`

	post := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
	resp := post(body, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("ptr1 under ASK_PTR1: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	if resp := post(body, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) != tok {
		t.Fatalf("ptr1 re-post without the click: %d", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 0 {
		t.Fatal("a ptr1 re-post without the click cleared")
	}
	if resp := post(body, map[string]string{confirmHeader: tok, clickHeader: "1"}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("click: status %d, want 303", resp.StatusCode)
	}

	// ASK_PTR1 off (the default): the ptr1 solve clears, as before.
	ConfigureChallengeV2AskPtr1(false)
	post = verifyPoster(t, base, "203.0.113.151", host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ASK_PTR1 off: status %d, want 303", resp.StatusCode)
	}
	// ASK_PTR1 off: a no-input solve is asked; its re-post with one
	// zero-movement pointermove and no click passes as before (the re-post
	// clause applies only with the switch on).
	post = verifyPoster(t, base, "203.0.113.152", host, confirmUA, time.Now().UTC())
	noIn := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900}`
	resp = post(noIn, nil)
	tok = resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("ASK_PTR1 off, no input: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	if resp := post(body, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ASK_PTR1 off: a ptr1 re-post without the click: status %d, want 303 (as before)", resp.StatusCode)
	}
}

// tz_off and dev_nets_desk (2026-12-04): readings on the would_ask line that
// ask only with their switches on; the weak shadow members ask nothing.
func TestWouldAskTZAndDevNetsMembers(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskMembers(false, false) })
	desk := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	dmSig := (&humanitySignals{DM: fptr(32)}).sigFields()
	ipad := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
	phone := "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36"
	for name, c := range map[string]struct {
		s    ChallengeSolve
		want string
	}{
		"tz mismatch":                   {ChallengeSolve{TZCC: "mismatch", UA: desk}, "tz_off"},
		"tz utc":                        {ChallengeSolve{TZCC: "utc", UA: desk}, "tz_off"},
		"tz near":                       {ChallengeSolve{TZCC: "near", UA: desk}, ""},
		"tz mismatch phone":             {ChallengeSolve{TZCC: "mismatch", UA: phone}, ""},
		"tz utc phone":                  {ChallengeSolve{TZCC: "utc", UA: phone}, "tz_off"},
		"dev_nets 3 desktop":            {ChallengeSolve{DevNets: 3, DevNetsKnown: true, UA: desk, sig: dmSig, TLSFP: "c28caa00"}, "dev_nets_desk"},
		"dev_nets 2 desktop":            {ChallengeSolve{DevNets: 2, DevNetsKnown: true, UA: desk, sig: dmSig}, ""},
		"dev_nets cap":                  {ChallengeSolve{DevNets: 1, DevNetsCapped: true, DevNetsKnown: true, UA: desk, sig: dmSig, TLSFP: "c28caa00"}, "dev_nets_desk"},
		"dev_nets 9 phone":              {ChallengeSolve{DevNets: 9, DevNetsKnown: true, UA: phone, sig: dmSig}, ""},
		"dev_nets unknown":              {ChallengeSolve{DevNets: 9, UA: desk, sig: dmSig}, ""},
		"dev_nets linux":                {ChallengeSolve{DevNets: 4, DevNetsKnown: true, UA: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36", sig: dmSig, TLSFP: "c28caa00"}, "dev_nets_desk"},
		"dev_nets no tls fp (proxied)":  {ChallengeSolve{DevNets: 9, DevNetsKnown: true, UA: desk, sig: dmSig}, ""},
		"dev_nets no dm":                {ChallengeSolve{DevNets: 9, DevNetsKnown: true, UA: desk}, ""},
		"dev_nets iPad (Mac UA), no dm": {ChallengeSolve{DevNets: 9, DevNetsKnown: true, UA: ipad}, ""},
	} {
		s := c.s
		s.Scope, s.HumanityScored = "web", true
		s.observeWouldAsk(nil, true)
		if s.WouldAsk != c.want {
			t.Errorf("%s: would_ask %q, want %q", name, s.WouldAsk, c.want)
		}
	}
	tz := ChallengeSolve{Scope: "web", WouldAsk: "tz_off", AskCtx: "farm"}
	dn := ChallengeSolve{Scope: "web", WouldAsk: "dev_nets_desk", AskCtx: "auto"}
	ConfigureChallengeV2AskMembers(false, false)
	if confirmAskRequired(tz) || confirmAskRequired(dn) {
		t.Fatal("switches off: asked")
	}
	ConfigureChallengeV2AskMembers(true, false)
	if !confirmAskRequired(tz) || confirmAskRequired(dn) {
		t.Fatal("ASK_TZ on: tz_off must ask, dev_nets_desk not")
	}
	ConfigureChallengeV2AskMembers(false, true)
	if confirmAskRequired(tz) || !confirmAskRequired(dn) {
		t.Fatal("ASK_DEVNETS on: dev_nets_desk must ask, tz_off not")
	}
}

func TestWouldAskWeakShadow(t *testing.T) {
	s := ChallengeSolve{Scope: "web", HumanityScored: true, PXEnd: "pending", Res: "1-0", LangHdr: "mismatch", UACH: "mismatch:150"}
	s.observeWouldAsk(nil, true)
	if s.WouldAskWeak != "px_fail+res_part+lang_hdr+ua_ch_lie" || s.WouldAsk != "" {
		t.Fatalf("weak %q would_ask %q", s.WouldAskWeak, s.WouldAsk)
	}
	if !strings.HasSuffix(s.ShadowScoreSuffix(), " would_ask_weak=px_fail+res_part+lang_hdr+ua_ch_lie") {
		t.Fatalf("suffix %q", s.ShadowScoreSuffix())
	}
	// An unknown '-' is not a sure miss; a load is not a pixel failure.
	e := ChallengeSolve{Scope: "web", HumanityScored: true, UACH: "engine_lie"}
	e.observeWouldAsk(nil, true)
	if e.WouldAskWeak != "ua_ch_lie" {
		t.Fatalf("engine_lie: %q", e.WouldAskWeak)
	}
	u := ChallengeSolve{Scope: "web", HumanityScored: true, PXEnd: "load", Res: "1--", UACH: "match"}
	u.observeWouldAsk(nil, true)
	if u.WouldAskWeak != "" {
		t.Fatalf("unknowns fired: %q", u.WouldAskWeak)
	}
	u.resSureMissAny = true
	u.observeWouldAsk(nil, true)
	if u.WouldAskWeak != "res_part" {
		t.Fatalf("sure miss: %q", u.WouldAskWeak)
	}
	// A later outcome that writes no would_ask (a reject) clears it too.
	u.observeWouldAsk(nil, false)
	if u.WouldAskWeak != "" {
		t.Fatalf("not reset: %q", u.WouldAskWeak)
	}
	// A weak reading alone never asks.
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false) })
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAskWeak: "px_fail+res_part", AskCtx: "farm"}) {
		t.Fatal("weak members asked")
	}
}
