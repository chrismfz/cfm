package webdetector

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich"
)

// The noctx rule: two member families, no qualifying ask_ctx, the unsolicited
// or all grain; hs_add / hs_mid and the res_* members count once each.
func TestNoCtxRule(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskMembers(true, true)
	ConfigureChallengeV2AskNoCtx(true)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskMembers(false, false)
		ConfigureChallengeV2AskNoCtx(false)
		ConfigureChallengeV2AskRules(false, false, false)
		ConfigureChallengeV2AskPtr1(false)
	})
	asks := map[string]ChallengeSolve{
		"hw+tz_off, unsolicited":   {Scope: "web", V2Grain: v2GrainUnsolicited, WouldAsk: "hw+tz_off"},
		"hw+tz_off, all":           {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off"},
		"hs+res, orph ctx":         {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hs_mid+res_join", AskCtx: "orph+dc"},
		"three families":           {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+hs_add+dev_nets_desk"},
		"dev_nets+tz_off":          {Scope: "web", V2Grain: v2GrainUnsolicited, WouldAsk: "tz_off+dev_nets_desk"},
		"res family + hs family":   {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "res_x+res_away+hs_add"},
		"ua_stack does not count…": {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off+ua_stack"},
	}
	for name, s := range asks {
		if !confirmAskByNoCtx(s) || !confirmAskRequired(s) || !confirmAskOrdinary(s) {
			t.Errorf("%s: not asked", name)
		}
		if confirmAskCtxFree(s) && !strings.Contains(s.WouldAsk, "ua_stack") {
			t.Errorf("%s: noctx must not be ctx-free (the C6 skip applies)", name)
		}
	}
	skip := map[string]ChallengeSolve{
		"one member":            {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw"},
		"one family (hs)":       {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hs_add+hs_mid"},
		"one family (res)":      {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "res_x+res_away+res_join+res_css_away"},
		"no grain":              {Scope: "web", WouldAsk: "hw+tz_off"},
		"panel":                 {Scope: "panel:2083", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off"},
		"clicked":               {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off", V2Confirm: confirmClicked},
		"key-only, ASK_KEY off": {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off", WouldAskKeyOnly: true},
		"ptr1, ASK_PTR1 off":    {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off", WouldAskPtr1: true},
		"group+ua_stack only":   {Scope: "web", V2Grain: v2GrainAll, WouldAsk: "group+ua_stack"},
	}
	for name, s := range skip {
		if confirmAskByNoCtx(s) || noCtxRuleFires(s) {
			t.Errorf("%s: asked by noctx", name)
		}
	}
	// A qualifying ask_ctx is the ordinary rule's, not noctx's.
	ctx := ChallengeSolve{Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off", AskCtx: "farm"}
	if confirmAskByNoCtx(ctx) || !confirmAskOrdinaryCtx(ctx) {
		t.Fatal("ask_ctx farm: the ordinary rule asks, noctx stays out")
	}
	// A member whose switch is off does not count.
	ConfigureChallengeV2AskMembers(false, true)
	if confirmAskByNoCtx(asks["hw+tz_off, all"]) {
		t.Fatal("ASK_TZ off: tz_off counted")
	}
	ConfigureChallengeV2AskMembers(true, true)
	// The key-only / ptr1 switches as the ordinary rule's.
	ConfigureChallengeV2AskRules(true, false, false)
	ConfigureChallengeV2AskPtr1(true)
	if !confirmAskByNoCtx(skip["key-only, ASK_KEY off"]) || !confirmAskByNoCtx(skip["ptr1, ASK_PTR1 off"]) {
		t.Fatal("ASK_KEY / ASK_PTR1 on: not asked")
	}
	// Off (the default): the reading holds, nothing asks.
	ConfigureChallengeV2AskNoCtx(false)
	s := asks["hw+tz_off, all"]
	if confirmAskRequired(s) || !noCtxRuleFires(s) {
		t.Fatal("ASK_NOCTX off: asked, or the shadow reading lost")
	}
	ConfigureChallengeV2AskNoCtx(true)
	ConfigureChallengeV2ConfirmAsk(false)
	if confirmAskRequired(s) || noCtxRuleFires(s) {
		t.Fatal("CONFIRM_ASK off: asked")
	}
}

// Every would_ask member but the two with their own rules has a family: a
// new member must be placed before it can count for noctx.
func TestAskMemberFamiliesCoverEveryMember(t *testing.T) {
	for _, m := range wouldAskMembers {
		if m.name == wouldAskGroupMember || m.name == wouldAskUAStackMember {
			if _, ok := askMemberFamilies[m.name]; ok {
				t.Errorf("%s asks by its own rule: no family", m.name)
			}
			continue
		}
		if _, ok := askMemberFamilies[m.name]; !ok {
			t.Errorf("would_ask member %q has no family (askMemberFamilies)", m.name)
		}
	}
	ConfigureChallengeV2ConfirmAsk(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false) })
	if askQualifyingFamilies("hw+res_new") != 1 {
		t.Fatal("an unmapped member counted")
	}
}

func TestAskByOf_NoCtx(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskMembers(true, true)
	ConfigureChallengeV2AskNoCtx(true)
	ConfigureChallengeV2AskUAStack(true)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskMembers(false, false)
		ConfigureChallengeV2AskNoCtx(false)
		ConfigureChallengeV2AskUAStack(false)
	})
	s := ChallengeSolve{Scope: "web", V2Grain: v2GrainUnsolicited, WouldAsk: "hw+tz_off+ua_stack"}
	if got := askByOf(s, false); got != "noctx+ua_stack" {
		t.Fatalf("noctx: %q", got)
	}
	if got := askByOf(s, true); got != "ua_stack" {
		t.Fatalf("C6 skip: %q", got)
	}
	if got := (ChallengeSolve{AskNoCtx: askNoCtxWould}).AskNoCtxSuffix(); got != " ask_noctx=would" {
		t.Fatalf("suffix %q", got)
	}
	if got := (ChallengeSolve{}).AskNoCtxSuffix(); got != "" {
		t.Fatalf("empty suffix %q", got)
	}
}

// End to end on the verify server: a desktop solve with no input whose hw
// and tz_off members fire, on a vhost with no ask_ctx, under the
// unsolicited or all grain. Switch off (the default): it clears with
// ask_noctx=would on its line. On: asked (ask_by=noctx); the ask is booked
// in the ask_clk ledger. On a vhost whose asks are clicked, the C6 skip
// spares it.
func TestVerify_NoCtxAsk(t *testing.T) {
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
	confirmAsked.resetForTest()
	t.Cleanup(func() { askClicks.reset(); reSolves.reset(); confirmAsked.resetForTest() })
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskMembers(true, true)
	ConfigureChallengeV2AskNoCtx(false)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskMembers(false, false)
		ConfigureChallengeV2AskNoCtx(false)
		ConfigureChallengeV2AskRules(false, false, false)
	})
	const host = "noctx.example.gr"
	// desktop (dm 32, no input: hw), a New York time zone on a Greek address
	// (tz_off)
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900,"tz":"America/New_York"}`

	// 1. Off (the default): clears, ask_noctx=would.
	post := verifyPoster(t, base, "203.0.113.180", host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("off: status %d, want 303", resp.StatusCode)
	}
	capt.mu.Lock()
	if len(capt.solved) != 1 {
		capt.mu.Unlock()
		t.Fatalf("setup: %d solves", len(capt.solved))
	}
	s := capt.solved[0]
	capt.mu.Unlock()
	if (s.V2Grain != v2GrainUnsolicited && s.V2Grain != v2GrainAll) || askCtxQualifies(s.AskCtx) || !hasAskMember(s.WouldAsk, "hw") || !hasAskMember(s.WouldAsk, wouldAskTZOffMember) {
		t.Fatalf("setup: grain %q ctx %q would_ask %q", s.V2Grain, s.AskCtx, s.WouldAsk)
	}
	if s.AskNoCtx != askNoCtxWould || !strings.Contains(s.CorpusSuffix(), " ask_noctx=would") {
		t.Fatalf("off: ask_noctx %q", s.AskNoCtx)
	}

	// 2. On: asked, booked in the ask_clk ledger.
	ConfigureChallengeV2AskNoCtx(true)
	post = verifyPoster(t, base, "203.0.113.181", host, confirmUA, time.Now().UTC())
	resp := post(body, nil)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) == "" {
		t.Fatalf("on: status %d, want 403 + a token", resp.StatusCode)
	}
	if _, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); n != 1 {
		t.Fatalf("the noctx ask was not booked: %d", n)
	}

	// 3. A vhost whose asks are clicked: the C6 skip spares it.
	ConfigureChallengeV2AskRules(false, false, true)
	const host2 = "noctx-people.example.gr"
	t0 := time.Now().Add(-(confirmTokenTTL + time.Minute))
	for i := 0; i < 30; i++ {
		ip := strconv.Itoa(11+i) + ".51.100.9"
		askClicks.noteAsk(host2, ip, t0)
		if i < 12 {
			askClicks.noteClick(host2, ip, t0.Add(time.Second))
		}
	}
	post = verifyPoster(t, base, "203.0.113.182", host2, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("C6: status %d, want 303", resp.StatusCode)
	}
	capt.mu.Lock()
	last := capt.solved[len(capt.solved)-1]
	capt.mu.Unlock()
	if !strings.HasPrefix(last.AskSkip, askSkipClk) {
		t.Fatalf("C6: ask_skip %q", last.AskSkip)
	}
	// Off on the same vhost: the shadow marker is not written where C6
	// would spare the ask.
	ConfigureChallengeV2AskNoCtx(false)
	post = verifyPoster(t, base, "203.0.113.183", host2, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("C6 off-switch: status %d, want 303", resp.StatusCode)
	}
	capt.mu.Lock()
	last = capt.solved[len(capt.solved)-1]
	capt.mu.Unlock()
	if last.AskNoCtx != "" {
		t.Fatalf("C6 vhost: ask_noctx %q, want none", last.AskNoCtx)
	}
}

// CHALLENGE_V2_ASK_NOCTX_WIDE: the same rule under every other grain, only
// beside CHALLENGE_V2_ASK_NOCTX; a solve no grain covers is never asked.
func TestNoCtxWideRule(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskMembers(true, true)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskMembers(false, false)
		ConfigureChallengeV2AskNoCtx(false)
		ConfigureChallengeV2AskNoCtxWide(false)
	})
	for _, c := range []struct {
		noctx, wide          bool
		wantWide, wantNarrow bool
	}{{true, true, true, true}, {true, false, false, true}, {false, true, false, false}, {false, false, false, false}} {
		ConfigureChallengeV2AskNoCtx(c.noctx)
		ConfigureChallengeV2AskNoCtxWide(c.wide)
		for _, g := range []string{v2GrainMark, v2GrainVhost, v2GrainFP, v2GrainGeo} {
			s := ChallengeSolve{Scope: "web", V2Grain: g, WouldAsk: "hw+tz_off"}
			if got := confirmAskRequired(s); got != c.wantWide {
				t.Errorf("%+v grain %s: asked %v", c, g, got)
			}
			if !noCtxRuleFires(s) || askNoCtxWouldOf(s) != askNoCtxWouldWide {
				t.Errorf("%+v grain %s: the shadow reading is lost", c, g)
			}
		}
		n := ChallengeSolve{Scope: "web", V2Grain: v2GrainAll, WouldAsk: "hw+tz_off"}
		if confirmAskRequired(n) != c.wantNarrow || askNoCtxWouldOf(n) != askNoCtxWould {
			t.Errorf("%+v: the narrow rule changed", c)
		}
	}
	ConfigureChallengeV2AskNoCtx(true)
	ConfigureChallengeV2AskNoCtxWide(true)
	mark := ChallengeSolve{Scope: "web", V2Grain: v2GrainMark, WouldAsk: "hw+tz_off"}
	if got := askByOf(mark, false); got != "noctx_wide" {
		t.Errorf("ask_by %q", got)
	}
	if got := askByOf(mark, true); got != "" {
		t.Errorf("C6 skip: ask_by %q", got)
	}
	for name, s := range map[string]ChallengeSolve{
		"one family": {Scope: "web", V2Grain: v2GrainMark, WouldAsk: "hs_add+hs_mid"},
		"clicked":    {Scope: "web", V2Grain: v2GrainMark, WouldAsk: "hw+tz_off", V2Confirm: confirmClicked},
		"panel":      {Scope: "panel:2083", V2Grain: v2GrainMark, WouldAsk: "hw+tz_off"},
		"no grain":   {Scope: "web", WouldAsk: "hw+tz_off"},
		"ptr1":       {Scope: "web", V2Grain: v2GrainMark, WouldAsk: "hw+tz_off", WouldAskPtr1: true},
	} {
		if confirmAskRequired(s) || noCtxRuleFires(s) {
			t.Errorf("%s: asked", name)
		}
	}
	// The click ledger: every ask but a marked client's wide one.
	for g, want := range map[string]bool{v2GrainMark: false, v2GrainVhost: true, v2GrainGeo: true, v2GrainAll: true} {
		if got := askBooked(ChallengeSolve{Scope: "web", V2Grain: g, WouldAsk: "hw+tz_off"}); got != want {
			t.Errorf("grain %s: booked %v", g, got)
		}
	}
	// A qualifying ask_ctx stays the ordinary rule's.
	mark.AskCtx = "auto"
	if !askBooked(mark) {
		t.Error("ask_ctx auto: an ordinary ask is booked")
	}
	if got := askByOf(mark, false); got != "ordinary" {
		t.Errorf("ask_ctx auto: ask_by %q", got)
	}
}

// End to end: a client under a WAF rule's rung mark, two families, no
// ask_ctx. Wide off: clears, ask_noctx=would_wide; on: asked, and the click
// passes.
func TestVerify_NoCtxWideAsk(t *testing.T) {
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
	confirmAsked.resetForTest()
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskMembers(true, true)
	ConfigureChallengeV2AskNoCtx(true)
	t.Cleanup(func() {
		askClicks.reset()
		reSolves.reset()
		confirmAsked.resetForTest()
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskMembers(false, false)
		ConfigureChallengeV2AskNoCtx(false)
		ConfigureChallengeV2AskNoCtxWide(false)
	})
	resetChallengeV2Marks(t)
	const host = "noctx-wide.example.gr"
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900,"tz":"America/New_York"}`
	MarkChallengeV2IP("203.0.113.190")
	MarkChallengeV2IP("203.0.113.191")

	post := verifyPoster(t, base, "203.0.113.190", host, confirmUA, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("off: status %d, want 303", resp.StatusCode)
	}
	capt.mu.Lock()
	s := capt.solved[len(capt.solved)-1]
	capt.mu.Unlock()
	if s.V2Grain != v2GrainMark || askCtxQualifies(s.AskCtx) || !strings.Contains(s.CorpusSuffix(), " ask_noctx=would_wide") {
		t.Fatalf("off: grain %q ctx %q corpus %q", s.V2Grain, s.AskCtx, s.CorpusSuffix())
	}

	ConfigureChallengeV2AskNoCtxWide(true)
	post = verifyPoster(t, base, "203.0.113.191", host, confirmUA, time.Now().UTC())
	resp := post(body, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("on: status %d, want 403 + a token", resp.StatusCode)
	}
	if _, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); n != 0 {
		t.Fatalf("a marked client's ask was booked in the vhost's click ledger: %d", n)
	}
	if resp := post(body, map[string]string{confirmHeader: tok, clickHeader: "1"}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("click: status %d, want 303", resp.StatusCode)
	}
}

// A verified good bot under the vhost grain: neither asked nor marked
// ask_noctx=, whatever the switch.
func TestVerify_NoCtxWideGoodBot(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A."}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	resetChallengeV2Marks(t)
	askClicks.reset()
	reSolves.reset()
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskMembers(true, true)
	ConfigureChallengeV2AskNoCtx(true)
	SetChallengeV2GoodBot(func(_ context.Context, ip, _ string) (string, string) {
		if ip == "203.0.113.195" {
			return "google", ""
		}
		return "", ""
	})
	t.Cleanup(func() {
		askClicks.reset()
		reSolves.reset()
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskMembers(false, false)
		ConfigureChallengeV2AskNoCtx(false)
		ConfigureChallengeV2AskNoCtxWide(false)
		SetChallengeV2GoodBot(nil)
	})
	const host = "noctx-bot.example.gr"
	SetChallengeV2HostTier(func(h string) (bool, string) { return h == host, "manual" })
	t.Cleanup(func() { SetChallengeV2HostTier(nil) })
	body := `{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900,"tz":"America/New_York"}`
	for _, wide := range []bool{false, true} {
		ConfigureChallengeV2AskNoCtxWide(wide)
		post := verifyPoster(t, base, "203.0.113.195", host, confirmUA, time.Now().UTC())
		if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("wide %v: status %d, want 303", wide, resp.StatusCode)
		}
		capt.mu.Lock()
		s := capt.solved[len(capt.solved)-1]
		capt.mu.Unlock()
		if s.V2Grain != v2GrainVhost || s.AskNoCtx != "" {
			t.Fatalf("wide %v: grain %q ask_noctx %q", wide, s.V2Grain, s.AskNoCtx)
		}
	}
}
