package webdetector

import (
	"strings"
	"testing"
	"time"
)

func TestWouldAsk(t *testing.T) {
	zero, one := 0, 1
	noInput := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	farm := func() ChallengeSolve {
		return ChallengeSolve{Scope: "web", HumanityScored: true, WouldConfirm: "hw", HSAddBy: "fnt_os_mismatch+cv_nets_hi", Res: "x11"}
	}
	s := farm()
	s.observeWouldAsk(noInput, true)
	if s.WouldAsk != "hw+hs_add+res_x" {
		t.Fatalf("farm shape: %q", s.WouldAsk)
	}
	// On a phone, cv_nets_hi and px_load_nofetch alone are a population's
	// reading, not a member (2026-12-03: a popular phone's canvas); on a
	// desktop claim cv_nets_hi still counts (a farm's proxy rotation).
	const phone = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36"
	for _, by := range []string{"cv_nets_hi", "px_load_nofetch", "cv_nets_hi+px_load_nofetch"} {
		pop := ChallengeSolve{Scope: "web", HumanityScored: true, HSAddBy: by, UA: phone}
		pop.observeWouldAsk(noInput, true)
		if pop.WouldAsk != "" {
			t.Errorf("phone hs_add_by=%s: %q", by, pop.WouldAsk)
		}
	}
	desk := ChallengeSolve{Scope: "web", HumanityScored: true, HSAddBy: "cv_nets_hi", UA: confirmUA}
	desk.observeWouldAsk(noInput, true)
	if desk.WouldAsk != "hs_add" {
		t.Errorf("desktop cv_nets_hi: %q", desk.WouldAsk)
	}
	// hs 1-99 fires hs_mid; 0 and 100+ do not; no payload never.
	for hs, want := range map[int]string{0: "", 1: "hs_mid", 99: "hs_mid", 100: ""} {
		s := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: hs}
		s.observeWouldAsk(noInput, true)
		if s.WouldAsk != want {
			t.Errorf("hs %d: %q, want %q", hs, s.WouldAsk, want)
		}
	}
	np := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 50, HumanityNoPayload: true}
	np.observeWouldAsk(nil, true)
	if np.WouldAsk != "" {
		t.Errorf("no payload: %q", np.WouldAsk)
	}
	// px_load_nofetch alone is no member; a resource fetched here is not x.
	px := ChallengeSolve{Scope: "web", HumanityScored: true, HSAddBy: "px_load_nofetch", Res: "111"}
	px.observeWouldAsk(noInput, true)
	if px.WouldAsk != "" {
		t.Errorf("pixel only: %q", px.WouldAsk)
	}
	// Never: input, a reject, a waived bot, a confirmed solve, a panel solve.
	cases := map[string]func(*ChallengeSolve) (*humanitySignals, bool){
		"pointer input": func(*ChallengeSolve) (*humanitySignals, bool) {
			return &humanitySignals{PTR: &one, TCH: &zero, KEY: &zero}, true
		},
		"rejected":  func(*ChallengeSolve) (*humanitySignals, bool) { return noInput, false },
		"waived":    func(s *ChallengeSolve) (*humanitySignals, bool) { s.V2Waived = "googlebot"; return noInput, true },
		"confirmed": func(s *ChallengeSolve) (*humanitySignals, bool) { s.V2Confirm = confirmClicked; return noInput, true },
		"panel":     func(s *ChallengeSolve) (*humanitySignals, bool) { s.Scope = "panel:2083"; return noInput, true },
	}
	for name, f := range cases {
		s := farm()
		sig, passed := f(&s)
		s.observeWouldAsk(sig, passed)
		if s.WouldAsk != "" {
			t.Errorf("%s: %q", name, s.WouldAsk)
		}
	}
}

// would_ask= rides the solve line after would_confirm=.
func TestWouldAskSuffix(t *testing.T) {
	s := ChallengeSolve{HumanityScored: true, WouldConfirm: "hw", WouldAsk: "hw+res_x"}
	if !strings.Contains(s.ShadowScoreSuffix(), " would_confirm=hw would_ask=hw+res_x") {
		t.Fatalf("suffix %q", s.ShadowScoreSuffix())
	}
}

func TestWouldAskEdges(t *testing.T) {
	zero := 0
	// All four members, in render order.
	s := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, WouldConfirm: "hw", HSAddBy: "ua_ch_none", Res: "x--"}
	s.observeWouldAsk(&humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}, true)
	if s.WouldAsk != "hw+hs_add+res_x+hs_mid" {
		t.Fatalf("order: %q", s.WouldAsk)
	}
	// No payload: only res_x can fire.
	np := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityNoPayload: true, HumanityScore: 40, Res: "x--"}
	np.observeWouldAsk(nil, true)
	if np.WouldAsk != "res_x" {
		t.Fatalf("no payload: %q", np.WouldAsk)
	}
	// A partial payload (ptr only, 0) counts as no input, as the confirm
	// step reads it.
	part := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 5}
	part.observeWouldAsk(&humanitySignals{PTR: &zero}, true)
	if part.WouldAsk != "hs_mid" {
		t.Fatalf("partial payload: %q", part.WouldAsk)
	}
	// Unscored: hs_mid never fires.
	un := ChallengeSolve{Scope: "web", HumanityScore: 40}
	un.observeWouldAsk(nil, true)
	if un.WouldAsk != "" {
		t.Fatalf("unscored: %q", un.WouldAsk)
	}
	// A crawler-looking PTR stays in (2026-12-03): only a verified crawler
	// is exempt, at the ask (confirmGoodBot).
	bot := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, Res: "x--", PTR: "crawl-66-249-66-1.googlebot.com"}
	bot.observeWouldAsk(nil, true)
	if bot.WouldAsk != "res_x+hs_mid" {
		t.Fatalf("good-bot PTR: %q", bot.WouldAsk)
	}
	// Key-only: read, marked, never asked.
	one := 1
	ko := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, Res: "x--"}
	ko.observeWouldAsk(&humanitySignals{PTR: &zero, TCH: &zero, KEY: &one}, true)
	if ko.WouldAsk != "res_x+hs_mid" || !ko.WouldAskKeyOnly || !strings.Contains(ko.ShadowScoreSuffix(), " would_ask=res_x+hs_mid would_ask_in=key") {
		t.Fatalf("key-only: %q %v %q", ko.WouldAsk, ko.WouldAskKeyOnly, ko.ShadowScoreSuffix())
	}
	// One pointermove, no movement (would_ask_in=ptr1): read, marked, never asked
	// unless CHALLENGE_V2_ASK_PTR1 is on. Movement, a second pointer event,
	// touch or a key keep it a real-input solve (no would_ask).
	var mv0, mv12 float64 = 0, 12
	p1 := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, Res: "x--"}
	p1.observeWouldAsk(&humanitySignals{PTR: &one, TCH: &zero, KEY: &zero, MV: &mv0}, true)
	if p1.WouldAsk != "res_x+hs_mid" || !p1.WouldAskPtr1 || p1.WouldAskKeyOnly ||
		!strings.Contains(p1.ShadowScoreSuffix(), " would_ask=res_x+hs_mid would_ask_in=ptr1") {
		t.Fatalf("ptr1: %q %v %q", p1.WouldAsk, p1.WouldAskPtr1, p1.ShadowScoreSuffix())
	}
	// An absent mv (an older page) is not "no movement".
	nomv := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, Res: "x--"}
	nomv.observeWouldAsk(&humanitySignals{PTR: &one, TCH: &zero, KEY: &zero}, true)
	if nomv.WouldAskPtr1 || nomv.WouldAsk != "" {
		t.Fatalf("ptr:1 with no mv read as ptr1: %v %q", nomv.WouldAskPtr1, nomv.WouldAsk)
	}
	// No member fired, but ask_ctx is written: the marker rides along, so a
	// read never counts the ptr1 pass as a no-input one.
	quiet := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "farmed.gr", Src: []string{"vhost:suspicious_vhost"}}
	quiet.observeWouldAsk(&humanitySignals{PTR: &one, TCH: &zero, KEY: &zero, MV: &mv0}, true)
	if quiet.WouldAsk != "" || quiet.AskCtx == "" || !strings.Contains(quiet.ShadowScoreSuffix(), " would_ask_in=ptr1 ask_ctx=") {
		t.Fatalf("ptr1 with no member: ask=%q ctx=%q line=%q", quiet.WouldAsk, quiet.AskCtx, quiet.ShadowScoreSuffix())
	}
	two := 2
	for name, sig := range map[string]*humanitySignals{
		"moved":      {PTR: &one, TCH: &zero, KEY: &zero, MV: &mv12},
		"two events": {PTR: &two, TCH: &zero, KEY: &zero, MV: &mv0},
		"touch too":  {PTR: &one, TCH: &one, KEY: &zero, MV: &mv0},
		"key too":    {PTR: &one, TCH: &zero, KEY: &one, MV: &mv0},
	} {
		x := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, Res: "x--"}
		x.observeWouldAsk(sig, true)
		if x.WouldAsk != "" || x.WouldAskPtr1 {
			t.Errorf("%s: real input must not be read as ptr1: %q %v", name, x.WouldAsk, x.WouldAskPtr1)
		}
	}
	// Meta's .fbsv.net proxies (in-app browsers) stay in.
	fb := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 40, Res: "x--", PTR: "fwdproxy-ash-001.fbsv.net"}
	fb.observeWouldAsk(nil, true)
	if fb.WouldAsk != "res_x+hs_mid" {
		t.Fatalf("fbsv.net: %q", fb.WouldAsk)
	}
	// hs_mid follows the fail score.
	enabled, fail, debug, shadow := challengeV2Settings()
	ConfigureChallengeV2(enabled, 120, debug, shadow)
	t.Cleanup(func() { ConfigureChallengeV2(enabled, fail, debug, shadow) })
	hi := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 110}
	hi.observeWouldAsk(&humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}, true)
	if hi.WouldAsk != "hs_mid" {
		t.Fatalf("fail score 120, hs 110: %q", hi.WouldAsk)
	}
}

func TestWouldAskCSSAwayAndCtx(t *testing.T) {
	zero := 0
	noIn := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	for res, want := range map[string]string{"-11": "res_css_away", "-1-": "res_css_away", "--1": "res_css_away", "---": "", "111": "", "0--": "", "-00": "", "-0-": "", "x11": "res_x", "": ""} {
		s := ChallengeSolve{Scope: "web", HumanityScored: true, Res: res, resCSSSureMiss: true}
		s.observeWouldAsk(noIn, true)
		if s.WouldAsk != want {
			t.Errorf("res %q: %q, want %q", res, s.WouldAsk, want)
		}
	}
	// A '-' the tracker was not sure of (its cap, budget or the restart
	// gate) never fires.
	unsure := ChallengeSolve{Scope: "web", HumanityScored: true, Res: "-11"}
	unsure.observeWouldAsk(noIn, true)
	if unsure.WouldAsk != "" {
		t.Errorf("unsure css miss: %q", unsure.WouldAsk)
	}
	// Context: an automatic vhost challenge, a solver-farm mark, a high
	// datacenter share; written even with no member.
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	t.Cleanup(func() { ResetSolverFarmMarks(); ResetDCFracShadowMarks() })
	MarkSolverFarm("farmed.gr", time.Hour)
	MarkDCFracShadowBulk(map[string]int{"farmed.gr": 70, "low.gr": 20}, time.Hour)
	s := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "Farmed.gr", Src: []string{"ip:x", "vhost:suspicious_vhost"}}
	s.observeWouldAsk(noIn, true)
	if s.WouldAsk != "" || s.AskCtx != "auto+farm+dc" || !strings.HasSuffix(s.ShadowScoreSuffix(), " ask_ctx=auto+farm+dc") {
		t.Fatalf("ctx: ask=%q ctx=%q suffix=%q", s.WouldAsk, s.AskCtx, s.ShadowScoreSuffix())
	}
	up := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "other.gr", Src: []string{"vhost:uniqpaths_short"}}
	up.observeWouldAsk(noIn, true)
	if up.AskCtx != "auto" {
		t.Fatalf("uniqpaths_short ctx %q", up.AskCtx)
	}
	low := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "low.gr", Src: []string{"vhost:manual"}}
	low.observeWouldAsk(noIn, true)
	if low.AskCtx != "" {
		t.Fatalf("calm vhost ctx %q", low.AskCtx)
	}
	// Never on a solve with input.
	one := 1
	in := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "farmed.gr"}
	in.observeWouldAsk(&humanitySignals{PTR: &one}, true)
	if in.AskCtx != "" {
		t.Fatalf("ctx on a solve with input: %q", in.AskCtx)
	}
}

// Each ctx member on its own, the dc threshold edge, and the render order of
// the members and ask_ctx.
func TestWouldAskCtxMembers(t *testing.T) {
	zero := 0
	noIn := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	t.Cleanup(func() { ResetSolverFarmMarks(); ResetDCFracShadowMarks() })
	MarkSolverFarm("farm-only.gr", time.Hour)
	MarkDCFracShadowBulk(map[string]int{"dc50.gr": 50, "dc49.gr": 49}, time.Hour)
	for host, want := range map[string]string{"farm-only.gr": "farm", "dc50.gr": "dc", "dc49.gr": ""} {
		s := ChallengeSolve{Scope: "web", HumanityScored: true, Host: host}
		s.observeWouldAsk(noIn, true)
		if s.AskCtx != want {
			t.Errorf("%s: ctx %q, want %q", host, s.AskCtx, want)
		}
	}
	// Order: res_x, res_css_away, hs_mid, then ask_ctx.
	s := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 30, Res: "-x1", resCSSSureMiss: true,
		Host: "calm.gr", Src: []string{"vhost:suspicious_vhost"}}
	s.observeWouldAsk(noIn, true)
	if got := s.ShadowScoreSuffix(); got != " would_ask=res_x+res_css_away+hs_mid ask_ctx=auto" {
		t.Fatalf("suffix %q", got)
	}
	// A reject clears both.
	s.observeWouldAsk(noIn, false)
	if s.WouldAsk != "" || s.AskCtx != "" {
		t.Fatalf("reject kept %q %q", s.WouldAsk, s.AskCtx)
	}
}

// The population members the hs_add readers skip are shadow-score member
// names (a rename must not silently count them again).
func TestHSAddSkipNamesAreMembers(t *testing.T) {
	names := map[string]bool{}
	for _, m := range shadowAddMembers {
		names[m.name] = true
	}
	for _, k := range []string{hsAddPxNoFetch, hsAddCVNetsHi} {
		if !names[k] {
			t.Errorf("%q is not a shadow-score member", k)
		}
	}
	for by, want := range map[string]bool{"": false, "cv_nets_hi": false, "px_load_nofetch+cv_nets_hi": false,
		"cv_nets_hi+fnt_os_mismatch": true, "ua_ch_none": true} {
		if got := wouldAskHSAdd(by, true); got != want {
			t.Errorf("wouldAskHSAdd(%q, phone) = %v", by, got)
		}
	}
	if !wouldAskHSAdd("cv_nets_hi", false) || wouldAskHSAdd("px_load_nofetch", false) {
		t.Error("desktop: cv_nets_hi must count, px_load_nofetch not")
	}
	if !hsAddCounts("cv_nets_hi") || hsAddCounts("px_load_nofetch") {
		t.Error("Signal L's reading changed")
	}
}

// On a phone, a zero window's tells (outer_zero, no_input) alone never fire
// hs_mid; with another tell, or on a desktop claim, they do.
func TestHSMidSkipsPhoneZeroWindow(t *testing.T) {
	zero := 0
	noInput := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	const phone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.7 Mobile/15E148 Safari/604.1"
	for _, c := range []struct{ ua, tells, want string }{
		{phone, "outer_zero,no_input", ""},
		{phone, "outer_zero", ""},
		{phone, "outer_zero,no_input,ua_lie", "hs_mid"},
		{confirmUA, "outer_zero,no_input", "hs_mid"},
	} {
		s := ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 70, HumanityTells: c.tells, UA: c.ua}
		s.observeWouldAsk(noInput, true)
		if s.WouldAsk != c.want {
			t.Errorf("ua %.20q tells %q: %q, want %q", c.ua, c.tells, s.WouldAsk, c.want)
		}
	}
}
