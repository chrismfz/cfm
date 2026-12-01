package webdetector

import (
	"strings"
	"testing"
)

func TestWouldAsk(t *testing.T) {
	zero, one := 0, 1
	noInput := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	farm := func() ChallengeSolve {
		return ChallengeSolve{Scope: "web", HumanityScored: true, WouldConfirm: "hw", HSAddBy: "cv_nets_hi", Res: "x11"}
	}
	s := farm()
	s.observeWouldAsk(noInput, true)
	if s.WouldAsk != "hw+hs_add+res_x" {
		t.Fatalf("farm shape: %q", s.WouldAsk)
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

// would_ask= rides the solve line after would_confirm=, never on a confirmed
// solve.
func TestWouldAskSuffix(t *testing.T) {
	s := ChallengeSolve{HumanityScored: true, WouldConfirm: "hw", WouldAsk: "hw+res_x"}
	if !strings.Contains(s.ShadowScoreSuffix(), " would_confirm=hw would_ask=hw+res_x") {
		t.Fatalf("suffix %q", s.ShadowScoreSuffix())
	}
	s.V2Confirm = confirmClicked
	if strings.Contains(s.ShadowScoreSuffix(), "would_ask=") {
		t.Fatal("would_ask on a confirmed solve")
	}
}
