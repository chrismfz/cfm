package webdetector

import (
	"strings"
	"testing"
)

const shadowDesktopUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
const shadowPhoneUA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36"

func noInputSig() *humanitySignals {
	return &humanitySignals{PTR: iptr(0), TCH: iptr(0), KEY: iptr(0)}
}

func TestShadowAddMembers(t *testing.T) {
	s := ChallengeSolve{UACH: "none", FntOS: "mismatch", VoicesOS: "mismatch",
		CVNetsKnown: true, CVNets: 21, PXEnd: "load"}
	if got := strings.Join(s.shadowAddMembers(), "+"); got != "cv21+fnt_mm+px_nopx+ua_ch_none+voices_mm" {
		t.Fatalf("members = %q", got)
	}
	// Below or at the edges: nothing fires.
	clean := ChallengeSolve{UACH: "match", FntOS: "match", VoicesOS: "unknown",
		CVNetsKnown: true, CVNets: 20, PXEnd: "load", PX: "1"}
	if m := clean.shadowAddMembers(); len(m) != 0 {
		t.Fatalf("clean solve fired %v", m)
	}
	// An unknown cv_nets is not a count; the cap is a floor above 21.
	if m := (ChallengeSolve{CVNets: 50}).shadowAddMembers(); len(m) != 0 {
		t.Fatalf("unknown cv_nets fired %v", m)
	}
	if m := (ChallengeSolve{CVNetsKnown: true, CVNetsCapped: true}).shadowAddMembers(); len(m) != 1 || m[0] != "cv21" {
		t.Fatalf("capped cv_nets = %v", m)
	}
	// px_end=pending or error without px is not px_nopx.
	for _, end := range []string{"pending", "error", ""} {
		if m := (ChallengeSolve{PXEnd: end}).shadowAddMembers(); len(m) != 0 {
			t.Fatalf("px_end=%q fired %v", end, m)
		}
	}
}

func TestShadowAddScore(t *testing.T) {
	cases := []struct {
		name    string
		hs      int
		tells   string
		sig     *humanitySignals
		members []string
		want    int
	}{
		{"no member keeps hs", 80, "sw_renderer,linux_sw", noInputSig(), nil, 80},
		{"clean score with input", 0, "", &humanitySignals{PTR: iptr(9), TCH: iptr(0), KEY: iptr(0)}, []string{"cv21"}, 20},
		{"clean score without input gains the amplifier", 0, "", noInputSig(), []string{"cv21", "px_nopx"}, 60},
		{"amplifier already in hs is not added twice", 110, "sw_renderer,no_input", noInputSig(), []string{"ua_ch_none"}, 125},
		{"absent input readings are never zero", 0, "", &humanitySignals{}, []string{"fnt_mm"}, 15},
		{"nil payload", 0, "", nil, []string{"fnt_mm"}, 15},
	}
	for _, c := range cases {
		if got := shadowAddScore(c.hs, c.tells, c.sig, c.members); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	// The whole package with no input stays below the fail score on a clean
	// solve: no member set ever rejects alone.
	all := []string{"cv21", "fnt_mm", "px_nopx", "ua_ch_none", "voices_mm"}
	if got := shadowAddScore(0, "", noInputSig(), all); got != 105 {
		t.Fatalf("whole package = %d", got)
	}
}

func TestWouldConfirmHW(t *testing.T) {
	big := noInputSig()
	big.DM = fptr(32)
	if !wouldConfirmHW(shadowDesktopUA, big) {
		t.Fatal("desktop dm=32 without input should read would_confirm")
	}
	if wouldConfirmHW(shadowPhoneUA, big) {
		t.Fatal("a phone UA never reads would_confirm")
	}
	small := noInputSig()
	small.DM = fptr(16)
	if wouldConfirmHW(shadowDesktopUA, small) {
		t.Fatal("dm=16 reads would_confirm")
	}
	moved := &humanitySignals{PTR: iptr(1), TCH: iptr(0), KEY: iptr(0), DM: fptr(32)}
	if wouldConfirmHW(shadowDesktopUA, moved) {
		t.Fatal("a solve with input reads would_confirm")
	}
	noDM := noInputSig()
	if wouldConfirmHW(shadowDesktopUA, noDM) || wouldConfirmHW(shadowDesktopUA, nil) {
		t.Fatal("an absent dm reads would_confirm")
	}
	if wouldConfirmHW("", big) || wouldConfirmHW("curl/8.5.0", big) {
		t.Fatal("a UA that claims no desktop reads would_confirm")
	}
	absentInput := &humanitySignals{DM: fptr(32)}
	if wouldConfirmHW(shadowDesktopUA, absentInput) {
		t.Fatal("absent input readings read as no input")
	}
}

func TestObserveShadowScore_SuffixAndPassedOnly(t *testing.T) {
	sig := noInputSig()
	sig.DM = fptr(32)
	s := ChallengeSolve{HumanityScored: true, UA: shadowDesktopUA, Scope: "web", UACH: "none", CVNetsKnown: true, CVNets: 30}
	s.observeShadowScore(sig, true)
	if got := s.ShadowScoreSuffix(); got != " hs_add=65 hs_add_by=cv21+ua_ch_none would_confirm=hw" {
		t.Fatalf("suffix = %q", got)
	}
	if !strings.HasSuffix(s.CorpusSuffix(), s.ShadowScoreSuffix()) {
		t.Fatalf("CorpusSuffix %q does not end with the shadow readings", s.CorpusSuffix())
	}
	// A reject keeps hs_add but never reads would_confirm.
	r := ChallengeSolve{HumanityScored: true, UA: shadowDesktopUA, Scope: "web", HumanityScore: 110, HumanityTells: "sw_renderer,no_input", UACH: "none"}
	r.observeShadowScore(sig, false)
	if got := r.ShadowScoreSuffix(); got != " hs_add=125 hs_add_by=ua_ch_none" {
		t.Fatalf("reject suffix = %q", got)
	}
	// Not web scope: no would_confirm.
	p := ChallengeSolve{HumanityScored: true, UA: shadowDesktopUA, Scope: "panel"}
	p.observeShadowScore(sig, true)
	if got := p.ShadowScoreSuffix(); got != "" {
		t.Fatalf("panel suffix = %q", got)
	}
	// Unscored solve renders nothing.
	u := ChallengeSolve{UA: shadowDesktopUA, Scope: "web", UACH: "none"}
	u.observeShadowScore(sig, true)
	if got := u.ShadowScoreSuffix(); got != "" {
		t.Fatalf("unscored suffix = %q", got)
	}
}
