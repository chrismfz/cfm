package webdetector

import (
	"strings"
	"testing"
	"time"

	"cfm/internal/detectors/core"
)

const (
	shadowWinUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	shadowMacUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	shadowLinuxUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	shadowPhoneUA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36"
	shadowXboxUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox One) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edge/44.18363.8131"
)

func noInputSig() *humanitySignals {
	return &humanitySignals{PTR: iptr(0), TCH: iptr(0), KEY: iptr(0)}
}

func shadowBy(s ChallengeSolve) string {
	s.observeShadowScore(&humanitySignals{}, false)
	return s.HSAddBy
}

func TestShadowAddMembers(t *testing.T) {
	all := ChallengeSolve{UACH: "none", FntOS: "mismatch", VoicesOS: "mismatch",
		CVNetsKnown: true, CVNets: 21, PXEnd: "load", pxKnownMiss: true}
	if got := shadowBy(all); got != "ua_ch_none+fnt_os_mismatch+voices_os_mismatch+cv_nets_hi+px_load_nofetch" {
		t.Fatalf("members = %q", got)
	}
	clean := ChallengeSolve{UACH: "match", FntOS: "match", VoicesOS: "unknown",
		CVNetsKnown: true, CVNets: shadowCVNetsMin - 1, PXEnd: "load", PX: "1"}
	if got := shadowBy(clean); got != "" {
		t.Fatalf("clean solve fired %q", got)
	}
	// An unknown cv_nets is not a count; the cap is a floor above the bar.
	if got := shadowBy(ChallengeSolve{CVNets: 50}); got != "" {
		t.Fatalf("unknown cv_nets fired %q", got)
	}
	if got := shadowBy(ChallengeSolve{CVNetsKnown: true, CVNetsCapped: true}); got != "cv_nets_hi" {
		t.Fatalf("capped cv_nets = %q", got)
	}
	// An absent px (unknown: restart, cap, budget, no key) never fires the
	// pixel member; only the tracker's known miss does, and only with load.
	if got := shadowBy(ChallengeSolve{PXEnd: "load"}); got != "" {
		t.Fatalf("absent px fired %q", got)
	}
	for _, end := range []string{"pending", "error", ""} {
		if got := shadowBy(ChallengeSolve{PXEnd: end, pxKnownMiss: true}); got != "" {
			t.Fatalf("px_end=%q fired %q", end, got)
		}
	}
}

func TestShadowAddScore(t *testing.T) {
	cases := []struct {
		name  string
		hs    int
		tells string
		sig   *humanitySignals
		add   int
		want  int
	}{
		{"nothing fired keeps hs", 80, "sw_renderer,linux_sw", noInputSig(), 0, 80},
		{"clean score with input", 0, "", &humanitySignals{PTR: iptr(9), TCH: iptr(0), KEY: iptr(0)}, 20, 20},
		{"clean score without input gains the amplifier", 0, "", noInputSig(), 30, 60},
		{"amplifier already in hs is not added twice", 110, "sw_renderer,no_input", noInputSig(), 15, 125},
		{"absent input readings are never zero", 0, "", &humanitySignals{}, 15, 15},
		{"nil payload", 0, "", nil, 15, 15},
	}
	for _, c := range cases {
		if got := shadowAddScore(c.hs, c.tells, c.sig, c.add); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	// No single member rejects a clean no-input solve; all five together do
	// (the file header says so, and an arming decision must know it).
	total := 0
	for _, m := range shadowAddMembers {
		total += m.weight
		if got := shadowAddScore(0, "", noInputSig(), m.weight); got >= defaultV2FailScore {
			t.Errorf("%s alone reaches %d", m.name, got)
		}
	}
	if got := shadowAddScore(0, "", noInputSig(), total); got != 105 || got < defaultV2FailScore {
		t.Fatalf("whole package with no input = %d", got)
	}
}

func TestWouldConfirmHW(t *testing.T) {
	big := noInputSig()
	big.DM = fptr(32)
	for _, ua := range []string{shadowWinUA, shadowMacUA, shadowLinuxUA} {
		if !wouldConfirmHW(ua, big) {
			t.Errorf("desktop %q with dm=32 and no input should read would_confirm", ua)
		}
	}
	for _, ua := range []string{shadowPhoneUA, shadowXboxUA, "", "curl/8.5.0"} {
		if wouldConfirmHW(ua, big) {
			t.Errorf("%q reads would_confirm", ua)
		}
	}
	small := noInputSig()
	small.DM = fptr(16)
	if wouldConfirmHW(shadowWinUA, small) {
		t.Fatal("dm=16 reads would_confirm")
	}
	moved := &humanitySignals{PTR: iptr(1), TCH: iptr(0), KEY: iptr(0), DM: fptr(32)}
	if wouldConfirmHW(shadowWinUA, moved) {
		t.Fatal("a solve with input reads would_confirm")
	}
	if wouldConfirmHW(shadowWinUA, noInputSig()) || wouldConfirmHW(shadowWinUA, nil) {
		t.Fatal("an absent dm reads would_confirm")
	}
	if wouldConfirmHW(shadowWinUA, &humanitySignals{DM: fptr(32)}) {
		t.Fatal("absent input readings read as no input")
	}
}

func TestObserveShadowScore_PassedWebOnly(t *testing.T) {
	sig := noInputSig()
	sig.DM = fptr(32)
	s := ChallengeSolve{HumanityScored: true, UA: shadowWinUA, Scope: "web", UACH: "none", CVNetsKnown: true, CVNets: 30}
	s.observeShadowScore(sig, true)
	if got := s.ShadowScoreSuffix(); got != " hs_add=65 hs_add_by=ua_ch_none+cv_nets_hi would_confirm=hw would_ask=hw+hs_add" {
		t.Fatalf("suffix = %q", got)
	}
	r := ChallengeSolve{HumanityScored: true, UA: shadowWinUA, Scope: "web", HumanityScore: 110, HumanityTells: "sw_renderer,no_input", UACH: "none"}
	r.observeShadowScore(sig, false)
	if got := r.ShadowScoreSuffix(); got != " hs_add=125 hs_add_by=ua_ch_none" {
		t.Fatalf("reject suffix = %q", got)
	}
	for name, sv := range map[string]ChallengeSolve{
		"panel":     {HumanityScored: true, UA: shadowWinUA, Scope: "panel:2083"},
		"waived":    {HumanityScored: true, UA: shadowWinUA, Scope: "web", V2Waived: "googlebot"},
		"confirmed": {HumanityScored: true, UA: shadowWinUA, Scope: "web", V2Confirm: "click"},
		"unscored":  {UA: shadowWinUA, Scope: "web", UACH: "none"},
	} {
		sv.observeShadowScore(sig, true)
		if got := sv.ShadowScoreSuffix(); got != "" {
			t.Errorf("%s suffix = %q", name, got)
		}
	}
}

// No humanity payload (hs=-): ua_ch=none means only "no header", so no
// hs_add is built on it.
func TestObserveShadowScore_NoPayload(t *testing.T) {
	s := ChallengeSolve{HumanityScored: true, HumanityNoPayload: true, UA: shadowWinUA, Scope: "web", UACH: "none"}
	s.observeShadowScore(nil, true)
	if got := s.ShadowScoreSuffix(); got != "" {
		t.Fatalf("no-payload suffix = %q", got)
	}
	// A UA-borne tell scores without a payload (hs>0, not hs=-): still no
	// hs_add on a header-only ua_ch=none.
	u := ChallengeSolve{HumanityScored: true, HumanityNoPayload: true, HumanityScore: 85, HumanityTells: "headless_ua",
		UA: shadowWinUA, Scope: "web", UACH: "none"}
	u.observeShadowScore(nil, false)
	if got := u.ShadowScoreSuffix(); got != "" {
		t.Fatalf("no payload, UA tell: suffix = %q", got)
	}
}

// observeCorpus runs the shadow readings after the consistency readings they
// read, and CorpusSuffix renders them last.
func TestObserveCorpus_ShadowReadingsLast(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	sig := noInputSig()
	sig.DM = fptr(32)
	s := ChallengeSolve{IP: "92.209.1.1", Scope: "web", UA: shadowWinUA, UAFamily: "Chrome", UAMajor: 142, HumanityScored: true}
	s.observeCorpus(sig, true, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	if s.UACH != "none" {
		t.Fatalf("ua_ch = %q, want none", s.UACH)
	}
	if got := s.CorpusSuffix(); !strings.HasSuffix(got, " ua_ch=none hs_add=45 hs_add_by=ua_ch_none would_confirm=hw would_ask=hw+hs_add") {
		t.Fatalf("CorpusSuffix = %q", got)
	}
}

// pxKnownMiss, through observePixelVoices: only the tracker's KNOWN miss
// fires px_load_nofetch; a recorded fetch (even one from the confirm
// re-post window's far end), a capped client, a full budget, the restart
// gate and a missing key never do.
func TestPxKnownMiss_ThroughThePixelReadings(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	loaded := []byte(`{"v":1,"pxv":1,"pxs":1}`)
	key := func(b byte) [16]byte { var k [16]byte; k[0] = b; return k }
	run := func(k [16]byte, client string, keyOK bool, at time.Time) ChallengeSolve {
		s := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKey: k, pxClient: client, pxKeyOK: keyOK}
		sig := parseHumanityBody(loaded)
		s.observePixelVoices(sig, at)
		s.observeShadowScore(sig, true)
		return s
	}
	// A fetch marked at the pixel's own TTL is still remembered at the last
	// confirm re-post.
	challengePixels.mark(key(1), "a", now, pixelTTL())
	if s := run(key(1), "a", true, now.Add(pixelUnknownTTL())); s.pxKnownMiss || s.HSAddBy != "" {
		t.Fatalf("late re-post of a served pixel: miss=%v by=%q", s.pxKnownMiss, s.HSAddBy)
	}
	// A plain known miss fires.
	if s := run(key(2), "b", true, now); !s.pxKnownMiss || s.HSAddBy != "px_load_nofetch" {
		t.Fatalf("known miss: miss=%v by=%q", s.pxKnownMiss, s.HSAddBy)
	}
	// No key: unknown.
	if s := run(key(2), "b", false, now); s.pxKnownMiss {
		t.Fatal("no key read as a known miss")
	}
	// A capped client and a full budget: unknown.
	challengePixels.capClient("c", now, time.Minute)
	if s := run(key(3), "c", true, now); s.pxKnownMiss {
		t.Fatal("a capped client read as a known miss")
	}
	// A full budget is set directly: filling 65 536 marks is the tracker
	// test's job (TestPixelTracker_FullBudgetIsUnknown).
	challengePixels.mu.Lock()
	challengePixels.fullUntil = now.Add(time.Minute)
	challengePixels.mu.Unlock()
	if s := run(key(4), "d", true, now); s.pxKnownMiss {
		t.Fatal("a full budget read as a known miss")
	}
	challengePixels.reset()
	// The restart gate: unknown.
	old := pixelSince
	pixelSince = now
	t.Cleanup(func() { pixelSince = old })
	if s := run(key(5), "e", true, now.Add(time.Minute)); s.pxKnownMiss {
		t.Fatal("a miss inside the restart gate read as known")
	}
}

// TestInputReading pins core.Humanity.Input: any trusted pointer, touch or key
// above 0 is input, all three reported 0 is none, and a payload that did not
// report all three is unknown, never none (an unknown never reads as "no input").
func TestInputReading(t *testing.T) {
	cases := []struct {
		name string
		sig  *humanitySignals
		want int8
	}{
		{"no payload", nil, core.HumanityInputUnknown},
		{"empty payload", &humanitySignals{}, core.HumanityInputUnknown},
		{"all zero", noInputSig(), core.HumanityInputNone},
		{"pointer", &humanitySignals{PTR: iptr(3), TCH: iptr(0), KEY: iptr(0)}, core.HumanityInputSome},
		{"touch only reported", &humanitySignals{TCH: iptr(2)}, core.HumanityInputSome},
		{"key", &humanitySignals{PTR: iptr(0), TCH: iptr(0), KEY: iptr(1)}, core.HumanityInputSome},
		{"two zero, one missing", &humanitySignals{PTR: iptr(0), TCH: iptr(0)}, core.HumanityInputUnknown},
	}
	for _, c := range cases {
		if got := inputReading(c.sig); got != c.want {
			t.Errorf("%s: inputReading = %d, want %d", c.name, got, c.want)
		}
	}
}
