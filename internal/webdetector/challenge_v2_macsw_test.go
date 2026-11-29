package webdetector

import (
	"strings"
	"testing"
)

// mac_sw (2026-11-29): a desktop Mac UA on a software renderer, +20 in the
// device-claim group, the same prior as linux_sw. The farm that answered
// linux_sw by claiming macOS passed at sw_renderer,no_input = 90; with this
// tell that profile scores 110 and is rejected, while Mac + a software
// renderer ALONE stays 80 and passes (D5b).

const (
	macSafariUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15"
	macHWGLR    = "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"
)

func TestMacSW_ScoreTable(t *testing.T) {
	cases := []struct {
		name, tells string
		sig         *humanitySignals
		ua          string
		hs          int
	}{
		{"the farm: mac + swiftshader + no input", "sw_renderer,mac_sw,no_input",
			noInput(&humanitySignals{V: 1, HC: intp(8), GLR: swiftShader}), macUA, tellSWRenderer + tellMacSW + ampNoInput},
		{"mac + swiftshader alone passes at 80", "sw_renderer,mac_sw",
			&humanitySignals{V: 1, HC: intp(8), GLR: swiftShader}, macUA, tellSWRenderer + tellMacSW},
		{"safari on a mac + swiftshader", "sw_renderer,mac_sw",
			&humanitySignals{V: 1, GLR: swiftShader}, macSafariUA, tellSWRenderer + tellMacSW},
		{"a mac with its GPU: nothing", "",
			noInput(&humanitySignals{V: 1, HC: intp(8), GLR: macHWGLR}), macUA, 0}, // no_input never opens
		// Windows + SwiftShader is the RDP human's profile: never mac_sw.
		{"windows + swiftshader + no input", "sw_renderer,no_input",
			noInput(&humanitySignals{V: 1, HC: intp(8), GLR: swiftShader}), winChromeUA, tellSWRenderer + ampNoInput},
		// An iPhone UA has no "Macintosh" token, and a mobile UA is excluded.
		{"iphone + swiftshader", "sw_renderer",
			&humanitySignals{V: 1, GLR: swiftShader}, iphoneUA, tellSWRenderer},
		// A 96-thread "Mac": the group adds its strongest member once.
		{"mac 96 threads + swiftshader", "sw_renderer,mac_sw,mac_hw_lie",
			&humanitySignals{V: 1, HC: intp(96), GLR: swiftShader}, macUA, tellSWRenderer + tellMacHWLie},
	}
	for _, c := range cases {
		hs, tells := tellsOf(t, c.sig, c.ua)
		if tells != c.tells || hs != c.hs {
			t.Errorf("%s: want hs=%d tells=%q, got hs=%d tells=%q", c.name, c.hs, c.tells, hs, tells)
		}
	}
	if hs, _ := tellsOf(t, &humanitySignals{V: 1, HC: intp(8), GLR: swiftShader}, macUA); hs >= defaultV2FailScore {
		t.Fatalf("mac + swiftshader alone must pass, got %d", hs)
	}
	if hs, _ := tellsOf(t, noInput(&humanitySignals{V: 1, HC: intp(8), GLR: swiftShader}), macUA); hs < defaultV2FailScore {
		t.Fatalf("the farm profile must fail, got %d", hs)
	}
}

func TestMacSW_KillSwitch(t *testing.T) {
	hs, tells := scoreHumanityOpts(noInput(&humanitySignals{V: 1, GLR: swiftShader}), macUA, false)
	if strings.Join(tells, ",") != "sw_renderer,no_input" || hs != tellSWRenderer+ampNoInput {
		t.Fatalf("off: hs=%d tells=%v", hs, tells)
	}
}

// The real-input rescue takes mac_sw's share off, exactly as linux_sw's: a
// Mac + software renderer + 0x0 window with real input (120) is rescued like
// its Windows twin at 100.
func TestMacSW_RescueTakesItsShareOff(t *testing.T) {
	if got := osSWShare("sw_renderer,mac_sw,outer_zero"); got != tellMacSW {
		t.Fatalf("osSWShare = %d, want %d", got, tellMacSW)
	}
	if got := osSWShare("sw_renderer,mac_sw,mac_hw_lie"); got != 0 {
		t.Fatalf("a stronger member hides the share: got %d", got)
	}
	sig := &humanitySignals{V: 1, GLR: swiftShader, OW: intp(0), OH: intp(0), PTR: intp(12), MV: fptr(400)}
	hs, tells := tellsOf(t, sig, macUA)
	if hs != tellSWRenderer+tellOuterZero+tellMacSW {
		t.Fatalf("hs=%d tells=%s", hs, tells)
	}
	if !challengeV2InputRescue(sig, tells, hs) {
		t.Fatalf("mac + sw + outer_zero with real input must be rescued (hs=%d tells=%s)", hs, tells)
	}
}
