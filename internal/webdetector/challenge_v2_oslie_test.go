package webdetector

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich"
	"cfm/internal/tlsfp"
)

const (
	osLieLinuxSYN = "64240_2-4-8-1-3_1460_7/49/d"
	osLieWinSYN   = "64240_2-1-3-1-1-4_1460_8/52/d"
	// The techking.gr farm's report: three pixels, two pointer events.
	osLieFarm = `{"v":1,"wd":false,"glr":"ANGLE (Intel, Intel(R) UHD Graphics 630)","ow":1920,"oh":1040,"ptr":2,"tch":0,"key":0,"mv":3,"hc":8,"tz":"America/New_York","fnt":0,"vc":0,"vl":1}`
	osLieMove = `{"v":1,"wd":false,"glr":"ANGLE (Intel, Intel(R) UHD Graphics 630)","ow":1920,"oh":1040,"ptr":40,"tch":0,"key":0,"mv":700,"hc":8,"tz":"America/New_York","fnt":0,"vc":0,"vl":1}`
)

func osLieSig() *humanitySignals {
	return &humanitySignals{V: 1, TZ: "America/New_York", FNT: intp(0), VC: intp(0), VL: intp(1), PTR: intp(2), MV: fptr(3), TCH: intp(0), KEY: intp(0)}
}

func withOSLie(t *testing.T, on bool) {
	t.Helper()
	ConfigureChallengeV2OSLie(on)
	t.Cleanup(func() { ConfigureChallengeV2OSLie(false) })
}

// All four, each known; taking any one away, or making it unknown, stops it.
func TestOSLie_NeedsAllFour(t *testing.T) {
	mac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	for _, c := range []struct {
		name        string
		ua, tcp, cc string
		edit        func(*humanitySignals)
		want        bool
	}{
		{name: "the farm", want: true},
		{name: "a Mac claim", ua: mac, want: true},
		{name: "a Linux claim", ua: linuxChromeUA},
		{name: "a phone", ua: androidUA},
		{name: "a font of the OS", edit: func(s *humanitySignals) { s.FNT = intp(1) }},
		{name: "fonts not reported", edit: func(s *humanitySignals) { s.FNT = nil }},
		{name: "a voice", edit: func(s *humanitySignals) { s.VC = intp(6) }},
		{name: "voices never loaded", edit: func(s *humanitySignals) { s.VL = nil }},
		{name: "voices not reported", edit: func(s *humanitySignals) { s.VC = nil }},
		{name: "a Windows connection", tcp: osLieWinSYN},
		{name: "no tcpfp (a trusted proxy)", tcp: "-"},
		{name: "the zone of its country", cc: "US"},
		{name: "a UTC clock", edit: func(s *humanitySignals) { s.TZ = "UTC" }},
		{name: "no zone", edit: func(s *humanitySignals) { s.TZ = "" }},
		{name: "no country", cc: "none"},
		{name: "a touch on a touch screen", edit: func(s *humanitySignals) { s.TCH, s.MTP = intp(1), intp(5) }},
		{name: "a touch with no touch screen", edit: func(s *humanitySignals) { s.TCH, s.MTP = intp(1), intp(0) }, want: true},
	} {
		sig, ua, tcp, cc := osLieSig(), c.ua, c.tcp, c.cc
		if ua == "" {
			ua = winChromeUA
		}
		switch tcp {
		case "":
			tcp = osLieLinuxSYN
		case "-":
			tcp = ""
		}
		switch cc {
		case "":
			cc = "SG"
		case "none":
			cc = ""
		}
		if c.edit != nil {
			c.edit(sig)
		}
		if got := osLie(sig, ua, tcp, cc); got != c.want {
			t.Errorf("%s: osLie = %v, want %v", c.name, got, c.want)
		}
	}
	if osLie(nil, winChromeUA, osLieLinuxSYN, "SG") {
		t.Error("no payload fired it")
	}
}

// Scored last and only on a passing web solve: a failing one keeps its tells,
// the reject groups' key. Off, it only marks the line.
func TestOSLie_ScoredOnlyWhenPassing(t *testing.T) {
	solve := func(hs int, tells, scope string) ChallengeSolve {
		return ChallengeSolve{UA: winChromeUA, TCPFP: osLieLinuxSYN, CountryISO: "SG", Scope: scope, HumanityScored: true, HumanityScore: hs, HumanityTells: tells}
	}
	for _, c := range []struct {
		name        string
		on          bool
		in          ChallengeSolve
		hs          int
		tells, mark string
	}{
		{"clean", true, solve(0, "", "web"), 100, "os_lie", ""},
		{"90", true, solve(90, "sw_renderer,no_input", "web"), 190, "sw_renderer,no_input,os_lie", ""},
		{"fails already", true, solve(110, "sw_renderer,linux_sw,no_input", "web"), 110, "sw_renderer,linux_sw,no_input", ""},
		{"at the bar already", true, solve(100, "sw_renderer,outer_zero", "web"), 100, "sw_renderer,outer_zero", ""},
		{"a panel port", true, solve(0, "", "panel:2083"), 0, "", ""},
		{"off", false, solve(0, "", "web"), 0, "", "would"},
	} {
		withOSLie(t, c.on)
		s := c.in
		s.applyOSLie(osLieSig(), defaultV2FailScore)
		if s.HumanityScore != c.hs || s.HumanityTells != c.tells || s.OSLie != c.mark {
			t.Errorf("%s: hs=%d tells=%q mark=%q, want %d %q %q", c.name, s.HumanityScore, s.HumanityTells, s.OSLie, c.hs, c.tells, c.mark)
		}
		if got := strings.Contains(s.CorpusSuffix(), " os_lie=would"); got != (c.mark != "") {
			t.Errorf("%s: os_lie= on the line = %v", c.name, got)
		}
	}
}

// Through the real verify: on, the farm that clicks is refused; off it
// passes, marked; a person who really moves the pointer passes, rescued.
func TestVerify_OSLie(t *testing.T) {
	hdr := map[string]string{tlsFingerprintHeader: osLieTuple(t)}
	for _, c := range []struct {
		name, body string
		on         bool
		status     int
		rescued    string
	}{
		{"on, the farm", osLieFarm, true, http.StatusForbidden, ""},
		{"off, the farm", osLieFarm, false, http.StatusSeeOther, ""},
		{"on, real movement", osLieMove, true, http.StatusSeeOther, v2RescuedInput},
		{"on, real movement on a software renderer", strings.Replace(osLieMove, "Intel(R) UHD Graphics 630", "SwiftShader Device", 1), true, http.StatusSeeOther, v2RescuedInput},
	} {
		t.Run(c.name, func(t *testing.T) {
			base, capt := startVerifyServer(t)
			withOSLie(t, c.on)
			setSolveEnricher(t, func(string) enrich.Result {
				return enrich.Result{CountryISO: "SG", ASN: 45102, ASNName: "Alibaba (US) Technology Co., Ltd."}
			})
			post := verifyPoster(t, base, "198.51.100.77", "shop.example.gr", winChromeUA, time.Now().UTC())
			resp := post(c.body, hdr)
			if resp.StatusCode != c.status {
				t.Fatalf("status=%d, want %d", resp.StatusCode, c.status)
			}
			solved, rejects := capt.counts()
			if c.status == http.StatusForbidden {
				if solved != 0 || rejects != 1 || resp.Header.Get("X-CFM-V2") != "reject" || resp.Header.Get(confirmHeader) != "" {
					t.Fatalf("solved=%d rejects=%d v2=%q, want one plain reject", solved, rejects, resp.Header.Get("X-CFM-V2"))
				}
				return
			}
			if solved != 1 || rejects != 0 || capt.solved[0].V2Rescued != c.rescued {
				t.Fatalf("solved=%d rejects=%d rescued=%q", solved, rejects, capt.solved[0].V2Rescued)
			}
			if got := capt.solved[0].OSLie; (got == osLieWould) != !c.on {
				t.Errorf("os_lie=%q with the switch %v", got, c.on)
			}
		})
	}
}

// osLieTuple is an edge tuple whose field 12 is a Linux SYN.
func osLieTuple(t *testing.T) string {
	t.Helper()
	f := make([]string, 12)
	for i := range f {
		f[i] = "-"
	}
	f[0], f[1], f[2], f[11] = "1", "TLSv1.3", "TLS_AES_128_GCM_SHA256", osLieLinuxSYN
	raw := strings.Join(f, "|")
	if fp, _ := tlsfp.Parse(raw); fp.TCPFP != osLieLinuxSYN {
		t.Fatalf("the tuple %q parses tcpfp=%q", raw, fp.TCPFP)
	}
	return raw
}

// Under a fail score it does not reach, it neither scores nor marks.
func TestOSLie_RaisedFailScore(t *testing.T) {
	for _, on := range []bool{true, false} {
		withOSLie(t, on)
		s := ChallengeSolve{UA: winChromeUA, TCPFP: osLieLinuxSYN, CountryISO: "SG", Scope: "web", HumanityScored: true}
		s.applyOSLie(osLieSig(), 150)
		if s.HumanityScore != 0 || s.HumanityTells != "" || s.OSLie != "" {
			t.Errorf("switch %v: hs=%d tells=%q mark=%q, want nothing", on, s.HumanityScore, s.HumanityTells, s.OSLie)
		}
	}
}

// The mark rides every kind of ask line, once.
func TestOSLie_AskLines(t *testing.T) {
	for _, s := range []ChallengeSolve{
		{HumanityScored: true, OSLie: osLieWould},
		{HumanityScored: true, OSLie: osLieWould, ConfirmFallback: true},
		{HumanityScored: true, OSLie: osLieWould, ConfirmByAsk: true},
	} {
		if n := strings.Count(s.ConfirmLine(), " os_lie=would"); n != 1 {
			t.Errorf("fallback=%v ask=%v: os_lie= %d times: %s", s.ConfirmFallback, s.ConfirmByAsk, n, s.ConfirmLine())
		}
	}
}
