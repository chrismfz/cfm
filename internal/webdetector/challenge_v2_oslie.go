package webdetector

import (
	"strings"
	"sync/atomic"
)

// The os_lie tell (2026-12-23; docs/challenge.md §4), CHALLENGE_V2_OS_LIE,
// default on since 2026-12-24 (operator; 0 per node is the kill switch, and the
// package flag starts off, so a test arms it explicitly): a web page's browser says Windows or desktop Mac, and FOUR
// readings, taken in three places, say otherwise, all at once:
//
//   - none of that OS's own fonts are there (fnt_os=mismatch),
//   - its list of speech voices finished loading empty (voices_os=mismatch),
//   - the connection was opened by a Linux machine (the edge's tcpfp: a SYN
//     of the Linux family, synFamily), and
//   - the browser's time zone is of another country than its address
//     (tz_cc=mismatch; utc and near do not count).
//
// Each one alone is ordinary: a privacy browser hides fonts, a VPN or a proxy
// opens the connection from Linux, a traveller's clock is from home. None acts
// alone, and an unknown one (a client behind Cloudflare or on HTTP/3 has no
// tcpfp; no country) never fires it. The people who could show all four: a
// Linux desktop whose browser claims Windows, behind a VPN abroad, and an
// Android phone in "desktop site" mode, roaming; a touch on a touch screen
// leaves the second out (and writes no os_lie=would, so a farm that learns to
// report one leaves the count: a read must look for the four with a touch).
// The first passes by moving the pointer (below).
//
// The farm it is for (techking.gr, Alibaba in Singapore) moves the pointer a
// few pixels and clicks the confirm button, so neither the score nor the ask
// stops it. A small movement is no tell: 245 GR/CY desktop solves moved 5 px or
// less. Read on 8 nodes, 14 days to 2026-12-23, desktop web solves: 850 of
// ~14,900 non-GR/CY solves have all four, every one a Chrome claim, nearly all
// from a cloud (Alibaba, Tencent, Byteplus, DigitalOcean), none with real pointer
// input (hasRealPointerInput); 0 of ~8,300 GR/CY ones. Without the time zone
// 16 GR/CY solves match, nearly all on webmail hosts, all with no input,
// and so do Meta's own page checks (their zone matches their address).
//
// It is scored LAST and only when the solve would pass: a solve that fails
// already keeps its score and its tells, which the reject groups are keyed on.
// Its weight is the default fail score, so it fails a solve by itself. Real
// pointer input still clears it: its weight does not count against the
// rescue's cap (osLieShare), so at the default fail score a solve that passed
// without it and shows that input passes with it.
// The good-bot waiver and the confirm fallback apply as to any reject. The
// no_input amplifier is not re-run: such a solve reads tells=os_lie alone.
//
// Its first 16 hours on the 8 nodes (2026-12-23 17:20 to 12-24 09:40): 9,740
// rejects, 2,597 with os_lie alone, none on a GR/CY address and none
// rescued by input. At least 51 came from home or mobile ISPs, all with no
// input, most with a Shanghai or Hong Kong clock; 3 to 5 may be Tor users.
//
// Off, the solve line carries os_lie=would, the shadow. A solve that would
// pass even with it (a raised fail score) is left alone and unmarked.
const (
	tellNameOSLie = "os_lie"
	tellOSLie     = defaultV2FailScore
	osLieWould    = "would"
)

var osLieOn atomic.Bool

// ConfigureChallengeV2OSLie applies CHALLENGE_V2_OS_LIE (every reload;
// the config default is on).
func ConfigureChallengeV2OSLie(on bool) { osLieOn.Store(on) }

// osLie reports the four readings, every one of them known.
func osLie(sig *humanitySignals, ua, tcpfp, country string) bool {
	if sig == nil || sig.FNT == nil || sig.TZ == "" || country == "" {
		return false
	}
	if intVal(sig.TCH) > 0 && intVal(sig.MTP) > 0 {
		return false // a touch on a touch screen: a phone in desktop-site mode
	}
	return fntOS(ua, *sig.FNT) == "mismatch" &&
		voicesOS(ua, sig) == "mismatch" &&
		synFamily(tcpfp) == "linux" &&
		tzCountryClass(sig.TZ, country) == "mismatch"
}

// applyOSLie scores the tell on a web solve that would pass at failScore
// (after resolveGeo). Off, it only marks the solve (OSLie).
func (s *ChallengeSolve) applyOSLie(sig *humanitySignals, failScore int) {
	if s.Scope != "web" || s.HumanityScore >= failScore || s.HumanityScore+tellOSLie < failScore ||
		!osLie(sig, s.UA, s.TCPFP, s.CountryISO) {
		return
	}
	if !osLieOn.Load() {
		s.OSLie = osLieWould
		return
	}
	s.HumanityScore += tellOSLie
	s.HumanityTells = strings.TrimPrefix(s.HumanityTells+","+tellNameOSLie, ",")
}

// osLieShare is what os_lie added to a score with these tells (the solve's
// comma-joined list); the rescue takes it off its cap.
func osLieShare(tells string) int {
	if hasTell(tells, tellNameOSLie) {
		return tellOSLie
	}
	return 0
}

// OSLieSuffix renders " os_lie=would" on a solve the tell would have failed.
func (s ChallengeSolve) OSLieSuffix() string {
	if s.OSLie == "" {
		return ""
	}
	return " os_lie=" + s.OSLie
}
