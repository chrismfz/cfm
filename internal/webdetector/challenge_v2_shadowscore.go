package webdetector

import (
	"sort"
	"strconv"
	"strings"
)

// Shadow score and shadow confirm (2026-12-01): two log-only readings on the
// ChallengeV2 solve and reject lines, DECIDING NOTHING. They exist so a week
// of fleet traffic can say what two proposed changes would do before either
// is armed (docs/abuse-defense-progress.md, the 2026-11-30 reads).
//
//   - hs_add=N hs_add_by=a+b: the score with a small additive package of the
//     consistency / pixel readings on top of hs. Each member is a reading the
//     2026-11-30 simulation found on no human solve (0 of 672) but on farms;
//     none is scored today, and none ever rejects alone: the package adds at
//     most 75, and the no_input amplifier applies as the scorer applies it
//     (only once something else fired). Rendered only when a member fired,
//     so an absent hs_add means "the same as hs". The members:
//     ua_ch_none  Chrome UA with no Client Hints at all (ua_ch=none)   15
//     fnt_mm      the claimed OS's fonts missing (fnt_os=mismatch)      15
//     voices_mm   a Windows/Mac UA with an empty voice list
//     seen loading (voices_os=mismatch)                     15
//     cv21        the same canvas render from >= 21 networks (cv_nets) 20
//     px_nopx     the page says the pixel loaded, the daemon saw no
//     fetch (px_end=load without px)                       10
//     The real-input rescue is not re-applied: hs_add is the raw score; read
//     it with the sig= input readings on the same line.
//
//   - would_confirm=hw: a PASSING web solve that a hardware-gated confirm
//     step would have asked for one click instead: a desktop UA reporting
//     deviceMemory >= 32 and NO trusted input at all (ptr, tch and key all
//     reported 0). On 2026-11-29/30 that was 82 % of the c28caa00 farm's
//     no-input desktop solves on orion and ~5 % of Greek desktop no-input
//     solves (a person with a large PC and a forgotten tab, who would click
//     the button). Two readings together, never one; not tied to a country
//     or to under-attack.
const (
	shadowCVNetsMin   = 21
	shadowConfirmDMGB = 32
)

var shadowAddWeights = map[string]int{
	"ua_ch_none": 15,
	"fnt_mm":     15,
	"voices_mm":  15,
	"cv21":       20,
	"px_nopx":    10,
}

// reportedNoInput reports ptr, tch and key all REPORTED and all 0: the
// no_input amplifier's own condition (an absent reading is never a zero).
func reportedNoInput(sig *humanitySignals) bool {
	return sig != nil && sig.PTR != nil && sig.TCH != nil && sig.KEY != nil &&
		*sig.PTR == 0 && *sig.TCH == 0 && *sig.KEY == 0
}

// shadowAddMembers lists the package members the solve's readings fire, in
// a fixed (sorted) order. It reads the fields observeConsistency and
// observePixelVoicesPow filled, so it must run after them.
func (s ChallengeSolve) shadowAddMembers() []string {
	var m []string
	if s.UACH == "none" {
		m = append(m, "ua_ch_none")
	}
	if s.FntOS == "mismatch" {
		m = append(m, "fnt_mm")
	}
	if s.VoicesOS == "mismatch" {
		m = append(m, "voices_mm")
	}
	if s.CVNetsKnown && (s.CVNetsCapped || s.CVNets >= shadowCVNetsMin) {
		m = append(m, "cv21")
	}
	if s.PXEnd == "load" && s.PX == "" {
		m = append(m, "px_nopx")
	}
	sort.Strings(m)
	return m
}

// shadowAddScore is hs plus the package, with the no_input amplifier added
// when the scorer did not add it only because nothing had fired yet.
func shadowAddScore(hs int, tells string, sig *humanitySignals, members []string) int {
	add := 0
	for _, m := range members {
		add += shadowAddWeights[m]
	}
	if add == 0 {
		return hs
	}
	out := hs + add
	if !hasTell(tells, "no_input") && reportedNoInput(sig) {
		out += ampNoInput
	}
	return out
}

func hasTell(tells, name string) bool {
	for _, t := range strings.Split(tells, ",") {
		if t == name {
			return true
		}
	}
	return false
}

// wouldConfirmHW is would_confirm=hw's condition (see the file header): a
// DESKTOP UA claim (Windows, desktop Mac or desktop Linux; an empty or
// unknown UA claims nothing), dm >= 32 and no input reported.
func wouldConfirmHW(ua string, sig *humanitySignals) bool {
	if sig == nil || sig.DM == nil || *sig.DM < shadowConfirmDMGB || !reportedNoInput(sig) {
		return false
	}
	if uaClaimsMobile(ua) || strings.Contains(strings.ToLower(ua), "mobile") {
		return false
	}
	return uaClaimsWindows(ua) || uaClaimsDesktopMac(ua) || uaClaimsDesktopLinux(ua)
}

// observeShadowScore fills hs_add / hs_add_by / would_confirm at the verify
// outcome, after the other corpus readings (observeCorpus calls it last).
func (s *ChallengeSolve) observeShadowScore(sig *humanitySignals, passed bool) {
	if members := s.shadowAddMembers(); len(members) > 0 {
		s.HSAdd = shadowAddScore(s.HumanityScore, s.HumanityTells, sig, members)
		s.HSAddBy = strings.Join(members, "+")
	}
	if passed && s.Scope == "web" && wouldConfirmHW(s.UA, sig) {
		s.WouldConfirm = "hw"
	}
}

// ShadowScoreSuffix renders " hs_add=N hs_add_by=… would_confirm=hw", each
// when set; "" for an unscored solve.
func (s ChallengeSolve) ShadowScoreSuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var out string
	if s.HSAddBy != "" {
		out += " hs_add=" + strconv.Itoa(s.HSAdd) + " hs_add_by=" + s.HSAddBy
	}
	if s.WouldConfirm != "" {
		out += " would_confirm=" + s.WouldConfirm
	}
	return out
}
