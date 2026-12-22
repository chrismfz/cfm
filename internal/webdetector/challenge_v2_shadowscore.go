package webdetector

import (
	"strconv"
	"strings"

	core "cfm/internal/detectors/core"
)

// Shadow score and shadow confirm: two log-only readings on the ChallengeV2
// solve and reject lines, DECIDING NOTHING themselves (a third, would_ask, on
// the solve line only, lives in challenge_v2_wouldask.go; since 2026-12-03 it
// decides the automatic confirm, and reads these two). They exist so a week of fleet
// traffic can say what two proposed changes would do before either is armed
// (docs/abuse-defense-progress.md, the 2026-11-30 reads).
//
// hs_add=N hs_add_by=a+b is the score with a small additive package of the
// consistency / pixel readings on top of hs (shadowAddMembers: each member's
// reading, weight and why). The 2026-11-30 simulation found each member on no
// human solve (0 of 672) but on farms; none is scored today. No single member
// rejects (at most 20, plus the no_input amplifier's 30), but all five on a
// solve with no input reach 105, over the fail score: read the week's data
// with that in mind. The amplifier applies as the scorer applies it (only
// once something else fired). Rendered only when a member fired, so an
// absent hs_add means "the same as hs" (or that no payload arrived to
// read). The real-input rescue is not
// re-applied: hs_add is the raw score; read it with sig= on the same line.
//
// would_confirm=hw marks a PASSING web solve that a hardware-gated confirm
// step would have asked for one click: a desktop UA claim, deviceMemory >= 32
// and NO input at all, all three of ptr, tch and key reported 0. That is
// deliberately narrower than the under-attack confirm step's own predicate
// (hasTrustedInput, where an absent reading counts as no input): a payload
// that withheld its input readings is not counted. A waived good bot and a
// solve that already went through a confirm click are not counted either. On
// 2026-11-29/30 the condition held for 82 % of the c28caa00 farm's no-input
// desktop solves on orion and ~5 % of Greek desktop no-input solves (a person
// with a large PC and a forgotten tab, who would click the button). Two
// readings together, never one; not tied to a country or to under-attack.
const (
	shadowCVNetsMin   = 21
	shadowConfirmDMGB = 32
)

// shadowAddMembers is THE package: name (the hs_add_by spelling), weight and
// the reading that fires it, in render order. A member reads only fields
// observeConsistency / observePixelVoices filled, so it runs after them.
// The shadow-score members that read a population rather than a client,
// named once: hsAddCounts (Signal L) skips the first, the would_ask hs_add
// member (wouldAskHSAdd) the first always and both on a phone or tablet
// claim.
const (
	hsAddPxNoFetch = "px_load_nofetch"
	hsAddCVNetsHi  = "cv_nets_hi"
)

var shadowAddMembers = []struct {
	name   string
	weight int
	fires  func(s *ChallengeSolve) bool
}{
	// Chrome UA with no Client Hints at all, header or JS.
	{"ua_ch_none", 15, func(s *ChallengeSolve) bool { return s.UACH == "none" }},
	// The claimed OS's own fonts are missing.
	{"fnt_os_mismatch", 15, func(s *ChallengeSolve) bool { return s.FntOS == "mismatch" }},
	// A Windows / desktop-Mac UA whose voice list finished loading empty.
	{"voices_os_mismatch", 15, func(s *ChallengeSolve) bool { return s.VoicesOS == "mismatch" }},
	// The same canvas render from >= shadowCVNetsMin networks (the cap is a
	// floor above it); an unknown count never fires.
	{hsAddCVNetsHi, 20, func(s *ChallengeSolve) bool {
		return s.CVNetsKnown && (s.CVNetsCapped || s.CVNets >= shadowCVNetsMin)
	}},
	// The page says the pixel loaded and the tracker KNOWS it saw no fetch
	// for this client (pxKnownMiss): never merely an absent px, which is
	// unknown after a restart or under the tracker's cap or budget. Still
	// read as a miss here, so rule them out before reading this member as
	// a farm: a CDN answering the image from its cache (every proxied
	// visitor of that vhost: a vhost-wide pattern), and a pixel GET from
	// another client key than the verify's (an IPv4 / IPv6 split, a
	// different UA or cookie).
	{hsAddPxNoFetch, 10, func(s *ChallengeSolve) bool { return s.PXEnd == "load" && s.pxKnownMiss }},
}

// reportedNoInput reports ptr, tch and key all REPORTED and all 0: the
// no_input amplifier's condition (an absent reading is never a zero). The
// scorer and the shadow readings both call it.
func reportedNoInput(sig *humanitySignals) bool {
	return sig != nil && sig.PTR != nil && sig.TCH != nil && sig.KEY != nil &&
		*sig.PTR == 0 && *sig.TCH == 0 && *sig.KEY == 0
}

// inputReading is core.Humanity.Input for a payload: some input when a
// trusted pointer, touch or key count is above 0, none when all three were
// reported 0, unknown otherwise (no payload, or a count not reported).
func inputReading(sig *humanitySignals) int8 {
	if sig == nil {
		return core.HumanityInputUnknown
	}
	for _, p := range []*int{sig.PTR, sig.TCH, sig.KEY} {
		if p != nil && *p > 0 {
			return core.HumanityInputSome
		}
	}
	if reportedNoInput(sig) {
		return core.HumanityInputNone
	}
	return core.HumanityInputUnknown
}

// strongInput reports input that is more than a token event: pointer events
// that moved (mv above 0), two or more touches or keys, or a touch or key
// next to two or more pointer events. One event of a kind with no movement
// (one pointermove of 0 px, one key, one touch, one of each) and any number
// of pointer events that never moved are not: that is what a farm sends to
// get past no_input (confirmPtr1). An unreported mv is not movement.
//
// Evidence for a COUNT only (asn_rep's clean rule), never a tell: people
// solve that way too (14 days to 2026-12-22, 8 nodes: 11 % of GR/CY's solves
// with input, against 87 % of everyone else's).
func strongInput(sig *humanitySignals) bool {
	if sig == nil {
		return false
	}
	ptr, tch, key := intVal(sig.PTR), intVal(sig.TCH), intVal(sig.KEY)
	if ptr > 0 && sig.MV != nil && *sig.MV > 0 {
		return true
	}
	return tch >= 2 || key >= 2 || (ptr >= 2 && tch+key >= 1)
}

// hasTell reports whether name is one of the comma-joined tells.
func hasTell(tells, name string) bool {
	for _, t := range strings.Split(tells, ",") {
		if t == name {
			return true
		}
	}
	return false
}

// shadowAddScore is hs plus add (the fired members' weights), with the
// no_input amplifier added when the scorer did not add it only because
// nothing had fired yet.
func shadowAddScore(hs int, tells string, sig *humanitySignals, add int) int {
	if add == 0 {
		return hs
	}
	out := hs + add
	if !hasTell(tells, "no_input") && reportedNoInput(sig) {
		out += ampNoInput
	}
	return out
}

// uaClaimsDesktopWindows reports a Windows UA that is not a phone, a console
// or a TV (the exclusions the desktop Linux / Mac claims apply, plus Xbox,
// which sends "Windows NT").
func uaClaimsDesktopWindows(ua string) bool {
	if !uaClaimsWindows(ua) || uaClaimsMobile(ua) {
		return false
	}
	l := strings.ToLower(ua)
	if strings.Contains(l, "mobile") || strings.Contains(l, "xbox") {
		return false
	}
	for _, tok := range desktopLinuxNotDesktop {
		if strings.Contains(l, tok) {
			return false
		}
	}
	return true
}

// wouldConfirmHW is would_confirm=hw's payload condition (see the file
// header): a desktop UA claim (an empty or unknown UA claims nothing),
// dm >= 32 and no input reported.
func wouldConfirmHW(ua string, sig *humanitySignals) bool {
	if sig == nil || sig.DM == nil || *sig.DM < shadowConfirmDMGB || !reportedNoInput(sig) {
		return false
	}
	return uaClaimsDesktopWindows(ua) || uaClaimsDesktopMac(ua) || uaClaimsDesktopLinux(ua)
}

// observeShadowScore fills hs_add / hs_add_by / would_confirm at the verify
// outcome, after the consistency and pixel readings it reads, then would_ask
// (observeWouldAsk, challenge_v2_wouldask.go), which reads them.
func (s *ChallengeSolve) observeShadowScore(sig *humanitySignals, passed bool) {
	add := 0
	var by []string
	for _, m := range shadowAddMembers {
		if m.fires(s) {
			add += m.weight
			by = append(by, m.name)
		}
	}
	// No humanity payload: ua_ch=none then means only "no header" (even when
	// a UA-borne tell such as headless_ua scored), and a number built on it
	// would be fabricated.
	if len(by) > 0 && !s.HumanityNoPayload && sig != nil {
		s.HSAdd = shadowAddScore(s.HumanityScore, s.HumanityTells, sig, add)
		s.HSAddBy = strings.Join(by, "+")
	}
	if passed && s.Scope == "web" && s.V2Waived == "" && s.V2Confirm == "" && wouldConfirmHW(s.UA, sig) {
		s.WouldConfirm = "hw"
	}
	s.observeWouldAsk(sig, passed)
}

// ShadowScoreSuffix renders " hs_add=N hs_add_by=… would_confirm=hw
// would_ask=… ask_ctx=… would_ask_weak=…", each when set; "" for an
// unscored solve.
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
	if s.WouldAsk != "" {
		out += " would_ask=" + s.WouldAsk
	}
	// The input marker goes with ANY would_ask field (ask_ctx and
	// would_ask_weak are written with no member too): without it a read
	// would count a key-only or ptr1 pass as a no-input one.
	if s.WouldAsk != "" || s.AskCtx != "" || s.WouldAskWeak != "" {
		if s.WouldAskKeyOnly {
			out += " would_ask_in=key"
		}
		if s.WouldAskPtr1 {
			out += " would_ask_in=ptr1"
		}
	}
	if s.AskCtx != "" {
		out += " ask_ctx=" + s.AskCtx
	}
	if s.WouldAskWeak != "" {
		out += " would_ask_weak=" + s.WouldAskWeak
	}
	return out
}
