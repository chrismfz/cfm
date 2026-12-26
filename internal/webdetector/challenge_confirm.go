package webdetector

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/detectors/core"
)

// challenge_confirm.go — the under-attack confirm step
// (docs/challenge.md §7.1; increment B / step S4).
//
// While a vhost is UNDER_ATTACK, a solve that passed Rung 1 but carries no
// trusted input at all (ptr, tch and key all 0, or no payload) earns no
// clearance on its first POST: from any client under an operator override
// (`attack on`, since 2026-12-01: the country exempts nobody there), and
// under the detector's automatic entry (auto mode) only from a client
// outside the node's audience (CHALLENGE_V2_CONFIRM_AUDIENCE, default GR,CY;
// a datacenter ASN counts as outside).
// The verify answers 403 with an X-CFM-Confirm token instead, and the page
// shows one native "Continue" button. The click re-posts the same solve with
// the token AND the click itself (X-CFM-Click: 1 for a trusted click on the
// button; the approach to it moves the pointer counts too). A re-post with the token and
// still no trusted input is asked again. A confirmed re-post passes (absent
// a certain tell, which Rung 1 already rejected). It is not a reject: D5b
// holds (absence never convicts), and the button is the recourse D5c promised.
//
// The PoW a confirm re-post carries was valid when the confirm was issued.
// Its freshness is checked at the token's issue time, so a visitor who takes
// a minute to click is not sent back to solve again. The token lives
// confirmTokenTTL, but the cfm_chal cookie the re-post also needs expires
// 300 s after it was SET (it is set only when missing), so the real window
// is up to 5 minutes and can be shorter; past it the page reloads into a
// fresh challenge.
//
// HONEST LIMITS. What it buys is cost and a corpus, not a wall:
//   - the counts are client-authored, like all of Rung 1: a farm that reads
//     the 403 and re-posts with the token and X-CFM-Click passes, and a CDP click is a
//     trusted click. It must now handle a second round trip on every solve
//     (today's farm stacks post once), and the click's approach is measured
//     by the page's existing trajectory readings;
//   - a token is not single-use: one (PoW, token) pair can mint clearance
//     again from the same ip and host until the token expires (~7 minutes
//     after the PoW was issued, instead of the PoW's own 2). A PoW is
//     reusable within its TTL already, and clearance is per (ip, host). A
//     re-post is never answered with a NEW token, so that bound holds;
//   - every no-input human (under `attack on`, the audience too) now makes
//     two verify POSTs, which
//     count toward the verify rate limit (rlVerifyBurst): a busy CGNAT
//     address reaches it sooner while a vhost is under attack;
//   - the default `manual` mode follows the operator override (`attack on`,
//     UNDER_ATTACK_OVERRIDE_TTL, 6h by default), which a cPanel user can
//     also set on their own vhost (24 h max) and which survives a reload
//     (under_attack_overrides.go);
//   - a shown confirm is a log line only (result=v2_confirm), not a history
//     row: it decides nothing, and under attack it is high volume. The
//     clicked solve's row carries v2_confirm=clicked. The one exception: a
//     would_ask ask left unclicked writes a challenge_ask_missed row (since
//     2026-12-04, challenge_ask_missed.go), once per client and vhost per 30
//     minutes and at most 3 000 an hour.
//
// Knobs ([webdetector], read on every reload):
//   CHALLENGE_V2_CONFIRM          off | manual (default) | auto
//                                 manual: only while an operator override
//                                 (`cfm webtop attack on <vhost>`, the
//                                 cfm-admin toggle) holds the vhost UNDER_ATTACK;
//                                 auto: also the detector's automatic entry.
//   CHALLENGE_V2_CONFIRM_AUDIENCE comma-separated ISO countries that never
//                                 see the confirm on an AUTOMATIC entry
//                                 (default GR,CY); "none" = everyone outside.
//                                 An operator override asks everyone.
//   CHALLENGE_V2_CONFIRM_ASK      1 (default) | 0: the automatic confirm by
//                                 the would_ask rule on any vhost, under
//                                 attack or not (challenge_confirm_ask.go).
//   CHALLENGE_V2_ASK_KEY          1 (default) | 0: a key-only solve asked too;
//                                 on, a key-only re-post of ANY confirm step
//                                 (under attack and the fallback too) needs
//                                 the button's click, which the page always
//                                 sends; 0 relaxes that as well.
//   CHALLENGE_V2_ASK_RESOLVE      1 (default) | 0: re_solve asks as a member.
//   CHALLENGE_V2_ASK_CLK_SKIP     1 (default) | 0: no ask where the asks are
//                                 clicked (ask_clk, ask_skip=clk).
//
// The confirm is shown only where a challenge is served. An operator's
// `cfm webtop attack on <vhost>` arms one when none covers the vhost, for the
// override's TTL (under_attack_overrides.go); the detector's automatic entry
// arms nothing.

const (
	confirmHeader   = "X-CFM-Confirm"
	clickHeader     = "X-CFM-Click"
	confirmTokenTTL = 5 * time.Minute

	confirmModeOff    = "off"
	confirmModeManual = "manual"
	confirmModeAuto   = "auto"

	confirmClicked = "clicked"
)

var defaultConfirmAudience = []string{"GR", "CY"}

type challengeConfirmState struct {
	mu       sync.RWMutex
	mode     string
	audience map[string]bool
	// attack reports whether host is UNDER_ATTACK under an operator override
	// (manual) or the detector's automatic state (auto). nil = unwired.
	attack func(host string) (manual, auto bool)
	// record feeds a confirm-asked solve to the under-attack solve rate
	// (Engine.RecordUnderAttackSolve): a solve that never clicks must still
	// count, or `auto` would starve the state that asks it. nil = none.
	record func(ChallengeSolve)
}

var challengeConfirm = challengeConfirmState{
	mode:     confirmModeManual,
	audience: audienceSet(defaultConfirmAudience),
}

func audienceSet(ccs []string) map[string]bool {
	m := make(map[string]bool, len(ccs))
	for _, c := range ccs {
		if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
			m[c] = true
		}
	}
	return m
}

// parseConfirmMode maps the knob to a mode; anything unknown is the default
// (manual), so a typo never turns the step on for automatic entries.
func parseConfirmMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "off", "false", "no":
		return confirmModeOff
	case "auto", "all":
		return confirmModeAuto
	default:
		return confirmModeManual
	}
}

// parseConfirmAudience maps the knob to a country set: "" = the default
// (GR,CY), "none" or "-" = no audience (everyone outside).
func parseConfirmAudience(v string) map[string]bool {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "":
		return audienceSet(defaultConfirmAudience)
	case "none", "-":
		return map[string]bool{}
	}
	return audienceSet(strings.Split(v, ","))
}

// ConfigureChallengeV2Confirm applies CHALLENGE_V2_CONFIRM and
// CHALLENGE_V2_CONFIRM_AUDIENCE (every reload).
func ConfigureChallengeV2Confirm(mode, audience string) {
	m, a := parseConfirmMode(mode), parseConfirmAudience(audience)
	challengeConfirm.mu.Lock()
	challengeConfirm.mode = m
	challengeConfirm.audience = a
	challengeConfirm.mu.Unlock()
}

// SetUnderAttackConfirmState wires the under-attack read the gate needs (the
// engine's tracker) and the solve-rate feed for a confirm-asked solve; a nil
// attack unwires, and the step never fires.
func SetUnderAttackConfirmState(attack func(host string) (manual, auto bool), record func(ChallengeSolve)) {
	challengeConfirm.mu.Lock()
	challengeConfirm.attack = attack
	challengeConfirm.record = record
	challengeConfirm.mu.Unlock()
}

// recordConfirmAsked feeds a confirm-asked solve to the solve rate.
func recordConfirmAsked(s ChallengeSolve) {
	if s.Scope == "web" {
		vhostArms.noteVerify(s.Host, s.IP, armVerifyAsk) // arm ledger (humans lift)
		noteFlowVerify(&s, flowAsked, time.Now())        // challenge_flow.go, counts only
	}
	challengeConfirm.mu.RLock()
	fn := challengeConfirm.record
	challengeConfirm.mu.RUnlock()
	if fn != nil {
		fn(s)
	}
}

// confirmGoodBot reports whether an FCrDNS-verified good bot skips the
// confirm: it cannot click. The same rules as the Rung-1 waiver
// (challengeV2WaiverBar at the vhost grain: never under a rung mark, never on
// a vhost in lockdown) and the same verdict and CHALLENGE_GOODBOT_EXEMPT knob
// (challengeV2GoodBot, which may forward-confirm a crawler-looking PTR inline,
// bounded; it runs for a solve about to be asked, or that a noctx switch still
// off would have asked).
func confirmGoodBot(ctx context.Context, s ChallengeSolve) bool {
	if challengeV2WaiverBar(v2GrainVhost, s.IP, s.Host, s.Scope) != "" {
		return false
	}
	bot, _ := challengeV2GoodBot(ctx, s.IP, s.PTR)
	return bot != ""
}

// confirmInput reports whether a confirm re-post carries trusted input: the
// click on the button (the X-CFM-Click header the page sets on a trusted
// click; a header, so the humanity body and its 2 KB bound are unchanged),
// or pointer, touch or key events.
func confirmInput(sig *humanitySignals, clicked bool) bool {
	return clicked || hasTrustedInput(sig)
}

// hasTrustedInput reports whether the report counts any trusted pointer,
// touch or key event (the page counts trusted events only; ut= holds the
// untrusted ones). The one predicate for "did the client do anything": the
// confirm step and the corpus readings read it.
func hasTrustedInput(sig *humanitySignals) bool {
	return sig != nil && (intVal(sig.PTR) > 0 || intVal(sig.TCH) > 0 || intVal(sig.KEY) > 0)
}

// confirmRequired reports whether a solve that passed Rung 1 must still
// confirm. Fail-open everywhere: unwired, mode off, a panel scope, a waived
// good bot or any trusted input all say no, and on the automatic entry an
// unresolved country or an audience client too (an operator override asks
// every country).
func confirmRequired(s ChallengeSolve, sig *humanitySignals) bool {
	return !hasTrustedInput(sig) && confirmApplies(s)
}

// confirmApplies is confirmRequired without its input test: whether the
// step covers this solve at all (web scope, not waived, the vhost
// UNDER_ATTACK under the mode). The key-only shadow reads it for a solve the
// input test let through.
//
// Under an operator override (`attack on`: manual) the country plays no
// part: every client with no input is asked, the audience's too
// (2026-12-01: farms solve from Greek residential addresses as well, and a
// country that exempts is a door any proxy pool can use; the operator chose
// the click's cost for that vhost). Only the detector's automatic entry
// (auto mode) keeps the audience, a resolved country outside it or a
// datacenter ASN, so nothing turns on for the whole audience without an
// operator's decision.
func confirmApplies(s ChallengeSolve) bool {
	if s.Scope != "web" || s.V2Waived != "" {
		return false
	}
	challengeConfirm.mu.RLock()
	mode, audience, attack := challengeConfirm.mode, challengeConfirm.audience, challengeConfirm.attack
	challengeConfirm.mu.RUnlock()
	if mode == confirmModeOff || attack == nil {
		return false
	}
	manual, auto := attack(normalizeHost(s.Host))
	if manual {
		return true
	}
	if !auto || mode != confirmModeAuto || s.CountryISO == "" {
		return false
	}
	return !audience[strings.ToUpper(s.CountryISO)] || DatacenterClass(s.ASN, s.ASNName) != ""
}

// confirmShadowKeyOnly marks a solve the key-only shadow would have asked to
// confirm (or not let through on a re-post): rendered v2_confirm_shadow=key_only.
const confirmShadowKeyOnly = "key_only"

// confirmShadowNoClick marks a confirm re-post that passed on pointer or
// touch input without X-CFM-Click: the page re-posts only from the button's
// trusted click, which always sets it, so such a re-post is not the page.
const confirmShadowNoClick = "no_click"

// confirmKeyOnly reports whether the report's trusted input is key events
// only: no pointer and no touch event. SHADOW: the confirm step counts any
// trusted input today (hasTrustedInput), and on 2026-11-28 a farm on
// vagoneto.gr (tls_fp c28caa00, Linux Chrome on a software renderer) passed
// it within the hour by sending one key event and nothing else
// (sig=ptr:0,tch:0,key:1,mv:0) from every address. A keyboard-only visitor
// presses Enter or Space on the Continue button, which is a click
// (X-CFM-Click), so a rule that stops counting keys alone would still let
// them through; the shadow measures who else it would catch first.
func confirmKeyOnly(sig *humanitySignals) bool {
	return sig != nil && intVal(sig.KEY) > 0 && intVal(sig.PTR) == 0 && intVal(sig.TCH) == 0
}

// confirmPtr1 reports a solve whose only trusted input is ONE pointermove
// event with no movement: ptr 1 (the page counts trusted pointermove
// events), mv 0, no touch, no key. Not a click. The c28caa00 farm's
// answer to the no_input tell (2026-12-08: 46 of 54 farm passes under a
// refusing grain were exactly this, hs 80). Never a score tell: 38 of 341
// people's solves read ptr:1 mv:0 (11 %, the 11-29 corpus). It only lets
// the would_ask rule read the solve as no-input (would_ask_in=ptr1; asked
// with CHALLENGE_V2_ASK_PTR1 on, shadow by default).
func confirmPtr1(sig *humanitySignals) bool {
	if sig == nil || intVal(sig.PTR) != 1 || intVal(sig.TCH) != 0 || intVal(sig.KEY) != 0 {
		return false
	}
	// mv must be reported and 0: an absent mv (an older page) is not read
	// as "no movement".
	return sig.MV != nil && *sig.MV == 0
}

func intVal(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// confirmMAC signs (issued, ip, host, scope, powTok) under the PoW key,
// domain separated, so a confirm token is valid only for the solve it was
// issued to, on the surface it was issued on (a web token never passes a
// panel verify, nor one panel port's another's).
func confirmMAC(issued int64, ip, host, scope, powTok string) []byte {
	mac := hmac.New(sha256.New, powSecretKey())
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(issued))
	mac.Write([]byte("cfm-confirm\x00"))
	mac.Write(ts[:])
	for _, part := range []string{ip, normalizeHost(host), scope, powTok} {
		mac.Write([]byte{0})
		mac.Write([]byte(part))
	}
	return mac.Sum(nil)
}

// issueConfirmToken: base64url( issued_unix_ms(8) || mac(32) ).
func issueConfirmToken(ip, host, scope, powTok string, now time.Time) string {
	issued := now.UnixMilli()
	buf := make([]byte, 8, 40)
	binary.BigEndian.PutUint64(buf, uint64(issued))
	buf = append(buf, confirmMAC(issued, ip, host, scope, powTok)...)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// verifyConfirmToken returns when the token was issued, if it is genuine for
// (ip, host, scope, powTok), not from the future and younger than confirmTokenTTL.
func verifyConfirmToken(tok, ip, host, scope, powTok string, now time.Time) (time.Time, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(tok))
	if err != nil || len(raw) != 40 {
		return time.Time{}, false
	}
	issuedMS := int64(binary.BigEndian.Uint64(raw[:8]))
	if !hmac.Equal(raw[8:], confirmMAC(issuedMS, ip, host, scope, powTok)) {
		return time.Time{}, false
	}
	issued := time.UnixMilli(issuedMS).UTC()
	if issued.After(now.Add(5*time.Second)) || now.Sub(issued) > confirmTokenTTL {
		return time.Time{}, false
	}
	return issued, true
}

// ConfirmLine is the result=v2_confirm line: the solve passed Rung 1 and was
// asked to confirm. Same fields as the reject line, so a reader joins a
// v2_confirm to its later v2_confirm=clicked solve by ip and host; one with
// no such solve is a visitor who did not click (the step's human cost, or a
// farm that does not script the click).
func (s ChallengeSolve) ConfirmLine() string {
	via := ""
	if s.V2Via != "" {
		via = " v2_via=" + s.V2Via
	}
	// v2= only when armed, as on the solve line.
	grain := ""
	if s.V2Grain != "" {
		grain = " v2=" + s.V2Grain
	}
	// The reject line's shape (tells= always present, "-" when empty, as
	// most of this population has none), with the solve line's hs=- for no
	// payload: hs 0 is a real score ("scored clean").
	hs := strconv.Itoa(s.HumanityScore)
	if core.HumanityNoReport(s.HumanityNoPayload, s.HumanityScore) {
		hs = "-"
	}
	tells := s.HumanityTells
	if tells == "" {
		tells = "-"
	}
	// confirm=fallback: asked by the Rung-1 reject fallback
	// (challenge_v2_fallback.go), not the under-attack step.
	why := ""
	if s.ConfirmFallback {
		why = " confirm=fallback"
	}
	// confirm=arm: asked because a cfm-web policy armed with the click
	// ("Challenge + click") covers the solve; v2_confirm_arm= names its kind.
	if s.ConfirmArm != "" {
		if s.ConfirmFallback {
			why += " v2_confirm_arm=" + s.ConfirmArm // the fallback asked; the arm requires the click
		} else {
			why = " confirm=arm v2_confirm_arm=" + s.ConfirmArm
		}
	}
	// confirm=would_ask: asked by the would_ask rule
	// (challenge_confirm_ask.go), then ask_clk= (challenge_confirm_ask_clk.go)
	// and the corpus readings (would_ask= and
	// ask_ctx= among them): a farm never clicks, so this line is the only
	// place its readings are written.
	if s.ConfirmByAsk {
		why = " confirm=would_ask"
		if s.AskBy != "" {
			why += " ask_by=" + s.AskBy
		}
		why += s.AskClk + s.CorpusSuffix()
	} else if s.WouldGroup != "" {
		why += " would_group=" + s.WouldGroup // G1 shadow (CorpusSuffix carries it on an ask)
	}
	if !s.ConfirmByAsk && s.HumanityScored {
		why += s.SFSuffix()    // challenge_sf_shadow.go (CorpusSuffix carries it on an ask)
		why += s.OSLieSuffix() // challenge_v2_oslie.go, likewise
	}
	// seg= (challenge_seg_shadow.go): CorpusSuffix carries it on a scored
	// ask; every other ask writes it here, so an ask nobody clicks (the
	// farm a segment arm must keep) is read too.
	if !(s.ConfirmByAsk && s.HumanityScored) {
		why += s.SegSuffix()
	}
	return fmt.Sprintf("[challenge] ip=%s host=%s uri=%s result=v2_confirm hs=%s tells=%s%s%s tls_fp=%s ua=%q%s%s%s%s%s%s%s%s",
		s.IP, logToken(s.Host), LogURI(s.URI), hs, tells, s.SignalSuffix(), grain, s.TLSFingerprintOrDash(), s.UA,
		s.GeoSuffix(), s.SrcSuffix(), via, s.ScopeSuffix(), why, s.RefSuffix(), s.JA4Suffix(), s.VhAnom)
}
