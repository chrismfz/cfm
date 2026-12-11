package webdetector

import (
	"strings"
	"time"
)

// would_ask (2026-12-01): on a PASSING web solve with no
// trusted input as the confirm step reads it (hasTrustedInput: an absent
// reading or no payload at all counts as none; with no payload there is no
// resource reading, so neither res_x nor res_away can fire), the signals an
// automatic confirm step reads to decide whether to show the Continue
// button. Log-only until 2026-12-03; since then it decides the automatic
// confirm (challenge_confirm_ask.go, CHALLENGE_V2_CONFIRM_ASK, default on;
// off, it is the line only).
//
// Why: under an operator's `attack on` on www.mathematica.gr and
// mail.mathematica.gr (2026-12-01, 15:36-16:23), the c28caa00 fingerprint
// was asked 325 times (www 244 from 241 addresses, mail 81). 19 clicked, all
// on www and all with a person's click readings (phones by touch, desktops
// by mouse): people who share the fingerprint, which is a population. The
// other 306 never clicked, and the other fingerprints clicked 11 of 11.
// Asking every no-input solve costs a click to most of a site's own visitors
// (85 % of Greek solves have no input), so an automatic step must ask only
// where the signals say so. This line measures who that would be before
// anything is armed. The members are wouldAskMembers (render order).
//
// Written when at least one member fired, so a read can test a one- or a
// two-member rule. ask_ctx=auto+farm+join+orph+dc (wouldAskCtx) names what makes the
// VHOST suspect, written on every such no-input pass whether or not a member
// fired, so a read sees the cost on those vhosts too. The rule proposed for
// arming (2026-12-01, after the orion read: 70 % of farm passes with a
// member, 1 of 31 people with real input, a recomputation outside this
// field since it is never written on a solve with input) is: a suspect
// vhost (ask_ctx auto or farm; dc alone never) and at least one member,
// never the country. Armed 2026-12-03 with join added to the suspect-vhost
// test (auto, farm or join; orph and dc never).
// Never written on a solve with pointer or touch input (but see ptr1 below),
// a waived good bot,
// a confirmed solve (it already clicked) or a panel solve. The country plays
// no part. Since 2026-12-03 (it decides the automatic confirm,
// challenge_confirm_ask.go):
//   - a PTR with a crawler suffix no longer drops the line: anyone sets
//     their own rDNS, and only FCrDNS verification may exempt
//     (confirmGoodBot at the ask; a waived crawler is out anyway). A read
//     can see an unverified crawler PTR on these lines.
//   - a KEY-ONLY solve (key events, no pointer or touch: confirmKeyOnly)
//     is read like a no-input one and marked would_ask_in=key (one key event
//     is how the c28caa00 farm got past the confirm step on 2026-11-28);
//     since 2026-12-04 it is asked like one (C2, CHALLENGE_V2_ASK_KEY:
//     challenge_confirm_ask.go).
//   - since 2026-12-08 a PTR1 solve (exactly one trusted pointermove event,
//     mv reported 0, no touch, no key: confirmPtr1) is read like a
//     no-input one too and marked would_ask_in=ptr1 (46 of 54 farm passes
//     under a refusing grain that day); asked only with
//     CHALLENGE_V2_ASK_PTR1 (default off: shadow). The marker rides with
//     ask_ctx / would_ask_weak as well, so a read never counts it as a
//     no-input pass.
//
// Blind spot: where the confirm step already asks (an operator's `attack
// on`, the automatic entry outside the audience), every no-input pass is a
// confirmed solve and an ask never clicked writes no solve line, so those
// vhosts carry no would_ask at all; an absent would_ask there is not "the
// farm left". The device-shape cluster (Signal L) is not a member yet: its
// ledger counts the solve after this line is written; its post_solve tag
// says it per solve.

// wouldAskMembers is THE list: name and the reading that fires it, in
// render order.
var wouldAskMembers = []struct {
	name  string
	fires func(s *ChallengeSolve) bool
}{
	// would_confirm=hw: a desktop claim, dm >= 32, no input reported.
	{"hw", func(s *ChallengeSolve) bool { return s.WouldConfirm == "hw" }},
	// A shadow-score member other than px_load_nofetch, and on a phone or
	// tablet claim other than cv_nets_hi (wouldAskHSAdd).
	{"hs_add", func(s *ChallengeSolve) bool { return wouldAskHSAdd(s.HSAddBy, uaClaimsMobile(s.UA)) }},
	// A resource this browser fetched from another client (res= x).
	{"res_x", func(s *ChallengeSolve) bool { return strings.Contains(s.Res, "x") }},
	// The stylesheet unseen from this browser while the image or the font
	// it declares came from it (res= -11, -1-, --1, only when the tracker
	// was SURE of the miss: never under its per-client cap or budget, nor
	// the restart gate, which read '-' for anyone): the stylesheet was
	// applied, so it was fetched, but not by this browser key (the
	// 2026-12-01 farm: through another exit and without our cookie; 3 858
	// rigel farm rows, no person with input). A tenant's service worker
	// serving the stylesheet from its own cache reads the same.
	{"res_css_away", resCSSAway},
	// A resource fetched with this page's signature from another client and
	// none from this one (res_pg= x, challenge_v2_pagetok.go): another
	// client held this page's bytes. A person whose page and resources went
	// over different networks reads it too.
	{"res_away", func(s *ChallengeSolve) bool { return strings.Contains(s.ResPg, "x") }},
	// The page's resources came, with its signature, from another network
	// (another /24 and ASN) before the verify: a ref_join line completed at
	// the verify, or on a re-verify of a page that joined for this client
	// within the window (a retry; challenge_v2_refjoin.go noteSolve). 2026-12-02/03: 2 436 joins on 8
	// nodes in 24 h, none on a solve with input.
	{"res_join", func(s *ChallengeSolve) bool { return s.refJoined }},
	// A humanity score from 1 to below the fail score: the scorer saw
	// something, short of a reject. Not on a phone or tablet claim whose
	// only tells are outer_zero and/or no_input (zeroWindowOnlyTells): a
	// visible page reporting a 0x0 window is an in-app or embedded browser
	// there (Facebook's, a news app's), and on 2026-12-03 that alone asked
	// Greek phone readers on e-nautilia.gr. On a desktop claim the same
	// tells are the old headless shape and still count.
	{"hs_mid", func(s *ChallengeSolve) bool {
		_, fail, _, _ := challengeV2Settings()
		return s.HumanityScored && !s.HumanityNoPayload && s.HumanityScore >= 1 && s.HumanityScore < fail &&
			!(uaClaimsMobile(s.UA) && zeroWindowOnlyTells(s.HumanityTells))
	}},
	// re_solve (C7): the third clearance of this client on the vhost within
	// 10 minutes (wouldAskReSolve). Asks only with CHALLENGE_V2_ASK_RESOLVE
	// on (askMembersQualify); off, it is a reading on the line.
	{wouldAskReSolveMember, wouldAskReSolve},
	// tz_off (2026-12-04): the browser's time zone is not its address's
	// country's, nor a neighbour's (tz_cc=mismatch), or it reports UTC
	// (tz_cc=utc). Measured 2026-12-04, 6 nodes: 4 of 458 Greek solves with
	// real input, 1 of 26 Greek clickers; it would add 1 763 of the 3 369
	// farm passes the rule did not ask (52 %) and 3 of 1 309 Greek no-input
	// passes. Asks with CHALLENGE_V2_ASK_TZ on. A mismatch on a phone or
	// tablet claim does not fire: EU roaming is home-routed, so a tourist's
	// phone has its home country's address and the local time zone (a
	// December read cannot see the summer); utc fires on any claim.
	{wouldAskTZOffMember, wouldAskTZOff},
	// dev_nets_desk (2026-12-04): the same device shape (fingerprint and
	// hardware, deviceKey) from wouldAskDevNetsMin networks or more, on a
	// POSITIVE desktop Windows / Mac / Linux claim with a dm reading only,
	// Signal L's own gate (clusterKeyOf): a popular phone model is one shape
	// on many networks (33 of 458 Greek solves with input, all phones), and
	// a shape with no dm (Safari, Firefox, an iPad's Mac UA) is a coarse
	// population. 1 of 1 309 Greek no-input passes, 1 593 of the farm's
	// (47 %). Asks with CHALLENGE_V2_ASK_DEVNETS on. Like cv_nets_hi it reads
	// a population's spread, never a fingerprint alone; the actuator is one
	// click (D5b), on a suspect vhost only (operator, 2026-12-04: master
	// plan C8).
	{wouldAskDevNetsMember, wouldAskDevNetsDesk},
	// group (G2, 2026-12-11; challenge_groups.go): the solve's key is a live
	// challenge group's (would_group=) and the key carries a tell
	// (wouldAskGroup). Measured 2026-12-09..11 (G1, 5 nodes, ~52 h): of
	// ~59 400 outcomes under a live group's key, 0 were a person (pointer
	// or touch input, hs <= 40, no linux_sw / sw_renderer); 58 701 were
	// rejected and 307 passed, all hs 80 with linux_sw + sw_renderer from
	// US / GB / DE datacenter and cable ASNs, 251 of them through one
	// synthetic pointer event (ptr1). Asks with CHALLENGE_V2_ASK_GROUP on,
	// on any vhost (ask_ctx is not read) and on a key-only or ptr1 solve
	// whatever their own switches say (confirmAskByGroup). A solve with
	// real input never reaches would_ask, so is never asked by it.
	{wouldAskGroupMember, wouldAskGroup},
	// ua_stack (2026-12-11, challenge_ua_stack.go): a Safari / CriOS UA over
	// a TLS cipher list Apple's stack never sends (ua_stack=safari/not_apple),
	// not through a known interceptor (AdGuard's part c). People with input
	// carried it in no read; the farm's passes moved onto it. Asks with
	// CHALLENGE_V2_ASK_UA_STACK on (default off: SHADOW), by its own rule
	// like group: on any vhost, a key-only or ptr1 solve too
	// (confirmAskByUAStack).
	{wouldAskUAStackMember, wouldAskUAStack},
}

// wouldAskWeakMembers (2026-12-04, SHADOW, would_ask_weak=): readings that
// fire on the farm far more than on people but too often on people to ask
// alone (6-7 % of Greek no-input passes for px_fail and res_part). They
// are rendered whenever one fires; a later rule may ask when two agree,
// once a read shows what two cost. They ask nothing today.
var wouldAskWeakMembers = []struct {
	name  string
	fires func(s *ChallengeSolve) bool
}{
	// The page reported the pixel failed or still pending at the verify.
	{"px_fail", func(s *ChallengeSolve) bool { return s.PXEnd == "error" || s.PXEnd == "pending" }},
	// A resource kind not fetched from us by this browser key, for sure
	// (res= 0, or the tracker's sure miss: a person's cache or service
	// worker reads the same, so this stays weak): never an unknown '-'.
	{"res_part", func(s *ChallengeSolve) bool { return s.resSureMissAny || strings.Contains(s.Res, "0") }},
	// The Accept-Language header and navigator.language disagree.
	{"lang_hdr", func(s *ChallengeSolve) bool { return s.LangHdr == "mismatch" }},
	// The Client Hints' Chrome major disagrees with the UA's, or the UA
	// claims another engine than the hints'.
	{"ua_ch_lie", func(s *ChallengeSolve) bool { return strings.HasPrefix(s.UACH, "mismatch") || s.UACH == "engine_lie" }},
}

const (
	wouldAskTZOffMember   = "tz_off"
	wouldAskDevNetsMember = "dev_nets_desk"
	// wouldAskDevNetsMin: the networks one desktop device shape came from.
	wouldAskDevNetsMin    = 3
	wouldAskReSolveMember = "re_solve"
	wouldAskGroupMember   = "group"
	wouldAskUAStackMember = "ua_stack"
	// wouldAskReSolveMin: two clearances already on the vhost in
	// reSolveWindow, so this verify would be the third.
	wouldAskReSolveMin = 2
)

// wouldAskTZOff reports tz_cc=utc, or tz_cc=mismatch on a non-mobile claim.
func wouldAskTZOff(s *ChallengeSolve) bool {
	return s.TZCC == "utc" || (s.TZCC == "mismatch" && !uaClaimsMobile(s.UA))
}

// wouldAskDevNetsDesk reports dev_nets >= wouldAskDevNetsMin (or capped) on
// a positive desktop claim with a dm reading (clusterKeyOf's gate).
func wouldAskDevNetsDesk(s *ChallengeSolve) bool {
	// No TLS fingerprint (a request relayed by a trusted proxy, plain HTTP,
	// an older edge): deviceKey reads "-" for it, so the key is hardware
	// only, shared by every browser on the node: never fires.
	if s.TLSFP == "" {
		return false
	}
	if !s.DevNetsKnown || !(s.DevNetsCapped || s.DevNets >= wouldAskDevNetsMin) {
		return false
	}
	if !uaClaimsDesktopWindows(s.UA) && !uaClaimsDesktopMac(s.UA) && !uaClaimsDesktopLinux(s.UA) {
		return false
	}
	_, _, hasDM := s.solveSig("dm")
	return hasDM
}

// wouldAskGroup reports a solve whose key is a live challenge group's
// (wouldGroupOf: CHALLENGE_GROUP_SHADOW on, the humanity scorer ran) AND
// whose key names at least one tell besides no_input. A group is a
// population: a key with no tell is a device shape (fingerprint, screen,
// fonts, canvas, time-zone region) that a site's own audience can share, so
// it never asks on that alone. The tells are what put the farm's groups
// apart in the G1 read (linux_sw, sw_renderer on every member).
func wouldAskGroup(s *ChallengeSolve) bool {
	if !challengeGroupShadowOn.Load() || !s.HumanityScored {
		return false
	}
	key, parts := groupKeyOf(*s)
	if parts.Tells == "" || parts.Tells == "-" {
		return false
	}
	return challengeGroups.liveGroupID(key) != ""
}

// wouldAskReSolve reports re_solve >= wouldAskReSolveMin. For an IPv6
// client it counts only the clearances to this exact address
// (re_solve_same): the cookie is bound to the address while the count is per
// /64, so a browser whose address changed inside its /64 re-solves with its
// cookie kept.
func wouldAskReSolve(s *ChallengeSolve) bool {
	n := s.ReSolve
	if s.ReSolveV6 {
		n = s.ReSolveSame
	}
	return n >= wouldAskReSolveMin
}

// resCSSAway reports res= with the stylesheet unknown and the image or the
// font fetched here.
func resCSSAway(s *ChallengeSolve) bool {
	return s.resCSSSureMiss && len(s.Res) == resKinds && s.Res[resCSS] == '-' && (s.Res[resBG] == '1' || s.Res[resFont] == '1')
}

// zeroWindowOnlyTells reports tells that name nothing but outer_zero and
// no_input: a visible page that reported a 0x0 window (a hidden page sends
// no window size instead) and no input.
func zeroWindowOnlyTells(tells string) bool {
	if tells == "" {
		return false
	}
	for _, t := range strings.Split(tells, ",") {
		if t != "outer_zero" && t != "no_input" {
			return false
		}
	}
	return true
}

// wouldAskHSAdd reports whether a shadow-score member fired other than
// px_load_nofetch (every proxied visitor of a vhost whose CDN caches the
// pixel; hsAddCounts leaves it out for Signal L too) and, on a phone or
// tablet claim (mobile), cv_nets_hi. One canvas render from many networks
// is a farm's proxy rotation on a desktop claim (4 290 farm rows and no
// person at cv_nets 21+, 2026-11-29), but a popular phone model's render on
// a phone: on 2026-12-03 it alone asked 3 539 of the 3 612 clients asked on
// e-nautilia.gr, Greek mobile readers (OTE, Nova, Vodafone; 94 % phones,
// iPhones too), in under four hours; 42 % of all asked there clicked. On a
// phone it stays on the solve line as a reading only.
func wouldAskHSAdd(by string, mobile bool) bool {
	if mobile {
		return hsAddHasMemberExcept(by, hsAddPxNoFetch, hsAddCVNetsHi)
	}
	return hsAddHasMemberExcept(by, hsAddPxNoFetch)
}

// wouldAskCtx is the vhost-level context (ask_ctx=, render order), read at
// verify: auto, the vhost's challenge came from an automatic detector (src=
// vhost:suspicious_vhost or vhost:uniqpaths_short; a manual arm or the
// config list relabels the entry's sticky reason, so a hand-armed vhost
// reads no auto, and under_attack / vhost_config are an operator's, not a
// detector's, and under attack the confirm step already asks: the blind
// spot above); farm, the solver-farm detector currently marks it
// (IsSolverFarm); join, at least refJoinCtxMin distinct verifying networks (/24,
// /48) whose passing no-input solve's page resources came from another network within the last 10
// minutes (refJoinHosts, challenge_v2_refjoin.go: a farm's own act, so it
// qualifies a vhost like auto and farm); orph, at least resOrphanCtxMin distinct clients made an
// orphan resource request on it within resOrphanWindow (resOrphans,
// challenge_v2_pagetok.go: a stylesheet fetched apart from its page; a
// search engine's renderer makes them too, so orph is RECORDED context like
// dc until a read says otherwise); dc, Signal H sees >= wouldAskDCPct % unverified-datacenter
// traffic on it (DCFracShadowPercent). dc is RECORDED context only: a
// datacenter share never qualifies a vhost on its own (it is never an
// enforcement input); the armed rule's suspect-vhost test is auto, farm or
// join (askCtxQualifies). Marks are keyed on the exact host (a www. alias and its apex are
// two hosts), as the API decorations are.
const wouldAskDCPct = 50

func (s *ChallengeSolve) wouldAskCtx() string {
	var ctx []string
	for _, src := range s.Src {
		if src == srcVhost+":"+autoV2SuspiciousVhost || src == srcVhost+":"+autoV2UniqPathsShort {
			ctx = append(ctx, "auto")
			break
		}
	}
	host := normalizeHost(s.Host)
	if IsSolverFarm(host) {
		ctx = append(ctx, "farm")
	}
	if refJoinHosts.count(host, time.Now()) >= refJoinCtxMin {
		ctx = append(ctx, "join")
	}
	if resOrphans.count(host, time.Now()) >= resOrphanCtxMin {
		ctx = append(ctx, "orph")
	}
	if DCFracShadowPercent(host) >= wouldAskDCPct {
		ctx = append(ctx, "dc")
	}
	return strings.Join(ctx, "+")
}

// observeWouldAsk fills WouldAsk (and AskCtx) at the verify outcome, after
// the shadow score, the resources and would_confirm it reads.
func (s *ChallengeSolve) observeWouldAsk(sig *humanitySignals, passed bool) {
	s.WouldAsk, s.AskCtx, s.WouldAskWeak = "", "", ""
	s.WouldAskKeyOnly, s.WouldAskPtr1 = false, false
	if !passed || s.Scope != "web" || s.V2Waived != "" || s.V2Confirm != "" {
		return
	}
	if hasTrustedInput(sig) {
		switch {
		case confirmKeyOnly(sig):
			s.WouldAskKeyOnly = true
		case confirmPtr1(sig):
			s.WouldAskPtr1 = true
		default:
			return
		}
	}
	s.AskCtx = s.wouldAskCtx()
	var by []string
	for _, m := range wouldAskMembers {
		if m.fires(s) {
			by = append(by, m.name)
		}
	}
	s.WouldAsk = strings.Join(by, "+")
	var weak []string
	for _, m := range wouldAskWeakMembers {
		if m.fires(s) {
			weak = append(weak, m.name)
		}
	}
	s.WouldAskWeak = strings.Join(weak, "+")
}
