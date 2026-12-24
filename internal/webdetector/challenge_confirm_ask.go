package webdetector

import (
	"strings"
	"sync/atomic"
	"time"
)

// The automatic confirm by the would_ask rule (CHALLENGE_V2_CONFIRM_ASK,
// 2026-12-03, operator's decision; default ON, 0 per node is the kill
// switch). The package flag starts off and the detectors config applies the
// default on every reload, so a test arms it explicitly.
//
// A passing web solve with no trusted input gets the confirm step's one
// Continue button instead of clearance when its would_ask line says so:
// the vhost is suspect (ask_ctx carries auto, farm or join; orph and dc are
// recorded context and never qualify a vhost) AND at least one would_ask
// member fired (challenge_v2_wouldask.go). The click passes, as every
// confirm does; nobody is rejected by it (D5b), and a retry with no click is
// asked again with the same token. It is the under-attack confirm step
// (challenge_confirm.go) on a narrower population, so the same rules hold:
// a verified good bot is never asked (confirmGoodBot), a panel solve never,
// the country plays no part (tz_off reads the address's country only
// against the browser's own time zone: a contradiction, never the country).
//
// Why (docs/abuse-defense-progress.md, 2026-12-02/03 reads): on 8 nodes in
// 24 h the rule would have asked 69 % of the c28caa00 / 9e4a75d5 / 95070673
// farm's passes and 2 387 of 5 108 other no-input solves (bots and people,
// not separable); as a proxy for people, the members fire on 19 of 280
// solves with real input (6.8 %, recomputed: a solve with input is never
// asked). Those figures predate cv_nets_hi's removal from the hs_add member
// on a phone or tablet claim (2026-12-03 evening), and the proxy for people left out every touch user:
// on the first armed hours the rule asked 3 612 Greek phone readers of one
// news site (progress journal, 2026-12-03 evening). The operator chose the one
// rule: a click costs a person little, and whether a client clicks is
// itself the reading (the farm never clicked under `attack on`, people
// did).
//
// It runs after the corpus readings (observeCorpus), since would_ask reads
// them, and before the solve is published: an asked solve is not a solve
// (no clearance, no solve event, no history row), as on the under-attack
// step, but it goes to the WITHHELD stream, so the solver-farm detector and
// the other evidence readers keep hearing the farm (its farm mark is one of
// the contexts that ask). Its line is result=v2_confirm confirm=would_ask
// with the corpus readings (would_ask= and ask_ctx= among them).
//
// Each asked visitor makes two verify POSTs (the ask, the click), so a busy
// shared address (CGNAT) reaches the verify rate limit (rlVerifyBurst)
// sooner, as under attack (challenge_confirm.go, HONEST LIMITS). The clicked
// solve's line and row read like any confirm click (v2_confirm=clicked);
// which step asked is on the confirm=would_ask line before it.
//
// HONEST LIMITS. It is a speed bump for the farm, not a wall: every input it
// reads is the client's own report. A farm that sends a pointer or touch
// count (one key event is asked since 2026-12-04, CHALLENGE_V2_ASK_KEY, and a
// key-only re-post then needs the click header; one zero-movement pointermove
// only under CHALLENGE_V2_ASK_PTR1, shadow by default), or X-CFM-Click with
// the token on the re-post gets past it; a second pointermove or one pixel of
// movement already does. The click readings (v2_clk) and would_ask_in=key /
// ptr1 are there to see it when it does. A crawler is exempt only verified, and only where the
// under-attack step would exempt it (not under a vhost lockdown or a rung
// mark), so a crawler's renderer that solves on a locked-down suspect
// vhost is asked and stays at the button. On a node without the ASN
// database the ref join falls back to "another /16", which a person whose
// mobile CGNAT fetch left from another pool can meet: one click.
//
// It reads signals that ride the shadow knobs: res_join and join exist
// only while ABUSE_SHADOW and ABUSE_SHADOW_REF_JOIN are on (off, the ref
// join ledger is emptied), so turning the shadow log off narrows the ask to
// the other members and contexts.

var confirmAskOn atomic.Bool

// ConfigureChallengeV2ConfirmAsk applies CHALLENGE_V2_CONFIRM_ASK (every
// reload).
func ConfigureChallengeV2ConfirmAsk(on bool) { confirmAskOn.Store(on) }

// The three widenings armed after the 2026-12-04 24 h read (progress
// journal, 2026-12-04 evening; docs/challenge.md, C2, C6, C7), each with its own
// kill switch (the package flags start off; the detectors config applies the
// defaults, on, every reload):
//
//   - C2, CHALLENGE_V2_ASK_KEY: a KEY-ONLY solve (would_ask_in=key: key
//     events, no pointer or touch) is asked like a no-input one. 395 of the
//     402 key-only would_ask lines in 24 h carried the c28caa00 farm
//     fingerprint (388 on earth), the read the 2026-11-28/29 decision asked
//     for. A keyboard user passes with Enter on the button (the page sends it
//     as the click).
//   - C7, CHALLENGE_V2_ASK_RESOLVE: re_solve is a would_ask member (rendered
//     always; it asks only with this on): the third clearance of a client on
//     the vhost within 10 minutes (wouldAskReSolve). In 24 h: 1 GR client
//     (polis-hammam) and the non-farm bots re-solving armosshop.gr and
//     program.bet-prognostika.com. People without cookies pay a click
//     (accepted by the operator, 2026-12-04).
//   - C6, CHALLENGE_V2_ASK_CLK_SKIP: no ask on a vhost whose recent asks are
//     clicked (askClkSkip: at least askClkMinN settled asks, askClkSkipPct %
//     clicked); the solve clears with ask_skip=clk on its corpus readings.
//     In 24 h every farm vhost read 0 % (who-is 0/226, 365home 0/52,
//     expertnews 0/59) and the farm clicked 16 of ~7 200 asks (0.2 %); the
//     vhosts over 20 % were people's (www.mathematica.gr 2 of 5), none yet
//     at askClkMinN. The case it is for is e-nautilia.gr on 2026-12-03:
//     3 612 Greek readers asked in four hours, 42 % clicked. It corrects
//     itself: a skipped solve is not an ask, so once the window
//     holds fewer than askClkMinN settled asks the vhost is asked again.
//     The clicks must also come from askClkMinNets networks (IPv4 /16,
//     IPv6 /32).
//     HONEST LIMITS: a farm whose clients click from 5 such networks raises the
//     share for its non-clickers too (1 clicker per 4 asks crosses 20 %); a
//     farm that clicks passes the ask anyway, and v2_clk is the reading for
//     it. A skipped vhost records no ask, so its share drains and it is
//     asked again in bursts (about one token life in every window) while
//     people keep clicking; the skip lowers the asks there, it does not end
//     them. The skipped solve's history row carries no marker; its log line
//     does (ask_skip=clk).
var (
	askKeyOn     atomic.Bool
	askPtr1On    atomic.Bool // CHALLENGE_V2_ASK_PTR1 (default off: shadow)
	askResolveOn atomic.Bool
	askClkSkipOn atomic.Bool
	// tz_off and dev_nets_desk (2026-12-04, the readings re-read: progress
	// journal 2026-12-04 night; docs/challenge.md, C8): CHALLENGE_V2_ASK_TZ /
	// _DEVNETS. HONEST LIMITS: tz_off fires on a desktop VPN user and on any
	// browser that reports UTC (Tor, Mullvad, LibreWolf, Firefox's
	// resistFingerprinting, a UTC Linux or RDP desktop); a phone's mismatch
	// is left out for roaming tourists (but an iPad sending iPadOS's default
	// desktop "Macintosh" UA reads as a desktop and can be asked: one click),
	// and the summer has not been measured. dev_nets_desk never fires without
	// a TLS fingerprint (a proxied or plain-HTTP request).
	// dev_nets_desk reads a population's spread (a common desktop hardware
	// profile is many people), gated as Signal L gates it.
	askTZOn      atomic.Bool
	askDevNetsOn atomic.Bool
	// group (G2, 2026-12-11): CHALLENGE_V2_ASK_GROUP (default on). See
	// confirmAskByGroup.
	askGroupOn atomic.Bool
	// ua_stack (2026-12-11): CHALLENGE_V2_ASK_UA_STACK (default off: SHADOW).
	// See confirmAskByUAStack.
	askUAStackOn atomic.Bool
	// noctx (2026-12-12): CHALLENGE_V2_ASK_NOCTX (default off: SHADOW). See
	// confirmAskByNoCtx.
	askNoCtxOn atomic.Bool
	// noctx_wide (2026-12-24): CHALLENGE_V2_ASK_NOCTX_WIDE (default off:
	// SHADOW). See noCtxWideOnly.
	askNoCtxWideOn atomic.Bool
)

// ConfigureChallengeV2AskNoCtx applies CHALLENGE_V2_ASK_NOCTX (every
// reload): the noctx rule asks (confirmAskByNoCtx).
func ConfigureChallengeV2AskNoCtx(on bool) { askNoCtxOn.Store(on) }

// ConfigureChallengeV2AskNoCtxWide applies CHALLENGE_V2_ASK_NOCTX_WIDE (every
// reload): the noctx rule asks under every grain (noCtxWideOnly).
func ConfigureChallengeV2AskNoCtxWide(on bool) { askNoCtxWideOn.Store(on) }

// The noctx rule (2026-12-12, operator's decision; SHADOW by default).
//
// The ordinary rule asks only on a suspect vhost (ask_ctx auto, farm or
// join), which protects a quiet vhost's own visitors from a lone member.
// But a farm's passes under the `unsolicited` and `all` grains come on
// vhosts no arm marks, so they carry no ask_ctx: on 8 nodes, 12-09 12:00 to
// 12-12 15:30, 2 626 passes of the convicted fingerprints from outside
// GR/CY had a would_ask member and were not asked, 2 055 of them for want of
// ask_ctx, 1 889 under those two grains (kialasiatrika.gr alone 845). In the
// same days a member fired on 3 of 1 138 GR/CY passes with real input and
// on 55 of 3 382 GR/CY no-input passes (progress journal, 2026-12-12). The
// operator chose the click for a few people over the farm passing.
//
// The rule: a web solve under the unsolicited or all grain (every grain with
// CHALLENGE_V2_ASK_NOCTX_WIDE: noCtxWideOnly), with no qualifying ask_ctx, whose qualifying members (askMembersQualify's switches)
// come from at least askNoCtxMinFamilies families. hs_add and hs_mid both
// read the humanity scorer, and res_x, res_css_away, res_away and res_join all
// read the page's resources, so each group counts once: two readings of
// one source are not two signals. Like the ordinary rule it follows C2 /
// _PTR1 for key-only and ptr1 solves, the C6 skip spares it on a vhost whose
// asks are clicked, and its asks are booked in the ask_clk ledger. Off, the
// pass it would have asked carries ask_noctx=would (the read before arming);
// on, its ask reads ask_by=noctx. Still never a reject (D5b): the click
// passes. The shadow marker is set only where the armed rule would ask: not
// on a vhost the C6 skip spares, not for a verified good bot.
const askNoCtxMinFamilies = 2

// askMemberFamilies maps each would_ask member to the source it reads, for
// the noctx rule's two-family test. A member missing here counts for no
// family (TestAskMemberFamiliesCoverEveryMember fails until it is added): a
// new member must never widen the rule silently. group and ua_stack ask by
// their own rules and are left out.
var askMemberFamilies = map[string]string{
	"hw":                  "hw",
	"hs_add":              "hs",
	"hs_mid":              "hs",
	"res_x":               "res",
	"res_css_away":        "res",
	"res_away":            "res",
	"res_join":            "res",
	wouldAskReSolveMember: "re_solve",
	wouldAskTZOffMember:   "tz_off",
	wouldAskDevNetsMember: "dev_nets",
}

// askQualifyingFamilies counts the families of the members that qualify
// (askMembersQualify's switches; group and ua_stack, which ask by their own
// rules, never count).
func askQualifyingFamilies(wouldAsk string) int {
	fam := map[string]bool{}
	for _, m := range strings.Split(wouldAsk, "+") {
		f, ok := askMemberFamilies[m]
		if ok && askMembersQualify(m) {
			fam[f] = true
		}
	}
	return len(fam)
}

// noCtxRuleFires reports whether the noctx rule's reading holds, whatever
// CHALLENGE_V2_ASK_NOCTX and _WIDE say (the shadow marker reads it too). A
// solve no grain covers (v2 not applied to it) is never asked.
func noCtxRuleFires(s ChallengeSolve) bool {
	return confirmAskOn.Load() && s.Scope == "web" && s.V2Confirm == "" && s.V2Grain != "" &&
		!askCtxQualifies(s.AskCtx) && askQualifyingFamilies(s.WouldAsk) >= askNoCtxMinFamilies &&
		(!s.WouldAskKeyOnly || askKeyOn.Load()) && (!s.WouldAskPtr1 || askPtr1On.Load())
}

// noCtxWideOnly reports a solve under a grain only the wide noctx rule covers
// (CHALLENGE_V2_ASK_NOCTX_WIDE, 2026-12-24, operator's decision): any but
// unsolicited and all, so a rung mark (a WAF or traffic rule), a vhost arm
// with no qualifying ask_ctx (a manual one, CHALLENGE_VHOST, an automatic
// under-attack entry), a fingerprint or geo policy.
//
// Why: what sent the client to the challenge says nothing about its two
// independent members. 2026-12-23 00:34 to 12-24 10:10, 8 nodes: of 535
// foreign passes with no real input that read like bots, 292 came under a
// WAF mark and 23 under a vhost arm with two families and were never asked;
// in the same hours the wide rule would have asked 4 GR/CY passes, on
// webmail hosts. Everything else is the noctx rule's: the C6 skip, the
// key-only / ptr1 switches, never a reject (D5b); its asks are booked in the
// ask_clk ledger too, but not a marked client's (askBooked).
// HONEST LIMIT: under a rung mark, and on a vhost in lockdown, a verified
// good bot is not spared (confirmGoodBot, as for every other ask there).
func noCtxWideOnly(s ChallengeSolve) bool {
	return s.V2Grain != v2GrainUnsolicited && s.V2Grain != v2GrainAll
}

// confirmAskByNoCtx reports whether the noctx rule asks this solve: armed
// (CHALLENGE_V2_ASK_NOCTX, and _WIDE for the grains only it covers) and its
// reading holds (noCtxRuleFires).
func confirmAskByNoCtx(s ChallengeSolve) bool {
	return askNoCtxOn.Load() && (askNoCtxWideOn.Load() || !noCtxWideOnly(s)) && noCtxRuleFires(s)
}

// askBooked reports whether an ordinary or noctx ask counts in the vhost's
// ask_clk ledger. A wide ask under a rung mark does not: a WAF or traffic rule
// marked that client, not the vhost, and its unclicked asks must not drain
// the click share the C6 skip reads for the vhost's visitors.
func askBooked(s ChallengeSolve) bool {
	return confirmAskOrdinaryCtx(s) || (confirmAskByNoCtx(s) && s.V2Grain != v2GrainMark)
}

// askNoCtxWould / askNoCtxWouldWide are the ask_noctx= values of a pass the
// noctx rule would have asked: under the grains CHALLENGE_V2_ASK_NOCTX covers,
// or under one that needs _WIDE on beside it.
const (
	askNoCtxWould     = "would"
	askNoCtxWouldWide = "would_wide"
)

// askNoCtxWouldOf is the ask_noctx= value for a pass noCtxRuleFires holds for
// and the armed switches do not ask.
func askNoCtxWouldOf(s ChallengeSolve) string {
	if noCtxWideOnly(s) {
		return askNoCtxWouldWide
	}
	return askNoCtxWould
}

// AskNoCtxSuffix renders " ask_noctx=would" (or would_wide) on a pass the
// noctx rule would have asked, "" otherwise.
func (s ChallengeSolve) AskNoCtxSuffix() string {
	if s.AskNoCtx == "" {
		return ""
	}
	return " ask_noctx=" + s.AskNoCtx
}

// ConfigureChallengeV2AskUAStack applies CHALLENGE_V2_ASK_UA_STACK (every
// reload): the ua_stack member asks (challenge_ua_stack.go).
func ConfigureChallengeV2AskUAStack(on bool) { askUAStackOn.Store(on) }

// confirmAskByUAStack reports whether the ua_stack member asks this solve:
// armed (CHALLENGE_V2_CONFIRM_ASK and CHALLENGE_V2_ASK_UA_STACK), a web solve
// not already confirmed, and ua_stack among its would_ask members. Its own
// rule, like group's: the pair, not the vhost, is the suspect (the farm's
// Safari-UA passes came on people's vhosts and on the unsolicited grain,
// which carry no ask_ctx), a key-only or ptr1 solve is asked whatever C2 /
// _PTR1 say, the C6 skip never spares it, an ask only it makes is not
// booked in the vhost's ask_clk ledger, and its re-post needs the button's click (uaStackAsked).
// Still never a reject (D5b): the click passes.
func confirmAskByUAStack(s ChallengeSolve) bool {
	return confirmAskOn.Load() && askUAStackOn.Load() && s.Scope == "web" && s.V2Confirm == "" &&
		hasAskMember(s.WouldAsk, wouldAskUAStackMember)
}

// askByOf names the rules that ask this solve, "+"-joined (ask_by=, log
// only; the C4 read, challengeasks): ordinary (the members on a suspect
// vhost), noctx (the members with no ask_ctx, confirmAskByNoCtx; noctx_wide
// under a grain only the wide rule covers), each unless the C6 skip spared it (clkSkip); group, ua_stack.
func askByOf(s ChallengeSolve, clkSkip bool) string {
	var by []string
	if confirmAskOrdinaryCtx(s) && !clkSkip {
		by = append(by, "ordinary")
	}
	if confirmAskByNoCtx(s) && !clkSkip {
		if noCtxWideOnly(s) {
			by = append(by, "noctx_wide")
		} else {
			by = append(by, "noctx")
		}
	}
	if confirmAskByGroup(s) {
		by = append(by, wouldAskGroupMember)
	}
	if confirmAskByUAStack(s) {
		by = append(by, wouldAskUAStackMember)
	}
	return strings.Join(by, "+")
}

// confirmAskCtxFree reports an ask by a member with its own rule (no
// ask_ctx): group or ua_stack.
func confirmAskCtxFree(s ChallengeSolve) bool {
	return confirmAskByGroup(s) || confirmAskByUAStack(s)
}

// ConfigureChallengeV2AskGroup applies CHALLENGE_V2_ASK_GROUP (every
// reload): the group member asks (G2, docs/challenge-arming.md §4.4).
func ConfigureChallengeV2AskGroup(on bool) { askGroupOn.Store(on) }

// confirmAskByGroup reports whether the group member asks this solve (G2):
// armed (CHALLENGE_V2_CONFIRM_ASK and CHALLENGE_V2_ASK_GROUP), a web solve not
// already confirmed, and group among its would_ask members. Unlike the other
// members it reads no ask_ctx (the group, not the vhost, is the suspect: a
// farm's group asks on a people's vhost too), and it asks a key-only or
// ptr1 solve whatever CHALLENGE_V2_ASK_KEY / _PTR1 say (251 of the 307
// group passes in the G1 read were one synthetic pointer event). The ask_clk
// skip (C6) does not apply to it either (the caller): a people's vhost whose
// asks are clicked is exactly where a farm group's member must not pass
// unasked. Still never a reject (D5b): the click passes.
func confirmAskByGroup(s ChallengeSolve) bool {
	return confirmAskOn.Load() && askGroupOn.Load() && s.Scope == "web" && s.V2Confirm == "" &&
		hasAskMember(s.WouldAsk, wouldAskGroupMember)
}

// hasAskMember reports whether a would_ask value names the member.
func hasAskMember(wouldAsk, member string) bool {
	for _, m := range strings.Split(wouldAsk, "+") {
		if m == member {
			return true
		}
	}
	return false
}

// ConfigureChallengeV2AskMembers applies CHALLENGE_V2_ASK_TZ and
// CHALLENGE_V2_ASK_DEVNETS (every reload).
func ConfigureChallengeV2AskMembers(tz, devNets bool) {
	askTZOn.Store(tz)
	askDevNetsOn.Store(devNets)
}

// ConfigureChallengeV2AskRules applies CHALLENGE_V2_ASK_KEY,
// CHALLENGE_V2_ASK_RESOLVE and CHALLENGE_V2_ASK_CLK_SKIP (every reload).
func ConfigureChallengeV2AskRules(key, resolve, clkSkip bool) {
	askKeyOn.Store(key)
	askResolveOn.Store(resolve)
	askClkSkipOn.Store(clkSkip)
}

// ConfigureChallengeV2AskPtr1 applies CHALLENGE_V2_ASK_PTR1 (every reload):
// a one-pointermove, no-movement solve (would_ask_in=ptr1) asked like a no-input
// one. Off by default: the line is written either way.
func ConfigureChallengeV2AskPtr1(on bool) { askPtr1On.Store(on) }

// askMembersQualify reports whether the would_ask members ask: any member
// without a switch of its own, or one whose switch is on (re_solve:
// CHALLENGE_V2_ASK_RESOLVE, tz_off: _TZ, dev_nets_desk: _DEVNETS).
func askMembersQualify(wouldAsk string) bool {
	for _, m := range strings.Split(wouldAsk, "+") {
		switch m {
		case "":
		case wouldAskReSolveMember:
			if askResolveOn.Load() {
				return true
			}
		case wouldAskTZOffMember:
			if askTZOn.Load() {
				return true
			}
		case wouldAskDevNetsMember:
			if askDevNetsOn.Load() {
				return true
			}
		case wouldAskGroupMember, wouldAskUAStackMember:
			// ask only through their own rules (confirmAskByGroup,
			// confirmAskByUAStack: no ask_ctx); as ordinary members they
			// qualify nothing
		default:
			return true
		}
	}
	return false
}

// askCtxQualifies reports whether an ask_ctx makes the vhost suspect: auto,
// farm or join (orph and dc never).
func askCtxQualifies(ctx string) bool {
	for _, c := range strings.Split(ctx, "+") {
		switch c {
		case "auto", "farm", "join":
			return true
		}
	}
	return false
}

// confirmAskRequired reports whether the would_ask rule asks this solve:
// armed, a would_ask line with a member that asks (askMembersQualify), a
// qualifying ask_ctx, a key-only reading only with CHALLENGE_V2_ASK_KEY on,
// and a ptr1 reading (one zero-movement pointermove) only with
// CHALLENGE_V2_ASK_PTR1 on. The ask_clk skip (C6) is the caller's: it reads
// the vhost's ledger. would_ask is written only on a passing web solve with
// no pointer or touch input (ptr1 aside) that is not waived or confirmed
// (observeWouldAsk), so those are never asked; a crawler is exempt only
// verified (confirmGoodBot, at the caller).
func confirmAskRequired(s ChallengeSolve) bool {
	return confirmAskCtxFree(s) || confirmAskOrdinary(s)
}

// confirmAskOrdinary is the would_ask rule without the group and ua_stack
// members: the ordinary members on a suspect vhost (confirmAskOrdinaryCtx),
// or, with CHALLENGE_V2_ASK_NOCTX, from two families with no ask_ctx under
// the unsolicited or all grain, or any with _WIDE (confirmAskByNoCtx). An ask only the group or
// ua_stack member makes is not booked in the vhost's ask_clk ledger (the
// caller): a farm group's unclicked asks on a people's vhost must not drain
// the click share the C6 skip reads for everyone else.
func confirmAskOrdinary(s ChallengeSolve) bool {
	return confirmAskOrdinaryCtx(s) || confirmAskByNoCtx(s)
}

// confirmAskOrdinaryCtx is the ordinary members on a suspect vhost.
func confirmAskOrdinaryCtx(s ChallengeSolve) bool {
	return confirmAskOn.Load() && s.Scope == "web" && s.V2Confirm == "" &&
		askMembersQualify(s.WouldAsk) && (!s.WouldAskKeyOnly || askKeyOn.Load()) &&
		(!s.WouldAskPtr1 || askPtr1On.Load()) && askCtxQualifies(s.AskCtx)
}

// groupAsked remembers the (ip, host, PoW) of each ask the group member
// made, for as long as its re-post can come: that re-post must carry the
// button's click (X-CFM-Click), whatever input it reports. The group is not
// recomputed on the re-post: its key reads fields (screen, fonts, canvas,
// time zone) filled only later in the verify, and a client could change
// them on the re-post to leave the group. Full store: an ask not remembered
// has its re-post read as an ordinary ask's (as before G2), logged once.
var groupAsked = pairTTLStore[struct{}]{
	m:          map[string]time.Time{},
	ttl:        confirmTokenTTL + confirmAskPowSlack,
	maxKeys:    50000,
	sweepEvery: 5 * time.Second,
	fullMsg:    "[challenge] group ask store full (%d): a group ask's re-post is read as an ordinary ask's",
}

// uaStackAsked is groupAsked for the ua_stack member: its re-post needs the
// click whatever input it reports (a new connection could carry another
// JA4).
var uaStackAsked = pairTTLStore[struct{}]{
	m:          map[string]time.Time{},
	ttl:        confirmTokenTTL + confirmAskPowSlack,
	maxKeys:    50000,
	sweepEvery: 5 * time.Second,
	fullMsg:    "[challenge] ua_stack ask store full (%d): a ua_stack ask's re-post is read as an ordinary ask's",
}

func noteUAStackAsked(ip, host, powTok string) {
	uaStackAsked.put(confirmAskedKey(ip, host, powTok), struct{}{}, time.Now())
}

// wasUAStackAsked reports whether this PoW's ask was the ua_stack member's.
func wasUAStackAsked(ip, host, powTok string) bool {
	_, ok := uaStackAsked.get(confirmAskedKey(ip, host, powTok), time.Now())
	return ok
}

func noteGroupAsked(ip, host, powTok string) {
	groupAsked.put(confirmAskedKey(ip, host, powTok), struct{}{}, time.Now())
}

// wasGroupAsked reports whether this PoW's ask was the group member's.
func wasGroupAsked(ip, host, powTok string) bool {
	_, ok := groupAsked.get(confirmAskedKey(ip, host, powTok), time.Now())
	return ok
}

// confirmAsked remembers the (ip, host, PoW) of each would_ask ask that
// reached the withheld stream's readers, for as long as a click of that PoW
// can come (a token-less re-ask of the PoW, up to the PoW's own lifetime
// later, mints a token that lives confirmTokenTTL), so the click that follows
// is not folded a second time by the per-solve evidence readers: the
// challenge score would add the same PoW's delta twice (a person who
// clicks on a farm-marked vhost, sharing the farm's fingerprint, could read
// as would_deny), and Signal L would count two solves. The solver-farm
// detector still counts both (its solves-per-IP drifts toward a person's,
// harmless). Full store: a pair not remembered is folded twice, as before.
var confirmAsked = pairTTLStore[struct{}]{
	m:          map[string]time.Time{},
	ttl:        confirmTokenTTL + confirmAskPowSlack,
	maxKeys:    50000,
	sweepEvery: 5 * time.Second,
	fullMsg:    "[challenge] would_ask ask store full (%d): a click after an ask may be folded twice by the evidence readers",
}

// confirmAskPowSlack covers a re-ask of the same PoW: the PoW lives
// defaultPowTTL (an operator can raise it), plus a margin.
const confirmAskPowSlack = 10 * time.Minute

func noteConfirmAsked(ip, host, powTok string) {
	confirmAsked.put(confirmAskedKey(ip, host, powTok), struct{}{}, time.Now())
}

func confirmAskedKey(ip, host, powTok string) string {
	return challengeV2MarkKey(ip, host) + "|" + powTok
}

// confirmAskEchoed reports (and forgets) whether the would_ask ask of this
// PoW reached the withheld stream's readers. An ask the stream dropped (its
// hourly dedup, no subscriber) is not remembered, so its click is folded.
func confirmAskEchoed(ip, host, powTok string) bool {
	key := confirmAskedKey(ip, host, powTok)
	_, ok := confirmAsked.get(key, time.Now())
	confirmAsked.delete(key)
	return ok
}
