package webdetector

import (
	"strings"
	"sync/atomic"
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
// the country plays no part.
//
// Why (docs/abuse-defense-progress.md, 2026-12-02/03 reads): on 8 nodes in
// 24 h the rule would have asked 69 % of the c28caa00 / 9e4a75d5 / 95070673
// farm's passes and 19 of 280 people with real input (6.8 %: the members'
// readings recomputed on their solves; the line itself is never written on
// a solve with input, which is never asked). The operator chose the one
// rule: a click costs a person little, and whether a client clicks is
// itself the reading (the farm never clicked under `attack on`, people
// did).
//
// It runs after the corpus readings (observeCorpus), since would_ask reads
// them, and before the solve is published: an asked solve is not a solve
// (no clearance, no solve event, no history row), as on the under-attack
// step. Its line is result=v2_confirm confirm=would_ask with the would_ask=
// and ask_ctx= that asked.

var confirmAskOn atomic.Bool

// ConfigureChallengeV2ConfirmAsk applies CHALLENGE_V2_CONFIRM_ASK (every
// reload).
func ConfigureChallengeV2ConfirmAsk(on bool) { confirmAskOn.Store(on) }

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
// armed, a would_ask line with a member, a qualifying ask_ctx. would_ask is
// written only on a passing web solve with no trusted input that is not
// waived, confirmed or a crawler-looking PTR (observeWouldAsk), so those
// are never asked.
func confirmAskRequired(s ChallengeSolve) bool {
	return confirmAskOn.Load() && s.Scope == "web" && s.V2Confirm == "" &&
		s.WouldAsk != "" && askCtxQualifies(s.AskCtx)
}
