package webdetector

import (
	"strings"
)

// would_ask (2026-12-01), a LOG-ONLY shadow: on a PASSING web solve that
// reported no trusted input (no pointer, touch or key; hasTrustedInput, the
// confirm step's own test), the signals an automatic confirm step would read
// to decide whether to show the Continue button. It decides nothing, and the
// button is not shown because of it.
//
// Why: under an operator's `attack on` on www.mathematica.gr and
// mail.mathematica.gr (2026-12-01, 15:36-16:23), the c28caa00 farm was asked
// 325 times and never clicked, while every person asked clicked (11 of 11,
// and the 19 farm-fingerprint clicks were phones and desktops with a
// person's click readings). Asking every no-input solve costs a click to
// most of a site's own visitors (85 % of Greek solves have no input), so an
// automatic step must ask only where the signals say so. This line measures
// who that would be before anything is armed.
//
// Members, in render order (would_ask=a+b):
//   - hw: would_confirm=hw (a desktop claim, dm >= 32, no input reported);
//   - hs_add: a shadow-score member other than px_load_nofetch (hsAddCounts:
//     a CDN caching the pixel fires that one for every proxied visitor);
//   - res_x: a resource this browser fetched from another client (res= x);
//   - hs_mid: a humanity score of 1-99 (the scorer saw something, short of a
//     reject).
//
// Written when at least one member fired, so a read can test a one- or a
// two-member rule; the rule proposed for arming is two or more, never one.
// Never written on a solve with input, a waived good bot, a confirmed solve
// (it already clicked) or a panel solve. The country plays no part. The
// device-shape cluster (Signal L) is not a member yet: its ledger counts the
// solve after this line is written; its post_solve tag says it per solve.

// wouldAskMembers is THE list: name and the reading that fires it.
var wouldAskMembers = []struct {
	name  string
	fires func(s *ChallengeSolve) bool
}{
	{"hw", func(s *ChallengeSolve) bool { return s.WouldConfirm == "hw" }},
	{"hs_add", func(s *ChallengeSolve) bool { return hsAddCounts(s.HSAddBy) }},
	{"res_x", func(s *ChallengeSolve) bool { return strings.Contains(s.Res, "x") }},
	{"hs_mid", func(s *ChallengeSolve) bool {
		return s.HumanityScored && !s.HumanityNoPayload && s.HumanityScore >= 1 && s.HumanityScore <= 99
	}},
}

// observeWouldAsk fills WouldAsk at the verify outcome, after the shadow
// score, the resources and would_confirm it reads.
func (s *ChallengeSolve) observeWouldAsk(sig *humanitySignals, passed bool) {
	s.WouldAsk = ""
	if !passed || s.Scope != "web" || s.V2Waived != "" || s.V2Confirm != "" || hasTrustedInput(sig) {
		return
	}
	var by []string
	for _, m := range wouldAskMembers {
		if m.fires(s) {
			by = append(by, m.name)
		}
	}
	s.WouldAsk = strings.Join(by, "+")
}
