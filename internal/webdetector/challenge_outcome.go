package webdetector

import (
	"time"

	"cfm/internal/logging"
)

// One event per verify outcome (2026-12-26). The verify handler
// (challenge_server.go) decides what happens to a scored solve: ask for the
// click, refuse, or clear. bookOutcome is where that decision is written down:
// the reading fields, the challenges-log line, and every count, stream and
// hook that follows an outcome. The handler used to call each store by hand at
// each of its five outcomes, so a new store or a new outcome had to be added
// by hand in every place.
//
// A new store is one line here. A new outcome path calls bookOutcome and
// nothing else. TestVerify_OutcomeBooking pins what each outcome books.
//
// What stays in the handler, because it decides the answer or feeds the next
// one: the corpus readings, the cookie, the IP release, the confirm token, and
// the stores that remember an ask per PoW (askClicks, groupAsked, uaStackAsked,
// confirmAsked). A verify that fails before it is scored (a missing or bad
// token, PoW or cookie) has no ChallengeSolve and no outcome here:
// logVerifyReject books it.

type outcomeKind uint8

const (
	outcomeAsked    outcomeKind = iota // no clearance yet: click the Continue button
	outcomeRejected                    // refused, or withheld (the unsolicited grain)
	outcomeSolved                      // cleared
)

// bookOutcome books one verify outcome of s, decided at at. It sets the
// would_group, seg and fleet_clean readings of s, writes its line and feeds
// every reader. withheld reports that the withheld stream took it (an ask's
// click must then not be folded into the same readers again,
// noteConfirmAsked).
func bookOutcome(kind outcomeKind, s *ChallengeSolve, sig *humanitySignals, at time.Time) (withheld bool) {
	// The readings first: each says what the node knew before this outcome,
	// and the counts below change it.
	s.WouldGroup = wouldGroupOf(*s) // G1 shadow
	s.readSeg(at)                   // P10 shadow (challenge_seg_shadow.go)

	clientLedger.noteOutcome(kind, s, sig, at) // the client's visit line, log only

	switch kind {
	case outcomeAsked:
		logging.LogfCHALLENGES("%s", s.ConfirmLine())
		if s.Scope == "web" {
			vhostArms.noteVerify(s.Host, s.IP, armVerifyAsk) // arm ledger (humans lift)
		}
		noteFlowVerify(s, flowAsked, at)
		if s.ConfirmFallback {
			// The confirm fallback asks instead of refusing: its score failed.
			// It feeds neither the under-attack solve rate nor the withheld
			// stream, unlike the asks of a passing solve below.
			return false
		}
		recordConfirmAsked(*s)
		// The evidence readers (the solver-farm detector, the challenge score,
		// the cluster) still hear a would_ask ask: the farm's asks are never
		// clicked, and a detector that stopped hearing them would let its own
		// farm mark, one of the contexts that asks, lapse.
		return s.ConfirmByAsk && publishChallengeWithheldEvent(*s)

	case outcomeRejected:
		logging.LogfCHALLENGES("%s", s.RejectLine())
		if !s.onlyTargetedSrc() {
			asnRep.note(s.ASN, s.ASNName, s.IP, asnFarm, at) // ASN reputation (asn_rep.go)
		}
		noteChallengeGroupReject(*s, sig, at) // G0 groups
		noteFlowVerify(s, flowRejected, at)
		if s.Scope == "web" {
			vhostArms.noteVerify(s.Host, s.IP, armVerifyReject)
			noteFormArmVerify(s.IP, s.Host, formArmRejected) // form arm outcome, log only
		}
		// The durable challenge_v2_reject history row, which is what makes the
		// rung's false-positive rate queryable at all.
		if challengeV2RejectHook != nil {
			challengeV2RejectHook(*s)
		}
		// The evidence readers still hear an unsolicited withhold (the
		// solver-farm detector): a farm pre-solving on fresh IPs is what it
		// convicts. Not the solve stream: it cleared nothing.
		return s.V2Grain == v2GrainUnsolicited && publishChallengeWithheldEvent(*s)

	case outcomeSolved:
		input := s.HasRealInput()
		if s.Scope == "web" {
			reSolves.record(s.Host, s.IP, at) // re_solve: a clearance
			vhostArms.noteSolved(s.Host, s.IP, s.CountryISO)
			if s.V2Confirm == confirmClicked {
				vhostArms.noteVerify(s.Host, s.IP, armVerifyClick)
			}
			if input {
				noteFormArmVerify(s.IP, s.Host, formArmSolvedInput)
			} else {
				noteFormArmVerify(s.IP, s.Host, formArmSolvedNoInput)
			}
		}
		if input && !s.onlyTargetedSrc() {
			asnRep.note(s.ASN, s.ASNName, s.IP, asnPeople, at)
			if s.StrongInput {
				asnRep.note(s.ASN, s.ASNName, s.IP, asnStrong, at)
			}
		}
		publishChallengeSolveEvent(*s)
		noteChallengeGroupSolve(*s, sig, at)
		noteFlowVerify(s, flowSolved(s), at)
		if challengeSolvedHook != nil {
			challengeSolvedHook(*s) // writes the solved line and the history row
		} else {
			logging.LogfCHALLENGES("%s", s.SolvedLine())
		}
	}
	return false
}
