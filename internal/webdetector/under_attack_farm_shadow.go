package webdetector

import (
	"fmt"
	"sort"
	"strings"

	"cfm/internal/detectors/solverfarm"
	"cfm/internal/logging"
)

// The automatic-entry shadow for the under-attack confirm step
// (docs/targeted-challenge-design.md §4 "Entry" 2, increment S3). SHADOW ONLY:
// it logs what an automatic entry from a solver_farm finding would do and
// changes nothing. No state is entered, no challenge is armed, nothing is read
// back by a decision.
//
// The proposed entry: a solver_farm finding on a vhost where at least
// farmEntryOutAudPct % of the cluster's PASSED solves come from outside the
// node's audience (CHALLENGE_V2_CONFIRM_AUDIENCE, default GR,CY) at hs 0 or
// 60-99, the readings a solving farm passes with. The audience test is what
// keeps a Greek-audience finding (a coarse TLS bucket's Greek visitors at hs 0)
// from ever qualifying, and the reads of this line check that it never does.
//
// One line per finding with a humanity summary, qualifying or not, so a read
// can try another threshold on the same lines:
//
//	[abuse-shadow] signal=would_enter_under_attack host=www.mathematica.gr reason=solver_farm would_enter=1 out_aud=89 out=267 n=300 truncated=0 aud=CY,GR cluster=cross_host fp=c28caa00 under_attack=manual
//
// Limits, all of which make out_aud a FLOOR of what the confirm would see:
//   - a datacenter ASN inside the audience is outside it for the confirm
//     (DatacenterClass), but the finding's evidence records carry no ASN, so
//     here it counts as inside;
//   - a solve with no country counts in n only;
//   - on truncated=1 the counts are of a sample (an evidence cap dropped
//     records inside the window).
//
// under_attack= is the vhost's state when the line was written (manual = an
// operator override, auto = the detector's own state, none), so a read can
// set apart the findings an entry would have changed.

// farmEntryOutAudPct is the proposed entry threshold (design §4: ">= 80 % of
// its passed solves outside the audience set, at hs 0 or 60-99").
const farmEntryOutAudPct = 80

// farmOutAudience returns how many of the summary's passed solves are outside
// aud at hs 0 or 60-99, and that count as a percent of all its passed solves
// (rounded down, so a line never reads 80 for 79.9). n == 0 gives 0, 0.
func farmOutAudience(h *solverfarm.HumanitySummary, aud map[string]bool) (out, pct int) {
	if h == nil || h.N <= 0 {
		return 0, 0
	}
	for cc, c := range h.QualByCountry {
		if !aud[strings.ToUpper(cc)] {
			out += c
		}
	}
	return out, out * 100 / h.N
}

// confirmAudienceSnapshot returns the node's confirm audience
// (CHALLENGE_V2_CONFIRM_AUDIENCE) and whether host is under attack now
// ("manual", "auto" or "none"; "none" too when the tracker is unwired).
func confirmAudienceSnapshot(host string) (map[string]bool, string) {
	challengeConfirm.mu.RLock()
	aud, attack := challengeConfirm.audience, challengeConfirm.attack
	challengeConfirm.mu.RUnlock()
	state := "none"
	if attack != nil {
		if manual, auto := attack(normalizeHost(host)); manual {
			state = "manual"
		} else if auto {
			state = "auto"
		}
	}
	return aud, state
}

// audienceLabel renders an audience set for the line: sorted, comma-joined,
// "none" when empty.
func audienceLabel(aud map[string]bool) string {
	if len(aud) == 0 {
		return "none"
	}
	ccs := make([]string, 0, len(aud))
	for cc := range aud {
		ccs = append(ccs, cc)
	}
	sort.Strings(ccs)
	return strings.Join(ccs, ",")
}

// logFarmEntryShadow writes the S3 line for one finding. Gated by
// ABUSE_SHADOW like every abuse-shadow line; a finding without a humanity
// summary (no evidence record covered its cluster) writes nothing.
func (e *Engine) logFarmEntryShadow(f solverfarm.Finding) {
	if e == nil || !e.cfg.AbuseShadow {
		return
	}
	aud, state := confirmAudienceSnapshot(f.Host)
	if line := farmEntryShadowLine(f, aud, state); line != "" {
		logging.LogfABUSESHADOW("%s", line)
	}
}

// farmEntryShadowLine renders the S3 line ("" when the finding has no
// humanity summary or an empty one).
func farmEntryShadowLine(f solverfarm.Finding, aud map[string]bool, state string) string {
	h := f.Humanity
	if h == nil || h.N <= 0 {
		return ""
	}
	out, pct := farmOutAudience(h, aud)
	would := 0
	if pct >= farmEntryOutAudPct {
		would = 1
	}
	trunc := 0
	if h.Truncated {
		trunc = 1
	}
	fp := h.Fingerprint
	if fp == "" {
		fp = "-"
	}
	return fmt.Sprintf("[abuse-shadow] signal=would_enter_under_attack host=%s reason=solver_farm would_enter=%d out_aud=%d out=%d n=%d truncated=%d aud=%s cluster=%s fp=%s under_attack=%s",
		normalizeHost(f.Host), would, pct, out, h.N, trunc, audienceLabel(aud), h.Cluster, fp, state)
}
