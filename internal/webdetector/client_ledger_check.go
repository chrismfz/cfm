package webdetector

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"strings"
	"time"
)

// The challenge half of a client ledger line (2026-12-26, SHADOW;
// client_ledger.go, docs/challenge-arming.md §6.0): what the visit's
// challenges ended in, and what the challenge page read of the browser, next
// to what the edge read of its connection and requests. Before it, a replay
// joined the two logs by ip, host and time.
//
// bookOutcome (challenge_outcome.go) hands every scored web-scope outcome
// here. A panel verify is left out: the ledger's key has no port, so it would
// land on the web visit. An outcome of a client the ledger holds no visit for
// (refused by a cap, or written between the page and its verify) opens none:
// it is counted, on a line with "verifies_no_visit".
//
// It decides nothing. The page readings are the client's own words: a farm
// can send any of them.
//
//	chk             on a line whose visit had an outcome
//	  at last       the first and the last outcome's time
//	  asks rejects solves  the outcomes: Continue button asks, refusals and
//	                unsolicited withholds, clearances (always written)
//	  solves_in     of the solves, those with real input (HasRealInput)
//	  clicks        of the solves, those after the Continue button
//	  out           the last outcome: ask, reject or solve
//	Everything below is the LAST outcome's, absent when it was not reported
//	or not read (an under-attack ask is booked before the tz … voices_os
//	readings are taken):
//	  grain src     the v2 arm's grain, the sources that challenged ("-": none)
//	  by            what asked for the click (confirm=): fallback, would_ask;
//	                ask_by, its rules
//	  resc waived   v2_rescued / v2_waived, under an arm only, as on the line
//	  ms            issue to submit, ms
//	  in            input: some, or none (all three counts reported 0)
//	  hs tells sig  the score, its tells, the page's numbers (payload.sig)
//	  nopl          the verify carried no page report
//	  gpu gpu_h     the WebGL renderer's maker (gpuClass) and an 8-hex hash
//	                of its name: two clients with one hash name one renderer
//	  tz tz_cc lang lang_hdr ua_ch scr cvh fnt fnt_os voices voices_os
//	                challenge_v2_consistency.go's and challenge_v2_pixel.go's
//	                readings, as on the challenges line
//	  tls           the TLS id (tls=) of the verify's connection
//	  group         would_group
//	  ref           the page's reference: the challenges line of the same
//	                outcome carries it too

// checkLine is the "chk" object; the visit holds it as it will be written.
type checkLine struct {
	At       string `json:"at"`
	Last     string `json:"last"`
	Asks     int32  `json:"asks"`
	Rejects  int32  `json:"rejects"`
	Solves   int32  `json:"solves"`
	SolvesIn int32  `json:"solves_in"`
	Clicks   int32  `json:"clicks"`
	Out      string `json:"out"`
	checkReading
}

// checkReading is one outcome's reading; the last one replaces the one before
// it whole, so a line never mixes two verifies.
type checkReading struct {
	Grain    string          `json:"grain,omitempty"`
	Src      string          `json:"src,omitempty"`
	By       string          `json:"by,omitempty"`
	AskBy    string          `json:"ask_by,omitempty"`
	Rescued  string          `json:"resc,omitempty"`
	Waived   string          `json:"waived,omitempty"`
	MS       int64           `json:"ms,omitempty"`
	In       string          `json:"in,omitempty"`
	HS       *int            `json:"hs,omitempty"`
	Tells    string          `json:"tells,omitempty"`
	Sig      json.RawMessage `json:"sig,omitempty"`
	NoPL     bool            `json:"nopl,omitempty"`
	GPU      string          `json:"gpu,omitempty"`
	GPUH     string          `json:"gpu_h,omitempty"`
	TZ       string          `json:"tz,omitempty"`
	TZCC     string          `json:"tz_cc,omitempty"`
	Lang     string          `json:"lang,omitempty"`
	LangHdr  string          `json:"lang_hdr,omitempty"`
	UACH     string          `json:"ua_ch,omitempty"`
	Scr      string          `json:"scr,omitempty"`
	CVH      string          `json:"cvh,omitempty"`
	Fnt      string          `json:"fnt,omitempty"`
	FntOS    string          `json:"fnt_os,omitempty"`
	Voices   string          `json:"voices,omitempty"`
	VoicesOS string          `json:"voices_os,omitempty"`
	TLS      string          `json:"tls,omitempty"`
	Group    string          `json:"group,omitempty"`
	Ref      string          `json:"ref,omitempty"`
}

// clientLedgerSrcMax bounds src (a rule source carries its id).
const clientLedgerSrcMax = 160

// noteOutcome files one verify outcome on the client's open visit.
func (l *clientLedgerT) noteOutcome(kind outcomeKind, s *ChallengeSolve, sig *humanitySignals, at time.Time) {
	host := normalizeHost(s.Host)
	if !clientLedgerOn.Load() || s.Scope != "web" || host == "" || s.IP == "" {
		return
	}
	r := checkReadingOf(s, sig) // outside the lock
	ts := at.UTC().Format(time.RFC3339)
	key := clientKey{host, s.IP}
	sh := l.shard(key)
	sh.mu.Lock()
	v := sh.visits[key]
	if v == nil {
		sh.mu.Unlock()
		l.checkNoVisit.Add(1)
		if kind == outcomeSolved { // the client did solve (client_repeat.go)
			clientRepeat.note(s.IP, at, at, true, s.HasRealInput())
		}
		return
	}
	defer sh.mu.Unlock()
	if v.chk == nil {
		v.chk = &checkLine{At: ts}
	}
	c := v.chk
	c.Last, c.checkReading = ts, r
	switch kind {
	case outcomeAsked:
		c.Asks++
		c.Out = "ask"
	case outcomeRejected:
		c.Rejects++
		c.Out = "reject"
	case outcomeSolved:
		c.Solves++
		c.Out = "solve"
		if s.HasRealInput() {
			c.SolvesIn++
		}
		if s.V2Confirm == confirmClicked {
			c.Clicks++
		}
	}
}

func checkReadingOf(s *ChallengeSolve, sig *humanitySignals) checkReading {
	r := checkReading{
		Grain: s.V2Grain, Src: strings.Clone(cutUTF8(s.SrcValue(), clientLedgerSrcMax)), AskBy: s.AskBy, Waived: s.V2Waived,
		TZ: s.TZ, TZCC: s.TZCC, Lang: s.Lang, LangHdr: s.LangHdr, UACH: s.UACH, Scr: s.Scr,
		CVH: s.CVH, Fnt: s.Fnt, FntOS: s.FntOS, Voices: s.Voices, VoicesOS: s.VoicesOS,
		TLS: s.TLSFP, Group: s.WouldGroup, Ref: strings.Clone(s.Ref),
	}
	if s.V2Grain != "" {
		r.Rescued = s.V2Rescued
	}
	switch {
	case s.ConfirmFallback:
		r.By = "fallback"
	case s.ConfirmByAsk:
		r.By = "would_ask"
	}
	if ms, ok := s.SolveLatencyMS(); ok {
		r.MS = ms
	}
	if s.HasRealInput() {
		r.In = "some"
	} else if reportedNoInput(sig) {
		r.In = "none"
	}
	if s.HumanityScored {
		r.NoPL = s.HumanityNoPayload
		// no report and no tell is "nothing reported", not a clean 0 (hs=-)
		if !s.HumanityNoPayload || s.HumanityScore != 0 {
			hs := s.HumanityScore
			r.HS, r.Tells = &hs, s.HumanityTells
		}
	}
	if m := s.signalMap(); m != nil {
		if b, err := json.Marshal(m); err == nil {
			r.Sig = b
		}
	}
	if sig != nil && sig.GLR != "" {
		r.GPU, r.GPUH = gpuClass(sig.GLR), gpuHash(sig.GLR)
	}
	return r
}

// gpuMakers names a WebGL renderer's maker by a word in it, in match order.
var gpuMakers = []struct{ mark, class string }{
	{"nvidia", "nvidia"}, {"geforce", "nvidia"},
	{"radeon", "amd"}, {"amd", "amd"},
	{"intel", "intel"}, {"apple", "apple"},
	{"adreno", "adreno"}, {"mali", "mali"}, {"powervr", "powervr"}, {"xclipse", "xclipse"},
}

// gpuClass is a renderer's maker: "software" for a software renderer
// (softwareRendererFamily, the scorer's own test), "other" when no word
// matches. A word, never the client's string.
func gpuClass(glr string) string {
	if softwareRendererFamily(glr) != "" {
		return "software"
	}
	glr = strings.ToLower(glr)
	for _, m := range gpuMakers {
		if strings.Contains(glr, m.mark) {
			return m.class
		}
	}
	return "other"
}

// gpuHash is a renderer name's 32-bit FNV-1a hash, 8 hex, the same on every
// node.
func gpuHash(glr string) string {
	h := fnv.New32a()
	h.Write([]byte(glr))
	return fmt.Sprintf("%08x", h.Sum32())
}
