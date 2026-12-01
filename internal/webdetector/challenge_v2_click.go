package webdetector

import (
	"strconv"
	"strings"
)

// The confirm button's click readings (v2_clk=, 2026-12-01), LOG-ONLY and
// scored by nothing. The confirm step (challenge_confirm.go, and the Rung-1
// fallback, challenge_v2_fallback.go) shows one native button; its click is
// the one input the step asks for, and how it was made is read here so a
// week of clicks can say whether a scripted click looks different from a
// person's. No tell is written from these until the corpus says so (CLAUDE.md
// §6: a new tell is written from the corpus, never from memory), and none of
// them is ever read alone.
//
// The page sends them in the humanity body of the button's re-post only
// (cfmClkFields in the page script):
//
//   - t: ms from the button being shown to the click;
//   - mv: mouse moves on the page in that time (capped 10000);
//   - hv: ms from the first pointer over the button to the click (absent:
//     no pointer came over it, as for a script's click; a key press after
//     the pointer passed over the button carries it);
//   - dn: ms from the last pointer down on the button to the click;
//   - pt: the pointer type: m mouse, t touch, p pen, u unknown (a click with
//     no pointer down on the button), k a click with no pointer at all
//     (detail 0: Enter / Space, or an assistive-technology activation such
//     as VoiceOver or voice control; no position, so no dx/dy/sx/sy);
//   - dx / dy: where on the button, -100..100 from its centre along each
//     axis (a script that clicks an element's centre reads 0,0);
//   - sx / sy: the click's screen minus client position (the window's place
//     and its toolbar's height; a synthetic event often reads 0,0).
//
// Rendered v2_clk=t:…,mv:…,hv:…,dn:…,pt:…,dx:…,dy:…,sx:…,sy:… (only the keys
// reported) after v2_confirm= (and v2_confirm_shadow=) on a confirmed solve's line and in its history
// row (payload v2_clk: the v2_* family, withheld from scoped callers). The
// page is the client's: a signal-aware client can send any of these, so they
// say how a click looked, never that it was a person.

const (
	clickMaxMS   = 600000 // ten minutes: the confirm token lives far less
	clickMaxMV   = 10000
	clickMaxDXY  = 100
	clickMaxSXSY = 20000
)

// sanitizeClick drops click readings out of their range (absent, never a
// fabricated value), and pt outside its five letters.
func (s *humanitySignals) sanitizeClick() {
	for _, p := range []**int{&s.CKT, &s.CKHV, &s.CKDN} {
		if *p != nil && (**p < 0 || **p > clickMaxMS) {
			*p = nil
		}
	}
	if s.CKMV != nil && (*s.CKMV < 0 || *s.CKMV > clickMaxMV) {
		s.CKMV = nil
	}
	for _, p := range []**int{&s.CKDX, &s.CKDY} {
		if *p != nil && (**p < -clickMaxDXY || **p > clickMaxDXY) {
			*p = nil
		}
	}
	for _, p := range []**int{&s.CKSX, &s.CKSY} {
		if *p != nil && (**p < -clickMaxSXSY || **p > clickMaxSXSY) {
			*p = nil
		}
	}
	switch s.CKPT {
	case "", "m", "t", "p", "u", "k":
	default:
		s.CKPT = ""
	}
}

// clickReading is a payload's v2_clk value ("" when it carries none).
func clickReading(sig *humanitySignals) string {
	if sig == nil {
		return ""
	}
	var parts []string
	add := func(k string, v *int) {
		if v != nil {
			parts = append(parts, k+":"+strconv.Itoa(*v))
		}
	}
	add("t", sig.CKT)
	add("mv", sig.CKMV)
	add("hv", sig.CKHV)
	add("dn", sig.CKDN)
	if sig.CKPT != "" {
		parts = append(parts, "pt:"+sig.CKPT)
	}
	add("dx", sig.CKDX)
	add("dy", sig.CKDY)
	add("sx", sig.CKSX)
	add("sy", sig.CKSY)
	// mv alone is sent with every click; with nothing else the payload had
	// no click reading at all.
	if len(parts) == 0 || (len(parts) == 1 && sig.CKMV != nil) {
		return ""
	}
	return strings.Join(parts, ",")
}
