package webdetector

import (
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The challenge page's pixel, the voices count and the PoW rate (2026-11-29):
// three more readings on the ChallengeV2 solve and reject lines, SCORED BY
// NOTHING, like the consistency readings (challenge_v2_consistency.go).
//
//   - px=1|0: whether the page's 1x1 image (GET /__cfm_verify?px=<the page's
//     PoW token>) was fetched before the verify. A farm that pays its
//     residential proxies by the byte blocks images; a browser fetches
//     them. Present only when the page reports it carries the pixel (pxv),
//     so a page served before the release never reads as px=0. Honest
//     limit: a farm that learns it fetches one 43-byte image on purpose.
//   - voices=N and voices_os=match|mismatch: speechSynthesis.getVoices()'s
//     count at POST time, and, for a Windows or desktop-Mac UA, whether it
//     is non-zero. The voices are part of the OS (SAPI on Windows, the
//     system voices on macOS), so a Windows VM or an RDP session has them
//     too; a headless Linux or a container has none. A browser that has not
//     finished loading its list reads 0: a population, never a verdict.
//   - pow_khs=N: 2^diff / solve_ms, the PoW's apparent rate in kH/s (the
//     expected attempts over the time from the page's token to the
//     verify). One solve's attempts are random, so it is a population
//     reading: many browser instances on one box solve slower than the
//     cores they claim (hc) explain. Absent without a solve time.
//
// Log lines only: not in the history payload, not in sig=.

const (
	pixelMaxTokenLen = 512
	pixelMaxEntries  = 65536
	pixelSweepGap    = 10 * time.Second
	voicesMax        = 1000
)

// pixelGIF is a transparent 1x1 GIF.
var pixelGIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
}

// pixelTracker remembers which PoW tokens' pixels were fetched, by a hash of
// the token, for the token's lifetime, under one budget.
type pixelTracker struct {
	mu        sync.Mutex
	seen      map[[16]byte]time.Time
	lastSweep time.Time
}

var challengePixels pixelTracker

func pixelKey(tok string) [16]byte {
	sum := sha256.Sum256([]byte(tok))
	var k [16]byte
	copy(k[:], sum[:16])
	return k
}

// validPixelToken reports a plausible PoW token: base64url, bounded.
func validPixelToken(s string) bool {
	if s == "" || len(s) > pixelMaxTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '=') {
			return false
		}
	}
	return true
}

// mark records a fetch of tok's pixel at now (ttl: how long it is kept).
// At the budget, expired entries are swept at most once per pixelSweepGap; a
// mark that still finds no room is dropped (its verify then reads px=0).
func (t *pixelTracker) mark(tok string, now time.Time, ttl time.Duration) {
	k := pixelKey(tok)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = make(map[[16]byte]time.Time)
	}
	if _, ok := t.seen[k]; !ok && len(t.seen) >= pixelMaxEntries {
		if now.Sub(t.lastSweep) >= pixelSweepGap {
			for key, exp := range t.seen {
				if now.After(exp) {
					delete(t.seen, key)
				}
			}
			t.lastSweep = now
		}
		if len(t.seen) >= pixelMaxEntries {
			return
		}
	}
	t.seen[k] = now.Add(ttl)
}

// fetched reports whether tok's pixel was fetched and has not expired.
func (t *pixelTracker) fetched(tok string, now time.Time) bool {
	k := pixelKey(tok)
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.seen[k]
	return ok && !now.After(exp)
}

func (t *pixelTracker) reset() {
	t.mu.Lock()
	t.seen, t.lastSweep = nil, time.Time{}
	t.mu.Unlock()
}

// servePixel answers GET /__cfm_verify?px=<token>: records the fetch and
// returns the GIF, never cached. A malformed token is answered the same and
// recorded nowhere, so the response says nothing.
func servePixel(w http.ResponseWriter, r *http.Request) {
	if tok := r.URL.Query().Get("px"); validPixelToken(tok) {
		challengePixels.mark(tok, time.Now(), defaultPowConfig().TTL)
	}
	w.Header().Set("Content-Type", "image/gif")
	setNoStore(w.Header())
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(pixelGIF)
}

// isPixelRequest reports a pixel fetch: a GET or HEAD carrying px.
func isPixelRequest(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Has("px")
}

// observePixelEtc fills px, voices / voices_os and pow_khs at the verify
// outcome. powTok is the verify's PoW token.
func (s *ChallengeSolve) observePixelEtc(sig *humanitySignals, powTok string, now time.Time) {
	if sig != nil && sig.PXV != nil && *sig.PXV == 1 {
		if challengePixels.fetched(powTok, now) {
			s.PX = "1"
		} else {
			s.PX = "0"
		}
	}
	if sig != nil && sig.VC != nil {
		s.Voices = strconv.Itoa(*sig.VC)
		if uaClaimsWindows(s.UA) || uaClaimsDesktopMac(s.UA) {
			if *sig.VC > 0 {
				s.VoicesOS = "match"
			} else {
				s.VoicesOS = "mismatch"
			}
		}
	}
	if s.SolveMS > 0 && s.Diff > 0 && s.Diff < 40 {
		khs := float64(uint64(1)<<uint(s.Diff)) / float64(s.SolveMS)
		s.PowKHS = sigString(sigRound(khs, 1))
	}
}

// PixelSuffix renders " px= voices= voices_os= pow_khs=", each when known; ""
// for an unscored solve.
func (s ChallengeSolve) PixelSuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var b strings.Builder
	for _, kv := range [][2]string{{"px", s.PX}, {"voices", s.Voices}, {"voices_os", s.VoicesOS}, {"pow_khs", s.PowKHS}} {
		if kv[1] != "" {
			b.WriteString(" " + kv[0] + "=" + kv[1])
		}
	}
	return b.String()
}
