package webdetector

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/firewall"
)

// The challenge page's pixel, the voices count and the PoW rate (2026-11-29):
// three more readings on the ChallengeV2 solve and reject lines, SCORED BY
// NOTHING, like the consistency readings (challenge_v2_consistency.go).
//
//   - px=1|0: whether the page's 1x1 image (GET /__cfm_verify?px=1, keyed
//     on the cfm_chal cookie, the UA and the client) was fetched before the
//     verify. A farm that pays its residential proxies by the byte blocks
//     images; a browser fetches them. Present only when the page reports it
//     carries the pixel (pxv), so a page served before the release never
//     reads as px=0, and absent when the tracker dropped a mark for the
//     verify's client (its cap) or for anyone (the budget) within pixelTTL:
//     a dropped mark is not reported, never a fabricated 0. The page waits
//     for the image (at most 300 ms) before the POST. Honest limits: a farm
//     that learns it fetches one 43-byte image on purpose; a CDN rule that
//     caches despite no-store answers the image itself (every proxied
//     visitor of that vhost then reads 0: a vhost-wide pattern, not one
//     client's).
//   - voices=N and voices_os=match|mismatch|unknown: speechSynthesis.
//     getVoices()'s count at POST time, and, for a Windows or desktop-Mac
//     UA, whether it is non-zero: mismatch only when the page saw the list
//     finish loading (vl) and it was empty, unknown when it never saw it
//     load. The voices are part of the OS (SAPI on Windows, the
//     system voices on macOS), so a Windows VM or an RDP session has them
//     too; a headless Linux or a container has none. A browser that has not
//     finished loading its list reads 0: a population, never a verdict.
//     Firefox's resistFingerprinting sends a Windows UA on every OS and may
//     list no voices: a population that reads mismatch without a farm.
//   - pow_khs=N: 2^diff / solve_ms, the PoW's apparent rate in kH/s (the
//     expected attempts over the time from the page's token to the
//     verify, the page's delivery included). One solve's attempts are
//     random, so it is a population reading. The page's PoW is one thread,
//     so the rate does not scale with hc: contention shows only once a
//     box runs more browser instances than it has cores. The time includes the page load, and
//     a hidden tab (hid:1 in sig=) is throttled, so read it with both.
//     Absent without a solve time.
//
// Log lines only: not in the history payload, not in sig=.

const (
	pixelMaxCookieLen = 512
	pixelMaxEntries   = 65536
	pixelSweepGap     = 10 * time.Second
	voicesMax         = 1000
)

// pixelGIF is a transparent 1x1 GIF.
var pixelGIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
}

// pixelTracker remembers whose pixel was fetched: a hash of the page's
// cfm_chal cookie, the UA and the client (pixelRequestKey; the verify asks
// with the same three), kept for pixelTTL, under one budget and a
// per-client cap (an IPv6 client is its /64, firewall.CountKey), so one
// client flooding the endpoint holds at most pixelPerIPMax entries and
// cannot crowd everyone else's out. A mark it drops is remembered
// (cappedUntil for the client, fullUntil for the budget) so the verify
// reports px as unknown rather than 0.
type pixelTracker struct {
	mu          sync.Mutex
	seen        map[[16]byte]pixelEntry
	perIP       map[string]int
	cappedUntil map[string]time.Time
	fullUntil   time.Time
	lastSweep   time.Time
}

type pixelEntry struct {
	exp time.Time
	ip  string
}

const pixelPerIPMax = 16

var challengePixels pixelTracker

// pixelTTL is how long a fetch is remembered: the PoW token's life, or the
// confirm step's if longer (a confirm re-post reads px too).
func pixelTTL() time.Duration {
	return max(defaultPowConfig().TTL, confirmTokenTTL)
}

// pixelRequestKey is the key of a request's pixel: its cfm_chal cookie, UA
// and client (firewall.CountKey of the address: an IPv6 client is its /64,
// so a privacy-address change between the page and the verify keeps the
// key); ok=false without the cookie or an address. ip is that client key.
func pixelRequestKey(r *http.Request) (k [16]byte, ip string, ok bool) {
	c, err := r.Cookie("cfm_chal")
	if err != nil || c.Value == "" || len(c.Value) > pixelMaxCookieLen {
		return k, "", false
	}
	addr := clientIP(r)
	if addr == nil {
		return k, "", false
	}
	ip = firewall.CountKey(addr.String())
	sum := sha256.Sum256([]byte(c.Value + "\x00" + r.UserAgent() + "\x00" + ip))
	copy(k[:], sum[:16])
	return k, ip, true
}

// mark records a fetch for k from client ip at now. At the budget or the
// client's cap, expired entries are swept at most once per pixelSweepGap; a
// mark that still finds no room is dropped, and the drop remembered for ttl
// (the verify then reads px unknown, never 0).
func (t *pixelTracker) mark(k [16]byte, ip string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = make(map[[16]byte]pixelEntry)
		t.perIP = make(map[string]int)
		t.cappedUntil = make(map[string]time.Time)
	}
	if e, ok := t.seen[k]; ok {
		e.exp = now.Add(ttl)
		t.seen[k] = e
		return
	}
	if len(t.seen) >= pixelMaxEntries || t.perIP[ip] >= pixelPerIPMax {
		if now.Sub(t.lastSweep) >= pixelSweepGap {
			for key, e := range t.seen {
				if now.After(e.exp) {
					t.drop(key, e)
				}
			}
			for c, until := range t.cappedUntil {
				if now.After(until) {
					delete(t.cappedUntil, c)
				}
			}
			t.lastSweep = now
		}
		if len(t.seen) >= pixelMaxEntries {
			t.fullUntil = now.Add(ttl)
			return
		}
		if t.perIP[ip] >= pixelPerIPMax {
			// A client is capped only while it holds pixelPerIPMax live
			// entries, so at most pixelMaxEntries/pixelPerIPMax are capped
			// per ttl; the sweep drops the expired ones.
			t.cappedUntil[ip] = now.Add(ttl)
			return
		}
	}
	t.seen[k] = pixelEntry{exp: now.Add(ttl), ip: ip}
	t.perIP[ip]++
}

func (t *pixelTracker) drop(k [16]byte, e pixelEntry) {
	delete(t.seen, k)
	if t.perIP[e.ip]--; t.perIP[e.ip] <= 0 {
		delete(t.perIP, e.ip)
	}
}

// fetched reports whether k's pixel (from client ip) was fetched and has not
// expired; known=false when it was not found while a mark may have been
// dropped (the client's cap or the budget, within the last ttl).
func (t *pixelTracker) fetched(k [16]byte, ip string, now time.Time) (got, known bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.seen[k]; ok && !now.After(e.exp) {
		return true, true
	}
	if now.Before(t.fullUntil) {
		return false, false
	}
	if until, ok := t.cappedUntil[ip]; ok && now.Before(until) {
		return false, false
	}
	return false, true
}

func (t *pixelTracker) reset() {
	t.mu.Lock()
	t.seen, t.perIP, t.cappedUntil = nil, nil, nil
	t.fullUntil, t.lastSweep = time.Time{}, time.Time{}
	t.mu.Unlock()
}

// servePixel answers GET /__cfm_verify?px=1: records the fetch under the
// request's key and returns the GIF, never cached. A request without a key
// is answered the same and recorded nowhere, so the response says nothing.
// The URL is the same on every page (no token in it), so it adds one path to
// the vhost's facet accounting, never one per page, and no secret reaches a
// log.
func servePixel(w http.ResponseWriter, r *http.Request) {
	if k, ip, ok := pixelRequestKey(r); ok {
		challengePixels.mark(k, ip, time.Now(), pixelTTL())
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

// isPixelURI is isPixelRequest for a logged request (method + request URI):
// a GET or HEAD of /__cfm_verify whose query carries px, in any position.
// An empty method (a log without one) reads by the URI alone.
func isPixelURI(method, uri string) bool {
	path, q, ok := strings.Cut(uri, "?")
	if !ok || path != verifyPath {
		return false
	}
	if method != "" && method != http.MethodGet && method != http.MethodHead {
		return false
	}
	v, _ := url.ParseQuery(q) // as r.URL.Query(): a bad pair is skipped
	return v.Has("px")
}

// observePixelVoicesPow fills px, voices / voices_os and pow_khs at the verify
// outcome (s.pxKey / s.pxIP: the verify request's pixelRequestKey).
func (s *ChallengeSolve) observePixelVoicesPow(sig *humanitySignals, now time.Time) {
	if sig != nil && sig.PXV != nil && *sig.PXV == 1 {
		got, known := challengePixels.fetched(s.pxKey, s.pxIP, now)
		switch {
		case !s.pxKeyOK:
			s.PX = "0" // no cookie: the page's pixel could not be recorded either
		case got:
			s.PX = "1"
		case known:
			s.PX = "0"
		}
	}
	if sig != nil && sig.VC != nil {
		s.Voices = strconv.Itoa(*sig.VC)
		if uaClaimsWindows(s.UA) || uaClaimsDesktopMac(s.UA) {
			switch {
			case *sig.VC > 0:
				s.VoicesOS = "match"
			case sig.VL != nil && *sig.VL == 1:
				// The list finished loading (voiceschanged fired) and is
				// empty: a Windows / Mac browser always has OS voices.
				s.VoicesOS = "mismatch"
			default:
				// Empty, and the page never saw the list load: Chrome
				// fills it asynchronously, so a fast POST reads 0 too.
				s.VoicesOS = "unknown"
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
