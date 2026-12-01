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
	"cfm/internal/ipkey"
)

// The challenge page's pixel, the voices count and the PoW rate (2026-11-29):
// three more readings on the ChallengeV2 solve and reject lines, SCORED BY
// NOTHING, like the consistency readings (challenge_v2_consistency.go).
//
//   - px=1|0: whether the page's 1x1 image (GET /__cfm_verify?m=1, keyed
//     on the cfm_chal cookie, the UA and the client) was fetched before the
//     verify. A farm that pays its residential proxies by the byte blocks
//     images; a browser fetches them. Present only when the page reports it
//     carries the pixel (pxv), so a page served before the release never
//     reads as px=0. The page reports the image as it saw it at the POST
//     (pxs: px_end=load|error|pending; no wait, which would land in
//     solve_ms and move the score's fast tell). px is absent whenever the
//     fetch is unknown:
//       - the tracker dropped a mark for the verify's client (its cap) or
//         for anyone (the budget) within pixelUnknownTTL (so a client passing many
//         solves through one address or /64 within pixelTTL (7 minutes), a proxy IP or a
//         NAT'd office, reads absent once capped);
//       - the page saw it pending (the GET may still be on its way) or
//         loaded although nothing was recorded (a daemon restart in
//         between, the tracker being memory only; a CDN answering the
//         image; another address family);
//       - within pixelUnknownTTL of this process's start (pixelSince);
//       - no key (a cookie past pixelMaxCookieLen).
//     px=0 is written only with px_end=error (the page's own view of a
//     failed image: a blocker, or its request failing; the daemon's own
//     429 marks the client capped, so that reads absent) or without the
//     page's report; a recorded fetch reads px=1 even under the cap, the
//     budget or the restart gate. The key is the
//     browser's cookie, shared by its tabs and later pages: px=1 means this
//     browser fetched the pixel within pixelTTL, not that this very page
//     did. Read px with px_end: most of the farm reading is there. Honest
//     limits: a farm that learns it fetches one 43-byte image on purpose;
//     a CDN rule that caches despite no-store answers the image itself
//     (every proxied visitor of that vhost reads absent with px_end=load:
//     a vhost-wide pattern); the cookie is not server-signed, so a few
//     thousand /64s can fill the budget and blind the reading node-wide
//     (every px absent, never 0; a client already recorded keeps px=1).
//   - voices=N and voices_os=match|mismatch|unknown: speechSynthesis.
//     getVoices()'s count at POST time, and, for a Windows or desktop-Mac
//     UA, whether it is non-zero: mismatch only when the page saw the list
//     finish loading (vl) and it was empty, unknown when it never saw it
//     load. The voices are part of the OS (SAPI on Windows, the
//     system voices on macOS), so a Windows VM or an RDP session has them
//     too; a headless Linux or a container has none. An empty list never
//     seen loading is no count (voices absent): a population, never a
//     verdict.
//     Firefox's resistFingerprinting sends a Windows UA on every OS and may
//     list no voices: a population that reads mismatch without a farm.
//   - pow_khs=N: 2^diff / solve_ms, the PoW's apparent rate in kH/s (the
//     expected attempts over the time from the page's token to the
//     verify, the page's delivery included). One solve's attempts are
//     random, so it is a population reading. The page's PoW is one thread,
//     so the rate does not scale with hc: contention shows only once a
//     box runs more browser instances than it has cores. The time
//     includes the page load, and a hidden tab (hid:1 in sig=) is
//     throttled, so read it with both.
//     Absent without a solve time.
//
// Log lines only: not in the history payload, not in sig=.

const (
	// pixelQueryKey marks the pixel's GET (/__cfm_verify?m=1): a neutral
	// name, not "px", which generic tracking-pixel filters of ad blockers
	// key on (a human with a blocker would read like a farm).
	pixelQueryKey     = "m"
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
// per-client cap (an IPv6 client is its /64, ipkey.Client), so one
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

// pixelSince is when this process's tracker began: a page served before it
// (a restart, an upgrade, SIGHUP) may have had its fetch recorded by the
// previous process, so until pixelSince + pixelUnknownTTL a missing fetch
// is unknown (the tests' TestMain clears it).
var pixelSince = time.Now()

// pixelTTL is how long a fetch is remembered: to the last verify that can
// read it, as long as an unknown lasts (pixelUnknownTTL: a confirm re-post
// comes up to the PoW token's life plus the confirm token's after the pixel).
// Shorter, a mark expired before that re-post and read as a known miss
// (px_load_nofetch, challenge_v2_shadowscore.go) for a pixel that was served.
func pixelTTL() time.Duration {
	return pixelUnknownTTL()
}

// pixelUnknownTTL is how long an unknown lasts (a refused client's cap, a
// full budget, the restart gate): to the last verify that can read it, a
// confirm re-post up to the PoW token's life plus the confirm token's after
// the pixel (the page re-sets cfm_chal, keeping its value, so the cookie
// does not bound it). Shorter, that re-post would read a fabricated 0.
func pixelUnknownTTL() time.Duration {
	return defaultPowConfig().TTL + confirmTokenTTL
}

// pixelRequestKey is the key of a request's pixel: its cfm_chal cookie, UA
// and client (ipkey.Client of the address: an IPv6 client is its /64, so a
// privacy-address change between the page and the verify keeps the key);
// ok=false without the cookie or an address. ip is that client key. Not
// firewall.CountKey: no ban follows from it, and the key must be the same
// on the pixel and on the verify a minute later, while CountKey's answer
// for a /64 follows the guard view (an allow landing in it, a guard-read
// error), which would turn a fetched pixel into a 0.
func pixelRequestKey(r *http.Request) (k [16]byte, ip string, ok bool) {
	c, err := r.Cookie("cfm_chal")
	if err != nil || c.Value == "" || len(c.Value) > pixelMaxCookieLen {
		return k, "", false
	}
	addr := clientIP(r)
	if addr == nil {
		return k, "", false
	}
	ip = ipkey.Client(addr.String())
	sum := sha256.Sum256([]byte(c.Value + "\x00" + r.UserAgent() + "\x00" + ip))
	copy(k[:], sum[:16])
	return k, ip, true
}

// pixelBrowserKey is a request's browser alone: its cfm_chal cookie and UA,
// with no client, so a sub-resource fetched by the same browser through
// another network (a per-request proxy rotation) still matches; ok=false
// without the cookie.
func pixelBrowserKey(r *http.Request) (k [16]byte, ok bool) {
	c, err := r.Cookie("cfm_chal")
	if err != nil || c.Value == "" || len(c.Value) > pixelMaxCookieLen {
		return k, false
	}
	sum := sha256.Sum256([]byte("browser\x00" + c.Value + "\x00" + r.UserAgent()))
	copy(k[:], sum[:16])
	return k, true
}

// mark records a fetch for k from client ip at now. At the budget or the
// client's cap, expired entries are swept at most once per pixelSweepGap; a
// mark that still finds no room is dropped, and the drop remembered for ttl
// (the verify then reads px unknown, never 0).
func (t *pixelTracker) mark(k [16]byte, ip string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	if e, ok := t.seen[k]; ok {
		e.exp = now.Add(ttl)
		// A refresh from another client moves the mark there (only a
		// browser-keyed tracker sees one: every other key holds its
		// client), so fetchedBy names the latest fetcher.
		if e.ip != ip {
			if t.perIP[e.ip]--; t.perIP[e.ip] <= 0 {
				delete(t.perIP, e.ip)
			}
			t.perIP[ip]++
			e.ip = ip
		}
		t.seen[k] = e
		return
	}
	if len(t.seen) >= pixelMaxEntries || t.perIP[ip] >= pixelPerIPMax {
		if now.Sub(t.lastSweep) >= pixelSweepGap {
			t.sweep(now)
		}
		if len(t.seen) >= pixelMaxEntries {
			t.fullUntil = now.Add(max(ttl, pixelUnknownTTL()))
			return
		}
		if t.perIP[ip] >= pixelPerIPMax {
			// A client is capped only while it holds pixelPerIPMax entries
			// (live, or expired and not yet swept: absent a little longer,
			// never 0), so about pixelMaxEntries/pixelPerIPMax are capped
			// per ttl; the sweep drops the expired ones.
			t.cappedUntil[ip] = now.Add(max(ttl, pixelUnknownTTL()))
			return
		}
	}
	// The cap counts the match key (ipkey.Client), not firewall.CountKey: a
	// guarded /64's neighbours then read absent, never 0.
	t.seen[k] = pixelEntry{exp: now.Add(ttl), ip: ip}
	t.perIP[ip]++
}

// init makes each map on its own (t.mu held): capClient can run before the
// first mark, and its caps must survive it.
func (t *pixelTracker) init() {
	if t.seen == nil {
		t.seen = make(map[[16]byte]pixelEntry)
	}
	if t.perIP == nil {
		t.perIP = make(map[string]int)
	}
	if t.cappedUntil == nil {
		t.cappedUntil = make(map[string]time.Time)
	}
}

// sweep drops expired marks and caps (t.mu held).
func (t *pixelTracker) sweep(now time.Time) {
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

// capClient marks client as capped for ttl: a mark of theirs was refused
// before the tracker saw it (the pixel's rate limit), so their verify reads
// px unknown.
func (t *pixelTracker) capClient(client string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	if _, held := t.cappedUntil[client]; held {
		t.cappedUntil[client] = now.Add(ttl) // a refresh: no growth
		return
	}
	if len(t.cappedUntil) >= pixelMaxEntries && now.Sub(t.lastSweep) >= pixelSweepGap {
		t.sweep(now) // a past refusal flood's stale caps must not blind px long after it
	}
	if len(t.cappedUntil) >= pixelMaxEntries {
		t.fullUntil = now.Add(ttl) // too many to name: every miss reads unknown
		return
	}
	t.cappedUntil[client] = now.Add(ttl)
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

// fetchedBy is the client of k's live mark, when there is one.
func (t *pixelTracker) fetchedBy(k [16]byte, now time.Time) (ip string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, found := t.seen[k]; found && !now.After(e.exp) {
		return e.ip, true
	}
	return "", false
}

func (t *pixelTracker) reset() {
	t.mu.Lock()
	t.seen, t.perIP, t.cappedUntil = nil, nil, nil
	t.fullUntil, t.lastSweep = time.Time{}, time.Time{}
	t.mu.Unlock()
}

// pixelRate is the pixel's own per-client limit (one fetch per challenge
// page, so the page's budget: pixelRateBurst per pixelRateWindow), apart from
// the verify's rlAllow (one shared count per IP: the pixel would halve the
// verify budget). Over it the pixel answers 429, which the edge log carries
// as an ordinary request (isPixelLine), so a pixel flood is counted by the
// engine like any other. Keyed like rlAllow (firewall.CountKey: a counter,
// per CLAUDE.md; the tracker's own key stays ipkey.Client, which must match
// between the pixel and the verify); at
// pixelRateMaxClients a new client is refused (fail closed: a flood across
// many /64s must not turn into unlimited, uncounted 200s). A refused client
// is marked capped in the tracker, so its verify reads px absent, never the
// 0 its failed image would otherwise read as.
type pixelRate struct {
	// burst is the window's budget; 0 means pixelRateBurst (the pixel's).
	burst  int
	mu     sync.Mutex
	win    map[string]pixelWin
	lastGC time.Time
}

type pixelWin struct {
	start time.Time
	n     int
}

const (
	pixelRateWindow     = rlPageWindow // the page's budget (its own window: not aligned with the page's)
	pixelRateBurst      = rlPageBurst
	pixelRateMaxClients = 65536
)

var pixelRates pixelRate

func (p *pixelRate) allow(client string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.win == nil {
		p.win = make(map[string]pixelWin)
	}
	if now.Sub(p.lastGC) >= pixelRateWindow {
		for c, w := range p.win {
			if now.Sub(w.start) >= pixelRateWindow {
				delete(p.win, c)
			}
		}
		p.lastGC = now
	}
	w, ok := p.win[client]
	if !ok && len(p.win) >= pixelRateMaxClients {
		return false
	}
	if !ok || now.Sub(w.start) >= pixelRateWindow {
		w = pixelWin{start: now}
	}
	w.n++
	p.win[client] = w
	burst := p.burst
	if burst <= 0 {
		burst = pixelRateBurst
	}
	return w.n <= burst
}

func (p *pixelRate) reset() {
	p.mu.Lock()
	p.win, p.lastGC = nil, time.Time{}
	p.mu.Unlock()
}

// servePixel answers GET /__cfm_verify?m=1: records the fetch under the
// request's key and returns the GIF, never cached; over the pixel's own
// limit (pixelRate) a 429, and the client is marked capped (its verify reads
// px absent). A request without a key
// is answered the same and recorded nowhere, so the response says nothing.
// The URL is the same on every page (no token in it), so it adds one path to
// the vhost's facet accounting, never one per page, and no secret reaches a
// log.
func servePixel(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if addr := clientIP(r); addr != nil && !pixelRates.allow(firewall.CountKey(addr.String()), now) {
		challengePixels.capClient(ipkey.Client(addr.String()), now, pixelUnknownTTL())
		w.Header().Set("Retry-After", strconv.Itoa(int(pixelRateWindow.Seconds())))
		setNoStore(w.Header())
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if k, ip, ok := pixelRequestKey(r); ok {
		challengePixels.mark(k, ip, now, pixelTTL())
	}
	w.Header().Set("Content-Type", "image/gif")
	setNoStore(w.Header())
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(pixelGIF)
}

// isPixelRequest reports a pixel fetch: a GET or HEAD carrying the pixel's
// query key (any value).
func isPixelRequest(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Has(pixelQueryKey)
}

// isPixelURI is isPixelRequest for a logged request's RAW method and request
// URI, case-sensitive like the edge's `location = /__cfm_verify` and the
// daemon: a GET or HEAD of /__cfm_verify whose query carries the pixel's
// key, in any position. Never call it on a LogRec's lower-cased fields: a
// /__CFM_VERIFY?M=1 goes to the origin, and must not read as the pixel.
func isPixelURI(method, uri string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	v, ok := verifyURIQuery(uri)
	return ok && v.Has(pixelQueryKey)
}

// serveVerifyBeacon is THE routing of the daemon's own GETs on the verify
// path, in this order: the pixel (m), a resource (c, b, f, in res= order),
// a trap (r). It answers the request and reports true, or reports false (a
// verify, or anything else). isVerifyBeacon and isVerifyBeaconLine read the
// same order.
func serveVerifyBeacon(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case isPixelRequest(r):
		servePixel(w, r)
	case resRequestKind(r) >= 0:
		serveResource(w, r, resRequestKind(r))
	case isTrapRequest(r):
		serveTrap(w, r)
	default:
		return false
	}
	return true
}

// isVerifyBeacon reports a request serveVerifyBeacon answers.
func isVerifyBeacon(r *http.Request) bool {
	return isPixelRequest(r) || resRequestKind(r) >= 0 || isTrapRequest(r)
}

// isVerifyBeaconLine reports the edge's socket line of the daemon's own
// answer to one of those GETs (isPixelLine, isResourceLine, isTrapLine):
// LogRec.Pixel, which the engine leaves out of its counts.
func isVerifyBeaconLine(method, uri string, status int, bytes int64) bool {
	return isPixelLine(method, uri, status, bytes) || isResourceLine(method, uri, status, bytes) ||
		isTrapLine(method, uri, status, bytes)
}

// verifyURIQuery is THE raw-URI matcher of the daemon's own GETs on the
// verify path (the pixel, the resources, the traps): the query of a logged
// RAW request URI whose path is exactly /__cfm_verify, case-sensitive like
// the edge's `location = /__cfm_verify` (a /__CFM_VERIFY goes to the
// origin), parsed as r.URL.Query() (a bad pair is skipped). ok=false
// otherwise.
func verifyURIQuery(uri string) (url.Values, bool) {
	path, q, ok := strings.Cut(uri, "?")
	if !ok || path != verifyPath {
		return nil, false
	}
	v, _ := url.ParseQuery(q)
	return v, true
}

// isPixelLine reports the edge's socket line of the daemon's own pixel
// answer, from the line's raw fields (before the parser lower-cases them): a
// GET (the page's image; a HEAD's 0 bytes would match any origin's HEAD)
// of isPixelURI, answered 200 with the GIF's 43 bytes (body_bytes_sent).
// Only the edge's socket module reaches it (parseSocketTSV): a file tailer
// may be an origin's log (Apache, a plain nginx), where that URL is an
// ordinary request. Anything else on it (an origin answer, a refusal) is
// counted as one.
func isPixelLine(method, uri string, status int, bytes int64) bool {
	return method == http.MethodGet && status == http.StatusOK &&
		bytes == int64(len(pixelGIF)) && isPixelURI(method, uri)
}

// observePixelVoicesPow fills px, voices / voices_os and pow_khs at the verify
// outcome (s.pxKey / s.pxClient: the verify request's pixelRequestKey).
func (s *ChallengeSolve) observePixelVoicesPow(sig *humanitySignals, now time.Time) {
	if sig != nil && sig.PXV != nil && *sig.PXV == 1 {
		// No key (a cookie past pixelMaxCookieLen: the verify itself
		// requires one): the fetch is unknown, so px stays absent. Not
		// recorded while the page saw the image pending (pxs=3: the GET may
		// still be on its way) or loaded (pxs=1: the daemon restarted in
		// between, a CDN answered the image, or the GET came from another
		// client key), or within pixelUnknownTTL of this process's start: absent.
		pageUnsure := sig.PXS != nil && (*sig.PXS == 1 || *sig.PXS == 3)
		restartUnsure := now.Before(pixelSince.Add(pixelUnknownTTL()))
		unsure := pageUnsure || restartUnsure
		if s.pxKeyOK {
			got, known := challengePixels.fetched(s.pxKey, s.pxClient, now)
			// pxKnownMiss: the tracker knows this client fetched nothing,
			// whatever the page saw (the shadow package's px_load_nofetch,
			// challenge_v2_shadowscore.go); never within the restart gate.
			s.pxKnownMiss = known && !got && !restartUnsure
			switch {
			case got:
				s.PX = "1"
			case known && !unsure:
				s.PX = "0"
			}
		}
		if sig.PXS != nil && *sig.PXS >= 1 && *sig.PXS <= 3 {
			s.PXEnd = [...]string{"", "load", "error", "pending"}[*sig.PXS]
		}
	}
	if sig != nil && sig.VC != nil {
		// A 0 the page never saw load is no count: voices only when the
		// list holds voices or finished loading (vl).
		if *sig.VC > 0 || (sig.VL != nil && *sig.VL == 1) {
			s.Voices = strconv.Itoa(*sig.VC)
		}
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
	if ms, ok := s.SolveLatencyMS(); ok && ms > 0 && s.Diff > 0 && s.Diff < 40 {
		khs := float64(uint64(1)<<uint(s.Diff)) / float64(ms)
		s.PowKHS = sigString(sigRound(khs, 1))
	}
}

// PixelSuffix renders " px= px_end= voices= voices_os= pow_khs=", each when
// known; "" for an unscored solve.
func (s ChallengeSolve) PixelSuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var b strings.Builder
	for _, kv := range [][2]string{{"px", s.PX}, {"px_end", s.PXEnd}, {"voices", s.Voices}, {"voices_os", s.VoicesOS}, {"pow_khs", s.PowKHS}} {
		if kv[1] != "" {
			b.WriteString(" " + kv[0] + "=" + kv[1])
		}
	}
	return b.String()
}
