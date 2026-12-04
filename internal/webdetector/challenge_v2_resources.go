package webdetector

import (
	"net/http"
	"strconv"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/ipkey"
)

// Resources (2026-12-01): three more sub-resources of the challenge page next
// to the pixel, each of a different KIND, LOG-ONLY like the pixel (scored by
// nothing). A browser fetches every kind; a farm that saves its proxies'
// bytes, or a tool that blocks by resource type (Puppeteer/Playwright
// request interception: image, stylesheet, font), skips whole kinds; an ad
// blocker skips a tracking-looking image but not a stylesheet or a font. The
// pattern across kinds is the reading, never one kind alone.
//
//   - css: an external stylesheet (/__cfm_verify?c=1&p=<the page's
//     signature>, challenge_v2_pagetok.go), linked at the END of
//     the body, after the page script: in <head> it would hold the script
//     (and the PoW, solve_ms and the score's fast tell) for a round trip.
//     It holds only the two rules below: the page is styled inline, so a
//     blocked stylesheet changes nothing a person sees;
//   - bg: a 1x1 PNG the stylesheet sets as a background image of a 1x1
//     element (/__cfm_verify?b=1): fetched only when the stylesheet was
//     applied and the element laid out;
//   - font: a web font the stylesheet declares and one invisible character
//     uses (/__cfm_verify?f=1): fetched only when text in it is laid out.
//     The answer is an empty body, so a browser logs a font-decode error in
//     its console, nothing visible (the character falls back to a system
//     font).
//
// res=<css><bg><font> rides the solve and reject lines, last within the
// humanity suffix but for res_pg= and re_solve= after it (after would_confirm=; on the
// solved line the geo, src= and scope= fields follow), one character each: 1 the daemon saw this browser
// fetch it (keyed like the pixel: cfm_chal, UA, client), x this browser
// (cfm_chal and UA) fetched it from ANOTHER client (2026-12-01: the
// c28caa00 farm fetched the stylesheet through another proxy exit, same UA,
// an address that made no other request; a person whose page and stylesheet
// went over another address family, or moved network between the page and
// the verify (Wi-Fi to cellular, a VPN toggled, a load-balanced corporate or
// privacy egress), reads x too, so never alone; x is undercounted at an exit
// past the tracker's cap or budget), 0 it knows it
// did not and the page neither saw it complete nor could it still be coming, -
// unknown (the tracker's cap or budget, the restart gate, or a page-side
// case: a cache, service worker or CDN answering it, another address
// family, a request still on its way or not yet asked for). The page's view is rsp (the
// requests it saw complete, Resource Timing) and rsw (those that could
// still be on their way or not yet asked for: the stylesheet not loaded
// yet, a hidden page that does no layout, the font still loading, the image
// and the font within ~2 s of the stylesheet loading or the page becoming
// visible: both are asked for at the next rendering); it can
// only turn a 0 into -, never make a 1, so a signal-aware client can blank
// its own reading (all -) but never fake a fetch. It is written only when
// the page sends rsw (every page that carries the resources does) and the
// verify has a key.
// The stylesheet is the page's last element, after the script and the traps
// (a browser that pauses the parser at a pending stylesheet must not hold
// the trap block back). Each kind has its
// own tracker (the pixel's type) and they share one per-client limit
// (resRates, room for every kind of a page); over it a 429, and the
// client's misses read unknown. The edge's lines of the daemon's own 200s
// are left out of the engine's counts like the pixel's (isResourceLine).

const (
	resCSS = iota
	resBG
	resFont
	resKinds
)

// resKindNames are the kinds' names on the log lines (res_orphan= kind=,
// ref_join kind=), in res= order.
var resKindNames = [resKinds]string{"css", "bg", "font"}

// resQueryKeys are the kinds' neutral query keys, in res= order.
var resQueryKeys = [resKinds]string{"c", "b", "f"}

// resTrackers remember each kind's fetches (the pixel's tracker type);
// resBrowsers the same fetches keyed on the browser alone (pixelBrowserKey),
// with the client that made the latest, for res= x (doubling the trackers'
// worst case: about 15-20 MB more at their budget; the page-signature
// trackers, resPages in challenge_v2_pagetok.go, add as much again, so
// three times the first set's).
var resTrackers, resBrowsers [resKinds]pixelTracker

// resRates is the resources' shared per-client limit: the pixel's window,
// room for every kind of a page.
var resRates = pixelRate{burst: pixelRateBurst * resKinds}

// resCSSBody is the stylesheet: the background image and the font, nothing
// a person sees.
var resCSSBody = []byte(`.cfm-r{background-image:url(/__cfm_verify?b=1)}` +
	`@font-face{font-family:cfmr;src:url(/__cfm_verify?f=1) format("woff2")}` +
	`.cfm-f{font-family:cfmr}`)

// resPNG is a transparent 1x1 PNG.
var resPNG = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
	0x89, 0x00, 0x00, 0x00, 0x0b, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x60, 0x00, 0x02, 0x00,
	0x00, 0x05, 0x00, 0x01, 0xe9, 0xfa, 0xdc, 0xd8, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
	0xae, 0x42, 0x60, 0x82,
}

// resBody is kind's answer: its content type and body.
func resBody(kind int) (string, []byte) {
	switch kind {
	case resCSS:
		return "text/css; charset=utf-8", resCSSBody
	case resBG:
		return "image/png", resPNG
	default:
		return "font/woff2", nil
	}
}

// resRequestKind is the kind a request asks for (a GET or HEAD carrying one
// kind's key), or -1.
func resRequestKind(r *http.Request) int {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return -1
	}
	q := r.URL.Query()
	for k, key := range resQueryKeys {
		if q.Has(key) {
			return k
		}
	}
	return -1
}

// serveResource answers a resource GET: records the fetch under the
// request's key (pixelRequestKey) and returns the body, never cached; over
// the shared limit a 429, and the client is marked capped in every kind's
// tracker (its verify reads those kinds unknown).
func serveResource(w http.ResponseWriter, r *http.Request, kind int) {
	now := time.Now()
	setNoStore(w.Header())
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if addr := clientIP(r); addr != nil && !resRates.allow(firewall.CountKey(addr.String()), now) {
		for i := range resTrackers {
			resTrackers[i].capClient(ipkey.Client(addr.String()), now, pixelUnknownTTL())
			resPages[i].capClient(ipkey.Client(addr.String()), now, pixelUnknownTTL())
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(pixelRateWindow.Seconds())))
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if k, ip, ok := pixelRequestKey(r); ok {
		resTrackers[kind].mark(k, ip, now, pixelTTL())
		if bk, ok := pixelBrowserKey(r); ok {
			resBrowsers[kind].mark(bk, ip, now, pixelTTL())
		}
	}
	// The page signature (res_pg=) and the orphan reading
	// (challenge_v2_pagetok.go); the stylesheet carries the signature on.
	var p string
	var hasP bool
	if addr := clientIP(r); addr != nil {
		p, hasP = notePageResource(r, kind, addr.String(), now)
	}
	ct, body := resBody(kind)
	if kind == resCSS {
		body = resCSSBodyFor(p, hasP)
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// observeResources fills res= at the verify outcome, after the pixel's
// readings (it reads the same page report, pxv, and the same key).
func (s *ChallengeSolve) observeResources(sig *humanitySignals, now time.Time) {
	// rsw: every page that carries the resources sends it (a pixel-era page
	// sends pxv without it).
	if sig == nil || sig.RSW == nil || !s.pxKeyOK {
		return
	}
	restartUnsure := now.Before(pixelSince.Add(pixelUnknownTTL()))
	s.resCSSSureMiss, s.resSureMissAny = false, false
	var b [resKinds]byte
	for i := range resTrackers {
		// The page saw this kind completed (rsp: a cache, service worker or
		// CDN answered it, another address family) or it could still be on
		// its way or not yet asked for (rsw): a missing fetch is then
		// unknown, never 0, as px reads a load the page saw.
		pageSaw := (sig.RSP != nil && *sig.RSP&(1<<i) != 0) || (sig.RSW != nil && *sig.RSW&(1<<i) != 0)
		got, known := resTrackers[i].fetched(s.pxKey, s.pxClient, now)
		switch {
		case got:
			b[i] = '1'
		case s.elsewhere(i, now):
			b[i] = 'x'
		case known && !restartUnsure && !pageSaw:
			b[i] = '0'
		default:
			b[i] = '-'
		}
		// A SURE miss (the tracker knows this browser key fetched nothing,
		// past the restart gate; never under its cap or budget, which read
		// unknown): would_ask's res_css_away reads it for the stylesheet.
		sure := !got && known && !restartUnsure && b[i] == '-'
		if i == resCSS {
			s.resCSSSureMiss = sure
		}
		if sure {
			s.resSureMissAny = true // would_ask_weak res_part
		}
	}
	s.Res = string(b[:])
	s.observePageResources(sig, now, restartUnsure)
}

// elsewhere reports a live fetch of kind i by this browser from a client
// other than the verify's.
func (s *ChallengeSolve) elsewhere(i int, now time.Time) bool {
	if !s.pxBrowserOK {
		return false
	}
	ip, ok := resBrowsers[i].fetchedBy(s.pxBrowser, now)
	return ok && ip != s.pxClient
}

// ResourcesSuffix renders " res=…" when known; "" for an unscored solve.
func (s ChallengeSolve) ResourcesSuffix() string {
	if !s.HumanityScored || s.Res == "" {
		return ""
	}
	if s.ResPg != "" {
		return " res=" + s.Res + " res_pg=" + s.ResPg
	}
	return " res=" + s.Res
}

// isResourceLine reports the edge's socket line of the daemon's own answer
// to a resource GET: /__cfm_verify carrying one kind's key (raw fields,
// case-sensitive as the edge's location and isPixelURI), answered 200 with
// that kind's body length. Read like isPixelLine: the engine leaves it out
// of its counts; anything else on that URL is counted as a request.
//
// The stylesheet's line accepts any non-empty body up to its length: an
// operator's gzip on text/css shrinks body_bytes_sent.
func isResourceLine(method, uri string, status int, bytes int64) bool {
	if method != http.MethodGet || status != http.StatusOK {
		return false
	}
	v, ok := verifyURIQuery(uri)
	if !ok {
		return false
	}
	for k, key := range resQueryKeys {
		if v.Has(key) {
			_, body := resBody(k)
			if k == resCSS {
				// The stylesheet carrying the URL's page signature on
				// (resCSSBodyFor), when it has a well-formed one.
				_, signed := resPageSig(v)
				return bytes > 0 && bytes <= int64(len(resCSSBodyFor(v.Get(resPageKey), signed)))
			}
			return bytes == int64(len(body))
		}
	}
	return false
}

// resetResourcesForTest empties the resource trackers and their limit.
func resetResourcesForTest() {
	for i := range resTrackers {
		resTrackers[i].reset()
		resBrowsers[i].reset()
	}
	resRates.reset()
	resetPageResourcesForTest()
	askClicks.reset()
	reSolves.reset()
}
