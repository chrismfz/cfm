package webdetector

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/ipkey"
	"cfm/internal/logging"
	"cfm/internal/tlsfp"
)

// The page token on the resources (N1) and the orphan resource requests (N2),
// 2026-12-01, LOG-ONLY like the resources themselves: they decide nothing.
// docs/abuse-defense-master-plan.md §5 "Queued 2026-12-01".
//
// N1, the page token. The stylesheet link carries the page's signature
// (p=, trapSigOfToken over the page's token: the client's IP, UA and
// cfm_chal, the value the traps carry), and the stylesheet the daemon
// answers carries it on to the image and the font (resCSSBodyFor). A
// resource fetch is then tied to the PAGE it came from, whatever cookie or
// address it arrives with. res= reads the fetches keyed on the browser
// (cfm_chal + UA), so a fetch without our cookie is invisible to it: the
// 2026-12-01 c28caa00 farm fetched the stylesheet through another proxy exit
// without the cookie (rigel res=-11), or fetched nothing from the solving
// address at all (orion mail.mathematica.gr res=---). res_pg= reads the
// fetches keyed on the page's signature instead, one character per kind in
// res= order:
//
//   - 1: fetched with this page's signature from this client (ipkey.Client,
//     as the pixel: an IPv6 client is its /64);
//   - x: fetched with this page's signature from ANOTHER client, and none
//     from this one since (the tracker keeps the latest fetcher). Only the
//     pages served to this browser at this address (every tab shares the
//     signature while the cookie lives) hold it, so another client had
//     those bytes: the same browser over another exit, or another machine
//     handed the page. A person whose page and stylesheet went over different
//     networks (another address family over HTTP/1.1, a network change in
//     the second between them, a load-balanced corporate or privacy egress)
//     reads x too, so never alone (D5b);
//   - 0: the tracker knows no fetch carried it (past the restart gate, the
//     page neither saw it complete nor could it still be coming: as res=);
//   - -: unknown (the verifying client's cap, the budget, the restart gate,
//     a page-side case as res= lists them).
//
// A fetching client past its own cap or the budget has its mark dropped, so
// an x can read 0: x is undercounted, never invented. Any well-formed p=
// is recorded (the daemon cannot check it without the page's inputs), so a
// flood of made-up signatures can fill a tracker's budget; every res_pg
// then reads '-' for the budget's ttl, never 0. Written only when res=
// is (the page sent rsw and the verify has a key).
//
// N2, the orphan requests. A resource request that is not bound to the
// requester's own page: no p= (a page served before this field, a hand-made
// URL: why=nop), no cfm_chal on it (why=nocookie: the farm's stylesheet
// exit; a cookie past pixelMaxCookieLen reads the same), or a p= that is not the signature of the requester's own IP, UA
// and cookie (why=othertok: another page's signature, or this page's from
// another address: resOrphanWhy). Each is logged once
// per client, host and reason a minute (res_orphan=, resOrphanLogOnce) and
// counted per vhost: resOrphans holds the distinct clients
// (firewall.CountKey) with an orphan request on a well-formed host
// (resOrphanHost) over the last resOrphanWindow, and
// would_ask's ask_ctx carries orph when there are at least resOrphanCtxMin
// (wouldAskCtx). On orion, 2026-12-01, 15 addresses in 4 minutes made only
// the stylesheet request and nothing else.
//
// HONEST LIMITS: a crawler's renderer that fetches sub-resources from other
// addresses without the page's cookie (a search engine's rendering service)
// makes orphans too, so orph names a vhost whose resources are fetched
// apart from its pages, not a farm; it is context, never a member, and
// never read alone. The signature is the trap signature: a client that
// holds the page holds it, and same-origin script on the vhost can read it
// (as the traps' HONEST LIMITS say), so a bound fetch says the page's bytes
// reached that client, never who the client is. A farm can blank all of
// this by fetching every resource from the solving address with the cookie,
// or none. orph is UNAUTHENTICATED and cheap to forge for any vhost: five
// addresses (or five IPv6 /64s) asking for /__cfm_verify?c=1 with its Host
// are enough (nop needs no signature, and a random well-formed p= reads
// othertok); it must not become a qualifier unless orphans are bound to
// signatures the daemon served. People make orphans too: a challenge page a
// CDN cached against the origin's no-store (edge_health Check F) hands one
// visitor's signature to everyone (othertok from all of them, and x for
// that visitor); a hidden tab made visible past the cookie's 300 s fetches
// its image and font with no cookie (nocookie); a dual-stack visitor over
// HTTP/1.1 or HTTP/3 can fetch the stylesheet over the other address
// family (othertok).

const (
	// resPageKey is the page signature's query key on a resource URL
	// (neutral, like the other keys).
	resPageKey = "p"
	// resOrphanWindow is how long an orphan client counts on its vhost.
	resOrphanWindow = 10 * time.Minute
	// resOrphanCtxMin is the distinct orphan clients that put orph in a
	// vhost's ask_ctx.
	resOrphanCtxMin = 5
	// resOrphanMaxHosts / resOrphanPerHostMax bound resOrphans: the host
	// comes from the Host header (client-influenced). A host past the
	// per-host bound still reads orph (the count saturates above the
	// threshold); a new host past the host bound is not counted, so a few
	// addresses that fill it with made-up hosts hide orph on a real vhost
	// for the window (log-only context; worst case 4096 x 64 entries, about
	// 20-30 MB).
	resOrphanMaxHosts   = 4096
	resOrphanPerHostMax = 64
)

// resPages remember each kind's fetches keyed on the page signature
// (resPageTrackKey) with the client that made the latest (the pixel's
// tracker type).
var resPages [resKinds]pixelTracker

// resPageSigLen is the length of a page signature (base64url, no padding,
// of trapSigBytes). Computed from the encoding, never from a signature: that
// would read the challenge secret at package load (its fallback warns once,
// to stdout before logging is set up).
var resPageSigLen = base64.RawURLEncoding.EncodedLen(trapSigBytes)

// resPageSigOK reports a well-formed page signature: its exact length and
// the base64url alphabet, so it is safe to echo into the stylesheet.
func resPageSigOK(p string) bool {
	if len(p) != resPageSigLen {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// resPageSig is a resource request's page signature, when it carries a
// well-formed one.
func resPageSig(q url.Values) (string, bool) {
	p := q.Get(resPageKey)
	return p, resPageSigOK(p)
}

// resPageTrackKey is the tracker key of a page signature.
func resPageTrackKey(p string) [16]byte {
	var k [16]byte
	sum := sha256.Sum256([]byte("page\x00" + p))
	copy(k[:], sum[:16])
	return k
}

// resCSSLinkURL is the stylesheet's URL for a page with signature sig.
func resCSSLinkURL(sig string) string {
	return verifyPath + "?" + resQueryKeys[resCSS] + "=1&" + resPageKey + "=" + sig
}

// resCSSBodyFor is the stylesheet carrying page signature p on to the image
// and the font (p is well-formed: resPageSigOK); the plain stylesheet for
// none.
func resCSSBodyFor(p string, ok bool) []byte {
	if !ok {
		return resCSSBody
	}
	tail := "&" + resPageKey + "=" + p
	return []byte(`.cfm-r{background-image:url(` + verifyPath + `?b=1` + tail + `)}` +
		`@font-face{font-family:cfmr;src:url(` + verifyPath + `?f=1` + tail + `) format("woff2")}` +
		`.cfm-f{font-family:cfmr}`)
}

// resOrphanWhy is why a resource request from address addr is an orphan
// ("" for one bound to the requester's own page: pageSigBound, the traps'
// binding). The binding is the page token's, over the EXACT address, so
// othertok is a p= that is not the signature of this request's own IP, UA
// and cookie: another page's, or this page's fetched from another address
// (another exit, an IPv6 privacy address in the same /64, another address
// family). res_pg= compares clients (ipkey.Client), so a fetch from the
// page's /64 can read res_pg=1 and still log othertok.
func resOrphanWhy(r *http.Request, addr string, p string, hasP bool) string {
	if !hasP {
		return "nop"
	}
	if _, ok := pageSigOfRequest(r, addr); !ok {
		return "nocookie"
	}
	if !pageSigBound(r, addr, p) {
		return "othertok"
	}
	return ""
}

// resOrphanHost is the host an orphan is counted and logged under: the
// request's host when it looks like one (at most maxHostLen bytes of
// [a-z0-9.-_] and an IPv6 literal's [:]; the Host header is the client's),
// "" otherwise (logged as "-", counted nowhere).
func resOrphanHost(r *http.Request) string {
	h := trustedForwardedHost(r)
	if h == "" || len(h) > maxHostLen {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']') {
			return ""
		}
	}
	return h
}

// resOrphanLogOnce lets one res_orphan line through per client, host and
// reason a minute, at most 4096 keys a minute (the traps' bound): a client
// repeating a URL cannot write a line per request, and a flood across many
// addresses cannot fill the log.
var resOrphanLogOnce = pairTTLStore[struct{}]{
	m:          map[string]time.Time{},
	ttl:        time.Minute,
	maxKeys:    4096,
	sweepEvery: 5 * time.Second,
	fullMsg:    "[challenge] res_orphan log throttle full (%d): further res_orphan lines are dropped until pressure drops",
}

// resOrphanLog writes a res_orphan line (a variable so tests can read it).
var resOrphanLog = func(line string) { logging.LogfCHALLENGES("%s", line) }

// resOrphanLine is the cfm.challenges.log line of an orphan request.
func resOrphanLine(why string, kind int, ip, host, fp, ua string) string {
	if fp == "" {
		fp = "-"
	}
	return "[challenge] res_orphan=" + why + " kind=" + [resKinds]string{"css", "bg", "font"}[kind] +
		" ip=" + ip + " host=" + truncateForLog(host, 120) + " tls_fp=" + fp +
		" ua=" + strconv.Quote(truncateForLog(ua, 200))
}

// orphanLedger is resOrphans' type: per host, the clients with an orphan
// request and when each was last seen.
type orphanLedger struct {
	mu        sync.Mutex
	hosts     map[string]map[string]time.Time
	lastSweep time.Time
}

var resOrphans orphanLedger

// note records an orphan request from client on host at now.
func (o *orphanLedger) note(host, client string, now time.Time) {
	host = normalizeHost(host)
	if host == "" || client == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.hosts == nil {
		o.hosts = make(map[string]map[string]time.Time)
	}
	cl, ok := o.hosts[host]
	if !ok {
		if len(o.hosts) >= resOrphanMaxHosts && now.Sub(o.lastSweep) >= 5*time.Second {
			o.sweepLocked(now)
		}
		if len(o.hosts) >= resOrphanMaxHosts {
			return
		}
		cl = make(map[string]time.Time)
		o.hosts[host] = cl
	}
	if _, seen := cl[client]; !seen && len(cl) >= resOrphanPerHostMax {
		for c, at := range cl {
			if now.Sub(at) > resOrphanWindow {
				delete(cl, c)
			}
		}
		if len(cl) >= resOrphanPerHostMax {
			return
		}
	}
	cl[client] = now
}

// sweepLocked drops the clients past the window and the empty hosts.
func (o *orphanLedger) sweepLocked(now time.Time) {
	for h, cl := range o.hosts {
		for c, at := range cl {
			if now.Sub(at) > resOrphanWindow {
				delete(cl, c)
			}
		}
		if len(cl) == 0 {
			delete(o.hosts, h)
		}
	}
	o.lastSweep = now
}

// count is the distinct clients with an orphan request on host within the
// window.
func (o *orphanLedger) count(host string, now time.Time) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, at := range o.hosts[normalizeHost(host)] {
		if now.Sub(at) <= resOrphanWindow {
			n++
		}
	}
	return n
}

func (o *orphanLedger) reset() {
	o.mu.Lock()
	o.hosts, o.lastSweep = nil, time.Time{}
	o.mu.Unlock()
}

// notePageResource records a resource fetch's page signature (N1) and, for
// an orphan, its line and count (N2). addr is the request's address.
func notePageResource(r *http.Request, kind int, addr string, now time.Time) (p string, hasP bool) {
	p, hasP = resPageSig(r.URL.Query())
	client := ipkey.Client(addr)
	if hasP {
		resPages[kind].mark(resPageTrackKey(p), client, now, pixelTTL())
	}
	why := resOrphanWhy(r, addr, p, hasP)
	if why == "" {
		return p, hasP
	}
	host := resOrphanHost(r)
	// Counted on firewall.CountKey, as a counter is (a guarded /64 counts
	// per address).
	key := firewall.CountKey(addr)
	if host != "" {
		resOrphans.note(host, key, now)
	}
	logHost := host
	if logHost == "" {
		logHost = "-"
	}
	if resOrphanLogOnce.putIfAbsent(key+"|"+logHost+"|"+why, struct{}{}, now) {
		fp, _ := tlsfp.Parse(r.Header.Get(tlsFingerprintHeader))
		resOrphanLog(resOrphanLine(why, kind, addr, logHost, fp.ID, r.UserAgent()) + refSuffix(pageRef(p)))
	}
	return p, hasP
}

// observePageResources fills res_pg= (observeResources calls it with the
// same page view and restart gate).
func (s *ChallengeSolve) observePageResources(sig *humanitySignals, now time.Time, restartUnsure bool) {
	if !resPageSigOK(s.pageSig) {
		return
	}
	k := resPageTrackKey(s.pageSig)
	var b [resKinds]byte
	for i := range resPages {
		pageSaw := (sig.RSP != nil && *sig.RSP&(1<<i) != 0) || (sig.RSW != nil && *sig.RSW&(1<<i) != 0)
		ip, ok := resPages[i].fetchedBy(k, now)
		_, known := resPages[i].fetched(k, s.pxClient, now)
		switch {
		case ok && ip == s.pxClient:
			b[i] = '1'
		case ok:
			b[i] = 'x'
		case known && !restartUnsure && !pageSaw:
			b[i] = '0'
		default:
			b[i] = '-'
		}
	}
	s.ResPg = string(b[:])
}

// resetPageResourcesForTest empties the page trackers and the orphan state.
func resetPageResourcesForTest() {
	for i := range resPages {
		resPages[i].reset()
	}
	resOrphans.reset()
	resOrphanLogOnce.resetForTest()
}
