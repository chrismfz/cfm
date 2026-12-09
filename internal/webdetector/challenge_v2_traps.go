package webdetector

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/logging"
	"cfm/internal/tlsfp"
)

// Traps (honeypots) on the challenge page: LOG-ONLY readings, deciding
// nothing. Each is something no person can reach on a rendered page, so a
// hit names the kind of client that made it:
//
//   - script_ignore: a link inside <script type="ignore">. A browser, and any
//     spec-compliant HTML parser, reads a script of an unknown type as text,
//     never as a link; only a client that scrapes links out of the raw HTML
//     with a pattern follows it (the idea is Anubis's honeypot).
//   - comment: a link inside an HTML comment: the same population.
//   - css_hidden: a link in a hidden element (the hidden attribute and
//     display:none): a parser that reads the DOM but applies no CSS (a
//     scraper's HTML library) follows it; a browser shows nothing to click,
//     even with the page's styles turned off, and it is kept from screen
//     readers and the Tab order.
//   - decoy_button: an <input type="submit" value="Next"> (no form: it
//     submits nothing) in the confirm step, AFTER the real button, hidden
//     the same way, aria-hidden and tabindex=-1, with no class. A script
//     that clicks every input or every submit reaches it. A tool's locator
//     for the real button (button, .btn, [type=button], :button, the text
//     Continue, its role) still matches exactly one element, so strict and
//     first-match tools reach the real one exactly as before (a second
//     <button>, or one placed first, would have made Playwright's strict
//     locators or page.click('button') fail: an outcome change). A script
//     that enumerates only buttons misses it, and one that clicks "the last
//     clickable element" now fails where it passed. Only an untrusted
//     click can reach a hidden element, and it does nothing, as on the real
//     button.
//   - hidden_field: a text input in that hidden element. A bot that fills
//     every input fills it; the page reports a non-empty value at the POST.
//
// Every trap URL carries a signature of the browser's challenge (trapSigOfToken
// over the page's token: the client's IP, UA and cfm_chal cookie), so a hit
// is attributed only when the request carries the same three: bound=1. A
// third-party page cannot forge a bound hit for an innocent visitor: it
// cannot compute the signature without the daemon's secret and the visitor's
// cookie (and cfm_chal is SameSite=Lax, so a cross-site <img> sends none). A hit that does not match
// (bound=0: another client replaying a scraped page, a cookie-less scraper,
// an IPv6 privacy-address change, a crafted URL) is logged but attributes
// nothing and must never feed a decision. The kind is a label the URL
// carries, not part of the signature: a client that has the URL can relabel
// it.
//
// HONEST LIMITS: "no person" means no person by hand, in a browser that
// honours the hidden attribute (a text browser such as Lynx may draw the
// hidden block). Same-origin script on the vhost (the tenant's own pages, or
// an XSS on them) can read the signature and mint a bound=1 hit too: the
// binding stops CROSS-site forgery only. A minifier or CDN that strips HTML
// comments silently removes the comment trap. Software running in a
// person's browser can still reach a trap with that person's IP, UA and
// cookie (bound=1): a link-scanning or prefetching extension, an antivirus
// page scanner, a password manager or autofill filling the hidden field. A
// bound=1 hit names the client software, not "not a person"; read it with
// the solve's other readings.
//
// Served by the daemon at /__cfm_verify?r=<code>&s=<sig> (the edge's exact
// /__cfm_verify location: never the origin), 204 and no-store, under its
// own per-client limit (trapRates; one trap= line per client, kind and
// binding a minute, at most 4096 a minute overall, trapLogOnce): over it a 429 and no trap= line (the
// challenge access log keeps its status=429 line, as for any refusal). The
// edge's line of the daemon's 204 (isTrapLine) is left out of the engine's
// counts like the pixel's.

const (
	// trapQueryKey is neutral, like the pixel's m: a URL blocklist or a
	// reader of the raw HTML must not see the word "trap".
	trapQueryKey = "r"
	trapSigKey   = "s"
	trapSigBytes = 12
)

// trapKinds is THE list of traps: the URL's opaque code -> the kind the log
// line names (trap=). The page and the JS use the codes only.
var trapKinds = map[string]string{
	"a": "script_ignore",
	"b": "comment",
	"c": "css_hidden",
	"d": "decoy_button",
	"e": "hidden_field",
}

// trapCode is kind's URL code (the reverse of trapKinds); "" for none.
func trapCode(kind string) string {
	for c, k := range trapKinds {
		if k == kind {
			return c
		}
	}
	return ""
}

// trapRates is the traps' own per-client limit: the pixel's type, window and
// budget (a person's page sends at most two trap beacons, a scraper hits each
// link trap once; a refusal costs nothing: it is log-only and its 429 is
// counted).
var trapRates pixelRate

// trapLogOnce lets one trap line through per client key, kind and binding
// a minute (the reading is "did it hit"), so a client repeating a known URL
// cannot write a line per request, and bounds the lines overall: 4096 keys
// a minute (the verify_reject throttle's bound), so a flood across many
// addresses or /64s (bound=0 needs no signature) cannot fill the log. Full,
// it drops lines and says so once (fullMsg); never a decision.
var trapLogOnce = pairTTLStore[struct{}]{
	m:          map[string]time.Time{},
	ttl:        time.Minute,
	maxKeys:    4096,
	sweepEvery: 5 * time.Second,
	fullMsg:    "[challenge] trap log throttle full (%d): further trap= lines are dropped until pressure drops",
}

// resetTrapLogForTest empties trapLogOnce.
func resetTrapLogForTest() { trapLogOnce.resetForTest() }

// trapLog writes a trap line (a variable so tests can read it).
var trapLog = func(line string) { logging.LogfCHALLENGES("%s", line) }

// trapSigOfToken is the signature a trap URL carries: an HMAC of the page's
// token (issueToken: the client's IP, UA and cfm_chal value, which every tab
// of that browser shares while the cookie lives), so the URL holds no secret
// and no token, and no one without the daemon's secret can compute it.
func trapSigOfToken(tok string) string {
	mac := hmac.New(sha256.New, secretKey())
	mac.Write([]byte("trap\x00"))
	mac.Write([]byte(tok))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:trapSigBytes])
}

// trapURL is the URL of kind's trap for a page with signature sig.
func trapURL(kind, sig string) string {
	return verifyPath + "?" + trapQueryKey + "=" + trapCode(kind) + "&" + trapSigKey + "=" + sig
}

// trapPageHTML is the traps' markup for one page: the comment and the
// script_ignore links, and a display:none block holding the css_hidden link,
// the hidden field and (data-k, for the confirm step's decoy) the signature.
// The block is hidden twice: the hidden attribute (the browser's own
// stylesheet, kept when a person turns the page's styles off) and
// display:none.
// sig is base64url and the kinds are fixed, so nothing here needs escaping.
func trapPageHTML(sig string) string {
	return `<!-- <a href="` + trapURL("comment", sig) + `">more</a> -->
  <script type="ignore"><a href="` + trapURL("script_ignore", sig) + `">more</a></script>
  <div id="cfm-hp" hidden style="display:none" aria-hidden="true" data-k="` + sig + `"><a href="` + trapURL("css_hidden", sig) + `" tabindex="-1">more</a><input type="text" name="website" id="cfm-hf" tabindex="-1" autocomplete="off" value=""></div>`
}

// isTrapRequest reports a trap request: a GET or HEAD carrying the trap key.
func isTrapRequest(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Has(trapQueryKey)
}

// serveTrap answers a trap hit: 204, no-store; a known kind is logged (see
// TrapLine), an unknown one is answered the same and logged nowhere.
func serveTrap(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	setNoStore(w.Header())
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	addr := clientIP(r)
	if addr == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !trapRates.allow(firewall.CountKey(addr.String()), now) {
		w.Header().Set("Retry-After", strconv.Itoa(int(pixelRateWindow.Seconds())))
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if kind, bound, ok := trapHit(r, addr.String()); ok &&
		trapLogOnce.putIfAbsent(firewall.CountKey(addr.String())+"|"+kind+"|"+strconv.FormatBool(bound), struct{}{}, now) {
		fp, _ := tlsfp.Parse(r.Header.Get(tlsFingerprintHeader))
		trapLog(trapLine(kind, bound, addr.String(), trustedForwardedHost(r), fp.ID, r.UserAgent()) +
			refSuffix(pageRef(r.URL.Query().Get(trapSigKey))))
	}
	w.WriteHeader(http.StatusNoContent)
}

// trapHit reads a trap request from client ip: its kind (ok=false for an
// unknown one) and whether it is bound to that client's page (trapSig over
// the request's own IP, UA and cfm_chal).
func trapHit(r *http.Request, ip string) (kind string, bound, ok bool) {
	q := r.URL.Query()
	kind, known := trapKinds[q.Get(trapQueryKey)]
	if !known {
		return "", false, false
	}
	return kind, pageSigBound(r, ip, q.Get(trapSigKey)), true
}

// pageSigOfRequest is the page signature of r's own page from address ip:
// trapSigOfToken over the token its IP, UA and cfm_chal give (the cookie as
// the pixel reads it, pixelMaxCookieLen: over the cap, none); ok=false
// without the cookie. The ONE derivation the traps and the resources'
// orphan reading bind with.
func pageSigOfRequest(r *http.Request, ip string) (sig string, ok bool) {
	c, err := r.Cookie("cfm_chal")
	if err != nil || strings.TrimSpace(c.Value) == "" || len(c.Value) > pixelMaxCookieLen {
		return "", false
	}
	return trapSigOfToken(issueToken(ip, r.UserAgent(), c.Value)), true
}

// pageSigBound reports whether got is r's own page signature from ip.
func pageSigBound(r *http.Request, ip, got string) bool {
	want, ok := pageSigOfRequest(r, ip)
	return ok && len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// isTrapLine reports the edge's socket line of the daemon's own answer to a
// trap: a GET of /__cfm_verify carrying the trap key (raw fields,
// case-sensitive as the edge's location and isPixelURI), answered 204 with
// no body. Read like isPixelLine (the engine leaves it out of its counts);
// a refusal (429) or an origin's answer is counted as any request.
func isTrapLine(method, uri string, status int, bytes int64) bool {
	if method != http.MethodGet || status != http.StatusNoContent || bytes != 0 {
		return false
	}
	v, ok := verifyURIQuery(uri)
	return ok && v.Has(trapQueryKey)
}

// trapLine is the cfm.challenges.log line of a trap hit.
func trapLine(kind string, bound bool, ip, host, fp, ua string) string {
	b := "0"
	if bound {
		b = "1"
	}
	if fp == "" {
		fp = "-"
	}
	return "[challenge] trap=" + kind + " bound=" + b + " ip=" + ip + " host=" + logToken(truncateForLog(host, 120)) +
		" tls_fp=" + fp + " ua=" + strconv.Quote(truncateForLog(ua, 200))
}
