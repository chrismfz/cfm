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
//   - css_hidden: a link in a display:none element: a parser that reads the
//     DOM but applies no CSS (a scraper's HTML library) follows it; a browser
//     shows nothing to click, and display:none also keeps it from screen
//     readers and the Tab order.
//   - decoy_button: a second "Continue" button in the confirm step, FIRST in
//     the DOM and display:none + aria-hidden + tabindex=-1. A script that
//     clicks the first button it finds (querySelector('button').click())
//     reaches it; an automation tool that clicks only visible elements does
//     not. Its click otherwise does what the real button's does (a trusted
//     click goes on, an untrusted one does nothing), so it changes nothing.
//   - hidden_field: a text input in that hidden element. A bot that fills
//     every input fills it; the page reports a non-empty value at the POST.
//
// Every trap URL carries a signature of the page it was served on
// (trapSig: the page's token, so the client's IP, UA and cfm_chal cookie),
// so a hit is attributed only when the request carries the same three:
// bound=1. A third-party page cannot forge a bound hit for an innocent
// visitor: it does not know the visitor's cookie, and cfm_chal is
// SameSite=Lax, so a cross-site <img> sends none. A hit that does not match
// (bound=0: another client replaying a scraped page, a cookie-less scraper,
// an IPv6 privacy-address change, a crafted URL) is logged but attributes
// nothing and must never feed a decision. The kind is a label the URL
// carries, not part of the signature: a client that has the URL can relabel
// it.
//
// Served by the daemon at /__cfm_verify?trap=<kind>&s=<sig> (the edge's
// exact /__cfm_verify location: never the origin), 204 and no-store, under
// its own per-client limit (trapRates, the pixel's type): over it a 429 and
// no log line. A trap hit is still an ordinary request on the edge's log,
// counted like any other.

const (
	trapQueryKey = "trap"
	trapSigKey   = "s"
	trapSigBytes = 12
)

// trapKinds is THE list of trap kinds (the trap= values).
var trapKinds = map[string]bool{
	"script_ignore": true,
	"comment":       true,
	"css_hidden":    true,
	"decoy_button":  true,
	"hidden_field":  true,
}

// trapRates is the traps' own per-client limit (the pixel's type and budget).
var trapRates pixelRate

// trapSig is the signature a trap URL carries: an HMAC of the page's token
// (issueToken: the client's IP, UA and cfm_chal value), so the URL holds no
// secret and no token.
func trapSig(ip, ua, cookieVal string) string {
	mac := hmac.New(sha256.New, secretKey())
	mac.Write([]byte("trap\x00"))
	mac.Write([]byte(issueToken(ip, ua, cookieVal)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:trapSigBytes])
}

// trapURL is the URL of kind's trap for a page with signature sig.
func trapURL(kind, sig string) string {
	return verifyPath + "?" + trapQueryKey + "=" + kind + "&" + trapSigKey + "=" + sig
}

// trapPageHTML is the traps' markup for one page: the comment and the
// script_ignore links, and a display:none block holding the css_hidden link,
// the hidden field and (data-k, for the confirm step's decoy) the signature.
// sig is base64url and the kinds are fixed, so nothing here needs escaping.
func trapPageHTML(sig string) string {
	return `<!-- <a href="` + trapURL("comment", sig) + `">continue</a> -->
  <script type="ignore"><a href="` + trapURL("script_ignore", sig) + `">continue</a></script>
  <div id="cfm-hp" style="display:none" aria-hidden="true" data-k="` + sig + `"><a href="` + trapURL("css_hidden", sig) + `" tabindex="-1">continue</a><input type="text" name="website" id="cfm-hf" tabindex="-1" autocomplete="off" value=""></div>`
}

// isTrapRequest reports a trap hit: a GET or HEAD carrying the trap key.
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
	if kind, bound, ok := trapHit(r, addr.String()); ok {
		fp, _ := tlsfp.Parse(r.Header.Get(tlsFingerprintHeader))
		logging.LogfCHALLENGES("%s", trapLine(kind, bound, addr.String(), trustedForwardedHost(r), fp.ID, r.UserAgent()))
	}
	w.WriteHeader(http.StatusNoContent)
}

// trapHit reads a trap request from client ip: its kind (ok=false for an
// unknown one) and whether it is bound to that client's page (trapSig over
// the request's own IP, UA and cfm_chal).
func trapHit(r *http.Request, ip string) (kind string, bound, ok bool) {
	q := r.URL.Query()
	kind = q.Get(trapQueryKey)
	if !trapKinds[kind] {
		return "", false, false
	}
	if c, err := r.Cookie("cfm_chal"); err == nil && strings.TrimSpace(c.Value) != "" {
		want := trapSig(ip, r.UserAgent(), c.Value)
		got := q.Get(trapSigKey)
		bound = len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
	}
	return kind, bound, true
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
	return "[challenge] trap=" + kind + " bound=" + b + " ip=" + ip + " host=" + truncateForLog(host, 120) +
		" tls_fp=" + fp + " ua=" + strconv.Quote(truncateForLog(ua, 200))
}
