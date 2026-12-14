package webdetector

import (
	"strconv"
	"strings"
)

// Browser-header coherence (2026-12-13, SHADOW; step 3 of the edge
// readings). The ingest extension column's "sf" carries which browser
// headers a request had, as presence bits (log-cfm.lua hdr_bits; never a
// value): Sec-Fetch-Site / -Mode / -Dest, Sec-CH-UA, and whether the request
// came over TLS. A browser's own engine writes these, not the page's script
// or a farm's code: Chromium (89+) sends Sec-CH-UA and Chromium (80+) /
// Firefox (90+) send Sec-Fetch-* on every request to a secure origin. A
// library that copied a Chrome UA sends neither.
//
// Read per client (firewall.CountKey), over its TLS requests with a browser
// UA (no bot UA, no bypass-list client):
//
//	ch_miss=<pct>/<n>   of the n clients with a Chromium 89+ UA, the share
//	                    that never sent Sec-CH-UA.
//	sf_miss=<pct>/<n>   of the n clients with a Chromium 80+ or Firefox 90+
//	                    UA, the share that never sent Sec-Fetch-Mode.
//
// "-" = not measured. Limits: an HTTPS interceptor or a privacy proxy may
// strip them; Chrome on iOS is WebKit ("crios/", no "chrome/") and is not
// counted; Android WebView and Samsung Internet are not counted for
// Sec-CH-UA (unverified); a UA spoofed as Chrome by a real Firefox reads as
// a miss. A request a trusted proxy relayed (Cloudflare) is read apart:
// px_ch_miss / px_sf_miss / px_ck_none below. Both readings
// are lower bounds: one real browser on a shared address (CGNAT, a /64)
// masks a library there, and a farm that sends the headers once in the
// window passes. Nothing decides on it (docs/challenge-arming.md §5.3;
// ROADMAP §8).

const (
	hdrSite    = 1
	hdrMode    = 2
	hdrDest    = 4
	hdrCHUA    = 8
	hdrTLS     = 16
	hdrAllBits = 31

	// per-address flags in bucketSW.ipHdr / vhostShort.ipHdr
	hdrFChromium   = 1 // a Chromium 89+ UA on TLS
	hdrFChromiumCH = 2 // … that sent Sec-CH-UA at least once
	hdrFModern     = 4 // a Chromium 80+ / Firefox 90+ UA on TLS
	hdrFModernSF   = 8 // … that sent Sec-Fetch-Mode at least once
)

// uaMajor returns the major version after tok ("chrome/") in a lower-cased
// UA, 0 when absent.
func uaMajor(ua, tok string) int {
	i := strings.Index(ua, tok)
	if i < 0 {
		return 0
	}
	j := i + len(tok)
	k := j
	for k < len(ua) && k-j < 4 && ua[k] >= '0' && ua[k] <= '9' {
		k++
	}
	n, err := strconv.Atoi(ua[j:k])
	if err != nil {
		return 0
	}
	return n
}

// Requests a trusted proxy relayed (2026-12-14, SHADOW): log-cfm.lua sends
// only the visitor's own headers for them ("px":1, "sf", "ck"; the TLS bit
// is the visitor's scheme from CF-Visitor, never the proxy's hop), and they
// are booked in their own maps and rendered as
//
//	px_ch_miss=<pct>/<n> px_sf_miss=<pct>/<n> px_ck_none=<pct>/<n>
//
// with the same definitions, so the direct clients' readings stay what they
// were. Apart until a read shows the proxy passes Sec-Fetch-* / Sec-CH-UA
// and the cookies intact (the first read: these against the same vhosts'
// direct clients, and a proxied vhost's people against its farm). Behind
// Cloudflare the vhost's stack readings are "-" (no handshake of the
// visitor's reaches the edge), so these are the only per-client readings
// there.

// noteHdr books a request's header bits into its address's flags.
func (b *bucketSW) noteHdr(rec LogRec) {
	if !rec.HdrKnown || rec.Hdr&hdrTLS == 0 || rec.Bypass || rec.UA == "" || isBotUA(rec.UA) {
		return
	}
	var f uint8
	chrome := uaMajor(rec.UA, "chrome/")
	// Android WebView ("; wv)": the Facebook / Instagram in-app browsers)
	// and Samsung Internet are left out of the Sec-CH-UA reading until the
	// corpus shows whether they send it (CLAUDE.md: a tell is written from
	// the corpus, never from memory); they still count for Sec-Fetch.
	chUnsure := strings.Contains(rec.UA, "; wv)") || strings.Contains(rec.UA, "samsungbrowser/")
	if chrome >= 89 && !chUnsure {
		f |= hdrFChromium
		if rec.Hdr&hdrCHUA != 0 {
			f |= hdrFChromiumCH
		}
	}
	if chrome >= 80 || (uaMajor(rec.UA, "firefox/") >= 90 && !firefoxFork(rec.UA)) {
		f |= hdrFModern
		if rec.Hdr&hdrMode != 0 {
			f |= hdrFModernSF
		}
	}
	if f == 0 {
		return
	}
	m := &b.ipHdr
	if rec.Proxied {
		m = &b.ipHdrPx
	}
	if *m == nil {
		*m = make(map[string]uint8)
	}
	if old, ok := (*m)[rec.IP]; ok {
		(*m)[rec.IP] = old | f
	} else {
		(*m)[strings.Clone(rec.IP)] = f // a key must not pin the log line
	}
}

// mergeHdr ORs src's per-address flags into dst (the window's merge).
func mergeHdr(dst, src map[string]uint8) map[string]uint8 {
	for ip, f := range src {
		if dst == nil {
			dst = map[string]uint8{}
		}
		dst[ip] |= f
	}
	return dst
}

// mergeCk adds src's per-address page counts into dst (capped at 15 bits)
// and ORs the cookie-seen bit.
func mergeCk(dst, src map[string]uint16) map[string]uint16 {
	for ip, t := range src {
		if dst == nil {
			dst = map[string]uint16{}
		}
		c := dst[ip]
		n := int(c&0x7fff) + int(t&0x7fff)
		if n > 0x7fff {
			n = 0x7fff
		}
		dst[ip] = uint16(n) | (c|t)&0x8000
	}
	return dst
}

// firefoxFork reports a UA whose "Firefox/" token is a compatibility claim
// of a fork that may not send Sec-Fetch-* (SeaMonkey, Pale Moon / Goanna).
func firefoxFork(ua string) bool {
	return strings.Contains(ua, "seamonkey") || strings.Contains(ua, "palemoon") || strings.Contains(ua, "goanna")
}

// hdrFields renders ch_miss= / sf_miss= for the window, per client.
func (v *vhostShort) hdrFields() string {
	if v == nil {
		return " ch_miss=- sf_miss=-"
	}
	return v.hdrShares(v.ipHdr, "")
}

// hdrShares renders <prefix>ch_miss= / <prefix>sf_miss= over m, per client.
func (v *vhostShort) hdrShares(m map[string]uint8, prefix string) string {
	if len(m) == 0 {
		return " " + prefix + "ch_miss=- " + prefix + "sf_miss=-"
	}
	per := map[string]uint8{}
	for ip, f := range m {
		per[v.countKey(ip)] |= f
	}
	chN, chMiss, sfN, sfMiss := 0, 0, 0, 0
	for _, f := range per {
		if f&hdrFChromium != 0 {
			chN++
			if f&hdrFChromiumCH == 0 {
				chMiss++
			}
		}
		if f&hdrFModern != 0 {
			sfN++
			if f&hdrFModernSF == 0 {
				sfMiss++
			}
		}
	}
	return " " + prefix + "ch_miss=" + pctN(chMiss, chN) + " " + prefix + "sf_miss=" + pctN(sfMiss, sfN)
}

// pxFields renders px_ch_miss= / px_sf_miss= / px_ck_none= for the window:
// the proxied requests' readings, apart from the direct clients'.
func (v *vhostShort) pxFields() string {
	if v == nil {
		return " px_ch_miss=- px_sf_miss=- px_ck_none=-"
	}
	return v.hdrShares(v.ipHdrPx, "px_") + v.ckShare(v.ipCkPx, "px_")
}

// Cookies (step 4, SHADOW): the extension column's "ck", the number of site
// cookie names a request carried (log-cfm.lua site_cookies: CFM's own cfm_*
// left out; never a name or a value). A returning visitor sends the site's
// cookies (a session, a cart, consent, analytics); a farm on a rotating pool
// arrives with none on every address. Read per client (firewall.CountKey)
// over its page requests (not a static asset) with a browser UA (no bot UA,
// no bypass-list client):
//
//	ck_none=<pct>/<n>   of the n clients with 2+ such requests in the
//	                    window, the share that never sent a site cookie.
//
// Two requests at least: a first visit carries none until the site set
// one. Limits: a site that sets no cookie at all reads 100 % for everyone
// (read it against the vhost's own normal, never a fleet bar); a privacy
// browser or a cookie blocker sends none. Nothing decides on it.

// noteCookies books a request's site-cookie count into its address's flags.
func (b *bucketSW) noteCookies(rec LogRec) {
	if !rec.CookiesKnown || rec.Bypass || rec.UA == "" || isBotUA(rec.UA) {
		return
	}
	// Pages the site answered only (2xx, and a 304: a returning visitor's
	// revalidation, which carries its cookies): a redirect or an error page
	// carries what the client had before the site could set anything, and
	// the edge's own challenge / verify pages are CFM's, not the site's
	// (they read every challenged client as "no cookie" on an armed vhost).
	if (rec.Status/100 != 2 && rec.Status != 304) || isEdgeOwnEndpoint(rec.URI) {
		return
	}
	path, _, _ := strings.Cut(rec.URI, "?")
	if isStaticAssetPath(path) {
		return
	}
	m := &b.ipCk
	if rec.Proxied {
		m = &b.ipCkPx
	}
	if *m == nil {
		*m = make(map[string]uint16)
	}
	key := rec.IP
	t, seen := (*m)[key]
	if !seen {
		key = strings.Clone(key)
	}
	if t&0x7fff < 0x7fff {
		t++ // requests seen (15 bits)
	}
	if rec.Cookies > 0 {
		t |= 0x8000 // a site cookie at least once
	}
	(*m)[key] = t
}

// cookieFields renders ck_none= for the window, per client.
func (v *vhostShort) cookieFields() string {
	if v == nil {
		return " ck_none=-"
	}
	return v.ckShare(v.ipCk, "")
}

// ckShare renders <prefix>ck_none= over m, per client.
func (v *vhostShort) ckShare(m map[string]uint16, prefix string) string {
	if len(m) == 0 {
		return " " + prefix + "ck_none=-"
	}
	reqs := map[string]int{}
	any := map[string]bool{}
	for ip, t := range m {
		k := v.countKey(ip)
		reqs[k] += int(t & 0x7fff)
		if t&0x8000 != 0 {
			any[k] = true
		}
	}
	n, none := 0, 0
	for k, r := range reqs {
		if r < 2 {
			continue
		}
		n++
		if !any[k] {
			none++
		}
	}
	return " " + prefix + "ck_none=" + pctN(none, n)
}
