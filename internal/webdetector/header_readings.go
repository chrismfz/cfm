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
// counted; a UA spoofed as Chrome by a real Firefox reads as a miss. Nothing
// decides on it (docs/challenge-arming.md §5.3; ROADMAP §8).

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

// noteHdr books a request's header bits into its address's flags.
func (b *bucketSW) noteHdr(rec LogRec) {
	if !rec.HdrKnown || rec.Hdr&hdrTLS == 0 || rec.Bypass || rec.UA == "" || isBotUA(rec.UA) {
		return
	}
	var f uint8
	chrome := uaMajor(rec.UA, "chrome/")
	if chrome >= 89 {
		f |= hdrFChromium
		if rec.Hdr&hdrCHUA != 0 {
			f |= hdrFChromiumCH
		}
	}
	if chrome >= 80 || (uaMajor(rec.UA, "firefox/") >= 90 && !strings.Contains(rec.UA, "seamonkey")) {
		f |= hdrFModern
		if rec.Hdr&hdrMode != 0 {
			f |= hdrFModernSF
		}
	}
	if f == 0 {
		return
	}
	if b.ipHdr == nil {
		b.ipHdr = make(map[string]uint8)
	}
	b.ipHdr[rec.IP] |= f
}

// hdrFields renders ch_miss= / sf_miss= for the window, per client.
func (v *vhostShort) hdrFields() string {
	if v == nil || len(v.ipHdr) == 0 {
		return " ch_miss=- sf_miss=-"
	}
	per := map[string]uint8{}
	for ip, f := range v.ipHdr {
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
	return " ch_miss=" + pctN(chMiss, chN) + " sf_miss=" + pctN(sfMiss, sfN)
}
