package webdetector

import "strings"

// ua_ja4= (2026-12-07, SHADOW, log only): a contradiction between the
// browser the UA names and the TLS stack the handshake came from, read from
// the JA4 cipher hash (the middle part, b, of a_b_c). Written on the solved,
// v2_reject and v2_confirm lines, right after ja4=/ja4n= (JA4Suffix), only
// when the two disagree:
//
//	ua_ja4=safari/chromium   a Safari-engine UA over a Chromium handshake
//
// Why this pair only: the 2026-12-06 fleet read (8 nodes, 24 h, progress
// journal) found a Safari UA with the Chromium cipher hash 8daaf6152771 on
// 1 968 farm lines and on no person (every Safari / CriOS solve from GR/CY
// carried Safari's a09f3c656075). A Firefox UA on the same hash showed up on
// people too (30), so it is not a contradiction and is not written. JA4
// alone does not separate people from the farm (12.5 % of the people's
// solves sat on a JA4 the farm also used); only the pair does. The two days
// since the JA4 release (12-05 19:35 → 12-07, 8 nodes): 4 617 Safari / CriOS
// lines on 8daaf6152771, every one a convicted farm fingerprint's, and 0
// others; Firefox on it: 111 people of 271.
//
// The table is the corpus, never memory: a pair goes in only once a fleet
// read has shown it on farms and not on people. An unknown cipher hash is
// never a contradiction (a new Safari release changes its list), so the
// reading names only hashes the read pinned to an engine, and only the
// pairs in uaJA4Pairs are written: two engines the tables both know are not
// a contradiction until a read pins their pair. The UA side reads
// uaplausible's families "Safari" (a "Version/… Safari" UA: macOS and iOS
// Safari, an iPad in desktop mode) and "CriOS" (Chrome on iOS, which runs
// Apple's network stack); other iOS browsers (EdgiOS, FxiOS) get no family
// there and are not read.
//
// Scored by nothing (CLAUDE.md §6: a corpus-only reading). Doctrine: a
// fingerprint is a population, and a TLS-inspecting proxy re-originates the
// handshake, so a person behind one can carry the proxy's hash; the daily
// read counts this line on people before anything uses it.
var uaJA4CipherEngine = map[string]string{
	"8daaf6152771": "chromium",
}

// uaJA4Pairs are the "<ua engine>/<tls engine>" pairs a fleet read pinned
// (on farms, on no person). Nothing else is written.
var uaJA4Pairs = map[string]bool{
	"safari/chromium": true,
}

// uaJA4UAEngine maps uaplausible's family to the engine whose TLS stack a
// real browser of that family uses, for the families a contradiction is
// pinned for ("" = not read).
func uaJA4UAEngine(family string) string {
	switch family {
	case "Safari", "CriOS":
		return "safari"
	}
	return ""
}

// uaJA4Contradiction returns "<ua engine>/<tls engine>" when the UA family
// and the JA4 cipher hash name a pinned pair (uaJA4Pairs), else "".
func uaJA4Contradiction(family, ja4 string) string {
	ua := uaJA4UAEngine(family)
	if ua == "" || ja4 == "" {
		return ""
	}
	parts := strings.Split(ja4, "_")
	if len(parts) != 3 {
		return ""
	}
	pair := ua + "/" + uaJA4CipherEngine[parts[1]]
	if !uaJA4Pairs[pair] {
		return ""
	}
	return pair
}
