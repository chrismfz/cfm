package webdetector

import "strings"

// ua_stack= (2026-12-07, SHADOW, log only): a contradiction between the
// browser the UA names and the TLS stack the handshake came from, read from
// the JA4 cipher hash (the middle part, b, of a_b_c). Written on the solved,
// v2_reject and v2_confirm lines, right after ja4=/ja4n= (JA4Suffix), only
// for a pair a fleet read pinned:
//
//	ua_stack=safari/chrome_firefox   a Safari-engine UA over the cipher list
//	                                 Chrome and Firefox both send over TCP
//
// The hash 8daaf6152771 is Chrome's AND Firefox's over TCP (the 2026-12-05
// tshark read, master plan N6; the extension part c tells them apart), so
// the reading says "not Apple's stack", never which browser it was. The key
// does not contain "ja4=" so a grep for the JA4 value never reads it.
//
// Why this pair only: the 2026-12-06 fleet read (8 nodes, 24 h, progress
// journal) found a Safari UA on 8daaf6152771 on 1 968 farm lines and on no
// person (every Safari / CriOS solve from GR/CY carried Safari's
// a09f3c656075). A Firefox UA on it is Firefox's own list (30 people that
// day), so it is not a pair. JA4 alone does not separate people from the
// farm (12.5 % of the people's solves sat on a JA4 the farm also used);
// only the pair does. The two days since the JA4 release (12-05 19:35 →
// 12-07, 8 nodes): 4 617 Safari / CriOS lines on 8daaf6152771, every one a
// convicted farm fingerprint's, and 0 others.
//
// The table is the corpus, never memory: a pair goes in only once a fleet
// read has shown it on farms and not on people. An unknown cipher hash is
// never a contradiction (a new Safari release changes its list), so the
// reading names only hashes the read pinned to a stack, and only the pairs
// in uaStackPairs are written: two labels the tables both know are not a
// contradiction until a read pins their pair. The UA side reads
// uaplausible's families "Safari" (a "Version/… Safari" UA: macOS and iOS
// Safari, an iPad in desktop mode) and "CriOS" (Chrome on iOS, which runs
// Apple's network stack); other iOS browsers (EdgiOS, FxiOS) get no family
// there and are not read.
//
// Scored by nothing (CLAUDE.md §6: a corpus-only reading). People who can
// carry this pair, which the read must count before anything uses it: a
// person behind a TLS-inspecting filter (the filter re-originates the
// handshake), a site owner testing a mobile layout in Chrome's or Firefox's
// device emulation with an iPhone preset (a Safari UA over the desktop
// browser's TLS), and a Blink-based Chrome on iOS where the EU DMA allows it
// (CriOS over Chrome's own stack; uaplausible's iOS note).
var uaStackCipherEngine = map[string]string{
	"8daaf6152771": "chrome_firefox",
}

// uaStackPairs are the "<ua stack>/<tls stack>" pairs a fleet read pinned
// (on farms, on no person). Nothing else is written.
var uaStackPairs = map[string]bool{
	"safari/chrome_firefox": true,
}

// uaStackUAEngine maps uaplausible's family to the stack a real browser of
// that family uses, for the families a pair is pinned for ("" = not read).
func uaStackUAEngine(family string) string {
	switch family {
	case "Safari", "CriOS":
		return "safari"
	}
	return ""
}

// uaStackContradiction returns "<ua stack>/<tls stack>" when the UA family
// and the JA4 cipher hash name a pinned pair (uaStackPairs), else "".
func uaStackContradiction(family, ja4 string) string {
	ua := uaStackUAEngine(family)
	if ua == "" || ja4 == "" {
		return ""
	}
	parts := strings.Split(ja4, "_")
	if len(parts) != 3 {
		return ""
	}
	pair := ua + "/" + uaStackCipherEngine[parts[1]]
	if !uaStackPairs[pair] {
		return ""
	}
	return pair
}
