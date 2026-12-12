package webdetector

import "strings"

// ua_stack= (2026-12-07, SHADOW, log only): a contradiction between the
// browser the UA names and the TLS stack the handshake came from, read from
// the JA4 cipher hash (the middle part, b, of a_b_c). Written on the solved,
// v2_reject and v2_confirm lines, right after ja4=/ja4n= (JA4Suffix), only
// for a pair a fleet read pinned:
//
//	ua_stack=safari/not_apple   a Safari-engine UA over a cipher list
//	                            Apple's stack never sends
//
// The hash 8daaf6152771 is sent over TCP by Chrome, by Firefox and by
// AdGuard's HTTPS filtering (docs/challenge.md, N6: the 2026-12-05 tshark read and
// the AdGuard-filtered phone, t13d1514h2_8daaf6152771_bc9a4605e104; part
// a's extension count differs too, but the extension part c is what tells
// them apart dependably), so the reading says "not Apple's
// stack", never which client it was. The key does not contain "ja4=" so a
// grep for the JA4 value never reads it.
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
// Scored by nothing (CLAUDE.md §6: a corpus-only reading); since 2026-12-11
// it feeds the would_ask member ua_stack (wouldAskUAStack below, shadow
// until CHALLENGE_V2_ASK_UA_STACK). People who can
// carry this pair, which the read must count before anything uses it: a
// Safari user behind a TLS-inspecting filter (AdGuard's filtering sends this
// very list, measured on Android; AdGuard for Mac is expected to share it), a site owner testing a mobile layout
// in Chrome's or Firefox's device emulation or a UA-switcher extension with
// an iPhone preset (a Safari UA over the desktop browser's TLS), and a
// Blink-based Chrome on iOS where the EU DMA allows it (CriOS over Chrome's
// own stack; uaplausible's iOS note). The member reads part c to tell a
// known interceptor from a farm (N6: a known interceptor never counts as a
// contradiction; uaStackInterceptorPartC). The line keeps the reading.
var uaStackCipherEngine = map[string]string{
	"8daaf6152771": "not_apple",
}

// uaStackPairs are the "<ua stack>/<tls stack>" pairs a fleet read pinned
// (on farms, on no person). Nothing else is written.
var uaStackPairs = map[string]bool{
	"safari/not_apple": true,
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

// uaStackInterceptorPartC holds the JA4 part c (the extension hash) of the
// known TLS-intercepting filters that send a cipher list Apple's stack never
// sends: AdGuard's HTTPS filtering, measured on the operator's phone
// (2026-12-05, tshark): bc9a4605e104, and 0ece2fe8a3fb on a resumed
// connection (PSK, 41). A Safari user behind such a filter carries
// ua_stack=safari/not_apple on the line, but the would_ask member never
// fires for it (N6: a known interceptor never counts as a contradiction).
// The fleet reads 2026-12-07 → 12-11 found these values on no line; the
// guard is cheap. A new interceptor goes in only from a measured value,
// never from memory.
var uaStackInterceptorPartC = map[string]bool{
	"bc9a4605e104": true,
	"0ece2fe8a3fb": true,
}

// ja4InterceptorPartC reports a JA4 whose part c is a known interceptor's.
func ja4InterceptorPartC(ja4 string) bool {
	parts := strings.Split(ja4, "_")
	return len(parts) == 3 && uaStackInterceptorPartC[parts[2]]
}

// wouldAskUAStack is the ua_stack would_ask member (2026-12-11): the solve's
// UA and JA4 form a pinned pair (uaStackContradiction) and neither its JA4
// nor its session-free JA4N carries a known interceptor's part c. Reads
// 2026-12-07 → 12-11 (8 nodes, daily): people with input 0 in every read,
// GR/CY no-input passes 0, 0, 2, 1, 0, farm passes on it 29 → 44 → 55 → 256
// as the farm moved to it. Asks with CHALLENGE_V2_ASK_UA_STACK on
// (confirmAskByUAStack); off (the default), a reading on the would_ask line.
func wouldAskUAStack(s *ChallengeSolve) bool {
	if uaStackContradiction(s.UAFamily, s.JA4) == "" {
		return false
	}
	return !ja4InterceptorPartC(s.JA4) && !ja4InterceptorPartC(s.JA4N)
}
