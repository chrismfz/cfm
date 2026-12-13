package webdetector

import (
	"strconv"
	"strings"
)

// The stack per request (2026-12-13, SHADOW; step 2 of the edge readings):
// the ingest extension column's "j" (the connection's JA4N), "rtt" (cfm-edge's
// $cfm_tls_rtt) and "tcp" ($cfm_tcpfp), booked once per connection (on its
// first request, cr = 1: the handshake and the SYN belong to the connection,
// so a long keep-alive connection is not counted once per request).
//
// Readings (vhost_features and auto_on_ctx, after conn_new / tls_rs /
// noreuse, stackFields):
//
//	relay=<pct>/<n>     of the n new connections with the TCP round trip
//	                    known, the share whose TLS round trip is above
//	                    2x the TCP one AND more than relayMinGapUS longer: a
//	                    relay that carries TCP but not TLS (a residential
//	                    proxy pool, a CONNECT / SOCKS proxy). The bar is the
//	                    2026-12-13 read's: 6 % of GR/CY passes with real
//	                    input above it, 60-73 % of the farm's passes.
//	syn_mis=<pct>/<n>   of the n new connections whose UA names an OS family
//	                    and whose SYN's option layout is one of the three
//	                    known (Linux, Apple, Windows), the share where they
//	                    disagree: each UA family wants its own SYN (Windows
//	                    → Windows, Apple → Apple, Android / Linux → Linux),
//	                    so a Windows or iPhone UA over a Linux SYN counts. The
//	                    TTL is not used (a home router or VPN rewrites it;
//	                    the 12-13 read found 8 people's Windows SYNs at TTL
//	                    64). The read: 0 of 151 GR/CY passes with input,
//	                    52-53 % of the farm's passes.
//	ja4n_top=<pct>/<n>  of the n new connections with a JA4N, the most
//	                    common one's share (a population, never one client).
//
// "-" = not measured. Corporate proxies, VPNs and mobile middleboxes read as
// relays too, and an HTTPS interceptor replaces the stack; iCloud Private
// Relay and Cloudflare WARP end TCP at a Linux egress, so a real iPhone or
// Windows user behind them reads as a SYN mismatch (and as a relay); a
// trusted peer that sends no client header and QUIC.cloud report their own
// connection; Tor Browser and resistFingerprinting browsers claim Windows on
// any OS (a mismatch, and Tor a relay too): nothing here ever decides alone (docs/challenge-arming.md
// §5.3; ROADMAP §8). On HTTP/3 the JA4N is there (a "q" JA4N, the hook runs
// for QUIC; $connection_requests counts the request streams, so cr = 1 is
// still the connection's first request), rtt and tcp are not (no TCP).

const (
	relayMinGapUS    = 150000 // µs: the TLS round trip this much above the TCP one
	stackJA4NMaxKeys = 64     // per bucket; the rest counts under stackOtherKey
	stackOtherKey    = "~other"
)

// relayOf reads a tls_rtt value: known reports whether the TCP figure was
// there, relay whether the TLS one is above the bar.
func relayOf(rtt string) (relay, known bool) {
	p := strings.Split(rtt, "/")
	if len(p) != 4 || p[1] == "-" {
		return false, false
	}
	tls, err1 := strconv.ParseInt(p[0], 10, 64)
	tcp, err2 := strconv.ParseInt(p[1], 10, 64)
	if err1 != nil || err2 != nil || tcp <= 0 {
		return false, false
	}
	return tls >= 2*tcp && tls-tcp > relayMinGapUS, true
}

// synFamily names a tcpfp's SYN by its option layout ("" = none of the
// three known): Linux (MSS, SACK-permitted, timestamps, NOP, window scale),
// Apple (… window scale, NOP, NOP, timestamps, SACK, EOL padding) and
// Windows (MSS, NOP, window scale, NOP, NOP, SACK).
func synFamily(tcp string) string {
	j, _, _ := strings.Cut(tcp, "/")
	p := strings.SplitN(j, "_", 4)
	if len(p) != 4 {
		return ""
	}
	k := p[1]
	switch {
	case strings.HasPrefix(k, "2-4-8-1-3"):
		return "linux"
	case strings.HasPrefix(k, "2-1-3-1-1-8-4"):
		return "apple"
	case k == "2-1-3-1-1-4" || strings.HasPrefix(k, "2-1-3-1-1-4-"):
		return "win"
	}
	return ""
}

// uaOSFamily names the OS a (lower-cased) UA claims, "" when it names none.
func uaOSFamily(ua string) string {
	switch {
	case strings.Contains(ua, "windows phone"):
		return "" // Windows Phone claims Android or iPhone tokens too: unknown
	case strings.Contains(ua, "windows nt"):
		return "win"
	case strings.Contains(ua, "iphone"), strings.Contains(ua, "ipad"), strings.Contains(ua, "mac os x"), strings.Contains(ua, "macintosh"):
		return "apple"
	case strings.Contains(ua, "android"):
		return "android"
	case strings.Contains(ua, "bsd"), strings.Contains(ua, "sunos"):
		return "" // a BSD stack is none of the three families
	case strings.Contains(ua, "; cros "), strings.Contains(ua, "linux"), strings.Contains(ua, "x11"):
		// "; cros " is ChromeOS's token ("x11; cros x86_64"): a bare "cros"
		// is inside "microsoft" (Office's protocol discovery, WebDAV).
		return "linux"
	}
	return ""
}

// synMismatch reports whether a UA's OS family and a SYN family disagree;
// known is false when either is unknown.
func synMismatch(uaOS, syn string) (mis, known bool) {
	if uaOS == "" || syn == "" {
		return false, false
	}
	want := uaOS // win → a Windows SYN, apple → an Apple one
	if uaOS == "android" {
		want = "linux" // Android is a Linux stack
	}
	return syn != want, true
}

// noteStack books a new connection's stack readings (called by noteConn
// for cr = 1).
func (b *bucketSW) noteStack(rec LogRec) {
	if rec.Bypass {
		return // a bypass-list crawler / CDN: a server stack by design (Applebot's Mac UA)
	}
	if rec.TLSRTT != "" {
		if relay, known := relayOf(rec.TLSRTT); known {
			b.rttN++
			if relay {
				b.relayN++
			}
		}
	}
	if rec.TCPFP != "" {
		if mis, known := synMismatch(uaOSFamily(rec.UA), synFamily(rec.TCPFP)); known {
			b.synN++
			if mis {
				b.synMis++
			}
		}
	}
	if rec.JA4N != "" {
		if b.ja4n == nil {
			b.ja4n = make(map[string]int)
		}
		k := rec.JA4N
		if _, ok := b.ja4n[k]; !ok {
			if len(b.ja4n) >= stackJA4NMaxKeys {
				k = stackOtherKey
			} else {
				k = strings.Clone(k) // a key must not pin the whole log line
			}
		}
		b.ja4n[k]++
		b.ja4nN++
	}
}

// stackFields renders relay= / syn_mis= / ja4n_top= for the window.
func (v *vhostShort) stackFields() string {
	if v == nil {
		return " relay=- syn_mis=- ja4n_top=-"
	}
	top := 0
	for k, n := range v.ja4n {
		if k != stackOtherKey && n > top {
			top = n
		}
	}
	return " relay=" + pctN(v.relayN, v.rttN) + " syn_mis=" + pctN(v.synMis, v.synN) + " ja4n_top=" + pctN(top, v.ja4nN)
}
