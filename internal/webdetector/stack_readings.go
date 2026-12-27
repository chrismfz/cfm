package webdetector

import (
	"sort"
	"strconv"
	"strings"
)

// The stack per request (2026-12-13, SHADOW; step 2 of the edge readings):
// the ingest extension column's "j" (the connection's JA4N), "rtt" (cfm-edge's
// $cfm_tls_rtt) and "tcp" (the SYN), booked once per connection (on its
// first request, cr = 1: the handshake and the SYN belong to the connection)
// into a tally per address, and read PER CLIENT (firewall.CountKey): a
// client counts once however many connections it opens. Read per connection
// (the first build, 2026-12-13 afternoon), a few bots opening a new
// connection per request outweighed a site's people, who open one or two:
// oikoshomeware.com read syn_mis 55 % with 5 % new connections.
//
// Readings (vhost_features and auto_on_ctx, after conn_new / tls_rs /
// noreuse, stackFields):
//
//	relay=<pct>/<n>     of the n clients with a TCP round trip known on a
//	                    new connection, the share most of whose connections
//	                    read a TLS round trip above 2x the TCP one AND more
//	                    than relayMinGapUS longer: a
//	                    relay that carries TCP but not TLS (a residential
//	                    proxy pool, a CONNECT / SOCKS proxy). The bar is the
//	                    2026-12-13 read's: 6 % of GR/CY passes with real
//	                    input above it, 60-73 % of the farm's passes.
//	syn_mis=<pct>/<n>   of the n clients with a new connection whose UA names
//	                    an OS family and whose SYN's option layout is one of
//	                    the three known (Linux, Apple, Windows), the share
//	                    most of whose such connections disagree: each UA family wants its own SYN (Windows
//	                    → Windows, Apple → Apple, Android / Linux → Linux),
//	                    so a Windows or iPhone UA over a Linux SYN counts. The
//	                    TTL is not used (a home router or VPN rewrites it;
//	                    the 12-13 read found 8 people's Windows SYNs at TTL
//	                    64). The read: 0 of 151 GR/CY passes with input,
//	                    52-53 % of the farm's passes.
//	ja4n_top=<pct>/<n>  of the n clients with a JA4N (each client's last; for
//	                    a /64 whichever address merges last), the most common
//	                    one's share (a population, never one client).
//
// "-" = not measured. Corporate proxies, VPNs and mobile middleboxes read as
// relays too, and an HTTPS interceptor replaces the stack; iCloud Private
// Relay and Cloudflare WARP end TCP at a Linux egress, so a real iPhone or
// Windows user behind them reads as a SYN mismatch (and as a relay); a
// trusted peer that sends no client header reports its own connection (a
// bypass-list client, QUIC.cloud included, is left out); Tor Browser and resistFingerprinting browsers claim Windows on
// any OS (a mismatch, and Tor a relay too): nothing here ever decides alone (docs/challenge-arming.md
// §5.3; ROADMAP §8). On HTTP/3 the JA4N is there (a "q" JA4N, the hook runs
// for QUIC; $connection_requests counts the request streams, so cr = 1 is
// still the connection's first request), rtt and tcp are not (no TCP).

// relayMinGapUS: the TLS round trip this much above the TCP one (µs).
const relayMinGapUS = 150000

// stackTally is one address's stack readings over its new connections.
type stackTally struct {
	rttN, relayN, synN, synMis int
	ja4n                       string // the last JA4N seen
	// mis: the last mismatch seen, "<ua os>><syn family>/<ttl>" (the
	// stack_sample line's diagnosis), "" when none.
	mis string
}

// plus returns t with u added (values: the window's merge never writes into
// a bucket's tally).
func (t stackTally) plus(u stackTally) stackTally {
	t.rttN += u.rttN
	t.relayN += u.relayN
	t.synN += u.synN
	t.synMis += u.synMis
	if u.ja4n != "" {
		t.ja4n = u.ja4n
	}
	if u.mis != "" {
		t.mis = u.mis
	}
	return t
}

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

// synFamily names a SYN (tlsfp's layout) by its options ("" = none of the
// three known): Linux (MSS, SACK-permitted, timestamps, NOP, window scale),
// Apple (… window scale, NOP, NOP, timestamps, SACK, EOL padding) and
// Windows (MSS, NOP, window scale, NOP, NOP, SACK). An option kind is matched
// whole: before 2026-12-28 a made-up kind such as 38 read as a 3.
func synFamily(tcp string) string {
	k, _, ok := strings.Cut(tcp, "/")
	switch {
	case !ok:
		return ""
	case strings.HasPrefix(k, "mstnw"):
		return "linux"
	case strings.HasPrefix(k, "mnwnnts"):
		return "apple"
	case strings.HasPrefix(k, "mnwnns"):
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

// noteStack books a new connection's stack readings into its address's
// tally (called by noteConn for cr = 1). A bypass-list client is left out.
func (b *bucketSW) noteStack(rec LogRec) {
	if rec.Bypass {
		return // a bypass-list crawler / CDN: a server stack by design (Applebot's Mac UA)
	}
	if rec.TLSRTT == "" && rec.TCPFP == "" && rec.JA4N == "" {
		return
	}
	if b.ipStack == nil {
		b.ipStack = make(map[string]stackTally)
	}
	key := rec.IP
	t, seen := b.ipStack[key]
	if !seen {
		key = strings.Clone(key) // a key must not pin the log line
	}
	defer func() { b.ipStack[key] = t }()
	if rec.TLSRTT != "" {
		if relay, known := relayOf(rec.TLSRTT); known {
			t.rttN++
			if relay {
				t.relayN++
			}
		}
	}
	if rec.TCPFP != "" {
		os, fam := uaOSFamily(rec.UA), synFamily(rec.TCPFP)
		if mis, known := synMismatch(os, fam); known {
			t.synN++
			if mis {
				t.synMis++
				ttl := ""
				if p := strings.Split(rec.TCPFP, "/"); len(p) == 6 {
					ttl = p[4]
				}
				t.mis = os + ">" + fam + "/" + ttl
			}
		}
	}
	if rec.JA4N != "" && rec.JA4N != t.ja4n {
		t.ja4n = strings.Clone(rec.JA4N) // a value must not pin the whole log line
	}
}

// stackFields renders relay= / syn_mis= / ja4n_top= for the window, per
// client: a client is a relay / a mismatch when more than half of its
// readable connections are.
func (v *vhostShort) stackFields() string {
	if v == nil || len(v.ipStack) == 0 {
		return " relay=- syn_mis=- ja4n_top=-"
	}
	per := map[string]stackTally{}
	for ip, t := range v.ipStack {
		k := v.countKey(ip)
		per[k] = per[k].plus(t)
	}
	rttC, relayC, synC, misC, jC := 0, 0, 0, 0, 0
	ja := map[string]int{}
	for _, t := range per {
		if t.rttN > 0 {
			rttC++
			if 2*t.relayN > t.rttN {
				relayC++
			}
		}
		if t.synN > 0 {
			synC++
			if 2*t.synMis > t.synN {
				misC++
			}
		}
		if t.ja4n != "" {
			jC++
			ja[t.ja4n]++
		}
	}
	top := 0
	for _, n := range ja {
		if n > top {
			top = n
		}
	}
	return " relay=" + pctN(relayC, rttC) + " syn_mis=" + pctN(misC, synC) + " ja4n_top=" + pctN(top, jC)
}

// stackSampleMax: the stack_sample line's clients per vhost.
const stackSampleMax = 6

// stackSampleLine is the diagnostic line after a vhost_features line
// (SHADOW, log only; 2026-12-13): up to stackSampleMax of the window's
// addresses that read as a SYN mismatch, so a read can see WHO they are
// before syn_mis means anything (a mobile carrier's middlebox re-sending
// SYNs from a Linux stack, or real-Chrome bots on Linux servers):
//
//	[abuse-shadow] signal=stack_sample host=<h> mis=<n>/<m> sample=<ip>|AS<asn>|<asn name>|<ua os>><syn>/<ttl>|ch<0,1,->|relay<0,1,->,…
//
// Fields are "|"-separated ("|" never appears in an IPv6 address, ":" does),
// the clients with the most mismatched connections first. n of m addresses
// with a readable SYN mismatch; ch: sent Sec-CH-UA (a
// Chromium UA on TLS; "-" not one); relay: most of its connections read as
// a relay ("-" no TCP figure). The ASN name is cut to 24 characters, its
// spaces and separators replaced. "" when no address mismatches.
func (e *Engine) stackSampleLine(host string, v *vhostShort) string {
	if v == nil || len(v.ipStack) == 0 {
		return ""
	}
	var ips []string
	known := 0
	for ip, t := range v.ipStack {
		if t.synN == 0 {
			continue
		}
		known++
		if 2*t.synMis > t.synN && t.mis != "" {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return ""
	}
	// The clients with the most mismatched connections first (then by
	// address, for a stable line): the lowest addresses are no sample.
	sort.Slice(ips, func(i, j int) bool {
		a, b := v.ipStack[ips[i]].synMis, v.ipStack[ips[j]].synMis
		if a != b {
			return a > b
		}
		return ips[i] < ips[j]
	})
	n := len(ips)
	if len(ips) > stackSampleMax {
		ips = ips[:stackSampleMax]
	}
	parts := make([]string, 0, len(ips))
	for _, ip := range ips {
		t := v.ipStack[ip]
		asn, name := "AS0", "-"
		if e.enr != nil {
			g := e.enr.LookupCachedOrGeo(ip)
			if g.ASN != 0 {
				asn = "AS" + strconv.FormatUint(uint64(g.ASN), 10)
			}
			if g.ASNName != "" {
				name = sampleToken(g.ASNName, 24)
			}
		}
		ch := "-"
		if f := v.ipHdr[ip]; f&hdrFChromium != 0 {
			ch = "0"
			if f&hdrFChromiumCH != 0 {
				ch = "1"
			}
		}
		relay := "-"
		if t.rttN > 0 {
			relay = "0"
			if 2*t.relayN > t.rttN {
				relay = "1"
			}
		}
		parts = append(parts, ip+"|"+asn+"|"+name+"|"+t.mis+"|ch"+ch+"|relay"+relay)
	}
	return "[abuse-shadow] signal=stack_sample host=" + host + " mis=" + strconv.Itoa(n) + "/" + strconv.Itoa(known) + " sample=" + strings.Join(parts, ",")
}

// sampleToken keeps [A-Za-z0-9.-], turns anything else into "_", cut to max.
func sampleToken(s string, max int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < max; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	return string(b)
}
