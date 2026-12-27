package webdetector

import "strings"

// The "go" reading (2026-12-27, SHADOW; docs/challenge-arming.md §5.3): a
// browser's UA on the TLS and HTTP/2 stack of a program written in Go. It is
// known at the connection's first request, with no window and no crowd, so it
// speaks for a client that comes once and never runs the challenge page. The
// client ledger's line carries it (client_ledger.go, "go"); nothing reads it
// to act.
//
// The cipher list f57a46bbacb6 is the default one of Go's own TLS library
// (measured 2026-12-27 with go1.24 to go1.27 clients whose module asks for
// go 1.24; an older module sends 9dc949149365, which visitors with cookies
// and page files carry too, so it is not here). The list alone is not enough
// to say "a bot": iPhones in Greece browse on it with part c 7f0f34a4126d,
// most likely behind a filter or VPN app written in Go. So the key is the
// whole JA4N with the HTTP/2 fingerprint next to it, and only the pairs one
// fleet read pinned (browser UAs, 8 nodes, 2026-12-24 to 12-27): 3,511,108
// visits, 17 % of all, 1,804,191 of them never challenged, none solved with
// real input, 4 from GR/CY loaded pages like a browser (3 of them one address
// that wears many UAs). The same list's other pairs held 2,779 visits, 191 of
// them such GR/CY visits: 101 on those phones' part c, from home and mobile
// lines, nearly all the rest that one address again. The table is the corpus,
// never memory: a pair goes in once a read has shown it on a crowd of visits
// (each of these has 4,000+) and not on people.
//
// Not read: a bot that says so and a UA that names no browser (webhooks,
// monitors and couriers' tools use Go honestly), a bypass-list client, a
// request a trusted proxy relayed (its handshake is the proxy's), and an
// Opera UA ("OPR/": Opera's own servers fetch pages for its users, from Go).
//
// The JA4N and the HTTP/2 fingerprint are logged on a connection's first
// request only, so a visit whose pages all came later on their connections
// reads nothing: the count is a little low, never high.
var goStacks = map[goStack]bool{
	// Go's own HTTP/2 client (measured with go1.26: SETTINGS
	// 2:0,4:4194304,5:16384,6:10485760, a 1 GB window, a,m,p,s)
	{"t13d1312h2_f57a46bbacb6_ab7e3b40a677", 0xa361bdea}: true,
	// the same ciphers under other HTTP/2 settings
	{"t13d1312h2_f57a46bbacb6_f50d94e863eb", 0x534024a1}: true,
	{"t13d1314h2_f57a46bbacb6_80e41726e5f1", 0x534024a1}: true,
	{"t13d1313h2_f57a46bbacb6_9249cab70c77", 0xe1df6337}: true,
	// no ALPN: HTTP/1.1
	{"t13d131100_f57a46bbacb6_ab7e3b40a677", 0}: true,
	{"t13d131100_f57a46bbacb6_f50d94e863eb", 0}: true,
	{"t13d131100_f57a46bbacb6_e5728521abd4", 0}: true, // go1.25, go1.26
	{"t13d131000_f57a46bbacb6_e7c285222651", 0}: true, // go1.24
}

// goStack is a JA4N and the HTTP/2 fingerprint's hash (0: none reported).
type goStack struct {
	ja4n string
	h2   uint32
}

// onGoStack reports a request whose UA names a browser and whose connection
// is one of goStacks.
func onGoStack(rec LogRec) bool {
	if rec.JA4N == "" || rec.Proxied || rec.Bypass {
		return false
	}
	k := goStack{ja4n: rec.JA4N}
	if rec.H2Known {
		k.h2 = rec.H2
	}
	return goStacks[k] && browserUA(rec.UA)
}

// browserUA reports a UA (lower-cased, as the daemon reads it) that claims to
// be Chrome (or one built on it), Firefox or Safari, on a desktop or a phone.
func browserUA(ua string) bool {
	if !strings.HasPrefix(ua, "mozilla/5.0 (") || strings.Contains(ua, "opr/") || isBotUA(ua) {
		return false
	}
	for _, s := range []string{"chrome/", "crios/", "firefox/", "fxios/"} {
		if strings.Contains(ua, s) {
			return true
		}
	}
	return strings.Contains(ua, "version/") && strings.Contains(ua, "safari/")
}
