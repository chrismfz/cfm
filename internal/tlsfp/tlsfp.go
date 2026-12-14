// Package tlsfp parses the TLS ClientHello summary the edge stamps onto a
// request as X-CFM-TLS, and reduces it to a short stable id.
//
// The point of the signal: everything else CFM sees on a challenge solve is
// written by the client — the User-Agent, the cookies, the PoW solution, the
// timing. The TLS handshake is written by its TLS stack before any HTTP is
// sent. A client claiming "Chrome/118" whose handshake does not look like
// Chrome's is lying in a way no header edit can fix.
//
// The id is a poor-man's JA3, not a JA4: it hashes the cipher suites and
// curves the client offered plus the negotiated protocol and ALPN, not the
// extension list. Enough for a coherence check, and it needs no module or
// patched edge. See configs/lua/cfm_tlsfp.lua for the producer. An edge with
// the ssl_client_hello hook also sends the real JA4 (Print.JA4/JA4N, SHADOW,
// docs/challenge.md §10, N6), and cfm-edge the HTTP/2 one
// (Print.H2FP, SHADOW, N3); the id includes neither.
//
// The id was log-first through its burn-in, and AUTOMATIC decisions still
// never key on it (the shadow-first invariant for signals). Since the E3 node
// slice, one ENFORCEMENT path exists: an OPERATOR-armed per-fingerprint policy
// (cfm-web fingerprint_policies → the agent pull → FingerprintPolicyForID →
// the /nginx/fppolicy bridge lookup, webdetector/fppolicy.go). The
// fingerprint-to-UA mapping remains something to DERIVE from real traffic —
// writing it from memory is the mistake internal/uaplausible exists to warn
// about; the cipher names are also OpenSSL-build dependent, so a table lifted
// from another fleet would not even be comparable.
//
// TRUST BOUNDARY (revisited for the E3 enforcement, as promised): the edge
// clears any client-supplied X-CFM-TLS before setting its own, so in edge mode
// the value is edge-generated. Enforcement inputs stay on that safe side —
// the /nginx/fppolicy lookup's tuple is built by the edge itself
// (cfm_tlsfp.value()) and travels over the token-authed bridge socket, never a
// client header. A client that reaches the daemon's listener directly
// (loopback / legacy DNAT) can still supply a header, which today taints only
// LOG/EVIDENCE surfaces (solve lines, solver-farm findings): it cannot evade
// an armed policy (its spoofed value never feeds the edge lookup), and using
// it to frame a victim bucket into a conviction is bounded by the conviction
// needing wide IP/subnet/country spread AND enforcement being a manual,
// permission-gated operator arm on the corroborated evidence.
//
// A request relayed by a TRUSTED PROXY (Cloudflare, trusted_proxies.conf) gets
// no header at all: the edge's handshake there is the proxy's, not the
// client's, and cfm_tlsfp.value() returns nil for it (2026-09-23). Every
// visitor of a proxied vhost otherwise shared one id, which the solver-farm
// detector convicted as a farm (docs/challenge.md §1.1).
package tlsfp

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// maxHeader bounds what is parsed at all. The producer (cfm_tlsfp.lua
// MAX_TOTAL) caps its output at the same 2048 bytes; anything longer is not an
// edge value, and an unbounded client-supplied string never reaches a log line.
const maxHeader = 2048

// Print is a parsed ClientHello summary.
type Print struct {
	// Raw is the sanitised header value, kept so the full tuple can be written
	// once per distinct fingerprint instead of on every solve.
	Raw string
	// ID is 8 lowercase hex characters identifying the fingerprint.
	ID string

	// Ciphers and Curves are the lists the client offered, with GREASE code
	// points removed — see stripGREASE for why that is mandatory rather than
	// tidy. Raw keeps the value exactly as the edge sent it, GREASE included, so
	// the evidence line is faithful while the analysis fields are comparable.
	Proto   string // negotiated TLS version
	Ciphers string // cipher suites the client offered, GREASE removed
	Curves  string // curves the client offered, GREASE removed
	ALPN    string // negotiated ALPN
	HTTP    string // HTTP/2.0 or HTTP/1.1
	// GREASE reports that at least one GREASE code point was stripped. Worth
	// recording during the log-first phase: it answers whether GREASE survives
	// OpenSSL's ClientHello parsing into these variables on this edge at all,
	// which decides how much the stripping is actually doing.
	GREASE bool
	// Resumed reports a resumed TLS session. It matters when reading the data:
	// a resumed handshake can carry thinner cipher/curve lists, so a reader must
	// be able to tell that apart from an unusual client.
	Resumed bool
	// Truncated reports that the edge had to cut a list at its length bound and
	// said so with a TRUNC token. Such a fingerprint is still stable for one
	// client — the cut is deterministic — but two clients whose lists agree up
	// to the bound collapse onto one id, so a truncated print is weaker evidence
	// than a whole one and any analysis that counts distinct clients must say so.
	Truncated bool

	// JA4 and JA4N are the connection's real JA4 (FoxIO) and the same without
	// the session extensions 41/42, read by the edge in ssl_client_hello
	// (configs/lua/cfm_ja4.lua, fields 8 and 9). SHADOW: logged beside the id,
	// never part of it, and nothing decides on them (the solver-farm JA4N
	// shadow groups by JA4N, log-only). Empty when the edge sent
	// none or the value is not JA4-shaped.
	JA4  string
	JA4N string

	// H2FP is the client's HTTP/2 fingerprint: cfm-edge's $cfm_h2fp (Akamai's
	// SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO plus the first HEADERS frame's
	// priority), re-encoded by cfm_tlsfp.lua as field 10 with "/" between the
	// parts, "," in SETTINGS, the pseudo-headers as letters ("masp") and "_"
	// for a truncated list. SHADOW: logged, never part of the id, and nothing
	// decides on it. It describes the client's HTTP/2 stack, which an HTTPS
	// interceptor (AdGuard on a phone, a corporate proxy) replaces, so it can
	// never be a reject tell on its own. Empty on HTTP/1.1 and HTTP/3, on an
	// edge without the variable, and when the value is not of that shape.
	H2FP string

	// TLSRTT is cfm-edge's $cfm_tls_rtt (patch 0003, field 11): the
	// handshake's round trip measured twice, "tls_us/tcp_srtt_us/
	// tcp_rttvar_us/retrans" ("tls_us/-/-/-" without TCP_INFO). A relay that
	// carries the TCP connection but not the TLS session (a CONNECT / SOCKS
	// proxy, a residential proxy pool) makes the TLS figure longer than the
	// TCP one by the relay-to-client leg. The TLS figure includes the
	// client's own handshake work (a few ms for a browser, tens of ms for a
	// CLI tool), so a reader compares the two, never the TLS figure alone.
	// SHADOW: logged, nothing decides on it; corporate proxies and some VPNs
	// read as relays too. Empty when absent or not of that shape.
	TLSRTT string
	// TCPFP is cfm-edge's $cfm_tcpfp (patch 0004, field 12): the client's
	// TCP SYN as JA4T (window_optionkinds_mss_wscale) / TTL as received /
	// flags ("d" IPv4 DF, "e" ECN, "de", "-"), nginx's "|" written "/". It
	// is the operating system's stack, so a Windows UA over a Linux SYN is a
	// relay or a person behind one. SHADOW, like the rest; a NAT or CGNAT
	// lowers the TTL, a relay sends its own SYN. Empty when absent.
	TCPFP string
}

// rttShape is field 11: four uint32s, or the TLS one and three dashes.
var rttShape = regexp.MustCompile(`^[0-9]{1,10}/(?:[0-9]{1,10}/[0-9]{1,10}/[0-9]{1,10}|-/-/-)$`)

// tcpShape is field 12: JA4T (window, option kinds of at most three digits
// joined by "-" or "00", MSS, window scale) / TTL / flags.
var tcpShape = regexp.MustCompile(`^[0-9]{1,5}_[0-9]{1,3}(?:-[0-9]{1,3})*_[0-9]{1,5}_[0-9]{1,3}/[0-9]{1,3}/(?:d|e|de|-)$`)

// TLSRTTField / TCPFPField / JA4Field return s when it has field 11's /
// field 12's / a JA4's shape, else "": the same checks Parse applies, for a
// reader that gets the values some other way (the ingest extension column,
// webdetector/ingest_ext.go).
func TLSRTTField(s string) string { return shaped(rttShape, s) }
func TCPFPField(s string) string  { return shaped(tcpShape, s) }
func JA4Field(s string) string    { return ja4Field(s) }

// QTPField returns s when it is cfm_ja4.lua's qtp (the QUIC transport
// parameters' fingerprint: NN_<12 hex>_<12 hex>), else "".
func QTPField(s string) string { return shaped(qtpShape, s) }

// shaped returns s when re matches it, else "".
func shaped(re *regexp.Regexp, s string) string {
	if re.MatchString(s) {
		return s
	}
	return ""
}

// h2Shape is field 10: SETTINGS / WINDOW / PRIORITY frames / pseudo-header
// letters / the first HEADERS frame's priority (each number at most uint32).
var h2Shape = regexp.MustCompile(`^` +
	`(?:[0-9]{1,10}:[0-9]{1,10}(?:,[0-9]{1,10}:[0-9]{1,10})*(?:,_)?)?` +
	`/[0-9]{1,10}` +
	`/(?:0|[0-9]{1,10}:[01]:[0-9]{1,10}:[0-9]{1,3}(?:,[0-9]{1,10}:[01]:[0-9]{1,10}:[0-9]{1,3})*(?:,_)?)` +
	`/[masprx]*_?` +
	`/(?:0|[01]:[0-9]{1,10}:[0-9]{1,3})$`)

// h2Field returns s when it is a field-10 HTTP/2 fingerprint, else "".
func h2Field(s string) string {
	if h2Shape.MatchString(s) {
		return s
	}
	return ""
}

// ja4Shape is JA4's a_b_c: proto (t/q/d) + version + SNI + two counts + ALPN,
// then two 12-hex hashes.
var ja4Shape = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-zA-Z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// qtpShape is cfm_ja4.lua's qtp: the parameters counted (two digits), the
// hash of their ids, the hash of the values it reads (lower-case hex).
var qtpShape = regexp.MustCompile(`^[0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// ja4Field returns s when it is a JA4, else "".
func ja4Field(s string) string {
	if ja4Shape.MatchString(s) {
		return s
	}
	return ""
}

// truncMark is the token cfm_tlsfp.lua appends when it cuts a field. It stays
// in Ciphers/Curves and therefore in the id on purpose: a truncated list must
// not hash equal to a client that genuinely offered exactly that shorter list.
const truncMark = "TRUNC"

// truncated reports whether a colon-separated list carries the edge's cut
// marker as one of its tokens.
func truncated(list string) bool {
	for _, tok := range strings.Split(list, ":") {
		if tok == truncMark {
			return true
		}
	}
	return false
}

// safe reports whether the value contains only characters the producer can
// emit. Anything else means the value did not come from the edge's sanitiser,
// so it is rejected outright rather than cleaned up — a value that needed
// cleaning is not a measurement of anything.
func safe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':', c == '/', c == ',', c == '+', c == '|':
		default:
			return false
		}
	}
	return true
}

// Parse reads the X-CFM-TLS header. ok is false when the header is absent,
// malformed, or from a version this build does not understand — callers treat
// that as "no fingerprint", never as an error worth failing a request over.
func Parse(header string) (Print, bool) {
	h := strings.TrimSpace(header)
	if h == "" || len(h) > maxHeader || !safe(h) {
		return Print{}, false
	}
	f := strings.Split(h, "|")
	// version + protocol at minimum; the rest may be empty on an older edge
	// whose nginx lacks $ssl_curves or $ssl_alpn_protocol.
	if len(f) < 2 || f[0] != "1" {
		return Print{}, false
	}
	at := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	ciphers, cipherGREASE := stripGREASE(at(2))
	curves, curveGREASE := stripGREASE(at(3))
	p := Print{
		Raw:     h,
		Proto:   at(1),
		Ciphers: ciphers,
		Curves:  curves,
		ALPN:    at(4),
		HTTP:    at(5),
		Resumed: at(6) == "r",
		GREASE:  cipherGREASE || curveGREASE,

		Truncated: truncated(ciphers) || truncated(curves),

		JA4:  ja4Field(at(7)),
		JA4N: ja4Field(at(8)),
		H2FP: h2Field(at(9)),

		TLSRTT: shaped(rttShape, at(10)),
		TCPFP:  shaped(tcpShape, at(11)),
	}
	if p.Proto == "" {
		return Print{}, false
	}
	p.ID = id(p)
	return p, true
}

// stripGREASE removes GREASE code points from a colon-separated cipher or curve
// list and reports whether any were found.
//
// This is not cosmetic — without it the whole signal would be close to useless.
// Chrome (and every stack that follows RFC 8701) inserts a GREASE value chosen
// at random per connection into its cipher list and its supported_groups, to
// keep middleboxes from ossifying on a fixed set. nginx renders values OpenSSL
// does not know as hex, so a GREASE value lands in $ssl_ciphers/$ssl_curves as
// 0x?a?a and CHANGES ON EVERY CONNECTION. Hashing it would give one real client
// up to 16x16 distinct ids, destroying the grouping the id exists for and
// filling the first_seen dictionary with noise until it hit its bound.
//
// This is exactly why JA4 strips GREASE and why the original JA3 was criticised
// for not doing so. Whether GREASE actually survives into these variables
// depends on how the edge's OpenSSL parses the ClientHello, which is one of the
// things the log-first phase is meant to establish — hence Print.GREASE, so the
// answer comes from the data rather than from an assumption either way.
//
// The list ORDER is untouched: it is the client's offered order, which is stable
// per stack and part of what makes the fingerprint discriminating. Only the
// randomised entries are dropped.
func stripGREASE(list string) (string, bool) {
	if list == "" {
		return "", false
	}
	parts := strings.Split(list, ":")
	kept := parts[:0]
	found := false
	for _, tok := range parts {
		if isGREASE(tok) {
			found = true
			continue
		}
		kept = append(kept, tok)
	}
	if !found {
		return list, false
	}
	return strings.Join(kept, ":"), true
}

// isGREASE reports whether tok is one of the 16 GREASE code points as nginx
// renders an unrecognised cipher suite or curve: 0x0a0a, 0x1a1a, … 0xfafa —
// two identical bytes whose low nibble is 0xa.
func isGREASE(tok string) bool {
	if len(tok) != 6 || tok[0] != '0' || (tok[1] != 'x' && tok[1] != 'X') {
		return false
	}
	hi1, lo1 := lowerHex(tok[2]), lowerHex(tok[3])
	hi2, lo2 := lowerHex(tok[4]), lowerHex(tok[5])
	if lo1 != 'a' || lo2 != 'a' || hi1 != hi2 {
		return false
	}
	return (hi1 >= '0' && hi1 <= '9') || (hi1 >= 'a' && hi1 <= 'f')
}

func lowerHex(c byte) byte {
	if c >= 'A' && c <= 'F' {
		return c + ('a' - 'A')
	}
	return c
}

// id hashes the parts that describe the CLIENT.
//
// HTTP version and session resumption are excluded on purpose. Both are
// per-request or per-session facts rather than properties of the client's TLS
// stack, so folding them in would split one client across several ids and
// destroy the grouping the id exists to provide.
func id(p Print) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"1", p.Proto, p.Ciphers, p.Curves, p.ALPN}, "|")))
	return hex.EncodeToString(sum[:4])
}
