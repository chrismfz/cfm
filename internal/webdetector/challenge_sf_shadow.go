package webdetector

import (
	"net/http"
	"strings"
)

// Sec-Fetch at the challenge (2026-12-15, SHADOW: scored by nothing).
//
// The client-ledger replay of 2026-12-15 (8 nodes, one day; visits, not
// clients: 1,560 people's, solved with input, and 61,037 farm ones,
// rejected and never solved) read the visits' pre-challenge requests: 77 %
// of the farm had never sent Sec-Fetch-Mode over TLS before its challenge,
// against 0.8 % of the people (13). As a pass rule it leaks (the farms that
// send it differ per node: earth's real-Chrome farm 31 %), so it is read
// the other way round, as a tell under an arm. Before anything decides on it, this measures it at the
// verify, where a decision would be taken:
//
//	sf_pg=ok|miss  the visit's requests up to and including its first
//	               challenged request (the client ledger's pre view): ok =
//	               at least one carried Sec-Fetch-Mode over TLS, miss = none
//	               did. Absent: a panel-scope verify (the ledger's key has no
//	               port: it holds the web visit), a visit with no challenged
//	               request in the ledger (an unsolicited solve, a re-solve
//	               after the visit was written; off, capped, not yet
//	               ingested), no request over TLS read, or a UA not expected
//	               to send it.
//	sf_v=ok|miss   the verify request itself (the challenge page's own
//	               fetch POST): Sec-Fetch-Mode present or not. Web scope
//	               only (the panel ports' verify sets no X-CFM-Peer).
//	               Absent: the edge's scheme was not https, the client came through a
//	               trusted proxy (Cloudflare: the edge's scheme is the
//	               proxy's, not the visitor's, who may be on http), or the
//	               UA is not expected to send it.
//
// "Expected to send it" is header_readings.go's rule: a Chromium 80+ UA or
// a Firefox 90+ UA that is not a fork. Both are lower bounds on a farm (one
// that sends the header once passes) and an HTTPS interceptor or a privacy
// proxy may strip the header from a real browser. docs/challenge-arming.md
// §5.3; nothing reads these fields.

// sfExpected reports a UA whose engine sends Sec-Fetch-* to a secure
// origin (header_readings.go noteHdr's hdrFModern rule). ua lower-cased.
func sfExpected(ua string) bool {
	if ua == "" || isBotUA(ua) {
		return false
	}
	return uaMajor(ua, "chrome/") >= 80 || (uaMajor(ua, "firefox/") >= 90 && !firefoxFork(ua))
}

// sfVerifyReading is sf_v for a verify request whose edge scheme is proto.
// A request a trusted proxy relayed (the edge's realip replaced the peer:
// X-CFM-Peer, the TCP peer, differs from X-Real-IP, the client) is not
// read: proto is the proxy's hop.
func sfVerifyReading(h http.Header, ua, proto string) string {
	if peer := strings.TrimSpace(h.Get("X-CFM-Peer")); peer != "" && peer != strings.TrimSpace(h.Get("X-Real-IP")) {
		return ""
	}
	if proto != "https" || !sfExpected(ua) {
		return ""
	}
	if h.Get("Sec-Fetch-Mode") != "" {
		return "ok"
	}
	return "miss"
}

// sfPre is the visit's Sec-Fetch counts at its first challenged request;
// ok false when the ledger holds no visit for (host, ip) or the visit had
// no challenged request.
func (l *clientLedgerT) sfPre(host, ip string) (n, mode int32, ok bool) {
	if !clientLedgerOn.Load() || host == "" || ip == "" {
		return 0, 0, false
	}
	key := clientKey{host, ip}
	sh := l.shard(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	v := sh.visits[key]
	if v == nil || v.pre == nil {
		return 0, 0, false
	}
	return v.pre.sfN, v.pre.sfMode, true
}

// sfPageReading is sf_pg for a solve of scope on host from ip with ua.
func sfPageReading(scope, host, ip, ua string) string {
	if scope != "web" || !sfExpected(ua) {
		return ""
	}
	n, mode, ok := clientLedger.sfPre(normalizeHost(host), ip)
	if !ok || n == 0 {
		return ""
	}
	if mode > 0 {
		return "ok"
	}
	return "miss"
}

// setSFReadings fills sf_v and sf_pg at the verify.
func (s *ChallengeSolve) setSFReadings(r *http.Request) {
	ua := strings.ToLower(r.UserAgent())
	if s.Scope == "web" {
		s.SFV = sfVerifyReading(r.Header, ua, trustedForwardedProto(r))
	}
	s.SFPg = sfPageReading(s.Scope, s.Host, s.IP, ua)
}

// SFSuffix renders " sf_pg= sf_v=", each only when read.
func (s ChallengeSolve) SFSuffix() string {
	out := ""
	if s.SFPg != "" {
		out += " sf_pg=" + s.SFPg
	}
	if s.SFV != "" {
		out += " sf_v=" + s.SFV
	}
	return out
}
