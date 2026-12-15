package webdetector

import (
	"net/http"
	"strings"
)

// Sec-Fetch at the challenge (2026-12-15, SHADOW: scored by nothing).
//
// The client-ledger replay of 2026-12-15 (8 nodes, one day: 1,560 people
// who solved with input, 61,037 farm clients rejected and never solved)
// read the visits' pre-challenge requests: 77 % of the farm had never sent
// Sec-Fetch-Mode over TLS before its challenge, against 0.8 % of the people
// (13). As a pass rule it leaks (the farms that send it differ per node:
// earth's real-Chrome farm 31 %), so it is read the other way round, as a
// tell under an arm. Before anything decides on it, this measures it at the
// verify, where a decision would be taken:
//
//	sf_pg=ok|miss  the visit's page requests up to its first challenged
//	               request (the client ledger's pre view; the visit so far
//	               when the ledger has no pre): ok = at least one carried
//	               Sec-Fetch-Mode over TLS, miss = none did. Absent: no
//	               visit in the ledger (off, capped, not yet ingested), no
//	               request over TLS read, or a UA not expected to send it.
//	sf_v=ok|miss   the verify request itself (the challenge page's own
//	               POST): Sec-Fetch-Mode present or not. Absent: the
//	               client's scheme was not https, or the UA is not expected
//	               to send it.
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

// sfVerifyReading is sf_v for a verify request whose client scheme is
// proto.
func sfVerifyReading(h http.Header, ua, proto string) string {
	if proto != "https" || !sfExpected(ua) {
		return ""
	}
	if h.Get("Sec-Fetch-Mode") != "" {
		return "ok"
	}
	return "miss"
}

// sfPre is the visit's Sec-Fetch counts at its first challenged request
// (the visit so far without one); ok false when the ledger holds no visit
// for (host, ip).
func (l *clientLedgerT) sfPre(host, ip string) (n, mode int32, ok bool) {
	if !clientLedgerOn.Load() || host == "" || ip == "" {
		return 0, 0, false
	}
	key := clientKey{host, ip}
	sh := l.shard(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	v := sh.visits[key]
	if v == nil {
		return 0, 0, false
	}
	if v.pre != nil {
		return v.pre.sfN, v.pre.sfMode, true
	}
	return v.sfN, v.sfMode, true
}

// sfPageReading is sf_pg for a solve on host from ip with ua.
func sfPageReading(host, ip, ua string) string {
	if !sfExpected(ua) {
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
	s.SFV = sfVerifyReading(r.Header, ua, trustedForwardedProto(r))
	s.SFPg = sfPageReading(s.Host, s.IP, ua)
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
