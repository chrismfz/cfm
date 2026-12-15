package webdetector

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"cfm/internal/enrich"
)

// Network identity of a solving client — country, ASN and PTR — resolved ONCE
// at verify and carried on the ChallengeSolve, so the result=solved line, the
// result=v2_reject line and both history rows (challenge_solved,
// challenge_v2_reject) all render the same answer.
//
// It exists for false-positive hunting on the ChallengeV2 rung. Before it, a
// v2_reject line carried the score, tells, readings, grain, TLS fingerprint and
// UA but no network identity, so judging whether a rejected client was a farm
// or a person took a separate manual lookup per address — and the rejects were
// the one population with no durable row at all. Log/corpus only: nothing
// scores or gates on these fields.

// challengeSolveEnricher maps a solving client's IP to its enrichment. Wired on
// every engine build (SetChallengeSolveEnricher, engine.go) and cleared when
// that engine has no enricher; nil leaves every geo field empty — fail-open,
// the solve itself is never affected.
//
// It must never block: verify is on the request path, and a cold reverse
// lookup can take up to a second. So the engine wires it as two non-blocking
// halves — country/ASN from a live mmdb read (microseconds, no DNS; the cached
// record could be up to a day stale), PTR from the cached-or-async path
// (served when warm, resolved in the background otherwise). The page load that
// served this challenge already went through the bridge, so by verify the PTR
// is usually warm.
//
// "Once" is per record. When a country/ASN policy is armed, the verify-side
// check (GeoPolicyActionForIP) does its own lookup — but from the same live
// mmdb read (engine.go), so the line's cc=/asn= and the gate agree, except in
// the instant a database refresh lands between the two reads. It used to read
// through the enricher's cache, whose hits survive an mmdb update — up to 24h
// stale, or empty if cached before the mmdb loaded — and a `v2=geo` line whose
// cc= fell outside the armed set was that lag. Seen now, that is a bug to report.
var challengeSolveEnricher atomic.Pointer[func(ip string) enrich.Result]

// SetChallengeSolveEnricher installs the resolver behind the solve's network
// identity; nil disables it (all geo fields stay empty).
func SetChallengeSolveEnricher(fn func(ip string) enrich.Result) {
	if fn == nil {
		challengeSolveEnricher.Store(nil)
		return
	}
	challengeSolveEnricher.Store(&fn)
}

// verifyRejectGeo maps a verify_reject client's IP to its country and ASN
// (the live mmdb read only, never a reverse lookup: a reject flood must not
// start one per address). Wired next to challengeSolveEnricher; nil leaves
// the line without geo and the reject uncounted.
var verifyRejectGeo atomic.Pointer[func(ip string) enrich.Result]

// SetVerifyRejectGeo installs the verify_reject geo lookup; nil disables it.
func SetVerifyRejectGeo(fn func(ip string) enrich.Result) {
	if fn == nil {
		verifyRejectGeo.Store(nil)
		return
	}
	verifyRejectGeo.Store(&fn)
}

// verifyRejectIdentity is a verify_reject client's country and ASN (no PTR),
// as a ChallengeSolve so the line renders them through GeoSuffix.
func verifyRejectIdentity(ip string) ChallengeSolve {
	s := ChallengeSolve{IP: ip}
	p := verifyRejectGeo.Load()
	if p == nil || ip == "" {
		return s
	}
	r := (*p)(ip)
	s.CountryISO, s.ASN, s.ASNName = r.CountryISO, r.ASN, r.ASNName
	return s
}

// resolveGeo fills the solve's network-identity fields from the wired
// enricher. Called once per verify, before the v2 gate, so a rejected solve
// carries them too.
func (s *ChallengeSolve) resolveGeo() {
	p := challengeSolveEnricher.Load()
	if p == nil || s.IP == "" {
		return
	}
	r := (*p)(s.IP)
	s.Country = r.Country
	s.CountryISO = r.CountryISO
	s.ASN = r.ASN
	s.ASNName = r.ASNName
	s.PTR = r.PTR
}

// GeoSuffix renders the network identity for a [challenge] line:
//
//	cc=GR asn=6799 asn_name="OTEnet S.A." ptr=ppp-1-2.example.gr
//
// Every key is emitted only when resolved. Absent means "not resolved at
// verify" — and for ptr also "the address has none" — never a fabricated
// value: the same absent-never-zero rule sig= follows (D5b).
//
// asn_name is always quoted (organisation names carry spaces). cc and ptr go
// through logToken, because a PTR is chosen by whoever controls the address's
// reverse zone and may be read back from the persistent PTR store: the line
// must stay parseable whatever arrives.
func (s ChallengeSolve) GeoSuffix() string {
	var b strings.Builder
	if s.CountryISO != "" {
		b.WriteString(" cc=")
		b.WriteString(logToken(s.CountryISO))
	}
	if s.ASN != 0 {
		fmt.Fprintf(&b, " asn=%d", s.ASN)
	}
	if s.ASNName != "" {
		fmt.Fprintf(&b, " asn_name=%q", s.ASNName)
	}
	if s.PTR != "" {
		b.WriteString(" ptr=")
		b.WriteString(logToken(s.PTR))
	}
	return b.String()
}

// LegacyGeoTail renders the free-text " - (AS6799 OTEnet S.A., Greece)" tail
// the solved-hook line has always ended with. Kept byte-for-byte so tooling
// that reads it keeps working; it now renders from the fields resolved once at
// verify instead of from a second lookup of its own, so it can no longer
// disagree with GeoSuffix or the history row. "" when nothing resolved.
func (s ChallengeSolve) LegacyGeoTail() string {
	parts := make([]string, 0, 2)
	if s.ASN > 0 {
		if s.ASNName != "" {
			parts = append(parts, fmt.Sprintf("AS%d %s", s.ASN, s.ASNName))
		} else {
			parts = append(parts, fmt.Sprintf("AS%d", s.ASN))
		}
	}
	if s.Country != "" {
		parts = append(parts, s.Country)
	}
	if len(parts) == 0 {
		return ""
	}
	return " - (" + strings.Join(parts, ", ") + ")"
}

// addGeoPayload writes the resolved network identity into a history payload.
// Key names match the waf_trigger row (country / country_iso / asn / asn_name)
// so one query shape reads both. Unlike waf_trigger, an unresolved field is
// OMITTED rather than written as a zero: "asn": 0 would read as a resolved
// answer. ptr is stripped from scoped history rows as defence in depth only —
// scoped callers already see a per-IP PTR via drilldown/analyze-host; see
// redactScopedHistoryRows.
func (s ChallengeSolve) addGeoPayload(p map[string]interface{}) {
	if s.Country != "" {
		p["country"] = s.Country
	}
	if s.CountryISO != "" {
		p["country_iso"] = s.CountryISO
	}
	if s.ASN != 0 {
		p["asn"] = s.ASN
	}
	if s.ASNName != "" {
		p["asn_name"] = s.ASNName
	}
	if s.PTR != "" {
		p["ptr"] = s.PTR
	}
}

// LogURI is a request URI as one token of a key=value log line: a space, a
// tab, a double quote or another control byte is percent-encoded (the
// decoded next a solve line carries can hold any of them), the rest kept as
// is, so a client's path can neither add a field to the line nor end one
// early (cfm status counts these lines by token). Every challenge line that
// writes uri= unquoted writes it through this.
func LogURI(u string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(u); i++ {
		c := u[i]
		if c <= ' ' || c == '"' || c == 0x7f {
			if b.Len() == 0 {
				b.WriteString(u[:i])
			}
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return u
	}
	return b.String()
}

// LogToken is logToken for the detectors layer's solved line: a value a
// client controls (the Host header) is written bare only when it is a plain
// token, else Go-quoted, so no reader can be fed a forged key=value.
func LogToken(s string) string { return logToken(s) }

// logToken returns s bare when it is a plain token, quoted otherwise, so a
// value on a key=value line can never smuggle in a space, a quote or a newline.
func logToken(s string) string {
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':':
		default:
			return strconv.Quote(s)
		}
	}
	return s
}
