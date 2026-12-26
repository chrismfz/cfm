package webdetector

import (
	"cfm/internal/edgeban"
	"cfm/internal/firewall"
	"cfm/internal/logging"
	"cfm/internal/tlsfp"
	"cfm/internal/uaplausible"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
)

const (
	// verifyPath is the ONLY verify route. The legacy "/verify" alias was
	// removed 2026-09-29: nothing posted to it any more, and on the web
	// listener it was reached through cfm.lua's generic challenge proxy, which
	// does not clear or re-stamp the verify inputs (X-CFM-Panel-Port /
	// X-Forwarded-Port / X-CFM-TLS / X-Forwarded-Host) the way the exact
	// `location = /__cfm_verify` blocks do — so a client could choose its own
	// scope and fingerprint there.
	verifyPath    = "/__cfm_verify"
	challengePath = "/__cfm_challenge"
)

var clearanceBridgeTokenPath = "/var/lib/cfm/lua/cfm_bridge_token.lua"

type ChallengeServer struct {
	httpSrv *http.Server
	httpLn  net.Listener

	fw     firewall.Backend // abuse self-protection only (rlFirewallBlock → firewall.ExtendBlock)
	bridge *NginxBridge     // release path: ClearIP after solve

	cookieLife time.Duration // solved cookie lifetime (cfm_ok) and OK TTL

	// Tracks all goroutines started by Start(), including Serve() loops and the
	// ctx-cancel shutdown goroutine. Used on hot-reload to avoid port bind races.
	wg sync.WaitGroup

	// Self-protection: in-process rate limiting (per source IP) to reduce CPU
	// burn from spammers hitting / and especially /verify.
	rlMu     sync.Mutex
	rlByIP   map[string]*ipRateState
	rlLastGC time.Time

	// Optional: escalate self-protection bans into firewall blocks (local nft set with timeout).
	// Disabled by default to avoid surprises; enable later via config/plumbing if desired.
	rlFwEnabled   bool
	rlFwTTLPage   time.Duration
	rlFwTTLVerify time.Duration

	// Separate access log for per-request challenge HTTP lines ([challenge_http] ...).
	accessLogPath string
	accessLog     *challengeAccessLogger

	// Abuse blocking (many 4xx/5xx on non-verify paths inside challenge server)
	abuseEnabled  bool
	abuseWindow   time.Duration
	abuseBadN     int
	abuseBlockTTL time.Duration
	abuseCooldown time.Duration

	abuseMu   sync.Mutex
	abuseByIP map[string]*abuseState

	// Optional global ignore (wired by detectors layer, from [global] IGNORE_IPS/IGNORE_NETS).
	// If matched, challenge server will "auto-solve" (set cfm_ok + release) and redirect.
	ignoreFn  func(ipStr string) bool
	ignoreLog bool
}

type abuseState struct {
	winStart     time.Time
	badCount     int
	lastSeen     time.Time
	cooldownTill time.Time
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

// challengeAccessLogger writes [challenge_http] lines to a separate file.
// It opens lazily and falls back to logging.LogfCHALLENGES on failure.
type challengeAccessLogger struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

func newChallengeAccessLogger(path string) *challengeAccessLogger {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil
	}
	return &challengeAccessLogger{path: p}
}

// normalizeChallengeNext returns a same-origin path to send the client to
// after the challenge, or "/" when raw is not one. The result feeds both the
// verify 303's Location and the challenge page's JS, so it must never name
// another site: "//evil.com", "/\\evil.com" and a path hiding a control
// character (browsers strip tab/newline, so "/\t/evil.com" is "//evil.com")
// are refused. Before this, a crafted
// /__cfm_challenge?next=//evil.com sent a real user to evil.com right after
// they solved.
func normalizeChallengeNext(raw string) string {
	next := strings.TrimSpace(raw)
	if next == "" {
		return "/"
	}
	if len(next) > maxNextLen {
		return "/"
	}
	decodeOnce := func(in string) string {
		out, err := url.QueryUnescape(in)
		if err != nil {
			return in
		}
		return out
	}
	for i := 0; i < 4; i++ {
		if strings.HasPrefix(next, "%2f") || strings.HasPrefix(next, "%2F") {
			next = decodeOnce(next)
		}
		if !strings.HasPrefix(next, "/") || !isSameOriginPath(next) {
			return "/"
		}
		u, err := url.ParseRequestURI(next)
		if err != nil {
			return "/"
		}
		if u.Path == challengePath {
			nested := strings.TrimSpace(u.Query().Get("next"))
			if nested == "" {
				return "/"
			}
			next = nested
			continue
		}
		nested := strings.TrimSpace(u.Query().Get("next"))
		if nested != "" && nestedChallengeTarget(nested) {
			q := u.Query()
			q.Del("next")
			u.RawQuery = q.Encode()
			next = u.RequestURI()
		}
		if len(next) > maxNextLen || !isSameOriginPath(next) {
			return "/"
		}
		return next
	}
	return "/"
}

// verifyRejects throttles logVerifyReject (and the challenge page's own log
// lines) to one line per key a minute. nextRedirects is the challenge page's
// loop breaker: a second redirect to next (cleared or exempt client) for the
// same (ip, scope, host, canonical target) within 10 s serves the page
// instead, except that a cleared client gets one cache-busting retry first
// (challenge_cdn_cache.go). Both use the package's one bounded TTL store through putIfAbsent: a
// key the full store cannot record reads as seen, so both then take their
// conservative branch (no log line, serve the page).
var (
	verifyRejects = pairTTLStore[struct{}]{
		m:          map[string]time.Time{},
		ttl:        time.Minute,
		maxKeys:    4096,
		sweepEvery: 5 * time.Second,
		fullMsg:    "[challenge] log throttle full (%d): further verify_reject / next_redirect_loop lines are dropped until pressure drops",
	}
	nextRedirects = pairTTLStore[struct{}]{
		m:          map[string]time.Time{},
		ttl:        10 * time.Second,
		maxKeys:    4096,
		sweepEvery: 2 * time.Second,
		fullMsg:    "[challenge] next-redirect breaker store full (%d): cleared and exempt clients get the challenge page until pressure drops",
	}
)

// carriesResumeToken reports whether next carries a cfm_rt query argument
// (an edge-stored POST waiting for its owner to solve the challenge).
func carriesResumeToken(next string) bool {
	u, err := url.ParseRequestURI(next)
	if err != nil || u.RawQuery == "" {
		return false
	}
	_, ok := u.Query()["cfm_rt"]
	return ok
}

// logVerifyReject writes the early verify 403s (cookie / token / PoW) to the
// challenges log. They used to answer 403 silently, and the challenge page's
// retry then hid them: a second tab that lost its cfm_chal cookie left no
// trace at all (ligaapola.gr on mars, 2026-09-30).
//
// ref= (challenge_ref.go, verifyRef) is read only for a line that is
// written: a reject flood pays no signature per dropped line. So are the
// client's country and ASN (cc= asn= asn_name=, a live mmdb read, no PTR),
// and the ASN reputation's count (verifyRejectKind) is booked for a written
// line only: the throttle bounds both.
func logVerifyReject(r *http.Request, ip, host, reason, next string) {
	if !verifyRejects.putIfAbsent(ip+"|"+reason, struct{}{}, time.Now()) {
		return
	}
	geo := verifyRejectIdentity(ip)
	verifyRejectLog(verifyRejectLine(ip, host, reason, next, r.UserAgent(), verifyRef(r, ip)) + geo.GeoSuffix())
	if kind, ok := verifyRejectKind(r, reason); ok {
		asnRep.note(geo.ASN, geo.ASNName, ip, kind, time.Now()) // ASN reputation (asn_rep.go)
	}
}

// verifyRejectKind is the ASN reputation side of a verify_reject: farm for a
// verify that never ran the page's script (no token, no PoW), early for one
// that failed it (a bad token or PoW, which a person gets too: kept outside
// the share). Counted only on web scope and for a request no trusted proxy
// relayed (X-CFM-Peer present and equal to X-Real-IP): a relayed request's
// client address is the proxy's word, and one POST per chosen address would
// book farm for it. Not a missing cookie (cookies blocked, a second tab that
// lost it: ligaapola.gr, 2026-09-30) nor pow_disabled (the node's config).
func verifyRejectKind(r *http.Request, reason string) (asnKind, bool) {
	var kind asnKind
	switch reason {
	case "missing_token", "missing_pow":
		kind = asnFarm
	case "bad_token", "bad_pow":
		kind = asnEarly
	default:
		return 0, false
	}
	if clearanceScope(r) != "web" {
		return 0, false
	}
	peer := strings.TrimSpace(r.Header.Get("X-CFM-Peer"))
	if peer == "" || peer != strings.TrimSpace(r.Header.Get("X-Real-IP")) {
		return 0, false
	}
	return kind, true
}

// verifyRejectLog writes a verify_reject line (a variable so tests can read
// it).
var verifyRejectLog = func(line string) { logging.LogfCHALLENGES("%s", line) }

// verifyRejectLine is the cfm.challenges.log line of an early verify 403.
func verifyRejectLine(ip, host, reason, next, ua, ref string) string {
	return fmt.Sprintf("[challenge] verify_reject ip=%s host=%s reason=%s next=%q ua=%q%s",
		ip, logToken(truncateForLog(host, 120)), reason, truncateForLog(next, 220), truncateForLog(ua, 200), refSuffix(ref))
}

// isSameOriginPath reports whether p (already starting with "/") stays on this
// origin when a browser resolves it: its second character is not "/" (a
// network-path reference), its path holds no "\\" (browsers read it as "/"),
// and it holds no control character.
func isSameOriginPath(p string) bool {
	if len(p) > 1 && (p[1] == '/' || p[1] == '\\') {
		return false
	}
	// http.Redirect path.Clean()s the path AFTER this check, so a backslash
	// anywhere in it can end up second: "/./\\evil.com" -> "/\\evil.com".
	pathPart := p
	if i := strings.IndexByte(pathPart, '?'); i >= 0 {
		pathPart = pathPart[:i]
	}
	if strings.ContainsRune(pathPart, '\\') {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	return true
}

func nestedChallengeTarget(raw string) bool {
	v := strings.TrimSpace(raw)
	for i := 0; i < 4; i++ {
		if strings.HasPrefix(v, "%2f") || strings.HasPrefix(v, "%2F") {
			d, err := url.QueryUnescape(v)
			if err != nil {
				break
			}
			v = d
			continue
		}
		break
	}
	if !strings.HasPrefix(v, "/") {
		return false
	}
	u, err := url.ParseRequestURI(v)
	if err != nil {
		return true
	}
	return u.Path == challengePath
}
func (l *challengeAccessLogger) close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

func truncateForLog(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func (l *challengeAccessLogger) logf(format string, args ...any) {
	if l == nil || l.path == "" {
		logging.LogfCHALLENGES(format, args...)
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.f == nil {
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			logging.LogfCHALLENGES("[challenge_http] accesslog open failed: %s: %v", l.path, err)
			logging.LogfCHALLENGES(format, args...)
			return
		}
		l.f = f
	}

	ts := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("%s "+format+"\n", append([]any{ts}, args...)...)
	_, _ = l.f.WriteString(line)
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func (s *ChallengeServer) wrapAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)

		// log only verify + errors to keep noise low
		path := r.URL.Path
		if path == "" {
			path = "/"
		}
		// The challenge page's pixel, its other sub-resources (one GET
		// each per page) and its traps (logged on their own line) are not
		// a verify: left out, so this log still holds verify POSTs and
		// errors only.
		if sw.status >= 400 || (path == verifyPath && !isVerifyBeacon(r)) {
			ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))
			if ip == "" {
				ip = strings.TrimSpace(r.Header.Get("X-Real-IP"))
			}
			if ip == "" {
				host, _, _ := net.SplitHostPort(r.RemoteAddr)
				if host != "" {
					ip = host
				} else {
					ip = r.RemoteAddr
				}
			}
			host := r.Host
			uri := path
			if r.URL.RawQuery != "" {
				uri += "?" + r.URL.RawQuery
			}
			if s.accessLog != nil {
				s.accessLog.logf("[challenge_http] ip=%s host=%s method=%s uri=%s port=%d status=%d bytes=%d ms=%d",
					logToken(ip), logToken(host), logToken(r.Method), LogURI(uri), localPort(r), sw.status, sw.bytes, time.Since(start).Milliseconds(),
				)
			} else {
				logging.LogfCHALLENGES("[challenge_http] ip=%s host=%s method=%s uri=%s port=%d status=%d bytes=%d ms=%d",
					logToken(ip), logToken(host), logToken(r.Method), LogURI(uri), localPort(r), sw.status, sw.bytes, time.Since(start).Milliseconds(),
				)
			}

			// Abuse blocking (many 4xx/5xx on non-verify paths)
			// Abuse blocking (many 4xx/5xx on non-verify paths)
			// IMPORTANT: do NOT feed self-protection 429s into abuseObserve(),
			// otherwise a verify-loop (cookie/domain mismatch) escalates into
			// challenge_abuse firewall blocks.
			if !(sw.status == http.StatusTooManyRequests && sw.Header().Get("Retry-After") != "") {
				s.abuseObserve(ip, host, uri, sw.status)
			}

		}
	})
}

// SetCookieLife configures how long the solved cookie should live.
// If <=0, a safe default is used.
func (s *ChallengeServer) SetCookieLife(d time.Duration) { s.cookieLife = d }

func (s *ChallengeServer) cookieTTL() time.Duration {
	if s.cookieLife > 0 {
		return s.cookieLife
	}
	return 60 * time.Minute
}

// SetNginxBridge wires the edge bridge into the challenge server so that
// a successful PoW solve calls bridge.ClearIP(), letting Lua pass the IP through
// on the next request without querying the bridge again.
func (s *ChallengeServer) SetNginxBridge(b *NginxBridge) { s.bridge = b }

// releaseSolvedIP performs the post-solve release of a source IP, shared by
// the /verify handler and autoSolveAndRelease. Edge mode is the only mode:
// the release is clearing the IP from the decision bridge so the edge Lua
// passes it through on the next request (the clearance cookie set by the
// caller is the durable proof). The firewall backend is deliberately never
// touched here — the retired per-IP challenge DNAT was the only reason to,
// and a blocking backend call on this path once looped every visitor
// ("Checking your browser", 2026-08-11).
func (s *ChallengeServer) releaseSolvedIP(ipStr string) {
	if s.bridge != nil && ipStr != "" {
		s.bridge.ClearIP(ipStr)
	}
}

// SetAccessLogPath sets a separate file where [challenge_http] access lines will be written.
// If empty, access lines will continue to go to the main challenges log.
func (s *ChallengeServer) SetAccessLogPath(path string) { s.accessLogPath = strings.TrimSpace(path) }

// SetIPIgnore wires global ignore into challenge server (from [global] IGNORE_IPS/IGNORE_NETS).
// shouldIgnore must be fast and side-effect free.
func (s *ChallengeServer) SetIPIgnore(shouldIgnore func(string) bool, logIgnored bool) {
	s.ignoreFn = shouldIgnore
	s.ignoreLog = logIgnored
}

// SetAbuseConfig enables simple abuse blocking:
// if an IP causes >=badN requests with status>=400 (excluding verify endpoints)
// within "window", we add a firewall block with TTL "blockTTL", and we won't
// re-block the same IP until "cooldown" passes.
func (s *ChallengeServer) SetAbuseConfig(enabled bool, window time.Duration, badN int, blockTTL, cooldown time.Duration) {
	s.abuseEnabled = enabled
	if window > 0 {
		s.abuseWindow = window
	}
	if badN > 0 {
		s.abuseBadN = badN
	}
	if blockTTL > 0 {
		s.abuseBlockTTL = blockTTL
	}
	if cooldown > 0 {
		s.abuseCooldown = cooldown
	}
}

func maybeListenV6LoopbackFromV4Loopback(addr string) (string, bool) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", false
	}
	if strings.TrimSpace(h) != "127.0.0.1" {
		return "", false
	}
	// build "[::1]:port"
	return net.JoinHostPort("::1", p), true
}

const (
	// 2 KB since 2026-11-28: the page's worst-case report (every reading at
	// its longest, TestHumanityPayloadWorstCaseFitsTheCap) passed 1 KB with
	// the consistency readings; a real one is ~450 bytes.
	maxVerifyBodyBytes = 2 << 10 // 2KB
	// 1024: in-app browsers append their own token block to the WebView's UA,
	// and Facebook's (iOS) and Instagram's (Android) run 280-290 bytes; 256
	// answered every ad click from them "bad ua" (vol2.gr, 2026-10-28).
	maxUALen = 1024
	// solveMaxUA bounds the UA a solve carries into its log lines, history
	// row and solver-farm records: the gate admits 1024 client-chosen bytes,
	// the real ones run under ~300.
	solveMaxUA = 512
	maxHostLen = 253
	// 4096: a challenged POST's next carries the original URI plus cfm_rt,
	// and 2048 turned a long admin/ajax URI into "/" (the homepage, the stash
	// never replayed). The page's verify URL carries it escaped (up to ~3x),
	// next to the site's cookies, hence maxHeaderBytesTight's 32 KB.
	maxNextLen          = 4096
	maxHeaderBytesTight = 32 << 10 // 32KB (challenge server only; the edge allows 64k)

	// ---- challenge server self-protection ----
	// /verify is the expensive endpoint (token + PoW verify). Keep it tight.
	rlVerifyWindow = 15 * time.Second
	rlVerifyBurst  = 30
	rlBanVerify    = 5 * time.Second

	// Challenge page (/) can be a bit looser.
	rlPageWindow = 15 * time.Second
	rlPageBurst  = 60
	rlBanPage    = 5 * time.Second

	rlGCInterval = 30 * time.Second
	rlStateTTL   = 10 * time.Minute
)

// ChallengeSolve describes one challenge solve: a valid PoW verify. Usually it
// cleared the client; a ChallengeV2 Rung-1 reject is also a ChallengeSolve (the
// PoW was valid) that earned NO clearance and goes to ChallengeV2RejectHook,
// never ChallengeSolvedHook. It is a struct rather
// than a positional argument list because the solve is the natural place to hang
// client-attestation signals, and every new signal would otherwise churn the
// hook signature and all its callers.
type ChallengeSolve struct {
	IP   string
	Host string
	URI  string
	Diff int
	// UA is the User-Agent that submitted the solve. Recorded because a solver
	// farm shows up as one exact UA string solving from many ASNs at once —
	// a correlation that is invisible without it.
	UA string
	// VerifyMS is how long the server spent processing the verify POST. It is
	// NOT how long the client took to solve — it never was, despite being
	// logged as a bare `ms=` since the challenge server was written.
	VerifyMS int64
	// SolveMS is the real client-side solve latency: wall-clock from PoW
	// issuance (read back out of the token) to the verify POST. -1 when the
	// issue timestamp is missing or implausible.
	//
	// This is the one PoW signal a native solver cannot fake without giving up
	// the speed advantage that makes it worth running. Note the per-solve value
	// is noisy — solve time is exponentially distributed, so a lucky honest
	// browser can land near zero. Judge it over a cluster, not a single event.
	//
	// It measures issue → submit, so it also contains HTML delivery, browser
	// startup, JS scheduling and the POST round trip. A datacenter client looks
	// faster than a mobile one for reasons unrelated to CPU; keep that in mind
	// before thresholding on it.
	//
	// Read it through SolveLatencyMS(), never directly: any value <= 0 means
	// unknown, so that a ChallengeSolve literal which omits the field cannot be
	// mistaken for an instantaneous — i.e. maximally suspicious — solve.
	SolveMS int64
	// UAImpossible is set when the submitted User-Agent contradicts itself (an
	// iPhone running desktop Blink, a Firefox carrying the Blink WebKit token).
	// UAReason names the rule(s). See internal/uaplausible — this says the UA is
	// a *lie*, not that it is old.
	UAImpossible bool
	UAReason     string
	// UAFamily is uaplausible's browser-family classification of the submitted UA
	// (Chrome — any Blink — / Firefox / Safari / CriOS), "" when the UA can't be
	// classified: an empty/absent UA, curl/wget or other non-Blink/unknown clients,
	// and notably a HeadlessChrome token (which uaplausible deliberately declines to
	// call Chrome). Logged next to TLSFP so the fingerprint↔UA-family
	// corpus is derivable straight from cfm.challenges.log. Log-first: nothing
	// scores on it, and the fp→family mapping must be derived from captured
	// traffic, never written from memory.
	UAFamily string
	// TLSFP is a short id for the client's TLS ClientHello, stamped by the edge
	// (configs/lua/cfm_tlsfp.lua) and parsed by internal/tlsfp. Empty when the
	// edge did not supply one — an older edge config, a plain-HTTP request, or a
	// request relayed by a trusted proxy such as Cloudflare (its handshake is the
	// proxy's, so the edge sends none — cfm_tlsfp.value()). (The retired per-IP challenge-DNAT path, where the daemon terminated TLS
	// itself, also produced none.)
	//
	// This is the one signal on a solve the client does not author: its TLS
	// stack emits the handshake before any HTTP is sent. Log-first — nothing
	// scores on it yet, and the fingerprint↔UA mapping must be derived from
	// captured traffic rather than written from memory.
	TLSFP string
	// TLSRaw is the tuple behind TLSFP (fields 1-7, tlsRawWithoutJA4), kept so
	// it can be written once per distinct fingerprint instead of on every
	// solve. The JA4 fields are left out: they are one connection's, and one
	// id covers many JA4s (fresh and resumed at least).
	TLSRaw string
	// JA4 and JA4N are the connection's real JA4 and its session-free form
	// (tlsfp.Print, from cfm_ja4.lua), empty when the edge sent none. SHADOW:
	// written on the solved, v2_reject and v2_confirm lines (JA4Suffix);
	// nothing scores or decides on them (docs/challenge.md §10, the ja4 row;
	// decided as N6). The solver-farm JA4N shadow groups by JA4N, log-only
	// (§11).
	JA4  string
	JA4N string
	// H2FP is the client's HTTP/2 fingerprint (tlsfp.Print.H2FP, cfm_tlsfp
	// field 10 from cfm-edge's $cfm_h2fp), empty when the edge sent none.
	// SHADOW, like the JA4: written as h2fp= by JA4Suffix and nowhere else.
	// An HTTPS interceptor (AdGuard on a phone) replaces the browser's HTTP/2
	// stack with its own, so it is never a reject tell on its own
	// (docs/challenge.md §10, h2fp / N3).
	H2FP string
	// TLSRTT / TCPFP are cfm-edge's $cfm_tls_rtt and $cfm_tcpfp
	// (tlsfp.Print, cfm_tlsfp fields 11 and 12): the handshake's round trip
	// through TLS and through TCP, and the client's TCP SYN. SHADOW, like the
	// JA4: written as tls_rtt= / tcpfp= by JA4Suffix and nowhere else. A relay
	// that carries TCP but not TLS reads a TLS figure above the TCP one and
	// sends its own SYN; so do corporate proxies and some VPNs, so neither is
	// ever a reject tell on its own (docs/challenge.md §10).
	TLSRTT string
	TCPFP  string
	// HumanityScored says the ChallengeV2 Rung-1 scorer actually ran for this
	// solve. It is the ONE gate on every humanity field below, on both the
	// log line and the durable history row, and it exists because the zero
	// value of HumanityScore is a MEANINGFUL score (0 = scored, nothing
	// fired = pass). Without it, any ChallengeSolve literal that omits the
	// field — and this struct is exported, as is RecordChallengeSolved —
	// asserts "the scorer ran and found nothing" for a solve it never saw.
	// Harmless while that only reached a log line; not harmless now that it
	// reaches durable history a corpus is read from.
	HumanityScored bool
	// HumanityScore is the ChallengeV2 Rung-1 passive score for this solve
	// (challenge_v2.go), meaningful only when HumanityScored. 0 = scored,
	// nothing fired.
	// Positive-evidence-only by construction (D5b): a missing payload or
	// missing signals cannot raise it. Rendered via HumanitySuffix() on both
	// solve-line writers.
	HumanityScore int
	// HumanityTells is the comma-joined list of tells that fired ("" when none).
	HumanityTells string
	// HumanityNoPayload is set when the verify carried no parseable humanity
	// body (older cached page, blocked JS, or a client that stripped it). The
	// log renders it as hs=- so "scored clean" and "reported nothing" are
	// distinguishable — a fleet-wide hs=- is a regression or an evading farm,
	// and either must be visible (D5d), never disguised as hs=0.
	HumanityNoPayload bool
	// HumanityInput is core.Humanity.Input for this solve (inputReading):
	// evidence for the solver-farm finding only, never scored.
	HumanityInput int8
	// StrongInput: the input was more than a token event (strongInput). Read
	// by asn_rep's clean count only; written on no line.
	StrongInput bool
	// sig holds the retained Rung-1 readings, already rounded — resolved ONCE
	// at verify (humanitySignals.sigFields) so the solve line and the history
	// row render the same numbers from one slice rather than each rebuilding
	// it, and so neither can drift. nil when no payload arrived or the rung is
	// off. Unexported on purpose: the payload shape is this package's
	// business, and every reader goes through SignalSuffix/signalMap. Nothing
	// here is scored — see humanitySignals for what the scorer actually uses.
	sig []sigField
	// V2Grain names the operator-armed challenge_v2 grain covering this solve
	// ("fp" / "geo" / "vhost" / "mark"), "" when none did — i.e. exactly when
	// the D5a gate would have teeth. Filled on every scored solve, not only a
	// failing one, and rendered as v2=<grain> by HumanitySuffix: a clean score
	// under an arm is otherwise byte-identical to a plain v1 solve, which reads
	// as "the tier never fired" (D5d).
	V2Grain string
	// V2Via, for V2Grain "vhost" only, names what put the vhost tier at v2:
	// "manual" (a manual arm) or "auto:<source>" (CHALLENGE_V2_AUTO_VHOST — suspicious_vhost,
	// uniqpaths_short, vhost_config, under_attack). src= cannot answer this:
	// it reads the bridge entry's single sticky reason, which a manual arm or
	// the config list relabels. Rendered as v2_via= next to v2=.
	V2Via string
	// Src is the challenge provenance snapshot taken at verify: every source
	// covering (ip, host) then (challengeSources, challenge_src.go), in a
	// fixed order. SrcResolved says the snapshot ran (a bridge was wired);
	// resolved-and-empty renders src=-, unresolved omits the field. Its
	// sources decide nothing; resolved-and-empty on a web solve arms the
	// unsolicited grain (challengeV2UnsolicitedArms).
	Src         []string
	SrcResolved bool
	// Scope is the surface the solve was verified on: "web", or
	// "panel:<port>" for a panel port's human-entry challenge (clearanceScope,
	// read once at verify). The same value decides whether a rung mark covers
	// the solve and whether a passing solve releases the IP's bridge decision
	// (web only); this field only records it, so a panel solve no longer reads
	// exactly like a web one. Rendered as scope= on the solve and reject lines
	// (ScopeSuffix) and on the would_v2 line (ShadowContextSuffix), and as
	// payload.scope on the history rows; "" (a literal that never went through
	// verify) renders nothing.
	Scope string
	// V2Waived is the FCrDNS-verified good bot whose verdict waived a FAILING
	// solve under an arm ("" = not waived): the D5 gate let it through instead
	// of rejecting (challengeV2GoodBot). Rendered as v2_waived=<name>.
	V2Waived string
	// V2Rescued names what rescues a FAILING score ("" = nothing): today only
	// "input" — real pointer input, no certain tell and a score of at most
	// 100, not counting linux_sw's / mac_sw's share (so at most 120 for a
	// desktop Linux or Mac solve) nor os_lie's (challengeV2InputRescue). Set for armed and unarmed solves alike, but
	// rendered as v2_rescued=<what> only where it means something: under an
	// arm (V2Grain set) on the solve line and history row — the solve took
	// the solved path instead of a reject — and on the unarmed would_v2
	// shadow line, where an arm WOULD have let it through.
	V2Rescued string
	// V2WaiverMiss is why a REJECTED solve from a crawler-looking client (a
	// PTR with a good-bot suffix) was not waived: grain / mark / off /
	// spoofed / timeout / transient (v2Waiver*); "" for everyone else.
	// Rendered as v2_waiver_miss=<reason>.
	V2WaiverMiss string
	// V2Confirm is "clicked" when the solve passed a confirm step (the
	// under-attack step, challenge_confirm.go, the fallback, or the
	// would_ask rule, challenge_confirm_ask.go): its first POST was answered with a confirm
	// token and this one carried it. V2ConfirmMS is the time from that answer
	// to this POST, the click included. Rendered as v2_confirm= and
	// v2_confirm_ms= on the solve line and history row; the v2_* family is
	// withheld from scoped callers by prefix.
	V2Confirm   string
	V2ConfirmMS int64
	// V2ConfirmShadow names a confirm decision a shadow rule would have made
	// differently ("" = none): "key_only" when the solve's only trusted input
	// was key events and the step either did not ask (the input test let it
	// through) or let a re-post through without the button's click
	// (confirmKeyOnly); "no_click" for a re-post that passed on pointer or
	// touch input without the click, which the page never sends. Log-only:
	// rendered v2_confirm_shadow= after v2_confirm=.
	V2ConfirmShadow string
	// ConfirmArm names the armed cfm-web policy that asked this solve for the
	// click ("Challenge + click", policyConfirmArm): tls / ip / country / asn,
	// "" when none did. Rendered v2_confirm_arm= on the result=v2_confirm line
	// and, after a click, next to v2_confirm=clicked on the solve line and row.
	ConfirmArm string
	// ConfirmFallback marks a confirm asked by the Rung-1 reject fallback
	// (challenge_v2_fallback.go) rather than the under-attack step: rendered
	// confirm=fallback on the result=v2_confirm line.
	ConfirmFallback bool
	// V2Clk is the confirm button's click readings (clickReading,
	// challenge_v2_click.go), rendered v2_clk= after v2_confirm= / v2_confirm_shadow=
	// on a confirmed solve only. Log-only; v2_*: withheld from scoped callers.
	V2Clk string
	// Country / CountryISO / ASN / ASNName / PTR are the solving client's
	// network identity, resolved ONCE at verify (resolveGeo, challenge_geo.go)
	// so every line and history row about this solve carries the same answer.
	// Empty means not resolved at verify (for PTR, also "has none") — never a
	// fabricated value, and no surface renders one. Log/corpus only: nothing
	// scores or gates on them.
	Country    string
	CountryISO string
	ASN        uint
	ASNName    string
	PTR        string
	// UAMajor is the UA's Chrome/CriOS major from the uaplausible parse (0
	// otherwise; ua_ch reads it). DevNets is a corpus reading
	// (challenge_v2_corpus.go; it also fires would_ask's dev_nets_desk
	// member on a desktop claim, challenge_v2_wouldask.go): how many /24
	// (/48) networks sent the same device reading in the last 10 minutes
	// (DevNetsCapped: a floor at the cap). Filled at the solve's
	// outcome for a scored solve; the *Known flags say a reading exists
	// (rendered by CorpusSuffix, absent otherwise). Log lines only.
	UAMajor       int
	DevNets       int
	DevNetsCapped bool
	DevNetsKnown  bool
	// The consistency readings (challenge_v2_consistency.go), scored by
	// nothing and rendered by ConsistencySuffix ("" = absent): ua_ch, tz,
	// tz_cc, lang, lang_hdr and scr. chHdrMajor / acceptLang are what they
	// need from the verify request's headers (setRequestHints), never
	// rendered themselves. Log lines only.
	UACH, TZ, TZCC, Lang, LangHdr, Scr string
	// CVH, CVNets (with CVNetsCapped / CVNetsKnown), Fnt and FntOS are
	// the canvas / font readings of the same file, rendered after Scr.
	CVH, Fnt, FntOS           string
	CVNets                    int
	CVNetsCapped, CVNetsKnown bool
	// PX, PXEnd, Voices and VoicesOS are the pixel / voices readings
	// (challenge_v2_pixel.go), rendered after the consistency readings;
	// pxKey / pxClient are the verify request's pixelRequestKey, never
	// rendered.
	PX, PXEnd, Voices, VoicesOS string
	pxKey                       [16]byte
	pxClient                    string
	pxKeyOK                     bool
	pxBrowser                   [16]byte // pixelBrowserKey (res= x)
	pxBrowserOK                 bool
	chHdrMajor                  int
	acceptLang                  string
	// OSLie is os_lie=would: the os_lie tell, while its switch is off
	// (challenge_v2_oslie.go).
	OSLie string
	// HSAdd / HSAddBy, WouldConfirm (and WouldAsk below) are the shadow
	// score and shadow confirm readings (challenge_v2_shadowscore.go), rendered by
	// CorpusSuffix after the pixel readings; they decide nothing. Log lines
	// only.
	HSAdd        int
	HSAddBy      string
	WouldConfirm string
	// WouldAsk is the would_ask reading (challenge_v2_wouldask.go): the
	// signals of a passing no-input solve the automatic confirm reads
	// (challenge_confirm_ask.go decides the ask on it).
	WouldAsk string
	// AskCtx is would_ask's vhost context (wouldAskCtx): ask_ctx=.
	AskCtx string
	// WouldAskKeyOnly: the would_ask reading of a key-only solve
	// (would_ask_in=key), asked by the rule with CHALLENGE_V2_ASK_KEY on.
	WouldAskKeyOnly bool
	// WouldAskPtr1: the would_ask reading of a one-pointermove, no-movement solve
	// (would_ask_in=ptr1, confirmPtr1), asked only with CHALLENGE_V2_ASK_PTR1.
	WouldAskPtr1 bool
	// ReSolve is the re_solve shadow (challenge_v2_resolve.go): clearances
	// from a verify this client already got on the vhost within 10 minutes
	// (recorded at publish); re_solve= on the line's corpus readings when >= 1.
	// ReSolveSame: how many went to this exact address, rendered for an IPv6
	// client (ReSolveV6), whose count is per /64 while the cookie is per address.
	ReSolve     int
	ReSolveSame int
	ReSolveV6   bool
	// AskClk is the ask_clk reading rendered on a would_ask confirm line
	// (challenge_confirm_ask_clk.go): " ask_clk=<pct>/<n>[ would_skip_clk=1]".
	AskClk string
	// AskSkip: the would_ask rule would have asked, and the ask_clk skip
	// (C6, CHALLENGE_V2_ASK_CLK_SKIP) let the solve clear instead:
	// "clk" + AskClk, rendered last on the corpus readings as ask_skip=.
	AskSkip string
	// AskNoCtx: "would" on a pass the noctx rule (challenge_confirm_ask.go,
	// CHALLENGE_V2_ASK_NOCTX off) would have asked, "would_wide" under a grain only
	// CHALLENGE_V2_ASK_NOCTX_WIDE covers (both switches needed); rendered after ask_skip=
	// as ask_noctx=. Log only.
	AskNoCtx string
	// askEchoed: the click of a would_ask ask whose asked solve the
	// withheld stream already carried (confirmAskEchoed); the per-solve
	// folds (challenge score, Signal L) skip it. Never rendered.
	askEchoed bool
	// resCSSSureMiss: res= css read '-' although the tracker was sure this
	// browser key fetched no stylesheet (observeResources); never rendered.
	resCSSSureMiss bool
	// resSureMissAny: a sure miss of any kind (would_ask_weak res_part).
	resSureMissAny bool
	// WouldAskWeak: the would_ask_weak shadow members that fired
	// (challenge_v2_wouldask.go), rendered after ask_ctx=; ask nothing.
	WouldAskWeak string
	// Res is the resources reading (challenge_v2_resources.go), rendered
	// by CorpusSuffix (ResourcesSuffix), before re_solve=. Log lines only. pxKnownMiss is
	// the pixel tracker's known miss (px_load_nofetch), never rendered.
	Res         string
	pxKnownMiss bool
	// ResPg is the page-signature reading (res_pg=,
	// challenge_v2_pagetok.go), rendered after res=; pageSig is the
	// verify's page signature (trapSigOfToken of its token), never
	// rendered whole. Log lines only.
	ResPg   string
	pageSig string
	// refJoined: the page's resources came, with its signature, from another
	// network before the verify (challenge_v2_refjoin.go): would_ask's
	// res_join member. Never rendered (the ref_join line says it).
	refJoined bool
	// ConfirmByAsk marks a confirm asked by the would_ask rule
	// (challenge_confirm_ask.go, CHALLENGE_V2_CONFIRM_ASK): confirm=would_ask.
	ConfirmByAsk bool
	// AskBy names the rules that asked it (askByOf, ask_by= on the confirm
	// line, log only): ordinary, noctx, noctx_wide, group, ua_stack.
	AskBy string
	// Ref is the page's reference (challenge_ref.go: the first refLen
	// characters of pageSig), rendered as ref= on the solve, reject and
	// confirm lines. Log lines only.
	Ref string
	// VhAnom: VhAnomSuffix(host) at verify (" vh_anom=…" or ""), written
	// on the solved, reject and confirm lines. Log only.
	VhAnom string
	// WouldGroup is the live challenge group (challenge_groups.go) whose key
	// this solve shares, "" when none (G1 shadow, challenge_groups_shadow.go):
	// rendered as would_group= on the solved, reject and confirm lines. Log
	// only: nothing decides from it.
	WouldGroup string
	// SFPg / SFV are the Sec-Fetch readings (challenge_sf_shadow.go),
	// rendered by CorpusSuffix after would_group; they decide nothing.
	SFPg, SFV string
	// Seg is the P10 segment reading (challenge_seg_shadow.go), rendered by
	// CorpusSuffix after sf_v; it decides nothing. FleetClean: the fleet's
	// clean ASN list next to it (fleet_clean.go), as little.
	Seg, FleetClean string
}

// TLSFingerprintOrDash renders TLSFP for a log line. Empty means "not
// available" — an older edge config, a plain-HTTP request or a request relayed
// by a trusted proxy such as Cloudflare (the retired
// challenge-DNAT path also stamped none) — and "-" says so, where a bare %s would
// produce `tls_fp= ` and read as a parse failure. Both writers of the solve line
// go through this so the two can never disagree about what absence looks like.
func (s ChallengeSolve) TLSFingerprintOrDash() string {
	if s.TLSFP == "" {
		return "-"
	}
	return s.TLSFP
}

// UAFamilyOrDash renders UAFamily for a log line. Empty — any UA uaplausible can't
// classify (empty/curl/non-Blink/unknown, HeadlessChrome among them) — becomes "-",
// both so the key=value line stays parseable and because "-" can itself be a signal
// (e.g. a "Chrome"-claiming UA uaplausible declines to call Chrome). Both writers of
// the solve line go through this so they can never disagree about what absence looks
// like, matching TLSFingerprintOrDash.
func (s ChallengeSolve) UAFamilyOrDash() string {
	if s.UAFamily == "" {
		return "-"
	}
	return s.UAFamily
}

// SolveLatencyMS reports the real client-side solve latency and whether it is
// known. A sub-millisecond issue→submit gap cannot occur over HTTP, so treating
// 0 as unknown costs no real measurement and makes the struct's zero value safe.
func (s ChallengeSolve) SolveLatencyMS() (int64, bool) {
	if s.SolveMS <= 0 {
		return 0, false
	}
	return s.SolveMS, true
}

// ScopeSuffix renders " scope=<web|panel:port>" (Scope) for a [challenge]
// line about the solve, "" when unset. It rides after every field a parser
// already reads — after src= (and v2_via= on the reject line); ref=
// (challenge_ref.go) ends the solve, reject and confirm lines (after the
// corpus readings on the reject line, after confirm=fallback or
// confirm=would_ask, its ask_clk= and its corpus readings on the confirm
// line); on the
// solved-hook line the legacy free-text tail follows it.
func (s ChallengeSolve) ScopeSuffix() string {
	if s.Scope == "" {
		return ""
	}
	return " scope=" + logToken(s.Scope)
}

// JA4Suffix renders " ja4=<v> ja4n=<v>" for the solved, v2_reject and
// v2_confirm lines, after the reference; "" when the edge sent no JA4 (an
// older edge, no ssl_client_hello hook, an evicted bridge entry), so such a
// line is exactly what it was before. ja4n is written only when it differs from ja4 (a
// resumed connection): equal, it would only repeat the value. ua_stack= follows
// only when the UA's stack and the JA4 cipher hash form a pinned pair
// (challenge_ua_stack.go, SHADOW). h2fp= (the HTTP/2 fingerprint, SHADOW)
// is written whenever the edge sent one, with or without a JA4: the two come
// from different patches and a node may carry either. tls_rtt= and tcpfp=
// (cfm-edge's handshake round trips and TCP SYN, SHADOW) come last, the same
// way.
func (s ChallengeSolve) JA4Suffix() string {
	out := ""
	if s.JA4 != "" {
		out = " ja4=" + logToken(s.JA4)
		if s.JA4N != "" && s.JA4N != s.JA4 {
			out += " ja4n=" + logToken(s.JA4N)
		}
		if c := uaStackContradiction(s.UAFamily, s.JA4); c != "" {
			out += " ua_stack=" + c
		}
	}
	if s.H2FP != "" {
		out += " h2fp=" + h2fpToken(s.H2FP)
	}
	if s.TLSRTT != "" {
		out += " tls_rtt=" + slashToken(s.TLSRTT)
	}
	if s.TCPFP != "" {
		out += " tcpfp=" + slashToken(s.TCPFP)
	}
	return out
}

// slashToken writes a tls_rtt / tcpfp value bare when it holds only their
// characters (tlsfp.Parse already checked the shape), quoted otherwise, so
// a value set some other way can never add a key=value pair to the line.
func slashToken(v string) string {
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '/', c == '_', c == '-':
		default:
			return strconv.Quote(v)
		}
	}
	return v
}

// h2fpToken writes an h2fp value bare when it holds only field 10's
// characters (tlsfp.Parse already checked its shape), quoted otherwise, so a
// value set some other way can never add a key=value pair to the line.
func h2fpToken(v string) string {
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == ':', c == ',', c == '_', c == '/':
		default:
			return strconv.Quote(v)
		}
	}
	return v
}

// SolvedLine is the result=solved line the challenge server writes itself
// when no solved hook is installed (the detectors layer's hook writes its own,
// with the bridge reason and the legacy geo tail). It mirrors the hook
// writer's rendering so the two agree: solve_ms goes through SolveLatencyMS()
// with a "-" sentinel (a raw %d would log solve_ms=0 for an
// unknown/clock-stepped solve and read as an instantaneous,
// maximally-suspicious one), and ua= carries the raw UA so a ua_family=- row
// is still interpretable.
func (s ChallengeSolve) SolvedLine() string {
	solveMS := "-"
	if ms, ok := s.SolveLatencyMS(); ok {
		solveMS = strconv.FormatInt(ms, 10)
	}
	return fmt.Sprintf("[challenge] ip=%s host=%s uri=%s result=solved ms=%d solve_ms=%s diff=%d tls_fp=%s ua_family=%s ua=%q%s%s%s%s%s%s%s",
		s.IP, logToken(s.Host), LogURI(s.URI), s.VerifyMS, solveMS, s.Diff, s.TLSFingerprintOrDash(), s.UAFamilyOrDash(), s.UA,
		s.HumanitySuffix(), s.GeoSuffix(), s.SrcSuffix(), s.ScopeSuffix(), s.RefSuffix(), s.JA4Suffix(), s.VhAnom)
}

// ChallengeSolvedHook lets the detectors layer log solved/expired in a unified way.
// It is optional; if unset, ChallengeServer will log a minimal solved line.
// tlsFingerprintHeader is the request header the edge stamps with the client's
// TLS ClientHello summary. The edge clears any client-supplied value before
// setting its own — see configs/lua/cfm_tlsfp.lua and internal/tlsfp for the
// trust boundary that makes reading it safe while this stays log-only.
const tlsFingerprintHeader = "X-CFM-TLS"

// tlsPrints tracks which fingerprints have already been written out in full, so
// the tuple is logged once and each solve carries only the id.
var tlsPrints = tlsfp.NewRegistry(5000)

// tlsPrintsCapWarn fires the one-time notice that the fingerprint dictionary is
// full. Without it the cap would be silent, and a reader hunting the first_seen
// line for an id would conclude the daemon had lost it rather than that the
// dictionary stopped admitting entries.
var tlsPrintsCapWarn sync.Once

type ChallengeSolvedHook func(ChallengeSolve)

var challengeSolvedHook ChallengeSolvedHook

// SetChallengeSolvedHook installs a callback invoked after a successful solve.
func SetChallengeSolvedHook(h ChallengeSolvedHook) { challengeSolvedHook = h }

// ChallengeV2RejectHook is invoked for a Rung-1 rejection (result=v2_reject): a
// valid PoW solve whose humanity score reached the fail threshold under an
// armed grain, so NO clearance was issued. Deliberately separate from
// ChallengeSolvedHook — a reject must never reach the solved path (the solve
// event, the challenge store's RecordSolved, the solver-farm feed), because it
// cleared nothing. Optional: unset, the log line stays the only record.
type ChallengeV2RejectHook func(ChallengeSolve)

var challengeV2RejectHook ChallengeV2RejectHook

// SetChallengeV2RejectHook installs the callback for Rung-1 rejections.
func SetChallengeV2RejectHook(h ChallengeV2RejectHook) { challengeV2RejectHook = h }

// ChallengeAbuseHook lets the detectors layer route challenge-server abuse
// into the unified sink (API/firewall/notifier), while the challenge server
// still keeps its own high-signal log line.
//
// If unset, ChallengeServer will fall back to direct firewall blocking.
type ChallengeAbuseHook func(ip, host, uri string, status int, badN int, window, blockTTL, cooldown time.Duration)

var challengeAbuseHook ChallengeAbuseHook

var (
	challengeTokenMu       sync.RWMutex
	challengeTokenOverride string
	challengeTokenWarnOnce sync.Once

	// Ephemeral per-process fallback key, generated once if no CHALLENGE_TOKEN
	// is configured.  Unpredictable, but challenge cookies don't survive restarts.
	challengeEphemeralKey     []byte
	challengeEphemeralKeyOnce sync.Once
)

// SetChallengeToken configures the token secret: [webdetector]
// CHALLENGE_TOKEN as the detectors manager resolved it (the per-host store in
// /var/lib/cfm/secrets, created once from detectors.conf or generated, see
// internal/hostsecrets). An empty token selects the ephemeral per-process
// key.
func SetChallengeToken(token string) {
	challengeTokenMu.Lock()
	challengeTokenOverride = strings.TrimSpace(token)
	challengeTokenMu.Unlock()
}

// SetChallengeAbuseHook installs a callback invoked when the challenge server
// detects abuse (many 4xx/5xx on non-verify paths within a window).
func SetChallengeAbuseHook(h ChallengeAbuseHook) { challengeAbuseHook = h }

func NewChallengeServer(fw firewall.Backend) *ChallengeServer {
	return &ChallengeServer{
		fw: fw,

		rlByIP:   make(map[string]*ipRateState),
		rlLastGC: time.Now().UTC(),

		// firewall escalation defaults: OFF
		rlFwEnabled:   false,
		rlFwTTLPage:   2 * time.Minute,
		rlFwTTLVerify: 10 * time.Minute,
	}
}

func normalizeChallengeListenAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if p, err := strconv.Atoi(addr); err == nil && p > 0 && p <= 65535 {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
	}
	return addr
}

func (s *ChallengeServer) Start(ctx context.Context, httpAddr string) error {
	httpAddr = normalizeChallengeListenAddress(httpAddr)
	if s.accessLog == nil && strings.TrimSpace(s.accessLogPath) != "" {
		s.accessLog = newChallengeAccessLogger(s.accessLogPath)
	}

	if s.abuseByIP == nil {
		s.abuseByIP = make(map[string]*abuseState)
	}

	mux := http.NewServeMux()

	// basic endpoints
	// --- VERIFY endpoint ---
	// JS will POST here with ?next=... and cookie set; the page's pixel is a
	// GET here too (challenge_v2_pixel.go).
	verifyHandler := func(w http.ResponseWriter, r *http.Request) {
		// The challenge page's pixel (challenge_v2_pixel.go): a GET carrying
		// the pixel's query key (m), answered with a 1x1 GIF before anything
		// else. Under its own limit (pixelRate), not the verify's (one per
		// page view, it would halve a client's verify budget): it reads no
		// body and writes only to a tracker bounded overall and per client.
		// The page's other sub-resources and its traps, likewise
		// (serveVerifyBeacon: THE routing of the daemon's own GETs here).
		if serveVerifyBeacon(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		// Global ignore: auto-solve + release (no rate-limit, no pow/token).
		// This prevents false-positive abuse blocks on trusted/internal networks.
		if ip := clientIP(r); ip != nil && s.shouldIgnoreIP(ip) {
			host := trustedForwardedHost(r)
			next := normalizeChallengeNext(r.URL.Query().Get("next"))
			s.autoSolveAndRelease(w, r, ip, host, next, "verify")
			return
		}

		// Self-protection: reject abusive IPs early (before reading body / verifying).
		if ip := clientIP(r); ip != nil {
			if ok, retry, bannedNow := s.rlAllow(ip.String(), rlKindVerify); !ok {
				if bannedNow {
					s.rlLogAbuse(r, ip.String(), rlKindVerify, retry)
					s.rlFirewallBlock(ip, rlKindVerify)
				}
				s.rlReject(w, retry)
				return
			}
		}

		// Bounded read of the OPTIONAL Rung-1 humanity payload (challenge_v2.go).
		// This is also the historical drain: the body is fully consumed and
		// closed here whatever it contains, so junk/slowloris-ish clients still
		// cannot pin the connection. The bytes are KEPT for scoring below —
		// draining to Discard first and parsing later is exactly the ordering
		// bug the slice-3 review caught (the payload read as permanently
		// absent). An over-cap or errored read degrades to "no payload", which
		// the scorer treats as nothing-reported (D5b), never as evidence.
		humanityBody := readVerifyBody(w, r)

		// Header / Host / UA sanity (defense-in-depth)
		if !basicHeaderSanity(w, r) {
			return
		}
		if isWeirdUA(r.UserAgent()) {
			// Optional: you can also add a short penalty here (block/extend challenge)
			http.Error(w, "bad ua", http.StatusForbidden)
			return
		}

		verifyStart := time.Now()
		host := trustedForwardedHost(r)
		if host == "" {
			http.Error(w, "missing forwarded host", http.StatusBadRequest)
			return
		}
		if r.URL.Path == verifyPath || r.URL.Path == challengePath {
			if strings.HasPrefix(clearanceScope(r), "panel:") && normalizeForwardedPort(r.Header.Get("X-Forwarded-Port")) == "" {
				http.Error(w, "missing forwarded port", http.StatusBadRequest)
				return
			}
		}

		ip := clientIP(r)
		ipStr := ""
		if ip == nil {
			http.Error(w, "bad client ip", http.StatusBadRequest)
			return
		}

		ipStr = ip.String()
		next := normalizeChallengeNext(r.URL.Query().Get("next"))
		// "web", or "panel:<port>" for the panel ports' human-entry challenge:
		// read once, for the v2 arm below, the release and the clearance.
		scope := clearanceScope(r)

		// Require cookie + HMAC token
		c, err := r.Cookie("cfm_chal")
		if err != nil || strings.TrimSpace(c.Value) == "" {
			logVerifyReject(r, ipStr, host, "missing_cookie", next)
			http.Error(w, "missing cookie", http.StatusForbidden)
			return
		}

		// Expect token in header (sent by JS)
		tok := strings.TrimSpace(r.Header.Get("X-CFM-Token"))
		if tok == "" {
			logVerifyReject(r, ipStr, host, "missing_token", next)
			http.Error(w, "missing token", http.StatusForbidden)
			return
		}
		if !verifyToken(tok, ip.String(), r.UserAgent(), c.Value) {
			logVerifyReject(r, ipStr, host, "bad_token", next)
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}

		// Require PoW too (token + cookie + PoW)
		powTok := strings.TrimSpace(r.Header.Get("X-CFM-Pow"))
		sol := strings.TrimSpace(r.Header.Get("X-CFM-Sol"))
		if powTok == "" || sol == "" {
			logVerifyReject(r, ipStr, host, "missing_pow", next)
			http.Error(w, "missing pow", http.StatusForbidden)
			return
		}

		cfg := defaultPowConfig()
		if !cfg.Enabled {
			logVerifyReject(r, ipStr, host, "pow_disabled", next)
			http.Error(w, "pow disabled", http.StatusForbidden)
			return
		}

		// IMPORTANT: bind must be JS-reproducible => UA + cookie (no IP)
		bind := powBind(r.UserAgent(), c.Value)

		// One reading of the wall clock for both the freshness check and the
		// latency, so SolveMS can never exceed the TTL that was just enforced.
		verifyAt := time.Now().UTC()
		// A re-post after the under-attack confirm step (challenge_confirm.go)
		// carries the token its first POST was answered with. Its PoW is
		// checked as of that answer, when it was fresh, so the time the
		// visitor took to click never sends them back to solve again; the
		// token itself lives confirmTokenTTL. An invalid token is ignored:
		// the solve is then checked like any other.
		powAt := verifyAt
		confirmAt, confirmOK := time.Time{}, false
		// The token binds the scope it was issued for: a web token never
		// passes a panel verify, nor one panel port's token another's.
		if ct := r.Header.Get(confirmHeader); ct != "" {
			if confirmAt, confirmOK = verifyConfirmToken(ct, ipStr, host, scope, powTok, verifyAt); confirmOK {
				powAt = confirmAt
			}
		}
		issuedAt, diff, nonce16, ok := verifyPowChallenge(powSecretKey(), powTok, bind, cfg, powAt)
		if !ok || !verifyPowSolution(nonce16, bind, sol, diff) {
			logVerifyReject(r, ipStr, host, "bad_pow", next)
			http.Error(w, "bad pow", http.StatusForbidden)
			return
		}

		ua := strings.TrimSpace(r.UserAgent())
		uaVerdict := uaplausible.Check(ua)
		fp, _ := tlsfp.Parse(r.Header.Get(tlsFingerprintHeader))

		// ChallengeV2 Rung 1 (challenge_v2.go): score the passive humanity
		// payload the page posted with this verify. v2On becomes the solve's
		// HumanityScored, which is the ONE gate on every humanity field — a
		// disabled rung leaves hs at its zero value and nothing is rendered or
		// persisted (there is no -1 sentinel: hs 0 is a real score meaning
		// "scored clean, passed"). An absent/malformed payload scores like an
		// empty report (only UA-borne openers can fire) — absence never
		// convicts (D5b).
		v2On, v2Fail, v2Debug, v2Shadow, v2HW, v2Rescue := challengeV2SettingsAll()
		hs, hsTells, hsNoPayload, v2Grain, v2Via, armClick := 0, "", false, "", "", ""
		var hsSig *humanitySignals
		if v2On {
			sig := parseHumanityBody(humanityBody)
			hsNoPayload = sig == nil
			hsSig = sig
			score, tells := scoreHumanityOpts(sig, ua, v2HW)
			hs, hsTells = score, strings.Join(tells, ",")
			// Resolve the D5a arm ONCE, for every scored solve — the gate
			// below consumes this same answer, and the solve line renders it,
			// so "did the teeth cover this solve" cannot be read two ways.
			v2Grain, v2Via = challengeV2ArmGrainVia(fp.ID, ipStr, host, scope)
			// The policy that asks for the click ("Challenge + click"),
			// web scope only; read by the fallback and the confirm step.
			if scope == "web" {
				armClick = policyConfirmArm(fp.ID, ipStr)
			}
		}

		solve := ChallengeSolve{
			IP:                ipStr,
			Host:              host,
			URI:               next,
			Diff:              diff,
			UA:                boundStr(ua, solveMaxUA),
			VerifyMS:          time.Since(verifyStart).Milliseconds(),
			SolveMS:           powSolveLatencyMS(issuedAt, powAt, cfg.TTL),
			UAImpossible:      uaVerdict.Impossible,
			UAReason:          uaVerdict.Reason(),
			UAFamily:          uaVerdict.Family,
			UAMajor:           chromeMajorOf(uaVerdict.Family, uaVerdict.Major),
			TLSFP:             fp.ID,
			TLSRaw:            tlsRawWithoutJA4(fp.Raw),
			JA4:               fp.JA4,
			JA4N:              fp.JA4N,
			H2FP:              fp.H2FP,
			TLSRTT:            fp.TLSRTT,
			TCPFP:             fp.TCPFP,
			HumanityScored:    v2On,
			HumanityScore:     hs,
			HumanityTells:     hsTells,
			HumanityNoPayload: hsNoPayload,
			HumanityInput:     inputReading(hsSig),
			StrongInput:       strongInput(hsSig),
			sig:               hsSig.sigFields(),
			V2Grain:           v2Grain,
			V2Via:             v2Via,
			Scope:             scope,
		}
		// The Client Hints / Accept-Language the consistency readings compare
		// (challenge_v2_consistency.go), read once from this request, and
		// the key the pixel reading looks up (challenge_v2_pixel.go).
		solve.setRequestHints(r.Header)
		solve.setSFReadings(r)
		solve.pxKey, solve.pxClient, solve.pxKeyOK = pixelRequestKey(r)
		solve.pxBrowser, solve.pxBrowserOK = pixelBrowserKey(r)
		// The page signature its resources carry (res_pg=,
		// challenge_v2_pagetok.go), from the CANONICAL token: verifyToken
		// compares decoded bytes, and a token re-encoded with its last
		// character's unused bits flipped verifies too, which would give
		// another signature and blank res_pg.
		solve.pageSig = trapSigOfToken(issueToken(ip.String(), r.UserAgent(), c.Value))
		solve.Ref = pageRef(solve.pageSig)
		// The anomaly badge's reading, log only: a web-scope verify only (the
		// badge reads the vhost's web crowd, never its panel ports).
		if scope == "web" {
			solve.VhAnom = VhAnomSuffix(host)
		}
		// Network identity, once, before the gate below — so a rejected solve
		// carries it too. Never blocks verify: country/ASN are a live mmdb
		// read, only the PTR is cached-or-async.
		solve.resolveGeo()
		// The os_lie tell (challenge_v2_oslie.go) needs the country, so it is
		// scored here, last, and before anything reads the score.
		if v2On {
			solve.applyOSLie(hsSig, v2Fail)
			hs, hsTells = solve.HumanityScore, solve.HumanityTells
			if v2Debug {
				w.Header().Set("X-CFM-HS", strconv.Itoa(hs))
			}
		}
		// Provenance, once, BEFORE the gate and before releaseSolvedIP clears
		// the per-IP entry it reads — so a reject carries it too.
		if s.bridge != nil {
			solve.Src = s.bridge.challengeSources(fp.ID, ipStr, host, solve.CountryISO, solve.ASN)
			solve.SrcResolved = true
		}
		// The unsolicited grain (challengeV2UnsolicitedArms): a web solve that
		// no challenge covers now — a farm pre-solving the page on a fresh IP
		// to bank a cookie — is scored like an armed one. It is the last grain
		// and needs the snapshot, so it is resolved here rather than in
		// challengeV2ArmGrainVia; a failing one is withheld below, not refused.
		if v2On && v2Grain == "" && challengeV2UnsolicitedArms(scope, solve) {
			v2Grain = v2GrainUnsolicited
			solve.V2Grain = v2Grain
		}
		// "v2 everywhere" (challengeV2AllArms): whatever challenge the solve
		// answers, a failing score earns no clearance. Checked last, so a
		// named grain keeps its name on the line.
		if v2On && v2Grain == "" && challengeV2AllArms() {
			v2Grain = v2GrainAll
			solve.V2Grain = v2Grain
		}

		// One dictionary line per distinct fingerprint, so every solve can carry
		// the 8-character id instead of the full tuple. The UA rides along
		// because the whole point of the signal is the pairing: this is the
		// record that lets a fingerprint↔UA mapping be derived from real traffic
		// later rather than written from memory.
		if tlsPrints.FirstSeen(solve.TLSFP) {
			// trunc= is not decoration: a truncated list can be shared by two
			// different clients whose offers agree up to the bound, so the id is
			// weaker evidence and the line has to say which kind it is.
			logging.LogfCHALLENGES("[challenge] tls_fp=%s first_seen grease=%t trunc=%t ua=%q tls=%q",
				solve.TLSFP, fp.GREASE, fp.Truncated, solve.UA, solve.TLSRaw)
		} else if solve.TLSFP != "" && tlsPrints.Capped() {
			// No silent caps: say the dictionary stopped admitting entries, once,
			// rather than let a reader conclude the daemon lost a first_seen line.
			tlsPrintsCapWarn.Do(func() {
				logging.LogfCHALLENGES("[challenge] tls_fp dictionary full at %d entries; new fingerprints still log tls_fp= but get no first_seen line",
					tlsPrints.Len())
			})
		}

		// D5 gate — teeth under an arm (v2Grain: an operator-armed
		// fingerprint or country/ASN policy, a v2 vhost tier, a rung mark, the
		// unsolicited pre-solve, or — CHALLENGE_V2_ALL, default on since
		// 2026-11-25 — the all grain, which leaves no scored solve unarmed):
		// a failing score there means the PoW solve earns NO clearance —
		// unless the rescue or the good-bot waiver lets it through, each
		// marked on the solve line. The 403
		// carries `X-CFM-V2: reject` so the page can tell a Rung-1 reject from
		// any other verify 403 and apply its bounded backoff to the right case;
		// its error path then reloads into a fresh challenge — retry-able by
		// construction (D5c), never a silent wall. Placed AFTER the first_seen
		// dictionary write on purpose: a fingerprint seen only on rejected
		// solves must still get its id→tuple line, or the burn-in operator
		// cannot resolve the very fingerprint being rejected (D5d; verification
		// -pass finding). The rejected solve is deliberately NOT published/
		// hooked as a solved event (it cleared nothing); it is recorded by
		// its own log line and the reject hook's challenge_v2_reject history
		// row instead. Unarmed: a would-fail score is shadow — one
		// abuse-shadow line (rides the ABUSE_SHADOW master via
		// ConfigureChallengeV2), clearance unaffected.
		//
		// v2Grain is the ANY-grain arm resolved above (challengeV2ArmGrainVia):
		// the solve's TLS fingerprint (the original gate), a fleet-armed
		// country/ASN policy covering the client IP (policy-kinds slice),
		// a v2-tier VHOST arm covering the solve's host (arm-surfaces
		// slice A), or a transient rung mark written when a v2-tier
		// traffic rule (slice B, per ip+host) or WAF rule (slice C, per
		// IP) challenged the client — web-scope verifies only. Each lookup is
		// fail-open when unwired/absent. Same D5 semantics either way; the gate
		// inputs are edge-authoritative — see HONEST LIMITS in challenge_v2.go.
		// The grain also rides the solve line, so a passed-under-arm solve is
		// greppable too.
		if v2On && hs >= v2Fail {
			// Real input rescues a failing score that has no certain tell
			// and has a score of at most rescueMaxScore, 100, not counting
			// linux_sw's / mac_sw's share (so at most 120 for a desktop
			// Linux or Mac solve) nor os_lie's
			// (challengeV2InputRescue,
			// operator decisions 2026-09-29 and 2026-10-20; kill switch
			// CHALLENGE_V2_INPUT_RESCUE). Decided before the waiver
			// lookup, for armed and unarmed solves alike: armed, the solve
			// takes the solved path marked v2_rescued=input; unarmed, the
			// would_v2 line carries the marker, so a would-be arm is sized
			// net of it.
			if v2Rescue && challengeV2InputRescue(hsSig, hsTells, hs) {
				solve.V2Rescued = v2RescuedInput
			}
			switch {
			case v2Grain == "":
				// Unarmed: shadow only. An armed solve never writes a
				// would_v2 line — it is decided below, not "would" anything.
				if v2Shadow {
					logging.LogfABUSESHADOW(
						"[abuse-shadow] signal=humanity host=%s ip=%s hs=%d tells=%s fp=%s verdict=would_v2%s",
						solve.Host, solve.IP, hs, hsTells, solve.TLSFingerprintOrDash(), solve.ShadowContextSuffix())
				}
			case solve.V2Rescued != "":
				// Armed and rescued: the normal solved path below.
			default:
				// A verified good bot is waived, not rejected, under the
				// grains whose challenge the decision path would have skipped
				// for it (geo, vhost — challengeV2WaiverBar): the SAME FCrDNS
				// verdict and CHALLENGE_GOODBOT_EXEMPT knob. It typically got
				// here because no verdict existed when the challenge was served
				// (a crawler on rotating, first-seen IPs; Google-Read-Aloud,
				// which scores 140, was the case until 2026-11-24, when its
				// google-proxy-* PTR stopped verifying), so this
				// may forward-confirm inline — bounded, and only on this
				// about-to-reject path. The solve then takes the normal
				// solved path, marked v2_waived=<name>.
				bot, miss := "", challengeV2WaiverBar(v2Grain, solve.IP, solve.Host, scope)
				if miss == "" {
					bot, miss = challengeV2GoodBot(r.Context(), solve.IP, solve.PTR)
				}
				fallback := bot == "" && challengeV2FallbackOffered(solve, v2Grain, scope)
				switch {
				case bot != "":
					solve.V2Waived = bot
					// ms= must include the waiver's inline forward-confirm.
					solve.VerifyMS = time.Since(verifyStart).Milliseconds()
				case fallback && confirmOK && confirmInput(hsSig, r.Header.Get(clickHeader) == "1") &&
					(armClick == "" || r.Header.Get(clickHeader) == "1"):
					// The confirm fallback's click (challenge_v2_fallback.go):
					// the solve takes the normal solved path, marked.
					solve.V2Rescued = v2RescuedConfirm
					solve.V2Confirm = confirmClicked
					solve.ConfirmArm = armClick
					if ms := verifyAt.Sub(confirmAt).Milliseconds(); ms > 0 {
						solve.V2ConfirmMS = ms
					}
					// Its v2_confirm_shadow is set by the confirm step's
					// re-post case below, which this re-post reaches too.
				case fallback:
					// Not refused yet: ask for one click. A re-post that
					// carries the token but no input is asked again with the
					// SAME token, never a new one (one PoW must not stay alive
					// for as long as a client keeps re-posting).
					solve.ConfirmFallback = true
					solve.ConfirmArm = armClick
					tok := r.Header.Get(confirmHeader)
					if !confirmOK {
						solve.WouldGroup = wouldGroupOf(solve)
						solve.readSeg(verifyAt) // P10 shadow on the ask line too (challenge_seg_shadow.go)
						logging.LogfCHALLENGES("%s", solve.ConfirmLine())
						tok = issueConfirmToken(ipStr, host, scope, powTok, verifyAt)
						// The arm ledger books the fallback's ask like the
						// under-attack confirm's, so its click (booked at
						// the solve) never outnumbers the asks.
						if scope == "web" {
							vhostArms.noteVerify(host, ipStr, armVerifyAsk)
							noteFlowVerify(&solve, flowAsked, verifyAt)
						}
					}
					setNoStore(w.Header())
					w.Header().Set(confirmHeader, tok)
					http.Error(w, "confirm", http.StatusForbidden)
					return
				default:
					// RejectLine carries sig= and the geo fields (see there);
					// the hook writes the durable challenge_v2_reject history
					// row, which is what makes the rung's false-positive rate
					// queryable at all. A client whose PTR claims a crawler
					// also gets v2_waiver_miss=<why it was not waived>, last —
					// or its reject would read the same as a spoof's.
					if looksLikeGoodBotPTR(solve.PTR) {
						solve.V2WaiverMiss = miss
					}
					// Corpus readings at the outcome (challenge_v2_corpus.go).
					solve.observeCorpus(hsSig, false, verifyAt)
					solve.WouldGroup = wouldGroupOf(solve)
					solve.readSeg(verifyAt) // P10 shadow, before the count below
					logging.LogfCHALLENGES("%s", solve.RejectLine())
					if !solve.onlyGroupSrc() {
						asnRep.note(solve.ASN, solve.ASNName, ipStr, asnFarm, verifyAt) // ASN reputation (asn_rep.go)
					}
					noteChallengeGroupReject(solve, hsSig, verifyAt) // G0 groups
					noteFlowVerify(&solve, flowRejected, verifyAt)   // challenge_flow.go, counts only
					if solve.Scope == "web" {
						vhostArms.noteVerify(host, ipStr, armVerifyReject) // arm ledger (humans lift)
						noteFormArmVerify(ipStr, host, formArmRejected)    // form arm outcome, log only
					}
					if challengeV2RejectHook != nil {
						challengeV2RejectHook(solve)
					}
					if v2Grain == v2GrainUnsolicited {
						// Evidence readers still hear it (the solver-farm
						// detector): a farm pre-solving on fresh IPs is what it
						// convicts. Not the solve stream: it cleared nothing.
						publishChallengeWithheldEvent(solve)
						// Nothing challenges this client now, so there is
						// nothing to retry: withhold the cookie and send it on
						// to next, exactly as a solve would go — minus the
						// clearance and the IP release. A person (an expired
						// challenge, a stale tab) reaches the page; a farm
						// banks no cookie for the next v2 arm.
						setNoStore(w.Header())
						w.Header().Set("Connection", "close")
						http.Redirect(w, r, next, http.StatusSeeOther)
						return
					}
					w.Header().Set("X-CFM-V2", "reject")
					http.Error(w, "verification failed", http.StatusForbidden)
					return
				}
			}
		}

		// The under-attack confirm step (challenge_confirm.go,
		// docs/challenge.md §7.1): a solve that passed Rung 1
		// with no trusted input at all, on a vhost UNDER_ATTACK (under an
		// operator override from any client; on the automatic entry, auto
		// mode, only from outside the audience), gets no clearance yet. The 403
		// carries the confirm token, and the page shows a Continue button
		// whose click re-posts this solve with it. Never a reject (D5b): the
		// click passes absent a certain tell, which Rung 1 rejected above.
		// A re-post with the token but still no trusted input (no click on
		// the button, no pointer, touch or key) is asked again with the SAME
		// token: a new one minted from a re-post would keep one PoW alive
		// for as long as a client keeps re-posting. A verified good bot is
		// never asked (confirmGoodBot).
		// cfm-web's "Challenge + click" (policyConfirmArm, docs/challenge.md
		// §7.1): a web solve covered by a policy armed with the click must
		// click the button, whatever input it reports: its first POST is
		// asked, and its re-post passes only with the button's click
		// (X-CFM-Click), so a farm's one scripted key or pointer event no
		// longer carries it through. A verified good bot is spared as on
		// every confirm, except under a fingerprint arm (strict, like the
		// fingerprint grain).
		// (armClick is resolved with the grain, above.)
		if v2On {
			switch {
			// Under CHALLENGE_V2_ASK_KEY (C2) a key-only re-post must carry
			// the button's click (the page always sends it, Enter included):
			// otherwise the same key event the ask already saw would pass it.
			// Likewise under CHALLENGE_V2_ASK_PTR1: the one pointer event the
			// ask already saw must not pass the re-post without the click.
			// The group member's ask (G2) is remembered per PoW at the ask
			// (groupAsked), and so is the ua_stack member's (uaStackAsked):
			// its re-post needs the click, whatever input it reports.
			case confirmOK && confirmInput(hsSig, r.Header.Get(clickHeader) == "1") &&
				!(r.Header.Get(clickHeader) != "1" &&
					(armClick != "" || (askKeyOn.Load() && confirmKeyOnly(hsSig)) || (askPtr1On.Load() && confirmPtr1(hsSig)) ||
						(askGroupOn.Load() && wasGroupAsked(ipStr, host, powTok)) ||
						(askUAStackOn.Load() && wasUAStackAsked(ipStr, host, powTok)))):
				solve.V2Confirm = confirmClicked
				solve.ConfirmArm = armClick
				// A would_ask ask already reached the evidence readers on
				// the withheld stream; the click's solve must not fold the
				// same PoW into them again (confirmAskEchoed).
				solve.askEchoed = confirmAskEchoed(ipStr, host, powTok)
				if r.Header.Get(clickHeader) == "1" {
					askClicks.noteClick(host, ipStr, time.Now()) // ask_clk, the ask skip reads it
				}
				// Shadow: the page re-posts only from the button's trusted
				// click (Enter / Space on it included), always with
				// X-CFM-Click, so a re-post without it is not the page.
				if r.Header.Get(clickHeader) != "1" {
					if confirmKeyOnly(hsSig) {
						solve.V2ConfirmShadow = confirmShadowKeyOnly
					} else {
						solve.V2ConfirmShadow = confirmShadowNoClick
					}
				}
				if ms := verifyAt.Sub(confirmAt).Milliseconds(); ms > 0 {
					solve.V2ConfirmMS = ms
				}
			case confirmOK:
				setNoStore(w.Header())
				w.Header().Set(confirmHeader, r.Header.Get(confirmHeader))
				http.Error(w, "confirm", http.StatusForbidden)
				return
			case (armClick != "" || confirmRequired(solve, hsSig)) &&
				(armClick == "tls" || !confirmGoodBot(r.Context(), solve)):
				solve.ConfirmArm = armClick
				solve.WouldGroup = wouldGroupOf(solve)
				solve.readSeg(verifyAt) // P10 shadow on the ask line too (challenge_seg_shadow.go)
				logging.LogfCHALLENGES("%s", solve.ConfirmLine())
				recordConfirmAsked(solve)
				setNoStore(w.Header())
				w.Header().Set(confirmHeader, issueConfirmToken(ipStr, host, scope, powTok, verifyAt))
				http.Error(w, "confirm", http.StatusForbidden)
				return
			case confirmKeyOnly(hsSig) && confirmApplies(solve):
				// Shadow: the input test let this solve through on key
				// events alone; a key-only rule would have asked (the
				// good-bot waiver is not consulted here: a verified crawler
				// sending key events is not expected).
				solve.V2ConfirmShadow = confirmShadowKeyOnly
			}
		}

		// Corpus readings at the outcome (challenge_v2_corpus.go): once per
		// verify outcome, never on the under-attack ask above, whose re-post
		// a client can repeat. The would_ask ask below reads them, so they
		// run before it; a re-post without the token runs them again
		// (their per-client ledgers are idempotent for one IP).
		if v2On {
			// re_solve shadow (challenge_v2_resolve.go): clearances this
			// client already got on the vhost lately; read before the
			// would_ask ask so its line carries it, recorded only at the
			// publish below (a clearance).
			if solve.Scope == "web" {
				solve.ReSolve, solve.ReSolveSame = reSolves.count(host, ipStr, verifyAt)
				solve.ReSolveV6 = strings.Contains(ipStr, ":")
			}
			solve.observeCorpus(hsSig, true, verifyAt)
			// The automatic confirm by the would_ask rule
			// (challenge_confirm_ask.go; CHALLENGE_V2_CONFIRM_ASK, default
			// on): it reads the would_ask line just computed. The click's
			// re-post passes through the confirmOK case above.
			// C6 (CHALLENGE_V2_ASK_CLK_SKIP): no ask on a vhost whose
			// recent asks are clicked; the solve clears, ask_skip=clk.
			askRequired := confirmAskRequired(solve)
			// The noctx rule's shadow (CHALLENGE_V2_ASK_NOCTX or _WIDE off):
			// the pass the armed rule would have asked says so,
			// ask_noctx=would / would_wide (not where the C6 skip would
			// spare it, nor a good bot the ask itself would spare).
			if !askRequired && noCtxRuleFires(solve) {
				_, atSkip := askClkSuffix(host, time.Now())
				if !(atSkip && askClkSkipOn.Load()) && !confirmGoodBot(r.Context(), solve) {
					solve.AskNoCtx = askNoCtxWouldOf(solve)
				}
			}
			askClk, askClkAtSkip := "", false
			if askRequired {
				askClk, askClkAtSkip = askClkSuffix(host, time.Now())
			}
			// The group (G2) and ua_stack members are never skipped by C6:
			// the farm must not pass on a people's vhost whose asks are
			// clicked.
			if askRequired && askClkAtSkip && askClkSkipOn.Load() && !confirmAskCtxFree(solve) {
				solve.AskSkip = askSkipClk + askClk
			} else if askRequired && !confirmGoodBot(r.Context(), solve) {
				solve.ConfirmByAsk = true
				solve.AskBy = askByOf(solve, askClkAtSkip && askClkSkipOn.Load())
				solve.AskClk = askClk
				// An ask the ordinary members would not have made here (none
				// fired on a suspect vhost, or the C6 skip would have spared
				// it) stays out of the vhost's ask_clk ledger: only the group
				// or ua_stack member asked it. So does a wide noctx ask of a
				// marked client (askBooked). Its re-post needs the click
				// (groupAsked, uaStackAsked).
				if askBooked(solve) && !(askClkAtSkip && askClkSkipOn.Load()) {
					askClicks.noteAskWith(host, ipStr, solve.AskCtx, solve.WouldAsk, time.Now())
				}
				if confirmAskByGroup(solve) {
					noteGroupAsked(ipStr, host, powTok)
				}
				if confirmAskByUAStack(solve) {
					noteUAStackAsked(ipStr, host, powTok)
				}
				solve.WouldGroup = wouldGroupOf(solve)
				solve.readSeg(verifyAt) // P10 shadow on the ask line too (challenge_seg_shadow.go)
				logging.LogfCHALLENGES("%s", solve.ConfirmLine())
				recordConfirmAsked(solve)
				// The evidence readers (the solver-farm detector, the
				// challenge score, the cluster) still hear it: the farm's
				// asks are never clicked, and a detector that stopped
				// hearing them would let its own farm mark, one of the
				// contexts that asks, lapse.
				if publishChallengeWithheldEvent(solve) {
					noteConfirmAsked(ipStr, host, powTok)
				}
				setNoStore(w.Header())
				w.Header().Set(confirmHeader, issueConfirmToken(ipStr, host, scope, powTok, verifyAt))
				http.Error(w, "confirm", http.StatusForbidden)
				return
			}
		}
		if solve.Scope == "web" {
			reSolves.record(host, ipStr, verifyAt) // re_solve: a clearance
			// The arm ledger (vhost_arm_ledger.go): its humans lift counts these.
			vhostArms.noteSolved(host, ipStr, solve.CountryISO)
			if solve.V2Confirm == confirmClicked {
				vhostArms.noteVerify(host, ipStr, armVerifyClick)
			}
			// The form arm's outcome (form_arm_outcome.go, log only).
			if solve.HasRealInput() {
				noteFormArmVerify(ipStr, host, formArmSolvedInput)
			} else {
				noteFormArmVerify(ipStr, host, formArmSolvedNoInput)
			}
		}
		solve.readSeg(verifyAt) // P10 shadow (challenge_seg_shadow.go)
		if solve.HasRealInput() && !solve.onlyGroupSrc() {
			asnRep.note(solve.ASN, solve.ASNName, ipStr, asnPeople, verifyAt) // ASN reputation (asn_rep.go)
			if solve.StrongInput {
				asnRep.note(solve.ASN, solve.ASNName, ipStr, asnStrong, verifyAt)
			}
		}
		solve.WouldGroup = wouldGroupOf(solve) // G1 shadow, before the line is written
		publishChallengeSolveEvent(solve)
		noteChallengeGroupSolve(solve, hsSig, verifyAt)      // G0 groups
		noteFlowVerify(&solve, flowSolved(&solve), verifyAt) // challenge_flow.go, counts only

		if challengeSolvedHook != nil {
			challengeSolvedHook(solve)
		} else {
			logging.LogfCHALLENGES("%s", solve.SolvedLine())
		}

		// Release the solved IP. In edge mode this only clears the bridge
		// and never blocks on the firewall backend (see releaseSolvedIP) — that
		// blocking call was leaving the clearance cookie below unset and looping
		// the browser. The clearance cookie is set right after, unconditionally.
		//
		// The okstate probe (okstate_probe.go) remembers this solve under its
		// host and scope, every scope: the release below goes through
		// ClearIP, which carries no host, so the probe never saw a solve and
		// its mode=would lines (what EDGE_OK_IP_TTL = 0 costs) could not
		// fire (0 lines fleet-wide in the 2026-11-26 read).
		noteOKProbeSolved(ipStr, host, scope, time.Now())

		// WEB scope only. The release deletes the IP's per-IP bridge decision
		// (ipState, every host), which only the web edge serves: the panel ports
		// enforce its block tier only, and their human-entry challenge rides the
		// per-scope clearance cookie. A panel solve releasing it let a client
		// clear a WAF challenge — or a block — that the web edge set, through a
		// challenge the WAF's v2 rung does not arm (web-scope only by doctrine).
		if scope == "web" {
			s.releaseSolvedIP(ipStr)
		}

		// 4) Set solved cookie so the edge can fast-path without re-query/cache loops.
		// Secure should follow the *original* scheme (the edge terminates TLS),
		// so trust X-Forwarded-Proto when present.
		secure := trustedForwardedProto(r) == "https"

		ttl := s.cookieTTL()
		exp := time.Now().UTC().Add(ttl)
		clearanceVal := issueClearanceToken(ipStr, host, scope, exp)
		http.SetCookie(w, &http.Cookie{
			Name:     clearanceCookieName(scope),
			Value:    clearanceVal,
			Path:     "/",
			MaxAge:   int(ttl.Seconds()),
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
		logClearanceIssueTrace(r, host, scope, exp, true)

		// Transitional legacy solved marker (non-authoritative; kept for migration).
		okVal := randomCookieValue()
		http.SetCookie(w, &http.Cookie{
			Name:     "cfm_ok",
			Value:    okVal,
			Path:     "/",
			MaxAge:   int(ttl.Seconds()),
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})

		// cfm_chal is deliberately NOT expired here. Every challenge page open
		// in this browser shares it (it is set only when missing), and each
		// page's token and PoW are bound to it. Expiring it on the first solve
		// made every OTHER open tab's verify fail with "missing cookie": two
		// wp-admin products opened with ctrl+click, the slower tab lost its
		// target (ligaapola.gr on mars, 2026-09-30). It expires on its own
		// (MaxAge 300) and binds nothing beyond this browser + UA + IP.

		// Give nft/conntrack a tiny moment; helps avoid browser redirect loops on keep-alives.
		time.Sleep(500 * time.Millisecond)

		// Redirect back to original path (relative redirect avoids scheme/host loops)
		setNoStore(w.Header())
		w.Header().Set("Connection", "close")

		// Safety: next is already forced to start with "/" above.
		http.Redirect(w, r, next, http.StatusSeeOther) // 303

	}

	mux.HandleFunc(verifyPath, verifyHandler)

	// --- CATCH-ALL: handle any path ---
	// Important: register after /hello,/healthz,/__cfm_verify.

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {

		// Header / Host / UA sanity (defense-in-depth)
		if !basicHeaderSanity(w, r) {
			return
		}
		if isWeirdUA(r.UserAgent()) {
			http.Error(w, "bad ua", http.StatusForbidden)
			return
		}

		// Only GET/HEAD should ever get the challenge HTML.

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// UX fix:
			// If a user is challenged while doing a POST (wp-admin save, login submit, etc),
			// returning 405 is confusing. Bounce them to the challenge page using GET.
			// NOTE: this intentionally does not replay POST payloads; browser returns to
			// `next` as GET after verify. See CHALLENGE_POST_REPLAY_ACTIONS.md for
			// recommended ways to add resumable/replay behavior.
			// We intentionally ONLY do this for POST (not OPTIONS) to avoid breaking
			// preflights or non-browser clients.

			if r.Method == http.MethodPost {
				next := r.URL.RequestURI()

				postIP := clientIP(r)
				postIPStr := "-"
				if postIP != nil {
					postIPStr = postIP.String()
				}

				postAction, postReason := "", ""
				if s.bridge != nil {
					postAction, postReason = s.bridge.GetIPDecision(postIPStr)
				}
				if postReason == "" {
					postReason = postAction // fallback
				}

				logHost := truncateForLog(cleanHost(r.Host), 120)
				logPath := truncateForLog(r.URL.Path, 120)
				logURI := truncateForLog(next, 220)
				logCType := truncateForLog(strings.TrimSpace(r.Header.Get("Content-Type")), 80)

				logging.LogfCHALLENGES("[challenge] post-intercept ip=%s host=%s path=%s uri=%s uri_len=%d ctype=%q clen=%d reason=%s note=no_replay",
					postIPStr, logToken(logHost), LogURI(logPath), LogURI(logURI), len(next), logCType, r.ContentLength, postReason,
				)

				setNoStore(w.Header())
				http.Redirect(w, r, challengePath+"?next="+url.QueryEscape(normalizeChallengeNext(next)), http.StatusSeeOther) // 303
				return
			}

			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		// Avoid browsers hitting /favicon.ico etc causing token/cookie churn.
		// Always serve the challenge page from its canonical path only, "/"
		// included: a challenged homepage used to get the page itself at "/",
		// and a CDN that caches "/" regardless of no-store (a Cloudflare rule
		// overriding the origin's Cache-Control) then served that page, with
		// another visitor's token and no cfm_chal cookie, to every visitor of
		// the homepage (challenge_cdn_cache.go). next is the request URI as
		// is, "/" included: the old "/?next=X" page form is generated by
		// nothing any more, and reading it would take over a tenant
		// homepage's own next parameter (/?next=/account on a Django site).
		if r.URL.Path != challengePath {
			next := r.URL.RequestURI()
			setNoStore(w.Header())

			http.Redirect(w, r, challengePath+"?next="+url.QueryEscape(normalizeChallengeNext(next)), http.StatusFound)
			return
		}
		// let existing endpoints win (ServeMux does this anyway)
		if r.URL.Path == "/hello" || r.URL.Path == "/healthz" || r.URL.Path == verifyPath {
			http.NotFound(w, r)
			return
		}

		ip := clientIP(r)
		if ip == nil {
			http.Error(w, "bad client ip", http.StatusBadRequest)
			return
		}

		// next (single parse + sanitize; reused below)
		next := normalizeChallengeNext(r.URL.Query().Get("next"))

		// Global ignore: auto-solve + release (no challenge page, no abuse tracking).
		if s.shouldIgnoreIP(ip) {
			host := trustedForwardedHost(r)
			s.autoSolveAndRelease(w, r, ip, host, next, "page")
			return
		}

		// Self-protection: rate limit challenge page requests per IP.
		if ok, retry, bannedNow := s.rlAllow(ip.String(), rlKindPage); !ok {
			if bannedNow {
				s.rlLogAbuse(r, ip.String(), rlKindPage, retry)
				s.rlPageFirewallBlock(ip, trustedForwardedHost(r))
			}
			s.rlReject(w, retry)
			return
		}

		// Already cleared (another tab solved while this one was loading or
		// verifying): send the client straight to next instead of serving a
		// fresh challenge. The page's own retry lands here (JS below), so a
		// tab whose verify failed because a sibling tab won still reaches its
		// target, a waiting POST (cfm_rt) included (the edge replays it on
		// arrival; for a cleared client it lands). The clearance is checked exactly as the
		// edge checks it: same token, bound to this IP, host and scope (the web
		// location stamps the host and clears the panel headers, as verify's
		// does). If the edge disagrees anyway (e.g. a bridge-token rotation
		// window: this side re-reads the secret, the edge caches it for ~10s),
		// it challenges next again and the client comes straight back here.
		// The breaker then serves the page instead of bouncing the client
		// into ERR_TOO_MANY_REDIRECTS and the page rate limit's firewall ban
		// (after one cache-busting retry for a cleared client: a CDN serving
		// a cached challenge is the usual cause, challenge_cdn_cache.go).
		// Only on /__cfm_challenge itself: that location stamps the host and
		// the scope headers. A challenge the edge proxies through
		// `location /` carries the client's X-Forwarded-Host / port headers,
		// which must not pick the host or scope this check uses.
		//
		// A client the decision exempts by who it is (a verified good bot, a
		// Challenge Access-Control entry, an exclude-file match; see
		// challengePageExempt) is also sent to next. This URL reaches fetchers
		// from visitors' address bars and shared links, and its location
		// bypasses cfm.lua, so without this they got the PoW the decision
		// would never have served them. Web scope only: the exemptions govern
		// the web decision. Not when next carries a cfm_rt: the edge mints one
		// only after the full decision, exemptions included, challenged that
		// POST, so the exemption cannot clear it. An exempt owner sent there
		// would lose the POST (an exclude rule can cover a whole network, e.g.
		// Apple's AS714). A fetcher sent there could not spend it: the edge
		// consumes a cfm_rt only for its owner's ip and host.
		if host, scope := trustedForwardedHost(r), clearanceScope(r); r.URL.Path == challengePath && host != "" {
			now := time.Now()
			why := ""
			// A web cookie whose clearance a malpath challenge revoked
			// (clearance_revoke.go) is not "cleared": the edge challenged it
			// on purpose, and bouncing it to next looped it and read as a
			// CDN-cached challenge.
			if c, err := r.Cookie(clearanceCookieName(scope)); err == nil &&
				verifyClearanceToken(c.Value, ip.String(), host, scope, now) &&
				!(scope == "web" && s.bridge.ClearanceRevoked(ip.String())) {
				why = "cleared"
			} else if scope == "web" && s.bridge != nil && !carriesResumeToken(next) {
				why, _ = s.bridge.challengePageExempt(ip.String(), host, r.UserAgent(), next, now)
			}
			if why != "" {
				// Keyed on next in a CANONICAL form (decoded path + sorted,
				// re-encoded query), not the raw string: the edge's bounce
				// comes back with next rebuilt from the request URI
				// (differently escaped, same target), which a raw-string key
				// would miss. Per target, so a second tab going to another
				// page (even post.php with another ?post=) is not mistaken
				// for a loop. Per method too: a fetcher's HEAD then GET of the
				// same page is not a loop.
				// cfm_nc is left out: a cache-busted next is the same
				// target, so its bounce hits the same key (one bust per
				// target per window, see below).
				canon := next
				if u, err := url.ParseRequestURI(next); err == nil {
					q := u.Query()
					q.Del(cdnBustParam)
					canon = u.Path + "?" + q.Encode()
				}
				sum := sha256.Sum256([]byte(canon))
				key := ip.String() + "|" + scope + "|" + host + "|" + r.Method + "|" + hex.EncodeToString(sum[:8])
				if nextRedirects.putIfAbsent(key, struct{}{}, now) {
					if why != "cleared" {
						s.bridge.noteChallengePageExemptRedirect(host, ip.String(), r.UserAgent(), why, next, now)
					}
					setNoStore(w.Header())
					http.Redirect(w, r, next, http.StatusSeeOther) // 303
					return
				}
				// A CLEARED client bounced straight back for the same target:
				// the edge passes a valid clearance at Step 2b, so what sent it
				// here is almost always a cache in front of the edge (a CDN
				// serving a cached challenge page or redirect for next). Try
				// next once more with a cfm_nc parameter the cache has never
				// seen, and count the host for edge_health, instead of serving
				// the PoW again: re-solving cannot help, and each solve walked
				// the visitor toward the page rate limit's ban. ONE bust per
				// target per window (its own key): a CDN that ignores the
				// query string answers the busted URL with the same cached
				// redirect, and the client comes back with the plain next;
				// a second bust would only redirect-loop it into the page
				// rate limit. That bounce falls through to the page, as
				// before. A next that already carries cfm_nc (a bookmarked
				// busted URL) is busted again with a fresh value: the key
				// ignores cfm_nc, so it is still once per target per window.
				// Web scope only: the panel listeners sit behind no CDN, so a
				// cleared bounce there is a validator disagreement, not a cache.
				// Counted whether or not the bust can be built (a '#' or an
				// over-long target): it is the same CDN symptom. Only a
				// relayed bounce for a page target can raise the warning: a
				// download (cdnDownloadTarget) leaves the tab on the challenge
				// URL, and visitors re-tapping it named mathematica.gr on
				// orion, which has no CDN. A direct page bounce and a relayed
				// download go to lists edge_health shows without a warning;
				// a direct download is not counted.
				if why == "cleared" && scope == "web" && nextRedirects.putIfAbsent(key+"|nc", struct{}{}, now) {
					relayed := r.Header.Get(cdnRelayedHeader)
					dl := cdnDownloadTarget(next)
					switch {
					case !cdnRelayedCounts(relayed):
						if !dl {
							noteDirectClearedBounce(host, ip.String(), now)
						}
					case dl:
						noteRelayedDownloadBounce(host, ip.String(), now)
					default:
						noteCDNCachedChallenge(host, ip.String(), now)
					}
					if busted := cdnBustNext(next); busted != "" {
						if verifyRejects.putIfAbsent(ip.String()+"|cdn_cached_challenge", struct{}{}, now) {
							logging.LogfCHALLENGES("[challenge] cdn_cached_challenge ip=%s host=%s scope=%s relayed=%s next=%q note=cleared_bounce_cache_bust",
								ip.String(), logToken(truncateForLog(host, 120)), scope, cdnRelayedLogValue(relayed), truncateForLog(next, 220))
						}
						setNoStore(w.Header())
						http.Redirect(w, r, busted, http.StatusSeeOther) // 303
						return
					}
				}
				if verifyRejects.putIfAbsent(ip.String()+"|next_redirect_loop", struct{}{}, now) {
					logging.LogfCHALLENGES("[challenge] next_redirect_loop ip=%s host=%s scope=%s why=%q next=%q note=serving_page",
						ip.String(), logToken(truncateForLog(host, 120)), scope, truncateForLog(why, 160), truncateForLog(next, 220))
				}
			}
		}

		// cfm_chal: a NEW value only when missing (a new value would break the
		// token of every other open challenge page: mismatch loops).
		// The VALUE is kept when present (open tabs share it; their tokens and
		// PoW are bound to it), but every page re-sets it with a full MaxAge:
		// since a solve no longer expires it, a page reusing a cookie close to
		// its 300 s end would otherwise lose it in the middle of the PoW.
		cookieVal := ""
		if c, err := r.Cookie("cfm_chal"); err == nil && strings.TrimSpace(c.Value) != "" {
			cookieVal = c.Value
		} else {
			cookieVal = randomCookieValue()
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "cfm_chal",
			Value:    cookieVal,
			Path:     "/",
			MaxAge:   300,
			HttpOnly: false, // JS reads it
			Secure:   (r.TLS != nil),
			SameSite: http.SameSiteLaxMode,
		})

		// Render challenge page (JS calls /verify with token)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		setNoStore(w.Header())
		// Prevent search engines from indexing the challenge page or following its links.
		// X-Robots-Tag is the authoritative signal; the meta tag below is belt-and-suspenders.
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		host := trustedForwardedHost(r)
		// A page served to an IP under a per-IP challenge is an unsolved view:
		// enough of them, with no solve, hold the challenge instead of letting
		// it run out (challenge_unsolved_hold.go). Here, after the cleared and
		// exempt redirects above, so only a client actually shown the page
		// counts. Web scope only (the hold is a web decision).
		if s.bridge != nil && clearanceScope(r) == "web" {
			s.bridge.NoteUnsolvedChallengeView(ip.String(), host, time.Now())
		}

		// token binds to IP+UA+cookie
		tok := issueToken(ip.String(), r.UserAgent(), cookieVal)

		// PoW challenge token (additive, but required at verify time)

		cfg := defaultPowConfig()
		powTok := ""

		if cfg.Enabled {
			nonce16 := make([]byte, 16)
			if _, err := rand.Read(nonce16); err == nil {
				// bind must be reproducible by JS => UA + cookie
				bind := powBind(r.UserAgent(), cookieVal)
				if pt, err := issuePowChallenge(powSecretKey(), time.Now().UTC(), cfg.Difficulty, nonce16, bind); err == nil {
					powTok = pt
				}
			}

		}

		if cfg.Enabled && powTok == "" {
			http.Error(w, "pow unavailable", http.StatusInternalServerError)
			return
		}

		// challengeHTML placeholders are: host, the Ref footer
		// (refFooterHTML: the escaped host, a base64url id, a time),
		// token, powTok, next,
		// difficulty, the traps' markup (trapPageHTML: fixed strings and
		// a base64url signature, nothing from the request) and the
		// stylesheet's URL (resCSSLinkURL: a fixed path and the same
		// signature).
		// host goes into the .site <span>%s</span> via htmlEscape (covers &, <, >, ", '
		// — sufficient for HTML element-content placement). token/powTok/next
		// are emitted as JS string literals via jsStringLiteral, which post-
		// processes strconv.Quote to also escape <, >, &, U+2028, U+2029 so
		// they're safe inside <script>...</script>; see jsStringLiteral
		// docs for why strconv.Quote alone wasn't enough. next is also
		// normalized above ("/" prefix + max length cap). CodeQL #565
		// (real, fixed in jsStringLiteral) and #765 (FP, htmlEscape is
		// correct) at this call site, both 2026-05-09 triage.
		// The page's signature: the traps' URLs and the stylesheet's
		// (challenge_v2_traps.go, challenge_v2_pagetok.go).
		pageSig := trapSigOfToken(tok)
		fmt.Fprintf(w, challengeHTML(),
			htmlEscape(host),
			refFooterHTML(pageSig, host, clearanceScope(r) == "web", time.Now()),
			jsStringLiteral(tok),
			jsStringLiteral(powTok),
			jsStringLiteral(next),
			cfg.Difficulty,
			trapPageHTML(pageSig),
			resCSSLinkURL(pageSig),
		)

	})

	// ---------------- HTTP server ----------------
	if httpAddr != "" {
		ln, err := net.Listen("tcp", httpAddr)
		if err != nil {
			return fmt.Errorf("challenge http listen %s: %w", httpAddr, err)
		}
		s.httpLn = ln
		s.httpSrv = &http.Server{
			Addr: httpAddr,
			//Handler:           mux,
			Handler:           s.wrapAccessLog(mux),
			ReadHeaderTimeout: 2 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      20 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    maxHeaderBytesTight,
		}

		s.httpSrv.SetKeepAlivesEnabled(false)

		s.wg.Add(1)
		challengeHTTPServing.Add(1)
		go func() {
			defer s.wg.Done()
			defer challengeHTTPServing.Add(-1)
			logging.Logf("[challenge] HTTP listening on %s", httpAddr)
			if err := s.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				logging.Logf("[challenge] HTTP serve error: %v", err)
			}
		}()

		// If user configured 127.0.0.1:PORT, also listen on [::1]:PORT for dual-stack DNAT.
		if v6addr, ok := maybeListenV6LoopbackFromV4Loopback(httpAddr); ok {
			if ln6, err := net.Listen("tcp", v6addr); err == nil {
				s.wg.Add(1)
				go func() {
					defer s.wg.Done()
					logging.Logf("[challenge] HTTP listening on %s", v6addr)
					if err := s.httpSrv.Serve(ln6); err != nil && err != http.ErrServerClosed {
						logging.Logf("[challenge] HTTP serve error (v6): %v", err)
					}
				}()
			} else {
				logging.Logf("[challenge] HTTP v6 loopback listen failed on %s: %v", v6addr, err)
			}
		}

	}

	// The legacy HTTPS listener (the daemon terminating TLS itself with
	// sslcollector certs) existed only for the retired per-IP challenge DNAT,
	// where flagged clients were redirected here on :443. The edge always
	// proxies the challenge page over plain HTTP (the cfm_challenge upstream),
	// so there is nothing left to serve TLS to.

	// stop on ctx cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		ctx2, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.Stop(ctx2)

	}()

	return nil
}

func (s *ChallengeServer) Stop(ctx context.Context) error {
	var firstErr error

	if s.httpSrv != nil {
		if err := s.httpSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if s.accessLog != nil {
		s.accessLog.close()
	}

	return firstErr
}

func htmlEscape(s string) string {
	r := strings.NewReplacer(
		`&`, "&amp;",
		`<`, "&lt;",
		`>`, "&gt;",
		`"`, "&quot;",
		`'`, "&#39;",
	)
	return r.Replace(s)
}

// jsStringLiteral returns a JavaScript string literal that is safe to embed
// inside an HTML <script> block. strconv.Quote alone is NOT safe for that
// context: it escapes \, ", control chars, and non-printables, but leaves
// <, >, &, and the JS-only line terminators U+2028 / U+2029 as-is. Inside
// <script>...</script>, the HTML parser still tokenises </script>
// regardless of JavaScript context, so an input value containing the
// literal sequence </script> would close the script tag early and let the
// remaining bytes execute as HTML — a reflected XSS via any tainted source
// that flows here (the ?next= query parameter is the documented vector;
// CodeQL #565 / 2026-05-09).
//
// Post-process the strconv.Quote output to escape those bytes via
// \uXXXX. The escape form is valid in JS string literals (and JSON) and
// does not change the runtime string value, only its source rendering —
// so the page-side JS sees the original characters once parsed.
func jsStringLiteral(s string) string {
	q := strconv.Quote(s)
	return jsHTMLEscapeReplacer.Replace(q)
}

var jsHTMLEscapeReplacer = strings.NewReplacer(
	"<", `\u003c`,
	">", `\u003e`,
	"&", `\u0026`,
	"\u2028", `\u2028`, // JS line separator: would terminate a string literal at runtime
	"\u2029", `\u2029`, // JS paragraph separator: same hazard
)

// ---------------- self-protection (in-process rate limit) ----------------

type ipRateState struct {
	winStart       time.Time
	count          int
	banUntil       time.Time
	lastSeen       time.Time
	fwBlockedUntil time.Time
}

const (
	rlKindPage = iota
	rlKindVerify
)

func (s *ChallengeServer) rlLogAbuse(r *http.Request, ip string, kind int, retry time.Duration) {
	k := "page"
	if kind == rlKindVerify {
		k = "verify"
	}

	ua := r.UserAgent()
	if len(ua) > 160 {
		ua = ua[:160] + "…"
	}

	host := r.Host
	if len(host) > 120 {
		host = host[:120] + "…"
	}

	path := ""
	if r.URL != nil {
		path = r.URL.Path
	}
	if len(path) > 200 {
		path = path[:200] + "…"
	}

	// Log to challenge log (cfm.challenges.log) to keep it isolated from detector spam.
	logging.Logf(
		"[challenge server] selfprotect ip=%s kind=%s action=challenge_mem_ban retry=%s host=%s path=%s ua=%q",
		ip, k, retry, host, path, ua,
	)
}

// rlAllow returns whether the request should proceed and, if not, how long the
// client should wait before retrying.
func (s *ChallengeServer) rlAllow(ip string, kind int) (allowed bool, retry time.Duration, bannedNow bool) {
	now := time.Now().UTC()
	// An IPv6 client is limited as its /64 (firewall.CountKey; per address
	// where its ban would be): rotating the address must not reset the limit.
	// Keyed before the lock (CountKey may read the guards).
	key := firewall.CountKey(ip)

	s.rlMu.Lock()
	defer s.rlMu.Unlock()

	if s.rlByIP == nil {
		s.rlByIP = make(map[string]*ipRateState)
	}

	// periodic GC
	if s.rlLastGC.IsZero() {
		s.rlLastGC = now
	}
	if now.Sub(s.rlLastGC) >= rlGCInterval {
		for k, st := range s.rlByIP {
			if now.Sub(st.lastSeen) > rlStateTTL {
				delete(s.rlByIP, k)
			}
		}
		s.rlLastGC = now
	}

	st := s.rlByIP[key]
	if st == nil {
		st = &ipRateState{winStart: now, count: 0, lastSeen: now}
		s.rlByIP[key] = st
	}
	st.lastSeen = now

	if now.Before(st.banUntil) {
		return false, st.banUntil.Sub(now), false
	}

	var win time.Duration
	var burst int
	var ban time.Duration
	if kind == rlKindVerify {
		win, burst, ban = rlVerifyWindow, rlVerifyBurst, rlBanVerify
	} else {
		win, burst, ban = rlPageWindow, rlPageBurst, rlBanPage
	}

	// reset window
	if now.Sub(st.winStart) >= win {
		st.winStart = now
		st.count = 0
	}

	st.count++
	if st.count > burst {
		st.banUntil = now.Add(ban)
		return false, ban, true
	}

	return true, 0, false
}

func (s *ChallengeServer) rlReject(w http.ResponseWriter, retry time.Duration) {
	secs := int(retry.Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
	setNoStore(w.Header())
	w.Header().Set("Connection", "close")
	http.Error(w, "rate limited", http.StatusTooManyRequests)
}

// rlPageFirewallBlock escalates a challenge-PAGE self-protection ban for a
// visitor of host, except on a vhost in LOCKDOWN: there the page's busiest
// visitors are the crawlers the lockdown sent to it (a fast Googlebot IP), and
// a firewall block would ban them from EVERY vhost on the node, long after the
// lockdown. They get the 429 only (vhost_lockdown.go).
func (s *ChallengeServer) rlPageFirewallBlock(ip net.IP, host string) {
	if s.bridge != nil && s.bridge.vhostLockedDown(host, time.Now()) {
		return
	}
	s.rlFirewallBlock(ip, rlKindPage)
}

// rlFirewallBlock optionally escalates a self-protection ban into a local firewall block.
// This helps protect CPU by keeping future traffic from reaching userspace at all.
func (s *ChallengeServer) rlFirewallBlock(ip net.IP, kind int) {
	if !s.rlFwEnabled || s.fw == nil {
		return
	}

	// Pick TTL by endpoint kind
	ttl := s.rlFwTTLPage
	if kind == rlKindVerify {
		ttl = s.rlFwTTLVerify
	}

	// De-dupe: don't keep re-adding the same block every time we ban in memory.
	now := time.Now().UTC()
	ipStr := strings.TrimSpace(ip.String())

	key := firewall.CountKey(ipStr) // rlAllow's key: one block per client
	s.rlMu.Lock()
	st := s.rlByIP[key]
	if st == nil {
		st = &ipRateState{winStart: now, lastSeen: now}
		s.rlByIP[key] = st
	}
	if !st.fwBlockedUntil.IsZero() && now.Before(st.fwBlockedUntil) {
		s.rlMu.Unlock()
		return
	}
	st.fwBlockedUntil = now.Add(ttl)
	s.rlMu.Unlock()

	// Never shortens a longer block; an IPv6 client is banned as its /64.
	if elem, _, err := firewall.ExtendClientBlock(s.fw, ip, ttl); err == nil {
		edgeban.BanElem(elem, &ttl, "challenge_selfprotect")
	}
}

// ---------------- helpers ----------------

// Wait blocks until all goroutines started by Start() have exited.
// Critical for hot-reload to avoid "address already in use" races.
func (s *ChallengeServer) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func cleanHost(h string) string {
	if hh, _, err := net.SplitHostPort(h); err == nil && hh != "" {
		return hh
	}
	return h
}

func isVerifyPath(uri string) bool {
	// count as "verify" anything that starts with /__cfm_verify
	// (query string already included in uri variable)
	return strings.HasPrefix(uri, "/__cfm_verify")
}

// abuseObserve updates per-IP error counters and blocks via firewall if threshold exceeded.
func (s *ChallengeServer) abuseObserve(ipStr string, host, uri string, status int) {
	if !s.abuseEnabled || strings.TrimSpace(ipStr) == "" {
		return
	}

	// Global ignore: never count / block ignored IPs.
	if s.ignoreFn != nil && s.ignoreFn(strings.TrimSpace(ipStr)) {
		return
	}

	if status < 400 {
		return
	}
	// Don't count verify endpoint failures (avoid false positives on legit verify flows)
	if isVerifyPath(uri) {
		return
	}

	now := time.Now().UTC()
	ipStr = strings.TrimSpace(ipStr)

	// An IPv6 client counts as its /64 (firewall.CountKey); the hook below
	// gets this request's address (the ban widens it).
	key := firewall.CountKey(ipStr)
	s.abuseMu.Lock()
	st := s.abuseByIP[key]
	if st == nil {
		st = &abuseState{winStart: now, lastSeen: now}
		s.abuseByIP[key] = st
	}
	st.lastSeen = now

	// cooldown de-dupe
	if !st.cooldownTill.IsZero() && now.Before(st.cooldownTill) {
		s.abuseMu.Unlock()
		return
	}

	// reset window
	win := s.abuseWindow
	if win <= 0 {
		win = 10 * time.Second
	}
	if now.Sub(st.winStart) >= win {
		st.winStart = now
		st.badCount = 0
	}

	st.badCount++
	badN := s.abuseBadN
	if badN <= 0 {
		badN = 15
	}

	// cheap GC (keep map bounded)
	if len(s.abuseByIP) > 50000 {
		for k, v := range s.abuseByIP {
			if now.Sub(v.lastSeen) > 30*time.Minute {
				delete(s.abuseByIP, k)
			}
		}
	}

	if st.badCount < badN {
		s.abuseMu.Unlock()
		return
	}

	// trigger action
	ttl := s.abuseBlockTTL
	if ttl <= 0 {
		ttl = 1 * time.Hour
	}
	cd := s.abuseCooldown
	if cd <= 0 {
		cd = 30 * time.Minute
	}
	st.cooldownTill = now.Add(cd)
	// reset counter after action (so we don't immediately re-trigger after cooldown ends)
	st.winStart = now
	st.badCount = 0
	s.abuseMu.Unlock()

	// Route to detectors sink if hook is installed.
	// This lets the unified sink push to API/Firewall/Notifier.
	if challengeAbuseHook != nil {
		challengeAbuseHook(ipStr, host, uri, status, badN, win, ttl, cd)
	} else {
		// Backwards-compatible fallback: direct firewall block.
		if s.fw != nil {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				return
			}
			// Never shortens a longer block; an IPv6 client is banned as its /64.
			if elem, _, err := firewall.ExtendClientBlock(s.fw, ip, ttl); err == nil {
				edgeban.BanElem(elem, &ttl, "challenge_abuse")
			}
		}
	}

	// log to challenges log (high signal)
	logging.LogfCHALLENGES("[challenge_abuse] ip=%s host=%s bad>=%d window=%s status=%d uri=%s block_ttl=%s cooldown=%s",
		logToken(ipStr), logToken(host), badN, win.String(), status, LogURI(uri), ttl.String(), cd.String(),
	)
}

// isTrustedProxyPeer: may this direct peer set the client-IP headers? Only the
// local edge may: the challenge server listens on localhost
// (CHALLENGE_HTTP_LISTEN=127.0.0.1:9098) and the edge proxies to it, so the
// peer is loopback or, on a split setup, a private address. Cloudflare never
// connects here (it connects to the edge, which already resolved the client
// from CF-Connecting-IP via trusted_proxies.conf), so there is no Cloudflare
// list here - it was a second copy of trusted_proxies.conf that could drift.
func isTrustedProxyPeer(peer net.IP) bool {
	if peer == nil {
		return false
	}
	return peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast()
}

func clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(strings.TrimSpace(host))
	if peer == nil {
		return nil
	}

	// Trust proxy headers ONLY when the immediate peer is local/trusted
	// (the edge connects from 127.0.0.1 or private addr). A non-local peer
	// (a mis-bound CHALLENGE_HTTP_LISTEN; under the retired challenge-DNAT
	// this was the real public client) gets no header trust — spoofable.
	if isTrustedProxyPeer(peer) {
		// 1) Cloudflare real IP (if present)
		if h := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); h != "" {
			if ip := net.ParseIP(h); ip != nil {
				return ip
			}
		}
		// 2) X-Real-IP
		if h := strings.TrimSpace(r.Header.Get("X-Real-IP")); h != "" {
			if ip := net.ParseIP(h); ip != nil {
				return ip
			}
		}
		// 3) X-Forwarded-For: take first
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if len(parts) > 0 {
				first := strings.TrimSpace(parts[0])
				if ip := net.ParseIP(first); ip != nil {
					return ip
				}
			}
		}
	}

	return peer

}

func (s *ChallengeServer) shouldIgnoreIP(ip net.IP) bool {
	if ip == nil || s.ignoreFn == nil {
		return false
	}
	return s.ignoreFn(ip.String())
}

// autoSolveAndRelease:
//   - removes challenge state (nft set) + adds OK cooldown (if supported)
//   - clears bridge IP (edge mode)
//   - sets cfm_ok cookie
//   - keeps cfm_chal (another open tab may still verify with it; it expires on
//     its own)
//   - redirects to next
func (s *ChallengeServer) autoSolveAndRelease(w http.ResponseWriter, r *http.Request, ip net.IP, host, next, reason string) {
	ipStr := ""
	if ip != nil {
		ipStr = ip.String()
	}

	if s.ignoreLog {
		logging.LogfCHALLENGES("[challenge_ignore] ip=%s host=%s uri=%s reason=%s", logToken(ipStr), logToken(host), LogURI(next), logToken(reason))
	}

	// Release the solved IP (shared with the /verify handler): edge mode only
	// clears the bridge and never blocks on the firewall backend.
	s.releaseSolvedIP(ipStr)

	// Match secure flag to original scheme (the edge terminates TLS)
	secure := trustedForwardedProto(r) == "https"

	// Set signed clearance cookie (authoritative)
	ttl := s.cookieTTL()
	scope := clearanceScope(r)
	exp := time.Now().UTC().Add(ttl)
	clearanceVal := issueClearanceToken(ipStr, host, scope, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     clearanceCookieName(scope),
		Value:    clearanceVal,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	logClearanceIssueTrace(r, host, scope, exp, true)

	// Transitional legacy solved marker (non-authoritative; kept for migration).
	okVal := randomCookieValue()
	http.SetCookie(w, &http.Cookie{
		Name:     "cfm_ok",
		Value:    okVal,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	// cfm_chal is kept, as in the verify path: another tab's challenge page
	// may still be verifying with it.

	setNoStore(w.Header())
	w.Header().Set("Connection", "close")
	http.Redirect(w, r, next, http.StatusSeeOther) // 303
}

func logClearanceIssueTrace(r *http.Request, host, scope string, exp time.Time, setCookie bool) {
	reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
	if reqID == "" {
		reqID = strings.TrimSpace(r.Header.Get("X-CFM-Request-ID"))
	}
	if reqID == "" {
		reqID = "-"
	}
	logging.LogfCHALLENGES("[clearance_trace] phase=verify_success req_id=%s host=%s scope=%s exp=%s set_cookie=%t",
		logToken(reqID), logToken(normalizeClearanceHost(host)), scope, exp.Format(time.RFC3339), setCookie)
}

func basicHeaderSanity(w http.ResponseWriter, r *http.Request) bool {
	// Host sanity (prevents some oddballs; also avoids huge Host headers)
	host := r.Host
	if host == "" || len(host) > maxHostLen {
		http.Error(w, "bad host", http.StatusBadRequest)
		return false
	}
	// Optional: reject whitespace/control in Host
	for _, ch := range host {
		if ch <= 0x20 || ch == 0x7f {
			http.Error(w, "bad host", http.StatusBadRequest)
			return false
		}
	}
	// If you want: require SNI on HTTPS (most browsers do; stops random scanners)
	if r.TLS != nil && strings.TrimSpace(r.TLS.ServerName) == "" {
		http.Error(w, "missing sni", http.StatusBadRequest)
		return false
	}
	return true
}

func isWeirdUA(ua string) bool {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return true
	}
	if len(ua) > maxUALen {
		return true
	}
	if !utf8.ValidString(ua) {
		return true
	}
	// reject control chars / newlines (header smuggling-ish junk)
	for _, r := range ua {
		if r == '\r' || r == '\n' || r == 0 {
			return true
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	// very cheap heuristics: too repetitive, looks like binary, or obvious tools
	lower := strings.ToLower(ua)
	if strings.Contains(lower, "sqlmap") ||
		strings.Contains(lower, "nikto") ||
		strings.Contains(lower, "masscan") ||
		strings.Contains(lower, "nmap") {
		return true
	}
	// If it's "dense" with markup / quoting punctuation, it's usually junk.
	// `;`, `(`, `)`, `[` and `]` are not counted: a real UA is made of them,
	// and the in-app browsers carry 18-19 (Facebook's
	// `[FBAN/FBIOS;FBAV/…;…;IABMV/1]`, Instagram's
	// `Android (34/14; 450dpi; …; IABMV/1)`), which answered every Facebook /
	// Instagram ad click on a challenged vhost "bad ua" (vol2.gr, 2026-10-28).
	// The threshold stays 16, so the check only got looser.
	punct := 0
	for _, r := range ua {
		if strings.ContainsRune(`"'\<>{}|`, r) {
			punct++
		}
	}
	if punct >= 16 {
		return true
	}
	return false
}

func secretKey() []byte {
	// Preferred source: service env for stability across restarts:
	//   CFM_CHALLENGE_SECRET="random-long-string"
	if s := strings.TrimSpace(os.Getenv("CFM_CHALLENGE_SECRET")); s != "" {
		return []byte(s)
	}

	// Fallback source: [webdetector] CHALLENGE_TOKEN as resolved by the
	// detectors manager (/var/lib/cfm/secrets/challenge_token, see
	// internal/hostsecrets).
	challengeTokenMu.RLock()
	tok := challengeTokenOverride
	challengeTokenMu.RUnlock()
	if tok != "" {
		return []byte(tok)
	}

	// No configured secret: generate an ephemeral per-process key so the fallback
	// is at least unpredictable.  Challenge cookies will be invalid after a restart,
	// but there is no hardcoded literal that an attacker could exploit.
	challengeEphemeralKeyOnce.Do(func() {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			// rand.Read failure is extremely unlikely; use a fixed-length zeroed
			// slice rather than panicking — the warning below covers the risk.
			b = make([]byte, 32)
		}
		challengeEphemeralKey = b
	})
	challengeTokenWarnOnce.Do(func() {
		logging.LogfCHALLENGES("[challenge] WARNING: no CHALLENGE_TOKEN (/var/lib/cfm/secrets/challenge_token could not be resolved, see the [detectors] log) and CFM_CHALLENGE_SECRET env not set; using ephemeral per-process secret (challenge cookies invalid after restart)")
	})
	return challengeEphemeralKey
}

var clearanceTokenWarnOnce sync.Once
var clearanceLuaReturnRe = regexp.MustCompile(`(?m)^\s*return\s+("(\\.|[^"\\])*")\s*$`)

func clearanceSecretKey() []byte {
	if tok, ok := readBridgeTokenSecret(clearanceBridgeTokenPath); ok {
		return []byte(tok)
	}
	clearanceTokenWarnOnce.Do(func() {
		logging.LogfCHALLENGES("[challenge] ERROR: canonical bridge token file missing or invalid; refusing to issue/validate cfm_clearance")
	})
	return nil
}

func readBridgeTokenSecret(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	m := clearanceLuaReturnRe.FindSubmatch(b)
	if len(m) < 2 {
		return "", false
	}
	literal := string(m[1])
	tok, err := strconv.Unquote(literal)
	if err != nil || strconv.Quote(tok) != literal {
		return "", false
	}
	if len(tok) < 32 || strings.TrimSpace(tok) != tok {
		return "", false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return "", false
		}
	}
	return tok, true
}

func issueToken(ip, ua, cookieVal string) string {
	mac := hmac.New(sha256.New, secretKey())
	mac.Write([]byte(ip))
	mac.Write([]byte{0})
	mac.Write([]byte(ua))
	mac.Write([]byte{0})
	mac.Write([]byte(cookieVal))
	sum := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum)
}

type clearancePayload struct {
	V     string `json:"v"`
	Exp   int64  `json:"exp"`
	IP    string `json:"ip"`
	Host  string `json:"host"`
	Scope string `json:"scope"`
	Nonce string `json:"nonce"`
	HMAC  string `json:"hmac"`
}

func normalizeClearanceHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			h = h[1:end]
		}
	} else if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.Count(h, ":") == 1 {
		if idx := strings.LastIndex(h, ":"); idx > 0 {
			h = h[:idx]
		}
	}
	return strings.TrimSuffix(h, ".")
}

func normalizeForwardedPort(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	var b strings.Builder
	for _, ch := range v {
		if ch >= '0' && ch <= '9' {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

func trustedForwardedHost(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if h == "" {
		h = r.Host
	}
	return normalizeClearanceHost(h)
}

func trustedForwardedProto(r *http.Request) string {
	xfProto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	if xfProto == "http" || xfProto == "https" {
		return xfProto
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func clearanceScope(r *http.Request) string {
	p := normalizeForwardedPort(r.Header.Get("X-CFM-Panel-Port"))
	if p == "" {
		p = normalizeForwardedPort(r.Header.Get("X-Forwarded-Port"))
	}
	if p == "" || p == "80" || p == "443" {
		return "web"
	}
	return "panel:" + p
}

// clearanceCookieName returns the per-scope clearance cookie name:
// "cfm_clearance" for the web scope, "cfm_clearance_p<port>" for a panel
// scope. Browsers do not isolate cookies by port, so one shared name on
// Path=/ made web and panel tokens clobber each other (the panel
// loop-breaker's raison d'être — edge-unification Phase 2); a per-scope
// name gives each surface its own cookie. A scope that is not a
// well-formed "panel:<digits>" falls back to the shared web name.
func clearanceCookieName(scope string) string {
	port, ok := strings.CutPrefix(scope, "panel:")
	if !ok || port == "" {
		return "cfm_clearance"
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return "cfm_clearance"
		}
	}
	return "cfm_clearance_p" + port
}

func issueClearanceToken(ip, host, scope string, exp time.Time) string {
	p := clearancePayload{V: "1", Exp: exp.Unix(), IP: ip, Host: normalizeClearanceHost(host), Scope: scope, Nonce: randomCookieValue()}
	payload := fmt.Sprintf("%s|%d|%s|%s|%s|%s", p.V, p.Exp, p.IP, p.Host, p.Scope, p.Nonce)
	key := clearanceSecretKey()
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	p.HMAC = hex.EncodeToString(mac.Sum(nil))
	b, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(b)
}

func verifyClearanceToken(tok, ip, host, scope string, now time.Time) bool {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(tok))
	if err != nil {
		return false
	}
	var p clearancePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return false
	}
	if p.V != "1" || p.Exp <= now.Unix() || strings.TrimSpace(p.Nonce) == "" {
		return false
	}
	if p.IP != ip || normalizeClearanceHost(p.Host) != normalizeClearanceHost(host) || p.Scope != scope {
		return false
	}
	payload := fmt.Sprintf("%s|%d|%s|%s|%s|%s", p.V, p.Exp, p.IP, normalizeClearanceHost(p.Host), p.Scope, p.Nonce)
	key := clearanceSecretKey()
	if len(key) == 0 {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	want := mac.Sum(nil)
	got, err := hex.DecodeString(p.HMAC)
	if err != nil || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func verifyToken(tok, ip, ua, cookieVal string) bool {
	want := issueToken(ip, ua, cookieVal)

	a, err1 := base64.RawURLEncoding.DecodeString(tok)
	b, err2 := base64.RawURLEncoding.DecodeString(want)
	if err1 != nil || err2 != nil {
		return false
	}
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// --- PoW helpers (additive to token/cookie) ---
// Important: bind must be reproducible by JS in the browser.
// Do NOT include client IP here (browser can't know it reliably behind NAT/LB).
func powSecretKey() []byte {
	// reuse the same secret as the token mechanism
	return secretKey()
}

func powBind(ua, cookieVal string) string {
	ua = strings.TrimSpace(ua)
	return ua + "|" + cookieVal
}

func randomCookieValue() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// last resort fallback
		h := sha256.Sum256([]byte(time.Now().UTC().String()))
		b = h[:]
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func challengeHTML() string {
	// placeholders: host, the Ref footer, token, powTok, next,
	// powDifficulty, traps, the stylesheet's URL
	return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <title>Just a moment…</title>
  <style>
    :root{--bg:#0b1020;--fg:#e8eefc;--muted:#a9b4cf;--card:rgba(255,255,255,.045);--line:rgba(232,238,252,.14);--accent:#7aa2ff;--on-accent:#0b1020;--track:rgba(232,238,252,.16);--shadow:0 18px 50px rgba(0,0,0,.35);color-scheme:dark}
    @media (prefers-color-scheme: light){:root{--bg:#f5f7fb;--fg:#141a2e;--muted:#4a5571;--card:#fff;--line:#d9dfeb;--accent:#2b59d1;--on-accent:#fff;--track:#dfe5f1;--shadow:0 10px 30px rgba(20,26,46,.08);color-scheme:light}}
    *{box-sizing:border-box}
    html{-webkit-text-size-adjust:100%%}
    body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,Cantarell,"Noto Sans",sans-serif;font-size:16px;line-height:1.5;background:var(--bg);color:var(--fg);display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:32px 16px}
    .site,.card,#cfm-ref{width:100%%;max-width:520px}
    .site{display:flex;align-items:center;gap:10px;margin:0 0 14px;font-size:15px;font-weight:600;overflow-wrap:anywhere}
    .site:has(span:empty){display:none}
    .site svg{flex:none;width:20px;height:20px;color:var(--accent)}
    .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:26px 24px;box-shadow:var(--shadow)}
    .h{font-size:21px;font-weight:650;line-height:1.3;margin:0 0 10px}
    .p{margin:0 0 18px}
    .status{display:flex;align-items:center;gap:12px;margin:0 0 16px;font-weight:600}
    .spinner{flex:none;width:26px;height:26px;border-radius:50%%;border:3px solid var(--track);border-top-color:var(--accent);animation:spin .9s linear infinite}
    @keyframes spin{to{transform:rotate(360deg)}}
    @media (prefers-reduced-motion: reduce){.spinner{animation-duration:2.4s}}
    .muted{color:var(--muted);font-size:14px}
    .muted:empty{display:none}
    .btn{display:inline-block;font:inherit;font-weight:600;font-size:16px;min-height:44px;padding:10px 28px;margin:2px 0 0;border-radius:10px;border:0;background:var(--accent);color:var(--on-accent);cursor:pointer}
    .btn:hover{filter:brightness(1.08)}
    .btn:focus-visible{outline:3px solid var(--fg);outline-offset:3px}
    .btn:disabled{opacity:.65;cursor:default;filter:none}
    .btn~.muted{margin-top:16px}
    #cfm-ref{margin-top:22px;text-align:center;font-size:12.5px;color:var(--muted);overflow-wrap:anywhere}
    #cfm-ref hr{border:0;border-top:1px solid var(--line);margin:0 0 12px}
    #cfm-ref p{margin:0 0 4px}
    #cfm-ref a{color:inherit;text-decoration:underline;text-underline-offset:2px}
    #cfm-ref a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:2px}
    #cfm-ref code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
    @media (max-height:480px){body{padding:16px}.card{padding:18px 20px}.h{font-size:19px;margin-bottom:6px}.p{margin-bottom:12px}.site{margin-bottom:10px}.status{margin-bottom:10px}#cfm-ref{margin-top:14px}}
  </style>
</head>
<body>
  <div class="site"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 4.5 5.4v6.1c0 4.6 3.1 8.6 7.5 10 4.4-1.4 7.5-5.4 7.5-10V5.4L12 2.5Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="m8.6 12.2 2.4 2.4 4.6-4.8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg><span>%s</span></div>
  <div class="card">
    <h1 class="h">Running a quick security check</h1>
    <p class="p">This website is protected against malicious bots. This page is shown for a moment while your browser is checked; you will then go on to the site.</p>
    <div class="status"><div class="spinner" aria-hidden="true"></div><span>Verifying…</span></div>
    <div class="muted">This usually takes a few seconds. If it does not finish, make sure JavaScript and cookies are enabled.</div>
  </div>
  %s
  <div class="cfm-r" aria-hidden="true" style="position:absolute;left:0;top:0;width:1px;height:1px;overflow:hidden;pointer-events:none"><span class="cfm-f" style="font-size:1px;color:transparent">.</span></div>

<script>
(function(){
  var token = %s;
  var powTok = %s;
  var next = %s;
  var difficulty = %d;

  var cfmSession = {
    get: function(k){ try { return sessionStorage.getItem(k); } catch (e) { return null; } },
    set: function(k, v){ try { sessionStorage.setItem(k, v); } catch (e) {} },
    del: function(k){ try { sessionStorage.removeItem(k); } catch (e) {} }
  };

  // BEGIN cfmRetryTarget (run in node by TestChallengePage_RetryTargetLogic)
  // Where a failed verify retries. Through the challenge server, never the
  // site root with a next parameter: another tab may have solved meanwhile,
  // and a cleared browser then gets the site's homepage (which ignores next).
  // /__cfm_challenge sends a cleared client straight to next and serves a
  // fresh challenge otherwise. After 3 failed verifies IN A ROW for this same
  // next (a v2 reject resets the count: those keep their own backoff), go
  // through the EDGE to next instead, cfm_rt kept: a challenge that has since
  // lifted then lets the user through, and a waiting POST is replayed. If the
  // client is still challenged, the edge consumes the waiting POST and refuses
  // it (block_replayed): that save is lost, as it effectively was before (a
  // client failing verify for good never saved).
  function cfmRetryTarget(next, v2rej, store, now) {
    var n = 0;
    if (v2rej) {
      store.del('cfm_vf');
    } else {
      var p = (store.get('cfm_vf') || '').split('|');
      var seenNext = p.slice(2).join('|');
      if (seenNext === next && now - (parseInt(p[1] || '0', 10) || 0) < 120000) {
        n = parseInt(p[0] || '0', 10) || 0;
      }
      n++;
      store.set('cfm_vf', n + '|' + now + '|' + next);
    }
    // next is the server-normalized same-origin path (normalizeChallengeNext,
    // the ONE matcher); no second copy of that check here.
    if (n >= 3) {
      store.del('cfm_vf');
      return next;
    }
    return "/__cfm_challenge?next=" + encodeURIComponent(next);
  }
  // END cfmRetryTarget

  // WebCrypto (crypto.subtle) requires a secure context in modern browsers.
  // If we were reached over plain HTTP, auto-upgrade to HTTPS to avoid
  // infinite reload loops (PoW would fail on insecure context).
  try {
    if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
      var u = "https://" + window.location.host + window.location.pathname +
              window.location.search + window.location.hash;
      window.location.replace(u);
      return;
    }
  } catch (e) {
    var u2 = "https://" + window.location.host + window.location.pathname +
             window.location.search + window.location.hash;
    window.location.replace(u2);
    return;
  }

  function getCookie(name){
    var parts = ("; " + document.cookie).split("; " + name + "=");
    if (parts.length === 2) return decodeURIComponent(parts.pop().split(";").shift());
    return "";
  }

  // ChallengeV2 Rung 1 — PASSIVE humanity signals, reported with the verify
  // POST and scored server-side (internal/webdetector/challenge_v2.go, D5
  // guardrails). Nothing here changes the user experience: no puzzle, no
  // gesture requirement, no extra wait. Every probe is individually
  // try/catch'd and an absent value is simply omitted — the server treats
  // absence as "nothing reported", never as evidence. Do not add a probe
  // that requires user interaction; that is Rung 2's job, with an
  // accessibility fallback, if it is ever built.
  // An ABSENT property is OMITTED, never coerced to a reported zero — the
  // server may only convict on values the browser actually reported (a
  // "| 0" here would manufacture positive evidence out of absence on old
  // WebViews, the exact D5b violation the slice-3 review caught).
  var HS = { v: 1, mv: 0, ptr: 0, tch: 0, key: 0 };
  try { if (typeof navigator.webdriver === 'boolean') HS.wd = navigator.webdriver; } catch (e) {}
  try { if (typeof navigator.maxTouchPoints === 'number') HS.mtp = navigator.maxTouchPoints; } catch (e) {}
  try { if (typeof navigator.hardwareConcurrency === 'number') HS.hc = navigator.hardwareConcurrency; } catch (e) {}
  try { if (typeof navigator.deviceMemory === 'number') HS.dm = navigator.deviceMemory; } catch (e) {}
  // ow/oh (the outer window size) are read when the solve is POSTed, in hsBody.
  try { if (typeof window.devicePixelRatio === 'number') HS.dpr = window.devicePixelRatio; } catch (e) {}
  // Consistency readings (2026-11-28, challenge_v2_consistency.go): CORPUS
  // ONLY, scored by nothing. The daemon holds each against something else
  // the client says (the UA string, the Accept-Language header) or against
  // the address's country: tz = the Intl time zone, lng = the first
  // navigator.languages tag, uab = the Chromium major userAgentData reports
  // (else its Google Chrome major), sw/sh/saw/sah = the screen and
  // available screen size. Numbers are bounded here: one the daemon cannot
  // decode as an integer would lose the whole report.
  try {
    var tzn = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (typeof tzn === 'string' && tzn) HS.tz = tzn.slice(0, 64);
  } catch (e) {}
  try {
    var lngs = navigator.languages;
    var lng0 = (lngs && lngs.length) ? lngs[0] : navigator.language;
    if (typeof lng0 === 'string' && lng0) HS.lng = lng0.slice(0, 35);
  } catch (e) {}
  try {
    var uad = navigator.userAgentData;
    if (uad && uad.brands && uad.brands.length) {
      var uabC = 0, uabG = 0;
      for (var bi = 0; bi < uad.brands.length; bi++) {
        var br = uad.brands[bi] || {};
        var bv = parseInt(br.version, 10);
        if (!(bv > 0 && bv < 512)) continue;
        if (br.brand === 'Chromium') uabC = bv;
        else if (br.brand === 'Google Chrome') uabG = bv;
      }
      if (uabC || uabG) HS.uab = uabC || uabG;
    }
  } catch (e) {}
  try {
    var scrn = window.screen;
    var px = function (v) { return (typeof v === 'number' && v >= 0 && v <= 100000) ? Math.round(v) : -1; };
    if (scrn && px(scrn.width) >= 0 && px(scrn.height) >= 0) {
      HS.sw = px(scrn.width); HS.sh = px(scrn.height);
      if (px(scrn.availWidth) >= 0 && px(scrn.availHeight) >= 0) {
        HS.saw = px(scrn.availWidth); HS.sah = px(scrn.availHeight);
      }
    }
  } catch (e) {}
  // Pixel and voices (2026-11-29, challenge_v2_pixel.go): CORPUS ONLY. A 1x1
  // image (pxv = the page carries it; the daemon keys the fetch on this
  // page's cookie, UA and client and reads whether it came), and a first
  // getVoices() call so the list has loaded by the POST (vc, read in hsBody).
  try {
    if (typeof Image === 'function') {
      // Kept on window so no engine drops an unreferenced image's request.
      window.cfmPx = new Image(1, 1);
      window.cfmPx.onload = function () { HS.pxs = 1; };
      window.cfmPx.onerror = function () { HS.pxs = 2; };
      window.cfmPx.src = '/__cfm_verify?m=1';
      HS.pxv = 1;
    }
  } catch (e) {}
  // When the page last became visible (the resources' rsw: a hidden page
  // lays nothing out, so its background image and font come after).
  try {
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') window.cfmVisT = Date.now();
    });
  } catch (e) {}
  try {
    var ss = window.speechSynthesis;
    if (ss && typeof ss.getVoices === 'function') {
      if (ss.getVoices().length) HS.vl = 1;
      if (typeof ss.addEventListener === 'function') ss.addEventListener('voiceschanged', function () { HS.vl = 1; });
    }
  } catch (e) {}
  // Canvas / font readings (2026-11-29, challenge_v2_consistency.go): CORPUS
  // ONLY, scored by nothing, and never in the history payload. cvh = an
  // 8-hex FNV-1a hash of a fixed 2D render (the daemon counts the networks
  // that sent the same one); fnt = which of six OS fonts text measurement
  // finds (bit i = FN[i], the daemon's fontNames). Read against the OS the
  // UA claims. (cvw, a text width, was retired 2026-12-04.)
  try {
    var cvc = document.createElement('canvas');
    cvc.width = 240; cvc.height = 40;
    var cx = cvc.getContext && cvc.getContext('2d');
    if (cx && typeof cx.measureText === 'function') {
      var cvTxt = 'CFM verify \u03a9mega 0123 Wq';
      cx.textBaseline = 'top';
      cx.font = '16px sans-serif';
      cx.fillStyle = '#f60'; cx.fillRect(10, 5, 100, 20);
      cx.fillStyle = '#069'; cx.fillText(cvTxt, 2, 12);
      var du = cvc.toDataURL();
      if (typeof du === 'string' && du.length) {
        var hh = 0x811c9dc5;
        for (var ci = 0; ci < du.length; ci++) {
          hh ^= du.charCodeAt(ci);
          hh += (hh << 1) + (hh << 4) + (hh << 7) + (hh << 8) + (hh << 24);
        }
        HS.cvh = ('0000000' + (hh >>> 0).toString(16)).slice(-8);
      }
      var fw = function (f) { cx.font = '72px ' + f; return cx.measureText('mmmmmmmmmmlli1WQ').width; };
      var bm = fw('monospace'), bs = fw('sans-serif'), fb = 0;
      var FN = ['Segoe UI', 'Consolas', 'Menlo', 'Helvetica Neue', 'DejaVu Sans', 'Roboto'];
      for (var fi = 0; fi < FN.length; fi++) {
        if (fw("'" + FN[fi] + "',monospace") !== bm || fw("'" + FN[fi] + "',sans-serif") !== bs) fb |= (1 << fi);
      }
      HS.fnt = fb;
    }
  } catch (e) {}
  try {
    var cv = document.createElement('canvas');
    var gl = cv.getContext('webgl') || cv.getContext('experimental-webgl');
    if (gl) {
      var ex = gl.getExtension('WEBGL_debug_renderer_info');
      if (ex) HS.glr = String(gl.getParameter(ex.UNMASKED_RENDERER_WEBGL) || '').slice(0, 128);
    }
  } catch (e) {}
  // Trajectory readings (2026-09-29, E4 step 2): CORPUS ONLY, scored by
  // nothing. They describe the pointer path the ptr/mv counts summarise, so
  // the real-input rescue can later be tightened from measured distributions:
  // ut = untrusted (script-dispatched) pointer moves, excluded from
  // everything else; co = coalesced samples behind the delivered events;
  // st = straightness (net clientX/Y displacement / path length); dj =
  // inter-event timing jitter (coefficient of variation); mj = the largest
  // single-event movementX/Y sum; pd = ms from the first event to the last.
  // Each is reported only once the events that define it happened (st needs
  // a path, dj three gaps), co only where the browser has the API, and all
  // are sent RAW: the daemon rounds (sigRound), which never turns a reported
  // non-zero into 0.
  var TR = { n: 0, ut: 0, co: 0, cok: false, mj: 0, fx: 0, fy: 0, ft: 0,
             lx: 0, ly: 0, lt: 0, path: 0, dn: 0, ds: 0, ds2: 0 };
  try {
    // A script-dispatched event is never a person's: it counts as no input
    // at all (ptr/tch/key/mv and every reading are trusted events only;
    // untrusted pointer moves are tallied in ut). "=== false", so a browser
    // without isTrusted still counts its events. A CDP-dispatched event IS
    // trusted; that residual stays.
    window.addEventListener('pointermove', function (ev) {
      if (ev.isTrusted === false) { TR.ut++; return; }
      HS.ptr++;
      var dmv = Math.abs(ev.movementX || 0) + Math.abs(ev.movementY || 0);
      HS.mv += dmv;
      if (dmv > TR.mj) TR.mj = dmv;
      try {
        if (typeof ev.getCoalescedEvents === 'function') {
          var cn = ev.getCoalescedEvents().length;
          TR.cok = true;
          TR.co += cn;
        }
      } catch (e) {}
      try {
        var x = ev.clientX, y = ev.clientY, t = ev.timeStamp;
        if (TR.n === 0) {
          TR.fx = x; TR.fy = y; TR.ft = t;
        } else {
          TR.path += Math.sqrt((x - TR.lx) * (x - TR.lx) + (y - TR.ly) * (y - TR.ly));
          var dt = t - TR.lt;
          if (dt >= 0) { TR.dn++; TR.ds += dt; TR.ds2 += dt * dt; }
        }
        TR.n++; TR.lx = x; TR.ly = y; TR.lt = t;
      } catch (e) {}
    }, { passive: true });
    window.addEventListener('touchstart', function (ev) {
      if (ev.isTrusted === false) return;
      HS.tch++;
    }, { passive: true });
    window.addEventListener('keydown', function (ev) {
      if (ev.isTrusted === false) return;
      HS.key++;
    }, { passive: true });
  } catch (e) {}
  function hsBody(){
    // The window size is read only here, when the solve is POSTed, and only
    // from a page someone can see (2026-10-22, E4 read 3). A challenge that
    // loaded in a minimized window most likely read 0x0 (outer_zero), and it
    // was rejected on every auto-retry until the page gave up, so a person
    // who came back to it found a dead end. A hidden page sends no size: an
    // absent size is never a tell.
    // It posts at once, as before, so a background tab still finishes on its
    // own and no token runs out while it waits.
    try {
      if (document.visibilityState === 'hidden') {
        delete HS.ow; delete HS.oh;
      } else if (typeof window.outerWidth === 'number' && typeof window.outerHeight === 'number') {
        HS.ow = window.outerWidth; HS.oh = window.outerHeight;
      }
    } catch (e) {}
    try {
      if (TR.n > 0 || TR.ut > 0) HS.ut = TR.ut;
      if (TR.n > 0) {
        HS.mj = TR.mj;
        if (TR.cok) HS.co = TR.co;
      }
      if (TR.n > 1) {
        HS.pd = TR.lt - TR.ft;
        if (TR.path > 0) {
          var nx = TR.lx - TR.fx, ny = TR.ly - TR.fy;
          HS.st = Math.sqrt(nx * nx + ny * ny) / TR.path;
        }
      }
      if (TR.dn >= 3 && TR.ds > 0) {
        var mean = TR.ds / TR.dn;
        var vr = TR.ds2 / TR.dn - mean * mean;
        HS.dj = Math.sqrt(vr > 0 ? vr : 0) / mean;
      }
    } catch (e) {}
    try {
      if (window.speechSynthesis && typeof window.speechSynthesis.getVoices === 'function') {
        var vs = window.speechSynthesis.getVoices();
        if (vs && typeof vs.length === 'number') {
          HS.vc = Math.min(vs.length, 1000);
          if (vs.length) HS.vl = 1;
        }
      }
    } catch (e) {}
    // The pixel, still pending at this POST (neither load nor error yet):
    // pxs=3, and the daemon reads a missing fetch as unknown. No wait: one
    // here would land in solve_ms and move the score's fast tell. A later
    // load or error (a confirm re-post) overwrites it.
    try { if (window.cfmPx && !HS.pxs) HS.pxs = 3; } catch (e) {}
    // The resources (challenge_v2_resources.go): rsp, which of them this
    // page saw completed (Resource Timing: a cache or service-worker answer
    // counts), bits css 1, bg 2, font 4; rsw, which could still be on their
    // way or not yet asked for (the stylesheet not loaded yet, a hidden page
    // that does no layout, the font still loading, a failed stylesheet: see
    // cfmResWaiting), same bits. The daemon
    // reads a missing fetch in either as unknown, never 0. No wait.
    try {
      var rn = [], re = performance.getEntriesByType('resource');
      for (var ri = 0; ri < re.length; ri++) rn.push(String(re[ri].name || ''));
      HS.rsp = cfmResSeen(rn);
    } catch (e) {}
    try {
      var faces = [];
      if (document.fonts && typeof document.fonts.forEach === 'function') {
        document.fonts.forEach(function (f) { faces.push(f); });
      }
      HS.rsw = cfmResWaiting({
        css: window.cfmCss, cssT: window.cfmCssT, visT: window.cfmVisT,
        hidden: document.visibilityState === 'hidden', fontPending: cfmFontPending(faces), now: Date.now()
      });
    } catch (e) {}
    try { return JSON.stringify(HS); } catch (e) { return ""; }
  }

  function b64urlToBytes(s){
    s = (s || "").replace(/-/g,'+').replace(/_/g,'/');
    while (s.length %% 4) s += '=';
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i=0;i<bin.length;i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function hasLeadingZeroBits(bytes, bits){
    if (bits <= 0) return true;
    var full = Math.floor(bits/8);
    var rem = bits %% 8;
    for (var i=0;i<full;i++) if (bytes[i] !== 0) return false;
    if (rem === 0) return true;
    var mask = 0xFF << (8 - rem);
    return (bytes[full] & mask) === 0;
  }

  async function sha256(u8){
    var buf = await crypto.subtle.digest('SHA-256', u8);
    return new Uint8Array(buf);
  }

  async function solvePow(){
    // token layout: ts(8) diff(2) nonce(16) mac(32) => nonce starts at offset 10
    var raw = b64urlToBytes(powTok);
    if (raw.length !== 58) throw new Error("bad pow token");
    var nonce = raw.slice(10, 26);

    // bind must match server powBind(): UA + "|" + cookie
    var ua = (navigator.userAgent || "").trim();

    var c = getCookie("cfm_chal");
    var bindStr = ua + "|" + c;

    var enc = new TextEncoder();
    var bindBytes = enc.encode(bindStr);

    // prefix = nonce || 0 || bind || 0
    var prefix = new Uint8Array(nonce.length + 1 + bindBytes.length + 1);
    prefix.set(nonce, 0);
    prefix[nonce.length] = 0;
    prefix.set(bindBytes, nonce.length + 1);
    prefix[prefix.length - 1] = 0;

    var i = 0;
    while (true){
      var solStr = String(i++);
      var solBytes = enc.encode(solStr);

      var msg = new Uint8Array(prefix.length + solBytes.length);
      msg.set(prefix, 0);
      msg.set(solBytes, prefix.length);

      var dig = await sha256(msg);
      if (hasLeadingZeroBits(dig, difficulty)) return solStr;

      if ((i %% 2000) === 0) await new Promise(function(r){ setTimeout(r, 0); });
    }
  }

  // BEGIN cfmConfirmToken (run in node by TestChallengePage_ConfirmToken)
  // The under-attack confirm step (challenge_confirm.go): a verify answered
  // 403 WITH an X-CFM-Confirm token asks for one click, nothing else. Any
  // other 403 (a Rung-1 reject, an expired token) keeps its own path.
  function cfmConfirmToken(status, header) {
    return (status === 403 && typeof header === 'string' && header !== '') ? header : '';
  }
  // END cfmConfirmToken

  // Traps (challenge_v2_traps.go): log-only beacons, each at most once per
  // page. cfmTrap fires one GET with the trap's opaque code and the page's
  // signature (data-k of the hidden block); the hidden field is checked at
  // every POST.
  var cfmTrapSent = {};
  function cfmTrap(code) {
    try {
      if (cfmTrapSent[code]) return;
      var hp = document.getElementById('cfm-hp');
      var k = hp ? hp.getAttribute('data-k') : '';
      if (!k) return;
      cfmTrapSent[code] = true;
      var img = new Image(1, 1);
      // Kept on window (like cfmPx) so no engine drops the request.
      (window.cfmTps = window.cfmTps || []).push(img);
      img.src = '/__cfm_verify?r=' + code + '&s=' + encodeURIComponent(k);
    } catch (e) {}
  }
  function cfmCheckHF() {
    try { if (cfmHFFilled(document.getElementById('cfm-hf'))) cfmTrap('e'); } catch (e) {}
  }
  // BEGIN cfmTrapLogic (run in node by TestChallengePage_TrapLogic)
  function cfmHFFilled(f) {
    return !!(f && typeof f.value === 'string' && f.value !== '');
  }
  // cfmConfirmClick is the real button's and the decoy's click: an untrusted (script)
  // click does nothing, a trusted one goes on. The decoy reports itself
  // first (trap), whatever the click.
  function cfmConfirmClick(ev, trap, go) {
    if (trap) trap('d');
    if (ev && ev.isTrusted === false) return false;
    go();
    return true;
  }
  // END cfmTrapLogic

  // BEGIN cfmClkLogic (run in node by TestChallengePage_ClkLogic)
  // The confirm button's click readings (challenge_v2_click.go), LOG-ONLY:
  // ck, what the page saw between showing the button and the click (shown,
  // the first pointer over the button, the last pointer down on it, its
  // pointer type, the mouse moves on the page); ev, the click; r, the
  // button's box. ckdx / ckdy: where on the button, -100..100 from its
  // centre (a script's click lands on the exact centre); ckpt k: a click
  // with no pointer (a key press or an assistive-technology activation: no
  // position; a script's el.click() reads k too, but it is untrusted and
  // never posts: cfmConfirmClick's isTrusted gate); cksx / cksy: the click's screen
  // minus client position (the window's place and toolbar height; a
  // synthetic event often reads 0).
  function cfmClkFields(ck, ev, r, now) {
    var o = {};
    if (ck.shown) o.ckt = Math.max(0, Math.round(now - ck.shown));
    o.ckmv = Math.min(ck.mv || 0, 10000);
    if (ck.hv) o.ckhv = Math.max(0, Math.round(now - ck.hv));
    var key = ev && ev.detail === 0;
    if (key) {
      o.ckpt = 'k';
      return o;
    }
    o.ckpt = ({mouse: 'm', touch: 't', pen: 'p'})[ck.pt] || 'u';
    if (ck.dn) o.ckdn = Math.max(0, Math.round(now - ck.dn));
    if (ev && r && r.width > 0 && r.height > 0 && typeof ev.clientX === 'number') {
      var cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      o.ckdx = Math.max(-100, Math.min(100, Math.round((ev.clientX - cx) / (r.width / 2) * 100)));
      o.ckdy = Math.max(-100, Math.min(100, Math.round((ev.clientY - cy) / (r.height / 2) * 100)));
    }
    if (ev && typeof ev.screenX === 'number' && typeof ev.clientX === 'number') {
      o.cksx = Math.round(ev.screenX - ev.clientX);
      o.cksy = Math.round(ev.screenY - ev.clientY);
    }
    return o;
  }
  // cfmClkSet replaces the body's click readings with this click's: none of
  // an earlier click (a second confirm ask, an untrusted click) survives.
  function cfmClkSet(hs, f) {
    for (var k0 in hs) if (k0.slice(0, 2) === 'ck') delete hs[k0];
    for (var k1 in f) hs[k1] = f[k1];
  }
  // END cfmClkLogic

  // BEGIN cfmResLogic (run in node by TestChallengePage_ResLogic)
  // The resources' page view (challenge_v2_resources.go), bits css 1, bg 2,
  // font 4. cfmResSeen: the requests the page saw complete (Resource Timing
  // names). cfmResWaiting: the ones that could still be on their way or not
  // yet asked for: all three while the stylesheet has not loaded (st.css
  // unset), the image and the font when it failed (st.css 2), the image and the font on a hidden page (no layout) and within
  // ~2 s of the stylesheet loading or the page becoming visible (both are
  // asked for at the next rendering), the font while its face is pending.
  function cfmResSeen(names) {
    var rs = 0;
    for (var i = 0; i < names.length; i++) {
      var n = names[i];
      if (n.indexOf('/__cfm_verify?c=1') >= 0) rs |= 1;
      if (n.indexOf('/__cfm_verify?b=1') >= 0) rs |= 2;
      if (n.indexOf('/__cfm_verify?f=1') >= 0) rs |= 4;
    }
    return rs;
  }
  function cfmResWaiting(st) {
    var rw = 0;
    if (!st.css) rw |= 7;
    // The stylesheet failed (blocked): the image and the font were never
    // asked for, which says nothing more about them.
    if (st.css === 2) rw |= 6;
    if (st.hidden) rw |= 6;
    var rt = Math.max(st.cssT || 0, st.visT || 0);
    if (rt && st.now - rt < 2000) rw |= 6;
    if (st.fontPending) rw |= 4;
    return rw;
  }
  function cfmFontPending(faces) {
    for (var i = 0; i < faces.length; i++) {
      var f = faces[i];
      if (String(f.family).replace(/["']/g, '') === 'cfmr' && (f.status === 'unloaded' || f.status === 'loading')) return true;
    }
    return false;
  }
  // END cfmResLogic

  function postVerify(sol, ctok, clicked) {
    cfmCheckHF();
    var hdr = { "X-CFM-Token": token, "X-CFM-Pow": powTok, "X-CFM-Sol": sol };
    // The footer's Ref (challenge_ref.go): labels this verify's lines.
    try { var rf = document.getElementById('cfm-ref'); if (rf && rf.getAttribute('data-ref')) hdr["X-CFM-Ref"] = rf.getAttribute('data-ref'); } catch (e) {}
    if (ctok) hdr["X-CFM-Confirm"] = ctok;
    if (clicked) hdr["X-CFM-Click"] = "1";
    return fetch("/__cfm_verify?next="+encodeURIComponent(next), {
      method: "POST",
      headers: hdr,
      body: hsBody(),
      credentials: "include"
    });
  }

  // showConfirm replaces the spinner with one native button. It waits for a
  // page someone can see (a background tab shows it when it comes back), and
  // only a trusted click or key press (ev.isTrusted) re-posts the solve with
  // the token and X-CFM-Click; the server asks again without trusted
  // input. The page's input listeners keep running, so the re-post carries
  // the approach to the button. No timer, no puzzle.
  function showConfirm(sol, ctok) {
    var shown = false;
    // The token lives 5 minutes from this answer (confirmTokenTTL); a tab
    // that comes back later, or a click after it, would post a dead token
    // and a dead PoW: solve again instead (one click then, not two).
    var asked = Date.now();
    var stale = function () { return Date.now() - asked > 270000; };
    var show = function () {
      if (shown) return;
      try { if (document.visibilityState === 'hidden') return; } catch (e) {}
      if (stale()) { shown = true; location.reload(); return; }
      shown = true;
      try { document.removeEventListener('visibilitychange', show); } catch (e) {}
      try {
        var card = document.querySelector('.card');
        while (card.firstChild) card.removeChild(card.firstChild);
        var h = document.createElement('div');
        h.className = 'h';
        h.textContent = 'One more step';
        var p = document.createElement('div');
        p.className = 'p';
        p.textContent = 'Press Continue to go on to the site.';
        // The decoy (a trap, challenge_v2_traps.go): after the real button,
        // hidden from sight (also with the page's styles off), screen
        // readers and the Tab order. Its click is reported, then does what
        // the real button's does, so it changes nothing.
        // An <input type=submit> (no form: it submits nothing) with its own
        // label and no class, so a strict locator for the real one (button,
        // .btn, [type=button], :button, the text Continue) still matches
        // exactly one element.
        var d = document.createElement('input');
        d.type = 'submit';
        d.value = 'Next';
        d.hidden = true;
        d.style.display = 'none';
        d.setAttribute('aria-hidden', 'true');
        d.tabIndex = -1;
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'btn';
        b.textContent = 'Continue';
        // The click readings (cfmClkLogic): from now to the click.
        var ck = {shown: Date.now(), mv: 0};
        var ckMove = function () { ck.mv++; };
        try {
          document.addEventListener('mousemove', ckMove, {passive: true});
          b.addEventListener('pointerover', function () { if (!ck.hv) ck.hv = Date.now(); });
          b.addEventListener('pointerdown', function (ev) { ck.dn = Date.now(); ck.pt = ev.pointerType; });
        } catch (e) {}
        var go = function () {
          if (stale()) { location.reload(); return; }
          b.disabled = true;
          b.textContent = 'Checking…';
          send(sol, ctok, true);
        };
        // The decoy's click reports no click readings (and drops any).
        d.addEventListener('click', function (ev) { try { cfmClkSet(HS, {}); } catch (e) {} cfmConfirmClick(ev, cfmTrap, go); });
        b.addEventListener('click', function (ev) {
          try {
            cfmClkSet(HS, cfmClkFields(ck, ev, b.getBoundingClientRect(), Date.now()));
            if (ev.isTrusted !== false) document.removeEventListener('mousemove', ckMove, {passive: true});
          } catch (e) {}
          cfmConfirmClick(ev, null, go);
        });
        // The give-up message of a later reject writes here (.muted).
        var m = document.createElement('div');
        m.className = 'muted';
        card.appendChild(h);
        card.appendChild(p);
        card.appendChild(b);
        card.appendChild(d);
        card.appendChild(m);
        try { b.focus(); } catch (e) {}
      } catch (e) {
        setTimeout(function(){ location.reload(); }, 1200);
      }
    };
    show();
    if (!shown) {
      try { document.addEventListener('visibilitychange', show); } catch (e) {}
    }
  }

  function send(sol, ctok, clicked) {
    postVerify(sol, ctok, clicked).then(function(res){
      if (res.redirected) {
        cfmSession.del('cfm_v2r');
        cfmSession.del('cfm_vf');
        window.location = res.url; return;
      }
      var confirmTok = '';
      try { confirmTok = cfmConfirmToken(res.status, res.headers.get('X-CFM-Confirm')); } catch (e) {}
      if (confirmTok) { showConfirm(sol, confirmTok); return; }
      // Rung-1 v2_reject ONLY (marked by the X-CFM-V2 header — any other
      // 403 cause, e.g. blocked cookies or an expired PoW token, keeps the
      // page's original flat retry and its "enable JavaScript & cookies"
      // hint). Rejects are retry-able by design (D5c) but with capped
      // exponential backoff and a give-up, so a misclassified real client
      // neither loops hot into the verify rate limiter nor burns CPU
      // forever. The counter EXPIRES after 2 minutes of quiet, so a manual
      // reload later genuinely starts fresh (sessionStorage outlives the
      // reload itself).
      var v2rej = false;
      try { v2rej = (res.status === 403 && res.headers.get('X-CFM-V2') === 'reject'); } catch (e) {}
      var v2n = 0;
      if (v2rej) {
        var v2s = (cfmSession.get('cfm_v2r') || '').split('|');
        var v2ts = parseInt(v2s[1] || '0', 10) || 0;
        if (Date.now() - v2ts < 120000) v2n = parseInt(v2s[0] || '0', 10) || 0;
        v2n++;
        cfmSession.set('cfm_v2r', v2n + '|' + Date.now());
        if (v2n >= 6) {
          try {
            var m = document.querySelector('.muted');
            // The verifying state's spinner stops turning (no-op after the confirm step).
            var st = document.querySelector('.status');
            if (st) st.style.display = 'none';
            if (m) m.textContent = "Verification could not complete. Please wait a minute and reload; if this keeps happening, contact the site owner and quote the Ref shown below.";
          } catch (e) {}
          return;
        }
      }
      var v2wait = v2rej ? Math.min(1200 * Math.pow(2, v2n), 30000) : 1200;
      var target = cfmRetryTarget(next, v2rej, cfmSession, Date.now());
      setTimeout(function(){ window.location = target; }, v2wait);
    }).catch(function(){
      setTimeout(function(){ location.reload(); }, 1200);
    });
  }

  (async function(){
    try {
      var sol = await solvePow();
      send(sol, '', false);
    } catch(e) {
      setTimeout(function(){ location.reload(); }, 1200);
    }
  })();
})();
</script>
  %s
  <link rel="stylesheet" href="%s" onload="window.cfmCss=1;window.cfmCssT=Date.now()" onerror="window.cfmCss=2" />
</body>
</html>`
}

func localPort(r *http.Request) int {
	if r == nil || r.Context() == nil {
		return 0
	}
	if v := r.Context().Value(http.LocalAddrContextKey); v != nil {
		if addr, ok := v.(net.Addr); ok {
			if ta, ok := addr.(*net.TCPAddr); ok {
				return ta.Port
			}
		}
	}
	return 0
}

// tlsRawWithoutJA4 returns the X-CFM-TLS tuple without its JA4 fields (8, 9):
// the part every connection of one fingerprint id shares.
func tlsRawWithoutJA4(raw string) string {
	parts := strings.SplitN(raw, "|", 8)
	if len(parts) < 8 {
		return raw
	}
	return strings.Join(parts[:7], "|")
}
