package webdetector

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/enrich"
	"cfm/internal/logging"
)

// CHALLENGE_UNIQUA in log mode (operator decision 2026-12-08, after the
// fleet replay of 12-01 -> 12-07): a client (firewall.CountKey: an IPv6 /64
// is one) with CHALLENGE_UNIQUA_MIN+ distinct UAs over the WINDOW, summed
// across hosts, writes ONE line per client per CHALLENGE_UNIQUA_TTL in
// cfm.challenges.log, and nothing else: no RecordIPChallenge, no store
// entry, no history row, no edge push, no alert, no ban. At the bar of 12
// the replay counted ~540 farms and scanners a day against ~7 people-like
// clients (carrier NAT during a campaign, office NATs); the read of these
// lines decides the guards (a crawler ASN exemption, a CGNAT guard) and
// whether enforce is ever set.
//
//	[challenge] would_challenge rule=CHALLENGE_UNIQUA ip=<ip> client=<key>
//	  host=<busiest host|-> chal_host=<last-context host|-> uniq=<n>[+] bar=<MIN> hosts=<n> resolved=<n>
//	  mobile_only=<0|1|-> impossible_ua=<n> asn=<AS<n>|-> ignored=<0|1>
//	  allowed=<0|1> excluded=<0|1> host_bypass=<0|1> ttl=<TTL>
//
// host: the host the client sent the most requests to in the window ("-"
// only for a Host that could forge fields); chal_host: the host of the
// client's last context (chalLast, written by the 4xx / 5xx / POST / no-UA
// paths; "-" when none), the one the enforce path's gates read; excluded
// and host_bypass read chal_host when set, else host, as enforce would; uniq: the client's distinct
// UAs, "+" when the count reached the CAP; hosts: the hosts it sent them to; resolved: of its UAs, those whose
// string the window still holds (mobile_only and impossible_ua read those):
// mobile_only=1 when every one is a mobile browser (a carrier NAT's shape),
// impossible_ua how many cannot exist (uaImpossibleLower). asn is a read of
// the memoised geo (never a decision). ignored / allowed / excluded /
// host_bypass say what the enforce path's gates would have done (IGNORE_IPS,
// an nft allow source unless the client reached a vhost in lockdown,
// challengeSkip; the exclude rules; CHALLENGE_HOST_BYPASS): the read sizes
// the guards from them.
const (
	uniqUAWouldMax = 20000 // clients remembered for the per-TTL dedupe
	// uniqUALogEvery: in log mode the section runs at most this often
	// (operator, 2026-12-08: it never ran before, so every millisecond is
	// new). The WINDOW is 2 minutes, so a client over the bar for this long
	// is always seen; one whose churn sits inside a single gap between runs
	// and leaves the window before the next can be missed (a log-only
	// limit). Enforce runs every tick.
	uniqUALogEvery = 30 * time.Second
)

// uniqUALogDue reports (and records) whether the log-mode section runs at
// now: its first run, or uniqUALogEvery since the last.
func (e *Engine) uniqUALogDue(now time.Time) bool {
	e.emitMu.Lock()
	defer e.emitMu.Unlock()
	if !e.uniqUALastRun.IsZero() && now.Sub(e.uniqUALastRun) < uniqUALogEvery && !now.Before(e.uniqUALastRun) {
		return false
	}
	e.uniqUALastRun = now
	return true
}

// uniqUAWouldLog writes a line (a variable so tests can read it).
var uniqUAWouldLog = func(line string) { logging.LogfCHALLENGES("%s", line) }

// uniqUAEnforce: CHALLENGE_UNIQUA_MODE = enforce (anything else is log).
func (e *Engine) uniqUAEnforce() bool {
	return strings.EqualFold(strings.TrimSpace(e.cfg.ChallengeIPUniqUAMode), "enforce")
}

// uniqUAPending is a client whose would_challenge line is due this tick.
type uniqUAPending struct {
	ip, client string
	uniq       map[uint64]struct{}
	hosts      map[string]int
	ctx        chalCtx
}

// uniqUAWouldQueue reports (and records) whether ip's client (client its
// group key, "" for a lone address) is due a line: once per client per TTL,
// and only with CHALLENGE_LOG (off: nothing written, nothing remembered).
func (e *Engine) uniqUAWouldQueue(ip, client string, now time.Time) bool {
	if !e.cfg.ChallengeLog {
		return false
	}
	if client == "" {
		client = ip
	}
	return e.uniqUAWouldDue(client, e.uniqUATTL(), now)
}

func (e *Engine) uniqUATTL() time.Duration {
	if e.cfg.ChallengeIPUniqUATTL > 0 {
		return e.cfg.ChallengeIPUniqUATTL
	}
	return 20 * time.Minute
}

// uniqUAWouldFlush writes the tick's due lines, resolving their UAs through
// one hash -> UA index built from the union of their hosts' windows only.
func (e *Engine) uniqUAWouldFlush(pending []uniqUAPending) {
	if len(pending) == 0 {
		return
	}
	hosts := map[string]struct{}{}
	for _, p := range pending {
		for h := range p.hosts {
			hosts[h] = struct{}{}
		}
	}
	idx := e.uaIndexFor(hosts)
	for _, p := range pending {
		e.uniqUAWouldChallenge(p.ip, p.client, p.uniq, p.hosts, p.ctx, idx)
	}
}

// uniqUAWouldChallenge writes one would_challenge line (uniqUAWouldQueue
// said it is due). hosts holds the client's requests per host: host= is
// the busiest. idx is the tick's hash -> UA index (uniqUAWouldFlush).
func (e *Engine) uniqUAWouldChallenge(ip, client string, uniq map[uint64]struct{}, hosts map[string]int, ctx chalCtx, idx map[uint64]string) {
	if client == "" {
		client = ip
	}
	ttl := e.uniqUATTL()
	uas := uniqUAResolve(uniq, idx)
	mobile, impossible := "-", 0
	if len(uas) > 0 {
		mobile = "1"
		for _, ua := range uas {
			if !uaMobileBrowserLower(ua) {
				mobile = "0"
			}
			if uaImpossibleLower(ua) {
				impossible++
			}
		}
	}
	n := strconv.Itoa(len(uniq))
	if e.cfg.ChallengeIPUniqUACap > 0 && len(uniq) >= e.cfg.ChallengeIPUniqUACap {
		n += "+"
	}
	// host= is the busiest host; the gates read the host enforce would
	// (the client's last context when one was written, else the busiest):
	// a client cannot steer them by sending more requests elsewhere.
	host := busiestHost(hosts)
	gateHost := ctx.Host
	if gateHost == "" {
		gateHost = host
	}
	// The exclude rules through the one matcher, fed only what the enricher
	// already holds (its cache, else the mmdb's ASN), never a fresh reverse
	// DNS: the full Lookup resolves a cold PTR synchronously (up to 1 s), and
	// this runs on the tick with no budget. A PTR-keyed rule can read 0 here
	// for an address whose PTR is not cached yet: a reading, never a gate.
	// The UA is the last challenge context's (often empty for a pure
	// 200-GET churner), as on the enforce path.
	var lookup func(string) enrich.Result
	if e.enr != nil {
		lookup = e.enr.LookupCachedOrGeo
	}
	asn, excl := "-", e.isExcludedWith(ip, gateHost, ctx.UA, "CHALLENGE_UNIQUA", lookup)
	// The allow-list gate challengeSkip applies on the enforce path (the
	// caller holds no e.mu: clientOnLockedVhost takes it).
	allowed := (nftAllowSource(ip) != "" || noBanSource(ip) != "") && !e.clientOnLockedVhost(ip, gateHost)
	if e.enr != nil {
		if r := e.enr.LookupCachedOrGeo(ip); r.ASN != 0 { // mmdb only, no DNS
			asn = "AS" + strconv.FormatUint(uint64(r.ASN), 10)
		}
	}
	field := func(h string) string {
		if h == "" || !armHostOK(h) {
			return "-"
		}
		return h
	}
	uniqUAWouldLog("[challenge] would_challenge rule=CHALLENGE_UNIQUA ip=" + ip + " client=" + client +
		" host=" + field(host) + " chal_host=" + field(ctx.Host) + " uniq=" + n + " bar=" + strconv.Itoa(e.cfg.ChallengeIPUniqUAMin) +
		" hosts=" + strconv.Itoa(len(hosts)) + " resolved=" + strconv.Itoa(len(uas)) +
		" mobile_only=" + mobile + " impossible_ua=" + strconv.Itoa(impossible) + " asn=" + asn +
		" ignored=" + b2s(e.isBypassed(ip)) + " allowed=" + b2s(allowed) + " excluded=" + b2s(excl) +
		" host_bypass=" + b2s(e.hostBypassed(gateHost)) + " ttl=" + ttl.String())
}

func b2s(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// uniqUAWouldDue reports (and records) whether client's line is due: none
// within ttl. Bounded at uniqUAWouldMax clients (expired ones go first; with
// none expired a new client waits for room).
func (e *Engine) uniqUAWouldDue(client string, ttl time.Duration, now time.Time) bool {
	e.emitMu.Lock()
	defer e.emitMu.Unlock()
	if last, ok := e.uniqUAWould[client]; ok && now.Sub(last) < ttl {
		return false
	}
	if e.uniqUAWould == nil {
		e.uniqUAWould = make(map[string]time.Time)
	}
	if _, ok := e.uniqUAWould[client]; !ok && len(e.uniqUAWould) >= uniqUAWouldMax {
		for k, t := range e.uniqUAWould {
			if now.Sub(t) >= ttl {
				delete(e.uniqUAWould, k)
			}
		}
		if len(e.uniqUAWould) >= uniqUAWouldMax {
			return false
		}
	}
	e.uniqUAWould[client] = now
	return true
}

// busiestHost is the host with the most requests ("" with none; a tie goes
// to the lower name).
func busiestHost(hosts map[string]int) string {
	best, bestN := "", -1
	for h, n := range hosts {
		if n > bestN || (n == bestN && h < best) {
			best, bestN = h, n
		}
	}
	return best
}

// uaIndexFor builds the hash -> UA index of the given hosts' windows (their
// per-bucket UA counts), under the engine's read lock.
func (e *Engine) uaIndexFor(hosts map[string]struct{}) map[uint64]string {
	idx := map[uint64]string{}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for host := range hosts {
		hs := e.hosts[host]
		if hs == nil {
			continue
		}
		for i := range hs.buckets {
			for ua := range hs.buckets[i].uas {
				idx[hash64(ua)] = ua
			}
		}
	}
	return idx
}

// uniqUAResolve returns the UA strings of the hashes in uniq that the
// index holds, sorted.
func uniqUAResolve(uniq map[uint64]struct{}, idx map[uint64]string) []string {
	out := make([]string, 0, len(uniq))
	for h := range uniq {
		if ua, ok := idx[h]; ok {
			out = append(out, ua)
		}
	}
	sort.Strings(out)
	return out
}

var reIOSLower = regexp.MustCompile(`\b(?:iphone|ipad|ipod)\b`)

// uaMobileBrowserLower: a lowercased UA of a mobile browser (a mozilla/
// string naming a phone or tablet platform, not a bot UA).
func uaMobileBrowserLower(ua string) bool {
	if !strings.HasPrefix(ua, "mozilla/") || isBotUA(ua) {
		return false
	}
	return strings.Contains(ua, "android") || reIOSLower.MatchString(ua) || strings.Contains(ua, " mobile")
}

var reWinSafariOnly = regexp.MustCompile(`\bversion/(\d+)[\d.]*\s+safari/`)

// uaImpossibleLower reports a lowercased UA no shipping browser sends: an
// OS / browser pair that cannot exist. Conservative, from the 2026-12-08
// replay (AS200373's farm drew one random, often impossible UA per request).
// internal/uaplausible holds the full rule set but reads the raw-case UA,
// which the windows do not keep (rec.UA is lowercased at parse); these are
// the platform-pair rules restated on lowercase:
//   - iOS with a desktop product token: chrome/ (Chrome on iOS is crios/),
//     firefox/ (fxios/), edg/ (edgios/), or Blink's applewebkit/537.36;
//   - Android with Edge's desktop edg/ (Edge on Android is edga/);
//   - two platforms in the leading parenthetical (windows nt with android,
//     iOS or macintosh; android with iOS);
//   - Windows with a Safari-only Version/ token of 6 or later and no
//     chrome/ (Safari for Windows ended at 5.1.7).
func uaImpossibleLower(ua string) bool {
	ios := reIOSLower.MatchString(ua)
	if ios {
		if (strings.Contains(ua, "chrome/") && !strings.Contains(ua, "crios/")) ||
			(strings.Contains(ua, "firefox/") && !strings.Contains(ua, "fxios/")) ||
			strings.Contains(ua, "edg/") || strings.Contains(ua, "applewebkit/537.36") {
			return true
		}
	}
	if strings.Contains(ua, "android") && strings.Contains(ua, "edg/") {
		return true
	}
	plat := ua
	if i := strings.IndexByte(ua, '('); i >= 0 {
		if j := strings.IndexByte(ua[i:], ')'); j > 0 {
			plat = ua[i : i+j]
		}
	}
	win := strings.Contains(plat, "windows nt")
	android := strings.Contains(plat, "android")
	iosPlat := reIOSLower.MatchString(plat)
	if (win && (android || iosPlat || strings.Contains(plat, "macintosh"))) || (android && iosPlat) {
		return true
	}
	if win && !strings.Contains(ua, "chrome/") {
		if m := reWinSafariOnly.FindStringSubmatch(ua); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil && v >= 6 {
				return true
			}
		}
	}
	return false
}

// uaDistinctUpTo counts one address's distinct UA hashes exactly up to a
// bar: the first inline, the next ones in a slice linear-checked and capped
// at the bar, so the common one-UA address costs no allocation.
type uaDistinctUpTo struct {
	h0   uint64
	more []uint64
	n    int
}

// add counts h if it is new and the count is under bar.
func (d *uaDistinctUpTo) add(h uint64, bar int) {
	if d.n >= bar {
		return
	}
	if d.n == 0 {
		d.h0, d.n = h, 1
		return
	}
	if h == d.h0 {
		return
	}
	for _, x := range d.more {
		if x == h {
			return
		}
	}
	d.more = append(d.more, h)
	d.n++
}
