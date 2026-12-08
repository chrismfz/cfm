package webdetector

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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
//	  host=<busiest host|-> uniq=<n>[+] bar=<MIN> hosts=<n> resolved=<n>
//	  mobile_only=<0|1|-> impossible_ua=<n> asn=<AS<n>|-> ignored=<0|1>
//	  excluded=<0|1> host_bypass=<0|1> ttl=<TTL>
//
// host: the host the client sent the most requests to in the window ("-"
// only for a Host that could forge fields); uniq: the client's distinct
// UAs, "+" when the count reached the CAP; hosts: the hosts it sent them to; resolved: of its UAs, those whose
// string the window still holds (mobile_only and impossible_ua read those):
// mobile_only=1 when every one is a mobile browser (a carrier NAT's shape),
// impossible_ua how many cannot exist (uaImpossibleLower). asn is a read of
// the memoised geo (never a decision). ignored / excluded / host_bypass say
// what the enforce path's gates would have done (IGNORE_IPS, the exclude
// rules, CHALLENGE_HOST_BYPASS): the read sizes the guards from them.
const (
	uniqUAWouldMax = 20000 // clients remembered for the per-TTL dedupe
)

// uniqUAWouldLog writes a line (a variable so tests can read it).
var uniqUAWouldLog = func(line string) { logging.LogfCHALLENGES("%s", line) }

// uniqUAEnforce: CHALLENGE_UNIQUA_MODE = enforce (anything else is log).
func (e *Engine) uniqUAEnforce() bool {
	return strings.EqualFold(strings.TrimSpace(e.cfg.ChallengeIPUniqUAMode), "enforce")
}

// uniqUAWouldChallenge writes the would_challenge line for ip (client its
// group key, "" for a lone address) once per client per TTL. Gated on
// CHALLENGE_LOG: with it off nothing is written and nothing remembered.
//
// hosts holds the client's requests per host; host= is the busiest of them
// (excluded / host_bypass are read on it). uaIndex is the tick's lazy
// hash -> UA index (uaIndexOnce).
func (e *Engine) uniqUAWouldChallenge(ip, client string, uniq map[uint64]struct{}, hosts map[string]int, ctx chalCtx, uaIndex func() map[uint64]string, now time.Time) {
	if !e.cfg.ChallengeLog {
		return
	}
	if client == "" {
		client = ip
	}
	ttl := e.cfg.ChallengeIPUniqUATTL
	if ttl <= 0 {
		ttl = 20 * time.Minute
	}
	if !e.uniqUAWouldDue(client, ttl, now) {
		return
	}
	uas := uniqUAResolve(uniq, uaIndex())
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
	host := busiestHost(hosts)
	asn, excl := "-", e.uniqUAExcludedNoDNS(ip, host, ctx.UA)
	if e.enr != nil {
		if r := e.enr.LookupCachedOrGeo(ip); r.ASN != 0 { // mmdb only, no DNS
			asn = "AS" + strconv.FormatUint(uint64(r.ASN), 10)
		}
	}
	hostField := host
	if hostField == "" || !armHostOK(hostField) {
		hostField = "-"
	}
	uniqUAWouldLog("[challenge] would_challenge rule=CHALLENGE_UNIQUA ip=" + ip + " client=" + client +
		" host=" + hostField + " uniq=" + n + " bar=" + strconv.Itoa(e.cfg.ChallengeIPUniqUAMin) +
		" hosts=" + strconv.Itoa(len(hosts)) + " resolved=" + strconv.Itoa(len(uas)) +
		" mobile_only=" + mobile + " impossible_ua=" + strconv.Itoa(impossible) + " asn=" + asn +
		" ignored=" + b2s(e.isBypassed(ip)) + " excluded=" + b2s(excl) +
		" host_bypass=" + b2s(e.hostBypassed(host)) + " ttl=" + ttl.String())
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

// uaIndexOnce returns a func that builds, on its first call only, the hash ->
// UA index of every host's window (the per-bucket UA counts), under the
// engine's read lock: one pass a tick, taken only when a line is due.
func (e *Engine) uaIndexOnce() func() map[uint64]string {
	var idx map[uint64]string
	return func() map[uint64]string {
		if idx != nil {
			return idx
		}
		idx = map[uint64]string{}
		e.mu.RLock()
		for _, hs := range e.hosts {
			if hs == nil {
				continue
			}
			for i := range hs.buckets {
				for ua := range hs.buckets[i].uas {
					idx[hash64(ua)] = ua
				}
			}
		}
		e.mu.RUnlock()
		return idx
	}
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

// uniqUAExcludedNoDNS is isExcluded for the would_challenge line: the same
// exclude rules, fed only what the enricher already holds (its cache, else the
// mmdb's ASN), never a fresh reverse DNS. isExcluded's full Lookup resolves a
// cold PTR synchronously (up to 1 s each), and the log path runs on the tick
// with no budget: a burst of new rotating-proxy addresses would stall it. A
// PTR-keyed rule can read 0 here for an address whose PTR is not cached yet;
// the field is a reading for the later guard decision, never a gate.
func (e *Engine) uniqUAExcludedNoDNS(ip, host, ua string) bool {
	if e.challengeExcludes != nil && e.challengeExcludes.MatchChallenge(host) {
		return true
	}
	if e.chalExcludeFunc == nil {
		return false
	}
	asn, ptr := "", ""
	if e.enr != nil {
		r := e.enr.LookupCachedOrGeo(ip)
		if r.ASN > 0 {
			asn = fmt.Sprintf("AS%d", r.ASN)
		}
		ptr = r.PTR
	}
	_, matched := e.chalExcludeFunc(ip, host, ua, asn, ptr, "CHALLENGE_UNIQUA")
	return matched
}
