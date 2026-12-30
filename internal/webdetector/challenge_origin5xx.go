package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
)

// A 5xx is the origin's answer, or the edge's when it could not reach the
// origin (the access log carries no upstream status, so the two cannot be told
// apart). Neither says anything about the client while the vhost answers 5xx to
// everyone. On 2026-12-08, after a power cut, mars's Apache stayed down for ~10
// minutes; every request to controller.myip.gr got the edge's 502, and
// CHALLENGE_ERR_RATIO challenged the fleet's own nodes polling its API
// (orion, and two more), which cannot solve a challenge. The same morning the
// rule challenged scanners on virgo's vhosts only because the origin was down
// (their probes 404 when it is up), and on other days CHALLENGE_RPS_5XX
// challenged visitors loading a site's images while its account sat at its
// LVE limit (508) or its PHP answered 503/500.
//
// So a client's 5xx on a vhost leave the per-IP 5xx counts
// (CHALLENGE_RPS_5XX, the 5xx half of CHALLENGE_ERR_RATIO) when the vhost's
// OTHER clients show its origin failing AT THAT TIME: each bucket's 5xx are
// judged against the others' requests within originSpan of it (and against
// the whole window). At least originFailingOthers other clients
// (firewall.CountKey: an IPv6 client rotating in its /64 is one) drew a 5xx,
// and their 5xx are at least originFailingSharePct of their responses. Per
// bucket, so an outage that began seconds ago on a busy vhost already shows,
// and a 5xx drawn during a short outage stays uncounted after the origin
// recovers (a window-wide or "last 30 s" verdict brought it back as soon as
// the recent span looked healthy). The requests stay in the client's total,
// and its 4xx still count.
//
// The client is judged without its own requests on purpose: a client that
// alone drives a vhost into 5xx (a flood that hits the account's LVE limit, a
// probe that crashes a script) would otherwise make the vhost read as failing
// and exempt itself. For the same reason the other HEAVY clients
// (originHeavyFloor requests or more, and originHeavyFactor times the vhost's
// lower-quartile client) are left out of the picture too: three cooperating
// flooders would otherwise exempt each other, and are judged like a single
// one, against the light clients alone. A heavy client is itself exempted
// like any other when the light clients show the origin failing: a visitor
// who draws the 108 5xx CHALLENGE_RPS_5XX_MIN = 0.9 needs in a window is
// heavy next to a site's one-hit bots, and is exactly whom the exemption is
// for. What remains: flooders that overload an account until its light
// clients draw 5xx too look like an outage by status codes alone
// (CHALLENGE_RPS_TOTAL still applies). A sporadic 500 on a busy vhost is far
// under a fifth. An API vhost with a single consumer has no others: its
// consumer is still counted (allow-list it, challengeSkip).
//
// The vhost's picture is built from the per-address counters the client
// counts use (ips, ips5xx, minus ipsChalExempt): the bucket totals include the
// WooCommerce admin API requests those leave out, whose 5xx would otherwise
// count as other clients'.
const (
	originFailingSharePct = 20
	originFailingOthers   = 2
	originSpan            = 30 * time.Second
	originHeavyFactor     = 20
	originHeavyFloor      = 60
)

// origin5xxSpan is a vhost's picture over a span of buckets: the responses,
// the 5xx, and per client (CountKey) its 5xx and its responses. With a heavy
// set (setHeavy) it also keeps the heavy clients' sums, so failingFor costs
// O(1) whatever the vhost's number of clients.
type origin5xxSpan struct {
	total, c5xx int
	client5xx   map[string]int
	clientTotal map[string]int

	heavy                     map[string]bool
	hTotal, h5xx, h5xxClients int
}

// bucketSpan is one bucket's picture, from the per-address counters the
// client counts use (ips minus ipsChalExempt, ips5xx).
func bucketSpan(b *bucketSW, keyOf map[string]string) origin5xxSpan {
	s := origin5xxSpan{clientTotal: map[string]int{}, client5xx: map[string]int{}}
	for ip, n := range b.ips {
		n -= b.ipsChalExempt[ip]
		if n <= 0 {
			continue
		}
		s.total += n
		s.clientTotal[keyOf[ip]] += n
	}
	for ip, n := range b.ips5xx {
		s.c5xx += n
		s.client5xx[keyOf[ip]] += n
	}
	return s
}

// setHeavy sets the span's heavy clients and their sums.
func (s *origin5xxSpan) setHeavy(h map[string]bool) {
	s.heavy, s.hTotal, s.h5xx, s.h5xxClients = h, 0, 0, 0
	for k := range h {
		s.hTotal += s.clientTotal[k]
		if n, ok := s.client5xx[k]; ok {
			s.h5xx += n
			s.h5xxClients++
		}
	}
}

// add adds (sign 1) or removes (sign -1) o's counts.
func (s *origin5xxSpan) add(o *origin5xxSpan, sign int) {
	if s.clientTotal == nil {
		s.clientTotal = map[string]int{}
	}
	if s.client5xx == nil {
		s.client5xx = map[string]int{}
	}
	s.total += sign * o.total
	s.c5xx += sign * o.c5xx
	for k, n := range o.clientTotal {
		if s.heavy[k] {
			s.hTotal += sign * n
		}
		if s.clientTotal[k] += sign * n; s.clientTotal[k] == 0 {
			delete(s.clientTotal, k)
		}
	}
	for k, n := range o.client5xx {
		before := s.client5xx[k]
		if s.client5xx[k] += sign * n; s.client5xx[k] == 0 {
			delete(s.client5xx, k)
		}
		if s.heavy[k] {
			s.h5xx += sign * n
			switch after := s.client5xx[k]; {
			case before == 0 && after != 0:
				s.h5xxClients++
			case before != 0 && after == 0:
				s.h5xxClients--
			}
		}
	}
}

// failingFor reports whether, leaving client k's own requests and the heavy
// clients' out, the others show the origin failing over this span.
func (s *origin5xxSpan) failingFor(k string) bool {
	others := len(s.client5xx) - s.h5xxClients
	total := s.total - s.hTotal
	c5xx := s.c5xx - s.h5xx
	if !s.heavy[k] {
		if n, ok := s.client5xx[k]; ok {
			others--
			c5xx -= n
		}
		total -= s.clientTotal[k]
	}
	if others < originFailingOthers {
		return false
	}
	return total > 0 && c5xx > 0 && c5xx*100 >= total*originFailingSharePct
}

// heavyClients returns the clients of this span with originHeavyFloor
// requests or more and originHeavyFactor times its lower-quartile client.
func (s *origin5xxSpan) heavyClients() map[string]bool {
	if len(s.clientTotal) == 0 {
		return nil
	}
	ts := make([]int, 0, len(s.clientTotal))
	for _, n := range s.clientTotal {
		ts = append(ts, n)
	}
	sort.Ints(ts)
	from := ts[len(ts)/4] * originHeavyFactor
	if from < originHeavyFloor {
		from = originHeavyFloor
	}
	var h map[string]bool
	for k, n := range s.clientTotal {
		if n >= from {
			if h == nil {
				h = map[string]bool{}
			}
			h[k] = true
		}
	}
	return h
}

// origin5xxJudgement is one pass's verdict on every vhost's 5xx.
type origin5xxJudgement struct {
	// skip[host][bucket start][client]: that client's 5xx in that bucket of
	// that vhost do not count. Keyed by the bucket's start, which ingest's
	// pruning does not move.
	skip map[string]map[time.Time]map[string]bool
	// keyOf[host][address]: the address's client (CountKey).
	keyOf map[string]map[string]string
	// at[address|host]: some of the address's 5xx there were left out.
	at        map[string]bool
	uncounted map[string]origin5xxUncounted // per vhost, for the log
	recent    map[string]origin5xxRecent    // the last originSpan's answers, vhosts of prev
}

// skips reports whether ip's 5xx in bucket b of host do not count.
func (j *origin5xxJudgement) skips(host string, b *bucketSW, ip string) bool {
	if j == nil {
		return false
	}
	bs := j.skip[host]
	if bs == nil {
		return false
	}
	return bs[b.from][j.keyOf[host][ip]]
}

// uncountedAt reports whether some of ip's 5xx on host were left out. host
// is normalised like the e.hosts key (a sample's host is the raw log field).
func (j *origin5xxJudgement) uncountedAt(ip, host string) bool {
	return j != nil && j.at[ip+"|"+strings.ToLower(strings.TrimSpace(host))]
}

// sampleStatus puts a challenge's sample status into extra and returns the
// status to record. A 5xx left out of ip's counts on host is recorded as
// status_uncounted and 0: the challenge was not raised by it, and a
// "status=502" sample read as if it had been.
func (j *origin5xxJudgement) sampleStatus(ip, host string, status int, extra map[string]string) int {
	if status/100 == 5 && j.uncountedAt(ip, host) {
		extra["status_uncounted"] = strconv.Itoa(status)
		return 0
	}
	if status != 0 {
		extra["status"] = strconv.Itoa(status)
	}
	return status
}

// judgeOrigin5xx judges every vhost's 5xx (the caller holds e.mu). prev is
// the set of vhosts the last pass reported failing, for recent. Each
// bucket's picture is built once; the span around a bucket is a running sum
// (buckets are in time order), so a pass is linear in the window.
func (e *Engine) judgeOrigin5xx(prev map[string]struct{}) *origin5xxJudgement {
	j := &origin5xxJudgement{
		skip:      map[string]map[time.Time]map[string]bool{},
		keyOf:     map[string]map[string]string{},
		at:        map[string]bool{},
		uncounted: map[string]origin5xxUncounted{},
		recent:    map[string]origin5xxRecent{},
	}
	for host, hs := range e.hosts {
		if hs == nil || len(hs.buckets) == 0 {
			continue
		}
		bs := hs.buckets
		recentFrom := bs[len(bs)-1].to.Add(-originSpan)
		if _, was := prev[host]; was {
			var r origin5xxRecent
			for i := range bs {
				if bs[i].to.After(recentFrom) {
					r.ok += bs[i].total - bs[i].c5xx
					r.c5xx += bs[i].c5xx
				}
			}
			j.recent[host] = r
		}
		has5xx := false
		for i := range bs {
			if len(bs[i].ips5xx) > 0 {
				has5xx = true
				break
			}
		}
		if !has5xx {
			continue
		}
		keyOf := map[string]string{}
		for i := range bs {
			for ip := range bs[i].ips {
				if _, ok := keyOf[ip]; !ok {
					keyOf[ip] = firewall.CountKey(ip)
				}
			}
			for ip := range bs[i].ips5xx {
				if _, ok := keyOf[ip]; !ok {
					keyOf[ip] = firewall.CountKey(ip)
				}
			}
		}
		spans := make([]origin5xxSpan, len(bs))
		var win origin5xxSpan
		for i := range bs {
			spans[i] = bucketSpan(&bs[i], keyOf)
			win.add(&spans[i], 1)
		}
		heavy := win.heavyClients()
		win.setHeavy(heavy)
		winFailing := map[string]bool{} // per client: the window's verdict
		var hostSkip map[time.Time]map[string]bool
		u := origin5xxUncounted{total: win.total}
		skippedClients := map[string]bool{}
		current := false // a bucket in the last originSpan had 5xx left out
		var around origin5xxSpan
		around.setHeavy(heavy)
		lo, hi := 0, 0 // around = spans[lo:hi]
		for i := range bs {
			b := &bs[i]
			for hi < len(bs) && bs[hi].from.Before(b.to.Add(originSpan)) {
				around.add(&spans[hi], 1)
				hi++
			}
			for lo < hi && !bs[lo].to.After(b.from.Add(-originSpan)) {
				around.add(&spans[lo], -1)
				lo++
			}
			if len(b.ips5xx) == 0 {
				continue
			}
			for ip, n := range b.ips5xx {
				k := keyOf[ip]
				wf, ok := winFailing[k]
				if !ok {
					wf = win.failingFor(k)
					winFailing[k] = wf
				}
				if !wf && !around.failingFor(k) {
					continue
				}
				if hostSkip == nil {
					hostSkip = map[time.Time]map[string]bool{}
				}
				if hostSkip[b.from] == nil {
					hostSkip[b.from] = map[string]bool{}
				}
				hostSkip[b.from][k] = true
				j.at[ip+"|"+host] = true
				u.c5xx += n
				skippedClients[k] = true
				if b.to.After(recentFrom) {
					current = true
				}
			}
		}
		if hostSkip != nil {
			j.skip[host] = hostSkip
			j.keyOf[host] = keyOf
		}
		// Reported (noteOrigin5xxFailing) only while the origin is failing
		// NOW: older outage buckets stay skipped to the window's end, but
		// must not hold the "answering again" line back that long.
		if current {
			u.clients = len(skippedClients)
			j.uncounted[host] = u
		}
	}
	return j
}

// origin5xxRecent is a vhost's answers over its last originSpan.
type origin5xxRecent struct{ ok, c5xx int }

// answering reports whether the vhost answered non-5xx, and its 5xx are
// under originFailingSharePct of its answers: a lone or heavy client's 5xx,
// which are never left out, do not make a failing origin read as answering.
func (r origin5xxRecent) answering() bool {
	return r.ok > 0 && r.c5xx*100 < (r.ok+r.c5xx)*originFailingSharePct
}

// origin5xxUncounted is what a pass left out on one vhost.
type origin5xxUncounted struct {
	c5xx    int // the 5xx left out
	clients int // the clients whose 5xx were left out
	total   int // the vhost's responses over the window
}

// noteOrigin5xxFailing logs each vhost whose 5xx started, or stopped, being
// left out since the last pass: one line per change, not per tick. A vhost
// is in the set while 5xx in its last originSpan are left out (older outage
// buckets stay skipped to the window's end, but do not keep it there), and
// leaves it when none are; that is logged as the
// origin answering only when it did answer recently, mostly non-5xx
// (origin5xxRecent.answering), not when its traffic merely stopped or aged
// out. It returns the vhosts it
// reports as turned failing and as answering again (sorted).
func (e *Engine) noteOrigin5xxFailing(now map[string]origin5xxUncounted, recent map[string]origin5xxRecent) (turned, recovered []string) {
	e.emitMu.Lock()
	prev := e.origin5xxFailing
	e.origin5xxFailing = make(map[string]struct{}, len(now))
	for h := range now {
		e.origin5xxFailing[h] = struct{}{}
	}
	e.emitMu.Unlock()
	for h := range now {
		if _, was := prev[h]; !was {
			turned = append(turned, h)
		}
	}
	for h := range prev {
		if _, still := now[h]; !still && recent[h].answering() {
			recovered = append(recovered, h)
		}
	}
	sort.Strings(turned)
	sort.Strings(recovered)
	if !e.cfg.ChallengeLog {
		return turned, recovered
	}
	for _, h := range turned {
		u := now[h]
		logging.LogfCHALLENGES("[challenge_origin_5xx] host=%s origin failing: %d 5xx of %d clients not counted against them (CHALLENGE_RPS_5XX, CHALLENGE_ERR_RATIO; %d responses in the window)",
			h, u.c5xx, u.clients, u.total)
	}
	for _, h := range recovered {
		logging.LogfCHALLENGES("[challenge_origin_5xx] host=%s origin answering again: its 5xx count against clients", h)
	}
	return turned, recovered
}

// origin5xxPrev is the set of vhosts the last pass left 5xx out on (a copy).
func (e *Engine) origin5xxPrev() map[string]struct{} {
	e.emitMu.Lock()
	defer e.emitMu.Unlock()
	out := make(map[string]struct{}, len(e.origin5xxFailing))
	for h := range e.origin5xxFailing {
		out[h] = struct{}{}
	}
	return out
}

// nftAllowSource names the nft allow source ip is on (the fleet allow feed
// cfm-web publishes as /whitelist.txt, cfm.allow's allow_v4/v6, the allow
// nets, the dyndns allows), "" for none. A var so a test can stub it.
var nftAllowSource = func(ip string) string {
	if src := proxyipfilter.Allows(ip); len(src) > 0 {
		return strings.Join(src, ",")
	}
	return ""
}

// noBanSource names the ignore list's sources ip is on (docs/ignore-list.md), "" for
// none: this node starts no per-IP challenge on them, as on an allow source.
func noBanSource(ip string) string { return strings.Join(proxyipfilter.NoBan(ip), ",") }

// challengeSkip says why a per-IP challenge trigger must not challenge ip, ""
// when it may:
//   - "ignore": IGNORE_IPS / IGNORE_NETS;
//   - "allow:<source>": an nft allow source. Such an address already passes
//     every nft drop and every edge ban (proxyipfilter: allows first); a
//     fleet node on the fleet allow feed (cfm-web's whitelist; not every node
//     is on it) is an API client that cannot solve a challenge (orion
//     polling mars's controller, 2026-12-08). It is a client exemption, so a vhost in lockdown withdraws it (CLAUDE.md;
//     vhost_lockdown.go) when the client reached any locked-down vhost in
//     the window, not only the sample's: the threshold and unique-host
//     triggers sum a client's requests across vhosts;
//   - "noban:<source>": the ignore list (docs/ignore-list.md): an uptime monitor or
//     a customer's server cannot solve a challenge either. Withdrawn by a
//     lockdown, as the allow is;
//   - "exclude": a challenge exclude rule (isExcluded).
//
// For the per-IP triggers only: a vhost challenge (manual or automatic) keeps
// its own exemptions.
func (e *Engine) challengeSkip(ip, host, ua, rule string) string {
	if e.isBypassed(ip) {
		return "ignore"
	}
	if src := nftAllowSource(ip); src != "" && !e.clientOnLockedVhost(ip, host) {
		return "allow:" + src
	}
	if src := noBanSource(ip); src != "" && !e.clientOnLockedVhost(ip, host) {
		return "noban:" + src
	}
	if e.isExcluded(ip, host, ua, rule) {
		return "exclude"
	}
	return ""
}

// clientOnLockedVhost reports whether host, or any vhost ip (or an address of
// its /64) sent requests to in the window, is in lockdown. Lockdowns are
// rare: with none (the usual case) it costs one read-locked length check.
// The caller must not hold e.mu.
func (e *Engine) clientOnLockedVhost(ip, host string) bool {
	br := e.nginxBridge
	if !br.hasVhostLockdowns() {
		return false
	}
	now := time.Now()
	if host != "" && br.vhostLockedDown(host, now) {
		return true
	}
	// The counts group an IPv6 client by its /64 (firewall.CountKey): a
	// sibling address on a locked-down vhost counts as the client's.
	return e.lockedVhostClients(now)[firewall.CountKey(ip)]
}

// lockedVhostClients returns the clients (CountKey) that sent requests to a
// vhost in lockdown in the window. Inside an emit pass
// (beginLockedClientsPass) one scan serves every candidate; outside one it
// is scanned afresh. The caller must not hold e.mu.
func (e *Engine) lockedVhostClients(now time.Time) map[string]bool {
	e.lockedClientsMu.Lock()
	defer e.lockedClientsMu.Unlock()
	if e.lockedClientsPass && e.lockedClients != nil {
		return e.lockedClients
	}
	br := e.nginxBridge
	set := map[string]bool{}
	e.mu.RLock()
	for h, hs := range e.hosts {
		if hs == nil || !br.vhostLockedDown(h, now) {
			continue
		}
		for i := range hs.buckets {
			for a := range hs.buckets[i].ips {
				set[firewall.CountKey(a)] = true
			}
		}
	}
	e.mu.RUnlock()
	if e.lockedClientsPass {
		e.lockedClients = set
	}
	return set
}

// beginLockedClientsPass starts an emit pass's cache of lockedVhostClients;
// the returned func ends it. A pass begun inside another (the subnet pass
// runs inside the per-IP one) keeps the outer pass's cache.
func (e *Engine) beginLockedClientsPass() func() {
	e.lockedClientsMu.Lock()
	if e.lockedClientsPass {
		e.lockedClientsMu.Unlock()
		return func() {}
	}
	e.lockedClientsPass, e.lockedClients = true, nil
	e.lockedClientsMu.Unlock()
	return func() {
		e.lockedClientsMu.Lock()
		e.lockedClientsPass, e.lockedClients = false, nil
		e.lockedClientsMu.Unlock()
	}
}
