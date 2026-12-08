package webdetector

import (
	"sort"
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
// OTHER clients show its origin failing: at least originFailingOthers other
// clients (firewall.CountKey: an IPv6 client rotating in its /64 is one)
// drew a 5xx there, and their 5xx are at least originFailingSharePct of their
// responses, over the whole window or over its last originRecentSpan (an
// outage that began a few seconds ago has not yet reached a fifth of a 120 s
// window on a busy vhost, while a visitor's page load of 502s already has).
// The requests stay in the client's total, and its 4xx still count.
//
// The client is judged without its own requests on purpose: a client that
// alone drives a vhost into 5xx (a flood that hits the account's LVE limit, a
// probe that crashes a script) would otherwise make the vhost read as failing
// and exempt itself. A sporadic 500 on a busy vhost is far under a fifth. An
// API vhost with a single consumer has no others: its consumer is still
// counted (the fleet's own nodes are on the allow list, challengeSkip).
const (
	originFailingSharePct = 20
	originFailingOthers   = 2
	originRecentSpan      = 30 * time.Second
)

// origin5xxSpan is a vhost's picture over one span (the window, or its
// recent part): every response, the 5xx, and per client (CountKey) its 5xx
// and its responses.
type origin5xxSpan struct {
	total, c5xx int
	client5xx   map[string]int
	clientTotal map[string]int
}

func (s *origin5xxSpan) add(b *bucketSW, keyOf map[string]string) {
	s.total += b.total
	s.c5xx += b.c5xx
	for ip, n := range b.ips5xx {
		if s.client5xx == nil {
			s.client5xx = map[string]int{}
		}
		s.client5xx[keyOf[ip]] += n
	}
	// A client's own responses, so it can be judged without them. Only the
	// addresses that drew a 5xx (an IPv6 /64's other members, which drew none,
	// stay in the others' total: it only lowers the others' share).
	for ip, n := range b.ips {
		if k, ok := keyOf[ip]; ok {
			if s.clientTotal == nil {
				s.clientTotal = map[string]int{}
			}
			s.clientTotal[k] += n
		}
	}
}

// failingFor reports whether, leaving client k's own requests out, the others
// show the origin failing over this span.
func (s *origin5xxSpan) failingFor(k string) bool {
	others := len(s.client5xx)
	if _, ok := s.client5xx[k]; ok {
		others--
	}
	if others < originFailingOthers {
		return false
	}
	total := s.total - s.clientTotal[k]
	c5xx := s.c5xx - s.client5xx[k]
	return total > 0 && c5xx > 0 && c5xx*100 >= total*originFailingSharePct
}

// origin5xx is one vhost's 5xx picture: the window and its recent part.
type origin5xx struct {
	window, recent origin5xxSpan
	keyOf          map[string]string // address that drew a 5xx -> CountKey
	recentOK       int               // non-5xx responses in the recent span
}

// failingFor reports whether client k's 5xx on this vhost are left out.
func (o *origin5xx) failingFor(k string) bool {
	return o.window.failingFor(k) || o.recent.failingFor(k)
}

// hostOrigin5xx reads a vhost's buckets (the caller holds e.mu). nil when the
// vhost drew no 5xx from a counted client in the window.
func hostOrigin5xx(hs *hostState) *origin5xx {
	if hs == nil || len(hs.buckets) == 0 {
		return nil
	}
	var keyOf map[string]string
	for i := range hs.buckets {
		for ip := range hs.buckets[i].ips5xx {
			if keyOf == nil {
				keyOf = map[string]string{}
			}
			if _, ok := keyOf[ip]; !ok {
				keyOf[ip] = firewall.CountKey(ip)
			}
		}
	}
	if keyOf == nil {
		return nil
	}
	o := &origin5xx{keyOf: keyOf}
	// The recent span ends at the newest bucket: the buckets carry the log's
	// own time, not the tick's.
	from := hs.buckets[len(hs.buckets)-1].to.Add(-originRecentSpan)
	for i := range hs.buckets {
		b := &hs.buckets[i]
		o.window.add(b, keyOf)
		if b.to.After(from) {
			o.recent.add(b, keyOf)
			o.recentOK += b.total - b.c5xx
		}
	}
	return o
}

// origin5xxUncounted is what a pass left out on one vhost.
type origin5xxUncounted struct {
	c5xx    int // the 5xx left out
	clients int // the clients whose 5xx were left out
	total   int // the vhost's responses over the window
}

// noteOrigin5xxFailing logs each vhost whose 5xx started, or stopped, being
// left out since the last pass: one line per change, not per tick. A vhost
// leaves the set when its clients' 5xx count again; that is logged as the
// origin answering only when it did answer non-5xx recently (recentOK), not
// when its traffic merely stopped or aged out. It returns the vhosts it
// reports as turned failing and as answering again (sorted).
func (e *Engine) noteOrigin5xxFailing(now map[string]origin5xxUncounted, recentOK map[string]int) (turned, recovered []string) {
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
		if _, still := now[h]; !still && recentOK[h] > 0 {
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

// challengeSkip says why a per-IP challenge trigger must not challenge ip, ""
// when it may:
//   - "ignore": IGNORE_IPS / IGNORE_NETS;
//   - "allow:<source>": an nft allow source. Such an address already passes
//     every nft drop and every edge ban (proxyipfilter: allows first); the
//     fleet's own nodes are on the fleet allow feed, and an API client cannot
//     solve a challenge (orion polling mars's controller, 2026-12-08). It is
//     a client exemption, so a vhost in lockdown withdraws it (CLAUDE.md;
//     vhost_lockdown.go) for a challenge raised on that vhost;
//   - "exclude": a challenge exclude rule (isExcluded).
//
// For the per-IP triggers only: a vhost challenge (manual or automatic) keeps
// its own exemptions.
func (e *Engine) challengeSkip(ip, host, ua, rule string) string {
	if e.isBypassed(ip) {
		return "ignore"
	}
	if src := nftAllowSource(ip); src != "" && !e.nginxBridge.vhostLockedDown(host, time.Now()) {
		return "allow:" + src
	}
	if e.isExcluded(ip, host, ua, rule) {
		return "exclude"
	}
	return ""
}
