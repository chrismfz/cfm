package webdetector

import (
	"sort"
	"strings"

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
// So the per-IP 5xx counts (CHALLENGE_RPS_5XX, the 5xx half of
// CHALLENGE_ERR_RATIO) leave out a vhost whose origin is failing in the
// window: its requests stay in the client's total, its 5xx are not held
// against it. A vhost's origin is failing when, over the window,
//   - at least originFailingAllPct of its responses were 5xx (any number of
//     clients: an API vhost with one consumer has no one else to compare), or
//   - at least originFailingSharedPct of its responses were 5xx and they went
//     to at least originFailingClients distinct clients (firewall.CountKey:
//     an IPv6 client rotating in its /64 is one client).
//
// A sporadic 500 on a busy vhost meets neither, so a client that alone draws
// 5xx there (a probe that crashes a script) is still counted.
const (
	originFailingAllPct    = 50
	originFailingSharedPct = 20
	originFailingClients   = 2
)

// origin5xx is one vhost's 5xx picture over the window.
type origin5xx struct {
	total, c5xx, clients int
}

// failing reports whether the vhost's origin is failing (see above).
func (o origin5xx) failing() bool {
	if o.total <= 0 || o.c5xx <= 0 {
		return false
	}
	if o.c5xx*100 >= o.total*originFailingAllPct {
		return true
	}
	return o.clients >= originFailingClients && o.c5xx*100 >= o.total*originFailingSharedPct
}

// hostOrigin5xx reads a vhost's buckets (the caller holds e.mu).
func hostOrigin5xx(hs *hostState) origin5xx {
	var o origin5xx
	if hs == nil {
		return o
	}
	var clients map[string]struct{}
	for i := range hs.buckets {
		b := &hs.buckets[i]
		o.total += b.total
		o.c5xx += b.c5xx
		for ip := range b.ips5xx {
			if clients == nil {
				clients = make(map[string]struct{})
			}
			clients[firewall.CountKey(ip)] = struct{}{}
		}
	}
	o.clients = len(clients)
	return o
}

// noteOrigin5xxFailing logs each vhost whose origin turned failing, or
// recovered, since the last pass: one line per change, not per tick, so an
// operator can see why a client's 5xx stopped counting.
func (e *Engine) noteOrigin5xxFailing(now map[string]origin5xx) {
	e.emitMu.Lock()
	prev := e.origin5xxFailing
	e.origin5xxFailing = make(map[string]struct{}, len(now))
	for h := range now {
		e.origin5xxFailing[h] = struct{}{}
	}
	e.emitMu.Unlock()
	if !e.cfg.ChallengeLog {
		return
	}
	hosts := make([]string, 0, len(now))
	for h := range now {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		if _, was := prev[h]; !was {
			o := now[h]
			logging.LogfCHALLENGES("[challenge_origin_5xx] host=%s 5xx=%d/%d clients=%d: origin failing, its 5xx do not count against clients (CHALLENGE_RPS_5XX, CHALLENGE_ERR_RATIO)",
				h, o.c5xx, o.total, o.clients)
		}
	}
	for h := range prev {
		if _, still := now[h]; !still {
			logging.LogfCHALLENGES("[challenge_origin_5xx] host=%s origin answering again: its 5xx count against clients", h)
		}
	}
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
//     solve a challenge (orion polling mars's controller, 2026-12-08);
//   - "exclude": a challenge exclude rule (isExcluded).
//
// For the per-IP triggers only: a vhost challenge (manual or automatic) keeps
// its own exemptions, which a lockdown withdraws.
func (e *Engine) challengeSkip(ip, host, ua, rule string) string {
	if e.isBypassed(ip) {
		return "ignore"
	}
	if src := nftAllowSource(ip); src != "" {
		return "allow:" + src
	}
	if e.isExcluded(ip, host, ua, rule) {
		return "exclude"
	}
	return ""
}
