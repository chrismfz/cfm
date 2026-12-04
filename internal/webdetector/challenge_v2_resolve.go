package webdetector

import (
	"strconv"
	"sync"
	"time"

	"cfm/internal/firewall"
)

// re_solve (2026-12-04): how many clearance cookies this client
// (firewall.CountKey) already got on this vhost in the last reSolveWindow,
// written on a web solve's corpus readings (CorpusSuffix, last) as
// re_solve=<n> when n >= 1: on the solve line, and on the would_ask confirm
// line (counted there, recorded only if a later click clears). ChallengeV2
// on, web scope. Since the 24 h read (2026-12-04) re_solve >= 2 is a
// would_ask member that asks (wouldAskReSolve, CHALLENGE_V2_ASK_RESOLVE,
// challenge_confirm_ask.go).
//
// Why: a browser stores the clearance cookie and does not solve the same
// vhost again for its lifetime (CHALLENGE_COOKIE_LIFE, 60m in the shipped config). A
// client that comes back to solve minutes later threw the cookie away: a
// request pipeline with no cookie jar. Except on IPv6: the cookie is bound to
// the exact address (cfm_clearance.lua ip_mismatch) while the count is per
// /64, so a browser whose address changes inside its /64 (privacy addresses,
// a mobile reconnect) solves again with its cookie kept. For an IPv6 client
// the line also carries re_solve_same=<m>, how many of those n clearances
// went to this exact address, so a read can split the two. On 2026-12-03 night vagoneto.gr's
// DigitalOcean farm passed 31 times from ~10 addresses, 3–5 each within
// seconds to minutes, with no would_ask member (dm 16, hs 0, res 111). The
// challenge_cookie_discard detector reads the same node-wide with a
// ban-grade bar (8 in 10 minutes; legitimate repeaters measured at up to 4:
// tab bursts and NAT exits); an ask is one click, so the would_ask member
// takes a lower bar (re_solve >= 2), armed after the read of its cost.
// People without cookies pay a click; the operator accepted that.
//
// What counts is a CLEARANCE (a cookie issued), recorded where the solve is
// published: an ask that is never clicked, a reject and a withheld solve
// record nothing (so an ask cannot feed its own count), and a replayed PoW
// that clears again counts again. Bounded: reSolveMaxPerHost clients per
// vhost, reSolveMaxTotal in all, reSolveMaxToks clearances per client
// (~1 KB each at worst: ~50 MB worst case, a few KB in practice).
const (
	reSolveWindow     = 10 * time.Minute
	reSolveMaxPerHost = 2048
	reSolveMaxTotal   = 50000
	reSolveMaxToks    = 16
)

// reSolveTok is one clearance: when, and to which exact address.
type reSolveTok struct {
	at time.Time
	ip string
}

type reSolveLedger struct {
	mu         sync.Mutex
	hosts      map[string]map[string][]reSolveTok
	total      int
	lastSweep  time.Time
	lastForced time.Time
}

var reSolves reSolveLedger

// count returns how many clearances the client got on host within
// reSolveWindow (before now), and how many of them went to this exact address.
func (l *reSolveLedger) count(host, ip string, now time.Time) (n, same int) {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.hosts[host][key] {
		if d := now.Sub(t.at); d >= 0 && d < reSolveWindow {
			n++
			if t.ip == ip {
				same++
			}
		}
	}
	return n, same
}

// record notes a clearance of the client on host at now.
func (l *reSolveLedger) record(host, ip string, now time.Time) {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	if host == "" || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hosts == nil {
		l.hosts = map[string]map[string][]reSolveTok{}
	}
	l.sweepLocked(now, false)
	m := l.hosts[host]
	ats, seen := m[key]
	if !seen {
		// A full vhost or ledger first drops its expired entries, at most
		// once a second: a ledger full of live entries frees nothing, and a
		// verify must not pay a full scan for every new client.
		if (len(m) >= reSolveMaxPerHost || l.total >= reSolveMaxTotal) && now.Sub(l.lastForced) >= time.Second {
			l.lastForced = now
			if l.total >= reSolveMaxTotal {
				l.sweepLocked(now, true)
			} else {
				l.sweepHostLocked(host, m, now)
			}
		}
		m = l.hosts[host]
		if len(m) >= reSolveMaxPerHost || l.total >= reSolveMaxTotal {
			return
		}
		if m == nil {
			m = map[string][]reSolveTok{}
			l.hosts[host] = m
		}
		l.total++
	}
	live := ats[:0]
	for _, t := range ats {
		if now.Sub(t.at) < reSolveWindow {
			live = append(live, t)
		}
	}
	if len(live) >= reSolveMaxToks {
		live = live[1:]
	}
	m[key] = append(live, reSolveTok{at: now, ip: ip})
}

// hostStats returns, for the vhost's clearances now in the window: the
// distinct clients and those with 3+ (re_solve >= 2 at the third). Both count
// only what the ledger holds: past its caps (reSolveMaxPerHost, and the
// node-wide reSolveMaxTotal, which can leave a new vhost out entirely) they
// read low.
func (l *reSolveLedger) hostStats(host string, now time.Time) (clients, resolvers int) {
	host = normalizeHost(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ats := range l.hosts[host] {
		n := 0
		for _, t := range ats {
			if now.Sub(t.at) < reSolveWindow {
				n++
			}
		}
		if n > 0 {
			clients++
		}
		if n >= 3 {
			resolvers++
		}
	}
	return clients, resolvers
}

func (l *reSolveLedger) sweepHostLocked(host string, m map[string][]reSolveTok, now time.Time) {
	for k, ats := range m {
		live := false
		for _, t := range ats {
			if now.Sub(t.at) < reSolveWindow {
				live = true
				break
			}
		}
		if !live {
			delete(m, k)
			l.total--
		}
	}
	if len(m) == 0 {
		delete(l.hosts, host)
	}
}

func (l *reSolveLedger) sweepLocked(now time.Time, force bool) {
	if !force && now.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = now
	for h, m := range l.hosts {
		l.sweepHostLocked(h, m, now)
	}
}

func (l *reSolveLedger) reset() {
	l.mu.Lock()
	l.hosts = nil
	l.total = 0
	l.lastSweep, l.lastForced = time.Time{}, time.Time{}
	l.mu.Unlock()
}

// ReSolveSuffix renders " re_solve=<n>" when the client got a clearance on
// this vhost within the window before this solve, and for an IPv6 client
// " re_solve_same=<m>" (those that went to this exact address).
func (s ChallengeSolve) ReSolveSuffix() string {
	if s.ReSolve <= 0 {
		return ""
	}
	out := " re_solve=" + strconv.Itoa(s.ReSolve)
	if s.ReSolveV6 {
		out += " re_solve_same=" + strconv.Itoa(s.ReSolveSame)
	}
	return out
}
