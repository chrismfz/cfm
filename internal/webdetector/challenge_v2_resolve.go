package webdetector

import (
	"strconv"
	"sync"
	"time"

	"cfm/internal/firewall"
)

// re_solve (2026-12-04, SHADOW): how many OTHER PoWs this client
// (firewall.CountKey) solved past Rung 1 on this vhost in the last
// reSolveWindow (passes, and would_ask asks whether clicked or not; not a
// reject, and an under-attack ask only once clicked), written on the solve
// and would_ask confirm lines (CorpusSuffix, last) as re_solve=<n> when
// n >= 1, web scope, ChallengeV2 on. It decides nothing.
//
// Why: a browser stores the clearance cookie and does not solve the same
// vhost again for its lifetime (CHALLENGE_COOKIE_LIFE, 60m by default). A
// client that solves again minutes later threw the cookie away: a request
// pipeline with no cookie jar. On 2026-12-03 night vagoneto.gr's DigitalOcean
// farm passed 31 times from ~10 addresses, 3–5 solves each within seconds to
// minutes, with no would_ask member (dm 16, hs 0, res 111). The
// challenge_cookie_discard detector reads the same thing per client node-wide
// with a ban-grade bar (8 in 10 minutes; legitimate repeaters measured at up
// to 4, tab bursts and NAT exits); an ask is one click, so the proposal is a
// lower bar (the third solve, re_solve >= 2) as a would_ask member once a
// read shows its cost. People without cookies pay a click; the operator
// accepted that (2026-12-04).
//
// A solve is one PoW: a confirm re-post of the same PoW (the ask, then the
// click) is not counted twice. Bounded like askClkLedger: reSolveMaxPerHost
// clients per vhost, reSolveMaxTotal in all, reSolveMaxToks PoWs per client.
const (
	reSolveWindow     = 10 * time.Minute
	reSolveMaxPerHost = 2048
	reSolveMaxTotal   = 50000
	reSolveMaxToks    = 16
)

type reSolveTok struct {
	tok string
	at  time.Time
}

type reSolveLedger struct {
	mu         sync.Mutex
	hosts      map[string]map[string][]reSolveTok
	total      int
	lastSweep  time.Time
	lastForced time.Time
}

var reSolves reSolveLedger

// note records the passing solve of PoW tok by ip on host and returns how
// many OTHER PoWs that client solved on the host within reSolveWindow.
func (l *reSolveLedger) note(host, ip, tok string, now time.Time) int {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	if host == "" || key == "" || tok == "" {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hosts == nil {
		l.hosts = map[string]map[string][]reSolveTok{}
	}
	l.sweepLocked(now, false)
	m := l.hosts[host]
	toks, seen := m[key]
	live := toks[:0]
	others, dup := 0, false
	for _, t := range toks {
		if now.Sub(t.at) >= reSolveWindow {
			continue
		}
		live = append(live, t)
		if t.tok == tok {
			dup = true
		} else {
			others++
		}
	}
	if dup {
		m[key] = live
		return others
	}
	if !seen {
		if len(m) >= reSolveMaxPerHost {
			l.sweepHostLocked(host, m, now)
		}
		if l.total >= reSolveMaxTotal && now.Sub(l.lastForced) >= time.Second {
			l.lastForced = now
			l.sweepLocked(now, true)
		}
		m = l.hosts[host]
		if len(m) >= reSolveMaxPerHost || l.total >= reSolveMaxTotal {
			return others
		}
		if m == nil {
			m = map[string][]reSolveTok{}
			l.hosts[host] = m
		}
		l.total++
	}
	if len(live) >= reSolveMaxToks {
		live = live[1:]
	}
	m[key] = append(live, reSolveTok{tok: tok, at: now})
	return others
}

// hostStats returns, for the vhost's solves in the window: the distinct
// clients and those with 3+ solves (re_solve >= 2).
func (l *reSolveLedger) hostStats(host string, now time.Time) (clients, resolvers int) {
	host = normalizeHost(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, toks := range l.hosts[host] {
		n := 0
		for _, t := range toks {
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
	for k, toks := range m {
		live := false
		for _, t := range toks {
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

// ReSolveSuffix renders " re_solve=<n>" when the client solved this vhost
// before within the window.
func (s ChallengeSolve) ReSolveSuffix() string {
	if s.ReSolve <= 0 {
		return ""
	}
	return " re_solve=" + strconv.Itoa(s.ReSolve)
}
