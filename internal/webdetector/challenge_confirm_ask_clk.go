package webdetector

import (
	"strconv"
	"sync"
	"time"

	"cfm/internal/firewall"
)

// ask_clk (2026-12-03 night, SHADOW): how many of a vhost's recent would_ask
// asks were clicked, written on each would_ask confirm line as
// ask_clk=<pct>/<n>, and would_skip_clk=1 when the share is at or over
// askClkSkipPct with at least askClkMinN settled asks. It decides nothing.
//
// Why: the first armed hours (progress journal, 2026-12-03 evening) showed
// the click itself separating people from the farm with no fingerprint and no
// country: e-nautilia.gr's readers clicked 42 % of 3 612 asks, the farm's
// desktop solves on the other nodes 3 of ~590. A vhost whose asks are
// clicked is asking people; the reading lets a later rule stop asking there
// (whatever reading caused it), once a read shows where the threshold falls.
// Honest limit: a farm that learns to click raises its vhost's share too;
// then it passes anyway, and the click's shape (v2_clk) is the reading.
//
// An ask counts once per client (firewall.CountKey) and vhost within
// askClkWindow; it is SETTLED when clicked or older than the confirm token's
// life (an ask still waiting for its click is neither). A click marks the
// client's ask on that vhost, whichever confirm step it answered. Bounded:
// askClkMaxHosts vhosts, askClkMaxPerHost clients each (a full vhost or
// store drops new asks: the share is then of a sample).
const (
	askClkWindow     = 30 * time.Minute
	askClkMinN       = 20
	askClkSkipPct    = 20
	askClkMaxHosts   = 4096
	askClkMaxPerHost = 2048
)

type askClkEntry struct {
	at      time.Time
	clicked bool
}

type askClkLedger struct {
	mu        sync.Mutex
	hosts     map[string]map[string]*askClkEntry
	lastSweep time.Time
}

var askClicks askClkLedger

func (l *askClkLedger) noteAsk(host, ip string, now time.Time) {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	if host == "" || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hosts == nil {
		l.hosts = map[string]map[string]*askClkEntry{}
	}
	l.sweepLocked(now)
	m := l.hosts[host]
	if m == nil {
		if len(l.hosts) >= askClkMaxHosts {
			return
		}
		m = map[string]*askClkEntry{}
		l.hosts[host] = m
	}
	if e := m[key]; e != nil {
		if !e.clicked {
			e.at = now
		}
		return
	}
	if len(m) >= askClkMaxPerHost {
		return
	}
	m[key] = &askClkEntry{at: now}
}

func (l *askClkLedger) noteClick(host, ip string, now time.Time) {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.hosts[host][key]; e != nil && now.Sub(e.at) < askClkWindow {
		e.clicked = true
	}
}

// share returns the clicked share in percent of the vhost's settled asks
// and their count.
func (l *askClkLedger) share(host string, now time.Time) (pct, n int) {
	host = normalizeHost(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	c := 0
	for _, e := range l.hosts[host] {
		age := now.Sub(e.at)
		if age >= askClkWindow {
			continue
		}
		if e.clicked {
			c++
			n++
		} else if age >= confirmTokenTTL {
			n++
		}
	}
	if n == 0 {
		return 0, 0
	}
	return c * 100 / n, n
}

// sweepLocked drops expired entries at most once a minute.
func (l *askClkLedger) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = now
	for h, m := range l.hosts {
		for k, e := range m {
			if now.Sub(e.at) >= askClkWindow {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(l.hosts, h)
		}
	}
}

func (l *askClkLedger) reset() {
	l.mu.Lock()
	l.hosts = nil
	l.lastSweep = time.Time{}
	l.mu.Unlock()
}

// askClkSuffix renders " ask_clk=<pct>/<n>[ would_skip_clk=1]" for the
// vhost, "" with no settled ask yet.
func askClkSuffix(host string, now time.Time) string {
	pct, n := askClicks.share(host, now)
	if n == 0 {
		return ""
	}
	out := " ask_clk=" + strconv.Itoa(pct) + "/" + strconv.Itoa(n)
	if n >= askClkMinN && pct >= askClkSkipPct {
		out += " would_skip_clk=1"
	}
	return out
}
