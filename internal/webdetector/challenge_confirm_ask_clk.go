package webdetector

import (
	"net/netip"
	"strconv"
	"sync"
	"time"

	"cfm/internal/firewall"
)

// ask_clk (2026-12-03 night): how many of a vhost's recent would_ask
// asks were clicked, written on each would_ask confirm line as
// ask_clk=<pct>/<n>, and would_skip_clk=1 when the share is at or over
// askClkSkipPct with at least askClkMinN settled asks and the clicks from
// askClkMinNets networks. Since 2026-12-04 that skip is armed (C6,
// CHALLENGE_V2_ASK_CLK_SKIP, challenge_confirm_ask.go): the solve clears with
// ask_skip=clk instead of being asked.
//
// Why: the first armed hours (progress journal, 2026-12-03 evening) showed
// the click itself separating people from the farm with no fingerprint and no
// country: e-nautilia.gr's readers clicked 42 % of 3 612 asks, the farm's
// desktop solves on the other nodes 3 of ~590. A vhost whose asks are
// clicked is asking people; the reading lets a later rule stop asking there
// (whatever reading caused it), once a read shows where the threshold falls.
// Honest limits: a farm that learns to click raises its vhost's share too,
// and then passes anyway (the click's shape, v2_clk, is the reading); and
// under the armed skip its clicking clients buy its non-clickers a pass
// (1 clicker per 3 others crosses 20 %): the skip weighs the clickers'
// networks (askClkMinNets) and accepts the rest as an honest limit.
// The share is per client and vhost over 30 minutes, not per ask.
//
// An ask counts once per client (firewall.CountKey) and vhost, from its
// FIRST ask (a re-ask never restarts it; a click on a late re-ask's token
// after the window counts for ask_miss, not for the share, which reads the
// window only: a small tilt toward unclicked). It counts once it is SETTLED: its
// confirm token has expired (confirmTokenTTL), clicked or not, until
// askClkWindow; both kinds are read over the same span, so the share is not
// tilted toward the clicks. A click marks the client's ask on that vhost,
// whichever confirm step it answered; only a click the page sent
// (X-CFM-Click), never pointer counts alone. Bounded: askClkMaxPerHost clients per
// vhost and askClkMaxTotal in all (~300-350 bytes each with the ask_miss
// fields, so ~15-18 MB at worst);
// a full vhost first drops its expired entries, then new asks (the share is
// then of the asks it holds); an unclicked entry past its window whose latest
// token still lives keeps its slot until that token expires (ask_miss), up to
// ~35 minutes in all. Package-level like confirmAsked: a config
// reload keeps the 30-minute ledger.
const (
	askClkWindow  = 30 * time.Minute
	askClkMinN    = 20
	askClkSkipPct = 20
	// askClkMinNets: the skip (C6) also needs the clicks to come from at
	// least this many wide networks (askClkNet: IPv4 /16, IPv6 /32), so a
	// farm cannot buy it with a few clicks from one pool, nor with a
	// residential pool's one address per /24 or a tunnel broker's /48s
	// (docs/challenge.md, C6's care).
	askClkMinNets    = 5
	askClkMaxPerHost = 2048
	askClkMaxTotal   = 50000
)

type askClkEntry struct {
	at      time.Time
	clicked bool
	// For ask_miss (challenge_ask_missed.go): the first ask's address and
	// readings, the latest ask (a re-ask issues a new token), and whether the
	// miss was already written.
	ip, ctx, members string
	lastAsk          time.Time
	missed           bool
}

type askClkLedger struct {
	mu        sync.Mutex
	hosts     map[string]map[string]askClkEntry
	total     int
	lastSweep time.Time
	// lastForced rate-limits the full sweep at the total cap: a ledger full
	// of live entries frees nothing, and an ask must not pay O(total) for it.
	lastForced time.Time
	// pending holds the ask_miss rows of entries that left the ledger (its
	// window ended) unclicked and not yet written, for the next drainMissed
	// (challenge_ask_missed.go); at most askMissPendingMax.
	pending []askMiss
	// pendingDropped counts the misses retireLocked dropped at a full
	// pending list, reported (and reset) by the next ask_miss pass.
	pendingDropped int
}

// retireLocked keeps the ask_miss of an entry about to leave the ledger, when
// it was neither clicked nor written yet.
func (l *askClkLedger) retireLocked(host string, e askClkEntry) {
	if e.ip == "" || e.clicked || e.missed {
		return
	}
	if len(l.pending) >= askMissPendingMax {
		l.pendingDropped++
		return
	}
	l.pending = append(l.pending, askMiss{host: host, ip: e.ip, ctx: e.ctx, members: e.members, at: e.at})
}

var askClicks askClkLedger

func (l *askClkLedger) noteAsk(host, ip string, now time.Time) {
	l.noteAskWith(host, ip, "", "", now)
}

// noteAskWith is noteAsk keeping the ask's would_ask context and members for
// the ask_miss row.
func (l *askClkLedger) noteAskWith(host, ip, ctx, members string, now time.Time) {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	if host == "" || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hosts == nil {
		l.hosts = map[string]map[string]askClkEntry{}
	}
	l.sweepLocked(now, false)
	m := l.hosts[host]
	if e, ok := m[key]; ok && now.Sub(e.at) < askClkWindow {
		e.lastAsk = now // the first ask holds; ask_miss waits for the latest token
		m[key] = e
		return
	}
	if old, ok := m[key]; ok {
		// Its window ended: keep its row, drop it (a sweep must not retire
		// it twice), and a new first ask follows.
		l.retireLocked(host, old)
		delete(m, key)
		l.total--
	}
	if len(m) >= askClkMaxPerHost {
		l.sweepHostLocked(host, m, now)
	}
	if l.total >= askClkMaxTotal && now.Sub(l.lastForced) >= time.Second {
		l.lastForced = now
		l.sweepLocked(now, true)
	}
	m = l.hosts[host] // a sweep may have dropped it
	if len(m) >= askClkMaxPerHost || l.total >= askClkMaxTotal {
		return
	}
	if m == nil {
		m = map[string]askClkEntry{}
		l.hosts[host] = m
	}
	if _, ok := m[key]; !ok {
		l.total++
	}
	m[key] = askClkEntry{at: now, lastAsk: now, ip: ip, ctx: ctx, members: members}
}

func (l *askClkLedger) noteClick(host, ip string, now time.Time) {
	host, key := normalizeHost(host), firewall.CountKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	// A click on the latest ask's token counts until that token expires,
	// even past the window (share() reads the window only).
	if e, ok := l.hosts[host][key]; ok && (now.Sub(e.at) < askClkWindow || now.Sub(e.lastAsk) < confirmTokenTTL+askMissGrace) {
		e.clicked = true
		l.hosts[host][key] = e
	}
}

// share returns the clicked share in percent of the vhost's settled asks
// (age in [confirmTokenTTL, askClkWindow)) and their count.
func (l *askClkLedger) share(host string, now time.Time) (pct, n int) {
	host = normalizeHost(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	c := 0
	for _, e := range l.hosts[host] {
		if age := now.Sub(e.at); age < confirmTokenTTL || age >= askClkWindow {
			continue
		}
		n++
		if e.clicked {
			c++
		}
	}
	if n == 0 {
		return 0, 0
	}
	return c * 100 / n, n
}

// askClkNet is the network a click counts for (askClkMinNets): IPv4 /16,
// IPv6 /32, "" for an unparsable address.
func askClkNet(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 16
	if a.Is6() {
		bits = 32
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// clickNets counts the distinct networks (askClkNet) of the settled,
// clicked asks of host in the window.
func (l *askClkLedger) clickNets(host string, now time.Time) int {
	host = normalizeHost(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	nets := map[string]struct{}{}
	for _, e := range l.hosts[host] {
		if age := now.Sub(e.at); age < confirmTokenTTL || age >= askClkWindow || !e.clicked {
			continue
		}
		if n := askClkNet(e.ip); n != "" {
			nets[n] = struct{}{}
		}
	}
	return len(nets)
}

func (l *askClkLedger) sweepHostLocked(host string, m map[string]askClkEntry, now time.Time) {
	for k, e := range m {
		if now.Sub(e.at) >= askClkWindow {
			// An unclicked entry whose latest token is still live stays
			// until it expires, so its click or its miss is still seen.
			if e.ip != "" && !e.clicked && !e.missed && now.Sub(e.lastAsk) < confirmTokenTTL+askMissGrace {
				continue
			}
			l.retireLocked(host, e)
			delete(m, k)
			l.total--
		}
	}
	if len(m) == 0 {
		delete(l.hosts, host)
	}
}

// sweepLocked drops expired entries, at most once a minute unless forced.
func (l *askClkLedger) sweepLocked(now time.Time, force bool) {
	if !force && now.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = now
	for h, m := range l.hosts {
		l.sweepHostLocked(h, m, now)
	}
}

func (l *askClkLedger) reset() {
	l.mu.Lock()
	l.hosts = nil
	l.total = 0
	l.pending = nil
	l.pendingDropped = 0
	l.lastSweep = time.Time{}
	l.lastForced = time.Time{}
	l.mu.Unlock()
}

// askSkipClk is the ask_skip= value of a solve the ask_clk skip cleared.
const askSkipClk = "clk"

// AskSkipSuffix renders " ask_skip=clk ask_clk=<pct>/<n> would_skip_clk=1"
// on a solve the C6 skip cleared, "" otherwise.
func (s ChallengeSolve) AskSkipSuffix() string {
	if s.AskSkip == "" {
		return ""
	}
	return " ask_skip=" + s.AskSkip
}

// askClkSuffix renders " ask_clk=<pct>/<n>[ would_skip_clk=1]" for the
// vhost, "" with no settled ask yet, and reports whether the share is at the
// skip (whatever CHALLENGE_V2_ASK_CLK_SKIP says: the caller arms it): at
// least askClkMinN settled asks, askClkSkipPct % clicked, and the clicks from
// at least askClkMinNets networks.
func askClkSuffix(host string, now time.Time) (string, bool) {
	pct, n := askClicks.share(host, now)
	if n == 0 {
		return "", false
	}
	out := " ask_clk=" + strconv.Itoa(pct) + "/" + strconv.Itoa(n)
	skip := n >= askClkMinN && pct >= askClkSkipPct && askClicks.clickNets(host, now) >= askClkMinNets
	if skip {
		out += " would_skip_clk=1"
	}
	return out, skip
}
