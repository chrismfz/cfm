package frag6guard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// CheckInterval is how often the daemon re-reads the guard.
const CheckInterval = time.Minute

// Manager keeps the kernel in step with cfm.conf's FRAG6_GUARD: installed and
// current while it is on, absent while it is off. One goroutine (Run) does
// every write; SetEnabled only records the wanted state and wakes it.
type Manager struct {
	ops  Ops
	logf func(format string, args ...any)

	mu        sync.Mutex
	enabled   bool
	known     bool // SetEnabled ran at least once
	lastDrops uint64
	haveDrops bool
	// confirmed: this process has seen the guard current (a read, or its
	// own install). Until then an unreadable state still installs it.
	confirmed bool
	// lastErr / lastErrAt rate-limit a repeated failure line.
	lastErr   string
	lastErrAt time.Time

	wake chan struct{}
}

// NewManager returns a Manager that writes with ops and logs with logf.
func NewManager(ops Ops, logf func(format string, args ...any)) *Manager {
	return &Manager{ops: ops, logf: logf, wake: make(chan struct{}, 1)}
}

// SetEnabled records the wanted state (each config load calls it) and asks Run
// to act on it now.
func (m *Manager) SetEnabled(on bool) {
	m.mu.Lock()
	m.enabled, m.known = on, true
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run acts on the wanted state now and then every interval until ctx ends.
// Nothing is written before the first SetEnabled: an unread config must not
// remove a guard a previous daemon installed.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

// errRepeat is how often the same failure is logged again.
const errRepeat = time.Hour

// logErr logs a failure, once per errRepeat while it stays the same.
func (m *Manager) logErr(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	m.mu.Lock()
	skip := msg == m.lastErr && time.Since(m.lastErrAt) < errRepeat
	if !skip {
		m.lastErr, m.lastErrAt = msg, time.Now()
	}
	m.mu.Unlock()
	if !skip {
		m.logf("%s", msg)
	}
}

func (m *Manager) clearErr() {
	m.mu.Lock()
	m.lastErr = ""
	m.mu.Unlock()
}

// Check does one pass: install or repair (on), remove (off), and logs what
// changed and how many fragments the guard has dropped since the last pass.
func (m *Manager) Check(ctx context.Context) {
	m.mu.Lock()
	on, known := m.enabled, m.known
	m.mu.Unlock()
	if !known {
		return
	}
	if !on {
		act, err := Remove(ctx, m.ops)
		switch {
		case err != nil:
			m.logErr("[frag6guard] FRAG6_GUARD=0 but the guard could not be removed: %v", err)
			return
		case act == ActionRemoved:
			m.logf("[frag6guard] removed inet %s (FRAG6_GUARD=0): IPv6 fragments behind extension headers reach conntrack reassembly again (CVE-2026-139281 on an unpatched kernel)", Table)
		}
		m.clearErr()
		m.mu.Lock()
		m.haveDrops, m.confirmed = false, false
		m.mu.Unlock()
		return
	}
	act, st, err := Ensure(ctx, m.ops)
	if err != nil {
		m.mu.Lock()
		confirmed := m.confirmed
		m.mu.Unlock()
		if !errors.Is(err, ErrUnread) || confirmed {
			m.logErr("[frag6guard] %v", err)
			return
		}
		// Never confirmed in this process and the state is unreadable (a
		// kernel that answers the netlink dumps differently, an LSM that
		// denies the read): install anyway. Script replaces only the guard's
		// own table in one transaction, so a blind write cannot duplicate or
		// damage anything, and a node must not stay exposed because a READ
		// failed. Once confirmed, an unread state writes nothing.
		if rerr := m.ops.Run(ctx, Script()); rerr != nil {
			m.logErr("[frag6guard] %v; installing it blind failed too: %v", err, rerr)
			return
		}
		m.logf("[frag6guard] installed inet %s without a readable state (%v): IPv6 fragments behind extension headers are dropped before conntrack reassembly (CVE-2026-139281 mitigation)", Table, err)
		m.clearErr()
		m.mu.Lock()
		m.confirmed, m.lastDrops, m.haveDrops = true, 0, true
		m.mu.Unlock()
		return
	}
	m.clearErr()
	switch act {
	case ActionInstalled:
		m.logf("[frag6guard] installed inet %s (prerouting priority %d): IPv6 fragments behind extension headers are dropped before conntrack reassembly (CVE-2026-139281 mitigation)", Table, Priority)
	case ActionReplaced:
		m.logf("[frag6guard] replaced inet %s: it was not the current guard (chain_ok=%t rules=%d tagged=%d counter=%t)", Table, st.ChainOK, st.Rules, st.TaggedRules, st.CounterPresent)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.confirmed = true
	if act != ActionNone {
		// A fresh table starts its counter at 0.
		m.lastDrops, m.haveDrops = 0, true
		return
	}
	if m.haveDrops && st.Drops > m.lastDrops {
		m.logf("[frag6guard] dropped %d IPv6 fragment(s) behind extension headers since the last check (%d since the guard was installed)", st.Drops-m.lastDrops, st.Drops)
	} else if !m.haveDrops && st.Drops > 0 {
		m.logf("[frag6guard] the guard has dropped %d IPv6 fragment(s) behind extension headers since it was installed", st.Drops)
	}
	m.lastDrops, m.haveDrops = st.Drops, true
}
