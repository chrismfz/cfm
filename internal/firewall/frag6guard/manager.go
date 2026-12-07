package frag6guard

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// CheckInterval is how often the daemon re-reads the guard.
const CheckInterval = time.Minute

// ConfigWait is how long Run waits for the first config load before it acts
// on the default (on): a node whose cfm.conf does not parse must not sit
// without the guard, silently.
const ConfigWait = 2 * time.Minute

// errRepeat is how often the same failure line is logged again.
const errRepeat = time.Hour

// Manager keeps the kernel in step with cfm.conf's FRAG6_GUARD: installed and
// current while it is on, absent while it is off. One goroutine (Run) does
// every write; SetEnabled only records the wanted state and wakes it.
type Manager struct {
	ops  Ops
	logf func(format string, args ...any)
	now  func() time.Time

	mu      sync.Mutex
	started time.Time
	enabled bool
	known   bool // SetEnabled ran at least once
	// usingDefault: no config arrived within ConfigWait, so the guard runs on
	// its default (on). Logged once.
	usingDefault bool
	lastDrops    uint64
	haveDrops    bool
	// confirmed: this process has seen the guard current (a read, or its own
	// install). Until then an unreadable state still installs it.
	confirmed bool
	// wroteLast: the previous pass installed or replaced the guard. A read
	// that is still not current right after a write is a kernel that does not
	// answer as expected: stuck holds that state, and nothing is rewritten
	// until the state changes (no delete/re-add every minute).
	wroteLast bool
	stuck     *State
	lastErr   string
	lastErrAt time.Time
	snap      Snapshot

	wake chan struct{}
}

// Snapshot is the guard's last known state, for status surfaces.
type Snapshot struct {
	// Wanted: "on", "off", "on (default: no cfm.conf loaded)" or "" before
	// the first decision.
	Wanted string `json:"wanted"`
	// State: "current", "absent", "not_current", "stuck" (not current right
	// after an install; not rewritten), "unread" or "" before the first check.
	State     string    `json:"state"`
	Drops     uint64    `json:"drops"`
	Rules     int       `json:"rules"`
	ChainOK   bool      `json:"chain_ok"`
	LastCheck time.Time `json:"last_check,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

// NewManager returns a Manager that writes with ops and logs with logf.
func NewManager(ops Ops, logf func(format string, args ...any)) *Manager {
	return &Manager{ops: ops, logf: logf, now: time.Now, wake: make(chan struct{}, 1)}
}

// SetEnabled records the wanted state (each config load calls it) and asks Run
// to act on it now.
func (m *Manager) SetEnabled(on bool) {
	m.mu.Lock()
	m.enabled, m.known, m.usingDefault = on, true, false
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Snapshot returns the last pass's view of the guard.
func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap
}

// Run acts on the wanted state now and then every interval until ctx ends.
// Before the first SetEnabled it writes nothing (a config about to say 0 must
// not see the guard installed first), until ConfigWait passes: then it acts on
// the default, on.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	m.mu.Lock()
	if m.started.IsZero() {
		m.started = m.now()
	}
	m.mu.Unlock()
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

// Check does one pass: install or repair (on), remove (off), and logs what
// changed and how many fragments the guard has dropped since the last pass.
func (m *Manager) Check(ctx context.Context) {
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	defer func() {
		for _, l := range logs {
			m.logf("%s", l)
		}
	}()

	m.mu.Lock()
	if m.started.IsZero() {
		m.started = m.now()
	}
	on, known := m.enabled, m.known
	if !known {
		if m.now().Sub(m.started) < ConfigWait {
			m.mu.Unlock()
			return
		}
		on = true
		if !m.usingDefault {
			m.usingDefault = true
			logf("[frag6guard] no cfm.conf loaded %s after start: acting on FRAG6_GUARD's default (on)", ConfigWait)
		}
	}
	wanted := "off"
	switch {
	case !known:
		wanted = "on (default: no cfm.conf loaded)"
	case on:
		wanted = "on"
	}
	m.mu.Unlock()

	if !on {
		m.checkOff(ctx, logf)
		return
	}
	m.checkOn(ctx, wanted, logf)
}

func (m *Manager) checkOff(ctx context.Context, logf func(string, ...any)) {
	act, err := Remove(ctx, m.ops)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.Wanted, m.snap.LastCheck = "off", m.now()
	if err != nil {
		m.snap.State, m.snap.LastError = "unread", err.Error()
		m.errLocked(logf, "[frag6guard] FRAG6_GUARD=0 but the guard could not be removed: %v", err)
		return
	}
	if act == ActionRemoved {
		logf("[frag6guard] removed %s %s (FRAG6_GUARD=0): IPv6 fragments behind extension headers reach conntrack reassembly again (CVE-2026-139281 on an unpatched kernel)", Family, Table)
	}
	m.snap = Snapshot{Wanted: "off", State: "absent", LastCheck: m.now()}
	m.lastErr, m.haveDrops, m.confirmed, m.wroteLast, m.stuck = "", false, false, false, nil
}

func (m *Manager) checkOn(ctx context.Context, wanted string, logf func(string, ...any)) {
	st, rerr := m.ops.Read(ctx)

	m.mu.Lock()
	confirmed, wroteLast, stuck := m.confirmed, m.wroteLast, m.stuck
	m.snap.Wanted, m.snap.LastCheck = wanted, m.now()
	m.mu.Unlock()

	if rerr != nil {
		m.mu.Lock()
		m.snap.State, m.snap.LastError = "unread", rerr.Error()
		m.mu.Unlock()
		if confirmed {
			m.errMsg(logf, "[frag6guard] state unread, nothing changed: %v", rerr)
			return
		}
		// Never confirmed in this process and the state is unreadable (a
		// kernel that answers the netlink dumps differently, an LSM that
		// denies the read): install anyway. Script replaces only the guard's
		// own table in one transaction, so a blind write cannot duplicate or
		// damage anything, and a node must not stay exposed because a READ
		// failed. Once confirmed, an unread state writes nothing.
		if err := m.ops.Run(ctx, Script()); err != nil {
			m.errMsg(logf, "[frag6guard] state unread (%v) and installing it blind failed: %v", rerr, err)
			return
		}
		logf("[frag6guard] installed %s %s without a readable state (%v): IPv6 fragments behind extension headers are dropped before conntrack reassembly (CVE-2026-139281 mitigation)", Family, Table, rerr)
		m.mu.Lock()
		m.lastErr, m.confirmed, m.wroteLast, m.lastDrops, m.haveDrops = "", true, true, 0, true
		m.mu.Unlock()
		return
	}

	m.mu.Lock()
	m.snap.Rules, m.snap.ChainOK, m.snap.Drops, m.snap.LastError = st.Rules, st.ChainOK, st.Drops, ""
	m.mu.Unlock()

	if !st.Current() {
		if (stuck != nil && *stuck == st) || wroteLast {
			m.mu.Lock()
			s := st
			m.stuck, m.wroteLast, m.snap.State = &s, false, "stuck"
			// Logged when it gets stuck, then once an hour while it stays.
			m.errLocked(logf, "[frag6guard] the guard is not current right after it was written (chain_ok=%t rules=%d tagged=%d counter=%t): not rewriting it until that changes; check `nft list table %s %s`", st.ChainOK, st.Rules, st.TaggedRules, st.CounterPresent, Family, Table)
			m.mu.Unlock()
			return
		}
	}

	act, err := Apply(ctx, m.ops, st)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.snap.State, m.snap.LastError = "not_current", err.Error()
		if !st.TablePresent {
			m.snap.State = "absent"
		}
		m.errLocked(logf, "[frag6guard] %v", err)
		return
	}
	m.lastErr, m.stuck, m.confirmed = "", nil, true
	m.wroteLast = act != ActionNone
	m.snap.State = "current"
	switch act {
	case ActionInstalled:
		logf("[frag6guard] installed %s %s (prerouting priority %d): IPv6 fragments behind extension headers are dropped before conntrack reassembly (CVE-2026-139281 mitigation)", Family, Table, Priority)
	case ActionReplaced:
		logf("[frag6guard] replaced %s %s: it was not the current guard (chain_ok=%t rules=%d tagged=%d counter=%t)", Family, Table, st.ChainOK, st.Rules, st.TaggedRules, st.CounterPresent)
	}
	if act != ActionNone {
		// A fresh table starts its counter at 0.
		m.lastDrops, m.haveDrops, m.snap.Drops = 0, true, 0
		return
	}
	if m.haveDrops && st.Drops > m.lastDrops {
		logf("[frag6guard] dropped %d IPv6 fragment(s) behind extension headers since the last check (%d since the guard was installed)", st.Drops-m.lastDrops, st.Drops)
	} else if !m.haveDrops && st.Drops > 0 {
		logf("[frag6guard] the guard has dropped %d IPv6 fragment(s) behind extension headers since it was installed", st.Drops)
	}
	m.lastDrops, m.haveDrops = st.Drops, true
}

// errMsg queues a failure line, once per errRepeat while it stays the same.
func (m *Manager) errMsg(logf func(string, ...any), format string, args ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errLocked(logf, format, args...)
}

func (m *Manager) errLocked(logf func(string, ...any), format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if msg == m.lastErr && m.now().Sub(m.lastErrAt) < errRepeat {
		return
	}
	m.lastErr, m.lastErrAt = msg, m.now()
	logf("%s", msg)
}

var (
	defaultMu  sync.Mutex
	defaultMgr *Manager
)

// SetDefault registers the daemon's Manager for status surfaces.
func SetDefault(m *Manager) {
	defaultMu.Lock()
	defaultMgr = m
	defaultMu.Unlock()
}

// DefaultSnapshot returns the registered Manager's snapshot, ok=false when no
// Manager runs in this process (the one-shot CLI).
func DefaultSnapshot() (Snapshot, bool) {
	defaultMu.Lock()
	m := defaultMgr
	defaultMu.Unlock()
	if m == nil {
		return Snapshot{}, false
	}
	return m.Snapshot(), true
}
