package webdetector

// The edge tables (internal/edgetables; cfm-edge NATIVE-TABLES.md): one file
// with every list the edge needs, for cfm-edge itself to answer from. Nothing
// else tells it: the Lua that polled this bridge for them is gone, and so are
// the routes it asked (edge-native/0007-edge-lists).
//
// A write that fails (a full disk) goes to a second file in /run, which
// cfm-edge reads too and prefers while it is the newer (`spare=`): an unblock
// must reach the edge then too. (Restarted while the disk is still full, the daemon
// goes on from the older file until its first reconcile of the bans: one lifted
// meanwhile is back for those seconds.)
//
// Where each list lives: edge_ban_feed.go, client_deny_feed.go, fppolicy.go,
// vhost_lockdown.go, clearance_revoke.go, ua_emergency.go; the clients left alone and
// the trusted proxies: internal/edgealone.
//
// A source that cannot answer yet (the edge bans before their first
// reconcile, the policies before the first pull) keeps what the file had, with
// the time it was last confirmed: a daemon's restart empties nothing.

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/edgealone"
	"cfm/internal/edgeban"
	"cfm/internal/edgegeo"
	"cfm/internal/edgetables"
	"cfm/internal/logging"
	"cfm/internal/sslcollector"
)

const (
	edgeTablesLook  = time.Second
	edgeTablesRenew = time.Minute // written again with nothing changed: the daemon is there
	// A write is followed by this many times its own duration without one, so
	// a very long list never costs more than ~2 % of a core.
	edgeTablesRest = 50
)

// edgeTablesState is the file as this process last left it: one for all
// bridges, since a config reload's new bridge goes on from the old one's.
type edgeTablesState struct {
	mu          sync.Mutex
	path        string
	last        *edgetables.Tables // nil: none, or not usable
	file        []byte
	failed      string // the last error logged, without its temp file's name
	spareFailed bool
	left        int // entries without a form in the file, as last logged
}

var edgeTables edgeTablesState

// edgeTablesSpare: where the file goes while it cannot be written in its place
// ("" in the tests: nowhere).
var edgeTablesSpare = edgetables.SparePath

// edgeTablesWanted: there is an edge to read them (a seam for tests).
var edgeTablesWanted = func() bool {
	_, err := os.Stat(edgegeo.EdgeBin)
	return err == nil
}

// edgeTablesAddrs: whether cfm-edge knows the lists of addresses, the installed one and
// the running one, which may be older (an upgrade that did not restart it). One from
// before them refuses a file that has them: its workers keep the last, and a new worker has
// no list at all. (A seam for tests.)
var edgeTablesAddrs = func() bool {
	if !edgeHasAddrs(edgegeo.EdgeBin) {
		return false
	}
	pid, err := os.ReadFile(edgePidFile)
	n, _ := strconv.Atoi(strings.TrimSpace(string(pid)))
	if errors.Is(err, os.ErrNotExist) || err == nil && n <= 0 {
		return true // it does not run
	}
	exe := fmt.Sprintf("%s/%d/exe", edgeProcRoot, n)
	if _, serr := os.Stat(exe); err == nil && errors.Is(serr, os.ErrNotExist) {
		return true // nor does it with an old pid file
	}
	return err == nil && edgeHasAddrs(exe)
}

// Where the running cfm-edge says who it is (vars for tests).
var (
	edgePidFile  = "/run/cfm-edge/cfm-edge.pid"
	edgeProcRoot = "/proc"
)

// edgeHasAddrs looks for the function in a binary, again only when it is another file.
func edgeHasAddrs(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	edgeAddrsMu.Lock()
	defer edgeAddrsMu.Unlock()
	for _, s := range edgeAddrsSeen {
		if s.fi != nil && os.SameFile(fi, s.fi) && fi.ModTime().Equal(s.fi.ModTime()) && fi.Size() == s.fi.Size() {
			return s.has
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	has := bytes.Contains(b, []byte("cfm_tables_addr_v1"))
	edgeAddrsSeen[0], edgeAddrsSeen[1] = edgeAddrs{fi, has}, edgeAddrsSeen[0]
	return has
}

type edgeAddrs struct {
	fi  os.FileInfo
	has bool
}

var (
	edgeAddrsMu   sync.Mutex
	edgeAddrsSeen [2]edgeAddrs // the installed binary and the running one, when they are two
)

// edgeTablesMark names the content without building it: equal marks, equal
// lists (an extension of a revocation by less than a minute aside, which the
// next renewal carries).
type edgeTablesMark struct {
	bans       uint64
	banMode    string
	banOK      bool
	policies   uint64
	policiesOK bool
	denyMode   string
	hostBypass bool
	bypass     uint64
	revoked    uint64
	lockdown   uint64
	ua         string
	alone      uint64
	addrs      bool
}

// runEdgeTables keeps the file current while this bridge serves.
func (b *NginxBridge) runEdgeTables(ctx context.Context) {
	path := defaultStatePath(edgetables.FileName)
	t := time.NewTicker(edgeTablesLook)
	defer t.Stop()
	var mark edgeTablesMark
	var wrote, rest time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Before(rest) {
			continue
		}
		if !edgeTablesWanted() {
			continue
		}
		m := b.edgeTablesMark()
		if m == mark && now.Sub(wrote) < edgeTablesRenew {
			continue
		}
		if !b.writeEdgeTables(ctx, path, m, now) {
			rest = now.Add(10 * time.Second)
			continue
		}
		mark, wrote = m, now
		rest = now.Add(edgeTablesRest * time.Since(now))
	}
}

// edgeTablesMark reads where every list is now.
func (b *NginxBridge) edgeTablesMark() edgeTablesMark {
	m := edgeTablesMark{alone: edgealone.Version(), addrs: edgeTablesAddrs(), denyMode: edgeClientDenyMode(), hostBypass: b.hostBypassFunc != nil, bypass: b.bypassVer.Load()}

	// The version before the state and, in collectEdgeTables, the list: a ban
	// made meanwhile moves the next mark.
	m.bans, m.banMode = edgeban.Version(), edgeban.EdgeMode()
	m.banOK = !edgeBanWaits(edgeban.Default())

	fpPolicies.mu.RLock()
	m.policies = fpPolicies.gen
	m.policiesOK = !fpPolicies.enabled || !fpPolicies.lastSet.IsZero()
	fpPolicies.mu.RUnlock()

	b.mu.RLock()
	m.revoked = b.clrRevokeVer
	b.mu.RUnlock()

	b.lockdown.mu.RLock()
	m.lockdown = b.lockdown.gen
	b.lockdown.mu.RUnlock()

	if b.ListUAEmergency != nil {
		var ua []string
		for _, r := range b.ListUAEmergency() {
			ua = append(ua, r.UA+"\x00"+r.Action+"\x00"+strconv.FormatInt(r.ExpiresAt.Unix(), 10))
		}
		slices.Sort(ua)
		m.ua = strings.Join(ua, "\x00")
	}
	return m
}

// edgeBanWaits: the store has not reconciled since the daemon's start, so
// nothing is known of the bans either way.
func edgeBanWaits(s *edgeban.Store) bool {
	return edgeban.Enabled() && (s == nil || (!s.Ready() && !s.Cleared()))
}

// collectEdgeTables reads every list. prev fills in for a source that cannot
// answer yet.
func (b *NginxBridge) collectEdgeTables(m edgeTablesMark, prev *edgetables.Tables, now time.Time) *edgetables.Tables {
	if prev == nil {
		prev = &edgetables.Tables{}
	}
	at := now.Unix()
	head := func(mode edgetables.Mode) edgetables.Head { return edgetables.Head{Mode: mode, Confirmed: at} }
	t := &edgetables.Tables{Written: at, Bans: prev.Bans, Denies: prev.Denies, Policies: prev.Policies, Alone: prev.Alone, Proxies: prev.Proxies}
	if v, ok := edgealone.Alone(); ok {
		t.Alone = &edgetables.Nets{Head: head(edgetables.Enforce), Nets: v}
	}
	if v, ok := edgealone.Proxies(); ok {
		t.Proxies = &edgetables.Nets{Head: head(edgetables.Enforce), Nets: v}
	}

	if !m.addrs {
		t.Alone, t.Proxies = nil, nil
	}

	if m.banOK {
		until, _ := b.edgeBanCurrent(edgeBanFeedMax)
		t.Bans = &edgetables.Addrs{Head: head(edgetables.ModeOf(m.banMode)), Until: until}
	}
	if m.policiesOK {
		mode := edgetables.Enforce
		fps := map[string]edgetables.Policy{}
		fpPolicies.mu.RLock()
		held := fpPolicies.denies
		if !fpPolicies.enabled {
			mode = edgetables.Off
		} else {
			for id, p := range fpPolicies.byID {
				if fpPolicies.allow[id] || !livePolicyAt(p, now) {
					continue
				}
				v := edgetables.Policy{Action: p.Action, Confirm: p.Confirm}
				if !p.ExpiresAt.IsZero() {
					v.Until = max(p.ExpiresAt.Unix(), 1)
				}
				fps[id] = v
			}
		}
		fpPolicies.mu.RUnlock()
		t.Policies = &edgetables.Policies{Head: head(mode), ByID: fps}

		d := &edgetables.Denies{Head: head(edgetables.ModeOf(m.denyMode))}
		if m.hostBypass { // the edge cannot see one: the daemon decides
			d.Mode = edgetables.Off
		}
		if d.Mode != edgetables.Off {
			d.Country, d.ASN, d.Net = liveDenies(held.Country), liveDenies(held.ASN), liveDenies(held.Net)
		}
		t.Denies = d
	} else {
		// The switches are this daemon's even while the policies are the last
		// one's: the deny mode, and the fingerprints no policy may touch.
		if t.Denies != nil {
			d := *t.Denies
			d.Mode = edgetables.ModeOf(m.denyMode)
			if m.hostBypass {
				d.Mode = edgetables.Off
			}
			t.Denies = &d
		}
		if t.Policies != nil {
			p := *t.Policies
			p.ByID = maps.Clone(p.ByID)
			fpPolicies.mu.RLock()
			maps.DeleteFunc(p.ByID, func(id string, _ edgetables.Policy) bool { return fpPolicies.allow[id] })
			fpPolicies.mu.RUnlock()
			t.Policies = &p
		}
	}

	t.Lockdown = &edgetables.Hosts{Head: head(edgetables.Enforce), Until: map[string]int64{}}
	b.lockdown.mu.RLock()
	for h, u := range b.lockdown.until {
		if now.Before(u) {
			t.Lockdown.Until[h] = u.Unix()
		}
	}
	b.lockdown.mu.RUnlock()

	t.Revoked = &edgetables.Addrs{Head: head(edgetables.Enforce), Until: map[string]int64{}}
	b.mu.RLock()
	for ip, u := range b.clrRevoked {
		if u.After(now) {
			t.Revoked.Until[ip] = u.Add(time.Second - 1).Unix()
		}
	}
	b.mu.RUnlock()

	if b.ListUAEmergency != nil {
		t.UA = &edgetables.UARules{Head: head(edgetables.Enforce), Rules: map[string]edgetables.UARule{}}
		for _, r := range b.ListUAEmergency() {
			t.UA.Rules[r.UA] = edgetables.UARule{Action: r.Action, Until: max(r.ExpiresAt.Unix(), 1)}
		}
	}
	return t
}

func livePolicyAt(p FingerprintPolicy, now time.Time) bool {
	return p.ExpiresAt.IsZero() || p.ExpiresAt.After(now)
}

// writeEdgeTables builds and writes the file; false when it could not.
func (b *NginxBridge) writeEdgeTables(ctx context.Context, path string, m edgeTablesMark, now time.Time) bool {
	s := &edgeTables
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return false // a successor writes now
	}
	if s.path != path {
		// The first write of this process: go on from the file on disk.
		s.path, s.last, s.file = path, nil, nil
		if old, err := os.ReadFile(path); err == nil {
			if t, err := edgetables.Decode(old); err == nil {
				s.last, s.file = t, old
			} else {
				logging.Logf("[edge-tables] %s: %v; made anew", path, err)
			}
		}
		old, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".edge-tables-*"))
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
	t := b.collectEdgeTables(m, s.last, now)
	if s.last != nil {
		t.Seq = s.last.Seq
	}
	file, left := t.Encode()
	if s.file == nil || !edgetables.SameLists(file, s.file) {
		t.Seq++
		file, left = t.Encode()
	}
	if left != s.left {
		s.left = left
		if left > 0 {
			logging.Logf("[edge-tables] %d entries have no form in the file and are left out", left)
		}
	}
	if err := installEdgeTables(path, file); err != nil {
		if why := errCause(err); s.failed != why {
			s.failed = why
			logging.Logf("[edge-tables] cannot write: %v; writing %s until it can", err, cmp.Or(edgeTablesSpare, "nothing"))
		}
		if edgeTablesSpare == "" {
			return false
		}
		if err := installEdgeTables(edgeTablesSpare, file); err != nil {
			if !s.spareFailed {
				logging.Logf("[edge-tables] cannot write that either: %v: cfm-edge goes on with the last lists", err)
			}
			s.spareFailed = true
			return false
		}
		s.spareFailed = false
		s.last, s.file = t, file
		return true
	}
	if s.failed != "" {
		s.spareFailed = false
		if edgeTablesSpare != "" {
			_ = os.Remove(edgeTablesSpare) // the older of the two from now on
		}
		s.failed = ""
		logging.Logf("[edge-tables] written again")
	}
	s.last, s.file = t, file
	return true
}

// errCause is err without its path: a temp file's name is another each time.
func errCause(err error) string {
	var p *os.PathError
	var l *os.LinkError
	switch {
	case errors.As(err, &p):
		return p.Op + ": " + p.Err.Error()
	case errors.As(err, &l):
		return l.Op + ": " + l.Err.Error()
	}
	return err.Error()
}

// installEdgeTables replaces the file in one step: root:cfm 0640, for it holds
// visitors' addresses. No fsync: a file a crash cut short fails its checksum
// and is written again within a second of the next start.
func installEdgeTables(path string, file []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".edge-tables-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(file)
	if err == nil {
		if gid := sslcollector.CfmGroupID(); gid > 0 {
			_ = f.Chown(-1, gid)
		}
		err = f.Chmod(0o640)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
