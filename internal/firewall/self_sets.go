package firewall

import (
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"cfm/internal/firewall/feedutil"
)

// SelfSetElems is what self_v4/self_v6 hold, for both engines: loopback,
// link-local and each local address, as CIDRs with overlaps merged. The sets
// are interval sets, which refuse overlapping elements (a local link-local
// address lies inside fe80::/10), and both engines write each set in ONE
// transaction, which one refused element would fail whole.
func SelfSetElems(local []string) (v4, v6 []string) {
	v4 = []string{"127.0.0.0/8"}
	v6 = []string{"::1/128", "fe80::/10"}
	for _, s := range local {
		ip := net.ParseIP(s)
		switch {
		case ip == nil:
		case ip.To4() != nil:
			v4 = append(v4, ip.To4().String()+"/32")
		default:
			v6 = append(v6, ip.String()+"/128")
		}
	}
	return feedutil.NormalizeCIDRsV4(v4), feedutil.NormalizeCIDRsV6(v6)
}

// SameSetElems reports whether two element lists name the same addresses and
// prefixes, however each is spelled: nft prints a /32 element of an interval
// set as a bare address, and its own order. An element that does not parse
// (a range "a-b", junk) never matches, so the caller rewrites the set: an
// unreadable content must never read as "already right".
func SameSetElems(have, want []string) bool {
	a, okA := canonPrefixes(have)
	b, okB := canonPrefixes(want)
	if !okA || !okB || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func canonPrefixes(in []string) ([]string, bool) {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		var p netip.Prefix
		if strings.Contains(s, "/") {
			pp, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, false
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, false
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		k := p.String()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	sort.Strings(out)
	return out, true
}

// SelfSetSyncInterval is how often the daemon re-reads the local addresses
// and rewrites self_v4/self_v6 when they changed (SelfSetSyncer).
const SelfSetSyncInterval = time.Minute

// SelfSetRetryInterval spaces the retries of a failed write of unchanged
// addresses (the table is gone after `cfm disable`, every write fails and
// logs). A change of addresses is written at the next sync regardless.
const SelfSetRetryInterval = 10 * time.Minute

// SelfSetSyncer is a backend that keeps self_v4/self_v6 in step with the
// local addresses after EnsureBase. Both engines implement it.
//
// EnsureBase used to be the only writer, so an address that arrived after the
// daemon started never reached the sets: after the 2026-12-08 power cut,
// titan's cfm started before 84.54.49.200 was on its NIC, and with
// SMTP_BLOCK = 1 every site's SMTP to the server itself was rejected (the
// SMTP_ALLOWLOCAL accept matches daddr @self_v4) until a restart.
type SelfSetSyncer interface {
	// SyncSelfSets re-reads the local addresses and rewrites the sets (and
	// the edge's self-IP file, where the engine writes it) when they differ
	// from the ones last written, or when the last write failed. It reports
	// whether it wrote, and the addresses it found. A failed interface read
	// is an error and writes nothing (the sets keep what they hold).
	SyncSelfSets() (wrote bool, local []string, err error)
}

// SelfSetTracker remembers which local addresses self_v4/self_v6 were last
// written with, so a periodic sync costs one interface read when nothing
// changed, and a failed write is retried on the next sync. Its lock also
// keeps EnsureBase's write and a sync's write from interleaving.
type SelfSetTracker struct {
	mu      sync.Mutex
	written string // SelfSetKey of the last successful write; "" = none

	failedKey string    // SelfSetKey of the last failed write
	failedAt  time.Time // when it failed

	now func() time.Time // tests; nil = time.Now
}

// SelfSetKey is a canonical key for a list of local addresses (order and
// duplicates do not matter). It is never "".
func SelfSetKey(local []string) string {
	cp := append([]string(nil), local...)
	sort.Strings(cp)
	out := cp[:0]
	for i, s := range cp {
		if i > 0 && s == cp[i-1] {
			continue
		}
		out = append(out, s)
	}
	return "self:" + strings.Join(out, ",")
}

// Write runs write(local) under the tracker's lock when force is set, when
// local differs from what was last written, or when the last write failed
// (the same addresses again: at most every SelfSetRetryInterval). write
// reports whether the sets now hold local. Write reports whether write ran.
func (t *SelfSetTracker) Write(local []string, force bool, write func(local []string) bool) bool {
	key := SelfSetKey(local)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now
	if t.now != nil {
		now = t.now
	}
	if !force {
		if t.written == key {
			return false
		}
		if t.failedKey == key && now().Sub(t.failedAt) < SelfSetRetryInterval {
			return false
		}
	}
	if write(local) {
		t.written, t.failedKey = key, ""
	} else {
		t.written, t.failedKey, t.failedAt = "", key, now()
	}
	return true
}
