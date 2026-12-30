package proxyipfilter

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The ignore list (docs/ignore-list.md): the addresses this node never bans,
// and never challenges per IP, on its own initiative. Its sources are the
// node's own cfm.ignore (SetIgnoreFile) and the IGNORE feeds (cfm.blocklists
// `NAME|IGNORE|…`, also written NOBAN; the fleet's is cfm-web's ignore.txt).
// It is what an ALLOW gives such an address without its `accept`: the port
// policy, the BLOCK and CHALLENGE feeds, a manual ban, the WAF and the vhost
// challenges apply to it as to anyone. So a source of it is neither an allow
// (it cancels no block) nor a block. [global] IGNORE_IPS / IGNORE_NETS is
// another, stronger list: it skips the WAF and every challenge too.

// IgnoreFileLabel names cfm.ignore where a feed reads "feed:<NAME>".
const IgnoreFileLabel = "cfm.ignore"

// The widest network the ignore list takes. A 0.0.0.0/0 line would end every
// automatic ban of the node, a feed's on every node that pulls it.
const IgnoreMinBits4, IgnoreMinBits6 = 8, 16

// IgnoreTooWide reports whether p is wider than that.
func IgnoreTooWide(p netip.Prefix) bool {
	if p.Addr().Unmap().Is4() {
		return p.Bits() < IgnoreMinBits4
	}
	return p.Bits() < IgnoreMinBits6
}

// IgnoreEntry is one line of cfm.ignore: an address or a network, and when it
// ends (zero: never).
type IgnoreEntry struct {
	Elem  string
	Until time.Time
}

var (
	ignoreMu    sync.Mutex
	ignoreLines []IgnoreEntry // cfm.ignore, from the last SetIgnoreFile
)

// SetIgnoreFile replaces cfm.ignore's addresses. An entry whose time ends
// later leaves at the next minute refresh (StartLocalRefresh).
func SetIgnoreFile(entries []IgnoreEntry) {
	ignoreMu.Lock()
	defer ignoreMu.Unlock()
	ignoreLines = append([]IgnoreEntry(nil), entries...)
	publishIgnoreLocked()
}

// refreshIgnoreFile drops the entries that ended since.
func refreshIgnoreFile() {
	ignoreMu.Lock()
	defer ignoreMu.Unlock()
	t := now()
	for _, e := range ignoreLines {
		if e.ended(t) {
			publishIgnoreLocked()
			return
		}
	}
}

func (e IgnoreEntry) ended(t time.Time) bool { return !e.Until.IsZero() && !t.Before(e.Until) }

func publishIgnoreLocked() {
	t := now()
	var live []IgnoreEntry
	var elems []string
	for _, e := range ignoreLines {
		if !e.ended(t) {
			live = append(live, e)
			elems = append(elems, e.Elem)
		}
	}
	ignoreLines = live
	mu.Lock()
	defer mu.Unlock()
	if len(elems) == 0 {
		delete(locals, IgnoreFileLabel)
	} else {
		locals[IgnoreFileLabel] = &source{label: IgnoreFileLabel, noban: true, t: buildTable(elems)}
	}
	publishLocked()
}

// PrepareNoBanFeed builds one IGNORE feed's table (see PrepareFeed).
func PrepareNoBanFeed(name string, v4, v6 []string) PreparedFeed {
	return PreparedFeed{name: name, s: &source{label: "feed:" + name, noban: true, t: buildTable(v4, v6)}}
}

// NoBan returns the ignore list's sources ip is on ("cfm.ignore",
// "feed:<NAME>"), nil for none.
func NoBan(ip string) []string {
	snap := cur.Load()
	if len(snap.nobans) == 0 {
		return nil
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return nil
	}
	a = a.Unmap()
	var out []string
	for _, s := range snap.nobans {
		if s.t.contains(a) {
			out = append(out, s.label)
		}
	}
	return out
}

// NoBanOverlaps reports whether the ignore list holds any address of p: an
// IPv6 client's /64 ban must not take a listed neighbour with it
// (firewall.SetClientNetExempt).
func NoBanOverlaps(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	for _, s := range cur.Load().nobans {
		if s.t.overlaps(p) {
			return true
		}
	}
	return false
}
