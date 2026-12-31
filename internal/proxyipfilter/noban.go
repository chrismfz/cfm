package proxyipfilter

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
)

// The ignore list (docs/ignore-list.md): the addresses this node never bans,
// and never challenges per IP, on its own initiative. Its sources are the
// node's own cfm.ignore (SetIgnoreFile), the IGNORE feeds (cfm.blocklists
// `NAME|IGNORE|…`, also written NOBAN; the fleet's is cfm-web's ignore.txt)
// and, for a while, the clients just unblocked (GraceUnblocked).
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

// UnblockGraceLabel names the unblock grace where a feed reads "feed:<NAME>".
const UnblockGraceLabel = "unblock grace"

// UnblockGrace is how long an unblocked client is on the ignore list: time to
// correct what got it banned (a mail program with the old password), which
// would ban it again within minutes. The minutes over the hour let an ignore
// or whitelist row that staff add right after the unblock arrive with the next
// hourly feed first.
const UnblockGrace = 65 * time.Minute

var (
	graceMu sync.Mutex
	graces  = map[string]time.Time{} // element (an IPv6 client's /64) -> its end
)

// GraceUnblocked puts the clients of ips on the ignore list for UnblockGrace.
// Every unblock path of the daemon calls it before it lifts the ban (the
// agent's, the API's, and force-unblock-ip for `cfm unblock`, which is another
// process). In memory only: a daemon restart ends it.
func GraceUnblocked(ips ...net.IP) {
	graceMu.Lock()
	defer graceMu.Unlock()
	until, added := now().Add(UnblockGrace), false
	for _, ip := range ips {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		// An IPv6 client's ban is its /64, and so is its unblock.
		p, grouped := ipkey.Prefix(a)
		elem := p.Addr().String()
		if grouped {
			elem = p.String()
		}
		graces[elem], added = until, true
	}
	if added {
		publishGraceLocked()
	}
}

// refreshGrace drops the graces that ended since.
func refreshGrace() {
	graceMu.Lock()
	defer graceMu.Unlock()
	t := now()
	for _, until := range graces {
		if !t.Before(until) {
			publishGraceLocked()
			return
		}
	}
}

func publishGraceLocked() {
	t := now()
	elems := make([]string, 0, len(graces))
	for e, until := range graces {
		if t.Before(until) {
			elems = append(elems, e)
		} else {
			delete(graces, e)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(elems) == 0 {
		delete(locals, UnblockGraceLabel)
	} else {
		locals[UnblockGraceLabel] = &source{label: UnblockGraceLabel, noban: true, grace: true, t: buildTable(elems)}
	}
	publishLocked()
}

// PrepareNoBanFeed builds one IGNORE feed's table (see PrepareFeed).
func PrepareNoBanFeed(name string, v4, v6 []string) PreparedFeed {
	return PreparedFeed{name: name, s: &source{label: "feed:" + name, noban: true, t: buildTable(v4, v6)}}
}

// NoBan returns the ignore list's sources ip is on ("cfm.ignore",
// "feed:<NAME>", "unblock grace"), nil for none.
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
// (firewall.SetClientNetExempt). The unblock grace is not asked: it holds the
// client's whole /64, so no address of it can bring the ban about, and as a
// guard it would make every counter and rate limit of that /64 count per
// address (firewall.CountKey): an anonymous unblock would free a client
// rotating inside it from the login limits.
func NoBanOverlaps(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	for _, s := range cur.Load().nobans {
		if !s.grace && s.t.overlaps(p) {
			return true
		}
	}
	return false
}
