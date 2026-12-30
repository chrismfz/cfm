package main

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"cfm/internal/allowlist"
	"cfm/internal/proxyipfilter"
)

// ignoreSets is what cfm.ignore needs from the firewall backend.
type ignoreSets interface {
	AddIgnore(ip net.IP, ttl *time.Duration) error
	RemoveIgnore(ip net.IP) error
	AddIgnoreNet(cidr string, ttl *time.Duration) error
	RemoveIgnoreNet(cidr string) error
	ListSetElementsRaw(set string) ([]string, error)
}

// ignoreFile applies cfm.ignore, the node's own part of the ignore list
// (docs/ignore-list.md). Two readers get it: the daemon's memory
// (proxyipfilter.SetIgnoreFile), which every automatic ban and per-IP
// challenge asks, and nft's ignore_* sets, which nothing drops or accepts on;
// the kernel autoblock, the TTL-ban restore and the /64 guard read those too.
// The daemon's tick loop is its one caller.
type ignoreFile struct {
	be     ignoreSets
	logf   func(format string, args ...any)
	now    func() time.Time
	seen   map[string]ignoreLine // by element
	absent int                   // checks in a row that found no file
}

// ignoreLine is one element of the file.
type ignoreLine struct {
	proxyipfilter.IgnoreEntry
	spec  string // "perm", "ttl=…", "until=…", as written
	inNFT bool   // written there by this process
}

func newIgnoreFile(be ignoreSets, logf func(string, ...any)) *ignoreFile {
	return &ignoreFile{be: be, logf: logf, now: time.Now, seen: map[string]ignoreLine{}}
}

// readIgnoreFile parses cfm.ignore into one line per element (of two for the
// same one, the longer), without what the list never takes: a network that is
// too wide, an until= that has passed, a time that does not parse (it would
// make the line permanent). A ttl= runs from now. An absent file is
// an empty one.
func readIgnoreFile(path string, now time.Time, logf func(string, ...any)) ([]ignoreLine, error) {
	entries, _, err := allowlist.ReadEntriesFromFile(context.Background(), path, allowlist.ReadOptions{})
	if err != nil {
		return nil, err
	}
	var out []ignoreLine
	at := map[string]int{}
	for _, e := range entries {
		p, ok := ignorePrefix(e)
		if !ok || e.Over(now) {
			continue
		}
		if e.BadOption != "" {
			logf("[ignore] %s line %d: %s: %q is not a valid until=2027-06-30T00:00:00Z or ttl=12h: line skipped", path, e.Line, e.Token, e.BadOption)
			continue
		}
		if proxyipfilter.IgnoreTooWide(p) {
			logf("[ignore] %s line %d: %s is wider than /%d (IPv6: /%d): skipped", path, e.Line, e.Token, proxyipfilter.IgnoreMinBits4, proxyipfilter.IgnoreMinBits6)
			continue
		}
		l := ignoreLine{IgnoreEntry: proxyipfilter.IgnoreEntry{Elem: ignoreElem(p)}, spec: "perm"}
		switch {
		case e.Until != nil:
			l.spec, l.Until = "until="+e.Until.UTC().Format(time.RFC3339), *e.Until
		case e.TTL != nil:
			l.spec, l.Until = "ttl="+e.TTL.String(), now.Add(*e.TTL)
		}
		if k, dup := at[l.Elem]; dup {
			if l.outlives(out[k]) {
				out[k] = l
			}
			continue
		}
		at[l.Elem] = len(out)
		out = append(out, l)
	}
	return out, nil
}

func (l ignoreLine) over(now time.Time) bool { return !l.Until.IsZero() && !now.Before(l.Until) }

// outlives: l is in force at least as long as o.
func (l ignoreLine) outlives(o ignoreLine) bool {
	return l.Until.IsZero() || !o.Until.IsZero() && !l.Until.Before(o.Until)
}

// due says whether the file is to be applied: its watcher saw a change, or it
// is gone (which the watcher does not report) at two checks in a row, for an
// editor that replaces the file may leave none for a moment.
func (f *ignoreFile) due(path string, changed bool) bool {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		f.absent++
		return f.absent == 2
	}
	f.absent = 0
	return changed
}

// apply makes memory and nft follow the file, a removed line included. A file
// that cannot be read changes nothing.
func (f *ignoreFile) apply(path string) {
	now := f.now()
	lines, err := readIgnoreFile(path, now, f.logf)
	if err != nil {
		f.logf("[ignore] cannot read %s, the list stays as it was: %v", path, err)
		return
	}
	next := map[string]ignoreLine{}
	var list []proxyipfilter.IgnoreEntry
	for _, l := range lines {
		// The same line as before keeps its clock (a ttl= runs from when this
		// daemon first read it) and needs no second nft write.
		if old, ok := f.seen[l.Elem]; ok && old.spec == l.spec {
			l = old
		}
		next[l.Elem] = l
		if !l.over(now) {
			list = append(list, l.IgnoreEntry)
		}
	}
	proxyipfilter.SetIgnoreFile(list) // before nft: it is what the bans ask

	// nft refuses a network inside another one of the same set: the wider
	// answers for both.
	want := map[string]bool{}
	for _, e := range list {
		if !coveredByNet(next, e.Elem, now) {
			want[e.Elem] = true
		}
	}
	held := f.prune(want) // first: a widened network overlaps the old one
	for _, e := range list {
		l := next[e.Elem]
		if !want[e.Elem] {
			l.inNFT = false
		} else if !l.inNFT {
			if err := f.add(l, held[e.Elem], now); err != nil {
				f.logf("[ignore] nft: %s: %v", e.Elem, err)
			} else {
				l.inNFT = true
			}
		}
		next[e.Elem] = l
	}
	f.seen = next
}

// coveredByNet: elem is a network inside a wider listed one that lasts at
// least as long.
func coveredByNet(lines map[string]ignoreLine, elem string, now time.Time) bool {
	p, err := netip.ParsePrefix(elem)
	if err != nil {
		return false // an address: its set takes it beside any network
	}
	for k, w := range lines {
		wp, err := netip.ParsePrefix(k)
		if err == nil && wp.Bits() < p.Bits() && wp.Contains(p.Addr()) && !w.over(now) && w.outlives(lines[elem]) {
			return true
		}
	}
	return false
}

// add writes l to its set; an element already held goes first, or it would
// keep the time it had.
func (f *ignoreFile) add(l ignoreLine, held bool, now time.Time) error {
	var ttl *time.Duration
	if !l.Until.IsZero() {
		ttl = allowlist.DurationFromEntryNow(allowlist.Entry{Until: &l.Until}, now)
	}
	if a, err := netip.ParseAddr(l.Elem); err == nil {
		ip := net.IP(a.AsSlice())
		if held {
			if err := f.be.RemoveIgnore(ip); err != nil {
				return err
			}
		}
		return f.be.AddIgnore(ip, ttl)
	}
	if held {
		if err := f.be.RemoveIgnoreNet(l.Elem); err != nil {
			return err
		}
	}
	return f.be.AddIgnoreNet(l.Elem, ttl)
}

// prune takes out of the ignore_* sets what is not wanted there, also what an
// earlier daemon left (the sets outlive a restart), and returns what of the
// wanted they hold.
func (f *ignoreFile) prune(want map[string]bool) map[string]bool {
	held := map[string]bool{}
	for _, set := range []string{"ignore_v4", "ignore_v6", "ignore_v4_nets", "ignore_v6_nets"} {
		elems, err := f.be.ListSetElementsRaw(set)
		if err != nil {
			f.logf("[ignore] cannot read %s, nothing removed from it: %v", set, err)
			continue
		}
		hosts := !strings.HasSuffix(set, "_nets")
		for _, e := range elems {
			var err error
			if a, perr := netip.ParseAddr(e); perr == nil && hosts {
				if want[a.Unmap().String()] {
					held[a.Unmap().String()] = true
					continue
				}
				err = f.be.RemoveIgnore(net.IP(a.AsSlice()))
			} else if perr == nil {
				// A one-address network, from a daemon that wrote it as one:
				// it goes to the address set now.
				err = f.be.RemoveIgnoreNet(netip.PrefixFrom(a, a.BitLen()).String())
			} else if p, perr := netip.ParsePrefix(e); perr == nil {
				if want[ignoreElem(p.Masked())] {
					held[ignoreElem(p.Masked())] = true
					continue
				}
				err = f.be.RemoveIgnoreNet(e)
			} else {
				continue // a range: never written from this file
			}
			if err != nil {
				f.logf("[ignore] %s stays in %s: %v", e, set, err)
				continue
			}
			f.logf("[ignore] %s removed from %s: cfm.ignore does not have it there any more", e, set)
		}
	}
	return held
}

// ignorePrefix is an entry's address or network.
func ignorePrefix(e allowlist.Entry) (netip.Prefix, bool) {
	if e.Kind == allowlist.KindCIDR {
		p, err := netip.ParsePrefix(e.CIDR)
		return p.Masked(), err == nil
	}
	a, ok := netip.AddrFromSlice(e.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// ignoreElem writes a one-address network as the address.
func ignoreElem(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().Unmap().String()
	}
	return p.String()
}
