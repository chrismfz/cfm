// Package edgealone holds the addresses the edge has rules of its own for, on their
// way into the edge tables (internal/edgetables): the clients CFM leaves alone (this
// server's own addresses, IGNORE_IPS and IGNORE_NETS) and the trusted proxies. Who
// reads them hands them over here; internal/webdetector writes the file.
package edgealone

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
)

var (
	mu      sync.Mutex
	own     []netip.Prefix // nil: not handed over yet
	ignore  []netip.Prefix
	proxies []netip.Prefix
	version atomic.Uint64
)

// Version goes up when a list changed.
func Version() uint64 { return version.Load() }

func set(to *[]netip.Prefix, v []netip.Prefix) {
	slices.SortFunc(v, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	v = slices.Compact(v)
	mu.Lock()
	defer mu.Unlock()
	if *to != nil && slices.Equal(*to, v) {
		return
	}
	*to = v
	version.Add(1)
}

// SetOwn takes this server's own addresses. One that is no address is left out.
func SetOwn(ips []string) { set(&own, Prefixes(ips, nil)) }

// SetIgnore takes IGNORE_IPS and IGNORE_NETS (Prefixes), none of them included.
func SetIgnore(nets []netip.Prefix) { set(&ignore, append([]netip.Prefix{}, nets...)) }

// SetProxies takes the trusted proxies' ranges. No range is no news: the file that
// has them could not be read.
func SetProxies(nets []*net.IPNet) {
	if v := Prefixes(nil, nets); len(v) > 0 {
		set(&proxies, v)
	}
}

// Alone is every client left alone; false until both halves are known, for one alone
// would read as if the other were empty.
func Alone() ([]netip.Prefix, bool) {
	mu.Lock()
	defer mu.Unlock()
	if own == nil || ignore == nil {
		return nil, false
	}
	return slices.Concat(own, ignore), true
}

// Proxies is the trusted proxies' ranges; false when none were handed over.
func Proxies() ([]netip.Prefix, bool) {
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(proxies), proxies != nil
}

// Prefixes makes one list of addresses and networks, an IPv4-mapped one as IPv4.
// What has no such form (no address, a mask with holes, a mapped network wider than
// IPv4) is left out.
func Prefixes(ips []string, nets []*net.IPNet) []netip.Prefix {
	out := []netip.Prefix{}
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, n := range nets {
		if n == nil {
			continue
		}
		a, ok := netip.AddrFromSlice(n.IP)
		ones, bits := n.Mask.Size()
		if !ok || bits == 0 {
			continue
		}
		if a.Is4In6() && bits == 128 {
			ones -= 96
		}
		if p, err := a.Unmap().Prefix(ones); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Reset forgets everything (tests).
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	own, ignore, proxies = nil, nil, nil
	version.Add(1)
}
