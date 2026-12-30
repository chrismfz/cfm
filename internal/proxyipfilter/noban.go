package proxyipfilter

import (
	"net/netip"
	"strings"
)

// NOBAN feeds (cfm.blocklists `NAME|NOBAN|…`; docs/noban-feeds.md): the
// addresses this node never bans, and never challenges per IP, on its own
// initiative. It is what an ALLOW feed gives such an address without its
// `accept`: the port policy, the BLOCK and CHALLENGE feeds, a manual ban, the
// WAF and the vhost challenges apply to it as to anyone. So a NOBAN source is
// neither an allow (it cancels no block) nor a block.

// PrepareNoBanFeed builds one NOBAN feed's table (see PrepareFeed).
func PrepareNoBanFeed(name string, v4, v6 []string) PreparedFeed {
	return PreparedFeed{name: name, s: &source{label: "feed:" + name, noban: true, t: buildTable(v4, v6)}}
}

// NoBan returns the NOBAN feeds ip is on, nil for none.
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

// NoBanOverlaps reports whether a NOBAN feed lists any address of p: an IPv6
// client's /64 ban must not take a listed neighbour with it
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
