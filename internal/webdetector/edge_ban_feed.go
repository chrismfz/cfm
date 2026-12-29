package webdetector

import (
	"net/netip"
	"sort"

	"cfm/internal/edgeban"
	"cfm/internal/firewall"
	"cfm/internal/proxyipfilter"
)

// The edge bans the edge gets, in the edge tables (edge_tables.go): the store's
// web-related and manual bans, not fleet feeds or cfm.deny.

// edgeBanFeedMax bounds the list. With 7-day WAF bans the busiest nodes hold
// 36 000–58 000 (2026-11-25).
const edgeBanFeedMax = 200000

// EdgeBanStatus is the edge-ban part of the bridge status (cfm debug, the
// admin API). How many requests a ban refused at the edge: edge_health
// `native-tables`.
type EdgeBanStatus struct {
	Enabled   bool   `json:"enabled"`
	Mode      string `json:"mode"`
	Ready     bool   `json:"ready"`
	Cleared   bool   `json:"cleared"` // nft unreadable: the edge was told to drop its copy
	Store     int    `json:"store"`
	Published int    `json:"published"` // in the file the edge answers from (edge_tables.go)
	// The rest of nft's IP filter for a proxied client (internal/proxyipfilter):
	// its modes, would-block / blocked / allowed counts and each source's size.
	ProxiedIPFilter map[string]any `json:"proxied_ipfilter"`
}

// edgeBanCurrent is the list the edge must hold now: every address the store
// answers banned, less IGNORE_IPS (the decision path skips those too), with
// its expiry in unix seconds (0 = permanent); capped at capN (the longest
// bans kept), with how many were left out.
func (b *NginxBridge) edgeBanCurrent(capN int) (map[string]int64, int) {
	items := edgeban.List()
	if len(items) > capN {
		// Over the cap, keep the longest bans: permanent first, then the
		// latest expiry (address order would drop a whole storm of new bans).
		// Many manual permanent bans can thus crowd out fresh autoblocks.
		sort.SliceStable(items, func(a, c int) bool {
			ea, ec := items[a].Expires, items[c].Expires
			if ea.IsZero() != ec.IsZero() {
				return ea.IsZero()
			}
			if ea.Equal(ec) {
				return items[a].IP < items[c].IP // List is unordered: ties stay deterministic
			}
			return ea.After(ec)
		})
	}
	cur := make(map[string]int64, min(len(items), capN))
	truncated := 0
	for _, it := range items {
		if b.edgeBanSkipped(it.IP) {
			continue
		}
		if len(cur) >= capN {
			truncated++
			continue
		}
		cur[it.IP] = edgeBanExp(it)
	}
	return cur, truncated
}

// edgeBanSkipped reports whether the list leaves k out although the store
// bans it: IGNORE_IPS (the decision path skips those too), and for an IPv6
// client /64 ban, IGNORE_IPS / IGNORE_NETS and the trusted proxies touching
// any of it (the address check cannot read a prefix).
func (b *NginxBridge) edgeBanSkipped(k string) bool {
	if b.bypassed(k) {
		return true
	}
	if p, err := netip.ParsePrefix(k); err == nil && firewall.ClientNetExempted(p) != "" {
		return true
	}
	return false
}

// edgeBanExp is an item's expiry on the wire: unix seconds, 0 permanent.
func edgeBanExp(it edgeban.Item) int64 {
	if it.Expires.IsZero() {
		return 0
	}
	return it.Expires.Unix()
}

// EdgeBanStatus reports the edge-ban feed (zero value without a bridge).
func (b *NginxBridge) EdgeBanStatus() EdgeBanStatus {
	st := EdgeBanStatus{Enabled: edgeban.Enabled(), Mode: edgeban.EdgeMode(), ProxiedIPFilter: proxyipfilter.Stats()}
	if s := edgeban.Default(); s != nil {
		st.Ready = s.Ready()
		st.Cleared = s.Cleared()
		st.Store = s.Len()
	}
	if b == nil {
		return st
	}
	edgeTables.mu.Lock()
	defer edgeTables.mu.Unlock()
	if t := edgeTables.last; t != nil && t.Bans != nil {
		st.Published = len(t.Bans.Until)
	}
	return st
}
