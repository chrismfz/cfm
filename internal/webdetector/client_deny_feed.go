package webdetector

// The client denies the edge may decide itself (G4 of cfm-edge NATIVE-GEO.md).
//
// An operator's country / ASN / ip deny (fppolicy.go, ClientPolicy) is
// enforced on the decision path: each request that misses the edge's decision
// cache asks the daemon. That is the wrong side for the flood the deny is
// armed against, and a daemon that does not answer lets it through. The edge
// has the client's country and ASN itself now, and the live denies in the edge
// tables (edge_tables.go), so cfm-edge matches them.
//
// [webdetector] EDGE_CLIENT_DENY:
//   enforce (default)  a match at the edge is the 403; without one, or in any
//                      doubt, the daemon is asked as before.
//   log, off           the daemon decides; the edge's list says so.
//
// Only a deny is handed over. It wins over every challenge tier (policyRank),
// so "a live deny covers this client" needs none of them.

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

// Enforce since the fleet's comparison (2026-12-25: 178 both deny, 0 only one).
const clientDenyModeDefault = "enforce"

var clientDenyMode atomic.Pointer[string]

// SetEdgeClientDenyMode applies [webdetector] EDGE_CLIENT_DENY. An empty value
// is the default; with one it does not know the daemon decides (log).
func SetEdgeClientDenyMode(s string) {
	m := strings.ToLower(strings.TrimSpace(s))
	switch m {
	case "log", "enforce", "off":
	case "":
		m = clientDenyModeDefault
	default:
		logging.Logf("[fppolicy] EDGE_CLIENT_DENY = %q is none of enforce, log, off: the daemon decides (log)", m)
		m = "log"
	}
	clientDenyMode.Store(&m)
}

func edgeClientDenyMode() string {
	if p := clientDenyMode.Load(); p != nil {
		return *p
	}
	return clientDenyModeDefault
}

// clientDenies are the armed denies. Every target carries its expiry (Unix
// seconds, 0: until disarmed), so an entry ends on time at the edge.
type clientDenies struct {
	Country, ASN, Net map[string]int64
}

// clientDeniesLocked reads the denies out of the policy store, expired ones
// too (liveDenies). Caller holds at least RLock.
func clientDeniesLocked() clientDenies {
	d := clientDenies{Country: map[string]int64{}, ASN: map[string]int64{}, Net: map[string]int64{}}
	if !fpPolicies.enabled {
		return d
	}
	add := func(m map[string]int64, key string, p FingerprintPolicy) {
		if p.Action != "deny" {
			return
		}
		var exp int64
		if !p.ExpiresAt.IsZero() {
			exp = max(p.ExpiresAt.Unix(), 1)
		}
		// One target twice (a bare IPv6 address and its /64): the longer.
		if old, ok := m[key]; ok && (old == 0 || exp != 0 && exp < old) {
			return
		}
		m[key] = exp
	}
	for cc, p := range fpPolicies.byCountry {
		add(d.Country, cc, p)
	}
	for n, p := range fpPolicies.byASN {
		add(d.ASN, strconv.FormatUint(n, 10), p)
	}
	for _, e := range fpPolicies.byIP {
		add(d.Net, e.prefix.String(), e.p)
	}
	return d
}

// noteClientDeniesLocked keeps the denies next to the policies.
// Caller holds mu for writing.
func noteClientDeniesLocked() {
	fpPolicies.gen++
	fpPolicies.denies = clientDeniesLocked() // replaced, never changed: a reader may keep it
}

func liveDenies(m map[string]int64) map[string]int64 {
	now := time.Now().Unix()
	out := make(map[string]int64, len(m))
	for k, exp := range m {
		if exp == 0 || exp > now {
			out[k] = exp
		}
	}
	return out
}
