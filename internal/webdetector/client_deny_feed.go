package webdetector

// The client denies the edge may decide itself (G4 of cfm-edge NATIVE-GEO.md).
//
// An operator's country / ASN / ip deny (fppolicy.go, ClientPolicy) is
// enforced on the decision path: each request that misses the edge's decision
// cache asks the daemon. That is the wrong side for the flood the deny is
// armed against, and a daemon that does not answer lets it through. The edge
// has the client's country and ASN itself now, so GET /nginx/clientdeny hands
// each worker the live denies (its Lua from before 2026-12-29 only; now the
// edge has them in its file, edge_tables.go) and cfm-edge matches
// them.
//
// [webdetector] EDGE_CLIENT_DENY:
//   enforce (default)  a match at the edge is the 403; without one, or in any
//                      doubt, the daemon is asked as before.
//   log                shadow: the daemon decides, the edge counts how its own
//                      answer compares with the decision's policy_deny.
//   off                the edge gets no list.
//
// Only a deny is handed over. It wins over every challenge tier (policyRank),
// so "a live deny covers this client" needs none of them.

import (
	"encoding/json"
	"hash/fnv"
	"net/http"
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
// is the default; one it does not know only compares (the daemon decides).
func SetEdgeClientDenyMode(s string) {
	m := strings.ToLower(strings.TrimSpace(s))
	switch m {
	case "log", "enforce", "off":
	case "":
		m = clientDenyModeDefault
	default:
		logging.Logf("[fppolicy] EDGE_CLIENT_DENY = %q is none of enforce, log, off: comparing only (log)", m)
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

// clientDenies is the feed. Every target carries its expiry (Unix seconds, 0:
// until disarmed), so an entry ends on time at an edge that cannot ask.
type clientDenies struct {
	Mode string `json:"mode"`
	// Set names this set of denies: a decision carries the same value
	// (policy_set), and the edge compares only when it holds that set.
	Set     string           `json:"set"`
	Country map[string]int64 `json:"country,omitempty"`
	ASN     map[string]int64 `json:"asn,omitempty"`
	Net     map[string]int64 `json:"net,omitempty"`
}

// clientDeniesLocked reads the denies out of the policy store, expired ones
// too: a set keeps its name while time passes. Caller holds at least RLock.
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

// noteClientDeniesLocked keeps the feed and its name next to the policies.
// Caller holds mu for writing.
func noteClientDeniesLocked() {
	fpPolicies.gen++
	d := clientDeniesLocked()
	if len(d.Country)+len(d.ASN)+len(d.Net) > 0 {
		b, err := json.Marshal(d) // maps marshal sorted
		if err != nil {
			fpPolicies.denies = clientDenies{}
			return
		}
		h := fnv.New64a()
		_, _ = h.Write(b)
		d.Set = strconv.FormatUint(h.Sum64(), 16)
	}
	fpPolicies.denies = d // replaced, never changed: a reader may keep it
}

// clientDenySet names the denies a decision was made with, for the edge's
// comparison; "" when there is nothing to compare.
func clientDenySet() string {
	if edgeClientDenyMode() != "log" {
		return ""
	}
	fpPolicies.mu.RLock()
	defer fpPolicies.mu.RUnlock()
	return fpPolicies.denies.Set
}

// handleClientDeny serves the live denies to the edge's workers, which ask
// every few seconds:
//
//	GET /nginx/clientdeny[?set=<the set the worker holds>&mode=<its mode>]
//	→ {"mode":"log|enforce|off","set":"…","country":{"XX":0},"asn":{"64500":1766700000},"net":{"192.0.2.0/24":0}}
//	→ {"same":true} when it holds that already
//	→ {"wait":true} until the first policy pull since the daemon's start: the
//	  store is memory only, and "none armed" would disarm the edge's list
//
// The edge applies IGNORE_IPS / IGNORE_NETS and WAF_TEST_IPS itself
// (cfm_selfip, cfm_bridge_cfg). A host bypass is a function here and cannot be
// listed: with one, the edge gets no list and the daemon decides.
func (b *NginxBridge) handleClientDeny(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	d := clientDenies{Mode: edgeClientDenyMode()}
	if b.hostBypassFunc != nil {
		d.Mode = "off"
	}
	wait := false
	if d.Mode != "off" {
		fpPolicies.mu.RLock()
		held := fpPolicies.denies
		wait = fpPolicies.enabled && fpPolicies.lastSet.IsZero()
		fpPolicies.mu.RUnlock()
		d.Set, d.Country, d.ASN, d.Net = held.Set, liveDenies(held.Country), liveDenies(held.ASN), liveDenies(held.Net)
	}
	var out any = d
	if q := r.URL.Query(); q.Has("set") && q.Get("set") == d.Set && q.Get("mode") == d.Mode {
		out = map[string]bool{"same": true}
	}
	if wait {
		out = map[string]bool{"wait": true}
	}
	body, err := json.Marshal(out)
	if err != nil {
		http.Error(w, "marshal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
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
