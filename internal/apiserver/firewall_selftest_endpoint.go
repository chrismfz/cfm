// internal/apiserver/firewall_selftest_endpoint.go
//
// GET /api/v1/firewall/selftest — read-only diagnostics for the firewall backend.
// Surfaces the nftlib self-test: recent EnsureBase timings split into
// lock_wait / netlink / CLI, per-set feed-write sizes/errors, and `netlink` —
// counts, timeouts and the recent slow calls across every netlink call the
// backend makes. This is the live view for root-causing an nftlib slowdown
// (EnsureBase duration climbing over a run), stalled netlink reads, or a feed
// that fails to apply ("message too long"). Admin-only
// like the other global firewall routes; a scoped vhost token has no business
// with node-wide firewall internals. The exec-nft backend does not implement
// firewall.SelfTester, so there the endpoint reports available=false. Both
// engines add `host_probe` (firewall.HostProbeSnapshot): how many block /
// allow batches were planned from per-address kernel gets and how many read
// the whole set, with the last failed probe; a node whose bans keep falling
// back is paying a full set read per ban again. Both engines also add
// `frag6_guard` (frag6guard.Default): the CVE-2026-139281 guard's
// wanted state (FRAG6_GUARD), its state at the last minute's check
// (current / absent / not_current / stuck / unread), its drop count and the
// last error; absent from the answer when no guard manager runs.
// `icmp_err_guard` is the same for the CVE-2026-157840 guard
// (icmperrguard, ICMP_ERR_GUARD).

package apiserver

import (
	"encoding/json"
	"net/http"

	"cfm/internal/firewall"
	"cfm/internal/firewall/frag6guard"
	"cfm/internal/firewall/icmperrguard"
)

// RegisterFirewallSelfTest adds GET /api/v1/firewall/selftest.
func RegisterFirewallSelfTest(m *http.ServeMux, be firewall.Backend) {
	if m == nil {
		return
	}
	m.Handle("/api/v1/firewall/selftest", adminOnlyHandler(makeFirewallSelfTestHandler(be)))
}

func makeFirewallSelfTestHandler(be firewall.Backend) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		if be == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "no firewall backend"})
			return
		}
		engine := "unknown"
		if m, ok := be.(interface{ Engine() string }); ok {
			engine = m.Engine()
		}
		var out map[string]any
		if st, ok := be.(firewall.SelfTester); ok {
			out = map[string]any{
				"ok":         true,
				"available":  true,
				"selftest":   st.NftlibSelfTest(),
				"host_probe": firewall.HostProbeSnapshot(),
			}
		} else {
			out = map[string]any{
				"ok":         true,
				"available":  false,
				"engine":     engine,
				"note":       "self-test diagnostics are only recorded by the nftlib backend",
				"host_probe": firewall.HostProbeSnapshot(),
			}
		}
		if g, ok := frag6guard.Default.Snapshot(); ok {
			out["frag6_guard"] = g
		}
		if g, ok := icmperrguard.Default.Snapshot(); ok {
			out["icmp_err_guard"] = g
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}
