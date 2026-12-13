// internal/webdetector/nginx_bridge_purge.go
//
// Force-unblock support for the OpenResty/Lua WAF planes.
//
// A blocklist/firewall unblock does NOT touch the WAF enforcement state that
// lives in the OpenResty layer: the Go-side per-IP challenge/block map, the
// per-IP entries in the `cfm_decisions` shared dict (throttle token buckets,
// decision cache, solved-ok touch, waf-push cooldown), and the per-IP country
// code in the `cfm_geocache` dict. A user can therefore stay stuck behind a
// challenge/throttle while every blocklist search for their IP comes back empty.
//
// ForceUnblock clears both: ClearIP() drops the Go-side challenge/block state,
// and purgeShared() calls the local nginx /cfm-admin/purge-ip endpoint (served
// by cfm_purge.lua) to delete the per-IP shared-dict keys. It also reports what
// it found, which doubles as the "was this IP actually being enforced, and
// why" signal surfaced in the unblock report / Slack notification.
package webdetector

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/edgeban"
	"cfm/internal/ttlban"
	"cfm/internal/unblock"
)

// nginxAdminHTTPPort returns the port the local nginx (openresty/cfm-edge) serves
// the /cfm-admin/* endpoints on. This is the web (edge) DNAT target, resolved
// through the same canonical helper the DNAT installers use (HTTP_PORT env
// override, default 9080) so purge always POSTs to the port DNAT points at.
func nginxAdminHTTPPort() int {
	if httpPort, _ := dnat.EffectiveTargetPorts(); httpPort > 0 && httpPort < 65536 {
		return httpPort
	}
	return 9080
}

// ForceUnblock clears every per-IP WAF plane for ip and reports what it cleared.
// It satisfies unblock.WAFCleaner. Best-effort and never panics.
func (b *NginxBridge) ForceUnblock(ip string) unblock.WAFResult {
	// The edge ban goes whatever the bridge's state: `cfm unblock` reaches
	// the daemon only through here.
	edgeban.Unban(ip)
	ttlban.ForgetClient(ip) // nor may a restart restore its TTL ban (nor its client's /64)
	if b == nil || !b.cfg.Enabled {
		return unblock.WAFResult{}
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return unblock.WAFResult{Err: "empty ip"}
	}

	var res unblock.WAFResult

	// 1) Snapshot the active Go-side verdict BEFORE clearing — this is the
	//    "why" (e.g. challenge because 403waf_flood). GetIPDecision returns
	//    "" when nothing is active or it has expired.
	if action, reason := b.GetIPDecision(ip); action != "" && action != "logonly" {
		res.Cleared = append(res.Cleared, unblock.WAFFinding{Plane: action, Detail: reason})
	}

	// 2) Drop the Go-side challenge/block state and notify the bridge socket.
	//    (The shared-dict ok-touch gate is cleared by purgeShared below. The
	//    in-memory okState bypass is only cleared by ClearIP when OkIPTTL==0;
	//    leaving it is harmless — it suppresses re-challenging, it never
	//    blocks.)
	//    First the ChallengeV2 rung marks (per-IP WAF / malpath, per-(ip,host)
	//    traffic rule): left behind, the client's next challenge within a
	//    mark's TTL would run at v2 again. Counted before ClearIP, which drops
	//    the malpath mark itself; ClearIP also ends a malpath challenge's
	//    clearance revocation and its v2-reject hold.
	if n := clearChallengeV2Marks(ip); n > 0 {
		res.Cleared = append(res.Cleared, unblock.WAFFinding{Plane: "challenge_v2_mark", Detail: fmt.Sprintf("%d mark(s)", n)})
	}
	b.ClearIP(ip)

	// 3) Purge the per-IP shared-dict caches inside nginx.
	purged, err := b.purgeShared(ip)
	res.Cleared = append(res.Cleared, purged...)
	if err != nil {
		res.Err = err.Error()
	}

	res.Found = len(res.Cleared) > 0
	return res
}

// purgeSharedResponse mirrors the JSON returned by cfm_purge.lua.
type purgeSharedResponse struct {
	IP      string         `json:"ip"`
	Deleted map[string]int `json:"deleted"`
	Scanned int            `json:"scanned"`
	Error   string         `json:"error,omitempty"`
}

// purgeShared calls the local nginx /cfm-admin/purge-ip endpoint, which deletes
// the per-IP keys from the cfm_decisions and cfm_geocache shared dicts and
// returns per-plane counts. Authenticated with the same bridge token nginx
// already trusts.
func (b *NginxBridge) purgeShared(ip string) ([]unblock.WAFFinding, error) {
	// Validate and canonicalise the IP up front. Besides rejecting junk, this
	// is a deliberate taint barrier: the value only ever leaves this function
	// as a request HEADER, never as part of the request URL/destination, and
	// the URL is a fixed loopback address — so there is no request-forgery
	// (SSRF) surface even though `ip` originates from request input.
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, fmt.Errorf("purge: invalid ip %q", ip)
	}

	endpoint := fmt.Sprintf("http://127.0.0.1:%d/cfm-admin/purge-ip", nginxAdminHTTPPort())
	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("purge build request: %w", err)
	}
	req.Header.Set("X-CFM-Purge-IP", parsed.String())
	if b.cfg.Token != "" {
		req.Header.Set("X-CFM-Token", b.cfg.Token)
	}

	// Dedicated short-timeout TCP client; b.client dials the unix socket and
	// must not be reused for the nginx admin port.
	hc := &http.Client{Timeout: 3 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("purge unreachable: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("purge http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var pr purgeSharedResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		return nil, fmt.Errorf("purge decode: %w", err)
	}
	if pr.Error != "" {
		return nil, fmt.Errorf("purge: %s", pr.Error)
	}

	// Map non-zero per-plane counts to findings. The plane names mirror the
	// shared-dict key namespaces in configs/lua/cfm_purge.lua.
	findings := make([]unblock.WAFFinding, 0, len(pr.Deleted))
	for _, plane := range []string{"throttle", "decision_cache", "geo", "ok_touch", "wafpush", "panel", "clearance_revoke"} {
		if n := pr.Deleted[plane]; n > 0 {
			detail := fmt.Sprintf("%d key", n)
			if n != 1 {
				detail += "s"
			}
			findings = append(findings, unblock.WAFFinding{Plane: plane, Detail: detail})
		}
	}
	return findings, nil
}
