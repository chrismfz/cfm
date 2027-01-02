// internal/webdetector/nginx_bridge_purge.go
//
// Force-unblock support for the edge Lua WAF planes.
//
// A blocklist/firewall unblock does NOT touch the WAF enforcement state that
// lives in the edge layer: the Go-side per-IP challenge/block map, the
// per-IP entries in the `cfm_decisions` shared dict (decision cache, solved-ok
// touch, waf-push cooldown). A user can therefore stay stuck behind a challenge
// while every blocklist search for their IP comes back empty.
//
// ForceUnblock clears both: ClearIP() drops the Go-side challenge/block state,
// and purgeShared() has the edge forget it: cfm-edge what it keeps itself, and
// cfm_purge.lua its keys in the shared dict. It also reports what
// it found, which doubles as the "was this IP actually being enforced, and
// why" signal surfaced in the unblock report / Slack notification.
package webdetector

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/edgeban"
	"cfm/internal/edgenative"
	"cfm/internal/ttlban"
	"cfm/internal/unblock"
)

// nginxAdminHTTPPort returns the port the local nginx (cfm-edge) serves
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

	// 3) Purge what the edge keeps per IP.
	purged, err := b.purgeShared(ip)
	res.Cleared = append(res.Cleared, purged...)
	if err != nil {
		res.Err = err.Error()
	}

	res.Found = len(res.Cleared) > 0
	return res
}

// purgeSharedResponse is the JSON of cfm_purge.lua, and of cfm-edge (stats.rs `forget`).
type purgeSharedResponse struct {
	IP      string         `json:"ip"`
	Deleted map[string]int `json:"deleted"`
	Scanned int            `json:"scanned"`
	Error   string         `json:"error,omitempty"`
}

// purgeShared forgets ip at the edge, in both of its memories, and returns what was there:
//
//   - cfm-edge's own (what the daemon was told of a client's WAF hits), which its cfm_stats forgets at a POST, without Lua;
//   - the keys of CFM's Lua in the cfm_decisions shared dict, by /cfm-admin/purge-ip (cfm_purge.lua). It goes when that dict does.
//
// Each is asked whatever became of the other, and what went wrong with either is said. A cfm-edge from before this takes no notice of
// the first: cfm_purge.lua tells it of every unblock too.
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
	deleted, err := b.purgeAt(edgenative.LivePath, parsed, true)
	dict, err2 := b.purgeAt("/cfm-admin/purge-ip", parsed, false)
	if deleted == nil {
		deleted = map[string]int{}
	}
	for plane, n := range dict {
		deleted[plane] += n
	}

	// Map non-zero per-plane counts to findings. The plane names mirror the
	// shared-dict key namespaces in configs/lua/cfm_purge.lua.
	findings := make([]unblock.WAFFinding, 0, len(deleted))
	for _, plane := range []string{"decision_cache", "ok_touch", "wafpush", "panel"} {
		if n := deleted[plane]; n > 0 {
			detail := fmt.Sprintf("%d key", n)
			if n != 1 {
				detail += "s"
			}
			if plane == "wafpush" {
				// cfm-edge counts these, and says only that there were some
				detail = "a WAF hit lately"
			}
			findings = append(findings, unblock.WAFFinding{Plane: plane, Detail: detail})
		}
	}
	return findings, errors.Join(err, err2)
}

// purgeAt asks one of the two. Authenticated with the same bridge token the edge already trusts. native: cfm-edge's own, and an answer that
// is not one of these, by an older cfm-edge or config, is no error.
func (b *NginxBridge) purgeAt(path string, ip net.IP, native bool) (map[string]int, error) {
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", nginxAdminHTTPPort(), path), nil)
	if err != nil {
		return nil, fmt.Errorf("purge build request: %w", err)
	}
	req.Header.Set("X-CFM-Purge-IP", ip.String())
	if b.cfg.Token != "" {
		req.Header.Set("X-CFM-Token", b.cfg.Token)
	}

	// Dedicated short-timeout TCP client for the nginx admin port: both are over before `cfm unblock` gives up (5 s).
	wait := 3 * time.Second
	if native {
		wait = time.Second
	}
	hc := &http.Client{Timeout: wait, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("purge unreachable: %w", err)
	}
	defer resp.Body.Close()
	// (an older config hands the address to the daemon's own pages)
	if native && resp.Header.Get("X-CFM-Native") == "" {
		return nil, nil
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("purge %s http %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var pr purgeSharedResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		return nil, fmt.Errorf("purge %s decode: %w", path, err)
	}
	if pr.Error != "" {
		return nil, fmt.Errorf("purge: %s", pr.Error)
	}
	return pr.Deleted, nil
}
