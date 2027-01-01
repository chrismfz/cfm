package webdetector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"cfm/internal/firewall"
)

// The daemon asks its own challenge page through the edge (internal/dnat/panel_front_door.go): it gets the page
// although 127.0.0.1 is ignored, and no clearance. Anybody else of these is treated as before.
func TestChallengePage_FrontDoorQuestion(t *testing.T) {
	srv := NewChallengeServer(nil)
	srv.SetIPIgnore(func(ip string) bool { return ip == "127.0.0.1" }, false)
	useClearanceBridgeToken(t, unitTestBridgeSecret)
	t.Setenv("CFM_CHALLENGE_SECRET", "front-door-test-secret")
	if err := srv.Start(context.Background(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})
	base := "http://" + srv.httpLn.Addr().String()
	for _, tc := range []struct {
		name, ip, ua, port string
		page               bool
	}{
		{"the question", "127.0.0.1", firewall.PanelFrontDoorBrowserUA, "2083", true},
		{"its address, another program", "127.0.0.1", "Mozilla/5.0", "2083", false},
		{"not on a panel port", "127.0.0.1", firewall.PanelFrontDoorBrowserUA, "", false},
	} {
		// more often than the page's rate limit lets one address
		for i := range rlPageBurst + 10 {
			req, _ := http.NewRequest(http.MethodGet, base+challengePath+"?next=%2F", nil)
			req.Header.Set("X-Real-IP", tc.ip)
			req.Header.Set("CF-Connecting-IP", tc.ip)
			req.Header.Set("User-Agent", tc.ua)
			req.Header.Set("X-Forwarded-Host", "127.0.0.1")
			if tc.port != "" {
				req.Header.Set("X-CFM-Panel-Port", tc.port)
			}
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			cleared := strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), "cfm_clearance")
			if tc.page && (resp.StatusCode != 200 || cleared || !strings.Contains(string(b), "</html>")) {
				t.Fatalf("%s, time %d: status %d, cleared %v, %d bytes", tc.name, i, resp.StatusCode, cleared, len(b))
			}
			if !tc.page {
				if resp.StatusCode != http.StatusSeeOther || !cleared {
					t.Fatalf("%s: status %d, cleared %v", tc.name, resp.StatusCode, cleared)
				}
				break
			}
		}
	}
}
