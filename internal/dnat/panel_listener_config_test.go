package dnat

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestPanelListenerConfig_HasLuaGuardAndNoDefaultBypass(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := string(b)
	if strings.Count(s, "server {") < 3 {
		t.Fatalf("expected server blocks")
	}
	for _, tok := range []string{"set $cfm_panel_challenge_mode", "access_by_lua_file /var/lib/cfm/lua/cfm_panel.lua", "set $cfm_pass \"\";"} {
		if !strings.Contains(s, tok) {
			t.Fatalf("missing token %q", tok)
		}
	}
}

func TestPanelListenerConfig_TLSListenersHavePlainHTTPHelpAndHSTS(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := string(b)
	for listenPort, publicPort := range map[string]string{
		"12083": "2083",
		"12087": "2087",
		"12096": "2096",
		"12222": "2222",
	} {
		listen := "listen " + listenPort + " ssl;"
		start := strings.Index(s, listen)
		if start < 0 {
			t.Fatalf("missing TLS listener %s", listen)
		}
		block := s[start:]
		if next := strings.Index(block[len(listen):], "server {"); next > 0 {
			block = block[:len(listen)+next]
		}
		for _, tok := range []string{
			`add_header Strict-Transport-Security "max-age=86400" always;`,
			`error_page 497 = @cfm_plain_http_panel_https;`,
			`location @cfm_plain_http_panel_https {`,
			`access_by_lua_block { return; }`,
			`add_header Refresh "3; url=https://$host:` + publicPort + `$request_uri" always;`,
			`background:#0b1020`,
			`border-top-color:#4da3ff`,
			`Redirecting to the secure URL in 3 seconds...`,
		} {
			if !strings.Contains(block, tok) {
				t.Fatalf("TLS listener %s missing token %q", listenPort, tok)
			}
		}
	}
}

func TestPanelListenerConfig_HasExactDecideLocationAndDoesNotFallThroughToRootProxy(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := string(b)

	exact := "location = /__cfm_panel_decide"
	root := "location / { proxy_pass http"
	if !strings.Contains(s, exact) {
		t.Fatalf("missing exact location block %q", exact)
	}
	if strings.Contains(s, "location /__cfm_panel_decide") {
		t.Fatalf("found non-exact decide location; this can route via generic location /")
	}

	exactCount := strings.Count(s, exact)
	rootCount := strings.Count(s, root)
	if exactCount == 0 || exactCount != rootCount {
		t.Fatalf("expected matching exact/root locations per server block, got exact=%d root=%d", exactCount, rootCount)
	}
	const expectedPanelListenerCount = 7
	if exactCount != expectedPanelListenerCount {
		t.Fatalf("expected exact decide location for all panel listeners, got exact=%d want=%d", exactCount, expectedPanelListenerCount)
	}

	searchFrom := 0
	for i := 0; i < exactCount; i++ {
		exactAt := strings.Index(s[searchFrom:], exact)
		if exactAt < 0 {
			t.Fatalf("could not locate exact location occurrence %d", i+1)
		}
		exactAt += searchFrom
		rootAt := strings.Index(s[exactAt:], root)
		if rootAt < 0 {
			t.Fatalf("missing root proxy location after exact decide location occurrence %d", i+1)
		}
		rootAt += exactAt
		if exactAt > rootAt {
			t.Fatalf("exact decide location must appear before root proxy in each server block (occurrence %d)", i+1)
		}
		searchFrom = rootAt + len(root)
	}
}

// withoutSolvedPort is the configuration with `cfm_flow solved <port>;` without its port, which EachPortNamesItself looks at.
func withoutSolvedPort(b []byte) string {
	return regexp.MustCompile(`cfm_flow solved \d+;`).ReplaceAllString(string(b), "cfm_flow solved;")
}

// Each listener names its own port, to cfm-edge (the clearance's scope) and to the proxy: with an address of the configuration's own no step that did not run keeps
// anybody out of the panel. What an address changes next to a variable is set back: cPanel's `Location` and its TLS sessions stay as they were. And where the Lua of the
// server does not run, cfm-edge does nothing either.
func TestPanelListenerConfig_EachPortNamesItself(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	blocks := strings.Split(string(b), "\nserver {")[1:]
	if len(blocks) != 7 {
		t.Fatalf("%d listeners", len(blocks))
	}
	if !strings.Contains(string(b), "map $server_port $cfm_panel_mode {\n    default compare;\n    include /etc/cfm-edge/cfm-panel.con[f];\n}") {
		t.Error("who decides is not by the listener's port, compared where nothing says otherwise")
	}
	for _, s := range blocks {
		listen := strings.Fields(s[strings.Index(s, "listen "):])[1]
		port := strings.TrimPrefix(strings.TrimSuffix(listen, ";"), "1")
		origin := "http"
		if strings.Contains(s, "listen 1"+port+" ssl;") {
			origin = "https"
		}
		origin += "://127.0.0.1:" + port
		if strings.Count(s, "\n    cfm_flow panel "+port+" $cfm_panel_mode;\n") != 1 || strings.Count(s, "cfm_flow panel") != 1 {
			t.Errorf("%s: no cfm_flow panel with its own port", port)
		}
		if !strings.Contains(s, `set $cfm_panel_origin "`+origin+`";`) {
			t.Errorf("%s: the Lua has another address", port)
		}
		n := 0
		for _, line := range strings.Split(s, "\n") {
			own := "cfm_flow off; access_by_lua_block"
			// where a solved challenge's cookie comes from
			if strings.Contains(line, "location = /__cfm_challenge {") || strings.Contains(line, "location = /__cfm_verify {") {
				own = "cfm_flow solved " + port + "; access_by_lua_block"
			}
			if strings.Contains(line, "access_by_lua_block { return; }") && !strings.Contains(line, own) {
				t.Errorf("%s: a location of the edge's own without `%s`: %.80s", port, own, line)
			}
			if !strings.Contains(line, "proxy_pass ") || strings.Contains(line, "proxy_pass http://cfm_challenge;") {
				continue
			}
			n++
			if !strings.Contains(line, "proxy_pass "+origin+";") || !strings.Contains(line, "proxy_redirect ") || strings.HasPrefix(origin, "https") != strings.Contains(line, "proxy_ssl_session_reuse off;") {
				t.Errorf("%s: %.200s", port, line)
			}
		}
		if want := map[bool]int{true: 1, false: 2}[port == "2222"]; n != want {
			t.Errorf("%s: %d ways to the panel, want %d", port, n, want)
		}
	}
}

func assertPanelLuaBridgeContract(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("../../configs/lua/cfm_panel.lua")
	if err != nil {
		t.Fatalf("read lua: %v", err)
	}
	s := string(b)
	for _, tok := range []string{
		// The selftest hook deliberately probes the raw token file on disk
		// (install preflight), so the path constant must stay.
		`local _BRIDGE_TOKEN_FILE = "/var/lib/cfm/lua/cfm_bridge_token.lua"`,
		// Token and bridge config are read via the canonical cached
		// accessor (which owns the /var/lib/cfm/lua/cfm_bridge_*.lua
		// paths), not inline per-request loadfile copies — see
		// configs/lua/cfm_bridge_cfg.lua.
		`pcall(require, "cfm_bridge_cfg")`,
		`panel_bridge_cfg = bc.get()`,
		`local tok, terr = bc.token()`,
		`panel_bridge_token = tok`,
	} {
		if !strings.Contains(s, tok) {
			t.Fatalf("missing bridge-file contract token %q", tok)
		}
	}

	// The accessor module must keep owning the canonical paths the daemon
	// writes (internal/detectors/manager.go bridgeConfigPath / bridgeTokenPath).
	bc, err := os.ReadFile("../../configs/lua/cfm_bridge_cfg.lua")
	if err != nil {
		t.Fatalf("read cfm_bridge_cfg.lua: %v", err)
	}
	for _, tok := range []string{
		`local PATH = "/var/lib/cfm/lua/cfm_bridge_config.lua"`,
		`local TOKEN_PATH = "/var/lib/cfm/lua/cfm_bridge_token.lua"`,
	} {
		if !strings.Contains(string(bc), tok) {
			t.Fatalf("cfm_bridge_cfg.lua no longer reads canonical path %q", tok)
		}
	}
}

func TestPanelLuaRuntimeBridgeContract(t *testing.T) {
	assertPanelLuaBridgeContract(t)
}

func TestPanelListenerConfig_DecideRouteIsInternalOnlyWhileChallengeAndVerifyStayReachable(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := withoutSolvedPort(b)

	exactDecide := "location = /__cfm_panel_decide { internal;"
	// where the page does not come, the panel's login does (docs/panel-dnat.md): one named location for each listener
	exactChallenge := "location = /__cfm_challenge { cfm_flow solved; access_by_lua_block { return; } error_page 502 504 = @cfm_panel_no_challenge; proxy_pass http://cfm_challenge;"
	if named, all := strings.Count(s, "location @cfm_panel_no_challenge { cfm_flow off; access_by_lua_block { return; } content_by_lua_block {"), strings.Count(s, exactChallenge); named != all {
		t.Fatalf("%d listeners name @cfm_panel_no_challenge, %d have it", all, named)
	}
	// The verify location tells the daemon what the client's connection says of it (X-CFM-TLS, cfm-edge's $cfm_tls_stamp): docs/edge-unification-plan.md, Phase 2.
	exactVerify := "location = /__cfm_verify { cfm_flow solved; access_by_lua_block { return; } proxy_pass http://cfm_challenge;"

	decideCount := strings.Count(s, exactDecide)
	challengeCount := strings.Count(s, exactChallenge)
	verifyCount := strings.Count(s, exactVerify)
	if decideCount == 0 || challengeCount == 0 || verifyCount == 0 {
		t.Fatalf("missing expected decide/challenge/verify locations: decide=%d challenge=%d verify=%d", decideCount, challengeCount, verifyCount)
	}
	if decideCount != challengeCount || decideCount != verifyCount {
		t.Fatalf("decide must stay internal while challenge/verify remain reachable per listener: decide=%d challenge=%d verify=%d", decideCount, challengeCount, verifyCount)
	}
}

// TestPanelListenerConfig_VerifyStampsTLSFingerprint verifies that every panel
// /__cfm_verify location stamps the client's TLS ClientHello (X-CFM-TLS) before
// proxying to the challenge server, so panel solves carry a fingerprint instead
// of tls_fp=- (edge-unification Phase 2b; docs/challenge.md §2.4 records that the panel
// scopes were the fingerprint's one structural blind spot). The
// stamp is verify-only, matching the web edge: the /__cfm_challenge location
// records no solve, so it stays bare — stamping it would be dead work and would
// diverge from web.
func TestPanelListenerConfig_VerifyStampsTLSFingerprint(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := withoutSolvedPort(b)

	const expectedPanelListenerCount = 7
	// Every verify location has it, once: proxy_set_header replaces a client's own, and an empty value sends none.
	n := 0
	for _, line := range strings.Split(s, "\n") {
		if !strings.Contains(line, "location = /__cfm_verify {") {
			continue
		}
		n++
		if strings.Count(line, "proxy_set_header X-CFM-TLS $cfm_tls_stamp;") != 1 || strings.Count(line, "X-CFM-TLS") != 1 {
			t.Errorf("a verify location without cfm-edge's stamp: %s", line)
		}
	}
	if n != expectedPanelListenerCount {
		t.Fatalf("%d verify locations, want %d", n, expectedPanelListenerCount)
	}

	// Challenge location stays bare (web parity: no solve, no fingerprint).
	if got := strings.Count(s, "location = /__cfm_challenge { cfm_flow solved; access_by_lua_block { return; }"); got != expectedPanelListenerCount {
		t.Fatalf("expected %d bare challenge locations (verify-only stamping), got %d", expectedPanelListenerCount, got)
	}
}

func TestPanelListenerConfig_DirectAdminListenerUsesTLSOriginAndHeaders(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := string(b)
	for _, tok := range []string{
		"listen 12222 ssl;",
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"ssl_certificate /var/lib/cfm/certs/selfsigned/fullchain.pem;",
		"ssl_certificate_key /var/lib/cfm/certs/selfsigned/privkey.pem;",
		`set $cfm_panel_origin "https://127.0.0.1:2222";`,
	} {
		if !strings.Contains(s, tok) {
			t.Fatalf("missing directadmin tls token %q", tok)
		}
	}

	daIdx := strings.Index(s, "listen 12222 ssl;")
	if daIdx < 0 {
		t.Fatalf("directadmin listener start not found")
	}
	daBlock := s[daIdx:]
	nextServer := strings.Index(daBlock[len("listen 12222 ssl;"):], "server {")
	if nextServer > 0 {
		daBlock = daBlock[:len("listen 12222 ssl;")+nextServer]
	}
	if strings.Count(daBlock, "X-Forwarded-Proto https;") != 4 {
		t.Fatalf("expected https forwarded proto in decide/challenge/verify/root locations for directadmin block")
	}
}

// TestPanelListenerConfig_TunnelEndpointPrecedesStreamingLocation verifies
// that the /acctxfer(rsync|dsync) bidirectional-tunnel location is wired into
// every cPanel-facing server block AND placed before the broader /acctxfer
// streaming-location regex, so nginx's first-match-wins regex semantics
// route /acctxferrsync and /acctxferdsync to the Lua tunnel
// (cfm_panel_tunnel.lua) instead of the HTTP proxy fallback. The DirectAdmin
// listener (12222) intentionally does not get the tunnel because DA does not
// expose these endpoints.
func TestPanelListenerConfig_TunnelEndpointPrecedesStreamingLocation(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	s := string(b)

	tunnel := "location ~ ^/acctxfer(rsync|dsync)(/|$) { cfm_flow off; access_by_lua_block { return; } lingering_close off; content_by_lua_file /var/lib/cfm/lua/cfm_panel_tunnel.lua; include /etc/cfm-edge/cfm-tunnel-"
	// cfm-edge's own tunnel takes the Lua's place where the operator puts one in, by port (docs/panel-dnat.md):
	// behind the Lua's line, for the last of the two is the location's, and with its own listener's port.
	for _, port := range []string{"2082", "2083", "2086", "2087", "2095", "2096"} {
		at := strings.Index(s, tunnel+port+".con[f]; }")
		origin := strings.LastIndex(s[:max(at, 0)], "set $cfm_panel_origin ")
		if at < 0 || strings.Count(s, tunnel+port+".con[f]; }") != 1 || origin < 0 ||
			!strings.Contains(strings.SplitN(s[origin:], "\n", 2)[0], ":"+port+"\"") {
			t.Fatalf("the listener of %s has not its own cfm-tunnel drop-in behind the Lua", port)
		}
	}
	streaming := "location ~ ^/(acctxfer|cgi/live_tail_log|cgi/transfer) {"

	const expectedCPanelListenerCount = 6
	if got := strings.Count(s, tunnel); got != expectedCPanelListenerCount {
		t.Fatalf("expected tunnel location on %d cPanel listeners, got %d", expectedCPanelListenerCount, got)
	}
	if got := strings.Count(s, streaming); got != expectedCPanelListenerCount {
		t.Fatalf("expected streaming-fallback location on %d cPanel listeners, got %d", expectedCPanelListenerCount, got)
	}

	// In each server block tunnel must appear BEFORE the streaming regex,
	// otherwise nginx will match the broader pattern first and route
	// /acctxferrsync through the HTTP proxy (which deadlocks).
	searchFrom := 0
	for i := 0; i < expectedCPanelListenerCount; i++ {
		tunnelAt := strings.Index(s[searchFrom:], tunnel)
		if tunnelAt < 0 {
			t.Fatalf("could not locate tunnel occurrence %d", i+1)
		}
		tunnelAt += searchFrom
		streamingAt := strings.Index(s[tunnelAt:], streaming)
		if streamingAt < 0 {
			t.Fatalf("missing streaming-fallback location after tunnel occurrence %d", i+1)
		}
		streamingAt += tunnelAt
		searchFrom = streamingAt + len(streaming)
	}

	// DA block must NOT have the tunnel — DA doesn't use this endpoint.
	daIdx := strings.Index(s, "listen 12222 ssl;")
	if daIdx < 0 {
		t.Fatalf("directadmin listener start not found")
	}
	daBlock := s[daIdx:]
	if nextServer := strings.Index(daBlock[len("listen 12222 ssl;"):], "server {"); nextServer > 0 {
		daBlock = daBlock[:len("listen 12222 ssl;")+nextServer]
	}
	if strings.Contains(daBlock, tunnel) {
		t.Fatalf("directadmin listener should not have the cpanel rsync tunnel location")
	}
}
