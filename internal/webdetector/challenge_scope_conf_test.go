package webdetector

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// clearanceScope(r) reads X-CFM-Panel-Port / X-Forwarded-Port, and the verify
// scope decides whether a ChallengeV2 rung mark counts (challengeV2MarkCovers)
// and whether a solve releases the IP's bridge decision. So every edge
// location that proxies /__cfm_verify must set both headers itself: the web
// listeners clear them (web scope), the panel listeners stamp their port. A
// location that passes the client's values lets it choose its own scope.

// verifyLocations returns the body of every `location = /__cfm_verify { … }`
// block in conf, by brace depth.
func verifyLocations(t *testing.T, conf string) []string {
	t.Helper()
	return exactLocations(t, conf, "/__cfm_verify")
}

// exactLocations returns the body of every `location = <path> { … }` block.
func exactLocations(t *testing.T, conf, path string) []string {
	t.Helper()
	var out []string
	head := "location = " + path + " {"
	for i := strings.Index(conf, head); i >= 0; {
		body := i + len(head)
		depth, j := 1, body
		for ; j < len(conf) && depth > 0; j++ {
			switch conf[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		if depth != 0 {
			t.Fatalf("unterminated %s block at offset %d", path, i)
		}
		out = append(out, conf[body:j-1])
		next := strings.Index(conf[j:], head)
		if next < 0 {
			break
		}
		i = j + next
	}
	return out
}

func TestVerifyLocations_WebListenersClearTheScopeHeaders(t *testing.T) {
	clearPanel := regexp.MustCompile(`proxy_set_header\s+X-CFM-Panel-Port\s+"";`)
	clearPort := regexp.MustCompile(`proxy_set_header\s+X-Forwarded-Port\s+"";`)
	tls := regexp.MustCompile(`(?m)^\s*proxy_set_header\s+X-CFM-TLS\s+\$cfm_tls_stamp;`)
	for _, f := range []string{"../../configs/cfm-edge.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		locs := verifyLocations(t, string(b))
		if len(locs) == 0 {
			t.Fatalf("%s: no /__cfm_verify location found", f)
		}
		for i, loc := range locs {
			if !clearPanel.MatchString(loc) || !clearPort.MatchString(loc) {
				t.Errorf("%s: /__cfm_verify #%d does not clear X-CFM-Panel-Port and X-Forwarded-Port — a client could claim a panel scope", f, i+1)
			}
			if len(tls.FindAllString(loc, -1)) != 1 {
				t.Errorf("%s: /__cfm_verify #%d does not set X-CFM-TLS once, by cfm-edge: a client could send its own and choose its fingerprint", f, i+1)
			}
		}
	}
}

func TestVerifyLocations_PanelListenersStampTheirPort(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-panel-listeners.conf.in")
	if err != nil {
		t.Fatalf("read panel listeners: %v", err)
	}
	stamp := regexp.MustCompile(`proxy_set_header X-CFM-Panel-Port (\d+);`)
	locs := verifyLocations(t, string(b))
	if len(locs) == 0 {
		t.Fatalf("no panel /__cfm_verify location found")
	}
	for i, loc := range locs {
		if !stamp.MatchString(loc) {
			t.Errorf("panel /__cfm_verify #%d does not stamp X-CFM-Panel-Port", i+1)
		}
	}
}

// The challenge page's cleared-client redirect (challenge_server.go) reads the
// host and scope like verify does, so the web /__cfm_challenge locations must
// stamp X-Forwarded-Host and clear the panel-scope headers too. Otherwise a
// client (or a proxy in front of it) picks the host or the scope the check
// uses, and the check disagrees with the edge's.
func TestChallengeLocations_WebListenersStampHostAndClearScope(t *testing.T) {
	stampHost := regexp.MustCompile(`proxy_set_header\s+X-Forwarded-Host\s+\$host;`)
	clearPanel := regexp.MustCompile(`proxy_set_header\s+X-CFM-Panel-Port\s+"";`)
	clearPort := regexp.MustCompile(`proxy_set_header\s+X-Forwarded-Port\s+"";`)
	for _, f := range []string{"../../configs/cfm-edge.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		locs := exactLocations(t, string(b), "/__cfm_challenge")
		if len(locs) == 0 {
			t.Fatalf("%s: no /__cfm_challenge location found", f)
		}
		for i, loc := range locs {
			if !stampHost.MatchString(loc) || !clearPanel.MatchString(loc) || !clearPort.MatchString(loc) {
				t.Errorf("%s: /__cfm_challenge #%d must stamp X-Forwarded-Host $host and clear X-CFM-Panel-Port / X-Forwarded-Port", f, i+1)
			}
		}
	}
}

// The challenge page counts a cleared bounce as a CDN-cached challenge only
// when the edge says a trusted proxy relayed it (challenge_cdn_cache.go). The
// edge must set X-CFM-Relayed itself, from realip's own decision: a location
// that passed the client's header would let a direct client claim either way.
func TestChallengeLocations_SetRelayedFromTheTrustedPeerMap(t *testing.T) {
	set := regexp.MustCompile(`proxy_set_header\s+X-CFM-Relayed\s+\$xfp_trusted_peer;`)
	for _, f := range []string{"../../configs/cfm-edge.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if !strings.Contains(string(b), `map "$remote_addr#$realip_remote_addr" $xfp_trusted_peer {`) {
			t.Fatalf("%s: $xfp_trusted_peer map not found", f)
		}
		locs := exactLocations(t, string(b), "/__cfm_challenge")
		if len(locs) == 0 {
			t.Fatalf("%s: no /__cfm_challenge location found", f)
		}
		for i, loc := range locs {
			if !set.MatchString(loc) {
				t.Errorf("%s: /__cfm_challenge #%d does not set X-CFM-Relayed from $xfp_trusted_peer", f, i+1)
			}
		}
	}
}

// The web listeners' challenge page and verify bypass cfm.lua, so they must
// set $cfm_upstream themselves: with the server's "cfm_apache" every verify
// POST and challenge page read as origin traffic (Signal C's origin time,
// the origin-only readers). Not "cfm_challenge": that names a request
// cfm.lua SENT to the challenge, which the arm ledger and Signal P count.
func TestCFMOwnLocations_LabelTheirUpstream(t *testing.T) {
	label := regexp.MustCompile(`(?m)^\s*set\s+\$cfm_upstream\s+"cfm_own";`)
	for _, f := range []string{"../../configs/cfm-edge.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, path := range []string{"/__cfm_verify", "/__cfm_challenge"} {
			locs := exactLocations(t, string(b), path)
			// One per web server (:9080 and :9043): a respaced header would
			// drop a location from the match unseen.
			if len(locs) != 2 {
				t.Fatalf("%s: %d %s locations found, want 2", f, len(locs), path)
			}
			for i, loc := range locs {
				if !label.MatchString(loc) {
					t.Errorf("%s: %s #%d does not set $cfm_upstream \"cfm_own\" — its log line reads as the origin", f, path, i+1)
				}
			}
		}
	}
}
