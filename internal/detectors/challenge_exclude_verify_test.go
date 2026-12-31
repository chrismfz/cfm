package detectors

import (
	"strings"
	"testing"
)

// TestVerify_RealRuleFile loads the actual production rule file and verifies
// each realistic scenario lands on the rule we expect (or no rule at all).
// It runs the REAL evaluator (Match), with the forward-confirm stubbed to
// pass, so a verify_fcrdns rule is decided by its PTR glob and no DNS is
// done; a copy of the matcher here had drifted from it (asn= / host= as
// substrings). Skipped if the rule file isn't reachable from the test
// working dir.
func TestVerify_RealRuleFile(t *testing.T) {
	orig := forwardConfirmPTR
	forwardConfirmPTR = func(ip, ptr string) bool { return ip != "" && ptr != "" }
	t.Cleanup(func() { forwardConfirmPTR = orig })

	const path = "../../configs/webdetector_challenge_exclude.txt"
	ce, err := LoadChallengeExclude(path)
	if err != nil {
		t.Skipf("rule file not found at %s: %v", path, err)
	}
	if ce == nil {
		t.Skipf("rule file at %s has no rules", path)
	}
	t.Logf("loaded %d rules", len(ce.rules))

	type tc struct {
		name               string
		host, ua, asn, ptr string
		wantMatch          bool
		mustContainRule    string // substring expected in matched rule.raw
	}
	cases := []tc{
		{"Googlebot", "ex.com",
			"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
			"as15169", "crawl-66-249-66-1.googlebot.com", true, "*.googlebot.com"},
		{"Bingbot", "ex.com",
			"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
			"as8075", "msnbot-207-46-13-10.search.msn.com", true, "*.search.msn.com"},
		{"AhrefsBot", "ex.com",
			"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
			"as16276", "crawl-54-36-148-1.ahrefs.com", true, "*.ahrefs.com"},
		{"SemrushBot", "ex.com",
			"Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
			"as209366", "bot-85-208-96-10.semrush.com", true, "*.semrush.com"},
		{"facebookexternalhit", "ex.com",
			"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
			"as32934", "edge.facebook.com", true, "facebookexternalhit"},
		{"Skroutz ASN", "ex.com", "anything/1.0", "as202042", "", true, "as202042"},
		{"Applebot on Apple's ASN", "ex.com",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
			"as714", "", true, "as714"},
		{"Apple's ASN without Applebot's UA — must NOT match", "ex.com", "Mozilla/5.0", "as714", "", false, ""},
		{"Regular visitor — must NOT match", "ex.com",
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
			"as7922", "c-73-0-0-1.hsd1.ca.comcast.net", false, ""},
		{"Spoofed AhrefsBot UA, wrong PTR — must NOT match", "ex.com",
			"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
			"as1", "evil.example.com", false, ""},
		{"Spoofed Googlebot UA, wrong PTR — must NOT match", "ex.com",
			"Mozilla/5.0 (compatible; Googlebot/2.1)",
			"as99999", "host.attacker.com", false, ""},
	}

	for _, c := range cases {
		act, rule, ok := ce.Match("192.0.2.1", c.host, c.ua, c.asn, c.ptr, "CHALLENGE_IP")
		if ok != c.wantMatch {
			t.Errorf("[%s] matched=%v action=%q rule=%q  want match=%v",
				c.name, ok, act, rule, c.wantMatch)
			continue
		}
		if ok {
			if !strings.Contains(rule, c.mustContainRule) {
				t.Errorf("[%s] matched rule %q does not contain expected %q",
					c.name, rule, c.mustContainRule)
			} else {
				t.Logf("[%s] OK  action=%s  rule=%s", c.name, act, rule)
			}
		} else {
			t.Logf("[%s] OK  (no match, as expected)", c.name)
		}
	}

	// nets= rules (BestPrice's published static IPs): the feed fetch and its
	// image fetches (browser UA) from those IPs, never a neighbour on the same
	// shared network, whatever its UA.
	bp := "Mozilla/5.0 (compatible; BestPriceBot/2.1; +http://www.bestprice.gr/bot.html)"
	safari := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0.4 Safari/605.1.15"
	for _, c := range []struct {
		ip, ua string
		want   bool
	}{
		{"139.91.201.40", bp, true},
		{"139.91.200.222", bp, true},
		{"62.103.124.3", safari, true},
		{"62.103.124.5", safari, true},
		{"62.103.124.4", bp, false},
		{"139.91.201.41", bp, false},
	} {
		_, rule, ok := ce.Match(c.ip, "ex.com", c.ua, "as1241", "", "CHALLENGE_IP")
		if ok != c.want || (ok && !strings.Contains(rule, "nets=")) {
			t.Errorf("[BestPrice %s] matched=%v rule=%q want match=%v", c.ip, ok, rule, c.want)
		}
	}

	// ManageWP's and exit1.dev's published IPs: per-IP and vhost-wide, whatever
	// the UA, never a neighbour in the same shared network.
	for _, c := range []struct {
		ip   string
		want bool
	}{
		{"54.191.137.17", true}, // ManageWP management
		{"34.211.180.66", true}, // clone (first of the list)
		{"52.37.217.170", true}, // backup
		{"34.214.212.42", true}, // thumbnails
		{"54.162.61.185", true}, // uptime (last of the list)
		{"187.77.85.132", true}, // exit1.dev
		{"177.7.34.19", true},
		{"2a02:4780:79:2ec9::1", true},
		{"2a02:4780:75:77f5::1", true},
		{"54.191.137.18", false},
		{"187.77.85.133", false},
		{"2a02:4780:79:2ec9::2", false},
	} {
		for _, rn := range []string{"CHALLENGE_UNIQHOSTS_IP", "CHALLENGE_VHOST"} {
			for _, ua := range []string{"ManageWP/1.0", "Symfony BrowserKit", ""} {
				if _, rule, ok := ce.Match(c.ip, "ex.com", ua, "as16509", "", rn); ok != c.want {
					t.Errorf("[%s %s ua=%q] matched=%v rule=%q want match=%v", c.ip, rn, ua, ok, rule, c.want)
				}
				// the edge's serve-time matcher
				if _, rule, ok := ce.MatchNoDNS(c.ip, "ex.com", ua, func() string { return "AS16509" }, nil, rn); ok != c.want {
					t.Errorf("[%s %s ua=%q] MatchNoDNS matched=%v rule=%q want match=%v", c.ip, rn, ua, ok, rule, c.want)
				}
			}
		}
	}

	// A dropped line or a lost address would go unseen: count them. 4
	// BestPrice, 90 ManageWP, 4 exit1.dev, each a single address, once.
	seen := map[string]bool{}
	for _, r := range ce.rules {
		for _, p := range r.nets {
			if !p.IsSingleIP() || seen[p.String()] {
				t.Errorf("nets entry %s: not a single address, or listed twice", p)
			}
			seen[p.String()] = true
		}
	}
	if len(seen) != 98 {
		t.Errorf("shipped nets= addresses = %d, want 98", len(seen))
	}
}
