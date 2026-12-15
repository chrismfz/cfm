package webdetector

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	sfChromeUA  = "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/158.0.0.0 safari/537.36"
	sfFirefoxUA = "mozilla/5.0 (windows nt 10.0; win64; x64; rv:162.0) gecko/20100101 firefox/162.0"
)

func TestSFExpected(t *testing.T) {
	for ua, want := range map[string]bool{
		sfChromeUA:  true,
		sfFirefoxUA: true,
		"mozilla/5.0 (windows nt 10.0) applewebkit/537.36 (khtml, like gecko) chrome/79.0.0.0 safari/537.36":                                      false, // before Sec-Fetch
		"mozilla/5.0 (windows nt 10.0; rv:89.0) gecko/20100101 firefox/89.0":                                                                      false,
		"mozilla/5.0 (windows nt 10.0; rv:115.0) gecko/20100101 goanna/6.0 firefox/115.0 palemoon/33.0":                                           false, // a fork
		"mozilla/5.0 (iphone; cpu iphone os 18_0 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.0 mobile/15e148 safari/604.1": false, // Safari: not counted
		"mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html) chrome/158.0.0.0":                                               false, // a bot UA
		"": false,
	} {
		if got := sfExpected(ua); got != want {
			t.Errorf("sfExpected(%q) = %v, want %v", ua, got, want)
		}
	}
}

func TestSFVerifyReading(t *testing.T) {
	with := http.Header{}
	with.Set("Sec-Fetch-Mode", "cors")
	without := http.Header{}
	for _, tc := range []struct {
		h     http.Header
		ua    string
		proto string
		want  string
	}{
		{with, sfChromeUA, "https", "ok"},
		{without, sfChromeUA, "https", "miss"},
		{without, sfFirefoxUA, "https", "miss"},
		{without, sfChromeUA, "http", ""}, // not a secure origin: no expectation
		{without, "curl/8.0", "https", ""},
		// through a trusted proxy: https is the proxy's hop, not read
		{http.Header{"X-Cfm-Peer": {"172.68.1.1"}, "X-Real-Ip": {"192.0.2.1"}}, sfChromeUA, "https", ""},
		// direct: the peer is the client
		{http.Header{"X-Cfm-Peer": {"192.0.2.1"}, "X-Real-Ip": {"192.0.2.1"}}, sfChromeUA, "https", "miss"},
	} {
		if got := sfVerifyReading(tc.h, tc.ua, tc.proto); got != tc.want {
			t.Errorf("%v %q %s: %q, want %q", tc.h, tc.ua, tc.proto, got, tc.want)
		}
	}
}

// sf_pg reads the visit's requests up to its first challenged one: what the
// solve and the site send after it never turns a miss into ok.
func TestSFPageReading(t *testing.T) {
	old := clientLedger
	clientLedger = newClientLedger()
	t.Cleanup(func() { clientLedger = old })
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	// a library: no Sec-Fetch before the challenge, a real browser after
	clientLedger.observe(LogRec{IP: "192.0.2.1", Method: "get", URI: "/", Status: 200, UA: sfChromeUA, HdrKnown: true, Hdr: hdrTLS}, "a.gr", t0)
	clientLedger.observe(LogRec{IP: "192.0.2.1", Method: "get", URI: "/p", Status: 302, UA: sfChromeUA, UpstreamName: "cfm_challenge", HdrKnown: true, Hdr: hdrTLS}, "a.gr", t0.Add(time.Second))
	clientLedger.observe(LogRec{IP: "192.0.2.1", Method: "get", URI: "/p", Status: 200, UA: sfChromeUA, HdrKnown: true, Hdr: hdrTLS | hdrMode}, "a.gr", t0.Add(3*time.Second))
	// a browser
	clientLedger.observe(LogRec{IP: "192.0.2.2", Method: "get", URI: "/", Status: 302, UA: sfChromeUA, UpstreamName: "cfm_challenge", HdrKnown: true, Hdr: hdrTLS | hdrMode | hdrSite}, "a.gr", t0)
	// never challenged (an unsolicited solve): no pre, not read
	clientLedger.observe(LogRec{IP: "192.0.2.4", Method: "get", URI: "/", Status: 200, UA: sfChromeUA, HdrKnown: true, Hdr: hdrTLS}, "a.gr", t0)
	// plain http: nothing read over TLS
	clientLedger.observe(LogRec{IP: "192.0.2.3", Method: "get", URI: "/", Status: 302, UA: sfChromeUA, UpstreamName: "cfm_challenge", HdrKnown: true}, "a.gr", t0)

	for _, tc := range []struct{ host, ip, ua, want string }{
		{"a.gr", "192.0.2.1", sfChromeUA, "miss"},
		{"A.GR:443", "192.0.2.1", sfChromeUA, "miss"}, // the verify's host, normalised as the ledger's
		{"a.gr", "192.0.2.2", sfChromeUA, "ok"},
		{"a.gr", "192.0.2.3", sfChromeUA, ""},
		{"a.gr", "192.0.2.4", sfChromeUA, ""},
		{"a.gr", "192.0.2.9", sfChromeUA, ""},             // no visit
		{"a.gr", "192.0.2.1", "python-requests/2.31", ""}, // no expectation
	} {
		if got := sfPageReading("web", tc.host, tc.ip, tc.ua); got != tc.want {
			t.Errorf("%s %s %q: %q, want %q", tc.host, tc.ip, tc.ua, got, tc.want)
		}
	}

	// a panel-scope verify: the ledger holds the web visit, not read
	if got := sfPageReading("panel:2083", "a.gr", "192.0.2.1", sfChromeUA); got != "" {
		t.Errorf("panel scope: %q", got)
	}
	// the ledger off: not read
	ConfigureClientLedger(false)
	t.Cleanup(func() { ConfigureClientLedger(true) })
	if got := sfPageReading("web", "a.gr", "192.0.2.1", sfChromeUA); got != "" {
		t.Errorf("ledger off: %q", got)
	}
}

// The readings reach the solve line (CorpusSuffix), each only when read.
func TestSFSuffixOnTheSolveLine(t *testing.T) {
	old := clientLedger
	clientLedger = newClientLedger()
	t.Cleanup(func() { clientLedger = old })
	clientLedger.observe(LogRec{IP: "192.0.2.1", Method: "get", URI: "/", Status: 302, UA: sfChromeUA, UpstreamName: "cfm_challenge", HdrKnown: true, Hdr: hdrTLS}, "a.gr", time.Now())

	r := httptest.NewRequest(http.MethodPost, "/__cfm_verify", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	s := ChallengeSolve{IP: "192.0.2.1", Host: "a.gr", Scope: "web", HumanityScored: true}
	s.setSFReadings(r)
	if out := s.CorpusSuffix(); !strings.HasSuffix(out, " sf_pg=miss sf_v=ok") {
		t.Errorf("suffix %q", out)
	}
	if out := (ChallengeSolve{HumanityScored: true}).SFSuffix(); out != "" {
		t.Errorf("unread: %q", out)
	}
}

// A confirm line not asked by would_ask (fallback, under attack) carries the
// readings too; an asked one carries them once (through CorpusSuffix).
func TestSFOnTheConfirmLine(t *testing.T) {
	s := ChallengeSolve{IP: "192.0.2.1", Host: "a.gr", HumanityScored: true, SFPg: "miss", SFV: "ok"}
	if ln := (ChallengeSolve{SFPg: "miss", SFV: "ok"}).ConfirmLine(); strings.Contains(ln, "sf_pg=") {
		t.Errorf("unscored: %s", ln)
	}
	if ln := s.ConfirmLine(); strings.Count(ln, "sf_pg=miss sf_v=ok") != 1 {
		t.Errorf("fallback confirm: %s", ln)
	}
	s.ConfirmByAsk = true
	if ln := s.ConfirmLine(); strings.Count(ln, "sf_pg=miss sf_v=ok") != 1 {
		t.Errorf("asked confirm: %s", ln)
	}
}
