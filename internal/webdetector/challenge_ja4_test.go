package webdetector

import (
	"strings"
	"testing"
)

// End to end: the edge's X-CFM-TLS with the JA4 pair (fields 8 and 9,
// cfm_ja4.lua) reaches the solve and its line. That the JA4 stays out of the
// id is internal/tlsfp's TestJA4FieldsAreReadAndNotInTheID.
func TestVerify_JA4ReachesTheSolve(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, capt := startVerifyServer(t)
	const (
		tuple   = "1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519|h2|HTTP/2.0|r"
		ja4     = "t13d1515h2_8daaf6152771_0ece2fe8a3fb"
		ja4n    = "t13d1514h2_8daaf6152771_bc9a4605e104"
		ip      = "203.0.113.72"
		host    = "ja4.example.gr"
		cookie  = "ja4cookie72"
		payload = `{"v":1,"ptr":0,"tch":0,"key":0}`
	)
	if r := postVerifyCookie(t, base, verifyPath, ip, host, pixelTestUA, payload, cookie,
		map[string]string{"X-CFM-TLS": tuple + "|" + ja4 + "|" + ja4n}); r.StatusCode >= 400 {
		t.Fatalf("verify: %d", r.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != 1 {
		t.Fatalf("solves: %d", len(capt.solved))
	}
	s := capt.solved[0]
	if s.JA4 != ja4 || s.JA4N != ja4n {
		t.Fatalf("JA4/JA4N = %q/%q", s.JA4, s.JA4N)
	}
	if !strings.HasSuffix(s.SolvedLine(), " ja4="+ja4+" ja4n="+ja4n) {
		t.Fatalf("line: %q", s.SolvedLine())
	}
	if s.TLSFP == "" {
		t.Fatal("no tls_fp")
	}
}

// The first_seen line logs the tuple shared by every connection of one id:
// never one connection's JA4.
func TestTLSRawWithoutJA4(t *testing.T) {
	base := "1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519|h2|HTTP/2.0|"
	cases := map[string]string{
		base: base,
		base + "|t13d1516h2_8daaf6152771_bc9a4605e104|t13d1516h2_8daaf6152771_bc9a4605e104": base,
		"1|TLSv1.3|x": "1|TLSv1.3|x",
		"":            "",
	}
	for in, want := range cases {
		if got := tlsRawWithoutJA4(in); got != want {
			t.Errorf("tlsRawWithoutJA4(%q) = %q, want %q", in, got, want)
		}
	}
}
