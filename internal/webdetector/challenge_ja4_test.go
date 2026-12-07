package webdetector

import (
	"strconv"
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

// A rejected or confirm-asked solve writes no solved line, so the JA4 rides
// its own line too, after ref= and before vh_anom=; none without a JA4.
func TestJA4OnRejectAndConfirmLines(t *testing.T) {
	s := ChallengeSolve{IP: "192.0.2.1", Host: "farm.gr", URI: "/", Ref: "abcdefgh",
		JA4: "t13d1518h2_8daaf6152771_e2d80978ab2e", JA4N: "t13d1517h2_8daaf6152771_cb7bf5808d99",
		VhAnom: " vh_anom=-"}
	want := " ja4=t13d1518h2_8daaf6152771_e2d80978ab2e ja4n=t13d1517h2_8daaf6152771_cb7bf5808d99 vh_anom=-"
	for name, l := range map[string]string{"reject": s.RejectLine(), "confirm": s.ConfirmLine()} {
		if !strings.HasSuffix(l, want) || !strings.Contains(l, " ref=abcdefgh ja4=") {
			t.Errorf("%s line: %s", name, l)
		}
	}
	s.JA4, s.JA4N = "", ""
	for name, l := range map[string]string{"reject": s.RejectLine(), "confirm": s.ConfirmLine()} {
		if strings.Contains(l, "ja4") {
			t.Errorf("%s line without a JA4: %s", name, l)
		}
	}
}

// ua_stack= is written only for a pair the corpus pinned (a Safari-engine UA
// over 8daaf6152771, a TCP cipher list Apple never sends); an unknown hash, an unread family or a
// malformed JA4 writes nothing.
func TestUAStackContradiction(t *testing.T) {
	const chromeFF = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	const safari = "t13d2014h2_a09f3c656075_14788d8d241b"
	cases := []struct{ family, ja4, want string }{
		{"Safari", chromeFF, "safari/not_apple"},
		{"CriOS", chromeFF, "safari/not_apple"},
		{"Safari", safari, ""},
		{"CriOS", safari, ""},
		{"Safari", "t13d1517h2_000000000000_cb7bf5808d99", ""}, // unknown hash: never a contradiction
		{"Chrome", chromeFF, ""},
		{"Firefox", chromeFF, ""}, // Firefox's own list (people, 12-06 read): not a pair
		{"", chromeFF, ""},
		{"Safari", "", ""},
		{"Safari", "8daaf6152771", ""},
		{"Safari", "t13d1517h2_8daaf6152771", ""},
	}
	for _, c := range cases {
		if got := uaStackContradiction(c.family, c.ja4); got != c.want {
			t.Errorf("uaStackContradiction(%q, %q) = %q, want %q", c.family, c.ja4, got, c.want)
		}
	}
}

// Every line that carries ja4= carries a pinned pair's ua_stack= after it,
// before vh_anom=, and none for an unpinned one.
func TestUAStackOnEveryJA4Line(t *testing.T) {
	s := ChallengeSolve{IP: "192.0.2.1", Host: "farm.gr", URI: "/", Ref: "abcdefgh", UAFamily: "Safari",
		JA4: "t13d1518h2_8daaf6152771_e2d80978ab2e", JA4N: "t13d1517h2_8daaf6152771_cb7bf5808d99", VhAnom: " vh_anom=-"}
	want := " ja4=t13d1518h2_8daaf6152771_e2d80978ab2e ja4n=t13d1517h2_8daaf6152771_cb7bf5808d99 ua_stack=safari/not_apple vh_anom=-"
	for name, l := range map[string]string{"solved": s.SolvedLine(), "reject": s.RejectLine(), "confirm": s.ConfirmLine()} {
		if !strings.HasSuffix(l, want) {
			t.Errorf("%s line: %s", name, l)
		}
	}
	s.UAFamily = "Chrome"
	for name, l := range map[string]string{"solved": s.SolvedLine(), "reject": s.RejectLine(), "confirm": s.ConfirmLine()} {
		if strings.Contains(l, "ua_stack") {
			t.Errorf("%s line with no contradiction: %s", name, l)
		}
	}
}

// End to end: an iPhone Safari UA posting over a non-Apple handshake gets
// ua_stack= on its line (the family comes from the verify's own uaplausible
// read), and the same UA over Safari's handshake does not.
func TestVerify_UAStackReachesTheLine(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, capt := startVerifyServer(t)
	const (
		tuple   = "1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519|h2|HTTP/2.0|r"
		ua      = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
		payload = `{"v":1,"ptr":0,"tch":0,"key":0}`
	)
	for i, c := range []struct{ ja4, want string }{
		{"t13d1517h2_8daaf6152771_cb7bf5808d99", " ua_stack=safari/not_apple"},
		{"t13d2014h2_a09f3c656075_14788d8d241b", ""},
	} {
		ip := "203.0.113." + strconv.Itoa(i+1)
		if r := postVerifyCookie(t, base, verifyPath, ip, "uastack.example.gr", ua, payload, "uastackcookie"+strconv.Itoa(i),
			map[string]string{"X-CFM-TLS": tuple + "|" + c.ja4 + "|" + c.ja4}); r.StatusCode >= 400 {
			t.Fatalf("verify %d: %d", i, r.StatusCode)
		}
		capt.mu.Lock()
		if len(capt.solved) != i+1 {
			capt.mu.Unlock()
			t.Fatalf("solves: %d", len(capt.solved))
		}
		s := capt.solved[i]
		capt.mu.Unlock()
		if s.UAFamily != "Safari" {
			t.Fatalf("UAFamily = %q", s.UAFamily)
		}
		if got := s.JA4Suffix(); !strings.HasSuffix(got, " ja4="+c.ja4+c.want) {
			t.Errorf("case %d: JA4Suffix = %q", i, got)
		}
	}
}

// h2fp= (cfm_tlsfp field 10, SHADOW) comes after the JA4 tokens and is written
// with or without a JA4; a value outside field 10's characters is quoted.
func TestH2FPSuffix(t *testing.T) {
	const h2 = "1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256"
	const ja4 = "t13d1516h2_8daaf6152771_bc9a4605e104"
	cases := []struct {
		s    ChallengeSolve
		want string
	}{
		{ChallengeSolve{}, ""},
		{ChallengeSolve{H2FP: h2}, " h2fp=" + h2},
		{ChallengeSolve{JA4: ja4, JA4N: ja4, H2FP: h2}, " ja4=" + ja4 + " h2fp=" + h2},
		{ChallengeSolve{H2FP: "x y=1"}, " h2fp=" + strconv.Quote("x y=1")},
	}
	for _, c := range cases {
		if got := c.s.JA4Suffix(); got != c.want {
			t.Errorf("JA4Suffix() = %q, want %q", got, c.want)
		}
	}
}

// End to end: field 10 reaches the solve and the solved line, after "||"
// when the edge has no JA4.
func TestVerify_H2FPReachesTheSolve(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, capt := startVerifyServer(t)
	const (
		tuple   = "1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519|h2|HTTP/2.0|"
		h2      = "1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256"
		ip      = "203.0.113.73"
		host    = "h2fp.example.gr"
		cookie  = "h2fpcookie73"
		payload = `{"v":1,"ptr":0,"tch":0,"key":0}`
	)
	if r := postVerifyCookie(t, base, verifyPath, ip, host, pixelTestUA, payload, cookie,
		map[string]string{"X-CFM-TLS": tuple + "|||" + h2}); r.StatusCode >= 400 {
		t.Fatalf("verify: %d", r.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != 1 {
		t.Fatalf("solves: %d", len(capt.solved))
	}
	s := capt.solved[0]
	if s.H2FP != h2 || s.JA4 != "" {
		t.Fatalf("H2FP/JA4 = %q/%q", s.H2FP, s.JA4)
	}
	if !strings.HasSuffix(s.SolvedLine(), " h2fp="+h2) {
		t.Fatalf("line: %q", s.SolvedLine())
	}
	if strings.Contains(s.TLSRaw, h2) {
		t.Fatalf("first_seen tuple carries the h2fp: %q", s.TLSRaw)
	}
}
