package webdetector

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPixelTracker(t *testing.T) {
	var p pixelTracker
	now := time.Now()
	p.mark("tokA", now, time.Minute)
	if !p.fetched("tokA", now.Add(30*time.Second)) {
		t.Fatal("a marked token not fetched")
	}
	if p.fetched("tokA", now.Add(2*time.Minute)) {
		t.Fatal("an expired mark still reads fetched")
	}
	if p.fetched("tokB", now) {
		t.Fatal("an unmarked token reads fetched")
	}
	// The budget: full of live entries, a new mark is dropped, never an old one.
	var q pixelTracker
	q.seen = make(map[[16]byte]time.Time, pixelMaxEntries)
	for i := 0; i < pixelMaxEntries; i++ {
		var k [16]byte
		k[0], k[1], k[2] = byte(i), byte(i>>8), byte(i>>16)
		q.seen[k] = now.Add(time.Hour)
	}
	q.mark("late", now, time.Minute)
	if q.fetched("late", now) || len(q.seen) != pixelMaxEntries {
		t.Fatalf("the budget was exceeded: %d", len(q.seen))
	}
	// Expired entries are swept to make room.
	for k := range q.seen {
		q.seen[k] = now.Add(-time.Second)
	}
	q.mark("late", now.Add(pixelSweepGap+time.Second), time.Minute)
	if !q.fetched("late", now.Add(pixelSweepGap+time.Second)) {
		t.Fatal("a sweep did not make room")
	}
}

func TestServePixel(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	for _, c := range []struct {
		url    string
		marked string
	}{
		{"/__cfm_verify?px=abc-DEF_123", "abc-DEF_123"},
		{"/__cfm_verify?px=" + strings.Repeat("a", pixelMaxTokenLen+1), ""},
		{"/__cfm_verify?px=a%22b", ""},
	} {
		rec := httptest.NewRecorder()
		servePixel(rec, httptest.NewRequest(http.MethodGet, c.url, nil))
		body, _ := io.ReadAll(rec.Body)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/gif" || !bytes.Equal(body, pixelGIF) {
			t.Fatalf("%s: status %d type %q body %d bytes", c.url, rec.Code, rec.Header().Get("Content-Type"), len(body))
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("%s: cacheable: %q", c.url, rec.Header().Get("Cache-Control"))
		}
		if c.marked != "" && !challengePixels.fetched(c.marked, time.Now()) {
			t.Fatalf("%s: not recorded", c.url)
		}
	}
	if !isPixelRequest(httptest.NewRequest(http.MethodGet, "/__cfm_verify?px=x", nil)) ||
		isPixelRequest(httptest.NewRequest(http.MethodPost, "/__cfm_verify?px=x", nil)) ||
		isPixelRequest(httptest.NewRequest(http.MethodGet, "/__cfm_verify?next=/", nil)) {
		t.Fatal("isPixelRequest")
	}
}

func TestPixelVoicesPowReadings(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	now := time.Now()
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	linux := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	challengePixels.mark("tok1", now, time.Minute)

	s := ChallengeSolve{HumanityScored: true, UA: win, Diff: 16, SolveMS: 2048}
	s.observePixelEtc(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":0}`)), "tok1", now)
	if got := s.PixelSuffix(); got != " px=1 voices=0 voices_os=mismatch pow_khs=32" {
		t.Fatalf("suffix: %q", got)
	}
	s = ChallengeSolve{HumanityScored: true, UA: win}
	s.observePixelEtc(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":7}`)), "other", now)
	if got := s.PixelSuffix(); got != " px=0 voices=7 voices_os=match" {
		t.Fatalf("suffix: %q", got)
	}
	// No pxv (a page from before the release): no px at all; Linux: no
	// voices_os; no solve time: no pow_khs.
	s = ChallengeSolve{HumanityScored: true, UA: linux}
	s.observePixelEtc(parseHumanityBody([]byte(`{"v":1,"vc":0}`)), "tok1", now)
	if got := s.PixelSuffix(); got != " voices=0" {
		t.Fatalf("suffix: %q", got)
	}
	if (ChallengeSolve{PX: "1"}).PixelSuffix() != "" {
		t.Fatal("an unscored solve rendered readings")
	}
	// Sanitize: pxv only 1, vc bounded.
	if b := parseHumanityBody([]byte(`{"v":1,"pxv":2,"vc":5000}`)); b.PXV != nil || b.VC != nil {
		t.Fatalf("not dropped: %+v", b)
	}
	// Log only: never in the history row, never in sig=, and decides nothing.
	s = ChallengeSolve{HumanityScored: true, UA: win, Diff: 16, SolveMS: 2048, IP: "198.51.100.7"}
	sig := parseHumanityBody([]byte(`{"v":1,"ptr":0,"tch":0,"key":0,"pxv":1,"vc":0}`))
	s.sig = sig.sigFields()
	s.observePixelEtc(sig, "tok1", now)
	p := s.historyPayload()
	for _, k := range []string{"px", "voices", "voices_os", "pow_khs"} {
		if _, ok := p[k]; ok {
			t.Fatalf("history payload carries %s", k)
		}
	}
	if sm, _ := p["sig"].(map[string]any); sm == nil {
		t.Fatal("payload sig missing")
	} else if _, ok := sm["pxv"]; ok {
		t.Fatal("payload sig carries pxv")
	}
	if strings.Contains(s.SignalSuffix(), "pxv") || strings.Contains(s.SignalSuffix(), "vc:") {
		t.Fatalf("sig= carries a reading: %q", s.SignalSuffix())
	}
	base := `"v":1,"wd":false,"ow":0,"oh":0,"ptr":0,"tch":0,"key":0`
	hs1, t1 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`}`)), win)
	hs2, t2 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`,"pxv":1,"vc":0}`)), win)
	if hs1 != hs2 || strings.Join(t1, ",") != strings.Join(t2, ",") {
		t.Fatalf("the readings moved the score: %d %v vs %d %v", hs1, t1, hs2, t2)
	}
}

// End to end: the live server answers the pixel on the verify path, and a
// verify carries its PoW token to the reading (px=0: this test's token was
// never fetched).
func TestVerify_PixelEndToEnd(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	base, capt := startVerifyServer(t)
	req, _ := http.NewRequest(http.MethodGet, base+verifyPath+"?px=abc", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/gif" {
		t.Fatalf("pixel: status %d type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if !challengePixels.fetched("abc", time.Now()) {
		t.Fatal("the server did not record the pixel")
	}
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	n, _ := capt.counts()
	vr := postVerifyHdr(t, base, "203.0.113.43", "shop.example.com", ua, `{"v":1,"pxv":1,"vc":3}`, nil)
	if vr.StatusCode != http.StatusSeeOther {
		t.Fatalf("verify: status %d", vr.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != n+1 {
		t.Fatal("no solve recorded")
	}
	s := capt.solved[n]
	if s.powTok == "" || s.PX != "0" || s.Voices != "3" || s.VoicesOS != "match" {
		t.Fatalf("readings: powTok=%t px=%q voices=%q voices_os=%q", s.powTok != "", s.PX, s.Voices, s.VoicesOS)
	}
}
