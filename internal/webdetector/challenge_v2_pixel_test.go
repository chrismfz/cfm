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

const pixelTestUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// pixelReq is a request as the edge forwards it: the client address in
// X-Real-IP, the page's cfm_chal cookie, the UA.
func pixelReq(method, url, ip, cookie string) *http.Request {
	r := httptest.NewRequest(method, url, nil)
	r.RemoteAddr = "127.0.0.1:40000" // the edge: X-Real-IP is trusted from loopback
	r.Header.Set("User-Agent", pixelTestUA)
	r.Header.Set("X-Real-IP", ip)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "cfm_chal", Value: cookie})
	}
	return r
}

func TestPixelRequestKey(t *testing.T) {
	k1, ip, ok := pixelRequestKey(pixelReq(http.MethodGet, "/__cfm_verify?px=1", "203.0.113.5", "c1"))
	if !ok || ip != "203.0.113.5" {
		t.Fatalf("key: ok=%v ip=%q", ok, ip)
	}
	// The verify POST asks with the same three, whatever its path and query.
	k2, _, _ := pixelRequestKey(pixelReq(http.MethodPost, "/__cfm_verify?next=/", "203.0.113.5", "c1"))
	if k1 != k2 {
		t.Fatal("the pixel and the verify of one page have different keys")
	}
	for _, r := range []*http.Request{
		pixelReq(http.MethodGet, "/__cfm_verify?px=1", "203.0.113.5", "c2"),
		pixelReq(http.MethodGet, "/__cfm_verify?px=1", "203.0.113.6", "c1"),
	} {
		if k, _, _ := pixelRequestKey(r); k == k1 {
			t.Fatal("another cookie or address shares the key")
		}
	}
	if _, _, ok := pixelRequestKey(pixelReq(http.MethodGet, "/__cfm_verify?px=1", "203.0.113.5", "")); ok {
		t.Fatal("a key without the cookie")
	}
}

func TestPixelTracker(t *testing.T) {
	var p pixelTracker
	now := time.Now()
	k := func(b byte) (x [16]byte) { x[0] = b; return }
	p.mark(k(1), "a", now, time.Minute)
	if !p.fetched(k(1), now.Add(30*time.Second)) || p.fetched(k(1), now.Add(2*time.Minute)) || p.fetched(k(2), now) {
		t.Fatal("mark / expiry")
	}
	// The per-address cap: one address holds at most pixelPerIPMax marks.
	var q pixelTracker
	for i := 0; i < pixelPerIPMax+10; i++ {
		var x [16]byte
		x[0], x[1] = byte(i), 7
		q.mark(x, "flood", now, time.Minute)
	}
	if len(q.seen) != pixelPerIPMax || q.perIP["flood"] != pixelPerIPMax {
		t.Fatalf("per-address cap: %d entries, %d counted", len(q.seen), q.perIP["flood"])
	}
	q.mark(k(9), "someone-else", now, time.Minute)
	if !q.fetched(k(9), now) {
		t.Fatal("a flood crowded another address out")
	}
	// Re-marking refreshes, never double-counts.
	q.mark(k(9), "someone-else", now.Add(time.Second), time.Minute)
	if q.perIP["someone-else"] != 1 {
		t.Fatalf("re-mark counted twice: %d", q.perIP["someone-else"])
	}
	// Expired entries are swept, and free their address's count.
	later := now.Add(2 * time.Minute)
	var x [16]byte
	x[0], x[1] = 200, 7
	q.mark(x, "flood", later, time.Minute)
	if !q.fetched(x, later) || q.perIP["flood"] != 1 {
		t.Fatalf("sweep: fetched=%v count=%d", q.fetched(x, later), q.perIP["flood"])
	}
}

func TestServePixel(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	r := pixelReq(http.MethodGet, "/__cfm_verify?px=1", "203.0.113.5", "c1")
	rec := httptest.NewRecorder()
	servePixel(rec, r)
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/gif" || !bytes.Equal(body, pixelGIF) ||
		!strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("status %d type %q %d bytes cache %q", rec.Code, rec.Header().Get("Content-Type"), len(body), rec.Header().Get("Cache-Control"))
	}
	k, _, _ := pixelRequestKey(r)
	if !challengePixels.fetched(k, time.Now()) {
		t.Fatal("not recorded")
	}
	// HEAD: the same answer, no body.
	rec = httptest.NewRecorder()
	servePixel(rec, pixelReq(http.MethodHead, "/__cfm_verify?px=1", "203.0.113.5", "c1"))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if !isPixelRequest(pixelReq(http.MethodGet, "/__cfm_verify?px=1", "x", "")) ||
		isPixelRequest(pixelReq(http.MethodPost, "/__cfm_verify?px=1", "x", "")) ||
		isPixelRequest(pixelReq(http.MethodGet, "/__cfm_verify?next=/", "x", "")) {
		t.Fatal("isPixelRequest")
	}
}

func TestPixelVoicesPowReadings(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	now := time.Now()
	linux := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	var key [16]byte
	key[0] = 42
	challengePixels.mark(key, "203.0.113.5", now, time.Minute)

	s := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, Diff: 16, SolveMS: 2048, pxKey: key, pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":0,"vl":1}`)), now)
	if got := s.PixelSuffix(); got != " px=1 voices=0 voices_os=mismatch pow_khs=32" {
		t.Fatalf("suffix: %q", got)
	}
	// Not fetched; voices present.
	s = ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":7}`)), now)
	if got := s.PixelSuffix(); got != " px=0 voices=7 voices_os=match" {
		t.Fatalf("suffix: %q", got)
	}
	// An empty list the page never saw load: unknown, not mismatch.
	s = ChallengeSolve{HumanityScored: true, UA: pixelTestUA}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":0}`)), now)
	if got := s.PixelSuffix(); got != " px=0 voices=0 voices_os=unknown" {
		t.Fatalf("suffix: %q", got)
	}
	// No pxv (a page from before the release): no px; Linux: no voices_os.
	s = ChallengeSolve{HumanityScored: true, UA: linux, pxKey: key, pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"vc":0,"vl":1}`)), now)
	if got := s.PixelSuffix(); got != " voices=0" {
		t.Fatalf("suffix: %q", got)
	}
	if (ChallengeSolve{PX: "1"}).PixelSuffix() != "" {
		t.Fatal("an unscored solve rendered readings")
	}
	if b := parseHumanityBody([]byte(`{"v":1,"pxv":2,"vc":5000,"vl":3}`)); b.PXV != nil || b.VC != nil || b.VL != nil {
		t.Fatalf("not dropped: %+v", b)
	}
	// Log only: never in the history row, never in sig=, and decides nothing.
	s = ChallengeSolve{HumanityScored: true, UA: pixelTestUA, Diff: 16, SolveMS: 2048, IP: "198.51.100.7", pxKey: key, pxKeyOK: true}
	sig := parseHumanityBody([]byte(`{"v":1,"ptr":0,"tch":0,"key":0,"pxv":1,"vc":0,"vl":1}`))
	s.sig = sig.sigFields()
	s.observePixelVoicesPow(sig, now)
	p := s.historyPayload()
	for _, k := range []string{"px", "voices", "voices_os", "pow_khs"} {
		if _, ok := p[k]; ok {
			t.Fatalf("history payload carries %s", k)
		}
	}
	sm, _ := p["sig"].(map[string]any)
	if sm == nil {
		t.Fatal("payload sig missing")
	}
	for _, k := range []string{"pxv", "vc", "vl"} {
		if _, ok := sm[k]; ok {
			t.Fatalf("payload sig carries %s", k)
		}
		if strings.Contains(s.SignalSuffix(), k+":") {
			t.Fatalf("sig= carries %s: %q", k, s.SignalSuffix())
		}
	}
	base := `"v":1,"wd":false,"ow":0,"oh":0,"ptr":0,"tch":0,"key":0`
	hs1, t1 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`}`)), pixelTestUA)
	hs2, t2 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`,"pxv":1,"vc":0,"vl":1}`)), pixelTestUA)
	if hs1 != hs2 || strings.Join(t1, ",") != strings.Join(t2, ",") {
		t.Fatalf("the readings moved the score: %d %v vs %d %v", hs1, t1, hs2, t2)
	}
}

// End to end: the live server answers the pixel on the verify path (and a
// GET without px is still 405), and a verify computes its pixel key from its
// own request (px=0 here: this test's cookie never fetched it).
func TestVerify_PixelEndToEnd(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	base, capt := startVerifyServer(t)
	get := func(q string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, base+verifyPath+q, nil)
		req.Header.Set("User-Agent", pixelTestUA)
		req.Header.Set("X-Real-IP", "203.0.113.44")
		req.AddCookie(&http.Cookie{Name: "cfm_chal", Value: "pagecookie"})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := get("?px=1"); resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/gif" {
		t.Fatalf("pixel: status %d type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if k, _, _ := pixelRequestKey(pixelReq(http.MethodPost, "/", "203.0.113.44", "pagecookie")); !challengePixels.fetched(k, time.Now()) {
		t.Fatal("the server did not record the pixel under the page's key")
	}
	if resp := get("?next=/"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET without px: status %d, want 405", resp.StatusCode)
	}
	n, _ := capt.counts()
	vr := postVerifyHdr(t, base, "203.0.113.43", "shop.example.com", pixelTestUA, `{"v":1,"pxv":1,"vc":3}`, nil)
	if vr.StatusCode != http.StatusSeeOther {
		t.Fatalf("verify: status %d", vr.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != n+1 {
		t.Fatal("no solve recorded")
	}
	s := capt.solved[n]
	if !s.pxKeyOK || s.PX != "0" || s.Voices != "3" || s.VoicesOS != "match" {
		t.Fatalf("readings: keyOK=%v px=%q voices=%q voices_os=%q", s.pxKeyOK, s.PX, s.Voices, s.VoicesOS)
	}
}

func TestTrafficMix_PixelIsNotAChallenge(t *testing.T) {
	if got := tmOutcome(LogRec{URI: "/__cfm_verify?px=1", Status: 200}); got != tmOutOtherEdge {
		t.Fatalf("pixel outcome %d, want tmOutOtherEdge", got)
	}
	if got := tmOutcome(LogRec{URI: "/__cfm_verify?next=/", Status: 303}); got != tmOutChallenge {
		t.Fatalf("verify outcome %d, want tmOutChallenge", got)
	}
}

// The readings ride the solve and reject lines (CorpusSuffix), after the
// consistency readings; a desktop-Mac UA is judged like a Windows one; the
// bounds and the mark's lifetime are pinned.
func TestPixelReadings_WiringAndBounds(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	mac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	s := ChallengeSolve{HumanityScored: true, UA: mac, Diff: 16, SolveMS: 4096}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":0,"vl":1}`)), time.Now())
	want := " px=0 voices=0 voices_os=mismatch pow_khs=16"
	if !strings.HasSuffix(s.CorpusSuffix(), want) || !strings.HasSuffix(s.RejectLine(), want) {
		t.Fatalf("not on the lines:\n corpus %q\n reject %q", s.CorpusSuffix(), s.RejectLine())
	}
	if b := parseHumanityBody([]byte(`{"v":1,"vc":-1}`)); b.VC != nil {
		t.Fatal("a negative vc kept")
	}
	if pixelTTL() < confirmTokenTTL || pixelTTL() < defaultPowConfig().TTL {
		t.Fatalf("pixelTTL %v shorter than the PoW or the confirm token", pixelTTL())
	}
}
