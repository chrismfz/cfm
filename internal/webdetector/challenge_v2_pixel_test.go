package webdetector

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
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
	k1, ip, ok := pixelRequestKey(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "c1"))
	if !ok || ip != "203.0.113.5" {
		t.Fatalf("key: ok=%v ip=%q", ok, ip)
	}
	// The verify POST asks with the same three, whatever its path and query.
	k2, _, _ := pixelRequestKey(pixelReq(http.MethodPost, "/__cfm_verify?next=/", "203.0.113.5", "c1"))
	if k1 != k2 {
		t.Fatal("the pixel and the verify of one page have different keys")
	}
	for _, r := range []*http.Request{
		pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "c2"),
		pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.6", "c1"),
	} {
		if k, _, _ := pixelRequestKey(r); k == k1 {
			t.Fatal("another cookie or address shares the key")
		}
	}
	if _, _, ok := pixelRequestKey(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "")); ok {
		t.Fatal("a key without the cookie")
	}
}

func TestPixelTracker(t *testing.T) {
	var p pixelTracker
	now := time.Now()
	k := func(b byte) (x [16]byte) { x[0] = b; return }
	got := func(p *pixelTracker, x [16]byte, ip string, at time.Time) bool {
		g, _ := p.fetched(x, ip, at)
		return g
	}
	p.mark(k(1), "a", now, time.Minute)
	if !got(&p, k(1), "a", now.Add(30*time.Second)) || got(&p, k(1), "a", now.Add(2*time.Minute)) || got(&p, k(2), "a", now) {
		t.Fatal("mark / expiry")
	}
	if _, known := p.fetched(k(2), "a", now); !known {
		t.Fatal("a mark nobody dropped reads unknown")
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
	// The capped client's other pages read unknown (a mark of theirs may
	// have been dropped), never a fabricated 0; another client is unaffected.
	if g, known := q.fetched(k(77), "flood", now.Add(time.Second)); g || known {
		t.Fatalf("a capped client's miss: got=%v known=%v, want unknown", g, known)
	}
	q.mark(k(9), "someone-else", now, time.Minute)
	if !got(&q, k(9), "someone-else", now) {
		t.Fatal("a flood crowded another address out")
	}
	if _, known := q.fetched(k(78), "someone-else", now); !known {
		t.Fatal("another client's miss reads unknown")
	}
	// A refresh of a key the capped client already holds still refreshes
	// (it adds no entry), and it never lifts the cap.
	var held [16]byte
	held[0], held[1] = 0, 7
	q.mark(held, "flood", now.Add(30*time.Second), time.Minute)
	if e := q.seen[held]; !e.exp.Equal(now.Add(90*time.Second)) || q.perIP["flood"] != pixelPerIPMax {
		t.Fatalf("refresh at the cap: exp %v, count %d", e.exp, q.perIP["flood"])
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
	if !got(&q, x, "flood", later) || q.perIP["flood"] != 1 {
		t.Fatalf("sweep: fetched=%v count=%d", got(&q, x, "flood", later), q.perIP["flood"])
	}
	// The cap outlives the marks (pixelUnknownTTL: a late confirm re-post
	// may still read it), then a miss is known again and the sweep drops it.
	if _, known := q.fetched(k(79), "flood", later); known {
		t.Fatal("a cap expired with its marks")
	}
	after := now.Add(pixelUnknownTTL() + time.Second)
	q.mark(k(80), "flood2", after, time.Minute)
	if _, known := q.fetched(k(79), "flood", after); !known {
		t.Fatal("an expired cap still reads unknown")
	}
}

// A full budget: every miss reads unknown until the dropped mark's lifetime
// has passed.
func TestPixelTracker_FullBudgetIsUnknown(t *testing.T) {
	var p pixelTracker
	now := time.Now()
	for i := 0; i < pixelMaxEntries; i++ {
		var x [16]byte
		x[0], x[1], x[2] = byte(i), byte(i>>8), 1
		p.mark(x, strconv.Itoa(i/pixelPerIPMax), now, time.Minute)
	}
	if len(p.seen) != pixelMaxEntries {
		t.Fatalf("filled %d", len(p.seen))
	}
	var late [16]byte
	late[3] = 9
	p.mark(late, "late-client", now, time.Minute) // dropped: the budget is full
	if g, known := p.fetched(late, "late-client", now); g || known {
		t.Fatalf("a dropped mark: got=%v known=%v, want unknown", g, known)
	}
	var other [16]byte
	other[3] = 10
	if _, known := p.fetched(other, "anyone", now.Add(30*time.Second)); known {
		t.Fatal("a miss during a full budget reads known")
	}
	if _, known := p.fetched(other, "anyone", now.Add(pixelUnknownTTL()+time.Second)); !known {
		t.Fatal("a miss after the unknown window reads unknown")
	}
	// The verify side: no px at all, never px=0.
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	challengePixels.mark(late, "c", now, time.Minute)
	challengePixels.mu.Lock()
	challengePixels.fullUntil = now.Add(time.Minute)
	challengePixels.mu.Unlock()
	var miss [16]byte
	miss[3] = 11
	s := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKey: miss, pxClient: "c", pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1}`)), now)
	if s.PX != "" {
		t.Fatalf("px=%q under a full tracker, want absent", s.PX)
	}
	s = ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKey: late, pxClient: "c", pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1}`)), now)
	if s.PX != "1" {
		t.Fatalf("a recorded fetch under a full tracker: px=%q", s.PX)
	}
}

// An IPv6 client is its /64: a privacy-address change between the page and
// the verify keeps the key, and the cap counts the /64.
func TestPixelRequestKey_IPv6Client(t *testing.T) {
	k1, ip1, ok1 := pixelRequestKey(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "2001:db8:1:2::10", "c1"))
	k2, ip2, ok2 := pixelRequestKey(pixelReq(http.MethodPost, "/__cfm_verify?next=/", "2001:db8:1:2:aaaa::20", "c1"))
	if !ok1 || !ok2 || k1 != k2 || ip1 != ip2 || !strings.Contains(ip1, "/64") {
		t.Fatalf("one /64: %q %q same key %v", ip1, ip2, k1 == k2)
	}
	if k3, _, _ := pixelRequestKey(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "2001:db8:1:3::10", "c1")); k3 == k1 {
		t.Fatal("another /64 shares the key")
	}
}

func TestServePixel(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	r := pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "c1")
	rec := httptest.NewRecorder()
	servePixel(rec, r)
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/gif" || !bytes.Equal(body, pixelGIF) ||
		!strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("status %d type %q %d bytes cache %q", rec.Code, rec.Header().Get("Content-Type"), len(body), rec.Header().Get("Cache-Control"))
	}
	k, ip, _ := pixelRequestKey(r)
	if g, _ := challengePixels.fetched(k, ip, time.Now()); !g {
		t.Fatal("not recorded")
	}
	// HEAD: the same answer, no body.
	rec = httptest.NewRecorder()
	servePixel(rec, pixelReq(http.MethodHead, "/__cfm_verify?m=1", "203.0.113.5", "c1"))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if !isPixelRequest(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "x", "")) ||
		isPixelRequest(pixelReq(http.MethodPost, "/__cfm_verify?m=1", "x", "")) ||
		isPixelRequest(pixelReq(http.MethodGet, "/__cfm_verify?next=/", "x", "")) {
		t.Fatal("isPixelRequest")
	}
	for _, c := range []struct {
		method, uri string
		want        bool
	}{
		{"GET", "/__cfm_verify?m=1", true},
		{"HEAD", "/__cfm_verify?m=1", true},
		{"", "/__cfm_verify?m=1", false},
		{"get", "/__cfm_verify?m=1", false}, // raw fields only: the parsers lower-case
		{"GET", "/__CFM_VERIFY?M=1", false}, // the edge routes this to the origin
		{"GET", "/__cfm_verify?M=1", false},
		{"GET", "/__cfm_verify?a=1&m=1", true},
		{"POST", "/__cfm_verify?m=1", false},
		{"GET", "/__cfm_verify?next=/m=1", false},
		{"GET", "/__cfm_verify", false},
		{"GET", "/__cfm_challenge?m=1", false},
	} {
		if got := isPixelURI(c.method, c.uri); got != c.want {
			t.Errorf("isPixelURI(%q, %q) = %v, want %v", c.method, c.uri, got, c.want)
		}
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

	s := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, Diff: 16, SolveMS: 2048, pxKey: key, pxClient: "203.0.113.5", pxKeyOK: true}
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
	// An empty list the page never saw load: unknown, not mismatch. A
	// verify without a key (an over-long cookie): px absent, never 0.
	s = ChallengeSolve{HumanityScored: true, UA: pixelTestUA}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":0}`)), now)
	if got := s.PixelSuffix(); got != " voices_os=unknown" { // a 0 never seen loading: no count
		t.Fatalf("suffix: %q", got)
	}
	// How the page saw the image at the POST: a fetch not recorded while it
	// was pending (the GET may still come) or loaded reads absent; an error
	// is the page's view of a failed image, and the daemon's 0 stands.
	for _, c := range []struct{ body, want string }{
		{`{"v":1,"pxv":1,"pxs":3}`, " px_end=pending"},
		{`{"v":1,"pxv":1,"pxs":2}`, " px=0 px_end=error"},
		{`{"v":1,"pxv":1,"pxs":1}`, " px_end=load"}, // a restart / a CDN / another family: absent
		{`{"v":1,"pxv":1}`, " px=0"},
	} {
		s = ChallengeSolve{HumanityScored: true, UA: linux, pxKeyOK: true}
		s.observePixelVoicesPow(parseHumanityBody([]byte(c.body)), now)
		if got := s.PixelSuffix(); got != c.want {
			t.Fatalf("%s: suffix %q, want %q", c.body, got, c.want)
		}
	}
	s = ChallengeSolve{HumanityScored: true, UA: linux, pxKey: key, pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"pxs":3}`)), now)
	if got := s.PixelSuffix(); got != " px=1 px_end=pending" {
		t.Fatalf("a recorded fetch the page still saw pending: %q", got)
	}
	for _, b := range []string{`{"v":1,"pxs":0}`, `{"v":1,"pxs":4}`} {
		if parseHumanityBody([]byte(b)).PXS != nil {
			t.Fatalf("pxs out of range kept: %s", b)
		}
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
	sig := parseHumanityBody([]byte(`{"v":1,"ptr":0,"tch":0,"key":0,"pxv":1,"pxs":2,"vc":0,"vl":1}`))
	s.sig = sig.sigFields()
	s.observePixelVoicesPow(sig, now)
	p := s.historyPayload()
	for _, k := range []string{"px", "px_end", "voices", "voices_os", "pow_khs"} {
		if _, ok := p[k]; ok {
			t.Fatalf("history payload carries %s", k)
		}
	}
	sm, _ := p["sig"].(map[string]any)
	if sm == nil {
		t.Fatal("payload sig missing")
	}
	for _, k := range []string{"pxv", "pxs", "vc", "vl"} {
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
// GET without m is still 405), and a verify computes its pixel key from its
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
	if resp := get("?m=1"); resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/gif" {
		t.Fatalf("pixel: status %d type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	pk, pip, _ := pixelRequestKey(pixelReq(http.MethodPost, "/", "203.0.113.44", "pagecookie"))
	if g, _ := challengePixels.fetched(pk, pip, time.Now()); !g {
		t.Fatal("the server did not record the pixel under the page's key")
	}
	if resp := get("?next=/"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET without m: status %d, want 405", resp.StatusCode)
	}
	n, _ := capt.counts()
	vr := postVerifyHdr(t, base, "203.0.113.43", "shop.example.com", pixelTestUA, `{"v":1,"pxv":1,"vc":3}`, nil)
	if vr.StatusCode != http.StatusSeeOther {
		t.Fatalf("verify: status %d", vr.StatusCode)
	}
	solved := func() []ChallengeSolve {
		capt.mu.Lock()
		defer capt.mu.Unlock()
		return append([]ChallengeSolve(nil), capt.solved...)
	}
	got := solved()
	if len(got) != n+1 {
		t.Fatal("no solve recorded")
	}
	s := got[n]
	if !s.pxKeyOK || s.PX != "0" || s.Voices != "3" || s.VoicesOS != "match" {
		t.Fatalf("readings: keyOK=%v px=%q voices=%q voices_os=%q", s.pxKeyOK, s.PX, s.Voices, s.VoicesOS)
	}
	// Pixels never spend the verify's rate budget (rlVerifyBurst 30): 40 more
	// fetches, then the verify still passes.
	for i := 0; i < 40; i++ {
		if resp := get("?m=1"); resp.StatusCode != http.StatusOK {
			t.Fatalf("pixel %d: status %d", i, resp.StatusCode)
		}
	}
	// The same browser (address, cookie, UA) as the pixel GET: px=1, through
	// the server's own key on both requests.
	vr = postVerifyCookie(t, base, verifyPath, "203.0.113.44", "shop.example.com", pixelTestUA, `{"v":1,"pxv":1}`, "pagecookie", nil)
	if vr.StatusCode != http.StatusSeeOther {
		t.Fatalf("verify (same browser): status %d", vr.StatusCode)
	}
	if got = solved(); len(got) != n+2 || got[n+1].PX != "1" {
		t.Fatalf("same browser: %d solves (want %d), last %+v", len(got), n+2, got[len(got)-1].PX)
	}
}

// The challenge access log holds verify POSTs and errors only: a pixel GET is
// not logged, a verify POST is.
func TestWrapAccessLog_SkipsThePixel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "challenge.access.log")
	s := &ChallengeServer{accessLog: newChallengeAccessLogger(path)}
	h := s.wrapAccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPixelRequest(r) {
			servePixel(w, r)
			return
		}
		if isTrapRequest(r) {
			serveTrap(w, r)
			return
		}
		w.WriteHeader(http.StatusSeeOther)
	}))
	h.ServeHTTP(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "c1"))
	h.ServeHTTP(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?r=b", "203.0.113.5", "c1"))
	h.ServeHTTP(httptest.NewRecorder(), pixelReq(http.MethodPost, "/__cfm_verify?next=/", "203.0.113.5", "c1"))
	s.accessLog.close()
	b, _ := os.ReadFile(path)
	if strings.Count(string(b), "[challenge_http]") != 1 || strings.Contains(string(b), "method=GET") ||
		!strings.Contains(string(b), "method=POST") {
		t.Fatalf("access log:\n%s", b)
	}
}

// pixelLine is a 12-column TSV line (a file tailer's); pixelSock is the
// edge's socket line (15 columns), the only one that can mark a pixel.
func pixelLine(method, uri, status, bytes string) string {
	return "1791466170.6\t198.51.100.7\tshop.example.com\t" + method + "\t" + uri + "\tHTTP/1.1\t" + status + "\t" + bytes + "\t0.001\t-\t-\tMozilla/5.0"
}

func pixelSock(method, uri, status, bytes string) LogRec {
	rec, _ := parseSocketTSV(pixelLine(method, uri, status, bytes) + "\tcfm_apache\t-\t-")
	return rec
}

// The parser marks the daemon's own pixel answer from the line's RAW fields:
// a case variant goes to the origin at the edge (location = is
// case-sensitive) and must stay an ordinary request, as must a pixel URL
// answered anything but the GIF.
func TestParse_PixelLine(t *testing.T) {
	for _, c := range []struct {
		method, uri, status, bytes string
		want                       bool
	}{
		{"GET", "/__cfm_verify?m=1", "200", "43", true},
		{"HEAD", "/__cfm_verify?m=1", "200", "0", false}, // any origin's HEAD logs 0 bytes
		{"GET", "/__cfm_verify?a=1&m=1", "200", "43", true},
		{"GET", "/__CFM_VERIFY?M=1", "200", "43", false},
		{"GET", "/__cfm_verify?M=1&x=1", "404", "5120", false},
		{"GET", "/__cfm_verify?m=1", "502", "157", false},
		{"GET", "/__cfm_verify?m=1", "200", "5120", false}, // not the GIF
		{"POST", "/__cfm_verify?next=/", "303", "0", false},
	} {
		rec := pixelSock(c.method, c.uri, c.status, c.bytes)
		if rec.Status == 0 {
			t.Fatalf("%s %s: not parsed", c.method, c.uri)
		}
		if rec.Pixel != c.want {
			t.Errorf("%s %s %s/%s: Pixel=%v, want %v", c.method, c.uri, c.status, c.bytes, rec.Pixel, c.want)
		}
	}
	// A file tailer may be an origin's log (Apache, a plain nginx): never a
	// pixel, whatever the line says.
	if rec, _ := parseTSV(pixelLine("GET", "/__cfm_verify?m=1", "200", "43")); rec.Pixel {
		t.Fatal("a file tailer's line marked as the pixel")
	}
}

func TestTrafficMix_PixelIsNotAChallenge(t *testing.T) {
	for _, c := range []struct {
		method, uri, status, bytes string
		want, verify               int
	}{
		{"GET", "/__cfm_verify?m=1", "200", "43", tmOutOtherEdge, -1},
		{"HEAD", "/__cfm_verify?m=1", "200", "0", tmOutOtherEdge, -1},
		{"GET", "/__cfm_verify?a=1&m=1", "200", "43", tmOutOtherEdge, -1},
		{"GET", "/__cfm_verify?m=1", "429", "12", tmOutOtherEdge, -1}, // a refused pixel
		{"GET", "/__cfm_verify?m=1", "403", "12", tmOutOtherEdge, -1}, // refused in front of the daemon: no verify answer
		{"GET", "/__cfm_verify", "405", "0", tmOutOtherEdge, -1},      // the daemon's 405 to a stray GET
		{"GET", "/__cfm_verify?next=/", "405", "0", tmOutOtherEdge, -1},
		{"POST", "/__cfm_verify?next=/", "303", "0", tmOutChallenge, tmOutVerifyPass},
		{"POST", "/__cfm_verify?next=/", "403", "20", tmOutChallenge, tmOutVerifyFail},
	} {
		rec := pixelSock(c.method, c.uri, c.status, c.bytes)
		if got := tmOutcome(rec); got != c.want {
			t.Errorf("%s %s: outcome %d, want %d", c.method, c.uri, got, c.want)
		}
		if got := tmVerifyOutcome(rec); got != c.verify {
			t.Errorf("%s %s: verify outcome %d, want %d", c.method, c.uri, got, c.verify)
		}
	}
}

// The readings ride the solve and reject lines (CorpusSuffix), after the
// consistency readings; a desktop-Mac UA is judged like a Windows one; the
// bounds and the mark's lifetime are pinned.
func TestPixelReadings_WiringAndBounds(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	mac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	s := ChallengeSolve{HumanityScored: true, UA: mac, Diff: 16, SolveMS: 4096, pxKeyOK: true}
	s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"vc":0,"vl":1}`)), time.Now())
	want := " px=0 voices=0 voices_os=mismatch pow_khs=16"
	if !strings.HasSuffix(s.CorpusSuffix(), want) || !strings.HasSuffix(s.RejectLine(), want) {
		t.Fatalf("not on the lines:\n corpus %q\n reject %q", s.CorpusSuffix(), s.RejectLine())
	}
	if b := parseHumanityBody([]byte(`{"v":1,"vc":-1}`)); b.VC != nil {
		t.Fatal("a negative vc kept")
	}
	if pixelTTL() < pixelUnknownTTL() {
		t.Fatalf("pixelTTL %v shorter than the last verify that can read it (%v)", pixelTTL(), pixelUnknownTTL())
	}
}

// The page posts its solve without waiting for the pixel: a wait would land
// in solve_ms and move the score's fast tell (challenge_score.go). It
// matches the page's source text on purpose: a reformat of those two lines
// must re-check that nothing runs between the solve and the POST.
func TestChallengePage_NoPixelWaitBeforeThePost(t *testing.T) {
	page := fmt.Sprintf(challengeHTML(), "h.example", `<div id="cfm-ref"></div>`, `"t"`, `"p"`, `"/"`, 1, trapPageHTML("SIG"), resCSSLinkURL("SIG"))
	if !strings.Contains(page, "var sol = await solvePow();\n      send(sol, '', false);") {
		t.Fatal("something now runs between the solve and the POST")
	}
}

// For pixelUnknownTTL after the process starts, a missing fetch is unknown: the
// page may have been served, and its pixel recorded, by the previous
// process. A recorded fetch still reads 1; no sig at all changes nothing.
func TestPixel_RestartGate(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	old := pixelSince
	t.Cleanup(func() { pixelSince = old })
	now := time.Now()
	pixelSince = now.Add(-time.Minute)
	var key, miss [16]byte
	key[0], miss[0] = 1, 2
	challengePixels.mark(key, "c", now, time.Minute)
	for _, c := range []struct {
		k    [16]byte
		at   time.Time
		want string
		body string
	}{
		{miss, now, "", `{"v":1,"pxv":1}`},
		{miss, now, "", `{"v":1,"pxv":1,"pxs":2}`}, // the page's error does not lift the gate
		{key, now, "1", `{"v":1,"pxv":1}`},
		{miss, pixelSince.Add(pixelUnknownTTL() - time.Second), "", `{"v":1,"pxv":1}`},
		{miss, pixelSince.Add(pixelUnknownTTL() + time.Second), "0", `{"v":1,"pxv":1}`},
		{miss, pixelSince.Add(pixelUnknownTTL() + time.Second), "0", `{"v":1,"pxv":1,"pxs":2}`},
	} {
		s := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKey: c.k, pxClient: "c", pxKeyOK: true}
		s.observePixelVoicesPow(parseHumanityBody([]byte(c.body)), c.at)
		if s.PX != c.want {
			t.Fatalf("at %v %s: px=%q, want %q", c.at.Sub(pixelSince), c.body, s.PX, c.want)
		}
	}
	var s ChallengeSolve
	s.observePixelVoicesPow(nil, now)
	if s.PX != "" || s.Voices != "" || s.PowKHS != "" {
		t.Fatalf("a nil sig: %+v", s)
	}
}

// The pixel feeds no per-host / per-IP count the decisions read; the
// challenge page and the verify POST keep their accounting.
func TestIngest_PixelIsNotCounted(t *testing.T) {
	e := newPathExcludeEngine(t)
	ts := float64(time.Now().Unix())
	count := func() (n int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, hs := range e.hosts {
			for _, b := range hs.buckets {
				n += b.total
			}
		}
		return n
	}
	feed := func(rec LogRec) {
		rec.TS, rec.Host = ts, "site.gr"
		e.ingest(rec, "raw")
	}
	feed(pixelSock("GET", "/__cfm_verify?m=1", "200", "43"))
	feed(pixelSock("GET", "/__cfm_verify?a=1&m=1", "200", "43"))
	if n := count(); n != 0 {
		t.Fatalf("the pixel was counted: %d", n)
	}
	// It stays in the access ring for triage.
	if got := e.RecentAccess(AccessFilter{}); len(got) != 2 {
		t.Fatalf("access ring holds %d entries, want the 2 pixels", len(got))
	}
	feed(pixelSock("POST", "/__cfm_verify?next=/", "303", "0"))
	if n := count(); n != 1 {
		t.Fatalf("the verify POST: %d counted, want 1", n)
	}
	// Counted, never hidden: a case variant the edge sends to the origin, a
	// refused pixel, a HEAD (any origin's HEAD logs 0 bytes), a file line.
	feed(pixelSock("GET", "/__CFM_VERIFY?M=1&x=7", "404", "5120"))
	feed(pixelSock("GET", "/__cfm_verify?m=1", "429", "12"))
	feed(pixelSock("HEAD", "/__cfm_verify?m=1&x=8", "200", "0"))
	if rec, ok := parseTSV(pixelLine("GET", "/__cfm_verify?m=1", "200", "43")); ok {
		feed(rec)
	}
	if n := count(); n != 5 {
		t.Fatalf("requests on the pixel URL that are not its answer: %d counted, want 5", n)
	}
}

// The pixel's own limit: past pixelRateBurst per window a client gets 429
// and nothing is recorded; another client and the next window are free.
func TestServePixel_OwnRateLimit(t *testing.T) {
	challengePixels.reset()
	pixelRates.reset()
	t.Cleanup(func() { challengePixels.reset(); pixelRates.reset() })
	for i := 0; i < pixelRateBurst; i++ {
		rec := httptest.NewRecorder()
		// One cookie: the tracker's own per-client cap (16 keys) never
		// fires, so the unknown below is the 429's alone.
		servePixel(rec, pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "c"))
		if rec.Code != http.StatusOK {
			t.Fatalf("fetch %d: %d", i, rec.Code)
		}
	}
	r := pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.5", "over")
	rec := httptest.NewRecorder()
	servePixel(rec, r)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over the limit: %d retry=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	k, ip, _ := pixelRequestKey(r)
	if g, known := challengePixels.fetched(k, ip, time.Now()); g || known {
		t.Fatalf("a refused pixel: got=%v known=%v, want unknown", g, known)
	}
	// Its verify, whose image failed (pxs=2): px absent, never a 0 the
	// daemon caused.
	vs := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKey: k, pxClient: ip, pxKeyOK: true}
	vs.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"pxs":2}`)), time.Now())
	if got := vs.PixelSuffix(); got != " px_end=error" {
		t.Fatalf("a refused pixel's verify: %q", got)
	}
	rec = httptest.NewRecorder()
	servePixel(rec, pixelReq(http.MethodGet, "/__cfm_verify?m=1", "203.0.113.6", "c"))
	if rec.Code != http.StatusOK {
		t.Fatalf("another client: %d", rec.Code)
	}
	var p pixelRate
	now := time.Now()
	for i := 0; i <= pixelRateBurst; i++ {
		p.allow("x", now)
	}
	if p.allow("x", now) || !p.allow("x", now.Add(pixelRateWindow)) {
		t.Fatal("the window does not reset")
	}
	// At capacity a new client is refused (fail closed); the GC frees it.
	var q pixelRate
	for i := 0; i < pixelRateMaxClients; i++ {
		q.allow(strconv.Itoa(i), now)
	}
	if q.allow("new", now.Add(time.Second)) {
		t.Fatal("a new client past capacity was allowed")
	}
	if !q.allow("new", now.Add(pixelRateWindow+time.Second)) || len(q.win) != 1 {
		t.Fatalf("the GC did not free the expired windows: %d left", len(q.win))
	}
}

// A refusal flood's stale caps are swept on the next refusal, so they do not
// blind px node-wide long after it.
func TestPixelTracker_CapClientSweeps(t *testing.T) {
	var p pixelTracker
	now := time.Now()
	for i := 0; i < pixelMaxEntries; i++ {
		p.capClient(strconv.Itoa(i), now, time.Minute)
	}
	later := now.Add(2 * time.Minute)
	p.capClient("late", later, time.Minute)
	if later.Before(p.fullUntil) || len(p.cappedUntil) != 1 {
		t.Fatalf("stale caps kept: %d, fullUntil set=%v", len(p.cappedUntil), later.Before(p.fullUntil))
	}
}

// A cap set before the first mark survives it (a fresh process whose first
// pixel was refused); a refresh of a held cap works at capacity; a full cap
// map falls back to unknown for everyone.
func TestPixelTracker_CapBeforeFirstMarkAndCapacity(t *testing.T) {
	var p pixelTracker
	now := time.Now()
	var x, y [16]byte
	x[0], y[0] = 1, 2
	p.capClient("x", now, time.Minute)
	p.mark(y, "y", now, time.Minute)
	if _, known := p.fetched(x, "x", now); known {
		t.Fatal("the first mark wiped an earlier cap")
	}
	var q pixelTracker
	for i := 0; i < pixelMaxEntries; i++ {
		q.capClient(strconv.Itoa(i), now, time.Minute)
	}
	q.capClient("0", now.Add(time.Second), time.Hour) // a refresh at capacity
	if !q.cappedUntil["0"].Equal(now.Add(time.Second).Add(time.Hour)) || !q.fullUntil.IsZero() {
		t.Fatal("a held cap's refresh at capacity")
	}
	q.capClient("new", now.Add(time.Second), time.Minute) // within the sweep gap: full
	if _, known := q.fetched(y, "anyone", now.Add(2*time.Second)); known {
		t.Fatal("a full cap map does not read unknown")
	}
}

// The 429's cap covers the verify's client key: an IPv6 /64 refused from one
// address reads absent from another address of it.
func TestServePixel_RefusalCapsTheV6Client(t *testing.T) {
	challengePixels.reset()
	pixelRates.reset()
	t.Cleanup(func() { challengePixels.reset(); pixelRates.reset() })
	for i := 0; i <= pixelRateBurst; i++ {
		servePixel(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?m=1", "2001:db8:7:7::1", "c"))
	}
	k, client, _ := pixelRequestKey(pixelReq(http.MethodPost, "/__cfm_verify?next=/", "2001:db8:7:7::99", "other"))
	if g, known := challengePixels.fetched(k, client, time.Now()); g || known {
		t.Fatalf("a refused /64's other address: got=%v known=%v (client %q)", g, known, client)
	}
}

// A refused pixel's cap lasts to the last verify that can read it: a confirm
// re-post up to the PoW token's life plus the confirm token's later still
// reads px absent, never the 0 of the daemon's own refusal.
func TestPixel_RefusalCapCoversALateConfirm(t *testing.T) {
	challengePixels.reset()
	t.Cleanup(challengePixels.reset)
	t0 := time.Now()
	challengePixels.capClient("c", t0, pixelUnknownTTL())
	var miss [16]byte
	miss[0] = 9
	for _, at := range []time.Duration{2*time.Minute - time.Second, defaultPowConfig().TTL + confirmTokenTTL - 2*time.Second} {
		s := ChallengeSolve{HumanityScored: true, UA: pixelTestUA, pxKey: miss, pxClient: "c", pxKeyOK: true}
		s.observePixelVoicesPow(parseHumanityBody([]byte(`{"v":1,"pxv":1,"pxs":2}`)), t0.Add(at))
		if s.PX != "" {
			t.Fatalf("at +%v: px=%q, want absent", at, s.PX)
		}
	}
	if pixelUnknownTTL() < defaultPowConfig().TTL+confirmTokenTTL {
		t.Fatalf("pixelUnknownTTL %v shorter than a confirm re-post's reach", pixelUnknownTTL())
	}
}
