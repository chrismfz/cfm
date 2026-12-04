package webdetector

import (
	"bytes"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResourceBodies(t *testing.T) {
	img, err := png.Decode(bytes.NewReader(resPNG))
	if err != nil || img.Bounds().Dx() != 1 || img.Bounds().Dy() != 1 {
		t.Fatalf("resPNG is not a 1x1 PNG: %v", err)
	}
	css := string(resCSSBody)
	for _, want := range []string{"url(/__cfm_verify?b=1)", "url(/__cfm_verify?f=1)", ".cfm-r{", ".cfm-f{font-family:cfmr}"} {
		if !strings.Contains(css, want) {
			t.Errorf("stylesheet lacks %s", want)
		}
	}
	page := challengeHTML()
	link := `<link rel="stylesheet" href="%s" onload="window.cfmCss=1;window.cfmCssT=Date.now()" onerror="window.cfmCss=2" />`
	// The page's last element, after the script and the trap block: before
	// the script it would hold the PoW and solve_ms for a round trip, and a
	// browser that pauses the parser at a pending stylesheet must not hold
	// the trap block back.
	if !strings.Contains(page, "  %s\n  "+link+"\n</body>") ||
		!strings.Contains(page, `<div class="cfm-r" aria-hidden="true"`) || !strings.Contains(page, `<span class="cfm-f"`) {
		t.Fatal("the page does not carry the resources after its script")
	}
	if !strings.Contains(page, "HS.rsp = cfmResSeen(rn);") || !strings.Contains(page, "HS.rsw = cfmResWaiting({") ||
		!strings.Contains(page, "window.cfmVisT = Date.now()") {
		t.Fatal("the page does not report the resources it saw requested")
	}
}

func TestServeResource(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	for kind, key := range resQueryKeys {
		r := pixelReq(http.MethodGet, "/__cfm_verify?"+key+"=1", "203.0.113.5", "c"+key)
		if resRequestKind(r) != kind || isPixelRequest(r) || isTrapRequest(r) {
			t.Fatalf("%s: routed as %d", key, resRequestKind(r))
		}
		rec := httptest.NewRecorder()
		serveResource(rec, r, kind)
		body, _ := io.ReadAll(rec.Body)
		ct, want := resBody(kind)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ct || !bytes.Equal(body, want) ||
			!strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("%s: status %d type %q %d bytes", key, rec.Code, rec.Header().Get("Content-Type"), len(body))
		}
		k, ip, _ := pixelRequestKey(r)
		if g, _ := resTrackers[kind].fetched(k, ip, time.Now()); !g {
			t.Fatalf("%s: not recorded", key)
		}
		for other := range resTrackers {
			if g, _ := resTrackers[other].fetched(k, ip, time.Now()); g != (other == kind) {
				t.Fatalf("%s: kind %d reads %v", key, other, g)
			}
		}
	}
	if resRequestKind(pixelReq(http.MethodPost, "/__cfm_verify?c=1", "x", "")) >= 0 ||
		resRequestKind(pixelReq(http.MethodGet, "/__cfm_verify?next=/", "x", "")) >= 0 {
		t.Fatal("resRequestKind")
	}
	// The shared limit: room for every kind of a page, then 429 and the
	// client's misses read unknown in every kind.
	resetResourcesForTest()
	for i := 0; i < pixelRateBurst*resKinds; i++ {
		rec := httptest.NewRecorder()
		serveResource(rec, pixelReq(http.MethodGet, "/__cfm_verify?b=1", "203.0.113.9", ""), resBG)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d within the budget: %d", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	serveResource(rec, pixelReq(http.MethodGet, "/__cfm_verify?b=1", "203.0.113.9", ""), resBG)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" ||
		!strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("over the limit: %d", rec.Code)
	}
	var miss [16]byte
	for i := range resTrackers {
		if _, known := resTrackers[i].fetched(miss, "203.0.113.9", time.Now()); known {
			t.Fatalf("kind %d: a capped client's miss reads known", i)
		}
	}
}

func TestObserveResources(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	now := time.Now()
	r := pixelReq(http.MethodGet, "/__cfm_verify?c=1", "203.0.113.5", "c1")
	k, ip, _ := pixelRequestKey(r)
	resTrackers[resCSS].mark(k, ip, now, pixelTTL())
	resTrackers[resFont].mark(k, ip, now, pixelTTL())
	sig := parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0}`))
	s := ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	s.observeResources(sig, now)
	if s.Res != "101" || !strings.HasSuffix(s.CorpusSuffix(), " res=101") {
		t.Fatalf("res=%q suffix=%q", s.Res, s.CorpusSuffix())
	}
	// A missing fetch the page saw requested (rsp) is unknown, never 0.
	s = ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	s.observeResources(parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0,"rsp":2}`)), now)
	if s.Res != "1-1" {
		t.Fatalf("page saw the image: res=%q", s.Res)
	}
	if parseHumanityBody([]byte(`{"v":1,"rsp":8}`)).RSP != nil || parseHumanityBody([]byte(`{"v":1,"rsp":-1}`)).RSP != nil ||
		parseHumanityBody([]byte(`{"v":1,"rsw":8}`)).RSW != nil {
		t.Fatal("an out-of-range rsp or rsw kept")
	}
	// What could still be on its way or not yet asked for (rsw: here the
	// stylesheet not loaded yet, so all three) is unknown too, and a fetch
	// stays 1.
	s = ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	s.observeResources(parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":7}`)), now)
	if s.Res != "1-1" {
		t.Fatalf("page still waiting: res=%q", s.Res)
	}
	// No pixel report: no reading.
	noReport := ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	noReport.observeResources(parseHumanityBody([]byte(`{"v":1}`)), now)
	// No key: no reading.
	noKey := ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip}
	noKey.observeResources(sig, now)
	if noReport.Res != "" || noKey.Res != "" {
		t.Fatalf("res without the report (%q) or the key (%q)", noReport.Res, noKey.Res)
	}
	// On the reject line: last.
	rj := ChallengeSolve{HumanityScored: true, Res: "011", V2Grain: "vhost"}
	if !strings.HasSuffix(rj.RejectLine(), " res=011") {
		t.Fatalf("reject line: %q", rj.RejectLine())
	}
	// The restart gate: misses read unknown, fetches still 1.
	old := pixelSince
	pixelSince = now
	t.Cleanup(func() { pixelSince = old })
	s = ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	s.observeResources(sig, now.Add(time.Minute))
	if s.Res != "1-1" {
		t.Fatalf("restart gate: res=%q", s.Res)
	}
}

// The edge's lines of the daemon's own resource answers are left out of the
// engine's counts; anything else on those URLs is counted.
func TestIsResourceLine(t *testing.T) {
	for _, c := range []struct {
		method, uri string
		status      int
		bytes       int64
		want        bool
	}{
		{"GET", "/__cfm_verify?c=1", 200, int64(len(resCSSBody)), true},
		{"GET", "/__cfm_verify?b=1", 200, int64(len(resPNG)), true},
		{"GET", "/__cfm_verify?f=1", 200, 0, true},
		{"GET", "/__cfm_verify?b=1", 200, 99, false},
		{"GET", "/__cfm_verify?c=1", 200, int64(len(resCSSBody)) - 20, true}, // an operator's gzip
		{"GET", "/__cfm_verify?c=1", 200, 0, false},
		{"GET", "/__cfm_verify?c=1", 200, int64(len(resCSSBody)) + 1, false},
		{"GET", "/__cfm_verify?c=1", 429, int64(len(resCSSBody)), false},
		{"HEAD", "/__cfm_verify?c=1", 200, 0, false},
		{"GET", "/__CFM_VERIFY?c=1", 200, int64(len(resCSSBody)), false},
		{"GET", "/__cfm_verify?m=1", 200, 0, false},
		{"get", "/__cfm_verify?f=1", 200, 0, false},
	} {
		if got := isResourceLine(c.method, c.uri, c.status, c.bytes); got != c.want {
			t.Errorf("isResourceLine(%q, %q, %d, %d) = %v", c.method, c.uri, c.status, c.bytes, got)
		}
	}
	rec, _ := parseSocketTSV(pixelLine("GET", "/__cfm_verify?f=1", "200", "0") + "\tcfm_apache\t-\t-")
	if !rec.Pixel {
		t.Fatal("the socket line of a resource answer is counted")
	}
}

// Resource GETs stay out of the challenge access log, like the pixel's.
func TestWrapAccessLog_SkipsResources(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	path := filepath.Join(t.TempDir(), "challenge.access.log")
	s := &ChallengeServer{accessLog: newChallengeAccessLogger(path)}
	h := s.wrapAccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k := resRequestKind(r); k >= 0 {
			serveResource(w, r, k)
			return
		}
		w.WriteHeader(http.StatusSeeOther)
	}))
	for _, key := range resQueryKeys {
		h.ServeHTTP(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?"+key+"=1", "203.0.113.5", "c1"))
	}
	h.ServeHTTP(httptest.NewRecorder(), pixelReq(http.MethodPost, "/__cfm_verify?next=/", "203.0.113.5", "c1"))
	s.accessLog.close()
	b, _ := os.ReadFile(path)
	if strings.Count(string(b), "[challenge_http]") != 1 || strings.Contains(string(b), "method=GET") {
		t.Fatalf("access log:\n%s", b)
	}
}

// Through the real verify handler: each kind is answered, and the solve
// reads res= for the browser that fetched them.
func TestVerify_ResourcesEndToEnd(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, _ := startVerifyServer(t)
	for _, key := range resQueryKeys {
		req, _ := http.NewRequest(http.MethodGet, base+verifyPath+"?"+key+"=1", nil)
		req.Header.Set("User-Agent", pixelTestUA)
		req.Header.Set("X-Real-IP", "203.0.113.44")
		req.AddCookie(&http.Cookie{Name: "cfm_chal", Value: "pagecookie"})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s through the verify handler: %d", key, resp.StatusCode)
		}
	}
	k, ip, _ := pixelRequestKey(pixelReq(http.MethodPost, "/", "203.0.113.44", "pagecookie"))
	for i := range resTrackers {
		if g, _ := resTrackers[i].fetched(k, ip, time.Now()); !g {
			t.Fatalf("kind %d not recorded through the handler", i)
		}
	}
	s := ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	s.observeCorpus(parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0,"ptr":0,"tch":0,"key":0}`)), true, time.Now())
	if !strings.HasSuffix(s.RejectLine(), " res=111") {
		t.Fatalf("the line does not carry res=111: %q", s.RejectLine())
	}
}

// A URL carrying several keys is read the same way by the daemon's routing
// and by the engine's line matchers: the pixel first, then the resources in
// res= order, then a trap.
func TestBeaconKeyPrecedence(t *testing.T) {
	route := func(uri string) string {
		rec := httptest.NewRecorder()
		if !serveVerifyBeacon(rec, pixelReq(http.MethodGet, uri, "x", "")) {
			return ""
		}
		switch ct := rec.Header().Get("Content-Type"); {
		case ct == "image/gif":
			return "pixel"
		case strings.HasPrefix(ct, "text/css"):
			return "resc"
		case rec.Code == http.StatusNoContent:
			return "trap"
		}
		return "?"
	}
	for uri, want := range map[string]string{
		"/__cfm_verify?m=1&c=1": "pixel",
		"/__cfm_verify?c=1&b=1": "resc",
		"/__cfm_verify?b=1&c=1": "resc",
		"/__cfm_verify?c=1&r=a": "resc",
		"/__cfm_verify?r=a":     "trap",
	} {
		if got := route(uri); got != want {
			t.Errorf("%s routed %s, want %s", uri, got, want)
		}
	}
	if !isResourceLine("GET", "/__cfm_verify?b=1&c=1", 200, int64(len(resCSSBody))) ||
		isResourceLine("GET", "/__cfm_verify?b=1&c=1", 200, 0) {
		t.Fatal("the line matcher does not pick the routed kind")
	}
}

// The page's resource view, run in node: what it saw complete, and what could
// still be coming (the stylesheet pending, a hidden page, the 2 s after the
// stylesheet loaded or the page became visible, a pending font face).
func TestChallengePage_ResLogic(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is required in CI for the challenge-page resource test")
		}
		t.Skip("node not installed")
	}
	page := challengeHTML()
	begin, end := strings.Index(page, "// BEGIN cfmResLogic"), strings.Index(page, "// END cfmResLogic")
	if begin < 0 || end < begin {
		t.Fatal("cfmResLogic markers not found")
	}
	script := page[begin:end] + `
const assert = require("assert");
const o = "https://h.example";
assert.strictEqual(cfmResSeen([]), 0);
assert.strictEqual(cfmResSeen([o+"/__cfm_verify?c=1", o+"/x.png"]), 1);
assert.strictEqual(cfmResSeen([o+"/__cfm_verify?c=1", o+"/__cfm_verify?b=1", o+"/__cfm_verify?f=1"]), 7);
assert.strictEqual(cfmResSeen([o+"/__cfm_verify?m=1"]), 0);
const now = 100000;
// The stylesheet not loaded (pending): all three may still come.
assert.strictEqual(cfmResWaiting({now}), 7);
// Loaded long ago, visible, font settled: nothing is still coming.
assert.strictEqual(cfmResWaiting({css: 1, cssT: now - 5000, now}), 0);
// The stylesheet failed: the image and the font were never asked for
// (res=0-- for a blocked stylesheet, not 000).
assert.strictEqual(cfmResWaiting({css: 2, now}), 6);
// Within 2 s of the stylesheet loading or the page becoming visible.
assert.strictEqual(cfmResWaiting({css: 1, cssT: now - 500, now}), 6);
assert.strictEqual(cfmResWaiting({css: 1, cssT: now - 5000, visT: now - 100, now}), 6);
assert.strictEqual(cfmResWaiting({css: 1, cssT: now - 2000, now}), 0);
// A hidden page lays nothing out.
assert.strictEqual(cfmResWaiting({css: 1, cssT: now - 5000, hidden: true, now}), 6);
// The font face pending.
assert.strictEqual(cfmResWaiting({css: 1, cssT: now - 5000, fontPending: true, now}), 4);
assert.strictEqual(cfmFontPending([]), false);
assert.strictEqual(cfmFontPending([{family: '"cfmr"', status: "loading"}]), true);
assert.strictEqual(cfmFontPending([{family: "cfmr", status: "unloaded"}]), true);
assert.strictEqual(cfmFontPending([{family: "cfmr", status: "loaded"}, {family: "cfmr", status: "error"}]), false);
assert.strictEqual(cfmFontPending([{family: "other", status: "loading"}]), false);
`
	fn := filepath.Join(t.TempDir(), "res.js")
	if err := os.WriteFile(fn, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, fn).CombinedOutput(); err != nil {
		t.Fatalf("resource logic: %v\n%s", err, out)
	}
}

// x: the same browser (cookie and UA) fetched a kind from another client,
// the farm's per-request proxy rotation (2026-12-01); a fetch from the
// verify's own client stays 1, a refresh moves the mark to the latest
// fetcher, and x holds under the restart gate (a positive observation).
func TestObserveResources_Elsewhere(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	now := time.Now()
	// The stylesheet through another exit, the image from the solver itself.
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?c=1", "198.51.100.7", "c9"), resCSS)
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?b=1", "203.0.113.5", "c9"), resBG)
	verify := pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.5", "c9")
	s := ChallengeSolve{HumanityScored: true}
	s.pxKey, s.pxClient, s.pxKeyOK = pixelRequestKey(verify)
	s.pxBrowser, s.pxBrowserOK = pixelBrowserKey(verify)
	s.observeResources(parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0,"rsp":3}`)), now)
	if s.Res != "x10" {
		t.Fatalf("res=%q", s.Res)
	}
	// Another browser (cookie) on the same exit is not this browser.
	other := pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.5", "c10")
	o := ChallengeSolve{HumanityScored: true}
	o.pxKey, o.pxClient, o.pxKeyOK = pixelRequestKey(other)
	o.pxBrowser, o.pxBrowserOK = pixelBrowserKey(other)
	o.observeResources(parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0,"rsp":1}`)), now)
	if o.Res != "-00" {
		t.Fatalf("other browser res=%q", o.Res)
	}
}

func TestObserveResources_ElsewhereEdges(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	now := time.Now()
	verify := pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.5", "c11")
	mk := func() ChallengeSolve {
		s := ChallengeSolve{HumanityScored: true}
		s.pxKey, s.pxClient, s.pxKeyOK = pixelRequestKey(verify)
		s.pxBrowser, s.pxBrowserOK = pixelBrowserKey(verify)
		return s
	}
	body := parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0,"rsp":7}`))
	// Fetched from another client, then from its own: 1.
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?c=1", "198.51.100.7", "c11"), resCSS)
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?c=1", "203.0.113.5", "c11"), resCSS)
	s := mk()
	s.observeResources(body, now)
	if s.Res[0] != '1' {
		t.Fatalf("both clients: res=%q", s.Res)
	}
	// The browser mark follows the latest fetcher.
	bk, _ := pixelBrowserKey(verify)
	if ip, ok := resBrowsers[resCSS].fetchedBy(bk, now); !ok || ip != "203.0.113.5" {
		t.Fatalf("browser mark at %q %v", ip, ok)
	}
	if resBrowsers[resCSS].perIP["198.51.100.7"] != 0 || resBrowsers[resCSS].perIP["203.0.113.5"] != 1 {
		t.Fatalf("perIP %v", resBrowsers[resCSS].perIP)
	}
	// The image from elsewhere only, under the restart gate: still x.
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?b=1", "198.51.100.8", "c11"), resBG)
	old := pixelSince
	pixelSince = now
	t.Cleanup(func() { pixelSince = old })
	s = mk()
	s.observeResources(body, now.Add(time.Minute))
	if s.Res[:2] != "1x" {
		t.Fatalf("restart gate: res=%q", s.Res)
	}
	// No browser key: no x.
	s = mk()
	s.pxBrowserOK = false
	s.observeResources(body, now.Add(time.Minute))
	if s.Res[1] == 'x' {
		t.Fatalf("no browser key: res=%q", s.Res)
	}
}

// resCSSSureMiss: set only when the css tracker was sure of the miss.
func TestObserveResources_CSSSureMiss(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	now := time.Now()
	verify := pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.70", "c70")
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?b=1", "203.0.113.70", "c70"), resBG)
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?f=1", "203.0.113.70", "c70"), resFont)
	mk := func() ChallengeSolve {
		s := ChallengeSolve{HumanityScored: true}
		s.pxKey, s.pxClient, s.pxKeyOK = pixelRequestKey(verify)
		s.pxBrowser, s.pxBrowserOK = pixelBrowserKey(verify)
		return s
	}
	body := parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0,"rsp":7}`))
	s := mk()
	s.observeResources(body, now)
	if s.Res != "-11" || !s.resCSSSureMiss || !s.resSureMissAny {
		t.Fatalf("sure miss: res=%q sure=%v any=%v", s.Res, s.resCSSSureMiss, s.resSureMissAny)
	}
	// The client capped in the css tracker: unknown, not sure.
	resTrackers[resCSS].capClient("203.0.113.70", now, pixelUnknownTTL())
	s = mk()
	s.observeResources(body, now)
	if s.Res != "-11" || s.resCSSSureMiss || s.resSureMissAny {
		t.Fatalf("capped: res=%q sure=%v any=%v", s.Res, s.resCSSSureMiss, s.resSureMissAny)
	}
}
