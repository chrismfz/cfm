package webdetector

import (
	"bytes"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
	if !strings.Contains(page, `<link rel="stylesheet" href="/__cfm_verify?c=1" />`+"\n</head>") ||
		!strings.Contains(page, `<div class="cfm-r" aria-hidden="true"`) || !strings.Contains(page, `<span class="cfm-f"`) {
		t.Fatal("the page does not carry the resources")
	}
}

func TestServeResource(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	for kind, key := range resQueryKeys {
		r := pixelReq(http.MethodGet, "/__cfm_verify?"+key+"=1", "203.0.113.5", "c1")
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
			if other != kind {
				if g, _ := resTrackers[other].fetched(k, ip, time.Now()); g && other > kind {
					t.Fatalf("%s recorded under kind %d", key, other)
				}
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
	var last int
	for i := 0; i <= pixelRateBurst*resKinds; i++ {
		rec := httptest.NewRecorder()
		serveResource(rec, pixelReq(http.MethodGet, "/__cfm_verify?b=1", "203.0.113.9", ""), resBG)
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", last)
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
	sig := parseHumanityBody([]byte(`{"v":1,"pxv":1}`))
	s := ChallengeSolve{HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}
	s.observeResources(sig, now)
	if s.Res != "101" || !strings.HasSuffix(s.CorpusSuffix(), " res=101") {
		t.Fatalf("res=%q suffix=%q", s.Res, s.CorpusSuffix())
	}
	// A page without the pixel report, or no key: no reading.
	for _, c := range []ChallengeSolve{{HumanityScored: true, pxKey: k, pxClient: ip}, {HumanityScored: true, pxKey: k, pxClient: ip, pxKeyOK: true}} {
		body := `{"v":1,"pxv":1}`
		if c.pxKeyOK {
			body = `{"v":1}`
		}
		c.observeResources(parseHumanityBody([]byte(body)), now)
		if c.Res != "" {
			t.Fatalf("res=%q without the report or the key", c.Res)
		}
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
}
