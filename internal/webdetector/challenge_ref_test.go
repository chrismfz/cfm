package webdetector

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPageRef(t *testing.T) {
	sig := pageSigFor("203.0.113.5", "c1")
	if got := pageRef(sig); got != sig[:refLen] || !refOK(got) {
		t.Fatalf("ref %q of %q", got, sig)
	}
	for _, bad := range []string{"", "short", sig + "x", "AAAAAAA)AAAAAAAA"} {
		if pageRef(bad) != "" {
			t.Errorf("ref of %q", bad)
		}
	}
	for _, bad := range []string{"", "AAAAAAA", "AAAAAAAAA", "AAAA AAA", "AAAA\"AAA"} {
		if refOK(bad) || refSuffix(bad) != "" {
			t.Errorf("%q accepted", bad)
		}
	}
	if refSuffix("AbCd-_09") != " ref=AbCd-_09" {
		t.Fatal("refSuffix")
	}
	s := ChallengeSolve{Ref: pageRef(sig)}
	if s.RefSuffix() != " ref="+sig[:refLen] || (ChallengeSolve{}).RefSuffix() != "" || (ChallengeSolve{Ref: "bad"}).RefSuffix() != "" {
		t.Fatal("RefSuffix")
	}
}

// Every line about a solve ends with ref=: the fallback solved line, the
// reject line (after the corpus readings) and the confirm line; and the
// verify_reject line.
func TestRefEndsTheLines(t *testing.T) {
	s := ChallengeSolve{IP: "203.0.113.5", Host: "h.gr", URI: "/", HumanityScored: true, V2Grain: "vhost",
		Scope: "web", Res: "111", Ref: "AbCd1234"}
	for name, line := range map[string]string{
		"solved":  s.SolvedLine(),
		"reject":  s.RejectLine(),
		"confirm": s.ConfirmLine(),
	} {
		if !strings.HasSuffix(line, " ref=AbCd1234") {
			t.Errorf("%s: %q", name, line)
		}
	}
	if !strings.Contains(s.RejectLine(), " res=111 ref=AbCd1234") {
		t.Errorf("reject order: %q", s.RejectLine())
	}
	if got := verifyRejectLine("203.0.113.5", "h.gr", "bad_pow", "/", "ua", "AbCd1234"); !strings.HasSuffix(got, ` ua="ua" ref=AbCd1234`) {
		t.Errorf("verify_reject: %q", got)
	}
	if got := verifyRejectLine("203.0.113.5", "h.gr", "bad_pow", "/", "ua", ""); strings.Contains(got, "ref=") {
		t.Errorf("verify_reject without a ref: %q", got)
	}
}

// logVerifyReject reads the ref only for a line it writes, from the header.
func TestLogVerifyRejectRef(t *testing.T) {
	var lines []string
	old := verifyRejectLog
	verifyRejectLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { verifyRejectLog = old })
	oldGeo := verifyRejectGeo.Load()
	verifyRejectGeo.Store(nil) // no geo suffix after the ref
	t.Cleanup(func() { verifyRejectGeo.Store(oldGeo) })
	r := pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.88", "")
	r.Header.Set(refHeader, "ZyXw9876")
	logVerifyReject(r, "203.0.113.88", "h.gr", "missing_cookie", "/")
	logVerifyReject(r, "203.0.113.88", "h.gr", "missing_cookie", "/") // throttled
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " ref=ZyXw9876") {
		t.Fatalf("lines %v", lines)
	}
}

// The footer: the ref, the escaped vhost and the UTC minute; never the
// node's name.
func TestRefFooterHTML(t *testing.T) {
	sig := pageSigFor("203.0.113.5", "c1")
	at := time.Date(2026, 12, 1, 23, 40, 59, 0, time.FixedZone("EET", 2*3600))
	h := refFooterHTML(sig, `shop.example.gr"><script>`, true, at)
	want := `data-ref="` + sig[:refLen] + `"`
	if !strings.Contains(h, want) || !strings.Contains(h, "Ref: <code>"+sig[:refLen]+"</code> · shop.example.gr&quot;&gt;&lt;script&gt; · 2026-12-01 21:40 UTC</p>") ||
		strings.Contains(h, `href="https://shop`) {
		t.Fatalf("footer %s", h)
	}
	if !strings.Contains(refFooterHTML(sig, "", true, at), "</code> · - · ") {
		t.Fatal("an empty host is not rendered -")
	}
	if l := refFooterHTML(sig, "shop.example.gr", true, at); !strings.Contains(l, `· <a href="https://shop.example.gr/">shop.example.gr</a> ·`) ||
		!strings.Contains(l, `Performance and Security by <a href="https://netalyx.com/" rel="noreferrer">CFM</a>`) {
		t.Fatalf("the vhost link or the product line: %s", l)
	}
	if l := refFooterHTML(sig, "shop.example.gr", false, at); strings.Contains(l, `href="https://shop`) || !strings.Contains(l, "</code> · shop.example.gr · ") {
		t.Fatalf("a panel-scope footer links the vhost: %s", l)
	}
	page := challengeHTML()
	if !strings.Contains(page, "</div>\n  </div>\n  %s\n  <div class=\"cfm-r\"") || strings.Contains(h, "position:fixed") {
		t.Fatal("the footer placeholder is not right after the card")
	}
	if !strings.Contains(page, `hdr["X-CFM-Ref"] = rf.getAttribute('data-ref')`) {
		t.Fatal("the verify does not send the footer's ref")
	}
}

func TestVerifyRef(t *testing.T) {
	r := pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.5", "c1")
	if got := verifyRef(r, "203.0.113.5"); got != pageSigFor("203.0.113.5", "c1")[:refLen] {
		t.Fatalf("from the cookie: %q", got)
	}
	r.Header.Set(refHeader, "AbCd1234")
	if got := verifyRef(r, "203.0.113.5"); got != "AbCd1234" {
		t.Fatalf("from the header: %q", got)
	}
	r.Header.Set(refHeader, "bad ref!")
	if got := verifyRef(r, "203.0.113.5"); got != pageSigFor("203.0.113.5", "c1")[:refLen] {
		t.Fatalf("a malformed header: %q", got)
	}
	if got := verifyRef(pixelReq(http.MethodPost, "/__cfm_verify", "203.0.113.5", ""), "203.0.113.5"); got != "" {
		t.Fatalf("no cookie, no header: %q", got)
	}
}

// Trap and orphan lines carry the ref of the signature in their URL.
func TestRefOnTrapAndOrphanLines(t *testing.T) {
	resetResourcesForTest()
	resetTrapLogForTest()
	trapRates.reset()
	t.Cleanup(func() { resetResourcesForTest(); resetTrapLogForTest(); trapRates.reset() })
	sig := pageSigFor("203.0.113.5", "c1")
	var lines []string
	oldT, oldO := trapLog, resOrphanLog
	trapLog = func(l string) { lines = append(lines, l) }
	resOrphanLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { trapLog, resOrphanLog = oldT, oldO })
	serveTrap(httptest.NewRecorder(), pixelReq(http.MethodGet, trapURL("comment", sig), "203.0.113.5", "c1"))
	serveResource(httptest.NewRecorder(), pixelReq(http.MethodGet, resCSSLinkURL(sig), "198.51.100.3", ""), resCSS)
	serveTrap(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?r=a", "203.0.113.6", ""))
	if len(lines) != 3 || !strings.HasSuffix(lines[0], " ref="+sig[:refLen]) || !strings.HasSuffix(lines[1], " ref="+sig[:refLen]) ||
		strings.Contains(lines[2], "ref=") {
		t.Fatalf("lines %v", lines)
	}
}

// End to end: the rendered footer's ref is the one the solve's line carries.
func TestVerify_RefRenderedPage(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, capt := startVerifyServer(t)
	const (
		ip     = "203.0.113.71"
		host   = "ref.example.gr"
		cookie = "refcookie71"
	)
	req, _ := http.NewRequest(http.MethodGet, base+challengePath+"?next=/", nil)
	req.Header.Set("User-Agent", pixelTestUA)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-Forwarded-Host", host)
	req.AddCookie(&http.Cookie{Name: "cfm_chal", Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := regexp.MustCompile(`data-ref="([A-Za-z0-9_-]{8})"><hr><p>Ref: <code>([A-Za-z0-9_-]{8})</code> · <a href="https://` + regexp.QuoteMeta(host) + `/">` + regexp.QuoteMeta(host) + `</a> · \d{4}-\d\d-\d\d \d\d:\d\d UTC</p>`).FindStringSubmatch(string(b))
	if m == nil || m[1] != m[2] {
		t.Fatalf("no footer in the rendered page")
	}
	if r := postVerifyCookie(t, base, verifyPath, ip, host, pixelTestUA, `{"v":1,"ptr":0,"tch":0,"key":0}`, cookie, nil); r.StatusCode >= 400 {
		t.Fatalf("verify: %d", r.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != 1 || capt.solved[0].Ref != m[1] || !strings.HasSuffix(capt.solved[0].SolvedLine(), " ref="+m[1]) {
		t.Fatalf("the solve does not carry the footer's ref %s", m[1])
	}
}

// Only a plain DNS name becomes the footer's link.
func TestRefLinkHost(t *testing.T) {
	for h, want := range map[string]bool{
		"shop.example.gr": true, "xn--hxajbheg2az3al.gr": true, "a-b.c1.com": true,
		"": false, "localhost": false, "203.0.113.5": false, "2001:db8::1": false,
		"evil.com/x": false, "a@b.com": false, "a..b": false, "-a.com": false, "a-.com": false,
		"Shop.Example.gr": false, "0x7f.0x1": false, "0177.0.0.1": false, "1.2.3.0x4": false, "ex.123": false, `x.gr"><script>`: false, "a.b c.com": false,
	} {
		if got := refLinkHost(h); got != want {
			t.Errorf("refLinkHost(%q) = %v, want %v", h, got, want)
		}
	}
}
